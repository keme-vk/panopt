//! OS 级隔离基线（H2 / WP2.6，对应 AC-11 的**部分达成**）。
//!
//! ## 它真正做了什么
//!
//! 在 worker 子进程的 `execve` 之前（`pre_exec`）叠加六层可验证的宿主约束：
//!
//! 1. `unshare(CLONE_NEWNET)` —— **可选增强**，仅在持有 `CAP_SYS_ADMIN` 且容器
//!    seccomp 未拦 `unshare` 时成功；是否真的生效由 `netns` inode 比对实测；
//! 2. `setrlimit` —— 地址空间 / CPU 秒数 / 单文件字节 / fd 数上限，且 core dump 归零；
//! 3. `prctl(PR_SET_NO_NEW_PRIVS)` —— 禁止 exec 提权，同时是非特权进程安装 seccomp 的前提；
//! 4. `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER)` —— 一条手写的 classic-BPF 过滤器，
//!    拦掉新建网络 socket 与网络 syscall，并按策略拦掉文件系统**新建写打开**与
//!    元数据修改（`open`/`openat` 按 flags 判定，其余写类 syscall 直接拒绝）；
//! 5. `close_range(3, u32::MAX, CLOSE_RANGE_CLOEXEC)` —— 收口继承的文件描述符，
//!    用「exec 时关闭」而不是「立即关闭」，避免误伤标准库用于报告 exec 失败的 CLOEXEC 管道；
//! 6. `setgid` + `setuid` —— 降到非特权 UID/GID（默认 65534），**必须放在最后**，
//!    否则降权后 `unshare` 会因失去 `CAP_SYS_ADMIN` 而失败。
//!
//! 过滤器是 **const 构造的静态数组**：`pre_exec` 运行在 `fork` 之后、多线程进程的
//! 子进程里，任何堆分配都可能撞上父进程持有的 malloc 锁，所以应用路径只调用
//! libc 原语与整数运算，零分配、零 `format!`、零 `std::io`。
//!
//! ## 它刻意没做什么（AC-11 剩余差距，见 `KNOWN_GAPS`）
//!
//! 默认基线没有只读根文件系统，没有 Windows AppContainer / Job Object，
//! 没有外层 VM / gVisor，真实样本集仍被闸门挡住。0.5.0 的 `--readonly-root` 把
//! 只读根做成显式可选能力；0.6.0 的 `--harden-writes` 再把 `write` 家族按 fd 号
//! 收口（fd≤2 放行、fd≥3 拒绝），两者都默认关闭以保证既有行为零漂移。
//! **seccomp 写拦截仍不等于只读文件系统** —— 它挡「主动打开可写文件」与元数据
//! 修改；高 fd 写入只在显式启用时拦。这条边界写进 `KNOWN_GAPS`，不许被
//! 「闸门通过」掩盖。
//!
//! ## 红线：不把「打算做」当成「做到了」
//!
//! [`evaluate`] 只是**预检闸门**（能力探测），不证明策略真的生效。真正生效与否由
//! [`inspect_self`] 在 worker 内实测：`no_new_privs`、`Seccomp` 模式、`rlimit`、
//! 一次真实的 `socket(AF_INET, ...)`、一次真实的 `open(..., O_CREAT)`、当前
//! `getuid()/getgid()` 以及 `/proc/self/fd` 条目数。CLI 的 `--strict-isolation`
//! 会先跑一次验证探针，探针不过就输出 `incomplete` 并**拒绝 spawn 真正的 worker**。

use std::env::consts::{ARCH, OS};

/// 默认降权目标：nobody / nogroup。可由策略覆盖。
pub const NOBODY_UID: u32 = 65_534;
pub const NOBODY_GID: u32 = 65_534;
/// exec 之后允许的 fd 上限：0/1/2 加上「读取 `/proc/self/fd` 时自己打开的那一个」。
/// 多出来的任何 fd 都视为继承泄漏，strict 验证必须判失败。
pub const MAX_STDIO_FDS: u64 = 4;

// ---------------------------------------------------------------- 策略

/// 一次隔离执行的策略。`none()` 完全不介入（保持 S6.1 原行为），`strict()` 打开全部基线措施。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IsolationPolicy {
    pub deny_network: bool,
    /// seccomp 拦文件系统新建写打开 + 元数据修改（不等于只读挂载）。
    pub deny_fs_write: bool,
    pub no_new_privs: bool,
    pub resource_limits: bool,
    /// 降到 `unprivileged_uid/gid`，必须最后应用。
    pub drop_privileges: bool,
    /// 给 3+ fd 打 CLOEXEC，防止继承的 socket/文件被 worker 使用。
    pub close_inherited_fds: bool,
    pub max_address_space_bytes: u64,
    pub max_cpu_seconds: u64,
    pub max_file_bytes: u64,
    pub max_open_files: u64,
    /// 可选增强：尝试 `CLONE_NEWNET`。失败不影响闸门，只让结果降级为 `Partial`。
    pub try_network_namespace: bool,
    /// 0.5.0：可选增强 —— 独立 mount namespace + 把根挂载 remount 成只读。
    /// **默认关闭**，只在 CLI `--readonly-root` 时启用：多数 CI runner 没有
    /// `CAP_SYS_ADMIN`，把它塞进默认 `strict()` 会让门禁变成环境相关。
    /// 启用后由 `inspect_self()` 用「mountinfo 根选项为 ro + access(W_OK)=EROFS」双证据验证，
    /// 验证不过就 fail-closed，绝不假装做了只读根。
    pub readonly_root: bool,
    /// 0.6.0：显式可选 —— 把 `write` / `writev` / `pwrite64` / `sendfile` 等写家族
    /// 按 fd 号判定：fd≤2 放行（worker 报告输出必须活着），fd≥3 一律 `EPERM`。
    /// **默认关闭**：0.3–0.5 的 `strict()` 行为逐字段零漂移；只有 CLI
    /// `--harden-writes` 或 `strict_hardened()` 才启用。启用与否由 worker 内
    /// 一次真实的高 fd 写探针实测，不靠预检自证。
    pub deny_fd_writes: bool,
    pub unprivileged_uid: u32,
    pub unprivileged_gid: u32,
}

impl IsolationPolicy {
    pub const fn none() -> Self {
        Self {
            deny_network: false,
            deny_fs_write: false,
            no_new_privs: false,
            resource_limits: false,
            drop_privileges: false,
            close_inherited_fds: false,
            max_address_space_bytes: 0,
            max_cpu_seconds: 0,
            max_file_bytes: 0,
            max_open_files: 0,
            try_network_namespace: false,
            readonly_root: false,
            deny_fd_writes: false,
            unprivileged_uid: NOBODY_UID,
            unprivileged_gid: NOBODY_GID,
        }
    }

    pub const fn strict() -> Self {
        Self {
            deny_network: true,
            deny_fs_write: true,
            no_new_privs: true,
            resource_limits: true,
            drop_privileges: true,
            close_inherited_fds: true,
            // 512 MiB 虚拟地址空间：足够 Rust 运行时与 64 MiB 单节 / 256 MiB 页表上限，
            // 又远低于「畸形输入把宿主内存吃光」的量级。
            max_address_space_bytes: 512 * 1024 * 1024,
            max_cpu_seconds: 10,
            // RLIMIT_FSIZE 不能设 0：worker 的 stdout 被父进程重定向到临时文件，
            // 写报告也要占文件字节。64 MiB 是防刷盘上限，不是禁止写。
            max_file_bytes: 64 * 1024 * 1024,
            max_open_files: 64,
            try_network_namespace: true,
            readonly_root: false,
            deny_fd_writes: false,
            unprivileged_uid: NOBODY_UID,
            unprivileged_gid: NOBODY_GID,
        }
    }

    /// 0.6.0：`strict()` 之上再按 fd 号收口写家族。只由 CLI `--harden-writes` 选用。
    pub const fn strict_hardened() -> Self {
        let mut p = Self::strict();
        p.deny_fd_writes = true;
        p
    }

    /// 0.6.0：只读根 + write-fd 收口同时启用，用于「完整 FS 隔离」的最强组合。
    pub const fn strict_hardened_with_readonly_root() -> Self {
        let mut p = Self::strict_hardened();
        p.readonly_root = true;
        p
    }

    /// 0.5.0：在 `strict()` 全部措施之上再叠加只读根。只由 CLI `--readonly-root` 选用，
    /// 且要求宿主真的能做 mount namespace —— 做不到时闸门 `Unavailable`，不 spawn。
    pub const fn strict_with_readonly_root() -> Self {
        let mut p = Self::strict();
        p.readonly_root = true;
        p
    }

    pub const fn is_none(&self) -> bool {
        !self.deny_network
            && !self.deny_fs_write
            && !self.no_new_privs
            && !self.resource_limits
            && !self.drop_privileges
            && !self.close_inherited_fds
            && !self.try_network_namespace
            && !self.readonly_root
            && !self.deny_fd_writes
    }
}

impl Default for IsolationPolicy {
    fn default() -> Self {
        Self::none()
    }
}

// ---------------------------------------------------------------- 能力探测

/// 从 `/proc/self/status` 解析出的字段。单独抽成纯函数，便于用合成文本单测。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatusSnapshot {
    pub no_new_privs: Option<bool>,
    pub seccomp_mode: Option<u32>,
    pub cap_eff: Option<u64>,
}

pub fn parse_status(text: &str) -> StatusSnapshot {
    let mut s = StatusSnapshot::default();
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let v = v.trim();
        match k.trim() {
            "NoNewPrivs" => {
                s.no_new_privs = match v {
                    "1" => Some(true),
                    "0" => Some(false),
                    _ => None,
                };
            }
            "Seccomp" => s.seccomp_mode = v.parse::<u32>().ok(),
            "CapEff" => s.cap_eff = u64::from_str_radix(v, 16).ok(),
            _ => {}
        }
    }
    s
}

/// 宿主能力探测结果。`linux` / `x86_64` 用编译期常量，其余用运行时值。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    pub linux: bool,
    pub x86_64: bool,
    pub no_new_privs_supported: bool,
    pub seccomp_filter_supported: bool,
    pub network_namespace_supported: bool,
    /// 0.5.0：能否 `unshare(CLONE_NEWNS)` + remount 根只读。与 netns 一样用
    /// `CAP_SYS_ADMIN` + `unshare(0)` 空操作探测；**真正的生效证据由 inspect_self 给**。
    pub mount_namespace_supported: bool,
    /// 能否 setuid/setgid 到更低权限：root、持 CAP_SETUID/GID，或当前已是目标 UID。
    pub can_drop_privileges: bool,
    /// `close_range` 系统调用是否存在（老内核 < 5.9 返回 ENOSYS）。
    pub close_range_supported: bool,
    pub seccomp_mode: u32,
    pub cap_eff: u64,
}

impl Probe {
    /// 单测用的全能力探针。
    pub fn full() -> Self {
        Self {
            linux: true,
            x86_64: true,
            no_new_privs_supported: true,
            seccomp_filter_supported: true,
            network_namespace_supported: true,
            mount_namespace_supported: true,
            can_drop_privileges: true,
            close_range_supported: true,
            seccomp_mode: 2,
            cap_eff: 1 << 21,
        }
    }
}

pub fn probe_host() -> Probe {
    linux_probe()
}

#[cfg(target_os = "linux")]
fn linux_probe() -> Probe {
    const CAP_SYS_ADMIN: u64 = 1 << 21;
    const CAP_SETGID: u64 = 1 << 6;
    const CAP_SETUID: u64 = 1 << 7;
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let snap = parse_status(&status);
    let nnp = unsafe { sys::prctl(sys::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } >= 0;
    let seccomp = unsafe { sys::prctl(sys::PR_GET_SECCOMP, 0, 0, 0, 0) } >= 0;
    let cap = snap.cap_eff.unwrap_or(0);
    // 光有 CAP_SYS_ADMIN 不够：容器自带的 seccomp 过滤器可能直接拦掉 unshare。
    // unshare(0) 是内核明确定义的空操作（flags 为空即直接返回 0），可安全用于探测。
    let unshare_callable = unsafe { sys::unshare(0) } == 0;
    // 不在父进程里真的 unshare(CLONE_NEWNS)：那会改变本进程的挂载命名空间。
    // 这里只判「能力 + syscall 可调用」，是否真的做成由 worker 内 mount ns inode 比对实测。
    let mount_ns_capable = cap & CAP_SYS_ADMIN != 0 && unshare_callable;
    let euid = unsafe { sys::geteuid() };
    let can_drop = euid == 0 || cap & (CAP_SETUID | CAP_SETGID) != 0 || euid == NOBODY_UID;
    // first(3) > last(2) 是内核定义的空操作：新内核返回 EINVAL，老内核返回 ENOSYS，
    // 两种情况都不会真的关掉任何 fd。
    let close_range_supported = unsafe {
        let rc = sys::syscall(sys::SYS_CLOSE_RANGE, 3, 2, sys::CLOSE_RANGE_CLOEXEC);
        rc == 0 || *sys::__errno_location() != sys::ENOSYS
    };
    Probe {
        linux: true,
        x86_64: cfg!(target_arch = "x86_64"),
        no_new_privs_supported: nnp,
        seccomp_filter_supported: seccomp,
        network_namespace_supported: cap & CAP_SYS_ADMIN != 0 && unshare_callable,
        mount_namespace_supported: mount_ns_capable,
        can_drop_privileges: can_drop,
        close_range_supported,
        seccomp_mode: snap.seccomp_mode.unwrap_or(0),
        cap_eff: cap,
    }
}

#[cfg(not(target_os = "linux"))]
fn linux_probe() -> Probe {
    Probe {
        linux: false,
        x86_64: cfg!(target_arch = "x86_64"),
        no_new_privs_supported: false,
        seccomp_filter_supported: false,
        network_namespace_supported: false,
        mount_namespace_supported: false,
        can_drop_privileges: false,
        close_range_supported: false,
        seccomp_mode: 0,
        cap_eff: 0,
    }
}

/// 本进程 net namespace 的 readlink 值（`net:[inode]`）。父进程与 worker 比对即可确认
/// `CLONE_NEWNET` 是否真的生效，而不是「调用了 unshare 就当成功」。
pub fn netns_id() -> String {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_link("/proc/self/ns/net")
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
    }
    #[cfg(not(target_os = "linux"))]
    {
        String::new()
    }
}

/// mount namespace 的 readlink 值。0.4.0 只做**报告**，不做 mount 变更 —— 有了它才能
/// 诚实地说「没做只读根文件系统」，而不是靠文档自称。
pub fn mount_ns_id() -> String {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_link("/proc/self/ns/mnt")
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
    }
    #[cfg(not(target_os = "linux"))]
    {
        String::new()
    }
}

// ---------------------------------------------------------------- 闸门

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateVerdict {
    /// 必需措施的**预检**全部可用，且可选增强也具备条件（不等于运行时实测通过）。
    Enforced,
    /// 必需措施齐备，可选增强（netns / close_range）缺失 —— 仍允许执行，但必须如实记录。
    Partial,
    /// 至少一项必需措施不可用 —— **绝不 spawn worker**。
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Measure {
    SeccompNetworkDeny,
    FilesystemWriteDeny,
    NoNewPrivs,
    ResourceLimits,
    DropPrivileges,
    CloseInheritedFds,
    NetworkNamespace,
    /// 0.5.0：独立 mount namespace + 根挂载 remount 成只读。
    ReadonlyRoot,
    /// 0.6.0：写家族按 fd 号判定（fd≤2 放行、fd≥3 拒绝）。
    WriteFdDeny,
}

impl Measure {
    pub fn label(self) -> &'static str {
        match self {
            Self::SeccompNetworkDeny => "seccomp_network_deny",
            Self::FilesystemWriteDeny => "filesystem_write_deny",
            Self::NoNewPrivs => "no_new_privs",
            Self::ResourceLimits => "resource_limits",
            Self::DropPrivileges => "drop_privileges",
            Self::CloseInheritedFds => "close_inherited_fds",
            Self::NetworkNamespace => "network_namespace",
            Self::ReadonlyRoot => "readonly_root",
            Self::WriteFdDeny => "write_fd_deny",
        }
    }
}

/// AC-11 的剩余差距（**默认基线**）。无论闸门结果如何都原样登记，避免出现
/// 「有闸门 = 沙箱已完成」的误读。
///
/// 0.4.0 删掉了 0.3.0 里的「未降级 UID」「已继承 fd 未收口」两条（都有 worker 内实测）。
/// 0.5.0 把第 1 条改成「默认未启用」：只读根成了**可选**能力，只有显式 `--readonly-root`
/// 且 worker 内双证据验证通过时，才由 [`active_gaps`] 在本次执行里消掉它。
/// 0.6.0 的 `--harden-writes` 进一步收口高 fd 写入，但**默认同样关闭**，因此常量
/// 仍是 4 条、消除条件不变；它是「完整 FS 隔离」的额外强化，不是删差距的捷径。
/// 其余三条一条都不许因为闸门通过而消失。
pub const KNOWN_GAPS: &[&str] = &[
    "默认基线未启用 mount namespace / 只读根文件系统（seccomp 写拦截只挡新建写打开；已打开的可写 fd、write 本身与旁路不等价于只读 FS；0.6.0 的 --harden-writes 可按 fd 收口但默认关闭）—— 仅 --readonly-root 且有实测证据时本条消除",
    "Windows AppContainer / Job Object 未实现",
    "外层 VM / gVisor 级隔离未接入",
    "真实样本集 WP2.3 仍被闸门挡住，本模块不授权放行",
];

/// 本次执行**实测之后**仍然存在的差距。删差距的唯一依据是证据：
/// 策略确实要求只读根，且 [`IsolationStatus::root_readonly`] 由 mountinfo 根选项 +
/// `access(W_OK)==EROFS` 双证据判定为真。0.6.0 的 write-fd 收口不改变常量与消除
/// 条件（它默认关闭、且不是只读根证据），只把「已打开可写 fd」这条旁路单独堵上。
/// 其余三条永远保留。
pub fn active_gaps(status: &IsolationStatus, policy: &IsolationPolicy) -> Vec<&'static str> {
    let root_gap_resolved = policy.readonly_root && status.root_readonly;
    KNOWN_GAPS
        .iter()
        .copied()
        .filter(|g| !(root_gap_resolved && g.contains("只读根")))
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolationPlan {
    pub verdict: GateVerdict,
    /// 预检认为可强制执行的必需措施。
    pub enforceable: Vec<Measure>,
    /// 必需但当前宿主做不到，附带原因。
    pub unavailable: Vec<(Measure, String)>,
    /// 可选增强是否命中（仅影响 `Enforced` / `Partial`）。
    pub optional_netns: bool,
    pub optional_close_range: bool,
}

impl IsolationPlan {
    /// 只有 `Unavailable` 会拦住执行；`Partial` 允许执行但必须在结果里如实标注。
    pub fn allows_execution(&self) -> bool {
        self.verdict != GateVerdict::Unavailable
    }

    pub fn blocking_reasons(&self) -> String {
        self.unavailable
            .iter()
            .map(|(m, why)| format!("{}={why}", m.label()))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// 纯函数：给定宿主能力与策略，算出闸门结论。不读 `/proc`，便于确定性单测。
pub fn evaluate(probe: &Probe, policy: &IsolationPolicy) -> IsolationPlan {
    let mut enforceable = Vec::new();
    let mut unavailable = Vec::new();

    if policy.is_none() {
        return IsolationPlan {
            verdict: GateVerdict::Enforced,
            enforceable,
            unavailable,
            optional_netns: false,
            optional_close_range: false,
        };
    }

    let seccomp_ok = probe.linux
        && probe.x86_64
        && probe.seccomp_filter_supported
        && probe.no_new_privs_supported;
    let seccomp_why = || {
        format!(
            "需要 linux+x86_64+seccomp_filter+no_new_privs（实际 linux={} x86_64={} seccomp={} nnp={}）",
            probe.linux, probe.x86_64, probe.seccomp_filter_supported, probe.no_new_privs_supported
        )
    };

    if policy.deny_network {
        if seccomp_ok {
            enforceable.push(Measure::SeccompNetworkDeny);
        } else {
            unavailable.push((Measure::SeccompNetworkDeny, seccomp_why()));
        }
    }
    if policy.deny_fs_write {
        if seccomp_ok {
            enforceable.push(Measure::FilesystemWriteDeny);
        } else {
            unavailable.push((Measure::FilesystemWriteDeny, seccomp_why()));
        }
    }
    if policy.deny_fd_writes {
        if seccomp_ok {
            enforceable.push(Measure::WriteFdDeny);
        } else {
            unavailable.push((Measure::WriteFdDeny, seccomp_why()));
        }
    }
    if policy.no_new_privs {
        if probe.no_new_privs_supported {
            enforceable.push(Measure::NoNewPrivs);
        } else {
            unavailable.push((Measure::NoNewPrivs, "PR_GET_NO_NEW_PRIVS 不可用".into()));
        }
    }
    if policy.resource_limits {
        if probe.linux {
            enforceable.push(Measure::ResourceLimits);
        } else {
            unavailable.push((Measure::ResourceLimits, "setrlimit 仅在 Linux 实现".into()));
        }
    }
    if policy.drop_privileges {
        if probe.can_drop_privileges {
            enforceable.push(Measure::DropPrivileges);
        } else {
            unavailable.push((
                Measure::DropPrivileges,
                "无 CAP_SETUID/CAP_SETGID 且当前非 root，setuid 会失败".into(),
            ));
        }
    }
    if policy.close_inherited_fds {
        enforceable.push(Measure::CloseInheritedFds);
    }
    // 0.5.0：只读根一旦被显式要求就是**必需措施**。宿主做不到时闸门 Unavailable，
    // 绝不降级成「跑了再说」—— 这是「没有 OS 级隔离就不碰样本」的直接体现。
    if policy.readonly_root {
        if probe.mount_namespace_supported && probe.linux {
            enforceable.push(Measure::ReadonlyRoot);
        } else {
            unavailable.push((
                Measure::ReadonlyRoot,
                "需要 CAP_SYS_ADMIN 且 unshare 可用（容器 seccomp 常拦）；无法建立独立 mount ns"
                    .into(),
            ));
        }
    }

    let optional_netns = policy.try_network_namespace && probe.network_namespace_supported;
    let optional_close_range = policy.close_inherited_fds && probe.close_range_supported;
    let verdict = if !unavailable.is_empty() {
        GateVerdict::Unavailable
    } else if (policy.try_network_namespace && !optional_netns)
        || (policy.close_inherited_fds && !optional_close_range)
    {
        GateVerdict::Partial
    } else {
        GateVerdict::Enforced
    };

    IsolationPlan {
        verdict,
        enforceable,
        unavailable,
        optional_netns,
        optional_close_range,
    }
}

// ---------------------------------------------------------------- 应用（fork 之后，零分配）

pub const APPLIED_NO_NEW_PRIVS: u32 = 1 << 0;
pub const APPLIED_RLIMIT: u32 = 1 << 1;
pub const APPLIED_SECCOMP: u32 = 1 << 2;
pub const APPLIED_NETNS: u32 = 1 << 3;
pub const APPLIED_SECCOMP_WRITE: u32 = 1 << 4;
pub const APPLIED_FD_CLOEXEC: u32 = 1 << 5;
pub const APPLIED_DROP_PRIVS: u32 = 1 << 6;
pub const APPLIED_READONLY_ROOT: u32 = 1 << 7;
pub const APPLIED_FD_WRITE_DENY: u32 = 1 << 8;

/// 在 `pre_exec` 里调用。**只允许 libc 调用与整数运算**，不得分配内存、不得 panic。
/// 返回已生效措施的位掩码；调用方不应假设「尝试过 = 成功」，验证由 `inspect_self` 完成。
pub fn apply_in_child(policy: &IsolationPolicy) -> u32 {
    #[cfg(target_os = "linux")]
    {
        linux_apply(policy)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = policy;
        0
    }
}

#[cfg(target_os = "linux")]
fn linux_apply(policy: &IsolationPolicy) -> u32 {
    let mut applied = 0u32;

    // 1) 可选：独立网络命名空间。失败静默忽略，由验证探针报告。
    if policy.try_network_namespace && unsafe { sys::unshare(sys::CLONE_NEWNET) } == 0 {
        applied |= APPLIED_NETNS;
    }

    // 1b) 0.5.0 可选：独立 mount namespace + 根挂载只读。
    //     顺序有三个硬约束：① 必须在 seccomp 之前（FS_DENY 含 mount(165)）；
    //     ② 必须在降权之前（需要 CAP_SYS_ADMIN）；③ 必须先 MS_REC|MS_PRIVATE，
    //     否则 remount ro 会沿 shared 传播回父进程的挂载命名空间，等于改了宿主。
    //     整段只读静态 C 字符串 + libc 调用，零分配。
    if policy.readonly_root {
        const ROOT: &[u8] = b"/\0";
        let root = ROOT.as_ptr() as *const i8;
        let none = std::ptr::null::<i8>();
        if unsafe { sys::unshare(sys::CLONE_NEWNS) } == 0 {
            let private_ok =
                unsafe { sys::mount(none, root, none, sys::MS_REC | sys::MS_PRIVATE, none) } == 0;
            // 关键短路：MS_REC|MS_PRIVATE 失败时**绝不能**继续 remount ro ——
            // 挂载仍可能是 shared，只读属性会沿 propagation 反噬宿主挂载命名空间。
            // 宁可本次验证不通过（fail-closed），也不许把父进程所在 ns 改成只读。
            let ro_ok = private_ok
                && unsafe {
                    sys::mount(
                        none,
                        root,
                        none,
                        sys::MS_REMOUNT | sys::MS_BIND | sys::MS_RDONLY | sys::MS_SILENT,
                        none,
                    )
                } == 0;
            if private_ok && ro_ok {
                applied |= APPLIED_READONLY_ROOT;
            }
        }
    }

    // 2) 资源上限。任何一项失败都不算整体生效，避免「只限了 CPU 就报全绿」。
    if policy.resource_limits {
        let lim = |cur: u64| sys::Rlimit {
            rlim_cur: cur,
            rlim_max: cur,
        };
        let specs = [
            (sys::RLIMIT_AS, policy.max_address_space_bytes),
            (sys::RLIMIT_CPU, policy.max_cpu_seconds),
            (sys::RLIMIT_FSIZE, policy.max_file_bytes),
            (sys::RLIMIT_NOFILE, policy.max_open_files),
            (sys::RLIMIT_CORE, 0),
        ];
        let mut ok = true;
        for (res, cur) in specs {
            let r = lim(cur);
            if unsafe { sys::setrlimit(res, &r) } != 0 {
                ok = false;
            }
        }
        if ok {
            applied |= APPLIED_RLIMIT;
        }
    }

    // 3) 禁提权。必须在 seccomp 之前：非特权进程只有置了 NNP 才能装过滤器。
    if policy.no_new_privs && unsafe { sys::prctl(sys::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == 0 {
        applied |= APPLIED_NO_NEW_PRIVS;
    }

    // 4) seccomp 过滤器。NNP 未生效时不装（装了也会 EPERM），留待探针判定为失败。
    //    按 (deny_network, deny_fs_write, deny_fd_writes) 组合挑静态数组；三种新组合
    //    用 build() 在栈上生成（const fn 可在运行时调用，仍是零堆分配，pre_exec 安全）。
    #[cfg(target_arch = "x86_64")]
    if (policy.deny_network || policy.deny_fs_write || policy.deny_fd_writes)
        && applied & APPLIED_NO_NEW_PRIVS != 0
    {
        let stack_filter;
        let filter: &[bpf::SockFilter; bpf::LEN] = match (
            policy.deny_network,
            policy.deny_fs_write,
            policy.deny_fd_writes,
        ) {
            (true, true, true) => &bpf::HARDENED,
            (true, true, false) => &bpf::FULL,
            (true, false, true) => {
                stack_filter = bpf::build(true, false, true);
                &stack_filter
            }
            (true, false, false) => &bpf::NETWORK_ONLY,
            (false, true, true) => {
                stack_filter = bpf::build(false, true, true);
                &stack_filter
            }
            (false, true, false) => &bpf::FS_ONLY,
            (false, false, true) => {
                stack_filter = bpf::build(false, false, true);
                &stack_filter
            }
            (false, false, false) => &bpf::NETWORK_ONLY, // 外层条件已排除，永不到达
        };
        let prog = sys::SockFprog {
            len: bpf::LEN as u16,
            filter: filter.as_ptr(),
        };
        let rc = unsafe {
            sys::prctl(
                sys::PR_SET_SECCOMP,
                sys::SECCOMP_MODE_FILTER,
                &prog as *const sys::SockFprog as u64,
                0,
                0,
            )
        };
        if rc == 0 {
            applied |= APPLIED_SECCOMP;
            if policy.deny_fs_write {
                applied |= APPLIED_SECCOMP_WRITE;
            }
            if policy.deny_fd_writes {
                applied |= APPLIED_FD_WRITE_DENY;
            }
        }
    }

    // 5) 收口继承 fd。用 CLOSE_RANGE_CLOEXEC 而非立即 close：exec 时统一关闭，
    //    pre_exec 之后标准库用于报告 exec 失败的 CLOEXEC 管道仍在（它本来就带该标志）。
    if policy.close_inherited_fds
        && unsafe {
            sys::syscall(
                sys::SYS_CLOSE_RANGE,
                3,
                u32::MAX as i64,
                sys::CLOSE_RANGE_CLOEXEC,
            )
        } == 0
    {
        applied |= APPLIED_FD_CLOEXEC;
    }

    // 6) 降权必须最后：一旦 setuid 失去 CAP_SYS_ADMIN，前面的 unshare / mount 都做不了。
    //    先 setgid 再 setuid，顺序反了就没有 CAP_SETGID 了。
    if policy.drop_privileges {
        let g = unsafe { sys::setgid(policy.unprivileged_gid) } == 0;
        let u = unsafe { sys::setuid(policy.unprivileged_uid) } == 0;
        if g && u {
            applied |= APPLIED_DROP_PRIVS;
        }
    }

    applied
}

// ---------------------------------------------------------------- 进程自检（worker 内，可分配）

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolationStatus {
    pub platform: String,
    pub arch: String,
    pub no_new_privs: bool,
    pub seccomp_mode: u32,
    /// `socket(AF_INET, SOCK_STREAM, 0)` 的 errno；0 = 创建成功（网络未被拦），
    /// 1/13 = EPERM/EACCES（被 seccomp 拦下），-1 = 平台不支持、无法判定。
    pub network_socket_errno: i32,
    pub network_blocked: bool,
    pub netns: String,
    /// mount namespace：0.4.0 只报告、不变更，用来坐实「没做只读根」这条差距。
    pub mount_ns: String,
    pub rlimit_as: u64,
    pub rlimit_cpu: u64,
    pub rlimit_core: u64,
    pub uid: u32,
    pub gid: u32,
    /// 尝试 `open("/tmp/.panopt-fs-write-probe", O_CREAT|O_WRONLY|O_TRUNC)` 的 errno。
    /// 0 = 文件真的被创建了（写未被拦），1 = EPERM（被 seccomp 拦下）。
    pub fs_write_errno: i32,
    /// 只认 EPERM：EACCES 也可能来自目录权限而不是 seccomp，认了就是假成功。
    pub fs_write_blocked: bool,
    /// `/proc/self/fd` 条目数；读不到用 `u64::MAX` 表示「无法判定」，验证时按失败处理。
    pub open_fds: u64,
    /// 0.5.0：`access("/tmp", W_OK)` 的 errno。0 = 可写，30 = EROFS（只读挂载），
    /// -1 = 非 Linux / 无法判定。**EACCES(13) 只说明目录权限，不算只读根证据**。
    pub root_write_errno: i32,
    /// 只读根的双证据结论：`/proc/self/mountinfo` 根挂载选项含 `ro`，
    /// **且** `access(W_OK)` 真的返回 EROFS。少一条都不许自称做了只读根。
    pub root_readonly: bool,
    /// 0.6.0：一次真实的高 fd 写探针 errno。`pipe()` 出 fd≥3 的写端再 `write`；
    /// 1 = EPERM（按 fd 拦截已生效），0 = 写成功（未启用或未生效），-1 = 平台不支持。
    pub fd_write_errno: i32,
    /// 只认 EPERM：`EBADF` 等其它失败不能当成「拦住了」。
    pub fd_write_blocked: bool,
}

/// 在**当前进程里实测**隔离状态。这是「验证」而非「预检」：会真的调用一次 socket、
/// 真的尝试创建一个文件、真的读 `/proc/self/fd`。
pub fn inspect_self() -> IsolationStatus {
    let snap = {
        #[cfg(target_os = "linux")]
        {
            parse_status(&std::fs::read_to_string("/proc/self/status").unwrap_or_default())
        }
        #[cfg(not(target_os = "linux"))]
        {
            StatusSnapshot::default()
        }
    };

    #[cfg(target_os = "linux")]
    let (errno, r_as, r_cpu, r_core, uid, gid, fs_errno, fds, root_errno, root_ro, fd_w_errno) = {
        let errno = unsafe {
            let fd = sys::socket(sys::AF_INET, sys::SOCK_STREAM, 0);
            if fd >= 0 {
                sys::close(fd);
                0
            } else {
                *sys::__errno_location()
            }
        };
        let get = |res: i32| -> u64 {
            let mut r = sys::Rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if unsafe { sys::getrlimit(res, &mut r) } == 0 {
                r.rlim_cur
            } else {
                0
            }
        };
        (
            errno,
            get(sys::RLIMIT_AS),
            get(sys::RLIMIT_CPU),
            get(sys::RLIMIT_CORE),
            unsafe { sys::getuid() },
            unsafe { sys::getgid() },
            fs_write_probe(),
            count_open_fds(),
            root_write_probe(),
            mountinfo_root_is_ro(),
            fd_write_probe(),
        )
    };
    #[cfg(target_os = "linux")]
    let root_readonly = root_ro && root_errno == sys::EROFS;
    #[cfg(not(target_os = "linux"))]
    let (errno, r_as, r_cpu, r_core, uid, gid, fs_errno, fds, root_errno, _root_ro, fd_w_errno) =
        (-1, 0, 0, 0, 0, 0, -1, 0, -1, false, -1);
    #[cfg(not(target_os = "linux"))]
    let root_readonly = false;

    IsolationStatus {
        platform: OS.to_string(),
        arch: ARCH.to_string(),
        no_new_privs: snap.no_new_privs.unwrap_or(false),
        seccomp_mode: snap.seccomp_mode.unwrap_or(0),
        network_socket_errno: errno,
        network_blocked: matches!(errno, 1 | 13),
        netns: netns_id(),
        mount_ns: mount_ns_id(),
        rlimit_as: r_as,
        rlimit_cpu: r_cpu,
        rlimit_core: r_core,
        uid,
        gid,
        fs_write_errno: fs_errno,
        fs_write_blocked: fs_errno == 1,
        open_fds: fds,
        root_write_errno: root_errno,
        root_readonly,
        fd_write_errno: fd_w_errno,
        fd_write_blocked: fd_w_errno == 1,
    }
}

/// 0.6.0：真的 `pipe()` 一对 fd，向写端（fd≥3）写 1 字节，无论成败都关闭两端。
///
/// 只认 EPERM(1)：`EBADF` 说明 fd 本身无效，`EACCES` 可能来自别的策略，
/// 都不能当成「按 fd 拦截已生效」。stdout/stderr（fd 1/2）不在探针范围内，
/// 它们必须保持可写，worker 报告输出靠它们。
#[cfg(target_os = "linux")]
fn fd_write_probe() -> i32 {
    let mut fds = [0i32; 2];
    if unsafe { sys::pipe(fds.as_mut_ptr()) } != 0 {
        return -1;
    }
    const BYTE: [u8; 1] = *b"x";
    let rc = unsafe { sys::write(fds[1], BYTE.as_ptr().cast(), 1) };
    let err = if rc >= 0 {
        0
    } else {
        unsafe { *sys::__errno_location() }
    };
    unsafe {
        sys::close(fds[0]);
        sys::close(fds[1]);
    }
    err
}

/// 真的尝试创建一个可写文件。成功就立刻 close + unlink，不留垃圾；
/// seccomp 已装时 `open` 直接返回 EPERM，走到不了 unlink。
#[cfg(target_os = "linux")]
fn fs_write_probe() -> i32 {
    // 栈上的 C 字符串，零依赖；路径固定，靠 O_TRUNC + 事后 unlink 保证并发下也不残留。
    const PATH: &[u8] = b"/tmp/.panopt-fs-write-probe\0";
    let fd = unsafe {
        sys::open(
            PATH.as_ptr() as *const i8,
            sys::O_CREAT | sys::O_WRONLY | sys::O_TRUNC,
            0o600u32,
        )
    };
    if fd >= 0 {
        unsafe {
            sys::close(fd);
            sys::unlink(PATH.as_ptr() as *const i8);
        }
        0
    } else {
        unsafe { *sys::__errno_location() }
    }
}

/// 0.5.0 只读根证据之一：真的问一次内核「`/tmp` 能不能写」。
///
/// 只读挂载上 `access(W_OK)` 直接返回 `EROFS(30)`；目录权限不足只会给 `EACCES(13)`。
/// 两者绝不能混认 —— 这正是 0.4.0 `fs_write_blocked` 只认 EPERM 的同一条原则。
#[cfg(target_os = "linux")]
fn root_write_probe() -> i32 {
    const TMP: &[u8] = b"/tmp\0";
    let rc = unsafe { sys::access(TMP.as_ptr() as *const i8, sys::W_OK) };
    if rc == 0 {
        0
    } else {
        unsafe { *sys::__errno_location() }
    }
}

/// 0.5.0 只读根证据之二：读 `/proc/self/mountinfo`，确认根挂载点选项里带 `ro`。
///
/// mountinfo 第 5 列是挂载点、第 6 列是挂载选项（proc_pid_mountinfo(5)）。只读打开 +
/// `read` 都不会被 seccomp 写拦截挡住，因此这条证据在 worker 内拿得到。
/// 只靠 `access` 不够（可能来自权限），只靠 mountinfo 也不够（可能只是标志），两条都要。
#[cfg(target_os = "linux")]
fn mountinfo_root_is_ro() -> bool {
    let Ok(text) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 6 && parts[4] == "/" {
            return parts[5].split(',').any(|opt| opt == "ro");
        }
    }
    false
}

/// exec 之后剩余的 fd 条目数。读不到就返回 `u64::MAX`（fail-closed）。
#[cfg(target_os = "linux")]
fn count_open_fds() -> u64 {
    std::fs::read_dir("/proc/self/fd")
        .map(|it| it.count() as u64)
        .unwrap_or(u64::MAX)
}

impl IsolationStatus {
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\"platform\":\"{}\",\"arch\":\"{}\",\"no_new_privs\":{},\"seccomp_mode\":{},",
                "\"network_socket_errno\":{},\"network_blocked\":{},\"netns\":\"{}\",",
                "\"mount_ns\":\"{}\",\"rlimit_as\":{},\"rlimit_cpu\":{},\"rlimit_core\":{},",
                "\"uid\":{},\"gid\":{},\"fs_write_errno\":{},\"fs_write_blocked\":{},",
                "\"open_fds\":{},\"root_write_errno\":{},\"root_readonly\":{},",
                "\"fd_write_errno\":{},\"fd_write_blocked\":{}}}"
            ),
            esc(&self.platform),
            esc(&self.arch),
            self.no_new_privs,
            self.seccomp_mode,
            self.network_socket_errno,
            self.network_blocked,
            esc(&self.netns),
            esc(&self.mount_ns),
            self.rlimit_as,
            self.rlimit_cpu,
            self.rlimit_core,
            self.uid,
            self.gid,
            self.fs_write_errno,
            self.fs_write_blocked,
            self.open_fds,
            self.root_write_errno,
            self.root_readonly,
            self.fd_write_errno,
            self.fd_write_blocked,
        )
    }
}

impl IsolationStatus {
    /// 解析 PANOPT 自己产出的自检 JSON（不引入 serde）。缺 `platform` 视为无效。
    pub fn from_json(s: &str) -> Option<Self> {
        let platform = jstr(s, "platform")?;
        Some(Self {
            platform,
            arch: jstr(s, "arch").unwrap_or_default(),
            no_new_privs: s.contains("\"no_new_privs\":true"),
            seccomp_mode: jnum(s, "seccomp_mode").max(0) as u32,
            network_socket_errno: jnum(s, "network_socket_errno") as i32,
            network_blocked: s.contains("\"network_blocked\":true"),
            netns: jstr(s, "netns").unwrap_or_default(),
            mount_ns: jstr(s, "mount_ns").unwrap_or_default(),
            rlimit_as: jnum(s, "rlimit_as").max(0) as u64,
            rlimit_cpu: jnum(s, "rlimit_cpu").max(0) as u64,
            rlimit_core: jnum(s, "rlimit_core").max(0) as u64,
            uid: jnum(s, "uid").max(0) as u32,
            gid: jnum(s, "gid").max(0) as u32,
            fs_write_errno: jnum(s, "fs_write_errno") as i32,
            fs_write_blocked: s.contains("\"fs_write_blocked\":true"),
            open_fds: ju64(s, "open_fds"),
            root_write_errno: jnum(s, "root_write_errno") as i32,
            root_readonly: s.contains("\"root_readonly\":true"),
            fd_write_errno: jnum(s, "fd_write_errno") as i32,
            fd_write_blocked: s.contains("\"fd_write_blocked\":true"),
        })
    }

    /// strict 模式的全部实测条件。任何一项不达标都不许 spawn 扫描 worker。
    ///
    /// 0.4.0 的七项条件原样保留（默认 `strict()` 零漂移）；0.5.0 只在策略**显式**
    /// 要求只读根时才追加第八项；0.6.0 只在显式要求写家族 fd 收口时追加第九项。
    /// 这样 CI 环境差异不会污染默认门禁，而 `--readonly-root` / `--harden-writes`
    /// 一旦启用就是 fail-closed。
    pub fn satisfies_strict(&self, policy: &IsolationPolicy) -> bool {
        self.network_blocked
            && self.no_new_privs
            && self.rlimit_core == 0
            && self.fs_write_blocked
            && self.uid == policy.unprivileged_uid
            && self.gid == policy.unprivileged_gid
            && self.open_fds <= MAX_STDIO_FDS
            && (!policy.readonly_root || self.root_readonly)
            && (!policy.deny_fd_writes || self.fd_write_blocked)
    }
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            _ => out.push(c),
        }
    }
    out
}

fn jstr(s: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let i = s.find(&pat)? + pat.len();
    let mut out = String::new();
    let mut it = s[i..].chars();
    while let Some(c) = it.next() {
        match c {
            '"' => return Some(out),
            '\\' => out.push(it.next().unwrap_or('\\')),
            _ => out.push(c),
        }
    }
    None
}

fn jnum(s: &str, key: &str) -> i64 {
    let pat = format!("\"{key}\":");
    let Some(i) = s.find(&pat).map(|p| p + pat.len()) else {
        return 0;
    };
    s[i..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect::<String>()
        .parse()
        .unwrap_or(0)
}

/// 无符号解析：`open_fds` 可能写入 `u64::MAX`，`jnum` 的 i64 会溢出成负数。
fn ju64(s: &str, key: &str) -> u64 {
    let pat = format!("\"{key}\":");
    let Some(i) = s.find(&pat).map(|p| p + pat.len()) else {
        return 0;
    };
    s[i..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .unwrap_or(0)
}

// ---------------------------------------------------------------- Linux FFI（零外部 crate）

// 不同平台实际用到的常量/类型集合不同（BPF 仅 x86_64），统一允许未使用项，
// 避免在 aarch64-linux 上被 -D warnings 拦下。
#[cfg(target_os = "linux")]
#[allow(dead_code)]
mod sys {
    pub const PR_GET_SECCOMP: i32 = 21;
    pub const PR_SET_SECCOMP: i32 = 22;
    pub const PR_SET_NO_NEW_PRIVS: i32 = 38;
    pub const PR_GET_NO_NEW_PRIVS: i32 = 39;
    pub const SECCOMP_MODE_FILTER: u64 = 2;

    pub const RLIMIT_CPU: i32 = 0;
    pub const RLIMIT_FSIZE: i32 = 1;
    pub const RLIMIT_CORE: i32 = 4;
    pub const RLIMIT_NOFILE: i32 = 7;
    pub const RLIMIT_AS: i32 = 9;

    // 注意：0x0004_0000 是 CLONE_SYSVSEM；CLONE_NEWNET 是 0x4000_0000。
    pub const CLONE_NEWNET: i32 = 0x4000_0000;
    pub const AF_INET: i32 = 2;
    pub const AF_UNIX: i32 = 1;
    pub const SOCK_STREAM: i32 = 1;
    pub const EPERM: u32 = 1;
    pub const ENOSYS: i32 = 38;

    // 0.4.0 新增，全部核对自 asm/unistd_64.h / linux/close_range.h / asm-generic/fcntl.h
    pub const SYS_CLOSE_RANGE: i64 = 436;
    pub const CLOSE_RANGE_CLOEXEC: i64 = 1 << 2;
    pub const O_WRONLY: i32 = 0o0000001;
    pub const O_CREAT: i32 = 0o0000100;
    pub const O_TRUNC: i32 = 0o0001000;

    // 0.5.0 新增，核对自 linux/sched.h / linux/mount.h / asm-generic/errno-base.h /
    // unistd.h。写错 CLONE_NEWNS 或 MS_* 会「调用成功但措施没生效」，故由单测钉死。
    pub const CLONE_NEWNS: i32 = 0x0002_0000;
    pub const MS_RDONLY: u64 = 1;
    pub const MS_REMOUNT: u64 = 32;
    pub const MS_BIND: u64 = 4096;
    pub const MS_REC: u64 = 16384;
    pub const MS_PRIVATE: u64 = 1 << 18;
    pub const MS_SILENT: u64 = 32768;
    pub const EROFS: i32 = 30;
    pub const W_OK: i32 = 2;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Rlimit {
        pub rlim_cur: u64,
        pub rlim_max: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct SockFilter {
        pub code: u16,
        pub jt: u8,
        pub jf: u8,
        pub k: u32,
    }

    #[repr(C)]
    pub struct SockFprog {
        pub len: u16,
        pub filter: *const SockFilter,
    }

    extern "C" {
        pub fn prctl(option: i32, a2: u64, a3: u64, a4: u64, a5: u64) -> i32;
        pub fn setrlimit(resource: i32, rlim: *const Rlimit) -> i32;
        pub fn getrlimit(resource: i32, rlim: *mut Rlimit) -> i32;
        pub fn unshare(flags: i32) -> i32;
        pub fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        pub fn pipe(fds: *mut i32) -> i32;
        pub fn write(fd: i32, buf: *const std::ffi::c_void, count: usize) -> isize;
        pub fn close(fd: i32) -> i32;
        pub fn geteuid() -> u32;
        pub fn getuid() -> u32;
        pub fn getgid() -> u32;
        pub fn setuid(uid: u32) -> i32;
        pub fn setgid(gid: u32) -> i32;
        // glibc 的 syscall 是 variadic；x86-64 上固定三参数调用与之 ABI 兼容。
        pub fn syscall(num: i64, a1: i64, a2: i64, a3: i64) -> i64;
        // 第三个参数按 glibc 原型是 variadic 的 mode_t。
        pub fn open(path: *const i8, flags: i32, ...) -> i32;
        pub fn unlink(path: *const i8) -> i32;
        pub fn mount(
            source: *const i8,
            target: *const i8,
            fstype: *const i8,
            flags: u64,
            data: *const i8,
        ) -> i32;
        pub fn access(path: *const i8, mode: i32) -> i32;
        pub fn __errno_location() -> *mut i32;
    }
}

// ---------------------------------------------------------------- classic BPF 过滤器

/// 编译期构造过滤器。`pre_exec` 在 fork 后的子进程里只能读静态数组，不做任何分配。
///
/// 四套静态数组共用同一布局，靠 `build(deny_network, deny_writes, deny_fd_writes)`
/// 把**不启用**的跳转置 0（BPF 的 `jt=jf=0` 等于 NOP，直接落到下一条），因此
/// `NETWORK_ONLY` 与 0.3.0、`FULL` 与 0.4.0 的**行为**严格一致；0.6.0 的
/// `HARDENED` 才启用第三段「写家族按 fd 号判定」。代价是四套数组的静态布局
/// 都比 0.4.0 多 `W = WRITE_FD_LEN` 条 NOP，并把后续跳转目标整体后移 `W`。
///
/// 关键控制流：write-fd 的 JEQ 段必须位于默认 `RET ALLOW` **之前**，否则
/// `write` 会在默认 ALLOW 处提前返回，第三段永远不会被执行。这是 0.6.0
/// 初次接入时实际踩到的错误，下面单测专门钉死顺序。
///
/// 索引布局（`D = DENY.len()`，`W = WRITE_FD_DENY.len()`，总长 `20 + D + W`）：
/// ```text
/// 0        LD  arch
/// 1        JEQ AUDIT_ARCH_X86_64 -> 2 / DENY
/// 2        LD  nr
/// 3        JEQ __NR_socket       -> SOCKET_ARGS (7+D+W)
/// 4        JEQ __NR_open         -> OPEN_ARGS   (10+D+W)
/// 5        JEQ __NR_openat       -> OPENAT_ARGS (13+D+W)
/// 6..5+D   JEQ DENY[i]           -> DENY
/// 6+D..5+D+W   JEQ WRITE_FD_DENY[i] -> WRITE_FD_ARGS (16+D+W) / NOP
/// 6+D+W    RET ALLOW                         （默认放行，必须在第三段 JEQ 之后）
/// 7+D+W    LD  args[0]（socket domain）
/// 8+D+W    JEQ AF_UNIX -> 9+D+W / DENY
/// 9+D+W    RET ALLOW
/// 10+D+W   LD  args[1]（open flags）
/// 11+D+W   JSET WRITE_MASK -> DENY / 12+D+W
/// 12+D+W   RET ALLOW
/// 13+D+W   LD  args[2]（openat flags）
/// 14+D+W   JSET WRITE_MASK -> DENY / 15+D+W
/// 15+D+W   RET ALLOW
/// 16+D+W   LD  args[0]（fd 号）                （WRITE_FD_ARGS）
/// 17+D+W   JGT_K 2 -> DENY / ALLOW             （fd>2 拒绝，fd<=2 放行）
/// 18+D+W   RET ALLOW
/// 19+D+W   RET ERRNO|EPERM                    （DENY，最后一条）
/// ```
/// 所有跳转只向前，且偏移 < 255，可塞进 `SockFilter.jt/jf` 的 u8。
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod bpf {
    // 必须与 SockFprog.filter 的元素类型完全一致，否则 prctl 拿到的是另一种布局。
    pub use super::sys::SockFilter;

    const LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
    const JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
    const JSET_K: u16 = 0x45; // BPF_JMP | BPF_JSET | BPF_K
    const JGT_K: u16 = 0x25; // BPF_JMP | BPF_JGT | BPF_K
    const RET_K: u16 = 0x06; // BPF_RET | BPF_K
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const OFF_NR: u32 = 0;
    const OFF_ARCH: u32 = 4;
    const OFF_ARG0: u32 = 16;
    const OFF_ARG1: u32 = 24;
    const OFF_ARG2: u32 = 32;
    const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
    const SYS_SOCKET: u32 = 41;
    const SYS_OPEN: u32 = 2;
    const SYS_OPENAT: u32 = 257;
    /// O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND|__O_TMPFILE
    const WRITE_MASK: u32 = 0x0040_0643;

    /// x86-64 网络 syscall。0.4.0 补上 `socketpair(53)`：AF_UNIX 的 socket() 虽放行，
    /// 但 socketpair 直接给出一对已连接 fd，不补就会留下一条 IPC 旁路。
    pub const NETWORK: [u32; 12] = [42, 43, 44, 45, 46, 47, 49, 50, 53, 288, 299, 307];

    /// 写类 / 宿主级 syscall。**不含** `write(1)` / `writev(20)` / `execve(59)` /
    /// `clone(56)` / `getdents64(217)` / `readlink(89)` —— 这些是 Rust 运行时与探针
    /// 正常工作所必需的；写家族改由第三段按 fd 号判定（`WRITE_FD_DENY`）。
    /// 因此这是「新建写打开 + 元数据修改」拦截，不是只读文件系统。
    pub const FS_DENY: [u32; 40] = [
        85, 87, 263, 82, 264, 316, 83, 258, 84, 88, 266, 86, 265, 90, 91, 268, 92, 93, 94, 260, 76,
        77, 285, 165, 166, 155, 161, 308, 272, 101, 311, 319, 323, 321, 317, 175, 176, 169, 246,
        103,
    ];

    /// 0.6.0：按 fd 号判定的写家族。fd≤2 放行（stdout/stderr 要输出报告），
    /// fd≥3 一律 EPERM —— 收口「已打开的可写 fd / write 本身」这条旁路。
    /// 不含 `sendto(49)` / `sendmsg(46)`（已在 NETWORK 里按网络拦截）。
    pub const WRITE_FD_DENY: [u32; 7] = [
        1,   // write
        18,  // pwrite64
        20,  // writev
        40,  // sendfile（out_fd = args[0]）
        327, // writev2
        328, // pwritev
        329, // pwritev2
    ];

    pub const DENY_LEN: usize = NETWORK.len() + FS_DENY.len();
    pub const NETWORK_COUNT: usize = NETWORK.len();
    pub const WRITE_FD_LEN: usize = WRITE_FD_DENY.len();
    pub const LEN: usize = 20 + DENY_LEN + WRITE_FD_LEN;
    const RET_DENY: usize = 19 + DENY_LEN + WRITE_FD_LEN;
    const SOCKET_ARGS: usize = 7 + DENY_LEN + WRITE_FD_LEN;
    const OPEN_ARGS: usize = 10 + DENY_LEN + WRITE_FD_LEN;
    const OPENAT_ARGS: usize = 13 + DENY_LEN + WRITE_FD_LEN;
    const WRITE_FD_ARGS: usize = 16 + DENY_LEN + WRITE_FD_LEN;

    pub const DENY: [u32; DENY_LEN] = {
        let mut a = [0u32; DENY_LEN];
        let mut i = 0;
        while i < NETWORK.len() {
            a[i] = NETWORK[i];
            i += 1;
        }
        let mut j = 0;
        while j < FS_DENY.len() {
            a[NETWORK.len() + j] = FS_DENY[j];
            j += 1;
        }
        a
    };

    const fn jmp(cond: bool, from: usize, to: usize) -> u8 {
        if cond {
            (to - from - 1) as u8
        } else {
            0
        }
    }

    pub const fn build(
        deny_network: bool,
        deny_writes: bool,
        deny_fd_writes: bool,
    ) -> [SockFilter; LEN] {
        let mut out = [SockFilter {
            code: 0,
            jt: 0,
            jf: 0,
            k: 0,
        }; LEN];
        out[0] = SockFilter {
            code: LD_W_ABS,
            jt: 0,
            jf: 0,
            k: OFF_ARCH,
        };
        out[1] = SockFilter {
            code: JEQ_K,
            jt: 0,
            jf: jmp(true, 1, RET_DENY),
            k: AUDIT_ARCH_X86_64,
        };
        out[2] = SockFilter {
            code: LD_W_ABS,
            jt: 0,
            jf: 0,
            k: OFF_NR,
        };
        out[3] = SockFilter {
            code: JEQ_K,
            jt: jmp(deny_network, 3, SOCKET_ARGS),
            jf: 0,
            k: SYS_SOCKET,
        };
        out[4] = SockFilter {
            code: JEQ_K,
            jt: jmp(deny_writes, 4, OPEN_ARGS),
            jf: 0,
            k: SYS_OPEN,
        };
        out[5] = SockFilter {
            code: JEQ_K,
            jt: jmp(deny_writes, 5, OPENAT_ARGS),
            jf: 0,
            k: SYS_OPENAT,
        };
        let mut i = 0;
        while i < DENY_LEN {
            let enabled = if i < NETWORK_COUNT {
                deny_network
            } else {
                deny_writes
            };
            out[6 + i] = SockFilter {
                code: JEQ_K,
                jt: jmp(enabled, 6 + i, RET_DENY),
                jf: 0,
                k: DENY[i],
            };
            i += 1;
        }
        // 0.6.0 第三段：写家族按 fd 号判定。这里必须先于默认 RET ALLOW，
        // 否则 write 会在 6+D+W 处直接放行，第三段永远不可达。
        // 未启用时 JEQ 的 jt=0（NOP），执行流跨过 W 条 NOP 后落到默认 ALLOW，
        // 与 0.3.0/0.4.0 的行为严格一致。
        let mut j = 0;
        while j < WRITE_FD_LEN {
            out[6 + DENY_LEN + j] = SockFilter {
                code: JEQ_K,
                jt: jmp(deny_fd_writes, 6 + DENY_LEN + j, WRITE_FD_ARGS),
                jf: 0,
                k: WRITE_FD_DENY[j],
            };
            j += 1;
        }
        out[6 + DENY_LEN + WRITE_FD_LEN] = SockFilter {
            code: RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        };
        out[7 + DENY_LEN + WRITE_FD_LEN] = SockFilter {
            code: LD_W_ABS,
            jt: 0,
            jf: 0,
            k: OFF_ARG0,
        };
        out[8 + DENY_LEN + WRITE_FD_LEN] = SockFilter {
            code: JEQ_K,
            jt: 0,
            jf: jmp(true, 8 + DENY_LEN + WRITE_FD_LEN, RET_DENY),
            k: super::sys::AF_UNIX as u32,
        };
        out[9 + DENY_LEN + WRITE_FD_LEN] = SockFilter {
            code: RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        };
        out[10 + DENY_LEN + WRITE_FD_LEN] = SockFilter {
            code: LD_W_ABS,
            jt: 0,
            jf: 0,
            k: OFF_ARG1,
        };
        out[11 + DENY_LEN + WRITE_FD_LEN] = SockFilter {
            code: JSET_K,
            jt: jmp(deny_writes, 11 + DENY_LEN + WRITE_FD_LEN, RET_DENY),
            jf: 0,
            k: WRITE_MASK,
        };
        out[12 + DENY_LEN + WRITE_FD_LEN] = SockFilter {
            code: RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        };
        out[13 + DENY_LEN + WRITE_FD_LEN] = SockFilter {
            code: LD_W_ABS,
            jt: 0,
            jf: 0,
            k: OFF_ARG2,
        };
        out[14 + DENY_LEN + WRITE_FD_LEN] = SockFilter {
            code: JSET_K,
            jt: jmp(deny_writes, 14 + DENY_LEN + WRITE_FD_LEN, RET_DENY),
            jf: 0,
            k: WRITE_MASK,
        };
        out[15 + DENY_LEN + WRITE_FD_LEN] = SockFilter {
            code: RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        };
        out[16 + DENY_LEN + WRITE_FD_LEN] = SockFilter {
            code: LD_W_ABS,
            jt: 0,
            jf: 0,
            k: OFF_ARG0, // fd 号
        };
        out[17 + DENY_LEN + WRITE_FD_LEN] = SockFilter {
            code: JGT_K,
            jt: jmp(deny_fd_writes, 17 + DENY_LEN + WRITE_FD_LEN, RET_DENY),
            jf: 0,
            k: 2, // fd > 2 拒绝；0/1/2 放行
        };
        out[18 + DENY_LEN + WRITE_FD_LEN] = SockFilter {
            code: RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        };
        out[19 + DENY_LEN + WRITE_FD_LEN] = SockFilter {
            code: RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO | super::sys::EPERM,
        };
        out
    }

    /// 0.3.0 行为：只断网，open/openat/写类 syscall 全部放行。
    pub static NETWORK_ONLY: [SockFilter; LEN] = build(true, false, false);
    /// 只拦写（用于策略组合与单测），网络放行。
    pub static FS_ONLY: [SockFilter; LEN] = build(false, true, false);
    /// 0.4.0 strict：断网 + 新建写打开拦截。
    pub static FULL: [SockFilter; LEN] = build(true, true, false);
    /// 0.6.0：断网 + 新建写打开拦截 + 写家族 fd≥3 拦截。
    pub static HARDENED: [SockFilter; LEN] = build(true, true, true);
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str = "Name:\tpanopt\nUid:\t0\t0\t0\t0\n\
                          NoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t2\n\
                          CapEff:\t000001ffffffffff\n";

    #[test]
    fn parse_status_extracts_all_fields() {
        let s = parse_status(STATUS);
        assert_eq!(s.no_new_privs, Some(true));
        assert_eq!(s.seccomp_mode, Some(2));
        assert_eq!(s.cap_eff, Some(0x0000_01ff_ffff_ffff));
    }

    #[test]
    fn parse_status_tolerates_garbage_and_missing_fields() {
        assert_eq!(parse_status(""), StatusSnapshot::default());
        let s = parse_status("NoNewPrivs:\t0\nnonsense\nCapEff:\tzzz\n");
        assert_eq!(s.no_new_privs, Some(false));
        assert_eq!(s.seccomp_mode, None);
        assert_eq!(s.cap_eff, None);
    }

    #[test]
    fn none_policy_requests_nothing() {
        let p = IsolationPolicy::none();
        assert!(p.is_none());
        assert!(!IsolationPolicy::strict().is_none());
        let plan = evaluate(&Probe::full(), &p);
        assert_eq!(plan.verdict, GateVerdict::Enforced);
        assert!(plan.enforceable.is_empty());
    }

    #[test]
    fn strict_requests_all_six_measures() {
        let p = IsolationPolicy::strict();
        assert!(p.deny_network && p.deny_fs_write && p.drop_privileges && p.close_inherited_fds);
        assert_eq!(p.unprivileged_uid, NOBODY_UID);
        let plan = evaluate(&Probe::full(), &p);
        assert_eq!(plan.verdict, GateVerdict::Enforced);
        assert_eq!(plan.enforceable.len(), 6, "{:?}", plan.enforceable);
        assert!(plan.optional_netns && plan.optional_close_range);
    }

    #[test]
    fn evaluate_blocks_when_seccomp_is_unavailable() {
        let mut probe = Probe::full();
        probe.seccomp_filter_supported = false;
        let plan = evaluate(&probe, &IsolationPolicy::strict());
        assert_eq!(plan.verdict, GateVerdict::Unavailable);
        assert!(!plan.allows_execution());
        assert!(plan.blocking_reasons().contains("seccomp_network_deny"));
        assert!(plan.blocking_reasons().contains("filesystem_write_deny"));
    }

    #[test]
    fn evaluate_blocks_on_non_linux_host() {
        let mut probe = Probe::full();
        probe.linux = false;
        probe.no_new_privs_supported = false;
        let plan = evaluate(&probe, &IsolationPolicy::strict());
        assert_eq!(plan.verdict, GateVerdict::Unavailable);
        assert!(!plan.allows_execution());
    }

    #[test]
    fn evaluate_blocks_when_privileges_cannot_be_dropped() {
        let mut probe = Probe::full();
        probe.can_drop_privileges = false;
        let plan = evaluate(&probe, &IsolationPolicy::strict());
        assert_eq!(
            plan.verdict,
            GateVerdict::Unavailable,
            "降权是必需措施，做不到就不许跑"
        );
        assert!(plan.blocking_reasons().contains("drop_privileges"));
    }

    #[test]
    fn evaluate_allows_partial_when_only_optional_measures_are_missing() {
        let mut probe = Probe::full();
        probe.network_namespace_supported = false;
        probe.close_range_supported = false;
        let plan = evaluate(&probe, &IsolationPolicy::strict());
        assert_eq!(plan.verdict, GateVerdict::Partial);
        assert!(plan.allows_execution(), "可选增强缺失不得阻断必需措施");
        assert!(plan.unavailable.is_empty());
        assert!(!plan.optional_netns && !plan.optional_close_range);
    }

    #[test]
    fn hardened_policy_is_opt_in_and_adds_one_required_measure() {
        let p_default = IsolationPolicy::strict();
        let p_hard = IsolationPolicy::strict_hardened();
        assert!(!p_default.deny_fd_writes, "默认 strict 必须零漂移");
        assert!(p_hard.deny_fd_writes);

        let plan_default = evaluate(&Probe::full(), &p_default);
        let plan_hard = evaluate(&Probe::full(), &p_hard);
        assert!(!plan_default.enforceable.contains(&Measure::WriteFdDeny));
        assert!(plan_hard.enforceable.contains(&Measure::WriteFdDeny));
        assert_eq!(plan_hard.verdict, GateVerdict::Enforced);

        let mut probe = Probe::full();
        probe.seccomp_filter_supported = false;
        let plan = evaluate(&probe, &p_hard);
        assert_eq!(plan.verdict, GateVerdict::Unavailable);
        assert!(plan.blocking_reasons().contains("write_fd_deny"));
    }

    #[test]
    fn known_gaps_shrink_only_when_measures_are_real() {
        // 0.5.0：默认基线仍是 4 条。第 1 条改成「默认未启用」而非「未接入」，
        // 因为只读根已是可实测能力，但不许因为闸门通过就从常量里消失。
        assert_eq!(KNOWN_GAPS.len(), 4);
        assert!(KNOWN_GAPS.iter().any(|g| g.contains("AppContainer")));
        assert!(KNOWN_GAPS.iter().any(|g| g.contains("真实样本集")));
        assert!(KNOWN_GAPS.iter().any(|g| g.contains("只读根")));
        assert!(
            KNOWN_GAPS[0].contains("默认基线未启用"),
            "第 1 条必须写清默认不启用、仅实测后本次消除"
        );
    }

    // ------------------------------------------------------------ 0.5.0：只读根

    #[test]
    fn readonly_root_is_opt_in_and_changes_nothing_else() {
        let base = IsolationPolicy::strict();
        let ro = IsolationPolicy::strict_with_readonly_root();
        assert!(!base.readonly_root, "默认 strict 必须保持 0.4.0 零漂移");
        assert!(ro.readonly_root);
        assert_eq!(base.deny_network, ro.deny_network);
        assert_eq!(base.deny_fs_write, ro.deny_fs_write);
        assert_eq!(base.drop_privileges, ro.drop_privileges);
        assert_eq!(base.close_inherited_fds, ro.close_inherited_fds);
        assert_eq!(base.no_new_privs, ro.no_new_privs);
        assert_eq!(base.resource_limits, ro.resource_limits);
        assert_eq!(base.try_network_namespace, ro.try_network_namespace);
        assert_eq!(base.unprivileged_uid, ro.unprivileged_uid);
        assert_eq!(base.unprivileged_gid, ro.unprivileged_gid);
        assert_eq!(base.max_address_space_bytes, ro.max_address_space_bytes);
    }

    #[test]
    fn readonly_root_is_a_required_measure_not_an_optional_one() {
        let plan = evaluate(
            &Probe::full(),
            &IsolationPolicy::strict_with_readonly_root(),
        );
        assert_eq!(plan.verdict, GateVerdict::Enforced);
        assert_eq!(plan.enforceable.len(), 7, "{:?}", plan.enforceable);
        assert!(plan.enforceable.contains(&Measure::ReadonlyRoot));
        // netns / close_range 仍是可选增强，只读根不该把它们挤成必需项。
        assert!(plan.optional_netns && plan.optional_close_range);
    }

    #[test]
    fn readonly_root_blocks_when_mount_namespace_is_impossible() {
        let mut probe = Probe::full();
        probe.mount_namespace_supported = false;
        let plan = evaluate(&probe, &IsolationPolicy::strict_with_readonly_root());
        assert_eq!(plan.verdict, GateVerdict::Unavailable);
        assert!(!plan.allows_execution(), "做不到只读根就绝不 spawn");
        assert!(plan.blocking_reasons().contains("readonly_root"));
        // 同一宿主上的默认 strict 不受影响：可选能力不得让老门禁变 flaky。
        let base = evaluate(&probe, &IsolationPolicy::strict());
        assert!(
            base.allows_execution(),
            "默认 strict 不得因 mount ns 能力缺失而挂掉"
        );
    }

    #[test]
    fn readonly_root_verification_requires_worker_evidence() {
        let p = IsolationPolicy::strict_with_readonly_root();
        let mut s = sample_status();
        assert!(
            !s.satisfies_strict(&p),
            "策略要求只读根但探针没测到，就不许通过验证"
        );
        s.root_readonly = true;
        s.root_write_errno = 30; // EROFS，见 linux/errno-base.h
        assert!(s.satisfies_strict(&p));
        // 默认 strict 不追加第八项，有无证据都不影响老策略。
        let mut s2 = sample_status();
        s2.root_readonly = true;
        assert!(s2.satisfies_strict(&IsolationPolicy::strict()));
    }

    #[test]
    fn active_gaps_drop_the_root_gap_only_with_evidence() {
        let p_ro = IsolationPolicy::strict_with_readonly_root();
        let p_base = IsolationPolicy::strict();
        let mut s = sample_status();
        assert_eq!(active_gaps(&s, &p_base).len(), 4);
        assert_eq!(
            active_gaps(&s, &p_ro).len(),
            4,
            "策略要求了但没实测证据，绝不许减差距"
        );
        s.root_readonly = true;
        s.root_write_errno = 30;
        assert_eq!(
            active_gaps(&s, &p_ro).len(),
            3,
            "双证据齐备才消掉只读根那条"
        );
        assert!(active_gaps(&s, &p_ro).iter().all(|g| !g.contains("只读根")));
        assert_eq!(
            active_gaps(&s, &p_base).len(),
            4,
            "默认策略没要求，不许蹭证据减差距"
        );
        assert_eq!(KNOWN_GAPS.len(), 4, "单次执行不得改写常量本身");
    }

    #[test]
    fn readonly_root_json_roundtrip_preserves_new_fields() {
        let mut s = sample_status();
        s.root_write_errno = 30;
        s.root_readonly = true;
        let json = s.to_json();
        assert!(json.contains("\"root_write_errno\":30"), "{json}");
        assert!(json.contains("\"root_readonly\":true"), "{json}");
        assert_eq!(IsolationStatus::from_json(&json), Some(s));
    }

    fn sample_status() -> IsolationStatus {
        IsolationStatus {
            platform: "linux".into(),
            arch: "x86_64".into(),
            no_new_privs: true,
            seccomp_mode: 2,
            network_socket_errno: 1,
            network_blocked: true,
            netns: "net:[4026535719]".into(),
            mount_ns: "mnt:[4026535718]".into(),
            rlimit_as: 536_870_912,
            rlimit_cpu: 10,
            rlimit_core: 0,
            uid: NOBODY_UID,
            gid: NOBODY_GID,
            fs_write_errno: 1,
            fs_write_blocked: true,
            open_fds: 4,
            root_write_errno: 0,
            root_readonly: false,
            fd_write_errno: 0,
            fd_write_blocked: false,
        }
    }

    #[test]
    fn status_json_roundtrip_preserves_every_field() {
        let s = sample_status();
        let json = s.to_json();
        assert!(json.contains("\"fs_write_blocked\":true"), "{json}");
        assert!(json.contains("\"uid\":65534"), "{json}");
        assert!(json.contains("\"root_write_errno\":0"), "{json}");
        assert!(json.contains("\"root_readonly\":false"), "{json}");
        assert_eq!(IsolationStatus::from_json(&json), Some(s));
    }

    #[test]
    fn status_json_preserves_unknown_fd_count_as_failure() {
        let mut s = sample_status();
        s.open_fds = u64::MAX;
        let parsed = IsolationStatus::from_json(&s.to_json()).expect("可解析");
        assert_eq!(parsed.open_fds, u64::MAX);
        assert!(!parsed.satisfies_strict(&IsolationPolicy::strict()));
    }

    #[test]
    fn strict_verification_requires_every_measured_effect() {
        let p = IsolationPolicy::strict();
        assert!(sample_status().satisfies_strict(&p));
        let mut s = sample_status();
        s.uid = 0;
        assert!(!s.satisfies_strict(&p), "未降权绝不能算达标");
        let mut s = sample_status();
        s.fs_write_blocked = false;
        assert!(!s.satisfies_strict(&p), "写没拦住绝不能算达标");
        let mut s = sample_status();
        s.open_fds = 9;
        assert!(!s.satisfies_strict(&p), "有继承 fd 绝不能算达标");

        // 0.5.0：第八项只在策略显式要求时才生效，默认 strict 永不额外要求。
        let p_ro = IsolationPolicy::strict_with_readonly_root();
        let mut s = sample_status();
        assert!(!s.satisfies_strict(&p_ro), "只读根没实测就不能算达标");
        s.root_readonly = true;
        assert!(s.satisfies_strict(&p_ro));
        assert!(sample_status().satisfies_strict(&p), "默认 strict 零漂移");

        // 0.6.0：第九项只在显式要求 write-fd 收口时才生效。
        let p_hard = IsolationPolicy::strict_hardened();
        assert!(
            !sample_status().satisfies_strict(&p_hard),
            "高 fd 写没拦住就不能算达标"
        );
        let mut s = sample_status();
        s.fd_write_errno = 1;
        s.fd_write_blocked = true;
        assert!(s.satisfies_strict(&p_hard));
        s.fd_write_errno = 13; // EACCES 不是 seccomp 证据
        s.fd_write_blocked = false;
        assert!(!s.satisfies_strict(&p_hard));
    }

    #[test]
    fn status_json_roundtrip_preserves_fd_write_fields() {
        let mut s = sample_status();
        s.fd_write_errno = 1;
        s.fd_write_blocked = true;
        let json = s.to_json();
        assert!(json.contains("\"fd_write_errno\":1"), "{json}");
        assert!(json.contains("\"fd_write_blocked\":true"), "{json}");
        assert_eq!(IsolationStatus::from_json(&json), Some(s));
    }

    #[test]
    fn status_from_json_rejects_foreign_documents() {
        assert_eq!(IsolationStatus::from_json("{}"), None);
        assert_eq!(IsolationStatus::from_json("not json"), None);
    }

    #[test]
    fn inspect_self_never_panics_and_reports_platform() {
        let s = inspect_self();
        assert_eq!(s.platform, OS);
        assert_eq!(s.arch, ARCH);
        // 未加策略时网络必定能创建 socket（或被宿主环境以其它 errno 拒绝），
        // 但绝不能自报「被 PANOPT 拦下」。
        assert!(!s.network_blocked, "{s:?}");
        // 未加策略时写探针会真的建/删文件，errno 应为 0，不能自报 EPERM。
        #[cfg(target_os = "linux")]
        {
            assert_eq!(s.fs_write_errno, 0, "无策略时不该拦写：{s:?}");
            assert_eq!(s.root_write_errno, 0, "无策略时 /tmp 应可写：{s:?}");
            assert_eq!(s.fd_write_errno, 0, "无策略时高 fd 写应成功：{s:?}");
        }
        assert!(!s.fd_write_blocked, "无策略时绝不能自报 fd 写被拦：{s:?}");
        assert!(!s.root_readonly, "未加策略时绝不能自报只读根：{s:?}");
    }

    /// REG-006：手抄 `CLONE_NEWNET` 曾写成 `CLONE_SYSVSEM`，调用成功但 netns 从未生效。
    #[cfg(target_os = "linux")]
    #[test]
    fn handwritten_kernel_constants_are_correct() {
        // 这些常量手抄自内核头文件，写错不会报错、只会静默失效（曾把 CLONE_NEWNET
        // 误写成 CLONE_SYSVSEM，netns 从未生效却报「可用」）。用单测钉死。
        assert_eq!(sys::CLONE_NEWNET, 0x4000_0000);
        assert_eq!(sys::AF_INET, 2);
        assert_eq!(sys::AF_UNIX, 1);
        assert_eq!(sys::RLIMIT_AS, 9);
        assert_eq!(sys::PR_SET_NO_NEW_PRIVS, 38);
        assert_eq!(sys::SYS_CLOSE_RANGE, 436);
        assert_eq!(sys::CLOSE_RANGE_CLOEXEC, 4);
        assert_eq!(sys::ENOSYS, 38);
        assert_eq!(sys::O_CREAT, 0x40);
        assert_eq!(sys::O_TRUNC, 0x200);
        // 0.5.0：mount 相关常量同样手抄自 linux/sched.h / linux/mount.h。
        // 写错 CLONE_NEWNS 会「unshare 成功但没换 ns」，写错 MS_PRIVATE 会把
        // 只读传播回宿主 —— 这两类都不会报错，只能靠单测钉死。
        assert_eq!(sys::CLONE_NEWNS, 0x0002_0000);
        assert_eq!(sys::CLONE_NEWNET, 0x4000_0000, "两者绝不能混");
        assert_eq!(sys::MS_RDONLY, 1);
        assert_eq!(sys::MS_REMOUNT, 32);
        assert_eq!(sys::MS_BIND, 4096);
        assert_eq!(sys::MS_REC, 16384);
        assert_eq!(sys::MS_PRIVATE, 1 << 18);
        assert_eq!(sys::MS_SILENT, 32768);
        assert_eq!(sys::EROFS, 30);
        assert_eq!(sys::W_OK, 2);
    }

    /// REG-006 编号锚点；保留原测试名以稳定既有文档中的命令。
    #[cfg(target_os = "linux")]
    #[test]
    fn reg_006_handwritten_kernel_constants_are_correct() {
        handwritten_kernel_constants_are_correct();
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    mod bpf_tests {
        use super::super::bpf;

        const D: usize = bpf::DENY_LEN;
        const W: usize = bpf::WRITE_FD_LEN;
        const DEFAULT_ALLOW: usize = 6 + D + W;
        const SOCKET_ARGS: usize = 7 + D + W;
        const OPEN_ARGS: usize = 10 + D + W;
        const OPENAT_ARGS: usize = 13 + D + W;
        const WRITE_FD_ARGS: usize = 16 + D + W;
        const JGT_FD: usize = 17 + D + W;
        const RET_DENY: usize = 19 + D + W;

        #[test]
        fn syscall_numbers_match_the_kernel_header() {
            // 逐条对照 asm/unistd_64.h。写错一个号 = 静默放过一类危险调用。
            assert_eq!(
                bpf::NETWORK,
                [42, 43, 44, 45, 46, 47, 49, 50, 53, 288, 299, 307]
            );
            assert!(bpf::FS_DENY.contains(&85), "creat 必须直接拒");
            assert!(
                !bpf::FS_DENY.contains(&257),
                "openat 走 flags 判定，不能直接拒"
            );
            assert!(!bpf::FS_DENY.contains(&2), "open 走 flags 判定，不能直接拒");
            assert!(!bpf::FS_DENY.contains(&1), "write 不能拦：stdout 要输出");
            assert!(!bpf::FS_DENY.contains(&59), "execve 不能拦：worker 要 exec");
            assert!(
                !bpf::FS_DENY.contains(&217),
                "getdents64 不能拦：探针要读 /proc/self/fd"
            );
            assert_eq!(bpf::DENY_LEN, 52);
        }

        #[test]
        fn write_mask_covers_every_write_open_flag() {
            // WRITE_MASK 是私有的，通过 FULL 里两条 JSET 指令的 k 读回来校验。
            let f = &bpf::FULL;
            let jset1 = f[11 + D + W];
            let jset2 = f[14 + D + W];
            assert_eq!(jset1.code, 0x45);
            assert_eq!(jset2.code, 0x45);
            assert_eq!(
                jset1.k, 0x0040_0643,
                "O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND|__O_TMPFILE"
            );
            assert_eq!(jset1.k, jset2.k);
        }

        #[test]
        fn full_filter_enables_every_deny_and_uses_correct_arg_offsets() {
            let f = &bpf::FULL;
            assert_eq!(f.len(), bpf::LEN);
            assert_eq!(RET_DENY + 1, f.len(), "DENY 必须是最后一条指令");
            assert_eq!(f[RET_DENY].code, 0x06, "最后一条必须是 RET");
            assert_eq!(f[RET_DENY].k, 0x0005_0001, "必须返回 ERRNO|EPERM");
            assert_eq!(usize::from(f[1].jf) + 2, RET_DENY, "arch 不匹配 → DENY");
            assert_eq!(
                usize::from(f[3].jt) + 4,
                SOCKET_ARGS,
                "socket → SOCKET_ARGS"
            );
            assert_eq!(usize::from(f[4].jt) + 5, OPEN_ARGS, "open → OPEN_ARGS");
            assert_eq!(
                usize::from(f[5].jt) + 6,
                OPENAT_ARGS,
                "openat → OPENAT_ARGS"
            );
            assert_eq!(f[SOCKET_ARGS].k, 16, "socket domain = args[0]");
            assert_eq!(f[OPEN_ARGS].k, 24, "open flags = args[1]");
            assert_eq!(f[OPENAT_ARGS].k, 32, "openat flags = args[2]");
            assert_eq!(f[DEFAULT_ALLOW].code, 0x06, "默认 ALLOW 必须存在");
            assert_eq!(f[DEFAULT_ALLOW].k, 0x7fff_0000);
            for (i, _) in bpf::DENY.iter().enumerate() {
                assert_eq!(
                    6 + i + 1 + usize::from(f[6 + i].jt),
                    RET_DENY,
                    "第 {i} 条 deny 跳转未落在 DENY"
                );
            }
            for idx in [11 + D + W, 14 + D + W] {
                assert_eq!(
                    idx + 1 + usize::from(f[idx].jt),
                    RET_DENY,
                    "JSET 命中必须跳 DENY"
                );
            }
            assert_eq!(usize::from(f[8 + D + W].jf) + 9 + D + W, RET_DENY);
        }

        #[test]
        fn network_only_disables_all_write_checks_but_keeps_0_3_0_behaviour() {
            let f = &bpf::NETWORK_ONLY;
            assert_eq!(f[4].jt, 0, "不检查 open");
            assert_eq!(f[5].jt, 0, "不检查 openat");
            assert_eq!(f[11 + D + W].jt, 0, "JSET 不生效");
            assert_eq!(f[14 + D + W].jt, 0, "JSET 不生效");
            for i in bpf::NETWORK_COUNT..bpf::DENY_LEN {
                assert_eq!(f[6 + i].jt, 0, "写类 syscall 第 {i} 条不该生效");
            }
            for i in 0..bpf::NETWORK_COUNT {
                assert_ne!(f[6 + i].jt, 0, "网络 syscall 第 {i} 条必须生效");
                assert_eq!(6 + i + 1 + usize::from(f[6 + i].jt), RET_DENY);
            }
            assert_eq!(usize::from(f[3].jt) + 4, SOCKET_ARGS);
        }

        #[test]
        fn fs_only_leaves_network_alone() {
            let f = &bpf::FS_ONLY;
            assert_eq!(f[3].jt, 0, "不检查 socket domain");
            for i in 0..bpf::NETWORK_COUNT {
                assert_eq!(f[6 + i].jt, 0, "网络 syscall 第 {i} 条不该生效");
            }
            assert_ne!(f[4].jt, 0);
            assert_ne!(f[5].jt, 0);
        }

        #[test]
        fn all_jumps_are_forward_and_in_bounds() {
            let all: [&[bpf::SockFilter; bpf::LEN]; 4] = [
                &bpf::NETWORK_ONLY,
                &bpf::FS_ONLY,
                &bpf::FULL,
                &bpf::HARDENED,
            ];
            for f in all {
                assert_eq!(f[f.len() - 1].code, 0x06, "最后一条必须是 RET");
                for (i, ins) in f.iter().enumerate() {
                    // RET / LD 指令的 jt/jf 恒为 0 且无跳转语义，不参与越界检查。
                    if ins.code != 0x15 && ins.code != 0x45 && ins.code != 0x25 {
                        continue;
                    }
                    for off in [ins.jt, ins.jf] {
                        assert!(i + 1 + usize::from(off) < f.len(), "第 {i} 条跳转越界");
                    }
                }
            }
        }

        #[test]
        fn write_fd_deny_lists_expected_syscalls() {
            let w = bpf::WRITE_FD_DENY;
            for nr in [1u32, 18, 20, 40, 327, 328, 329] {
                assert!(w.contains(&nr), "写家族 {nr} 必须按 fd 号判定");
            }
            for nr in [46u32, 49, 2, 257, 59, 56, 217] {
                assert!(
                    !w.contains(&nr),
                    "{nr} 已由网络 / open / 运行时段处理，不能重复"
                );
            }
            assert_eq!(w.len(), 7);
        }

        /// REG-009：write-fd JEQ 段曾放在默认 `RET ALLOW` 之后，控制流永远走不到。
        #[test]
        fn write_fd_checks_precede_default_allow() {
            // 0.6.0 初次接入的真实缺陷：JEQ 放在默认 ALLOW 之后，write 在 ALLOW
            // 提前返回，第三段永远不可达。这个断言把控制流顺序钉死。
            let last_write_fd_check = 6 + D + W - 1;
            assert!(
                last_write_fd_check < DEFAULT_ALLOW,
                "write-fd JEQ 必须在默认 ALLOW 之前"
            );
            assert_eq!(bpf::HARDENED[DEFAULT_ALLOW].code, 0x06);
            assert_eq!(bpf::FULL[DEFAULT_ALLOW].code, 0x06);
        }

        /// REG-009 编号锚点：数组形状全对但控制流放反，write 在 ALLOW 处提前返回。
        #[test]
        fn reg_009_write_fd_checks_precede_default_allow() {
            write_fd_checks_precede_default_allow();
        }

        #[test]
        fn harden_filter_enables_fd_write_checks() {
            let f = &bpf::HARDENED;
            assert_eq!(f.len(), bpf::LEN);
            for j in 0..bpf::WRITE_FD_LEN {
                let idx = 6 + D + j;
                assert!(idx < DEFAULT_ALLOW, "第 {j} 条 write-fd JEQ 不可达");
                assert_ne!(f[idx].jt, 0, "第 {j} 条 write-fd syscall 必须启用");
                assert_eq!(
                    idx + 1 + usize::from(f[idx].jt),
                    WRITE_FD_ARGS,
                    "命中必须跳到 WRITE_FD_ARGS"
                );
            }
            assert_eq!(f[JGT_FD].code, 0x25, "必须是 JGT_K");
            assert_eq!(f[JGT_FD].k, 2, "fd>2 才拒绝，fd 0/1/2 放行");
            assert_eq!(JGT_FD + 1 + usize::from(f[JGT_FD].jt), RET_DENY);
            assert_eq!(f[RET_DENY].code, 0x06);
            assert_eq!(f[RET_DENY].k, 0x0005_0001, "返回 ERRNO|EPERM");
        }

        #[test]
        fn old_filters_keep_fd_write_checks_disabled() {
            for f in [&bpf::NETWORK_ONLY, &bpf::FS_ONLY, &bpf::FULL] {
                for j in 0..bpf::WRITE_FD_LEN {
                    assert_eq!(f[6 + D + j].jt, 0, "0.3/0.4 过滤器不得启用 write-fd 段");
                }
                assert_eq!(f[JGT_FD].jt, 0, "老过滤器 JGT 不得跳转");
                assert_eq!(f[DEFAULT_ALLOW].code, 0x06, "老过滤器默认 ALLOW 必须存在");
                assert_eq!(f[DEFAULT_ALLOW].k, 0x7fff_0000);
            }
        }
    }
}
