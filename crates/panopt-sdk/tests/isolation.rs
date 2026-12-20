//! AC-11 / S6.2 端到端验证：OS 级隔离基线。
//!
//! 这里刻意用**不变量断言**而不是「期望一定成功」：CI runner 可能没有 `CAP_SYS_ADMIN`、
//! 可能禁止叠加 seccomp，这些都不该让测试变 flaky。真正要锁死的是红线 ——
//! **绝不出现「闸门放行、但实际没断网」**，以及**验证不通过时绝不启动真正的 worker**。
//!
//! 全程只用 `fixtures` 的无害合成 PoC 与自检探针，不接触任何真实恶意样本。

use panopt_core::event::GuestOs;
use panopt_os::fixtures::{self, SampleKind};
use panopt_sdk::isolation::{self, IsolationPolicy, IsolationStatus};
use panopt_sdk::sandbox::{
    run_isolated, run_isolated_with_policy, IsolatedOutcome, IsolationGate, DEFAULT_TIMEOUT_MS,
};
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const EXE: &str = env!("CARGO_BIN_EXE_panopt");

static SAMPLE_SEQ: AtomicU64 = AtomicU64::new(0);

fn exe() -> &'static Path {
    Path::new(EXE)
}

fn write_temp(name: &str, bytes: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("panopt-isolation-{}", std::process::id()));
    fs::create_dir_all(&dir).expect("临时目录可创建");
    // 每次调用写独立文件。原先所有测试共用一个固定路径，fs::write 的
    // truncate-then-write 有竞争窗口：0.5.0 新增只读根测试后并发度上升，
    // 别的线程会读到 0 字节样本并报 parse_error，变成环境相关 flaky。
    let id = SAMPLE_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = dir.join(format!("{id}-{name}"));
    fs::write(&path, bytes).expect("样本可写入");
    path
}

fn injection_sample() -> PathBuf {
    write_temp(
        "injection_windows.exe",
        &fixtures::build(SampleKind::Injection, GuestOs::Windows),
    )
}

/// 跑一次带策略的自检探针，返回「是否实测达标」。
fn strict_is_verified() -> bool {
    let run = run_isolated_with_policy(
        exe(),
        &[OsStr::new("isolation-probe")],
        DEFAULT_TIMEOUT_MS,
        &IsolationPolicy::strict(),
    );
    match run.gate {
        IsolationGate::Blocked(_) => false,
        IsolationGate::Allowed => IsolationStatus::from_json(run.outcome.stdout())
            .map(|s| s.satisfies_strict(&IsolationPolicy::strict()))
            .unwrap_or(false),
    }
}

#[test]
fn default_worker_is_honestly_not_a_sandbox() {
    // 锁住 R13：不带策略的 isolate 只保证进程边界，网络仍是通的。
    // 若哪天默认路径意外变成了「已断网」，这条测试会提醒文档与 CLI 声明要同步更新。
    let run = run_isolated(exe(), &[OsStr::new("isolation-probe")], DEFAULT_TIMEOUT_MS);
    let out = match run {
        IsolatedOutcome::Completed { stdout, .. } => stdout,
        other => panic!("自检探针应正常退出，实际：{other:?}"),
    };
    let status = IsolationStatus::from_json(&out).expect("自检 JSON 可解析");
    assert_eq!(status.platform, std::env::consts::OS);
    assert!(!status.network_blocked, "默认 worker 不该自报已断网：{out}");
}

#[test]
fn gate_never_claims_allowed_while_network_is_open() {
    let run = run_isolated_with_policy(
        exe(),
        &[OsStr::new("isolation-probe")],
        DEFAULT_TIMEOUT_MS,
        &IsolationPolicy::strict(),
    );
    match &run.gate {
        IsolationGate::Blocked(why) => {
            // 预检不可用 ⇒ 根本没 spawn，且归一为 incomplete。
            assert!(why.contains("isolation_unavailable"), "{why}");
            assert!(matches!(run.outcome, IsolatedOutcome::SpawnFailed(_)));
            assert_eq!(run.outcome.exit_code(), 3);
        }
        IsolationGate::Allowed => {
            let status = IsolationStatus::from_json(run.outcome.stdout())
                .unwrap_or_else(|| panic!("探针输出不可解析：{}", run.outcome.stdout()));
            assert!(
                status.network_blocked,
                "闸门放行了但 socket 没被拦下，这是最危险的假成功：{status:?}"
            );
            assert!(status.no_new_privs, "NNP 必须真的生效：{status:?}");
            assert_eq!(status.rlimit_core, 0, "core dump 必须被关掉");
            assert!(
                status.rlimit_as <= IsolationPolicy::strict().max_address_space_bytes,
                "RLIMIT_AS 必须被收紧：{status:?}"
            );
            assert!(status.seccomp_mode >= 1, "seccomp 必须处于 filter 模式");
            // 0.4.0：闸门放行时，六项实测一项都不能缺。
            assert!(
                status.fs_write_blocked,
                "闸门放行了但写打开没被拦：{status:?}"
            );
            assert_eq!(
                status.uid,
                IsolationPolicy::strict().unprivileged_uid,
                "必须降到非特权 UID：{status:?}"
            );
            assert_eq!(
                status.gid,
                IsolationPolicy::strict().unprivileged_gid,
                "必须降到非特权 GID：{status:?}"
            );
            assert!(
                status.open_fds <= isolation::MAX_STDIO_FDS,
                "疑似继承 fd 泄漏：{status:?}"
            );
            assert!(
                status.satisfies_strict(&IsolationPolicy::strict()),
                "探针与 CLI 必须共用同一套验证标准：{status:?}"
            );
        }
    }
}

#[test]
fn strict_cli_runs_scan_only_when_isolation_was_verified() {
    let sample = injection_sample();
    // 外层只是普通 worker；内层 CLI 自己完成「预检 → 验证探针 → 扫描」三段式。
    let out = run_isolated(
        exe(),
        &[
            OsStr::new("isolate"),
            sample.as_os_str(),
            OsStr::new("--strict-isolation"),
        ],
        30_000,
    );
    let (code, stdout) = match out {
        IsolatedOutcome::Completed { code, stdout, .. } => (code, stdout),
        other => panic!("strict isolate 应给出确定结论，实际：{other:?}"),
    };

    if strict_is_verified() {
        assert_eq!(code, 2, "隔离验证通过后应正常判 malicious：{stdout}");
        assert!(stdout.contains("\"label\":\"malicious\""), "{stdout}");
    } else {
        // 环境不具备隔离能力 ⇒ 必须拒绝执行并输出 incomplete，绝不静默跑未隔离的扫描。
        assert_eq!(code, 3, "隔离不可用时必须拒绝执行：{stdout}");
        assert!(stdout.contains("\"label\":\"incomplete\""), "{stdout}");
        assert!(
            stdout.contains("isolation_unavailable")
                || stdout.contains("isolation_verification_failed"),
            "{stdout}"
        );
    }
}

#[test]
fn none_policy_is_byte_identical_to_legacy_run_isolated() {
    let sample = injection_sample();
    let legacy = run_isolated(
        exe(),
        &[OsStr::new("scan"), sample.as_os_str()],
        DEFAULT_TIMEOUT_MS,
    );
    let wrapped = run_isolated_with_policy(
        exe(),
        &[OsStr::new("scan"), sample.as_os_str()],
        DEFAULT_TIMEOUT_MS,
        &IsolationPolicy::none(),
    );
    assert_eq!(wrapped.gate, IsolationGate::Allowed);
    assert_eq!(wrapped.outcome, legacy, "none 策略必须零行为差异");
}

#[cfg(unix)]
#[test]
fn crash_injection_worker_does_not_take_down_the_parent() {
    let sample = injection_sample();
    for mode in ["abort", "panic"] {
        let run = run_isolated_with_policy(
            exe(),
            &[
                OsStr::new("drill-crash"),
                OsStr::new("--mode"),
                OsStr::new(mode),
            ],
            DEFAULT_TIMEOUT_MS,
            &IsolationPolicy::strict(),
        );
        match run.gate {
            IsolationGate::Blocked(_) => {
                assert!(
                    matches!(run.outcome, IsolatedOutcome::SpawnFailed(_)),
                    "闸门拒绝时不得 spawn 崩溃 worker"
                );
            }
            IsolationGate::Allowed => match run.outcome {
                IsolatedOutcome::Completed { code, .. } => {
                    assert_ne!(code, 0, "{mode} 必须让 worker 非正常退出");
                }
                IsolatedOutcome::TimedOut { .. } => {
                    panic!("{mode} 不应挂住，应立刻退出")
                }
                IsolatedOutcome::SpawnFailed(e) => panic!("worker 起不来：{e}"),
            },
        }
    }

    // 关键：连续两次崩溃之后，父进程仍能正常起一个扫描 worker。
    let again = run_isolated(
        exe(),
        &[OsStr::new("scan"), sample.as_os_str()],
        DEFAULT_TIMEOUT_MS,
    );
    assert!(
        matches!(again, IsolatedOutcome::Completed { code: 2, .. }),
        "崩溃注入不得带崩父进程，实际：{again:?}"
    );
}

#[test]
fn probe_host_agrees_with_status_snapshot() {
    let p = isolation::probe_host();
    assert_eq!(p.linux, cfg!(target_os = "linux"));
    assert_eq!(p.x86_64, cfg!(target_arch = "x86_64"));
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let snap = isolation::parse_status(&text);
        assert_eq!(p.seccomp_mode, snap.seccomp_mode.unwrap_or(0));
        assert_eq!(p.cap_eff, snap.cap_eff.unwrap_or(0));
    }
    // 无论宿主能力如何，AC-11 的剩余差距都必须被登记，不能因「闸门通过」而消失。
    // 0.4.0 从 6 条减到 4 条：降权与继承 fd 两条已落地实测，其余一条都不许少。
    assert_eq!(isolation::KNOWN_GAPS.len(), 4);
    assert!(isolation::KNOWN_GAPS.iter().any(|g| g.contains("只读根")));
    assert!(isolation::KNOWN_GAPS
        .iter()
        .any(|g| g.contains("AppContainer")));
}

/// 0.4.0 新增：默认探针必须如实报告「没断网、没拦写、还是 root」，
/// 且写探针 errno=0（真的建/删了文件），不能把目录权限问题误报成 EPERM。
#[test]
fn default_probe_never_fakes_isolation() {
    let run = run_isolated(exe(), &[OsStr::new("isolation-probe")], DEFAULT_TIMEOUT_MS);
    let out = match run {
        IsolatedOutcome::Completed { stdout, .. } => stdout,
        other => panic!("自检探针应正常退出，实际：{other:?}"),
    };
    let s = IsolationStatus::from_json(&out).expect("自检 JSON 可解析");
    assert!(!s.network_blocked, "{out}");
    assert!(!s.fs_write_blocked, "默认路径不该自报写被拦：{out}");
    #[cfg(target_os = "linux")]
    {
        assert_eq!(s.fs_write_errno, 0, "无策略时 open(O_CREAT) 应成功：{out}");
        assert_eq!(s.fd_write_errno, 0, "无策略时 fd>=3 写应成功：{out}");
        assert!(!s.fd_write_blocked, "默认路径不该自报 fd 写被拦：{out}");
        assert!(!s.mount_ns.is_empty(), "mount_ns 必须如实报告：{out}");
    }
    assert!(
        !s.satisfies_strict(&IsolationPolicy::strict()),
        "默认探针绝不能通过 strict 验证：{out}"
    );
}

/// REG-007 编号锚点：默认探针必须如实报告「没断网、没拦写、还是 root」，
/// 不能把「错误码一样」误判成措施生效。
#[test]
fn reg_007_default_probe_never_fakes_isolation() {
    default_probe_never_fakes_isolation();
}

/// 0.4.0 新增：strict 探针六项实测逐项断言，且 mount namespace 必须**没有**变化
/// —— 我们没做只读根，就不许让日志看起来像做了。
#[test]
fn strict_probe_reports_every_measured_effect() {
    let parent_net = isolation::netns_id();
    let parent_mnt = isolation::mount_ns_id();
    let run = run_isolated_with_policy(
        exe(),
        &[OsStr::new("isolation-probe")],
        DEFAULT_TIMEOUT_MS,
        &IsolationPolicy::strict(),
    );
    if matches!(run.gate, IsolationGate::Blocked(_)) {
        return; // 宿主能力不足走 fail-closed 分支，由别的测试覆盖，不制造 flaky。
    }
    let s = IsolationStatus::from_json(run.outcome.stdout())
        .unwrap_or_else(|| panic!("探针输出不可解析：{}", run.outcome.stdout()));
    assert!(s.network_blocked, "{s:?}");
    assert!(s.no_new_privs && s.rlimit_core == 0, "{s:?}");
    assert_eq!(
        s.fs_write_errno, 1,
        "seccomp 必须返回 EPERM 而不是别的 errno：{s:?}"
    );
    assert!(s.fs_write_blocked, "{s:?}");
    assert_eq!(s.uid, isolation::NOBODY_UID, "{s:?}");
    assert_eq!(s.gid, isolation::NOBODY_GID, "{s:?}");
    assert!(
        s.open_fds <= isolation::MAX_STDIO_FDS,
        "继承 fd 未收口：{s:?}"
    );
    assert!(s.satisfies_strict(&IsolationPolicy::strict()), "{s:?}");
    // netns 是**可选增强**：只在宿主确实具备能力时才要求「换了 ns」，
    // 否则不变量断言会变成环境相关的 flaky（0.3.0 定下的原则）。
    let plan = isolation::evaluate(&isolation::probe_host(), &IsolationPolicy::strict());
    if plan.optional_netns {
        assert!(
            !parent_net.is_empty() && s.netns != parent_net,
            "CLONE_NEWNET 应真的换 ns：{s:?}"
        );
    }
    assert_eq!(
        s.mount_ns, parent_mnt,
        "默认 strict 没做 mount namespace，不许假装换了：{s:?}"
    );
    // 0.5.0：只读根是显式开关，默认 strict 绝不能自报做了、也不能蹭着减差距。
    assert!(!s.root_readonly, "默认 strict 没做只读根，不许自报：{s:?}");
    assert_eq!(s.root_write_errno, 0, "默认 strict 下 /tmp 仍应可写：{s:?}");
    // 0.6.0：默认 strict 仍不启用 fd 写收口，零漂移必须如实报告。
    assert_eq!(
        s.fd_write_errno, 0,
        "默认 strict 下 fd>=3 写仍应成功：{s:?}"
    );
    assert!(
        !s.fd_write_blocked,
        "默认 strict 不许蹭新增措施的功劳：{s:?}"
    );
    assert_eq!(
        isolation::active_gaps(&s, &IsolationPolicy::strict()).len(),
        4,
        "默认基线 4 条差距一条都不许少"
    );
}

/// 0.4.0 新增：`NETWORK_ONLY` 必须严格保持 0.3.0 行为 —— 断网照旧，
/// 但不拦写、不降权。用来钉死「加新措施不能悄悄改变老策略」。
#[test]
fn network_only_policy_keeps_0_3_0_behaviour() {
    let policy = IsolationPolicy {
        deny_fs_write: false,
        drop_privileges: false,
        close_inherited_fds: false,
        ..IsolationPolicy::strict()
    };
    let run = run_isolated_with_policy(
        exe(),
        &[OsStr::new("isolation-probe")],
        DEFAULT_TIMEOUT_MS,
        &policy,
    );
    if matches!(run.gate, IsolationGate::Blocked(_)) {
        return;
    }
    let s = IsolationStatus::from_json(run.outcome.stdout())
        .unwrap_or_else(|| panic!("探针输出不可解析：{}", run.outcome.stdout()));
    assert!(s.network_blocked, "老策略仍必须断网：{s:?}");
    assert!(!s.fs_write_blocked, "老策略不该拦写：{s:?}");
    #[cfg(target_os = "linux")]
    {
        assert_eq!(s.fs_write_errno, 0, "老策略下 open(O_CREAT) 应成功：{s:?}");
        // CI runner 未必是 root：断言「没被降权」应为「仍等于父进程的 effective uid」，
        // 而不是写死 0（GitHub ubuntu runner 以 uid 1001 运行，写死 0 会环境相关失败）。
        assert_eq!(s.uid, current_uid(), "老策略不该降权：{s:?}");
    }
}

/// Linux 下读取当前进程的 effective uid（与探针的 `geteuid()` 对齐）。
#[cfg(target_os = "linux")]
fn current_uid() -> u32 {
    let status = fs::read_to_string("/proc/self/status").expect("/proc/self/status 可读");
    let uid_line = status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .expect("status 含 Uid 行");
    uid_line
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.parse().ok())
        .expect("effective uid 可解析")
}

/// 0.4.0 新增：只拦写的策略组合必须真的「只拦写」，socket 仍可创建。
/// 验证 BPF 的 (deny_network=false, deny_writes=true) 分支不是摆设。
#[test]
fn fs_only_policy_blocks_writes_but_not_network() {
    let policy = IsolationPolicy {
        deny_network: false,
        drop_privileges: false,
        close_inherited_fds: false,
        try_network_namespace: false,
        ..IsolationPolicy::strict()
    };
    let run = run_isolated_with_policy(
        exe(),
        &[OsStr::new("isolation-probe")],
        DEFAULT_TIMEOUT_MS,
        &policy,
    );
    if matches!(run.gate, IsolationGate::Blocked(_)) {
        return;
    }
    let s = IsolationStatus::from_json(run.outcome.stdout())
        .unwrap_or_else(|| panic!("探针输出不可解析：{}", run.outcome.stdout()));
    assert!(!s.network_blocked, "只拦写策略不该断网：{s:?}");
    assert!(
        s.fs_write_blocked,
        "只拦写策略必须拦住 open(O_CREAT)：{s:?}"
    );
}

// ---------------------------------------------------------------- 0.5.0：只读根

/// 跑一次带只读根策略的自检探针，返回「是否实测达标」。
fn readonly_root_is_verified() -> bool {
    let policy = IsolationPolicy::strict_with_readonly_root();
    let run = run_isolated_with_policy(
        exe(),
        &[OsStr::new("isolation-probe")],
        DEFAULT_TIMEOUT_MS,
        &policy,
    );
    match run.gate {
        IsolationGate::Blocked(_) => false,
        IsolationGate::Allowed => IsolationStatus::from_json(run.outcome.stdout())
            .map(|s| s.satisfies_strict(&policy))
            .unwrap_or(false),
    }
}

/// 只读根必须有两条独立证据：mountinfo 根选项含 `ro` + `access(W_OK)` 返回 EROFS，
/// 再加父子 mount ns inode 真的不同。任何一条缺失都不许自称做了只读根。
#[test]
fn readonly_root_probe_reports_both_evidences() {
    let parent_mnt = isolation::mount_ns_id();
    let policy = IsolationPolicy::strict_with_readonly_root();
    let run = run_isolated_with_policy(
        exe(),
        &[OsStr::new("isolation-probe")],
        DEFAULT_TIMEOUT_MS,
        &policy,
    );
    if matches!(run.gate, IsolationGate::Blocked(_)) {
        return; // 宿主无 CAP_SYS_ADMIN：走 fail-closed 分支，不制造环境相关 flaky。
    }
    let s = IsolationStatus::from_json(run.outcome.stdout())
        .unwrap_or_else(|| panic!("探针输出不可解析：{}", run.outcome.stdout()));
    assert!(s.root_readonly, "双证据未成立却自报只读根：{s:?}");
    assert_eq!(s.root_write_errno, 30, "只读挂载必须返回 EROFS：{s:?}");
    assert!(
        !parent_mnt.is_empty() && s.mount_ns != parent_mnt,
        "只读根必须建立在独立 mount ns 上：{s:?}"
    );
    // seccomp 写拦截在 VFS 之前生效：errno 必须仍是 EPERM，不能和 EROFS 混为一谈。
    assert_eq!(s.fs_write_errno, 1, "EPERM 与 EROFS 是两条独立证据：{s:?}");
    assert!(s.fs_write_blocked, "{s:?}");
    assert!(s.satisfies_strict(&policy), "{s:?}");
    assert_eq!(
        isolation::active_gaps(&s, &policy).len(),
        3,
        "只有双证据齐备才允许把 4 条差距减到 3 条"
    );
}

/// REG-008 编号锚点：`MS_REC|MS_PRIVATE` 失败曾未短路，只读属性可沿挂载传播反噬宿主。
#[test]
fn reg_008_readonly_root_probe_reports_both_evidences() {
    readonly_root_probe_reports_both_evidences();
}

/// 只读根是显式开关：单独使用必须被 CLI 拒绝，不能悄悄退化成普通扫描。
#[test]
fn readonly_root_cli_requires_strict_isolation() {
    let sample = injection_sample();
    let out = run_isolated(
        exe(),
        &[
            OsStr::new("isolate"),
            sample.as_os_str(),
            OsStr::new("--readonly-root"),
        ],
        DEFAULT_TIMEOUT_MS,
    );
    let combined = format!("{}{}", out.stdout(), out.stderr());
    let code = match out {
        IsolatedOutcome::Completed { code, .. } => code,
        other => panic!("应给出确定结论，实际：{other:?}"),
    };
    assert_eq!(
        code, 64,
        "--readonly-root 单独使用必须报用法错误：{combined}"
    );
    assert!(
        combined.contains("--strict-isolation"),
        "错误信息必须告诉用户正确组合：{combined}"
    );
    assert!(
        !combined.contains("\"label\":\"malicious\""),
        "被拒绝时绝不能顺手跑一遍扫描：{combined}"
    );
}

/// 只读根 CLI 三段式：验证通过才扫，验证不过必须 incomplete / exit 3。
#[test]
fn readonly_root_cli_runs_scan_only_when_verified() {
    let sample = injection_sample();
    let out = run_isolated(
        exe(),
        &[
            OsStr::new("isolate"),
            sample.as_os_str(),
            OsStr::new("--strict-isolation"),
            OsStr::new("--readonly-root"),
        ],
        30_000,
    );
    let (code, stdout) = match out {
        IsolatedOutcome::Completed { code, stdout, .. } => (code, stdout),
        other => panic!("应给出确定结论，实际：{other:?}"),
    };
    if readonly_root_is_verified() {
        assert_eq!(code, 2, "验证通过后应正常判 malicious：{stdout}");
        assert!(stdout.contains("\"label\":\"malicious\""), "{stdout}");
    } else {
        assert_eq!(code, 3, "只读根不可用时必须拒绝执行：{stdout}");
        assert!(stdout.contains("\"label\":\"incomplete\""), "{stdout}");
    }
}

// ---------------------------------------------------------------- 0.6.0：写家族 fd 收口

/// 跑一次带 `--harden-writes` 等价策略的自检探针，返回「是否实测达标」。
fn hardened_is_verified() -> bool {
    let policy = IsolationPolicy::strict_hardened();
    let run = run_isolated_with_policy(
        exe(),
        &[OsStr::new("isolation-probe")],
        DEFAULT_TIMEOUT_MS,
        &policy,
    );
    match run.gate {
        IsolationGate::Blocked(_) => false,
        IsolationGate::Allowed => IsolationStatus::from_json(run.outcome.stdout())
            .map(|s| s.satisfies_strict(&policy))
            .unwrap_or(false),
    }
}

/// fd 写收口必须拿到独立证据：真实 `pipe()` 后向 fd>=3 写 1 字节返回 EPERM。
/// EPERM(1) 不能和 open(O_CREAT) 的 EPERM 混为一谈，更不能和只读根的 EROFS(30) 混。
#[test]
fn hardened_probe_reports_fd_write_evidence() {
    let policy = IsolationPolicy::strict_hardened();
    let run = run_isolated_with_policy(
        exe(),
        &[OsStr::new("isolation-probe")],
        DEFAULT_TIMEOUT_MS,
        &policy,
    );
    if matches!(run.gate, IsolationGate::Blocked(_)) {
        return; // 宿主能力不足走 fail-closed 分支，不制造环境相关 flaky。
    }
    let s = IsolationStatus::from_json(run.outcome.stdout())
        .unwrap_or_else(|| panic!("探针输出不可解析：{}", run.outcome.stdout()));
    assert_eq!(s.fd_write_errno, 1, "fd>=3 写必须返回 EPERM：{s:?}");
    assert!(s.fd_write_blocked, "必须如实报告 fd 写被拦：{s:?}");
    assert_eq!(s.fs_write_errno, 1, "原有 open 写拦截不能被覆盖：{s:?}");
    assert!(s.satisfies_strict(&policy), "{s:?}");
    // KNOWN_GAPS 是战略差距清单；0.6.0 只是消减了一条旁路，不能假装整条消失。
    assert_eq!(
        isolation::active_gaps(&s, &policy).len(),
        4,
        "fd 写收口不自动改变已知差距总数：{s:?}"
    );
}

/// 显式开关不能悄悄退化：单独 `--harden-writes` 必须报用法错误，绝不顺手扫描。
#[test]
fn harden_writes_cli_requires_strict_isolation() {
    let sample = injection_sample();
    let out = run_isolated(
        exe(),
        &[
            OsStr::new("isolate"),
            sample.as_os_str(),
            OsStr::new("--harden-writes"),
        ],
        DEFAULT_TIMEOUT_MS,
    );
    let combined = format!("{}{}", out.stdout(), out.stderr());
    let code = match out {
        IsolatedOutcome::Completed { code, .. } => code,
        other => panic!("应给出确定结论，实际：{other:?}"),
    };
    assert_eq!(
        code, 64,
        "--harden-writes 单独使用必须报用法错误：{combined}"
    );
    assert!(
        combined.contains("--strict-isolation"),
        "错误信息必须告诉用户正确组合：{combined}"
    );
    assert!(
        !combined.contains("\"label\":\"malicious\""),
        "被拒绝时绝不能顺手跑一遍扫描：{combined}"
    );
}

/// CLI 三段式：写家族收口验证通过才扫，验证不过必须 incomplete / exit 3。
#[test]
fn harden_writes_cli_runs_scan_only_when_verified() {
    let sample = injection_sample();
    let out = run_isolated(
        exe(),
        &[
            OsStr::new("isolate"),
            sample.as_os_str(),
            OsStr::new("--strict-isolation"),
            OsStr::new("--harden-writes"),
        ],
        30_000,
    );
    let (code, stdout) = match out {
        IsolatedOutcome::Completed { code, stdout, .. } => (code, stdout),
        other => panic!("应给出确定结论，实际：{other:?}"),
    };
    if hardened_is_verified() {
        assert_eq!(code, 2, "验证通过后应正常判 malicious：{stdout}");
        assert!(stdout.contains("\"label\":\"malicious\""), "{stdout}");
    } else {
        assert_eq!(code, 3, "写家族收口不可用时必须拒绝执行：{stdout}");
        assert!(stdout.contains("\"label\":\"incomplete\""), "{stdout}");
    }
}
