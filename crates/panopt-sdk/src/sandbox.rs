//! 外层 worker 进程隔离（实施计划 S6.1 的最小可验证实现）。
//!
//! **它解决什么**：模拟执行（解析、加载、解释执行）放在一个独立子进程里跑，父进程只负责
//! 起进程、看超时、收输出。子进程崩溃、死循环、被畸形输入拖死，都不会带崩调用方进程 ——
//! 这正是计划里「百万次扫描零宿主崩溃」的第一层保障，也是 `capi` 不做 `catch_unwind`
//! （`panic = "abort"` 下给了也是虚假安全感）之后真正的兜底。
//!
//! **它不解决什么（默认路径）**：`run_isolated` 仍只是进程边界 + 超时熔断，
//! 子进程继承父进程的网络、文件系统与权限。
//! S6.2 的 [`run_isolated_with_policy`] 在此基础上叠加 seccomp 断网、`setrlimit`
//! 资源上限与 `PR_SET_NO_NEW_PRIVS`，并在预检不通过时**拒绝 spawn**；但它依旧不等于
//! 完整 OS 沙箱 —— 剩余差距逐条列在 `isolation::KNOWN_GAPS`。
//! 真实恶意样本仍必须等 nsjail / bubblewrap / gVisor / AppContainer / VM 接入后才能碰。
//!
//! 实现上刻意不引入第三方 crate：
//! - stdout/stderr 重定向到临时**文件**而非管道，避免「子进程写满管道、父进程阻塞等待」
//!   的经典死锁，也让超时 kill 之后仍能取回部分输出；
//! - 用 `try_wait` 轮询 + `kill` 实现可移植超时（Unix / Windows 都走 `std::process`）；
//! - 临时文件名带 pid + 原子序号，批量并发隔离扫描不会互相覆盖。

use super::isolation::{self, IsolationPolicy};
use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// 默认单样本隔离超时（毫秒）。
pub const DEFAULT_TIMEOUT_MS: u64 = 5_000;
/// 超时下限：1 ms（用于测试里可靠触发超时路径）。
pub const MIN_TIMEOUT_MS: u64 = 1;
/// 超时上限：10 分钟，防止调用方传一个近似无穷的值把熔断形同虚设。
pub const MAX_TIMEOUT_MS: u64 = 600_000;
/// 轮询间隔。足够小以便小超时能及时熔断，又不至于忙等烧 CPU。
const POLL_INTERVAL: Duration = Duration::from_millis(2);

static SEQ: AtomicU64 = AtomicU64::new(0);

/// 隔离执行结果。失败一律归一到 `exit_code() == 3`（incomplete），绝不伪装成 clean。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IsolatedOutcome {
    Completed {
        code: i32,
        stdout: String,
        stderr: String,
    },
    TimedOut {
        timeout_ms: u64,
    },
    SpawnFailed(String),
}

impl IsolatedOutcome {
    /// 归一后的退出码，与 `scan` 的 `0/1/2/3` 语义一致。
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Completed { code, .. } => *code,
            Self::TimedOut { .. } | Self::SpawnFailed(_) => 3,
        }
    }
    pub fn stdout(&self) -> &str {
        match self {
            Self::Completed { stdout, .. } => stdout,
            _ => "",
        }
    }
    pub fn stderr(&self) -> &str {
        match self {
            Self::Completed { stderr, .. } => stderr,
            _ => "",
        }
    }
    /// 是否拿到了子进程的完整结果（既没超时也没起不来）。
    pub fn is_complete(&self) -> bool {
        matches!(self, Self::Completed { .. })
    }
}

/// 把调用方给的超时钳到 `[MIN_TIMEOUT_MS, MAX_TIMEOUT_MS]`。
pub fn clamp_timeout_ms(ms: u64) -> u64 {
    ms.clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS)
}

/// 一次性输出文件；`Drop` 时自动删除，不留垃圾。
struct TempSink {
    path: PathBuf,
}

impl TempSink {
    fn create_in(dir: &Path, tag: &str) -> io::Result<(Self, File)> {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!("panopt-{tag}-{}-{id}.txt", std::process::id()));
        let file = File::create(&path)?;
        Ok((Self { path }, file))
    }

    fn read(&self) -> String {
        std::fs::read_to_string(&self.path).unwrap_or_default()
    }
}

impl Drop for TempSink {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// 0.5.0：`--readonly-root` 会把 `/tmp` 连同根挂载一起变成 EROFS，而 worker 的
/// stdout/stderr 是父进程**预先打开**再继承的 fd —— 指向只读挂载时连报告都写不出来。
/// `/dev/shm` 是独立 tmpfs 挂载，根 remount ro 后仍然可写（已用一次性探针实测），
/// 因此启用只读根时把 sink 挪过去。不存在就回退 `temp_dir()`，由 strict 验证
/// fail-closed 拒绝执行，绝不静默降级。
#[cfg(target_os = "linux")]
fn sink_dir(policy: &IsolationPolicy) -> PathBuf {
    if policy.readonly_root {
        let shm = PathBuf::from("/dev/shm");
        if shm.is_dir() {
            return shm;
        }
    }
    std::env::temp_dir()
}

#[cfg(not(target_os = "linux"))]
fn sink_dir(_policy: &IsolationPolicy) -> PathBuf {
    std::env::temp_dir()
}

/// 隔离闸门结论。`Allowed` 只表示「预检通过并已在子进程里尝试应用策略」，
/// **不等于运行时验证通过**；生效与否必须由 `isolation::inspect_self()` 实测
/// （CLI `isolate --strict-isolation` 会先跑一次验证探针）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IsolationGate {
    Allowed,
    Blocked(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolatedRun {
    pub outcome: IsolatedOutcome,
    pub gate: IsolationGate,
}

/// 在独立子进程里执行 `exe args...`，并在 `execve` 之前叠加 [`IsolationPolicy`]。
///
/// 红线：预检判定 `Unavailable` 时**根本不 spawn**，直接返回 `SpawnFailed` + `Blocked`。
/// 「没有 OS 级隔离就不碰样本」因此是代码里的硬约束，而不只是文档里的一句承诺。
pub fn run_isolated_with_policy(
    exe: &Path,
    args: &[&OsStr],
    timeout_ms: u64,
    policy: &IsolationPolicy,
) -> IsolatedRun {
    if !policy.is_none() {
        let plan = isolation::evaluate(&isolation::probe_host(), policy);
        if !plan.allows_execution() {
            let why = format!("isolation_unavailable: {}", plan.blocking_reasons());
            return IsolatedRun {
                outcome: IsolatedOutcome::SpawnFailed(why.clone()),
                gate: IsolationGate::Blocked(why),
            };
        }
    }
    IsolatedRun {
        outcome: spawn_with(exe, args, timeout_ms, policy),
        gate: IsolationGate::Allowed,
    }
}

/// S6.1 原行为：仅进程边界 + 超时熔断，不施加任何宿主约束。
pub fn run_isolated(exe: &Path, args: &[&OsStr], timeout_ms: u64) -> IsolatedOutcome {
    spawn_with(exe, args, timeout_ms, &IsolationPolicy::none())
}

/// 在独立子进程里执行 `exe args...`，带硬超时熔断。
///
/// 返回 `Completed` 时子进程已退出（无论退出码是什么）；超时则 `kill` + `wait` 后返回
/// `TimedOut`；进程根本起不来返回 `SpawnFailed`。三种情况父进程自身都保持可用。
fn spawn_with(
    exe: &Path,
    args: &[&OsStr],
    timeout_ms: u64,
    policy: &IsolationPolicy,
) -> IsolatedOutcome {
    let timeout_ms = clamp_timeout_ms(timeout_ms);
    let dir = sink_dir(policy);
    let (out_sink, out_file) = match TempSink::create_in(&dir, "out") {
        Ok(v) => v,
        Err(e) => return IsolatedOutcome::SpawnFailed(e.to_string()),
    };
    let (err_sink, err_file) = match TempSink::create_in(&dir, "err") {
        Ok(v) => v,
        Err(e) => return IsolatedOutcome::SpawnFailed(e.to_string()),
    };

    let mut cmd = Command::new(exe);
    cmd.args(args.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_file))
        .stderr(Stdio::from(err_file));

    // pre_exec 运行在 fork 之后、execve 之前。测试进程是多线程的，子进程里任何堆分配
    // 都可能撞上父进程持有的 malloc 锁，所以 isolation::apply_in_child 严格零分配：
    // 只调用 libc 原语、只读编译期构造好的静态 BPF 数组。
    #[cfg(unix)]
    if !policy.is_none() {
        let p = *policy;
        // SAFETY: 闭包在子进程里执行，内部不含分配、不含 Rust 运行时调用。
        unsafe {
            use std::os::unix::process::CommandExt;
            let _ = cmd.pre_exec(move || {
                let _ = isolation::apply_in_child(&p);
                Ok(())
            });
        }
    }
    #[cfg(not(unix))]
    let _ = policy;

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return IsolatedOutcome::SpawnFailed(e.to_string()),
    };

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        match child.try_wait() {
            // try_wait 返回 Some 即已 reap，不要再调用 wait（会报 "No child processes"）。
            Ok(Some(status)) => {
                return IsolatedOutcome::Completed {
                    // 被信号终止时 code() 为 None，归一为 -1，交由上层按失败处理。
                    code: status.code().unwrap_or(-1),
                    stdout: out_sink.read(),
                    stderr: err_sink.read(),
                };
            }
            Ok(None) => {}
            Err(e) => return IsolatedOutcome::SpawnFailed(e.to_string()),
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return IsolatedOutcome::TimedOut { timeout_ms };
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_is_clamped_to_sane_range() {
        assert_eq!(clamp_timeout_ms(0), MIN_TIMEOUT_MS);
        assert_eq!(clamp_timeout_ms(42), 42);
        assert_eq!(clamp_timeout_ms(u64::MAX), MAX_TIMEOUT_MS);
    }

    #[test]
    fn failures_normalize_to_incomplete_exit_code() {
        let timed_out = IsolatedOutcome::TimedOut { timeout_ms: 5 };
        let spawn_failed = IsolatedOutcome::SpawnFailed("no such exe".into());
        assert_eq!(timed_out.exit_code(), 3);
        assert_eq!(spawn_failed.exit_code(), 3);
        assert!(!timed_out.is_complete());
        assert!(!spawn_failed.is_complete());
        assert!(timed_out.stdout().is_empty());
        assert!(timed_out.stderr().is_empty());
        let ok = IsolatedOutcome::Completed {
            code: 2,
            stdout: "{\"label\":\"malicious\"}".into(),
            stderr: String::new(),
        };
        assert_eq!(ok.exit_code(), 2);
        assert!(ok.is_complete());
        assert!(ok.stdout().contains("malicious"));
    }

    #[test]
    fn blocked_gate_normalizes_to_incomplete_and_never_spawns() {
        let run = IsolatedRun {
            outcome: IsolatedOutcome::SpawnFailed("isolation_unavailable: seccomp".into()),
            gate: IsolationGate::Blocked("seccomp".into()),
        };
        assert_eq!(run.outcome.exit_code(), 3);
        assert!(!run.outcome.is_complete());
        assert!(matches!(run.gate, IsolationGate::Blocked(_)));
    }

    #[test]
    fn temp_sink_roundtrips_and_cleans_up() {
        let (sink, mut file) = TempSink::create_in(&std::env::temp_dir(), "roundtrip").unwrap();
        {
            use std::io::Write;
            file.write_all(b"panopt").unwrap();
            file.flush().unwrap();
        }
        assert_eq!(sink.read(), "panopt");
        let path = sink.path.clone();
        drop(sink);
        assert!(!path.exists(), "TempSink 必须在 drop 时删除临时文件");
    }

    #[test]
    fn readonly_root_moves_sink_to_shm() {
        // 根只读后 /tmp 变 EROFS，报告必须落在独立 tmpfs 上；回退路径也要可判定。
        let plain = sink_dir(&IsolationPolicy::strict());
        let ro = sink_dir(&IsolationPolicy::strict_with_readonly_root());
        assert_eq!(plain, std::env::temp_dir());
        if PathBuf::from("/dev/shm").is_dir() {
            assert_eq!(
                ro,
                PathBuf::from("/dev/shm"),
                "只读根时 sink 必须挪到 /dev/shm"
            );
            // 真的能在该目录里创建并写入，避免「目录存在但不可写」的假成功。
            let (sink, mut f) = TempSink::create_in(&ro, "shm-probe").unwrap();
            {
                use std::io::Write;
                f.write_all(b"ok").unwrap();
            }
            assert_eq!(sink.read(), "ok");
            let p = sink.path.clone();
            drop(sink);
            assert!(!p.exists());
        } else {
            assert_eq!(
                ro,
                std::env::temp_dir(),
                "无 /dev/shm 时回退，由 strict 验证 fail-closed 拒绝"
            );
        }
    }
}
