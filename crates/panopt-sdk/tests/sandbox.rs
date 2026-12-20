//! S6.1 外层 worker 隔离的端到端验证。
//!
//! `CARGO_BIN_EXE_panopt` 由 Cargo 在编译集成测试时注入，指向刚构建好的 CLI 二进制，
//! 因此这里能真实地「spawn 一个子进程跑扫描」，而不是在测试进程内假装隔离。

use panopt_core::event::GuestOs;
use panopt_os::fixtures::{self, SampleKind};
use panopt_sdk::sandbox::{run_isolated, IsolatedOutcome, DEFAULT_TIMEOUT_MS};
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

const EXE: &str = env!("CARGO_BIN_EXE_panopt");

fn write_temp(name: &str, bytes: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("panopt-isolated-{}", std::process::id()));
    fs::create_dir_all(&dir).expect("临时目录可创建");
    let path = dir.join(name);
    fs::write(&path, bytes).expect("样本可写入");
    path
}

fn exe() -> &'static Path {
    Path::new(EXE)
}

#[test]
fn worker_scan_runs_in_child_and_returns_full_report() {
    let sample = write_temp(
        "injection_windows.exe",
        &fixtures::build(SampleKind::Injection, GuestOs::Windows),
    );
    let out = run_isolated(
        exe(),
        &[OsStr::new("scan"), sample.as_os_str()],
        DEFAULT_TIMEOUT_MS,
    );
    match out {
        IsolatedOutcome::Completed { code, stdout, .. } => {
            assert_eq!(code, 2, "注入样本在子进程里仍须判 malicious");
            assert!(stdout.contains("\"label\":\"malicious\""), "{stdout}");
            assert!(stdout.contains("\"complete\":true"), "{stdout}");
        }
        other => panic!("隔离扫描应正常完成，实际：{other:?}"),
    }
}

#[test]
fn timeout_kills_long_worker_and_parent_stays_usable() {
    let sample = write_temp(
        "bench_windows.exe",
        &fixtures::build(SampleKind::Injection, GuestOs::Windows),
    );
    // 100 万次迭代的 bench 远超 2 ms 超时，必然触发 kill。
    let out = run_isolated(
        exe(),
        &[
            OsStr::new("bench"),
            sample.as_os_str(),
            OsStr::new("--iters"),
            OsStr::new("1000000"),
        ],
        2,
    );
    assert!(
        matches!(out, IsolatedOutcome::TimedOut { .. }),
        "超时必须被熔断，实际：{out:?}"
    );
    assert_eq!(out.exit_code(), 3, "超时归一为 incomplete");

    // 关键是：超时 kill 之后父进程依然可用，紧接着再跑一次正常扫描必须成功。
    let again = run_isolated(
        exe(),
        &[OsStr::new("scan"), sample.as_os_str()],
        DEFAULT_TIMEOUT_MS,
    );
    assert!(
        matches!(again, IsolatedOutcome::Completed { code: 2, .. }),
        "父进程不应被超时子进程带崩，实际：{again:?}"
    );
}

#[test]
fn child_incomplete_exit_is_preserved_not_swallowed() {
    let sample = write_temp("not_an_exe.bin", b"this is plain text, not a PE/ELF");
    let out = run_isolated(
        exe(),
        &[OsStr::new("scan"), sample.as_os_str()],
        DEFAULT_TIMEOUT_MS,
    );
    match out {
        IsolatedOutcome::Completed { code, stdout, .. } => {
            assert_eq!(code, 3, "未知格式在子进程里仍须 incomplete/exit 3");
            assert!(stdout.contains("\"label\":\"incomplete\""), "{stdout}");
        }
        other => panic!("子进程退出码应被原样带回，实际：{other:?}"),
    }
}
