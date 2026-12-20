//! PANOPT-AUDIT1 端到端门禁：CLI export → verify → replay，且篡改/错样本必须失败。
//!
//! 该测试只使用内置合成 PoC，不读取任何真实恶意样本。

use std::path::Path;
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_panopt"))
        .args(args)
        .output()
        .expect("panopt 可执行文件必须存在")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

#[test]
fn audit_cli_export_verify_replay_and_tamper_gate() {
    let dir = std::env::temp_dir().join(format!(
        "panopt-audit-e2e-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let dir_s = dir.to_string_lossy().into_owned();

    let fixtures = run(&["fixtures", "--out-dir", &dir_s]);
    assert_eq!(
        code(&fixtures),
        0,
        "{}",
        String::from_utf8_lossy(&fixtures.stderr)
    );

    let sample = dir.join("injection_windows.exe");
    let clean = dir.join("clean_windows.exe");
    assert!(Path::new(&sample).exists());
    assert!(Path::new(&clean).exists());
    let sample_s = sample.to_string_lossy().into_owned();
    let clean_s = clean.to_string_lossy().into_owned();
    let audit = dir.join("audit.json");
    let audit_s = audit.to_string_lossy().into_owned();

    // export：一次新 Engine 扫描，导出哈希链。
    let exported = run(&["audit", "--export", &sample_s, "--out", &audit_s]);
    assert_eq!(code(&exported), 0, "{}", stdout(&exported));
    let text = std::fs::read_to_string(&audit).expect("读审计清单");
    assert!(text.contains("\"schema\":\"PANOPT-AUDIT1\""));
    assert!(text.contains("\"abi_version\":\"0x000100\""));
    assert!(text.contains("\"report_fingerprint\":\"0x"));

    // verify：包内自洽。
    let verified = run(&["audit", "--verify", "--audit", &audit_s]);
    assert_eq!(code(&verified), 0, "{}", stdout(&verified));
    assert!(stdout(&verified).contains("\"ok\":true"));

    // replay：原始样本重扫，公共指纹必须一致。
    let replayed = run(&["audit", "--replay", "--audit", &audit_s, &sample_s]);
    assert_eq!(code(&replayed), 0, "{}", stdout(&replayed));
    assert!(stdout(&replayed).contains("\"ok\":true"));
    assert!(stdout(&replayed).contains("\"recorded_fingerprint\":\"0x"));
    assert!(stdout(&replayed).contains("\"live_fingerprint\":\"0x"));

    // 证据字段篡改：verify 必须 rc=3，不能再报 ok:true。
    let tampered = text.replacen(
        "\"api\":\"process_injection_chain\"",
        "\"api\":\"process_injection_chain_tampered\"",
        1,
    );
    assert_ne!(tampered, text, "必须命中证据锚点，否则门禁会恒真");
    let bad = dir.join("tampered.json");
    let bad_s = bad.to_string_lossy().into_owned();
    std::fs::write(&bad, tampered).expect("写篡改清单");
    let bad_verify = run(&["audit", "--verify", "--audit", &bad_s]);
    assert_eq!(code(&bad_verify), 3);
    assert!(stdout(&bad_verify).contains("\"ok\":false"));
    assert!(stdout(&bad_verify).contains("摘要漂移"));

    let bad_replay = run(&["audit", "--replay", "--audit", &bad_s, &sample_s]);
    assert_eq!(code(&bad_replay), 3);
    assert!(stdout(&bad_replay).contains("\"ok\":false"));

    // 错样本回放：即便审计链自洽，输入哈希不符也必须失败。
    let wrong = run(&["audit", "--replay", "--audit", &audit_s, &clean_s]);
    assert_eq!(code(&wrong), 3);
    assert!(stdout(&wrong).contains("\"ok\":false"));
    assert!(stdout(&wrong).contains("SHA-256"));

    let _ = std::fs::remove_dir_all(&dir);
}
