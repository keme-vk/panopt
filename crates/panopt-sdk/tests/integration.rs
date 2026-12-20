//! 跨 crate 端到端集成测试：解析 → 快路径/模拟 → 规则 → 打分 → 报告。
//!
//! 样本一律来自 `panopt_os::fixtures`（结构完整、可真实解释执行），不再使用
//! P1 时代只有魔术字节的最小头 —— 那种输入按现行红线属于「分析不完整」。

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::event::{Event, EventKind, GuestOs};
use panopt_core::verdict::Label;
use panopt_os::fixtures::{self, SampleKind};
use panopt_sdk::{Emulator, Engine, ScriptedEmulator};

fn clean_pe() -> Vec<u8> {
    fixtures::build(SampleKind::Clean, GuestOs::Windows)
}

fn packed_pe() -> Vec<u8> {
    let mut b = clean_pe();
    b.extend_from_slice(b"UPX0 UPX1");
    b.extend((0..=255u8).cycle().take(2048));
    b
}

fn chain() -> Vec<Event> {
    vec![
        Event::new(1, EventKind::Api, "VirtualAllocEx"),
        Event::new(2, EventKind::Api, "WriteProcessMemory"),
        Event::new(3, EventKind::Api, "CreateRemoteThread"),
    ]
}

#[test]
fn full_pipeline_produces_actionable_verdict_with_evidence() {
    let engine = Engine::with_emulator(Box::new(ScriptedEmulator { events: chain() }));
    let report = engine.scan(&packed_pe(), Budget::research_default());

    assert!(report.emulated);
    assert_eq!(report.event_count, 3);
    assert!(report.verdict.is_actionable());
    assert_eq!(report.verdict.evidence.len(), 3);
    assert!(report.verdict.attack.iter().any(|t| t == "T1055"));
    assert!(report.verdict.mbc.iter().any(|t| t == "E1055"));
    assert!(report.to_json().contains("\"attack\":[\"T1055\"]"));
}

#[test]
fn emulation_events_are_attempted_not_observed() {
    let mut e = Event::new(1, EventKind::Network, "connect");
    assert!(!e.observed);
    assert!(e.cape_json().contains("\"status\":\"attempted\""));
    e.observed = true;
    assert!(e.cape_json().contains("\"status\":\"observed\""));
}

#[test]
fn exhausted_budget_never_reports_clean() {
    struct Slow;
    impl Emulator for Slow {
        fn run(&self, _b: &[u8], meter: &mut BudgetMeter) -> Vec<Event> {
            meter.tick(u64::MAX / 2);
            chain()
        }
    }
    let engine = Engine::with_emulator(Box::new(Slow));
    let report = engine.scan(&packed_pe(), Budget::research_default());
    assert_eq!(report.verdict.label, Label::Incomplete);
    assert!(
        !report.verdict.evidence.is_empty(),
        "超时的部分轨迹仍须留证"
    );
}

#[test]
fn fast_path_skips_emulator_for_low_entropy_file() {
    struct ShouldNotRun;
    impl Emulator for ShouldNotRun {
        fn run(&self, _b: &[u8], _m: &mut BudgetMeter) -> Vec<Event> {
            panic!("干净文件不应进入模拟");
        }
    }
    let engine = Engine::with_emulator(Box::new(ShouldNotRun));
    let report = engine.scan(&clean_pe(), Budget::research_default());
    assert!(!report.emulated);
    assert_eq!(report.verdict.label, Label::Clean);
    assert_eq!(report.stop_reason, "fast_path");
}

// ---- P4：真实后端端到端闭环 ----

#[test]
fn real_backend_produces_cape_json_and_evidence_chain() {
    let report = Engine::new().scan(
        &fixtures::build(SampleKind::Injection, GuestOs::Windows),
        Budget::research_default(),
    );
    assert!(report.emulated && report.complete);
    assert_eq!(report.verdict.label, Label::Malicious);
    assert!(report.cape_json.starts_with('{'));
    assert!(report.cape_json.contains("\"calls\":[{"));
    assert!(report.cape_json.contains("\"status\":\"attempted\""));
    assert_eq!(report.verdict.evidence.len(), 3);
    for ev in &report.verdict.evidence {
        assert!(
            report.cape_json.contains(&format!("\"seq\":{}", ev.seq)),
            "证据 seq {} 必须能在轨迹里查到",
            ev.seq
        );
    }
}

#[test]
fn both_guest_oses_are_emulated_on_this_host() {
    // 同一宿主进程里，PE 与 ELF 都走完加载 → 执行 → 判定，不依赖宿主 OS API。
    let engine = Engine::new();
    for os in [GuestOs::Windows, GuestOs::Linux] {
        let report = engine.scan(
            &fixtures::build(SampleKind::Injection, os),
            Budget::research_default(),
        );
        assert!(
            report.complete,
            "{os:?}: {} {:?}",
            report.stop_reason, report.notes
        );
        assert_eq!(report.verdict.label, Label::Malicious, "{os:?}");
        let want = os.as_str();
        assert!(report
            .cape_json
            .contains(&format!("\"guest_os\":\"{want}\"")));
    }
}

/// REG-002：执行不完整曾仍报 clean， Fail-closed 必须对全部合成样本成立。
#[test]
fn incomplete_analysis_never_reports_clean_for_any_fixture() {
    let engine = Engine::new();
    let samples = fixtures::all();
    assert_eq!(samples.len(), 12);
    for (name, bytes) in &samples {
        let r = engine.scan(bytes, Budget::research_default());
        if !r.complete {
            assert_eq!(
                r.verdict.label,
                Label::Incomplete,
                "{name} 执行不完整却报了 {:?}",
                r.verdict.label
            );
            assert!(r.verdict.incomplete_reason.is_some(), "{name} 缺少原因");
        }
        assert!(!r.to_json().is_empty());
    }
}

/// REG-002 编号锚点；保留原测试名以稳定既有文档中的命令。
#[test]
fn reg_002_incomplete_analysis_never_reports_clean() {
    incomplete_analysis_never_reports_clean_for_any_fixture();
}

#[test]
fn batch_scan_preserves_order_across_all_fixtures() {
    let engine = Engine::new();
    let samples: Vec<Vec<u8>> = fixtures::all().into_iter().map(|(_, b)| b).collect();
    let reports = engine.scan_batch(&samples, Budget::research_default());
    assert_eq!(reports.len(), 12);
    let serial: Vec<_> = samples
        .iter()
        .map(|b| Engine::new().scan(b, Budget::research_default()))
        .collect();
    for (i, (a, b)) in reports.iter().zip(serial.iter()).enumerate() {
        assert_eq!(a.to_json(), b.to_json(), "批量与串行第 {i} 个结果必须一致");
    }
}

// ---- P6：确定性畸形输入回归（真 cargo-fuzz 之前的轻量替代）----

#[test]
fn engine_never_panics_on_hostile_random_bytes() {
    let engine = Engine::new();
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..256 {
        let n = (next() % 4096) as usize;
        let mut b = vec![0u8; n];
        for x in &mut b {
            *x = (next() >> 24) as u8;
        }
        // 一半伪装成 PE、一半伪装成 ELF，逼解析器走深层路径
        if b.len() >= 4 {
            if next() % 2 == 0 {
                b[0..2].copy_from_slice(b"MZ");
                if b.len() > 0x40 {
                    b[0x3c..0x40].copy_from_slice(&(next() as u32).to_le_bytes());
                }
            } else {
                b[0..4].copy_from_slice(b"\x7fELF");
                b[4] = 2;
                b[5] = 1;
            }
        }
        let r = engine.scan(&b, Budget::quick());
        assert!(!r.to_json().is_empty());
        // 畸形输入无论能否加载，都不能给出一个「干净」的假结论
        if !r.complete {
            assert_eq!(r.verdict.label, Label::Incomplete);
        }
    }
}

#[test]
fn engine_never_panics_on_every_truncation_prefix() {
    let engine = Engine::new();
    let full = fixtures::build(SampleKind::Packed, GuestOs::Windows);
    for n in 0..full.len() {
        let _ = engine.scan(&full[..n], Budget::quick());
    }
}
