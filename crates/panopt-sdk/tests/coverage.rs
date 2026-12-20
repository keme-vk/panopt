//! 0.12.0 / H2-WP2.2：Top-N 缺失调用报表的端到端契约。
//!
//! 覆盖三件事：Unknown / Observed 必须分开；单样本与批量合并可聚合；
//! 真实后端 G8 样本不得出现浅层缺口（否则说明分层标签或 golden 漂移）。

use panopt_core::budget::Budget;
use panopt_core::event::{Event, EventKind, GuestOs};
use panopt_os::fixtures::{self, SampleKind};
use panopt_sdk::{CoverageReport, Engine, ScriptedEmulator};

fn packed_pe() -> Vec<u8> {
    let mut b = fixtures::build(SampleKind::Clean, GuestOs::Windows);
    b.extend_from_slice(b"UPX0 UPX1 packed payload");
    b.extend((0..=255u8).cycle().take(2048));
    b
}

fn tagged(seq: u64, kind: EventKind, name: &str, tags: &[&str]) -> Event {
    let mut e = Event::new(seq, kind, name);
    e.tags = tags.iter().map(|s| (*s).to_string()).collect();
    e
}

fn observed_and_unknown_events() -> Vec<Event> {
    vec![
        tagged(
            1,
            EventKind::Api,
            "VirtualAllocEx",
            &["cap:alloc_exec", "norm:VirtualAllocEx"],
        ),
        tagged(
            2,
            EventKind::Api,
            "GetProcAddress",
            &["cap:discovery", "observed_only"],
        ),
        tagged(
            3,
            EventKind::Api,
            "UnknownApi",
            &["cap:micro", "unimplemented", "abi_unknown:api#9999"],
        ),
        tagged(
            4,
            EventKind::Syscall,
            "unknown_syscall",
            &["cap:micro", "unimplemented", "abi_unknown:syscall#9998"],
        ),
        tagged(
            5,
            EventKind::Api,
            "UnknownApi",
            &["cap:micro", "unimplemented", "abi_unknown:api#9999"],
        ),
    ]
}

#[test]
fn coverage_report_distinguishes_observed_and_unknown_gaps() {
    let engine = Engine::with_emulator(Box::new(ScriptedEmulator {
        events: observed_and_unknown_events(),
    }));
    let r = engine.coverage_report(&packed_pe(), Budget::research_default());

    assert!(r.emulated && r.complete, "{} {:?}", r.stop_reason, r);
    assert_eq!(r.total_calls, 5);
    assert_eq!(r.known_calls, 2);
    assert_eq!(r.emulated_calls, 1);
    assert_eq!(r.observed_calls, 1);
    assert_eq!(r.unknown_calls, 3);
    assert_eq!(r.gaps.len(), 3);
    // count 降序；同 count 时 unknown 在 observed 之前。
    assert_eq!(r.gaps[0].name, "api#9999");
    assert_eq!(r.gaps[0].count, 2);
    assert_eq!(r.top(1)[0].name, "api#9999");

    let json = r.to_json_with_top(Some(1));
    assert!(json.contains("\"top_n\":1"));
    assert!(json.contains("\"kind\":\"unknown\""));
    assert!(json.contains("\"observed_calls\":1"));
}

#[test]
fn coverage_report_merge_supports_batch_top_n() {
    let a = CoverageReport::from_events(&observed_and_unknown_events()[..3]);
    let b = CoverageReport::from_events(&observed_and_unknown_events()[3..]);
    let mut merged = a.clone();
    merged.merge(&b);
    assert_eq!(merged.total_calls, 5);
    assert_eq!(merged.unknown_calls, 3);
    assert_eq!(merged.observed_calls, 1);
    assert_eq!(merged.gaps.len(), 3);
    assert_eq!(merged.top(2).len(), 2);
    assert_eq!(merged.top(2)[0].count, 2);
    // 同一报表重复输出逐字节一致。
    assert_eq!(
        merged.to_json_with_top(Some(2)),
        merged.to_json_with_top(Some(2))
    );
}

#[test]
fn real_backend_golden_samples_have_no_shallow_gaps() {
    for os in [GuestOs::Windows, GuestOs::Linux] {
        let r = Engine::new().coverage_report(
            &fixtures::build(SampleKind::Injection, os),
            Budget::research_default(),
        );
        assert!(r.emulated && r.complete, "{os:?}: {:?}", r.stop_reason);
        assert!(r.total_calls >= 3, "{os:?}: {r:?}");
        assert_eq!(r.observed_calls, 0, "{os:?}: {r:?}");
        assert_eq!(r.unknown_calls, 0, "{os:?}: {r:?}");
        assert!(r.gaps.is_empty(), "{os:?}: {r:?}");
    }
}

#[test]
fn coverage_report_fail_closed_on_unknown_format() {
    let r = Engine::new().coverage_report(b"not an executable, just plain text", Budget::quick());
    assert!(!r.emulated);
    assert!(!r.complete);
    assert_eq!(r.stop_reason, "unknown_format");
    assert_eq!(r.total_calls, 0);
    assert!(r.gaps.is_empty());
    assert!(r.to_json_with_top(Some(10)).contains("\"complete\":false"));
}
