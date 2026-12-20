//! 0.18.0 / WP2.3：样本准入与判定账本端到端验收。
//!
//! 只用合成清单与内存记录；不读取、不下载、不执行真实恶意样本。

use panopt_sdk::corpus::CorpusManifest;
use panopt_sdk::ledger::{
    GroundTruth, IsolationEvidence, Ledger, LedgerError, SafetyTier, SampleRecord, VerdictRecord,
};

fn sha(n: u8) -> String {
    (0..32).map(|_| format!("{n:02x}")).collect()
}

fn real_sample(id: &str, ground_truth: GroundTruth, expected: &str) -> SampleRecord {
    SampleRecord {
        id: id.into(),
        sha256: sha(11),
        source: "isolated-lab".into(),
        license: "review-approved".into(),
        safety_tier: SafetyTier::ControlledMalware,
        ground_truth,
        expected_label: expected.into(),
        approved: true,
        isolation: IsolationEvidence::verified_vm(),
    }
}

fn verdict(id: &str, label: &str, complete: bool) -> VerdictRecord {
    VerdictRecord {
        sample_id: id.into(),
        sample_sha256: sha(11),
        label: label.into(),
        confidence: 88,
        api_coverage: 76,
        complete,
        evidence_seqs: if label == "malicious" || label == "suspicious" {
            vec![7, 9]
        } else {
            vec![]
        },
        ruleset_version: "rules/2".into(),
        engine_version: "0.18.0".into(),
        profile: "research".into(),
    }
}

#[test]
fn ledger_synthetic_corpus_report_refuses_to_score() {
    let (manifest, _) = CorpusManifest::generate(2026, 1000);
    let ledger = Ledger::from_synthetic_corpus(&manifest).unwrap();
    ledger.validate().unwrap();

    let report = ledger.report();
    assert_eq!(report.total_samples, 1000);
    assert_eq!(report.synthetic_samples, 1000);
    assert_eq!(report.real_samples, 0);
    assert_eq!(report.unscored_synthetic, 1000);
    assert_eq!(report.scored, 0);
    assert!(!report.metrics_available);
    assert!(report.to_json().contains("\"metrics_available\":false"));
    assert!(report.to_json().contains("\"scored\":0"));
}

#[test]
fn ledger_real_sample_without_full_isolation_is_rejected() {
    let mut sample = real_sample("REAL-1", GroundTruth::AnalystReviewed, "malicious");
    sample.isolation.vm_isolated = false;
    let mut ledger = Ledger::new();
    assert_eq!(
        ledger.add_sample(sample),
        Err(LedgerError::RealSampleNeedsIsolation)
    );

    let mut sample = real_sample("REAL-2", GroundTruth::AnalystReviewed, "malicious");
    sample.license.clear();
    let mut ledger = Ledger::new();
    assert_eq!(
        ledger.add_sample(sample),
        Err(LedgerError::EmptyField("license"))
    );
}

#[test]
fn ledger_unapproved_or_hash_tampered_verdict_is_rejected() {
    let mut ledger = Ledger::new();
    let mut sample = real_sample("REAL-3", GroundTruth::ThreatIntelVerified, "malicious");
    sample.approved = false;
    ledger.add_sample(sample).unwrap();
    assert_eq!(
        ledger.record_verdict(verdict("REAL-3", "malicious", true)),
        Err(LedgerError::NotApproved("REAL-3".into()))
    );

    let mut ledger = Ledger::new();
    ledger
        .add_sample(real_sample(
            "REAL-4",
            GroundTruth::ThreatIntelVerified,
            "malicious",
        ))
        .unwrap();
    let mut v = verdict("REAL-4", "malicious", true);
    v.sample_sha256 = sha(255);
    assert_eq!(
        ledger.record_verdict(v),
        Err(LedgerError::HashMismatch("REAL-4".into()))
    );
}

#[test]
fn ledger_threat_verdict_without_evidence_is_rejected() {
    let mut ledger = Ledger::new();
    ledger
        .add_sample(real_sample(
            "REAL-5",
            GroundTruth::AnalystReviewed,
            "malicious",
        ))
        .unwrap();
    let mut v = verdict("REAL-5", "malicious", true);
    v.evidence_seqs.clear();
    assert_eq!(
        ledger.record_verdict(v),
        Err(LedgerError::MissingEvidence("REAL-5".into()))
    );
}

#[test]
fn ledger_incomplete_analysis_never_becomes_a_score() {
    let mut ledger = Ledger::new();
    ledger
        .add_sample(real_sample(
            "REAL-6",
            GroundTruth::AnalystReviewed,
            "malicious",
        ))
        .unwrap();
    ledger
        .record_verdict(verdict("REAL-6", "incomplete", false))
        .unwrap();
    let report = ledger.report();
    assert_eq!(report.scored, 0);
    assert_eq!(report.unscored_incomplete, 1);
    assert_eq!(report.tp, 0);
    assert_eq!(report.fp, 0);
    assert!(!report.metrics_available);
}

#[test]
fn ledger_reviewed_samples_produce_reproducible_confusion_matrix() {
    let mut ledger = Ledger::new();
    for (id, gt, expected) in [
        ("REAL-7", GroundTruth::AnalystReviewed, "malicious"),
        ("REAL-8", GroundTruth::ThreatIntelVerified, "malicious"),
        ("REAL-9", GroundTruth::AnalystReviewed, "clean"),
        ("REAL-10", GroundTruth::AnalystReviewed, "clean"),
    ] {
        ledger.add_sample(real_sample(id, gt, expected)).unwrap();
    }
    ledger
        .record_verdict(verdict("REAL-7", "malicious", true))
        .unwrap();
    ledger
        .record_verdict(verdict("REAL-8", "clean", true))
        .unwrap();
    ledger
        .record_verdict(verdict("REAL-9", "malicious", true))
        .unwrap();
    ledger
        .record_verdict(verdict("REAL-10", "clean", true))
        .unwrap();

    let report = ledger.report();
    assert_eq!(
        (report.tp, report.fp, report.false_negative, report.tn),
        (1, 1, 1, 1)
    );
    assert_eq!(report.precision_ppm, 500_000);
    assert_eq!(report.recall_ppm, 500_000);
    assert!(report.metrics_available);
    assert_eq!(ledger.to_json(), ledger.to_json());
    assert!(ledger.to_json().contains("\"schema\":\"PANOL1\""));
}
