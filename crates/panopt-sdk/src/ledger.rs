//! 样本准入与判定账本（0.18.0 / H2-WP2.3 第二层基础设施）。
//!
//! **诚实边界（先读）**：
//! - 本模块不存储、不下载、不执行任何真实样本字节。它只管理**准入记录、哈希、
//!   授权/隔离证据与逐条判定记录**，让未来在隔离 VM 里接入真实样本时不会静默污染结论。
//! - `PANOC1` 合成语料可以进入账本，但固定标记为 `SyntheticPoc`：`seed_kind` 仍然
//!   **不是 ground truth**，`metrics_available` 必须为 `false`，绝不计算检出率/误报率。
//! - 只有 `ground_truth` 为 `AnalystReviewed` / `ThreatIntelVerified` 且 `complete=true`
//!   的判定才进入 TP/FP/FN/TN 统计；未批准、隔离证据不足、哈希不符、执行不完整的样本
//!   一律 fail-closed，不伪装成“已复核”。
//! - SHA-256 沿用 `crate::corpus::sha256_hex`，只有 64 位小写十六进制形式进入账本；
//!   JSON 字段顺序固定，CI 可直接 golden diff。

use crate::corpus::{CorpusManifest, SOURCE_SYNTHETIC};
use std::collections::BTreeMap;
use std::fmt;

/// 样本准入账本 schema。与 `PANOC1` 清单分开版本化，避免破坏 0.17.0 已冻结的清单。
pub const SCHEMA: &str = "PANOL1";
/// 账本报告 schema。
pub const REPORT_SCHEMA: &str = "PANOR1";
/// 账本工具标识。
pub const TOOL: &str = "panopt-ledger/0.18.0";
/// 合成语料内部授权标识（不是法律许可，只表示本项目内可分析）。
pub const SYNTHETIC_LICENSE: &str = "internal-synthetic";

const HEX: &[u8; 16] = b"0123456789abcdef";

// ---------------------------------------------------------------- 枚举

/// 样本安全等级。真实样本必须带隔离证据；合成样本不需要。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafetyTier {
    /// 本地合成 PoC 或其确定性变异，未接触真实恶意代码。
    Synthetic,
    /// 来源合法且已去标记的良性真实样本。
    BenignReal,
    /// 受控恶意样本；只允许在隔离 VM 内由人工审批后进入。
    ControlledMalware,
}

impl SafetyTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Synthetic => "synthetic",
            Self::BenignReal => "benign_real",
            Self::ControlledMalware => "controlled_malware",
        }
    }
}

/// ground truth 状态。合成形态标签只能落在 `SyntheticPoc`，不能冒充人工结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroundTruth {
    /// 尚无真值，不能计入任何检出统计。
    Unlabeled,
    /// 合成 PoC 的形态继承标签；**不是 ground truth**。
    SyntheticPoc,
    /// 分析员逐条复核过。
    AnalystReviewed,
    /// 威胁情报来源确认。
    ThreatIntelVerified,
}

impl GroundTruth {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unlabeled => "unlabeled",
            Self::SyntheticPoc => "synthetic_poc",
            Self::AnalystReviewed => "analyst_reviewed",
            Self::ThreatIntelVerified => "threat_intel_verified",
        }
    }

    /// 只有人工复核 / 情报确认的状态才允许参与检出统计。
    fn scoreable(self) -> bool {
        matches!(self, Self::AnalystReviewed | Self::ThreatIntelVerified)
    }
}

// ---------------------------------------------------------------- 错误

/// 账本 fail-closed 错误。所有错误都指向「不许把未验证的东西记成已验证」。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerError {
    EmptyField(&'static str),
    InvalidSha256,
    InvalidSafetyTier(String),
    InvalidGroundTruth(String),
    InvalidLabel(String),
    RealSampleNeedsIsolation,
    SyntheticCannotCarryGroundTruth,
    NotApproved(String),
    DuplicateSample(String),
    UnknownSample(String),
    HashMismatch(String),
    MissingEvidence(String),
    CompleteLabelMismatch,
    InvalidRange(&'static str),
    NotSyntheticOnly,
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyField(k) => write!(f, "字段 {k} 不能为空"),
            Self::InvalidSha256 => write!(f, "sha256 必须是 64 位小写十六进制"),
            Self::InvalidSafetyTier(s) => write!(f, "未知 safety_tier: {s}"),
            Self::InvalidGroundTruth(s) => write!(f, "未知 ground_truth: {s}"),
            Self::InvalidLabel(s) => write!(f, "未知判定标签: {s}"),
            Self::RealSampleNeedsIsolation => {
                write!(f, "真实样本缺少 VM 隔离 / 断网 / 哈希校验证据")
            }
            Self::SyntheticCannotCarryGroundTruth => {
                write!(f, "合成样本的形态标签不是 ground truth")
            }
            Self::NotApproved(id) => write!(f, "样本 {id} 未获批准，不能记录判定"),
            Self::DuplicateSample(id) => write!(f, "样本 {id} 已在准入清单中，禁止覆盖"),
            Self::UnknownSample(id) => write!(f, "样本 {id} 不在准入清单中"),
            Self::HashMismatch(id) => write!(f, "样本 {id} 的判定哈希与准入哈希不符"),
            Self::MissingEvidence(id) => write!(f, "样本 {id} 的威胁判定没有证据序号"),
            Self::CompleteLabelMismatch => {
                write!(f, "complete 与 label=incomplete 自相矛盾")
            }
            Self::InvalidRange(k) => write!(f, "字段 {k} 超出允许范围"),
            Self::NotSyntheticOnly => write!(f, "只能从 synthetic_only=true 的清单构建账本"),
        }
    }
}

// ---------------------------------------------------------------- 类型

/// 隔离 / 授权证据。真实样本三项必须同时为真；任何一项缺失都拒绝入账。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IsolationEvidence {
    pub vm_isolated: bool,
    pub network_denied: bool,
    pub hash_verified: bool,
}

impl IsolationEvidence {
    /// 合成样本用：不声称做了 VM 隔离。
    pub fn synthetic() -> Self {
        Self {
            vm_isolated: false,
            network_denied: false,
            hash_verified: true,
        }
    }

    /// 真实样本最低准入证据。
    pub fn verified_vm() -> Self {
        Self {
            vm_isolated: true,
            network_denied: true,
            hash_verified: true,
        }
    }

    fn complete_for_real(self) -> bool {
        self.vm_isolated && self.network_denied && self.hash_verified
    }
}

/// 单条样本准入记录。**不存字节**，只存稳定标识与证据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SampleRecord {
    pub id: String,
    pub sha256: String,
    /// 来源描述（内部生成 / 情报来源 / 客户委托编号等）。
    pub source: String,
    /// 授权或许可标识；空值一律拒绝。
    pub license: String,
    pub safety_tier: SafetyTier,
    pub ground_truth: GroundTruth,
    /// 真值标签：clean / suspicious / malicious；未复核样本必须为空。
    pub expected_label: String,
    /// 人工审批；未批准样本不允许记录判定。
    pub approved: bool,
    pub isolation: IsolationEvidence,
}

impl SampleRecord {
    fn validate(&self) -> Result<(), LedgerError> {
        if self.id.is_empty() {
            return Err(LedgerError::EmptyField("id"));
        }
        if self.source.is_empty() {
            return Err(LedgerError::EmptyField("source"));
        }
        if self.license.is_empty() {
            return Err(LedgerError::EmptyField("license"));
        }
        if !valid_sha256(&self.sha256) {
            return Err(LedgerError::InvalidSha256);
        }
        if self.safety_tier != SafetyTier::Synthetic && !self.isolation.complete_for_real() {
            return Err(LedgerError::RealSampleNeedsIsolation);
        }
        if self.ground_truth == GroundTruth::SyntheticPoc && !self.expected_label.is_empty() {
            return Err(LedgerError::SyntheticCannotCarryGroundTruth);
        }
        if self.ground_truth.scoreable() && !valid_expected_label(&self.expected_label) {
            return Err(LedgerError::InvalidLabel(self.expected_label.clone()));
        }
        Ok(())
    }
}

/// 单条判定记录。通过 `Ledger::record_verdict` 入账，不允许手工绕过校验。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerdictRecord {
    pub sample_id: String,
    pub sample_sha256: String,
    /// clean / suspicious / malicious / incomplete。
    pub label: String,
    pub confidence: u8,
    /// 0..=100 的 ABI 覆盖率百分比。
    pub api_coverage: u8,
    pub complete: bool,
    /// 证据链里的 `seq`；威胁判定必须至少一条。
    pub evidence_seqs: Vec<u64>,
    pub ruleset_version: String,
    pub engine_version: String,
    /// quick / research / replay 等可复核执行档位。
    pub profile: String,
}

/// 判定账本。样本用 `BTreeMap` 保证 JSON 稳定；判定按入账顺序输出。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ledger {
    pub schema: String,
    pub tool: String,
    pub samples: BTreeMap<String, SampleRecord>,
    pub verdicts: Vec<VerdictRecord>,
}

impl Ledger {
    pub fn new() -> Self {
        Self {
            schema: SCHEMA.into(),
            tool: TOOL.into(),
            samples: BTreeMap::new(),
            verdicts: Vec::new(),
        }
    }

    /// 从 `PANOC1` 合成清单构建只读账本。清单必须 `synthetic_only=true`，
    /// 每条来源必须是 `synthetic`，否则 fail-closed。
    pub fn from_synthetic_corpus(manifest: &CorpusManifest) -> Result<Self, LedgerError> {
        if !manifest.synthetic_only {
            return Err(LedgerError::NotSyntheticOnly);
        }
        let mut ledger = Self::new();
        for e in &manifest.entries {
            if e.source != SOURCE_SYNTHETIC {
                return Err(LedgerError::NotSyntheticOnly);
            }
            let sample = SampleRecord {
                id: e.id.clone(),
                sha256: e.sha256.clone(),
                source: e.source.clone(),
                license: SYNTHETIC_LICENSE.into(),
                safety_tier: SafetyTier::Synthetic,
                ground_truth: GroundTruth::SyntheticPoc,
                expected_label: String::new(),
                approved: true,
                isolation: IsolationEvidence::synthetic(),
            };
            sample.validate()?;
            ledger.add_sample(sample)?;
        }
        Ok(ledger)
    }

    /// 加入一条准入记录。重复 id 视为冲突，不静默覆盖。
    pub fn add_sample(&mut self, sample: SampleRecord) -> Result<(), LedgerError> {
        sample.validate()?;
        if self.samples.contains_key(&sample.id) {
            return Err(LedgerError::DuplicateSample(sample.id.clone()));
        }
        self.samples.insert(sample.id.clone(), sample);
        Ok(())
    }

    /// 记录一条判定。样本必须已批准、哈希一致；威胁判定必须有证据序号。
    pub fn record_verdict(&mut self, verdict: VerdictRecord) -> Result<(), LedgerError> {
        validate_verdict_shape(&verdict)?;
        let sample = self
            .samples
            .get(&verdict.sample_id)
            .ok_or_else(|| LedgerError::UnknownSample(verdict.sample_id.clone()))?;
        if sample.sha256 != verdict.sample_sha256 {
            return Err(LedgerError::HashMismatch(verdict.sample_id.clone()));
        }
        if !sample.approved {
            return Err(LedgerError::NotApproved(verdict.sample_id.clone()));
        }
        if threat(&verdict.label) && verdict.evidence_seqs.is_empty() {
            return Err(LedgerError::MissingEvidence(verdict.sample_id.clone()));
        }
        self.verdicts.push(verdict);
        Ok(())
    }

    /// 复核整本账本：用于手工构造或反序列化后的自检。
    pub fn validate(&self) -> Result<(), LedgerError> {
        if self.schema != SCHEMA || self.tool != TOOL {
            return Err(LedgerError::InvalidRange("schema_or_tool"));
        }
        for sample in self.samples.values() {
            sample.validate()?;
        }
        for verdict in &self.verdicts {
            validate_verdict_shape(verdict)?;
            let sample = self
                .samples
                .get(&verdict.sample_id)
                .ok_or_else(|| LedgerError::UnknownSample(verdict.sample_id.clone()))?;
            if sample.sha256 != verdict.sample_sha256 {
                return Err(LedgerError::HashMismatch(verdict.sample_id.clone()));
            }
            if !sample.approved {
                return Err(LedgerError::NotApproved(verdict.sample_id.clone()));
            }
            if threat(&verdict.label) && verdict.evidence_seqs.is_empty() {
                return Err(LedgerError::MissingEvidence(verdict.sample_id.clone()));
            }
        }
        Ok(())
    }

    /// 逐条可复核统计报告；合成 / 未复核 / 不完整样本一律不评分。
    pub fn report(&self) -> LedgerReport {
        let mut by_id: BTreeMap<&str, &VerdictRecord> = BTreeMap::new();
        for v in &self.verdicts {
            by_id.entry(&v.sample_id).or_insert(v);
        }
        let mut r = LedgerReport {
            schema: REPORT_SCHEMA.into(),
            total_samples: self.samples.len(),
            synthetic_samples: 0,
            real_samples: 0,
            verdicts: self.verdicts.len(),
            scored: 0,
            unscored_synthetic: 0,
            unscored_unlabeled: 0,
            unscored_not_approved: 0,
            unscored_no_verdict: 0,
            unscored_incomplete: 0,
            tp: 0,
            fp: 0,
            false_negative: 0,
            tn: 0,
            precision_ppm: 0,
            recall_ppm: 0,
            metrics_available: false,
        };
        for (id, sample) in &self.samples {
            if sample.safety_tier == SafetyTier::Synthetic {
                r.synthetic_samples += 1;
            } else {
                r.real_samples += 1;
            }
            if sample.safety_tier == SafetyTier::Synthetic
                || sample.ground_truth == GroundTruth::SyntheticPoc
            {
                r.unscored_synthetic += 1;
                continue;
            }
            if !sample.ground_truth.scoreable() {
                r.unscored_unlabeled += 1;
                continue;
            }
            if !sample.approved {
                r.unscored_not_approved += 1;
                continue;
            }
            let Some(v) = by_id.get(id.as_str()) else {
                r.unscored_no_verdict += 1;
                continue;
            };
            if !v.complete || v.label == "incomplete" {
                r.unscored_incomplete += 1;
                continue;
            }
            r.scored += 1;
            let expected_threat = threat(&sample.expected_label);
            let actual_threat = threat(&v.label);
            match (expected_threat, actual_threat) {
                (true, true) => r.tp += 1,
                (false, true) => r.fp += 1,
                (true, false) => r.false_negative += 1,
                (false, false) => r.tn += 1,
            }
        }
        if r.tp + r.fp > 0 {
            r.precision_ppm = (r.tp as u64 * 1_000_000) / (r.tp + r.fp) as u64;
        }
        if r.tp + r.false_negative > 0 {
            r.recall_ppm = (r.tp as u64 * 1_000_000) / (r.tp + r.false_negative) as u64;
        }
        r.metrics_available = r.scored > 0;
        r
    }

    /// 稳定 JSON：字段顺序固定，样本按 id 排序，判定按入账顺序。
    pub fn to_json(&self) -> String {
        let samples: Vec<String> = self
            .samples
            .values()
            .map(|s| {
                format!(
                    "{{\"id\":\"{}\",\"sha256\":\"{}\",\"source\":\"{}\",\"license\":\"{}\",\"safety_tier\":\"{}\",\"ground_truth\":\"{}\",\"expected_label\":\"{}\",\"approved\":{},\"isolation\":{{\"vm_isolated\":{},\"network_denied\":{},\"hash_verified\":{}}}}}",
                    esc(&s.id),
                    esc(&s.sha256),
                    esc(&s.source),
                    esc(&s.license),
                    s.safety_tier.as_str(),
                    s.ground_truth.as_str(),
                    esc(&s.expected_label),
                    s.approved,
                    s.isolation.vm_isolated,
                    s.isolation.network_denied,
                    s.isolation.hash_verified,
                )
            })
            .collect();
        let verdicts: Vec<String> = self
            .verdicts
            .iter()
            .map(|v| {
                format!(
                    "{{\"sample_id\":\"{}\",\"sample_sha256\":\"{}\",\"label\":\"{}\",\"confidence\":{},\"api_coverage\":{},\"complete\":{},\"evidence_seqs\":[{}],\"ruleset_version\":\"{}\",\"engine_version\":\"{}\",\"profile\":\"{}\"}}",
                    esc(&v.sample_id),
                    esc(&v.sample_sha256),
                    esc(&v.label),
                    v.confidence,
                    v.api_coverage,
                    v.complete,
                    v.evidence_seqs
                        .iter()
                        .map(|n| n.to_string())
                        .collect::<Vec<_>>()
                        .join(","),
                    esc(&v.ruleset_version),
                    esc(&v.engine_version),
                    esc(&v.profile),
                )
            })
            .collect();
        format!(
            "{{\"schema\":\"{}\",\"tool\":\"{}\",\"samples\":[{}],\"verdicts\":[{}]}}",
            esc(&self.schema),
            esc(&self.tool),
            samples.join(","),
            verdicts.join(","),
        )
    }
}

impl Default for Ledger {
    fn default() -> Self {
        Self::new()
    }
}

/// 逐条可复核统计报告。所有比率用 ppm 整数表达，避免浮点 JSON 漂移。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerReport {
    pub schema: String,
    pub total_samples: usize,
    pub synthetic_samples: usize,
    pub real_samples: usize,
    pub verdicts: usize,
    pub scored: usize,
    pub unscored_synthetic: usize,
    pub unscored_unlabeled: usize,
    pub unscored_not_approved: usize,
    pub unscored_no_verdict: usize,
    pub unscored_incomplete: usize,
    pub tp: usize,
    pub fp: usize,
    pub false_negative: usize,
    pub tn: usize,
    pub precision_ppm: u64,
    pub recall_ppm: u64,
    pub metrics_available: bool,
}

impl LedgerReport {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"schema\":\"{}\",\"total_samples\":{},\"synthetic_samples\":{},\"real_samples\":{},\"verdicts\":{},\"scored\":{},\"unscored\":{{\"synthetic\":{},\"unlabeled\":{},\"not_approved\":{},\"no_verdict\":{},\"incomplete\":{}}},\"tp\":{},\"fp\":{},\"fn\":{},\"tn\":{},\"precision_ppm\":{},\"recall_ppm\":{},\"metrics_available\":{}}}",
            esc(&self.schema),
            self.total_samples,
            self.synthetic_samples,
            self.real_samples,
            self.verdicts,
            self.scored,
            self.unscored_synthetic,
            self.unscored_unlabeled,
            self.unscored_not_approved,
            self.unscored_no_verdict,
            self.unscored_incomplete,
            self.tp,
            self.fp,
            self.false_negative,
            self.tn,
            self.precision_ppm,
            self.recall_ppm,
            self.metrics_available,
        )
    }
}

// ---------------------------------------------------------------- 内部工具

fn valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| HEX.contains(&b))
}

fn valid_expected_label(s: &str) -> bool {
    matches!(s, "clean" | "suspicious" | "malicious")
}

/// `suspicious` 与 `malicious` 都算检出；`incomplete` 永远不算结论。
fn threat(label: &str) -> bool {
    matches!(label, "suspicious" | "malicious")
}

fn validate_verdict_shape(v: &VerdictRecord) -> Result<(), LedgerError> {
    if v.sample_id.is_empty()
        || v.ruleset_version.is_empty()
        || v.engine_version.is_empty()
        || v.profile.is_empty()
    {
        return Err(LedgerError::EmptyField("verdict_metadata"));
    }
    if !valid_sha256(&v.sample_sha256) {
        return Err(LedgerError::InvalidSha256);
    }
    if !matches!(
        v.label.as_str(),
        "clean" | "suspicious" | "malicious" | "incomplete"
    ) {
        return Err(LedgerError::InvalidLabel(v.label.clone()));
    }
    if v.confidence > 100 || v.api_coverage > 100 {
        return Err(LedgerError::InvalidRange("confidence_or_coverage"));
    }
    if v.complete && v.label == "incomplete" {
        return Err(LedgerError::CompleteLabelMismatch);
    }
    if !v.complete && v.label != "incomplete" {
        return Err(LedgerError::CompleteLabelMismatch);
    }
    Ok(())
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

// ---------------------------------------------------------------- 单测

#[cfg(test)]
mod tests {
    use super::*;
    use crate::corpus::CorpusManifest;

    fn sha(n: u8) -> String {
        (0..32).map(|_| format!("{n:02x}")).collect()
    }

    fn real_sample(id: &str, ground_truth: GroundTruth, expected: &str) -> SampleRecord {
        SampleRecord {
            id: id.into(),
            sha256: sha(7),
            source: "analyst-lab".into(),
            license: "internal-review".into(),
            safety_tier: SafetyTier::ControlledMalware,
            ground_truth,
            expected_label: expected.into(),
            approved: true,
            isolation: IsolationEvidence::verified_vm(),
        }
    }

    fn verdict(id: &str, label: &str, complete: bool, seqs: &[u64]) -> VerdictRecord {
        VerdictRecord {
            sample_id: id.into(),
            sample_sha256: sha(7),
            label: label.into(),
            confidence: 90,
            api_coverage: 80,
            complete,
            evidence_seqs: seqs.to_vec(),
            ruleset_version: "rules/1".into(),
            engine_version: "0.18.0".into(),
            profile: "research".into(),
        }
    }

    #[test]
    fn l1_synthetic_corpus_never_scores() {
        let (manifest, _) = CorpusManifest::generate(2026, 24);
        let ledger = Ledger::from_synthetic_corpus(&manifest).unwrap();
        ledger.validate().unwrap();
        let report = ledger.report();
        assert_eq!(report.synthetic_samples, 24);
        assert_eq!(report.real_samples, 0);
        assert_eq!(report.unscored_synthetic, 24);
        assert!(!report.metrics_available);
        assert_eq!(report.scored, 0);
        assert!(report.to_json().contains("\"metrics_available\":false"));
    }

    #[test]
    fn l2_real_sample_requires_vm_isolation_and_approval() {
        let mut sample = real_sample("R-1", GroundTruth::AnalystReviewed, "malicious");
        sample.isolation.network_denied = false;
        let mut ledger = Ledger::new();
        assert_eq!(
            ledger.add_sample(sample),
            Err(LedgerError::RealSampleNeedsIsolation)
        );

        let mut sample = real_sample("R-2", GroundTruth::AnalystReviewed, "malicious");
        sample.approved = false;
        let mut ledger = Ledger::new();
        ledger.add_sample(sample).unwrap();
        assert_eq!(
            ledger.record_verdict(verdict("R-2", "malicious", true, &[3])),
            Err(LedgerError::NotApproved("R-2".into()))
        );
    }

    #[test]
    fn l3_hash_mismatch_and_unknown_sample_are_rejected() {
        let mut ledger = Ledger::new();
        ledger
            .add_sample(real_sample(
                "R-3",
                GroundTruth::ThreatIntelVerified,
                "malicious",
            ))
            .unwrap();
        let mut v = verdict("R-3", "malicious", true, &[4]);
        v.sample_sha256 = sha(9);
        assert_eq!(
            ledger.record_verdict(v),
            Err(LedgerError::HashMismatch("R-3".into()))
        );
        assert_eq!(
            ledger.record_verdict(verdict("R-404", "clean", true, &[])),
            Err(LedgerError::UnknownSample("R-404".into()))
        );
    }

    #[test]
    fn l4_threat_needs_evidence_and_incomplete_never_scores() {
        let mut ledger = Ledger::new();
        ledger
            .add_sample(real_sample(
                "R-4",
                GroundTruth::AnalystReviewed,
                "malicious",
            ))
            .unwrap();
        assert_eq!(
            ledger.record_verdict(verdict("R-4", "malicious", true, &[])),
            Err(LedgerError::MissingEvidence("R-4".into()))
        );
        ledger
            .record_verdict(verdict("R-4", "incomplete", false, &[]))
            .unwrap();
        let report = ledger.report();
        assert_eq!(report.scored, 0);
        assert_eq!(report.unscored_incomplete, 1);
        assert!(!report.metrics_available);
    }

    #[test]
    fn l5_reviewed_samples_produce_stable_confusion_matrix() {
        let mut ledger = Ledger::new();
        ledger
            .add_sample(real_sample(
                "R-5",
                GroundTruth::AnalystReviewed,
                "malicious",
            ))
            .unwrap();
        ledger
            .add_sample(real_sample(
                "R-6",
                GroundTruth::ThreatIntelVerified,
                "malicious",
            ))
            .unwrap();
        ledger
            .add_sample(real_sample("R-7", GroundTruth::AnalystReviewed, "clean"))
            .unwrap();
        ledger
            .add_sample(real_sample("R-8", GroundTruth::AnalystReviewed, "clean"))
            .unwrap();
        ledger
            .record_verdict(verdict("R-5", "malicious", true, &[1, 2]))
            .unwrap();
        ledger
            .record_verdict(verdict("R-6", "clean", true, &[]))
            .unwrap();
        ledger
            .record_verdict(verdict("R-7", "malicious", true, &[9]))
            .unwrap();
        ledger
            .record_verdict(verdict("R-8", "clean", true, &[]))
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
    }

    #[test]
    fn l6_synthetic_label_cannot_become_ground_truth() {
        let mut sample = real_sample("R-9", GroundTruth::SyntheticPoc, "");
        sample.safety_tier = SafetyTier::Synthetic;
        sample.expected_label = "malicious".into();
        let mut ledger = Ledger::new();
        assert_eq!(
            ledger.add_sample(sample),
            Err(LedgerError::SyntheticCannotCarryGroundTruth)
        );
    }

    #[test]
    fn l7_complete_label_contradiction_is_rejected() {
        let mut ledger = Ledger::new();
        ledger
            .add_sample(real_sample(
                "R-10",
                GroundTruth::AnalystReviewed,
                "malicious",
            ))
            .unwrap();
        assert_eq!(
            ledger.record_verdict(verdict("R-10", "incomplete", true, &[])),
            Err(LedgerError::CompleteLabelMismatch)
        );
        assert_eq!(
            ledger.record_verdict(verdict("R-10", "clean", false, &[])),
            Err(LedgerError::CompleteLabelMismatch)
        );
    }

    #[test]
    fn l8_non_synthetic_manifest_is_rejected() {
        let (mut manifest, _) = CorpusManifest::generate(1, 4);
        manifest.synthetic_only = false;
        assert_eq!(
            Ledger::from_synthetic_corpus(&manifest),
            Err(LedgerError::NotSyntheticOnly)
        );
    }
}
