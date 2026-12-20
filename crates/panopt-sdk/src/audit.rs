//! 单次判定审计链（0.21.0 / PANOPT-AUDIT1）。
//!
//! ## 它解决什么
//!
//! `ledger` 回答「这个样本能不能进入统计」，`release` 回答「三平台发布是否一致」，
//! 但它们都不回答一个日常研究问题：**眼前这条报告是怎么来的，事后有没有被改过？**
//! 本模块把一次 `Engine::scan()` 的输入、预算、证据、CAPE 轨迹、判定全字段与报告指纹
//! 串成 SHA-256 哈希链，导出为可归档的 `PANOPT-AUDIT1` JSON：
//!
//! - `verify()`：只做**包内自洽**校验——重算每一步哈希、复核判定全字段与报告指纹。
//!   没有密钥，因此**不抵抗敌手刻意伪造**；它防的是误改、截断、字段漂移和半套篡改。
//! - `replay()`：要求调用方提供**原始样本字节**，用链中预算在全新 `Engine` 上重扫，
//!   比对 SHA-256、报告全字段与 `release::report_fingerprint`。这才是「结论与实际分析一致」。
//!
//! ## 诚实边界（先读）
//!
//! - 审计链**不是数字签名**；不下载、不引入、不执行任何真实恶意样本。
//! - 模拟事件仍是 `attempted`；`Incomplete` 样本也可以被审计，且不会伪装成 clean。
//! - `Engine::scan()` 有 verdict 缓存。导审计必须用新 `Engine`，缓存报告会被拒绝，
//!   否则「结论怎么来的」会变成「缓存里旧结论是什么」。
//! - SHA-256 复用 `corpus` 的纯 std 实现（完整性校验，非密码学安全承诺）。
//! - 复用 `release::report_fingerprint`，让 G8、发布回放与审计链共用同一把尺子。

use crate::corpus::sha256_hex;
use crate::engine::Engine;
use crate::release::{report_fingerprint, ABI_VERSION};
use crate::report::Report;
use panopt_core::budget::{Budget, Usage};
use panopt_core::event::esc;
use panopt_core::verdict::{Evidence, Label, Verdict};
use std::fmt;

/// 稳定 schema。字段顺序固定，canonical JSON 逐字节可比较。
pub const SCHEMA: &str = "PANOPT-AUDIT1";
/// 生成器标识（写入链首步，随 crate 版本走；旧报告仍可自洽复核）。
pub const GENERATOR: &str = concat!("panopt-audit/", env!("CARGO_PKG_VERSION"));

// ---------------------------------------------------------------- 错误

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    Chain(String),
    Parse(String),
    Input(String),
    Replay(String),
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Chain(s) => write!(f, "审计链错误: {s}"),
            Self::Parse(s) => write!(f, "审计清单解析失败: {s}"),
            Self::Input(s) => write!(f, "审计输入错误: {s}"),
            Self::Replay(s) => write!(f, "审计回放失败: {s}"),
        }
    }
}

impl std::error::Error for AuditError {}

// ---------------------------------------------------------------- 记录结构

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetRecord {
    pub fuel: u64,
    pub wall_ms: u64,
    pub mem_bytes: u64,
}

impl From<Budget> for BudgetRecord {
    fn from(b: Budget) -> Self {
        Self {
            fuel: b.fuel,
            wall_ms: b.wall_ms,
            mem_bytes: b.mem_bytes as u64,
        }
    }
}

impl BudgetRecord {
    pub fn to_budget(&self) -> Result<Budget, AuditError> {
        let mem_bytes = usize::try_from(self.mem_bytes)
            .map_err(|_| AuditError::Input("mem_bytes 超出宿主 usize 范围".into()))?;
        Ok(Budget {
            fuel: self.fuel,
            wall_ms: self.wall_ms,
            mem_bytes,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageRecord {
    pub fuel_used: u64,
    pub virtual_ms: u64,
    pub mem_used: u64,
}

impl From<Usage> for UsageRecord {
    fn from(u: Usage) -> Self {
        Self {
            fuel_used: u.fuel_used,
            virtual_ms: u.virtual_ms,
            mem_used: u.mem_used as u64,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceRecord {
    pub seq: u64,
    pub api: String,
    pub detail: String,
}

impl From<&Evidence> for EvidenceRecord {
    fn from(e: &Evidence) -> Self {
        Self {
            seq: e.seq,
            api: e.api.clone(),
            detail: e.detail.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerdictRecord {
    pub label: String,
    pub confidence: u8,
    pub score: u16,
    pub attack: Vec<String>,
    pub mbc: Vec<String>,
    pub evidence: Vec<EvidenceRecord>,
    pub ioc: Vec<String>,
    pub api_coverage: u8,
    pub incomplete_reason: Option<String>,
}

impl From<&Verdict> for VerdictRecord {
    fn from(v: &Verdict) -> Self {
        Self {
            label: v.label.as_str().into(),
            confidence: v.confidence,
            score: v.score,
            attack: v.attack.clone(),
            mbc: v.mbc.clone(),
            evidence: v.evidence.iter().map(EvidenceRecord::from).collect(),
            ioc: v.ioc.clone(),
            api_coverage: v.api_coverage,
            incomplete_reason: v.incomplete_reason.clone(),
        }
    }
}

impl VerdictRecord {
    fn to_verdict(&self) -> Result<Verdict, AuditError> {
        let label = match self.label.as_str() {
            "clean" => Label::Clean,
            "suspicious" => Label::Suspicious,
            "malicious" => Label::Malicious,
            "incomplete" => Label::Incomplete,
            other => {
                return Err(AuditError::Parse(format!("未知 label: {other}")));
            }
        };
        Ok(Verdict {
            label,
            confidence: self.confidence,
            score: self.score,
            attack: self.attack.clone(),
            mbc: self.mbc.clone(),
            evidence: self
                .evidence
                .iter()
                .map(|e| Evidence {
                    seq: e.seq,
                    api: e.api.clone(),
                    detail: e.detail.clone(),
                })
                .collect(),
            ioc: self.ioc.clone(),
            api_coverage: self.api_coverage,
            incomplete_reason: self.incomplete_reason.clone(),
        })
    }
}

/// 报告全字段快照。与 `Report` 一一对应；`cape_json` 原样写入，供 replay 与指纹复核。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportRecord {
    pub verdict: VerdictRecord,
    pub file_kind: String,
    pub emulated: bool,
    pub event_count: usize,
    pub usage: UsageRecord,
    pub stop_reason: String,
    pub complete: bool,
    pub dumps: usize,
    pub instructions: u64,
    pub cape_json: String,
    pub notes: Vec<String>,
    /// 0.25.0 / WP3.5：环境欺骗披露进入审计链。
    ///
    /// 审计链的用途是「单次判定可复核」—— 如果链里不含「这个判定有多少证据
    /// 来自编造环境」，复核者就无法判断结论的适用边界。`PANOPT-AUDIT1`
    /// 因此**扩展**三个字段；旧归档（0.21.0–0.24.0 导出）会因缺字段被
    /// `parse` 明确拒绝，而不是静默按 0 复核 —— 后者才是危险的。
    pub spoofed_events: u32,
    pub spoofed_override_events: u32,
    pub spoofed_builtin_events: u32,
    /// 0.27.0 / WP3.7：命中但未实现的 opcode（hex）。旧归档缺此字段会被明确拒绝。
    pub unsupported_opcodes: Vec<String>,
}

impl From<&Report> for ReportRecord {
    fn from(r: &Report) -> Self {
        Self {
            verdict: VerdictRecord::from(&r.verdict),
            file_kind: r.file_kind.clone(),
            emulated: r.emulated,
            event_count: r.event_count,
            usage: UsageRecord::from(r.usage),
            stop_reason: r.stop_reason.clone(),
            complete: r.complete,
            dumps: r.dumps,
            instructions: r.instructions,
            cape_json: r.cape_json.clone(),
            notes: r.notes.clone(),
            spoofed_events: r.spoofed_events,
            spoofed_override_events: r.spoofed_override_events,
            spoofed_builtin_events: r.spoofed_builtin_events,
            unsupported_opcodes: r.unsupported_opcodes.clone(),
        }
    }
}

impl ReportRecord {
    fn to_report(&self) -> Result<Report, AuditError> {
        Ok(Report {
            verdict: self.verdict.to_verdict()?,
            file_kind: self.file_kind.clone(),
            emulated: self.emulated,
            event_count: self.event_count,
            usage: Usage {
                fuel_used: self.usage.fuel_used,
                virtual_ms: self.usage.virtual_ms,
                mem_used: usize::try_from(self.usage.mem_used)
                    .map_err(|_| AuditError::Parse("usage.mem_used 超出宿主 usize 范围".into()))?,
            },
            stop_reason: self.stop_reason.clone(),
            complete: self.complete,
            dumps: self.dumps,
            instructions: self.instructions,
            cape_json: self.cape_json.clone(),
            notes: self.notes.clone(),
            spoofed_events: self.spoofed_events,
            spoofed_override_events: self.spoofed_override_events,
            spoofed_builtin_events: self.spoofed_builtin_events,
            unsupported_opcodes: self.unsupported_opcodes.clone(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainStep {
    /// 稳定步骤名：`generator` / `input` / `budget` / `evidence N` / `cape` / `verdict` /
    /// `report` / `fingerprint`。
    pub kind: String,
    /// `0x` + 64 位小写十六进制 SHA-256。
    pub digest: String,
}

/// `PANOPT-AUDIT1` 稳定清单。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditChain {
    pub schema: String,
    pub generator: String,
    pub abi_version: String,
    pub input_sha256: String,
    pub input_size: usize,
    pub budget: BudgetRecord,
    pub report: ReportRecord,
    pub report_fingerprint: String,
    pub steps: Vec<ChainStep>,
    pub chain_digest: String,
}

impl AuditChain {
    /// 从一次真实扫描构造审计链。缓存报告被拒绝：它不回答「这次怎么来的」。
    pub fn from_scan(input: &[u8], budget: Budget, report: &Report) -> Result<Self, AuditError> {
        if report.stop_reason == "cached" {
            return Err(AuditError::Chain(
                "缓存报告不能作为审计源，请用新 Engine 重扫".into(),
            ));
        }
        let mut chain = Self {
            schema: SCHEMA.into(),
            generator: GENERATOR.into(),
            abi_version: ABI_VERSION.into(),
            input_sha256: sha256_hex(input),
            input_size: input.len(),
            budget: BudgetRecord::from(budget),
            report: ReportRecord::from(report),
            report_fingerprint: format!("0x{:016x}", report_fingerprint(report)),
            steps: Vec::new(),
            chain_digest: String::new(),
        };
        chain.rebuild_chain()?;
        Ok(chain)
    }

    fn expected_payloads(&self) -> Vec<(String, String)> {
        let v = &self.report.verdict;
        let arr = |items: &[String]| -> String {
            format!(
                "[{}]",
                items.iter().map(|s| q(s)).collect::<Vec<_>>().join(",")
            )
        };
        let incomplete = match &v.incomplete_reason {
            Some(s) => q(s),
            None => "null".into(),
        };
        let cape_hash = sha256_hex(self.report.cape_json.as_bytes());

        let mut out = vec![
            (
                "generator".into(),
                format!("generator|{}|{}", q(&self.generator), q(&self.abi_version)),
            ),
            (
                "input".into(),
                format!("input|{}|{}", q(&self.input_sha256), self.input_size),
            ),
            (
                "budget".into(),
                format!(
                    "budget|{}|{}|{}",
                    self.budget.fuel, self.budget.wall_ms, self.budget.mem_bytes
                ),
            ),
        ];
        for (i, e) in v.evidence.iter().enumerate() {
            out.push((
                format!("evidence {i}"),
                format!("evidence|{}|{}|{}", e.seq, q(&e.api), q(&e.detail)),
            ));
        }
        out.push((
            "cape".into(),
            format!("cape|{}|{}", self.report.cape_json.len(), q(&cape_hash)),
        ));
        out.push((
            "verdict".into(),
            format!(
                "verdict|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                q(&v.label),
                v.confidence,
                v.score,
                arr(&v.attack),
                arr(&v.mbc),
                arr(&v.ioc),
                v.api_coverage,
                incomplete,
                v.evidence.len()
            ),
        ));
        out.push((
            "report".into(),
            format!(
                "report|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                q(&self.report.file_kind),
                self.report.emulated,
                self.report.event_count,
                self.report.usage.fuel_used,
                self.report.usage.virtual_ms,
                self.report.usage.mem_used,
                q(&self.report.stop_reason),
                self.report.complete,
                self.report.dumps,
                self.report.instructions,
                arr(&self.report.notes),
                self.report.cape_json.len(),
                self.report.spoofed_events,
                self.report.spoofed_override_events,
                self.report.spoofed_builtin_events,
                arr(&self.report.unsupported_opcodes)
            ),
        ));
        out.push((
            "fingerprint".into(),
            format!("fingerprint|{}", q(&self.report_fingerprint)),
        ));
        out
    }

    fn rebuild_chain(&mut self) -> Result<(), AuditError> {
        let payloads = self.expected_payloads();
        let mut prev = [0u8; 32];
        self.steps.clear();
        for (kind, payload) in payloads {
            let mut data = Vec::with_capacity(32 + payload.len());
            data.extend_from_slice(&prev);
            data.extend_from_slice(payload.as_bytes());
            let digest = crate::corpus::sha256(&data);
            self.steps.push(ChainStep {
                kind,
                digest: q_hex(&digest),
            });
            prev = digest;
        }
        self.chain_digest = q_hex(&prev);
        Ok(())
    }

    /// 包内自洽校验。无密钥，**不抵抗敌手伪造**；语义是「字段与哈希链一致」。
    pub fn verify(&self) -> VerifyReport {
        let mut mismatches = Vec::new();
        if self.schema != SCHEMA {
            mismatches.push(format!("schema 漂移: {}", self.schema));
        }
        if !self.generator.starts_with("panopt-audit/") {
            mismatches.push(format!("生成器标识非法: {}", self.generator));
        }
        if self.abi_version != ABI_VERSION {
            mismatches.push(format!("C ABI 版本错误: {}", self.abi_version));
        }

        let mut copy = self.clone();
        if let Err(e) = copy.rebuild_chain() {
            mismatches.push(e.to_string());
        } else if self.steps.len() != copy.steps.len() {
            mismatches.push(format!(
                "链步数漂移: 清单 {} / 重算 {}",
                self.steps.len(),
                copy.steps.len()
            ));
        } else {
            for (i, (got, want)) in self.steps.iter().zip(&copy.steps).enumerate() {
                if got.kind != want.kind {
                    mismatches.push(format!("链步 {i} 名称漂移: {} -> {}", want.kind, got.kind));
                }
                if got.digest != want.digest {
                    mismatches.push(format!("链步 {i} ({}) 摘要漂移", got.kind));
                }
            }
        }
        if self.chain_digest != copy.chain_digest {
            mismatches.push("chain_digest 漂移".into());
        }

        match self.report.to_report() {
            Ok(r) => {
                let live = format!("0x{:016x}", report_fingerprint(&r));
                if live != self.report_fingerprint {
                    mismatches.push(format!(
                        "report_fingerprint 漂移: 重算 {live} / 清单 {}",
                        self.report_fingerprint
                    ));
                }
            }
            Err(e) => mismatches.push(e.to_string()),
        }

        VerifyReport {
            schema: SCHEMA.into(),
            ok: mismatches.is_empty(),
            steps: self.steps.len(),
            chain_digest: self.chain_digest.clone(),
            report_fingerprint: self.report_fingerprint.clone(),
            mismatches,
        }
    }

    /// 用原始样本字节在**全新 Engine** 上重扫。比对输入哈希、预算、报告全字段与公共指纹。
    pub fn replay(&self, input: &[u8]) -> Result<ReplayReport, AuditError> {
        let mut mismatches = Vec::new();
        let actual_hash = sha256_hex(input);
        if actual_hash != self.input_sha256 {
            mismatches.push(format!(
                "输入 SHA-256 不符: 实际 {actual_hash} / 清单 {}",
                self.input_sha256
            ));
        }
        if input.len() != self.input_size {
            mismatches.push(format!(
                "输入长度不符: 实际 {} / 清单 {}",
                input.len(),
                self.input_size
            ));
        }
        let vr = self.verify();
        if !vr.ok {
            mismatches.extend(vr.mismatches);
        }

        let budget = match self.budget.to_budget() {
            Ok(b) => b,
            Err(e) => {
                mismatches.push(e.to_string());
                return Ok(ReplayReport {
                    schema: SCHEMA.into(),
                    ok: false,
                    input_sha256: actual_hash,
                    recorded_fingerprint: self.report_fingerprint.clone(),
                    live_fingerprint: String::new(),
                    chain_digest: self.chain_digest.clone(),
                    mismatches,
                });
            }
        };

        // 新 Engine：绝不吃 verdict 缓存；缓存命中会让「复核」退化成「复读旧结论」。
        let live = Engine::new().scan(input, budget);
        if live.stop_reason == "cached" {
            mismatches.push("回放命中缓存，无法证明本次分析".into());
        }
        let live_fingerprint = format!("0x{:016x}", report_fingerprint(&live));
        if live_fingerprint != self.report_fingerprint {
            mismatches.push(format!(
                "报告指纹不符: 回放 {live_fingerprint} / 清单 {}",
                self.report_fingerprint
            ));
        }
        if ReportRecord::from(&live) != self.report {
            mismatches.push("报告全字段回放不一致".into());
        }

        Ok(ReplayReport {
            schema: SCHEMA.into(),
            ok: mismatches.is_empty(),
            input_sha256: actual_hash,
            recorded_fingerprint: self.report_fingerprint.clone(),
            live_fingerprint,
            chain_digest: self.chain_digest.clone(),
            mismatches,
        })
    }
}

// ---------------------------------------------------------------- 报告结构

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub schema: String,
    pub ok: bool,
    pub steps: usize,
    pub chain_digest: String,
    pub report_fingerprint: String,
    pub mismatches: Vec<String>,
}

impl VerifyReport {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"schema\":\"{}\",\"ok\":{},\"steps\":{},\"chain_digest\":\"{}\",\
             \"report_fingerprint\":\"{}\",\"mismatches\":{}}}",
            esc(&self.schema),
            self.ok,
            self.steps,
            esc(&self.chain_digest),
            esc(&self.report_fingerprint),
            arr(&self.mismatches),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayReport {
    pub schema: String,
    pub ok: bool,
    pub input_sha256: String,
    pub recorded_fingerprint: String,
    pub live_fingerprint: String,
    pub chain_digest: String,
    pub mismatches: Vec<String>,
}

impl ReplayReport {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"schema\":\"{}\",\"ok\":{},\"input_sha256\":\"{}\",\
             \"recorded_fingerprint\":\"{}\",\"live_fingerprint\":\"{}\",\
             \"chain_digest\":\"{}\",\"mismatches\":{}}}",
            esc(&self.schema),
            self.ok,
            esc(&self.input_sha256),
            esc(&self.recorded_fingerprint),
            esc(&self.live_fingerprint),
            esc(&self.chain_digest),
            arr(&self.mismatches),
        )
    }
}

// ---------------------------------------------------------------- JSON 输出

fn q(s: &str) -> String {
    format!("\"{}\"", esc(s))
}

fn q_hex(bytes: &[u8]) -> String {
    format!("0x{}", sha256_hex(bytes))
}

fn arr(v: &[String]) -> String {
    format!("[{}]", v.iter().map(|s| q(s)).collect::<Vec<_>>().join(","))
}

impl BudgetRecord {
    fn to_json(&self) -> String {
        format!(
            "{{\"fuel\":{},\"wall_ms\":{},\"mem_bytes\":{}}}",
            self.fuel, self.wall_ms, self.mem_bytes
        )
    }
}

impl UsageRecord {
    fn to_json(&self) -> String {
        format!(
            "{{\"fuel_used\":{},\"virtual_ms\":{},\"mem_used\":{}}}",
            self.fuel_used, self.virtual_ms, self.mem_used
        )
    }
}

impl EvidenceRecord {
    fn to_json(&self) -> String {
        format!(
            "{{\"seq\":{},\"api\":\"{}\",\"detail\":\"{}\"}}",
            self.seq,
            esc(&self.api),
            esc(&self.detail)
        )
    }
}

impl VerdictRecord {
    fn to_json(&self) -> String {
        let incomplete = match &self.incomplete_reason {
            Some(s) => q(s),
            None => "null".into(),
        };
        let evidence: Vec<String> = self.evidence.iter().map(EvidenceRecord::to_json).collect();
        format!(
            "{{\"label\":\"{}\",\"confidence\":{},\"score\":{},\"attack\":{},\
             \"mbc\":{},\"evidence\":[{}],\"ioc\":{},\"api_coverage\":{},\
             \"incomplete_reason\":{}}}",
            esc(&self.label),
            self.confidence,
            self.score,
            arr(&self.attack),
            arr(&self.mbc),
            evidence.join(","),
            arr(&self.ioc),
            self.api_coverage,
            incomplete,
        )
    }
}

impl ReportRecord {
    fn to_json(&self) -> String {
        format!(
            "{{\"verdict\":{},\"file_kind\":\"{}\",\"emulated\":{},\"event_count\":{},\
             \"usage\":{},\"stop_reason\":\"{}\",\"complete\":{},\"dumps\":{},\
             \"instructions\":{},\"cape_json\":\"{}\",\"notes\":{},\
             \"spoofed_events\":{},\"spoofed_override_events\":{},\"spoofed_builtin_events\":{},\
             \"unsupported_opcodes\":{}}}",
            self.verdict.to_json(),
            esc(&self.file_kind),
            self.emulated,
            self.event_count,
            self.usage.to_json(),
            esc(&self.stop_reason),
            self.complete,
            self.dumps,
            self.instructions,
            esc(&self.cape_json),
            arr(&self.notes),
            self.spoofed_events,
            self.spoofed_override_events,
            self.spoofed_builtin_events,
            arr(&self.unsupported_opcodes),
        )
    }
}

impl AuditChain {
    /// 稳定 JSON：字段顺序与数组顺序全部固定，逐字节可比较。
    pub fn to_json(&self) -> String {
        let steps: Vec<String> = self
            .steps
            .iter()
            .map(|s| {
                format!(
                    "{{\"kind\":\"{}\",\"digest\":\"{}\"}}",
                    esc(&s.kind),
                    esc(&s.digest)
                )
            })
            .collect();
        format!(
            "{{\"schema\":\"{}\",\"generator\":\"{}\",\"abi_version\":\"{}\",\
             \"input_sha256\":\"{}\",\"input_size\":{},\"budget\":{},\"report\":{},\
             \"report_fingerprint\":\"{}\",\"steps\":[{}],\"chain_digest\":\"{}\"}}",
            esc(&self.schema),
            esc(&self.generator),
            esc(&self.abi_version),
            esc(&self.input_sha256),
            self.input_size,
            self.budget.to_json(),
            self.report.to_json(),
            esc(&self.report_fingerprint),
            steps.join(","),
            esc(&self.chain_digest),
        )
    }
}

// ---------------------------------------------------------------- JSON 解析（严格子集）

#[derive(Debug, Clone)]
enum J {
    Str(String),
    Num(String),
    Bool(bool),
    Null,
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

fn get<'a>(obj: &'a [(String, J)], key: &str) -> Result<&'a J, AuditError> {
    let mut found = None;
    for (k, v) in obj {
        if k == key {
            if found.is_some() {
                return Err(AuditError::Parse(format!("重复字段 {key}")));
            }
            found = Some(v);
        }
    }
    found.ok_or_else(|| AuditError::Parse(format!("缺少字段 {key}")))
}

fn as_obj(j: &J) -> Result<&[(String, J)], AuditError> {
    match j {
        J::Obj(o) => Ok(o),
        _ => Err(AuditError::Parse("期望对象".into())),
    }
}

fn as_str(j: &J) -> Result<&str, AuditError> {
    match j {
        J::Str(s) => Ok(s),
        _ => Err(AuditError::Parse("期望字符串".into())),
    }
}

fn as_u64(j: &J) -> Result<u64, AuditError> {
    match j {
        J::Num(s) => s
            .parse()
            .map_err(|_| AuditError::Parse("数字超出 u64 范围".into())),
        _ => Err(AuditError::Parse("期望无符号整数".into())),
    }
}

fn as_bool(j: &J) -> Result<bool, AuditError> {
    match j {
        J::Bool(b) => Ok(*b),
        _ => Err(AuditError::Parse("期望布尔值".into())),
    }
}

fn as_str_vec(j: &J) -> Result<Vec<String>, AuditError> {
    match j {
        J::Arr(items) => items
            .iter()
            .map(|v| match v {
                J::Str(s) => Ok(s.clone()),
                _ => Err(AuditError::Parse("数组元素必须是字符串".into())),
            })
            .collect(),
        _ => Err(AuditError::Parse("期望字符串数组".into())),
    }
}

impl BudgetRecord {
    fn parse(j: &J) -> Result<Self, AuditError> {
        let o = as_obj(j)?;
        Ok(Self {
            fuel: as_u64(get(o, "fuel")?)?,
            wall_ms: as_u64(get(o, "wall_ms")?)?,
            mem_bytes: as_u64(get(o, "mem_bytes")?)?,
        })
    }
}

impl UsageRecord {
    fn parse(j: &J) -> Result<Self, AuditError> {
        let o = as_obj(j)?;
        Ok(Self {
            fuel_used: as_u64(get(o, "fuel_used")?)?,
            virtual_ms: as_u64(get(o, "virtual_ms")?)?,
            mem_used: as_u64(get(o, "mem_used")?)?,
        })
    }
}

impl EvidenceRecord {
    fn parse(j: &J) -> Result<Self, AuditError> {
        let o = as_obj(j)?;
        Ok(Self {
            seq: as_u64(get(o, "seq")?)?,
            api: as_str(get(o, "api")?)?.into(),
            detail: as_str(get(o, "detail")?)?.into(),
        })
    }
}

impl VerdictRecord {
    fn parse(j: &J) -> Result<Self, AuditError> {
        let o = as_obj(j)?;
        let incomplete_reason = match get(o, "incomplete_reason")? {
            J::Null => None,
            J::Str(s) => Some(s.clone()),
            _ => {
                return Err(AuditError::Parse(
                    "incomplete_reason 必须是字符串或 null".into(),
                ))
            }
        };
        let evidence = match get(o, "evidence")? {
            J::Arr(items) => items
                .iter()
                .map(EvidenceRecord::parse)
                .collect::<Result<Vec<_>, _>>()?,
            _ => return Err(AuditError::Parse("evidence 必须是数组".into())),
        };
        Ok(Self {
            label: as_str(get(o, "label")?)?.into(),
            confidence: as_u64(get(o, "confidence")?)? as u8,
            score: as_u64(get(o, "score")?)? as u16,
            attack: as_str_vec(get(o, "attack")?)?,
            mbc: as_str_vec(get(o, "mbc")?)?,
            evidence,
            ioc: as_str_vec(get(o, "ioc")?)?,
            api_coverage: as_u64(get(o, "api_coverage")?)? as u8,
            incomplete_reason,
        })
    }
}

impl ReportRecord {
    fn parse(j: &J) -> Result<Self, AuditError> {
        let o = as_obj(j)?;
        Ok(Self {
            verdict: VerdictRecord::parse(get(o, "verdict")?)?,
            file_kind: as_str(get(o, "file_kind")?)?.into(),
            emulated: as_bool(get(o, "emulated")?)?,
            event_count: as_u64(get(o, "event_count")?)? as usize,
            usage: UsageRecord::parse(get(o, "usage")?)?,
            stop_reason: as_str(get(o, "stop_reason")?)?.into(),
            complete: as_bool(get(o, "complete")?)?,
            dumps: as_u64(get(o, "dumps")?)? as usize,
            instructions: as_u64(get(o, "instructions")?)?,
            cape_json: as_str(get(o, "cape_json")?)?.into(),
            notes: as_str_vec(get(o, "notes")?)?,
            spoofed_events: as_u64(get(o, "spoofed_events")?)? as u32,
            spoofed_override_events: as_u64(get(o, "spoofed_override_events")?)? as u32,
            spoofed_builtin_events: as_u64(get(o, "spoofed_builtin_events")?)? as u32,
            unsupported_opcodes: as_str_vec(get(o, "unsupported_opcodes")?)?,
        })
    }
}

impl ChainStep {
    fn parse(j: &J) -> Result<Self, AuditError> {
        let o = as_obj(j)?;
        Ok(Self {
            kind: as_str(get(o, "kind")?)?.into(),
            digest: as_str(get(o, "digest")?)?.into(),
        })
    }
}

impl AuditChain {
    /// 从 canonical JSON 解析。字段重复、乱序、多余空白、未知字段都会被 round-trip 拒绝。
    pub fn parse(text: &str) -> Result<Self, AuditError> {
        let mut p = JsonParser::new(text);
        let value = p.value()?;
        p.ws();
        if !p.eof() {
            return Err(AuditError::Parse("尾部有多余内容".into()));
        }
        let o = as_obj(&value)?;
        let schema = as_str(get(o, "schema")?)?.to_string();
        if schema != SCHEMA {
            return Err(AuditError::Parse(format!(
                "schema 不匹配: {schema}（期望 {SCHEMA}）"
            )));
        }
        let steps = match get(o, "steps")? {
            J::Arr(items) => items
                .iter()
                .map(ChainStep::parse)
                .collect::<Result<Vec<_>, _>>()?,
            _ => return Err(AuditError::Parse("steps 必须是数组".into())),
        };
        let chain = Self {
            schema,
            generator: as_str(get(o, "generator")?)?.into(),
            abi_version: as_str(get(o, "abi_version")?)?.into(),
            input_sha256: as_str(get(o, "input_sha256")?)?.into(),
            input_size: as_u64(get(o, "input_size")?)? as usize,
            budget: BudgetRecord::parse(get(o, "budget")?)?,
            report: ReportRecord::parse(get(o, "report")?)?,
            report_fingerprint: as_str(get(o, "report_fingerprint")?)?.into(),
            steps,
            chain_digest: as_str(get(o, "chain_digest")?)?.into(),
        };
        if chain.to_json() != text {
            return Err(AuditError::Parse(
                "审计清单非 canonical（字段顺序/空白/未知字段漂移）".into(),
            ));
        }
        Ok(chain)
    }
}

/// JSON 最大嵌套深度。`value()` 递归解析数组/对象，不受限时一个
/// `[[[[…]]]]` 就能打穿调用栈（0.47.0 实测 depth≈50000 触发 SIGABRT）。
/// 审计链 schema 合法深度最多四层（steps → 对象 / report → verdict →
/// evidence），64 对合法输入宽松到不可能误伤，对恶意构造足以 fail-closed 拒绝。
const MAX_JSON_DEPTH: usize = 64;

struct JsonParser<'a> {
    s: &'a [u8],
    i: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            s: s.as_bytes(),
            i: 0,
            depth: 0,
        }
    }

    fn eof(&self) -> bool {
        self.i >= self.s.len()
    }

    fn ws(&mut self) {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }

    fn take(&mut self) -> Result<u8, AuditError> {
        let b = *self
            .s
            .get(self.i)
            .ok_or_else(|| AuditError::Parse("JSON 意外结束".into()))?;
        self.i += 1;
        Ok(b)
    }

    fn expect(&mut self, b: u8) -> Result<(), AuditError> {
        let got = self.take()?;
        if got != b {
            return Err(AuditError::Parse(format!(
                "期望 '{}' 得到 '{}'",
                b as char, got as char
            )));
        }
        Ok(())
    }

    fn string(&mut self) -> Result<String, AuditError> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let b = self.take()?;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = self.take()?;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let mut code = 0u32;
                            for _ in 0..4 {
                                let h = self.take()? as char;
                                code = code * 16
                                    + h.to_digit(16)
                                        .ok_or_else(|| AuditError::Parse("\\u 非法".into()))?;
                            }
                            out.push(
                                char::from_u32(code)
                                    .ok_or_else(|| AuditError::Parse("\\u 非法码点".into()))?,
                            );
                        }
                        _ => return Err(AuditError::Parse("非法转义".into())),
                    }
                }
                b if b < 0x20 => return Err(AuditError::Parse("字符串含控制字符".into())),
                b if b < 0x80 => out.push(b as char),
                _ => {
                    self.i -= 1;
                    let rest = std::str::from_utf8(&self.s[self.i..])
                        .map_err(|_| AuditError::Parse("非法 UTF-8".into()))?;
                    let c = rest
                        .chars()
                        .next()
                        .ok_or_else(|| AuditError::Parse("非法 UTF-8".into()))?;
                    out.push(c);
                    self.i += c.len_utf8();
                }
            }
        }
    }

    fn number(&mut self) -> Result<J, AuditError> {
        let start = self.i;
        while self.i < self.s.len() && self.s[self.i].is_ascii_digit() {
            self.i += 1;
        }
        if start == self.i {
            return Err(AuditError::Parse("数字为空".into()));
        }
        Ok(J::Num(
            std::str::from_utf8(&self.s[start..self.i])
                .map_err(|_| AuditError::Parse("数字非法 UTF-8".into()))?
                .to_string(),
        ))
    }

    fn value(&mut self) -> Result<J, AuditError> {
        self.ws();
        match self.take()? {
            b'"' => {
                self.i -= 1;
                Ok(J::Str(self.string()?))
            }
            b'[' => {
                self.enter()?;
                let out = self.array_body()?;
                self.depth -= 1;
                Ok(out)
            }
            b'{' => {
                self.enter()?;
                let out = self.object_body()?;
                self.depth -= 1;
                Ok(out)
            }
            b't' => {
                self.expect(b'r')?;
                self.expect(b'u')?;
                self.expect(b'e')?;
                Ok(J::Bool(true))
            }
            b'f' => {
                self.expect(b'a')?;
                self.expect(b'l')?;
                self.expect(b's')?;
                self.expect(b'e')?;
                Ok(J::Bool(false))
            }
            b'n' => {
                self.expect(b'u')?;
                self.expect(b'l')?;
                self.expect(b'l')?;
                Ok(J::Null)
            }
            b'0'..=b'9' => {
                self.i -= 1;
                self.number()
            }
            _ => Err(AuditError::Parse(
                "只支持字符串/数字/布尔/null/数组/对象".into(),
            )),
        }
    }

    /// 进入一层容器：先自增深度并检查上限，超限即 fail-closed。
    fn enter(&mut self) -> Result<(), AuditError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(AuditError::Parse(format!(
                "JSON 嵌套深度超过上限 {MAX_JSON_DEPTH}"
            )));
        }
        Ok(())
    }

    fn array_body(&mut self) -> Result<J, AuditError> {
        let mut out = Vec::new();
        self.ws();
        if self.s.get(self.i) == Some(&b']') {
            self.i += 1;
            return Ok(J::Arr(out));
        }
        loop {
            out.push(self.value()?);
            self.ws();
            match self.take()? {
                b',' => continue,
                b']' => return Ok(J::Arr(out)),
                _ => return Err(AuditError::Parse("数组分隔符非法".into())),
            }
        }
    }

    fn object_body(&mut self) -> Result<J, AuditError> {
        let mut out = Vec::new();
        self.ws();
        if self.s.get(self.i) == Some(&b'}') {
            self.i += 1;
            return Ok(J::Obj(out));
        }
        loop {
            self.ws();
            let k = self.string()?;
            self.ws();
            self.expect(b':')?;
            let v = self.value()?;
            out.push((k, v));
            self.ws();
            match self.take()? {
                b',' => continue,
                b'}' => return Ok(J::Obj(out)),
                _ => return Err(AuditError::Parse("对象分隔符非法".into())),
            }
        }
    }
}

// ---------------------------------------------------------------- 单测

#[cfg(test)]
mod tests {
    use super::*;
    use panopt_core::event::GuestOs;
    use panopt_os::fixtures::{self, SampleKind};

    fn sample() -> Vec<u8> {
        fixtures::build(SampleKind::Injection, GuestOs::Windows)
    }

    fn chain() -> AuditChain {
        let input = sample();
        let budget = Budget::research_default();
        let report = Engine::new().scan(&input, budget);
        AuditChain::from_scan(&input, budget, &report).expect("生成审计链")
    }

    #[test]
    fn a1_from_scan_is_deterministic_and_self_consistent() {
        let a = chain();
        let b = chain();
        assert_eq!(a.to_json(), b.to_json(), "同输入审计清单必须逐字节一致");
        assert_eq!(a.chain_digest, b.chain_digest);
        let v = a.verify();
        assert!(v.ok, "自家审计链必须自洽: {:?}", v.mismatches);
        assert_eq!(v.steps, a.steps.len());
        assert!(v.to_json().contains("\"ok\":true"));
    }

    #[test]
    fn a2_verify_detects_input_budget_evidence_verdict_cape_and_fingerprint_tamper() {
        let base = chain();

        let mut t = base.clone();
        t.input_sha256 = "0".repeat(64);
        assert!(!t.verify().ok, "输入哈希篡改必须失败");

        let mut t = base.clone();
        t.budget.fuel ^= 1;
        assert!(!t.verify().ok, "预算篡改必须失败");

        let mut t = base.clone();
        t.report.verdict.evidence[0].api.push('x');
        let v = t.verify();
        assert!(!v.ok);
        assert!(v.mismatches.iter().any(|m| m.contains("链步")));

        let mut t = base.clone();
        t.report.verdict.label = "clean".into();
        assert!(!t.verify().ok, "判定标签篡改必须失败");

        let mut t = base.clone();
        t.report.cape_json.push(' ');
        assert!(!t.verify().ok, "CAPE 轨迹篡改必须失败");

        let mut t = base.clone();
        t.report_fingerprint = "0xdeadbeefdeadbeef".into();
        assert!(!t.verify().ok, "报告指纹篡改必须失败");

        let mut t = base.clone();
        t.chain_digest = "0xdeadbeefdeadbeef".into();
        assert!(t
            .verify()
            .mismatches
            .iter()
            .any(|m| m.contains("chain_digest")));

        let mut t = base;
        t.steps[0].digest = "0xdeadbeefdeadbeef".into();
        assert!(!t.verify().ok, "单步摘要篡改必须失败");
    }

    #[test]
    fn a3_replay_with_original_sample_succeeds_and_wrong_sample_fails() {
        let c = chain();
        let r = c.replay(&sample()).expect("回放可执行");
        assert!(r.ok, "原始样本回放必须通过: {:?}", r.mismatches);
        assert_eq!(r.recorded_fingerprint, r.live_fingerprint);
        assert!(r.to_json().contains("\"ok\":true"));

        let wrong = fixtures::build(SampleKind::Clean, GuestOs::Windows);
        let bad = c.replay(&wrong).expect("错误样本仍应产出报告");
        assert!(!bad.ok);
        assert!(bad.mismatches.iter().any(|m| m.contains("SHA-256")));
        assert!(bad.mismatches.iter().any(|m| m.contains("指纹")));
    }

    #[test]
    fn a4_parse_enforces_canonical_json_and_schema() {
        let c = chain();
        let text = c.to_json();
        let parsed = AuditChain::parse(&text).expect("自家 JSON 必须可解析");
        assert_eq!(parsed, c);
        assert_eq!(parsed.to_json(), text);

        let wrong = text.replace(SCHEMA, "PANOPT-AUDIT0");
        assert!(AuditChain::parse(&wrong).is_err());

        let spaced = format!("  {text}\n");
        assert!(
            AuditChain::parse(&spaced).is_err(),
            "canonical 不允许外部空白"
        );

        let reordered = text.replacen(
            "{\"schema\":\"PANOPT-AUDIT1\"",
            "{\"generator\":\"panopt-audit/x\",\"schema\":\"PANOPT-AUDIT1\"",
            1,
        );
        assert!(AuditChain::parse(&reordered).is_err());
    }

    /// 0.47.0 / REG-012：深层嵌套 JSON 曾把递归解析器打成栈溢出（SIGABRT）。
    /// 必须返回 Err（fail-closed），不能 panic 也不能耗尽调用栈。
    #[test]
    fn reg_012_audit_parse_rejects_excessive_json_nesting_without_stack_overflow() {
        // 远超 MAX_JSON_DEPTH(64)，但远小于会打穿默认 8MB 栈的 ~50k 层。
        let deep_arr = format!("{}{}", "[".repeat(500), "]".repeat(500));
        let err = AuditChain::parse(&deep_arr).expect_err("深层数组必须被拒绝");
        assert!(
            err.to_string().contains("嵌套深度"),
            "错误信息应说明深度超限: {err}"
        );

        let deep_obj = format!("{}1{}", "{\"a\":".repeat(500), "}".repeat(500));
        let err = AuditChain::parse(&deep_obj).expect_err("深层对象必须被拒绝");
        assert!(err.to_string().contains("嵌套深度"), "{err}");

        // 边界值：恰好 64 层容器应当被接受（深度上限不误伤）。
        let ok_arr = format!("{}{}", "[".repeat(64), "]".repeat(64));
        // 结构不匹配 schema 会被后续字段校验拒绝，但不得是「深度超限」。
        let err = AuditChain::parse(&ok_arr).expect_err("顶层非对象应被 schema 校验拒绝");
        assert!(
            !err.to_string().contains("嵌套深度"),
            "64 层不应触发深度上限: {err}"
        );
    }

    #[test]
    fn a5_cached_report_is_rejected_as_audit_source() {
        let input = sample();
        let e = Engine::new();
        let _ = e.scan(&input, Budget::research_default());
        let cached = e.scan(&input, Budget::research_default());
        assert_eq!(cached.stop_reason, "cached");
        let err = AuditChain::from_scan(&input, Budget::research_default(), &cached)
            .expect_err("缓存报告不得作为审计源");
        assert!(matches!(err, AuditError::Chain(_)));
    }

    #[test]
    fn a6_verify_and_replay_json_are_stable() {
        let c = chain();
        let v = c.verify();
        assert_eq!(v.to_json(), v.to_json());
        let r = c.replay(&sample()).unwrap();
        assert_eq!(r.to_json(), r.to_json());
        assert!(r.to_json().contains("\"input_sha256\":\""));
        assert!(v.to_json().contains("\"report_fingerprint\":\"0x"));
    }
}
