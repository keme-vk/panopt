//! 三平台发布清单与 golden 回放（0.20.0 / H2-WP2.7）。
//!
//! ## 它解决什么
//!
//! WP2.7 要求「Linux / Windows / macOS 构建、CLI 冒烟、golden 回放、LICENSE 复核」。
//! 0.2.0 起 `tests/golden.rs` 已有 12 条黄金轨迹，但那是**测试私有**指纹函数，
//! 发布流水线无法在三个宿主上独立回放同一把尺子。本模块把指纹函数提升为公共 API
//! （[`report_fingerprint`]），测试与 CLI 共用它，杜绝「测试一套算法、发布另一套」的漂移。
//!
//! ## 诚实边界（先读）
//!
//! - `PANOPT-REL1` 清单记录的是**同一份宿主无关合成样本**在 `research_default` 预算下的
//!   规范化报告 + CAPE 轨迹指纹。它证明「三平台回放逐字节一致」，**不是检出率**，
//!   也不证明真实恶意样本上的任何能力。
//! - 仓库没有独立 `LICENSE` 文件；许可复核以 `Cargo.toml` 的 `license = "MIT OR Apache-2.0"`
//!   与 `THIRD_PARTY.md` 的 SHA-256 为准。清单**不编造**不存在的 LICENSE 文件。
//! - 本模块不下载、不引入、不执行任何真实样本；三平台构建由 CI matrix 实际执行，
//!   本地只验证 Linux 宿主的可复现性。
//! - SHA-256 复用 `corpus` 的纯 std 实现（完整性校验，非密码学安全承诺）。

use crate::corpus::sha256;
use crate::report::Report;
use panopt_core::budget::Budget;
use panopt_core::util::fnv1a_64;
use panopt_os::fixtures;
use std::fmt;

/// 清单 schema。字段顺序固定，便于 golden diff 与 CI 文本断言。
pub const SCHEMA: &str = "PANOPT-REL1";
/// 生成器标识（随 crate 版本走）。
pub const GENERATOR: &str = concat!("panopt-release/", env!("CARGO_PKG_VERSION"));
/// 冻结的 C ABI 版本：`panopt_version() == 0x000100`，不随 crate 版本递增。
pub const ABI_VERSION: &str = "0x000100";
/// 冻结的双许可声明（来自 workspace `Cargo.toml`）。
pub const LICENSE: &str = "MIT OR Apache-2.0";
/// 许可/第三方依赖清单文件。仓库没有独立 LICENSE 文件，复核此文件即可。
pub const THIRD_PARTY_FILE: &str = "THIRD_PARTY.md";
/// golden 回放使用的预算（与 `tests/golden.rs` 一致）。
pub const BUDGET_LABEL: &str = "research_default";
/// 冻结的三平台发布目标。`macos-latest` 现为 arm64，故 macOS 目标为 aarch64。
pub const TARGETS: &[&str] = &[
    "x86_64-unknown-linux-gnu",
    "x86_64-pc-windows-msvc",
    "aarch64-apple-darwin",
];
/// 冻结的 CLI 冒烟清单：三平台都要能调用这些子命令。
pub const CLI_SMOKE: &[&str] = &[
    "version",
    "fixtures",
    "scan",
    "trace",
    "dump",
    "report",
    "coverage",
    "cpu-diff",
    "backend-verify",
    "corpus",
    "ledger",
    "audit",
    "rules",
    "bench",
    "fuzz",
    "replay",
    "isolate",
    "isolation-probe",
    "drill-crash",
];
/// 冻结的 C ABI 导出符号（ADR 0001 契约）。
pub const C_ABI_SYMBOLS: &[&str] = &["panopt_scan", "panopt_version"];

// ---------------------------------------------------------------- 指纹公共 API

/// 规范化报告指纹：字段顺序固定，集合用 `Debug` 稳定输出，末尾拼整段 CAPE 轨迹。
///
/// 这是 `tests/golden.rs` 原私有 `fingerprint` 的**逐字等价**提升。任何算法改动
/// 都必须同步更新 G8 基线并经 golden diff 评审，否则 12 条基线会立刻失败。
pub fn report_fingerprint(r: &Report) -> u64 {
    let normalized = format!(
        "{}|{}|{}|{:?}|{:?}|{}|{}|{:?}|{}|{}|{}|{}|{}|{}|{}|{:?}|{}",
        r.verdict.label.as_str(),
        r.verdict.confidence,
        r.verdict.score,
        r.verdict.attack,
        r.verdict.mbc,
        r.verdict.evidence.len(),
        r.verdict.api_coverage,
        r.verdict.incomplete_reason,
        r.file_kind,
        r.emulated,
        r.complete,
        r.stop_reason,
        r.instructions,
        r.event_count,
        r.dumps,
        r.notes,
        r.cape_json,
    );
    fnv1a_64(normalized.as_bytes())
}

/// 一条样本的回放指纹。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoldenEntry {
    pub name: String,
    pub fingerprint: u64,
}

/// 回放全部 G8 合成样本（`research_default` 预算）。宿主无关：PE/ELF 加载与执行
/// 全部在用户态完成，不调用宿主 OS 的加载器。
pub fn replay_golden() -> Vec<GoldenEntry> {
    fixtures::all()
        .iter()
        .map(|(name, bytes)| GoldenEntry {
            name: (*name).to_string(),
            fingerprint: report_fingerprint(
                &crate::Engine::new().scan(bytes, Budget::research_default()),
            ),
        })
        .collect()
}

/// 12 条回放指纹的聚合摘要：按固定顺序拼 `name|hex\n` 后 FNV-1a。
pub fn golden_digest(entries: &[GoldenEntry]) -> u64 {
    let mut text = String::new();
    for e in entries {
        text.push_str(&e.name);
        text.push('|');
        text.push_str(&format!("{:016x}", e.fingerprint));
        text.push('\n');
    }
    fnv1a_64(text.as_bytes())
}

// ---------------------------------------------------------------- 清单结构

/// 发布错误。区分 schema / 版本 / ABI / golden / 许可 / 目标集，便于 CI 定位。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseError {
    Schema(String),
    Version(String),
    Abi(String),
    License(String),
    Golden(String),
    ThirdParty(String),
    Targets(String),
    Contract(String),
    Parse(String),
}

impl fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Schema(s) => write!(f, "schema 错误: {s}"),
            Self::Version(s) => write!(f, "版本错误: {s}"),
            Self::Abi(s) => write!(f, "C ABI 错误: {s}"),
            Self::License(s) => write!(f, "许可错误: {s}"),
            Self::Golden(s) => write!(f, "golden 回放失败: {s}"),
            Self::ThirdParty(s) => write!(f, "THIRD_PARTY 复核失败: {s}"),
            Self::Targets(s) => write!(f, "目标矩阵错误: {s}"),
            Self::Contract(s) => write!(f, "CLI/符号契约错误: {s}"),
            Self::Parse(s) => write!(f, "清单解析失败: {s}"),
        }
    }
}

/// `PANOPT-REL1` 发布清单。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseManifest {
    pub schema: String,
    pub version: String,
    pub abi_version: String,
    pub license: String,
    pub generator: String,
    pub third_party_file: String,
    pub third_party_sha256: String,
    pub budget: String,
    pub targets: Vec<String>,
    pub cli_smoke: Vec<String>,
    pub c_abi_symbols: Vec<String>,
    pub golden: Vec<GoldenEntry>,
    pub golden_digest: String,
}

impl ReleaseManifest {
    /// 生成清单。调用方传入 `THIRD_PARTY.md` 的实际 SHA-256（十六进制 64 字符），
    /// 模块本身不读文件，保证纯函数与可测试性。
    pub fn generate(third_party_sha256: &str) -> Result<Self, ReleaseError> {
        if third_party_sha256.len() != 64
            || !third_party_sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(ReleaseError::ThirdParty(
                "sha256 必须是 64 位十六进制".into(),
            ));
        }
        let golden = replay_golden();
        let digest = golden_digest(&golden);
        Ok(Self {
            schema: SCHEMA.into(),
            version: env!("CARGO_PKG_VERSION").into(),
            abi_version: ABI_VERSION.into(),
            license: LICENSE.into(),
            generator: GENERATOR.into(),
            third_party_file: THIRD_PARTY_FILE.into(),
            third_party_sha256: third_party_sha256.into(),
            budget: BUDGET_LABEL.into(),
            targets: TARGETS.iter().map(|s| (*s).into()).collect(),
            cli_smoke: CLI_SMOKE.iter().map(|s| (*s).into()).collect(),
            c_abi_symbols: C_ABI_SYMBOLS.iter().map(|s| (*s).into()).collect(),
            golden,
            golden_digest: format!("0x{digest:016x}"),
        })
    }

    /// 只回放 golden：把清单里的每条指纹与当前宿主重新执行的结果比对。
    pub fn verify_golden(&self) -> Result<(), ReleaseError> {
        let live = replay_golden();
        if live.len() != self.golden.len() {
            return Err(ReleaseError::Golden(format!(
                "样本数不符: live={} manifest={}",
                live.len(),
                self.golden.len()
            )));
        }
        for (got, want) in live.iter().zip(&self.golden) {
            if got.name != want.name {
                return Err(ReleaseError::Golden(format!(
                    "样本名漂移: {} -> {}",
                    want.name, got.name
                )));
            }
            if got.fingerprint != want.fingerprint {
                return Err(ReleaseError::Golden(format!(
                    "{}: 回放 0x{:016x} != 清单 0x{:016x}",
                    got.name, got.fingerprint, want.fingerprint
                )));
            }
        }
        let hex = self
            .golden_digest
            .strip_prefix("0x")
            .ok_or_else(|| ReleaseError::Golden("golden_digest 缺 0x 前缀".into()))?;
        let want_digest = u64::from_str_radix(hex, 16)
            .map_err(|_| ReleaseError::Golden("golden_digest 不是 16 位十六进制".into()))?;
        let got_digest = golden_digest(&live);
        if got_digest != want_digest {
            return Err(ReleaseError::Golden(format!(
                "聚合摘要漂移: 回放 0x{got_digest:016x} != 清单 0x{want_digest:016x}"
            )));
        }
        Ok(())
    }

    /// 完整复核：schema / 版本 / ABI / 许可 / 目标 / CLI 契约 + golden + 第三方哈希。
    pub fn verify(&self, third_party_sha256: &str) -> Result<(), ReleaseError> {
        if self.schema != SCHEMA {
            return Err(ReleaseError::Schema(self.schema.clone()));
        }
        if self.version != env!("CARGO_PKG_VERSION") {
            return Err(ReleaseError::Version(self.version.clone()));
        }
        if self.abi_version != ABI_VERSION {
            return Err(ReleaseError::Abi(self.abi_version.clone()));
        }
        if self.license != LICENSE {
            return Err(ReleaseError::License(self.license.clone()));
        }
        if self.third_party_file != THIRD_PARTY_FILE
            || self.third_party_sha256 != third_party_sha256
        {
            return Err(ReleaseError::ThirdParty(self.third_party_sha256.clone()));
        }
        let want_targets: Vec<String> = TARGETS.iter().map(|s| (*s).into()).collect();
        if self.targets != want_targets {
            return Err(ReleaseError::Targets(format!("{:?}", self.targets)));
        }
        let want_cli: Vec<String> = CLI_SMOKE.iter().map(|s| (*s).into()).collect();
        let want_symbols: Vec<String> = C_ABI_SYMBOLS.iter().map(|s| (*s).into()).collect();
        if self.cli_smoke != want_cli || self.c_abi_symbols != want_symbols {
            return Err(ReleaseError::Contract("CLI/ABI 符号清单漂移".into()));
        }
        self.verify_golden()
    }

    /// 稳定 JSON：字段顺序与数组顺序全部固定，逐字节可比较。
    pub fn to_json(&self) -> String {
        fn esc(s: &str) -> String {
            let mut out = String::with_capacity(s.len());
            for c in s.chars() {
                match c {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                    c => out.push(c),
                }
            }
            out
        }
        fn arr(items: &[String]) -> String {
            let body: Vec<String> = items.iter().map(|s| format!("\"{}\"", esc(s))).collect();
            format!("[{}]", body.join(","))
        }
        let golden: Vec<String> = self
            .golden
            .iter()
            .map(|e| {
                format!(
                    "{{\"name\":\"{}\",\"fingerprint\":\"0x{:016x}\"}}",
                    esc(&e.name),
                    e.fingerprint
                )
            })
            .collect();
        format!(
            "{{\"schema\":\"{}\",\"version\":\"{}\",\"abi_version\":\"{}\",\
             \"license\":\"{}\",\"generator\":\"{}\",\"third_party_file\":\"{}\",\
             \"third_party_sha256\":\"{}\",\"budget\":\"{}\",\"targets\":{},\
             \"cli_smoke\":{},\"c_abi_symbols\":{},\"golden\":[{}],\
             \"golden_digest\":\"{}\"}}",
            esc(&self.schema),
            esc(&self.version),
            esc(&self.abi_version),
            esc(&self.license),
            esc(&self.generator),
            esc(&self.third_party_file),
            esc(&self.third_party_sha256),
            esc(&self.budget),
            arr(&self.targets),
            arr(&self.cli_smoke),
            arr(&self.c_abi_symbols),
            golden.join(","),
            esc(&self.golden_digest),
        )
    }

    /// 从 JSON 文本解析清单。用严格子集解析器（只支持字符串/数组/对象），
    /// 未知字段一律拒绝；随后做 canonical round-trip 校验：再序列化必须与原文一致。
    pub fn parse(text: &str) -> Result<Self, ReleaseError> {
        let mut p = JsonParser::new(text);
        let value = p.value()?;
        p.ws();
        if !p.eof() {
            return Err(ReleaseError::Parse("尾部有多余内容".into()));
        }
        let obj = match value {
            J::Obj(o) => o,
            _ => return Err(ReleaseError::Parse("顶层必须是对象".into())),
        };
        let allowed = [
            "schema",
            "version",
            "abi_version",
            "license",
            "generator",
            "third_party_file",
            "third_party_sha256",
            "budget",
            "targets",
            "cli_smoke",
            "c_abi_symbols",
            "golden",
            "golden_digest",
        ];
        let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut get = |key: &str| -> Result<J, ReleaseError> {
            if !allowed.contains(&key) {
                return Err(ReleaseError::Parse(format!("未知字段 {key}")));
            }
            if !seen.insert(key.to_string()) {
                return Err(ReleaseError::Parse(format!("重复字段 {key}")));
            }
            obj.iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.clone())
                .ok_or_else(|| ReleaseError::Parse(format!("缺少字段 {key}")))
        };
        let s = |key: &str, j: &J| -> Result<String, ReleaseError> {
            match j {
                J::Str(v) => Ok(v.clone()),
                _ => Err(ReleaseError::Parse(format!("{key} 必须是字符串"))),
            }
        };
        let a = |key: &str, j: &J| -> Result<Vec<String>, ReleaseError> {
            match j {
                J::Arr(items) => items
                    .iter()
                    .map(|v| match v {
                        J::Str(s) => Ok(s.clone()),
                        _ => Err(ReleaseError::Parse(format!("{key} 数组元素必须是字符串"))),
                    })
                    .collect(),
                _ => Err(ReleaseError::Parse(format!("{key} 必须是数组"))),
            }
        };
        let schema = s("schema", &get("schema")?)?;
        let version = s("version", &get("version")?)?;
        let abi_version = s("abi_version", &get("abi_version")?)?;
        let license = s("license", &get("license")?)?;
        let generator = s("generator", &get("generator")?)?;
        let third_party_file = s("third_party_file", &get("third_party_file")?)?;
        let third_party_sha256 = s("third_party_sha256", &get("third_party_sha256")?)?;
        let budget = s("budget", &get("budget")?)?;
        let targets = a("targets", &get("targets")?)?;
        let cli_smoke = a("cli_smoke", &get("cli_smoke")?)?;
        let c_abi_symbols = a("c_abi_symbols", &get("c_abi_symbols")?)?;
        let golden_j = get("golden")?;
        let golden = match golden_j {
            J::Arr(items) => {
                let mut out = Vec::new();
                for item in items {
                    let eo = match item {
                        J::Obj(o) => o,
                        _ => return Err(ReleaseError::Parse("golden 元素必须是对象".into())),
                    };
                    let mut ekeys = std::collections::BTreeSet::new();
                    for (k, _) in &eo {
                        if k != "name" && k != "fingerprint" {
                            return Err(ReleaseError::Parse(format!("golden 未知字段 {k}")));
                        }
                        if !ekeys.insert(k) {
                            return Err(ReleaseError::Parse(format!("golden 重复字段 {k}")));
                        }
                    }
                    let name = eo
                        .iter()
                        .find(|(k, _)| k == "name")
                        .and_then(|(_, v)| match v {
                            J::Str(x) => Some(x.clone()),
                            _ => None,
                        })
                        .ok_or_else(|| ReleaseError::Parse("golden.name 缺失".into()))?;
                    let fp_text = eo
                        .iter()
                        .find(|(k, _)| k == "fingerprint")
                        .and_then(|(_, v)| match v {
                            J::Str(x) => Some(x.clone()),
                            _ => None,
                        })
                        .ok_or_else(|| ReleaseError::Parse("golden.fingerprint 缺失".into()))?;
                    let fp_body = fp_text
                        .strip_prefix("0x")
                        .ok_or_else(|| ReleaseError::Parse("fingerprint 缺 0x 前缀".into()))?;
                    let fingerprint = u64::from_str_radix(fp_body, 16)
                        .map_err(|_| ReleaseError::Parse("fingerprint 非 16 进制".into()))?;
                    out.push(GoldenEntry { name, fingerprint });
                }
                out
            }
            _ => return Err(ReleaseError::Parse("golden 必须是数组".into())),
        };
        let golden_digest = s("golden_digest", &get("golden_digest")?)?;
        let manifest = Self {
            schema,
            version,
            abi_version,
            license,
            generator,
            third_party_file,
            third_party_sha256,
            budget,
            targets,
            cli_smoke,
            c_abi_symbols,
            golden,
            golden_digest,
        };
        // Canonical round-trip：拒绝乱序、多余空白、多余字段。
        if manifest.to_json() != text.trim() {
            return Err(ReleaseError::Parse(
                "清单非 canonical（字段顺序/空白漂移）".into(),
            ));
        }
        Ok(manifest)
    }
}

// ---------------------------------------------------------------- 三平台交叉核对

/// 三平台交叉核对报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossCheckReport {
    pub ok: bool,
    pub manifests: usize,
    pub targets: Vec<String>,
    pub golden_digest: String,
    pub mismatches: Vec<String>,
}

impl CrossCheckReport {
    pub fn to_json(&self) -> String {
        let targets: Vec<String> = self.targets.iter().map(|s| format!("\"{}\"", s)).collect();
        let mismatches: Vec<String> = self
            .mismatches
            .iter()
            .map(|s| format!("\"{}\"", s.replace('"', "\\\"")))
            .collect();
        format!(
            "{{\"ok\":{},\"manifests\":{},\"targets\":[{}],\
             \"golden_digest\":\"{}\",\"mismatches\":[{}]}}",
            self.ok,
            self.manifests,
            targets.join(","),
            self.golden_digest,
            mismatches.join(","),
        )
    }
}

/// 对 N 份平台清单做交叉核对。参数元组第一项是宿主标识（用于错误信息）。
///
/// 判定条件：每份清单 golden 自检通过；版本 / ABI / golden 摘要 / 目标集完全一致；
/// 目标集恰好覆盖冻结的三平台。`THIRD_PARTY.md` 哈希由调用方在生成时绑定。
pub fn cross_check(items: &[(String, ReleaseManifest)]) -> CrossCheckReport {
    let mut mismatches = Vec::new();
    if items.is_empty() {
        mismatches.push("没有任何平台清单".into());
    }
    for (host, m) in items {
        if let Err(e) = m.verify_golden() {
            mismatches.push(format!("{host}: {e}"));
        }
    }
    if let Some((_, first)) = items.first() {
        for (host, m) in &items[1..] {
            if m.version != first.version {
                mismatches.push(format!("{host}: 版本 {} != {}", m.version, first.version));
            }
            if m.abi_version != first.abi_version {
                mismatches.push(format!(
                    "{host}: ABI {} != {}",
                    m.abi_version, first.abi_version
                ));
            }
            if m.golden_digest != first.golden_digest {
                mismatches.push(format!(
                    "{host}: golden 摘要 {} != {}",
                    m.golden_digest, first.golden_digest
                ));
            }
            if m.golden != first.golden {
                mismatches.push(format!("{host}: golden 明细不一致"));
            }
            if m.targets != first.targets {
                mismatches.push(format!("{host}: 目标矩阵不一致"));
            }
        }
        let want: Vec<String> = TARGETS.iter().map(|s| (*s).into()).collect();
        if first.targets != want {
            mismatches.push(format!("目标矩阵未覆盖冻结的三平台: {:?}", first.targets));
        }
    }
    let digest = items
        .first()
        .map(|(_, m)| m.golden_digest.clone())
        .unwrap_or_default();
    let targets = items
        .first()
        .map(|(_, m)| m.targets.clone())
        .unwrap_or_default();
    let ok = mismatches.is_empty();
    CrossCheckReport {
        ok,
        manifests: items.len(),
        targets,
        golden_digest: digest,
        mismatches,
    }
}

/// 计算 `THIRD_PARTY.md` 文本的 SHA-256 十六进制串（供 CLI 传入 `generate` / `verify`）。
///
/// 行尾规范化：`\r\n` 与孤立 `\r` 统一成 `\n`。三平台 CI 里 git 的 `core.autocrlf`
/// 会让同一份许可清单在 Windows 变成 CRLF；许可**内容**不应因换行符漂移，
/// 否则同一 tag 的发布清单在 Windows 上必然 verify 失败。这是真实的跨平台陷阱。
pub fn third_party_hash(text: &[u8]) -> String {
    let mut normalized = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        match text[i] {
            b'\r' => {
                normalized.push(b'\n');
                if text.get(i + 1) == Some(&b'\n') {
                    i += 1;
                }
            }
            b => normalized.push(b),
        }
        i += 1;
    }
    let digest = sha256(&normalized);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

// ---------------------------------------------------------------- 严格 JSON 子集解析器

#[derive(Debug, Clone)]
enum J {
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

/// JSON 最大嵌套深度。`value()` 递归解析数组/对象，不受限时一个
/// `[[[[…]]]]` 就能打穿调用栈（0.47.0 实测 depth≈50000 触发 SIGABRT）。
/// 本 schema 的合法清单最多两层（`golden` 数组 → 元素对象），64 对合法输入
/// 宽松到不可能误伤，对恶意构造则足以 fail-closed 拒绝。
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
    fn take(&mut self) -> Result<u8, ReleaseError> {
        let b = *self
            .s
            .get(self.i)
            .ok_or_else(|| ReleaseError::Parse("JSON 意外结束".into()))?;
        self.i += 1;
        Ok(b)
    }
    fn expect(&mut self, b: u8) -> Result<(), ReleaseError> {
        let got = self.take()?;
        if got != b {
            return Err(ReleaseError::Parse(format!(
                "期望 '{}' 得到 '{}'",
                b as char, got as char
            )));
        }
        Ok(())
    }
    fn string(&mut self) -> Result<String, ReleaseError> {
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
                                        .ok_or_else(|| ReleaseError::Parse("\\u 非法".into()))?;
                            }
                            out.push(
                                char::from_u32(code)
                                    .ok_or_else(|| ReleaseError::Parse("\\u 非法码点".into()))?,
                            );
                        }
                        _ => return Err(ReleaseError::Parse("非法转义".into())),
                    }
                }
                b if b < 0x20 => return Err(ReleaseError::Parse("字符串含控制字符".into())),
                b if b < 0x80 => out.push(b as char),
                _ => {
                    // 非 ASCII：回退到 str 切片取一个 UTF-8 字符。
                    self.i -= 1;
                    let rest = std::str::from_utf8(&self.s[self.i..])
                        .map_err(|_| ReleaseError::Parse("非法 UTF-8".into()))?;
                    let c = rest
                        .chars()
                        .next()
                        .ok_or_else(|| ReleaseError::Parse("非法 UTF-8".into()))?;
                    out.push(c);
                    self.i += c.len_utf8();
                }
            }
        }
    }
    fn value(&mut self) -> Result<J, ReleaseError> {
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
            _ => Err(ReleaseError::Parse("只支持字符串/数组/对象".into())),
        }
    }

    /// 进入一层容器：先自增深度并检查上限，超限即 fail-closed。
    fn enter(&mut self) -> Result<(), ReleaseError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(ReleaseError::Parse(format!(
                "JSON 嵌套深度超过上限 {MAX_JSON_DEPTH}"
            )));
        }
        Ok(())
    }

    fn array_body(&mut self) -> Result<J, ReleaseError> {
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
                _ => return Err(ReleaseError::Parse("数组分隔符非法".into())),
            }
        }
    }

    fn object_body(&mut self) -> Result<J, ReleaseError> {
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
                _ => return Err(ReleaseError::Parse("对象分隔符非法".into())),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash() -> String {
        third_party_hash(b"panopt third party digest for release test")
    }

    #[test]
    fn public_fingerprint_matches_g8_baseline() {
        let (_, bytes) = fixtures::all()
            .into_iter()
            .find(|(n, _)| n == "injection_windows.exe")
            .expect("fixture 必须存在");
        let r = crate::Engine::new().scan(&bytes, Budget::research_default());
        // 0.26.0 / WP3.5：0xa271_949c_9af1_5a27 → 0xea14_a72d_9ac2_af86。
        // **判定零变化**（malicious / score 810 / evidence 3 / ins 20 / halted 全部不变），
        // 漂移只来自新增的「返回地址哨兵」披露行。与 `tests/golden.rs` 逐条一致。
        assert_eq!(report_fingerprint(&r), 0xea14_a72d_9ac2_af86u64);
    }

    #[test]
    fn replay_is_deterministic_and_covers_all_fixtures() {
        let a = replay_golden();
        let b = replay_golden();
        assert_eq!(a.len(), 12);
        assert_eq!(a, b);
        assert_eq!(golden_digest(&a), golden_digest(&b));
    }

    #[test]
    fn manifest_generate_verify_and_roundtrip() {
        let h = hash();
        let m = ReleaseManifest::generate(&h).expect("生成成功");
        m.verify(&h).expect("自家清单必须复核通过");
        let json = m.to_json();
        let parsed = ReleaseManifest::parse(&json).expect("自家 JSON 必须可解析");
        assert_eq!(parsed, m);
        assert_eq!(parsed.to_json(), json);
        assert!(json.contains("\"schema\":\"PANOPT-REL1\""));
        assert!(json.contains("\"abi_version\":\"0x000100\""));
    }

    #[test]
    fn parse_rejects_unknown_and_duplicate_fields() {
        let json = ReleaseManifest::generate(&hash()).unwrap().to_json();
        let unknown = json.replace("\"schema\"", "\"surprise\":\"x\",\"schema\"");
        assert!(ReleaseManifest::parse(&unknown).is_err());
        let duplicate = json.replacen(
            "\"schema\":\"PANOPT-REL1\"",
            "\"schema\":\"PANOPT-REL1\",\"schema\":\"PANOPT-REL1\"",
            1,
        );
        assert!(ReleaseManifest::parse(&duplicate).is_err());
        // 非 canonical 的字段顺序（末尾追加一个合法字段）也必须被 round-trip 拒绝。
        let reordered = json.replacen("{", "{\"generator\":\"x\",", 1);
        assert!(ReleaseManifest::parse(&reordered).is_err());
    }

    /// 0.47.0 / REG-012：深层嵌套 JSON 曾把递归解析器打成栈溢出（SIGABRT）。
    #[test]
    fn reg_012_release_parse_rejects_excessive_json_nesting_without_stack_overflow() {
        let deep_arr = format!("{}{}", "[".repeat(500), "]".repeat(500));
        let err = ReleaseManifest::parse(&deep_arr).expect_err("深层数组必须被拒绝");
        assert!(
            err.to_string().contains("嵌套深度"),
            "错误信息应说明深度超限: {err}"
        );

        let deep_obj = format!("{}1{}", "{\"a\":".repeat(500), "}".repeat(500));
        let err = ReleaseManifest::parse(&deep_obj).expect_err("深层对象必须被拒绝");
        assert!(err.to_string().contains("嵌套深度"), "{err}");

        // 边界：恰好 64 层不应触发深度上限（随后因字段缺失被拒）。
        let ok_arr = format!("{}{}", "[".repeat(64), "]".repeat(64));
        let err = ReleaseManifest::parse(&ok_arr).expect_err("顶层非对象应被 schema 校验拒绝");
        assert!(
            !err.to_string().contains("嵌套深度"),
            "64 层不应触发深度上限: {err}"
        );
    }

    #[test]
    fn verify_detects_golden_and_license_tampering() {
        let h = hash();
        let mut m = ReleaseManifest::generate(&h).unwrap();
        let name = m.golden[2].name.clone();
        let expected = m.golden[2].fingerprint;
        m.golden[2].fingerprint ^= 1;
        match m.verify_golden() {
            Err(ReleaseError::Golden(msg)) => assert!(msg.contains(&name)),
            other => panic!("篡改 golden 必须被拒绝，得到 {other:?}"),
        }
        assert_ne!(m.golden[2].fingerprint, expected);

        let mut m2 = ReleaseManifest::generate(&h).unwrap();
        m2.third_party_sha256 = "0".repeat(64);
        assert_eq!(m2.verify(&h), Err(ReleaseError::ThirdParty("0".repeat(64))));
    }

    #[test]
    fn cross_check_accepts_identical_and_rejects_divergent() {
        let h = hash();
        let a = ReleaseManifest::generate(&h).unwrap();
        let b = a.clone();
        let report = cross_check(&[
            ("linux".into(), a.clone()),
            ("windows".into(), b.clone()),
            ("macos".into(), b.clone()),
        ]);
        assert!(report.ok);
        assert_eq!(report.manifests, 3);
        assert!(report.to_json().contains("\"ok\":true"));

        let mut bad = a.clone();
        bad.golden_digest = "0xdeadbeefdeadbeef".into();
        let report = cross_check(&[("linux".into(), a), ("windows".into(), bad)]);
        assert!(!report.ok);
        assert!(report.mismatches.iter().any(|m| m.contains("golden 摘要")));
    }

    #[test]
    fn frozen_contract_lists_are_stable() {
        assert_eq!(TARGETS.len(), 3);
        // 0.23.0 / WP3.3：`rules` 进入冻结冒烟清单（18 → 19）。
        assert_eq!(CLI_SMOKE.len(), 19);
        assert_eq!(C_ABI_SYMBOLS, &["panopt_scan", "panopt_version"]);
        assert_eq!(ABI_VERSION, "0x000100");
        assert_eq!(LICENSE, "MIT OR Apache-2.0");
    }

    #[test]
    fn sha256_helper_is_64_hex() {
        let h = third_party_hash(b"abc");
        assert_eq!(h.len(), 64);
        assert!(h.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(
            h,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn third_party_hash_normalizes_crlf_for_cross_platform() {
        // 同一份许可清单在 LF / CRLF / CR 下必须得到相同哈希，否则 Windows 发布必然失败。
        let lf = b"line one\nline two\n";
        let crlf = b"line one\r\nline two\r\n";
        let cr = b"line one\rline two\r";
        assert_eq!(third_party_hash(lf), third_party_hash(crlf));
        assert_eq!(third_party_hash(lf), third_party_hash(cr));
        assert_ne!(
            third_party_hash(lf),
            third_party_hash(b"line one\nline two")
        );
    }
}
