//! 规则 Detection as Code（0.23.0 / WP3.3）。
//!
//! ## 它解决什么
//!
//! R12「规则改动静默失效」的根因是：0.22.0 及以前，`Rule` 的字段是 `&'static str`，
//! 规则只能来自编译期字面量 —— 于是「改规则」等价于「改代码 + 重新发版」，既无法
//! 版本化，也无法指纹绑定，更谈不上「改了以后历史回放会不会红」。
//!
//! 本模块把规则当成**可版本化、可指纹、可 lint、可回放的数据**：
//!
//! 1. [`to_text`] / [`parse`] —— `PANOPT-RULES1` 纯文本 schema，一行一条规则，
//!    `to_text(parse(t)) == t` 逐字节往返，规则集可进 git、可 diff、可评审。
//! 2. [`fingerprint`] —— 规范化文本的纯 std SHA-256，绑定规则内容与**顺序**
//!    （顺序影响 `eval` 输出顺序，进而影响证据顺序与分数）。
//! 3. [`lint`] —— 规则写错在**加载期**就红，而不是等到线上漏报才发现。
//! 4. [`coverage`] —— ATT&CK technique / MBC objective 覆盖度报表。
//! 5. [`replay`] / [`compare`] —— 12 条合成样本回放，与固化基线逐条比对，
//!    漂移一律 fail-closed。
//!
//! ## 诚实边界（先读）
//!
//! - `PANOPT-RULES1` 只描述**本仓库判定层能识别的规则**。它不是通用 SIGMA / YARA
//!   方言，也不承诺与任何外部规则集互转。
//! - [`coverage`] 统计的是「规则集自己声明的 ATT&CK / MBC 标签覆盖」，**不是**
//!   「对真实恶意样本的检出覆盖」。12 条合成样本上的回放同理：它证明「规则改动
//!   不会静默改变既有判定」，**不证明检出率**。
//! - lint 的「名字必须在识别面内」以 [`known_names`] 为准，来源是 `panopt-os` 的
//!   `WINDOWS_APIS` ∪ `capability_to_windows_name` 归一化锚点 ∪ `LINUX_SYSCALLS`。
//!   表里没有的名字**永远不可能命中**，因此写成 error 而不是 warning。
//! - 指纹用 `corpus` 的纯 std SHA-256 做完整性校验，**不是**密码学安全承诺。
//! - 本模块不下载、不引入、不执行任何真实样本。

use crate::corpus::sha256_hex;
use crate::release::report_fingerprint;
use panopt_analysis::rules::Rule;
use panopt_core::budget::Budget;
use panopt_core::event::esc;
use panopt_os::abi;
use panopt_os::fixtures;
use std::fmt;

/// 规则集 schema 标识。字段顺序固定，便于 diff 与 CI 文本断言。
pub const SCHEMA: &str = "PANOPT-RULES1";
/// 生成器标识（随 crate 版本走）。
pub const GENERATOR: &str = concat!("panopt-ruleset/", env!("CARGO_PKG_VERSION"));
/// 回放使用的预算，与 `tests/golden.rs` / `release::replay_golden` 一致。
pub const BUDGET_LABEL: &str = "research_default";
/// 字段分隔符。规则名与标签内**禁止**出现这些字符（lint 会报 `R-FIELD`）。
pub const FIELD_SEP: char = '|';
/// 列表分隔符（`required` / `attack` / `mbc` 内部）。
pub const LIST_SEP: char = ',';
/// `to_text` 每条规则占的字段数：name/objective/severity/confidence/weight/required/attack/mbc。
const FIELDS: usize = 8;

// ---------------------------------------------------------------- 错误

/// 规则集文本解析错误。区分 schema / 行结构 / 字段 / 数值，便于 CI 定位。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RulesetError {
    /// 首行不是 `PANOPT-RULES1`。
    Schema(String),
    /// 某行字段数不是 8，或列表为空。
    Line { line: usize, msg: String },
    /// 数值字段无法解析。
    Number { line: usize, msg: String },
    /// 字段里出现了分隔符 / 控制字符 —— 往返会被破坏。
    Field { line: usize, msg: String },
    /// 规则集无法通过 `RuleSet::compile`（单事件规则 / 元数据越界）。
    Compile(String),
}

impl fmt::Display for RulesetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RulesetError::Schema(s) => write!(f, "schema 错误：{s}"),
            RulesetError::Line { line, msg } => write!(f, "第 {line} 行结构错误：{msg}"),
            RulesetError::Number { line, msg } => write!(f, "第 {line} 行数值错误：{msg}"),
            RulesetError::Field { line, msg } => write!(f, "第 {line} 行字段错误：{msg}"),
            RulesetError::Compile(s) => write!(f, "规则集未通过编译期校验：{s}"),
        }
    }
}

impl std::error::Error for RulesetError {}

// ---------------------------------------------------------------- 序列化

/// 规范化文本：首行 schema，其后每行一条规则。
///
/// 规则**保持声明顺序**（不排序）—— `RuleSet::eval` 按声明顺序产出 `Match`，
/// 顺序变化会改变证据顺序与封顶后的分数，属于必须被指纹捕获的语义变更。
pub fn to_text(rules: &[Rule]) -> String {
    let mut out = String::new();
    out.push_str(SCHEMA);
    out.push('\n');
    for r in rules {
        out.push_str(&r.name);
        out.push(FIELD_SEP);
        out.push_str(&r.objective);
        out.push(FIELD_SEP);
        out.push_str(&r.severity.to_string());
        out.push(FIELD_SEP);
        out.push_str(&r.confidence.to_string());
        out.push(FIELD_SEP);
        out.push_str(&r.weight.to_string());
        out.push(FIELD_SEP);
        out.push_str(&r.required.join(&LIST_SEP.to_string()));
        out.push(FIELD_SEP);
        out.push_str(&r.attack.join(&LIST_SEP.to_string()));
        out.push(FIELD_SEP);
        out.push_str(&r.mbc.join(&LIST_SEP.to_string()));
        out.push('\n');
    }
    out
}

/// 解析 `PANOPT-RULES1` 文本。空行与 `#` 注释行被跳过，其余一律严格。
///
/// 注释支持是刻意的：`panopt rules --fingerprint` 的输出末尾带一行
/// `# fingerprint <sha256>`，跳过注释才能让这份输出**原样**回灌给 `--from`，
/// 否则「导出指纹」和「加载规则集」会是两条互不兼容的文本。
///
/// 解析**不**做 lint：结构合法但语义可疑的规则集（例如引用了识别面外的名字）
/// 交给 [`lint`] 报出来，这样「写错了」和「写得可疑」能被分开处理。
pub fn parse(text: &str) -> Result<Vec<Rule>, RulesetError> {
    let mut lines = text
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty() && !l.trim_start().starts_with('#'));
    match lines.next() {
        Some((_, first)) if first.trim() == SCHEMA => {}
        Some((_, other)) => {
            return Err(RulesetError::Schema(format!(
                "首行必须是 {SCHEMA}，实际是 {:?}",
                other.trim()
            )))
        }
        None => return Err(RulesetError::Schema("空文本".into())),
    }

    let mut out = Vec::new();
    for (i, raw) in lines {
        let line = i + 1;
        let f: Vec<&str> = raw.split(FIELD_SEP).collect();
        if f.len() != FIELDS {
            return Err(RulesetError::Line {
                line,
                msg: format!("需要 {FIELDS} 个字段，实际 {}", f.len()),
            });
        }
        for (idx, v) in f.iter().enumerate() {
            if v.is_empty() {
                return Err(RulesetError::Line {
                    line,
                    msg: format!("第 {} 个字段为空", idx + 1),
                });
            }
            // 标量字段（name/objective/severity/confidence/weight）里出现列表分隔符会
            // 破坏往返；列表字段（required/attack/mbc）本身就以它分隔，不查。
            let scalar = idx < 5;
            if v.chars()
                .any(|c| c.is_control() || (scalar && c == LIST_SEP))
            {
                return Err(RulesetError::Field {
                    line,
                    msg: format!(
                        "第 {} 个字段含{}",
                        idx + 1,
                        if scalar {
                            "列表分隔符或控制字符"
                        } else {
                            "控制字符"
                        }
                    ),
                });
            }
        }
        let num = |s: &str, what: &str| -> Result<u8, RulesetError> {
            s.parse::<u8>().map_err(|_| RulesetError::Number {
                line,
                msg: format!("{what} 不是 u8：{s:?}"),
            })
        };
        let list = |s: &str| -> Vec<String> { s.split(LIST_SEP).map(|x| x.to_string()).collect() };
        out.push(Rule {
            name: f[0].to_string(),
            objective: f[1].to_string(),
            severity: num(f[2], "severity")?,
            confidence: num(f[3], "confidence")?,
            weight: num(f[4], "weight")?,
            required: list(f[5]),
            attack: list(f[6]),
            mbc: list(f[7]),
        });
    }
    Ok(out)
}

/// 规则集指纹：规范化文本的 SHA-256（hex）。
///
/// 绑定内容与顺序。任何字段、任何顺序的改动都会改变指纹，因此规则改动**不可能**
/// 静默通过「历史回放」门禁。
pub fn fingerprint(rules: &[Rule]) -> String {
    sha256_hex(to_text(rules).as_bytes())
}

/// 内置规则集（`panopt_analysis::rules::builtin_rules`）的指纹。
pub fn builtin_fingerprint() -> String {
    fingerprint(&panopt_analysis::rules::builtin_rules())
}

// ---------------------------------------------------------------- lint

/// lint 严重度。`Error` 必须让门禁红；`Warning` 只提示，不阻断。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
        }
    }
}

/// 一条 lint 发现。`code` 是稳定标识，CI 与文档按它断言。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LintFinding {
    pub code: &'static str,
    pub severity: Severity,
    /// 相关规则名；规则集级别的问题为空串。
    pub rule: String,
    pub message: String,
}

/// lint 报表。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LintReport {
    pub findings: Vec<LintFinding>,
}

impl LintReport {
    pub fn errors(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
            .count()
    }
    pub fn warnings(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Warning)
            .count()
    }
    /// 门禁判定：只要有 error 就不通过。
    pub fn ok(&self) -> bool {
        self.errors() == 0
    }
    pub fn to_json(&self) -> String {
        let items: Vec<String> = self
            .findings
            .iter()
            .map(|f| {
                format!(
                    "{{\"code\":\"{}\",\"severity\":\"{}\",\"rule\":\"{}\",\"message\":\"{}\"}}",
                    f.code,
                    f.severity.as_str(),
                    esc(&f.rule),
                    esc(&f.message)
                )
            })
            .collect();
        format!(
            "{{\"schema\":\"{SCHEMA}\",\"generator\":\"{GENERATOR}\",\"ok\":{},\"errors\":{},\
             \"warnings\":{},\"findings\":[{}]}}",
            self.ok(),
            self.errors(),
            self.warnings(),
            items.join(",")
        )
    }
}

/// 规则可引用的**全部**名字：Windows API 识别面 ∪ norm 归一化锚点 ∪ Linux syscall 名。
///
/// `RuleSet::eval` 用 `names_of(e)` 匹配，即「事件原始名 + `norm:` 标签」。
/// 因此规则里能生效的名字集合就是这三者的并集；不在其中的名字**永远不可能命中**。
pub fn known_names() -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for a in abi::WINDOWS_APIS {
        out.push(a.name);
        if let Some(n) = abi::capability_to_windows_name(a.capability) {
            out.push(n);
        }
    }
    for s in abi::LINUX_SYSCALLS {
        out.push(s.name);
        if let Some(n) = abi::capability_to_windows_name(s.capability) {
            out.push(n);
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// 规则集 lint。
///
/// | code | 严重度 | 含义 |
/// |---|---|---|
/// | `R-EMPTY` | error | 规则集为空 —— 等于关闭检测 |
/// | `R-SINGLE` | error | 单事件规则（`required.len() < 2`），与 `RuleSet::compile` 一致 |
/// | `R-META` | error | severity/confidence/weight 越界 |
/// | `R-UNKNOWN-NAME` | error | `required` 引用了识别面外的名字，永远不可能命中 |
/// | `R-DUP-NAME` | error | 规则名重复（两条规则同名会让证据无法区分） |
/// | `R-DUP-REQUIRED` | error | 同一条规则里 `required` 重复，顺序链语义自相矛盾 |
/// | `R-NO-ATTACK` | error | `attack` 为空 —— 判定无法映射到 ATT&CK |
/// | `R-NO-MBC` | error | `mbc` 为空 —— 判定无法映射到 MBC |
/// | `R-BAD-TAG` | error | `attack` / `mbc` 标签格式非法（见 [`valid_attack`] / [`valid_mbc`]） |
/// | `R-PLATFORM` | warning | `required` 只用 Linux syscall 名，Windows 轨迹永远不可能命中 |
/// | `R-OBJECTIVE` | warning | `objective` 为空或含空白 |
/// | `R-FIELD` | error | 字段含分隔符 / 控制字符，`to_text` 往返会被破坏 |
///
/// `R-SINGLE` / `R-META` 与 `RuleSet::compile` 的校验**故意重复**：lint 要能对
/// 一份尚未编译的外部规则集给出完整报表，而不是只报第一条就停。
pub fn lint(rules: &[Rule]) -> LintReport {
    let mut findings = Vec::new();
    let known = known_names();
    let linux_only: Vec<&'static str> = abi::LINUX_SYSCALLS
        .iter()
        .map(|s| s.name)
        .filter(|n| !known_windows_name(n))
        .collect();

    if rules.is_empty() {
        findings.push(LintFinding {
            code: "R-EMPTY",
            severity: Severity::Error,
            rule: String::new(),
            message: "规则集为空，等于关闭检测".into(),
        });
    }

    let mut seen: Vec<&str> = Vec::new();
    for r in rules {
        if seen.contains(&r.name.as_str()) {
            findings.push(LintFinding {
                code: "R-DUP-NAME",
                severity: Severity::Error,
                rule: r.name.clone(),
                message: "规则名重复，证据无法区分是哪条规则命中".into(),
            });
        } else {
            seen.push(&r.name);
        }

        if r.required.len() < 2 {
            findings.push(LintFinding {
                code: "R-SINGLE",
                severity: Severity::Error,
                rule: r.name.clone(),
                message: format!(
                    "单事件规则被禁止（required 只有 {} 项），单个 API 不定罪",
                    r.required.len()
                ),
            });
        }
        if r.severity == 0 || r.severity > 3 || r.confidence > 100 || r.weight == 0 {
            findings.push(LintFinding {
                code: "R-META",
                severity: Severity::Error,
                rule: r.name.clone(),
                message: format!(
                    "元数据越界：severity={}（须 1..=3）confidence={}（须 <=100）weight={}（须 >=1）",
                    r.severity, r.confidence, r.weight
                ),
            });
        }

        let mut req_seen: Vec<&str> = Vec::new();
        for n in &r.required {
            if req_seen.contains(&n.as_str()) {
                findings.push(LintFinding {
                    code: "R-DUP-REQUIRED",
                    severity: Severity::Error,
                    rule: r.name.clone(),
                    message: format!("required 中 {n:?} 重复，顺序链语义自相矛盾"),
                });
            } else {
                req_seen.push(n);
            }
            if !known.iter().any(|k| k.eq_ignore_ascii_case(n)) {
                findings.push(LintFinding {
                    code: "R-UNKNOWN-NAME",
                    severity: Severity::Error,
                    rule: r.name.clone(),
                    message: format!(
                        "{n:?} 不在 ABI 识别面（Windows API ∪ norm 锚点 ∪ Linux syscall）内，永远不可能命中"
                    ),
                });
            } else if linux_only.iter().any(|l| l.eq_ignore_ascii_case(n)) {
                findings.push(LintFinding {
                    code: "R-PLATFORM",
                    severity: Severity::Warning,
                    rule: r.name.clone(),
                    message: format!(
                        "{n:?} 只是 Linux syscall 名且无 norm 锚点，Windows 轨迹永远不可能命中"
                    ),
                });
            }
        }

        if r.attack.is_empty() {
            findings.push(LintFinding {
                code: "R-NO-ATTACK",
                severity: Severity::Error,
                rule: r.name.clone(),
                message: "attack 为空，判定无法映射到 ATT&CK".into(),
            });
        }
        for t in &r.attack {
            if !valid_attack(t) {
                findings.push(LintFinding {
                    code: "R-BAD-TAG",
                    severity: Severity::Error,
                    rule: r.name.clone(),
                    message: format!("ATT&CK 标签格式非法：{t:?}（应形如 T1055 或 T1547.001）"),
                });
            }
        }
        if r.mbc.is_empty() {
            findings.push(LintFinding {
                code: "R-NO-MBC",
                severity: Severity::Error,
                rule: r.name.clone(),
                message: "mbc 为空，判定无法映射到 MBC".into(),
            });
        }
        for t in &r.mbc {
            if !valid_mbc(t) {
                findings.push(LintFinding {
                    code: "R-BAD-TAG",
                    severity: Severity::Error,
                    rule: r.name.clone(),
                    message: format!("MBC 标签格式非法：{t:?}（应形如 E1055 / F0012 / B0023）"),
                });
            }
        }
        if r.objective.trim().is_empty() || r.objective.contains(char::is_whitespace) {
            findings.push(LintFinding {
                code: "R-OBJECTIVE",
                severity: Severity::Warning,
                rule: r.name.clone(),
                message: format!("objective 为空或含空白：{:?}", r.objective),
            });
        }

        for (label, bad) in [
            ("name", has_forbidden(&r.name)),
            ("objective", has_forbidden(&r.objective)),
            ("required", r.required.iter().any(|s| has_forbidden(s))),
            ("attack", r.attack.iter().any(|s| has_forbidden(s))),
            ("mbc", r.mbc.iter().any(|s| has_forbidden(s))),
        ] {
            if bad {
                findings.push(LintFinding {
                    code: "R-FIELD",
                    severity: Severity::Error,
                    rule: r.name.clone(),
                    message: format!("{label} 含分隔符或控制字符，to_text/parse 往返会被破坏"),
                });
            }
        }
    }

    LintReport { findings }
}

fn has_forbidden(s: &str) -> bool {
    s.chars()
        .any(|c| c == FIELD_SEP || c == LIST_SEP || c == '\n' || c == '\r' || c.is_control())
}

/// 该名字是否能作为 Windows 侧事件名或 norm 锚点出现。
fn known_windows_name(n: &str) -> bool {
    abi::WINDOWS_APIS
        .iter()
        .any(|a| a.name.eq_ignore_ascii_case(n))
        || abi::WINDOWS_APIS
            .iter()
            .filter_map(|a| abi::capability_to_windows_name(a.capability))
            .any(|w| w.eq_ignore_ascii_case(n))
        || abi::LINUX_SYSCALLS
            .iter()
            .filter_map(|s| abi::capability_to_windows_name(s.capability))
            .any(|w| w.eq_ignore_ascii_case(n))
}

/// ATT&CK technique id：`T` + 4 位数字，可带 `.` + 3 位子技术。
fn valid_attack(t: &str) -> bool {
    let (head, tail) = match t.split_once('.') {
        Some((h, tl)) => (h, Some(tl)),
        None => (t, None),
    };
    let digits_ok = |s: &str, n: usize| s.len() == n && s.chars().all(|c| c.is_ascii_digit());
    head.starts_with('T')
        && digits_ok(&head[1..], 4)
        && tail.map(|x| digits_ok(x, 3)).unwrap_or(true)
}

/// MBC objective / behavior id：一个字母 + 4 位数字（如 `E1055` / `F0012` / `B0023`）。
fn valid_mbc(t: &str) -> bool {
    t.len() == 5
        && t.chars().next().map(|c| c.is_ascii_uppercase()) == Some(true)
        && t[1..].chars().all(|c| c.is_ascii_digit())
}

// ---------------------------------------------------------------- 覆盖度

/// 覆盖度报表。
///
/// **只统计规则集自己声明的标签**，不代表对真实样本的检出覆盖（见模块文档）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CoverageReport {
    pub rule_count: usize,
    /// (technique, 引用它的规则数)，按 technique 升序。
    pub attack: Vec<(String, usize)>,
    /// (mbc id, 引用它的规则数)，按 id 升序。
    pub mbc: Vec<(String, usize)>,
    /// (objective, 规则数)，按 objective 升序。
    pub objective: Vec<(String, usize)>,
    /// 规则集引用的识别面名字总数（去重后）与识别面规模。
    pub referenced_names: usize,
    pub known_names: usize,
}

fn tally<'a>(items: impl Iterator<Item = &'a String>) -> Vec<(String, usize)> {
    let mut v: Vec<String> = items.cloned().collect();
    v.sort();
    let mut out: Vec<(String, usize)> = Vec::new();
    for t in v {
        match out.last_mut() {
            Some((k, n)) if *k == t => *n += 1,
            _ => out.push((t, 1)),
        }
    }
    out
}

impl CoverageReport {
    pub fn to_json(&self) -> String {
        let arr = |v: &[(String, usize)]| -> String {
            let items: Vec<String> = v
                .iter()
                .map(|(k, n)| format!("{{\"id\":\"{}\",\"rules\":{}}}", esc(k), n))
                .collect();
            format!("[{}]", items.join(","))
        };
        format!(
            "{{\"schema\":\"{SCHEMA}\",\"generator\":\"{GENERATOR}\",\"rules\":{},\
             \"attack\":{},\"mbc\":{},\"objective\":{},\"referenced_names\":{},\"known_names\":{},\
             \"note\":\"仅统计规则集声明的标签，不是对真实样本的检出覆盖\"}}",
            self.rule_count,
            arr(&self.attack),
            arr(&self.mbc),
            arr(&self.objective),
            self.referenced_names,
            self.known_names
        )
    }
}

/// 统计规则集声明的 ATT&CK / MBC / objective 覆盖度。
pub fn coverage(rules: &[Rule]) -> CoverageReport {
    let mut names: Vec<&str> = rules
        .iter()
        .flat_map(|r| r.required.iter().map(|s| s.as_str()))
        .collect();
    names.sort_unstable();
    names.dedup();
    CoverageReport {
        rule_count: rules.len(),
        attack: tally(rules.iter().flat_map(|r| r.attack.iter())),
        mbc: tally(rules.iter().flat_map(|r| r.mbc.iter())),
        objective: tally(rules.iter().map(|r| &r.objective)),
        referenced_names: names.len(),
        known_names: known_names().len(),
    }
}

// ---------------------------------------------------------------- 历史回放

/// 一条样本在某个规则集下的回放结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayEntry {
    pub name: String,
    /// 规范化报告指纹（`release::report_fingerprint`，覆盖判定全部公开字段 + CAPE 轨迹）。
    pub fingerprint: u64,
    /// 判定标签（`clean` / `suspicious` / `malicious` / `incomplete`）。
    pub label: String,
}

impl ReplayEntry {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"name\":\"{}\",\"label\":\"{}\",\"fingerprint\":\"{:016x}\"}}",
            esc(&self.name),
            esc(&self.label),
            self.fingerprint
        )
    }
}

/// 用给定规则集回放全部 G8 合成样本。
///
/// 宿主无关：PE/ELF 加载与执行全部在用户态完成。每个样本都用**全新** Engine，
/// 排除 verdict 缓存与规则集之间的交叉污染。
pub fn replay(rules: &[Rule]) -> Result<Vec<ReplayEntry>, RulesetError> {
    let mut out = Vec::new();
    for (name, bytes) in fixtures::all() {
        let engine = crate::Engine::with_ruleset(rules.to_vec())
            .map_err(|e| RulesetError::Compile(e.to_string()))?;
        let r = engine.scan(&bytes, Budget::research_default());
        out.push(ReplayEntry {
            name: (*name).to_string(),
            fingerprint: report_fingerprint(&r),
            label: r.verdict.label.as_str().to_string(),
        });
    }
    Ok(out)
}

/// 回放比对报表。任一条漂移即 `ok == false`，调用方必须 fail-closed。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayComparison {
    pub ruleset_fingerprint: String,
    pub baseline_fingerprint: String,
    pub entries: Vec<(ReplayEntry, ReplayEntry)>,
    pub drifted: Vec<String>,
}

impl ReplayComparison {
    pub fn ok(&self) -> bool {
        self.drifted.is_empty()
    }
    pub fn to_json(&self) -> String {
        let rows: Vec<String> = self
            .entries
            .iter()
            .map(|(b, c)| {
                format!(
                    "{{\"name\":\"{}\",\"baseline\":{},\"candidate\":{},\"drift\":{}}}",
                    esc(&b.name),
                    b.to_json(),
                    c.to_json(),
                    b != c
                )
            })
            .collect();
        format!(
            "{{\"schema\":\"{SCHEMA}\",\"generator\":\"{GENERATOR}\",\"ok\":{},\
             \"baseline_ruleset_fingerprint\":\"{}\",\"candidate_ruleset_fingerprint\":\"{}\",\
             \"drifted\":{},\"entries\":[{}]}}",
            self.ok(),
            self.baseline_fingerprint,
            self.ruleset_fingerprint,
            self.drifted.len(),
            rows.join(",")
        )
    }
}

/// 基线（内置规则集）与候选规则集的逐条比对。
pub fn compare(baseline: &[ReplayEntry], candidate: &[ReplayEntry]) -> ReplayComparison {
    let mut entries = Vec::new();
    let mut drifted = Vec::new();
    for b in baseline {
        match candidate.iter().find(|c| c.name == b.name) {
            Some(c) => {
                if c != b {
                    drifted.push(b.name.clone());
                }
                entries.push((b.clone(), c.clone()));
            }
            None => drifted.push(b.name.clone()),
        }
    }
    for c in candidate {
        if !baseline.iter().any(|b| b.name == c.name) {
            drifted.push(c.name.clone());
        }
    }
    drifted.sort();
    drifted.dedup();
    ReplayComparison {
        ruleset_fingerprint: String::new(),
        baseline_fingerprint: String::new(),
        entries,
        drifted,
    }
}

/// 一步完成「候选规则集 vs 内置基线」的比对，并填好两侧规则集指纹。
pub fn compare_with_builtin(candidate: &[Rule]) -> Result<ReplayComparison, RulesetError> {
    let base_rules = panopt_analysis::rules::builtin_rules();
    let base = replay(&base_rules)?;
    let cand = replay(candidate)?;
    let mut cmp = compare(&base, &cand);
    cmp.baseline_fingerprint = fingerprint(&base_rules);
    cmp.ruleset_fingerprint = fingerprint(candidate);
    Ok(cmp)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn builtin() -> Vec<Rule> {
        panopt_analysis::rules::builtin_rules()
    }

    #[test]
    fn builtin_rules_pass_lint_with_zero_findings() {
        let r = lint(&builtin());
        assert!(
            r.findings.is_empty(),
            "内置规则集必须零 lint 发现：{}",
            r.to_json()
        );
        assert!(r.ok());
    }

    #[test]
    fn text_roundtrip_is_byte_identical() {
        let rules = builtin();
        let text = to_text(&rules);
        let back = parse(&text).expect("内置规则集必须能解析");
        assert_eq!(back, rules, "parse(to_text(r)) 必须逐字段等于 r");
        assert_eq!(to_text(&back), text, "往返文本必须逐字节一致");
    }

    #[test]
    fn fingerprint_binds_content_and_order() {
        let rules = builtin();
        let base = fingerprint(&rules);

        let mut changed = rules.clone();
        changed[0].confidence = changed[0].confidence.saturating_sub(1);
        assert_ne!(fingerprint(&changed), base, "字段改动必须改指纹");

        let mut swapped = rules.clone();
        swapped.swap(0, 1);
        assert_ne!(fingerprint(&swapped), base, "顺序改动必须改指纹");
        assert_eq!(fingerprint(&rules), base, "同输入必须同指纹（确定性）");
    }

    #[test]
    fn parse_rejects_bad_schema_and_field_count() {
        assert!(matches!(parse("NOPE\n"), Err(RulesetError::Schema(_))));
        assert!(matches!(parse(""), Err(RulesetError::Schema(_))));
        let bad = format!("{SCHEMA}\nonly|three|fields\n");
        assert!(matches!(
            parse(&bad),
            Err(RulesetError::Line { line: 2, .. })
        ));
    }

    #[test]
    fn parse_skips_comments_so_fingerprint_output_can_be_reloaded() {
        // `panopt rules --fingerprint` 的输出必须能原样回灌给 `--from`。
        let rules = builtin();
        let text = format!(
            "# 头部注释\n{}\n# fingerprint {}\n",
            to_text(&rules),
            fingerprint(&rules)
        );
        let back = parse(&text).expect("带注释的文本必须能解析");
        assert_eq!(back, rules);
        assert_eq!(fingerprint(&back), fingerprint(&rules));
    }

    #[test]
    fn parse_rejects_empty_field_and_bad_number() {
        let empty = format!("{SCHEMA}\n|obj|3|90|3|A,B|T1055|E1055\n");
        assert!(matches!(
            parse(&empty),
            Err(RulesetError::Line { line: 2, .. })
        ));
        let num = format!("{SCHEMA}\nn|obj|x|90|3|A,B|T1055|E1055\n");
        assert!(matches!(
            parse(&num),
            Err(RulesetError::Number { line: 2, .. })
        ));
    }

    #[test]
    fn lint_flags_single_event_rule() {
        let mut rules = builtin();
        rules[0].required.truncate(1);
        let r = lint(&rules);
        assert!(r.findings.iter().any(|f| f.code == "R-SINGLE"));
        assert!(!r.ok());
        // 与 RuleSet::compile 的结论必须一致，不能各说各话。
        assert!(panopt_analysis::rules::RuleSet::compile(rules).is_err());
    }

    #[test]
    fn lint_flags_unknown_name_that_can_never_match() {
        let mut rules = builtin();
        rules[0].required = vec!["NotARealApi".into(), "AlsoFake".into()];
        let r = lint(&rules);
        assert_eq!(
            r.findings
                .iter()
                .filter(|f| f.code == "R-UNKNOWN-NAME")
                .count(),
            2
        );
        assert!(!r.ok());
    }

    #[test]
    fn lint_flags_duplicate_rule_name() {
        let mut rules = builtin();
        let dup = rules[0].clone();
        rules.push(dup);
        let r = lint(&rules);
        assert!(r.findings.iter().any(|f| f.code == "R-DUP-NAME"));
    }

    #[test]
    fn lint_flags_metadata_out_of_range() {
        let mut rules = builtin();
        rules[0].severity = 9;
        rules[0].confidence = 200;
        rules[0].weight = 0;
        let r = lint(&rules);
        assert!(r.findings.iter().any(|f| f.code == "R-META"));
        assert!(!r.ok());
    }

    #[test]
    fn lint_flags_missing_attack_and_mbc_and_bad_tags() {
        let mut rules = builtin();
        rules[0].attack.clear();
        rules[0].mbc = vec!["1055".into()];
        let r = lint(&rules);
        assert!(r.findings.iter().any(|f| f.code == "R-NO-ATTACK"));
        assert!(r.findings.iter().any(|f| f.code == "R-BAD-TAG"));
    }

    #[test]
    fn lint_flags_empty_ruleset() {
        let r = lint(&[]);
        assert!(r.findings.iter().any(|f| f.code == "R-EMPTY"));
        assert!(!r.ok());
    }

    #[test]
    fn lint_flags_forbidden_characters_that_break_roundtrip() {
        let mut rules = builtin();
        rules[0].name = "a|b".into();
        let r = lint(&rules);
        assert!(r.findings.iter().any(|f| f.code == "R-FIELD"));
    }

    #[test]
    fn known_names_cover_every_builtin_required_entry() {
        let known = known_names();
        for r in builtin() {
            for n in &r.required {
                assert!(
                    known.iter().any(|k| k.eq_ignore_ascii_case(n)),
                    "{n} 必须落在 ABI 识别面内，否则规则永远不可能命中"
                );
            }
        }
    }

    #[test]
    fn coverage_counts_every_declared_tag() {
        let rules = builtin();
        let c = coverage(&rules);
        assert_eq!(c.rule_count, rules.len());
        let attack_total: usize = c.attack.iter().map(|(_, n)| n).sum();
        let mbc_total: usize = c.mbc.iter().map(|(_, n)| n).sum();
        assert_eq!(
            attack_total,
            rules.iter().map(|r| r.attack.len()).sum::<usize>()
        );
        assert_eq!(mbc_total, rules.iter().map(|r| r.mbc.len()).sum::<usize>());
        assert!(c.known_names > c.referenced_names);
    }

    #[test]
    fn replay_against_builtin_is_a_no_op() {
        let cmp = compare_with_builtin(&builtin()).expect("回放必须成功");
        assert!(cmp.ok(), "同一规则集回放必须零漂移：{}", cmp.to_json());
        assert!(cmp.drifted.is_empty());
        assert_eq!(cmp.entries.len(), fixtures::all().len());
        assert_eq!(cmp.baseline_fingerprint, cmp.ruleset_fingerprint);
    }

    #[test]
    fn replay_detects_a_rule_change_that_flips_a_verdict() {
        // 删掉注入链规则 → injection 样本的判定必然变化，回放必须抓到。
        let mut rules = builtin();
        rules.retain(|r| r.name != "process_injection_chain");
        let cmp = compare_with_builtin(&rules).expect("回放必须成功");
        assert!(!cmp.ok(), "删规则必须被判为漂移");
        assert!(
            cmp.drifted.iter().any(|n| n.contains("injection")),
            "漂移样本应包含 injection：{:?}",
            cmp.drifted
        );
    }

    #[test]
    fn compare_reports_missing_and_extra_samples() {
        let base = vec![ReplayEntry {
            name: "a".into(),
            fingerprint: 1,
            label: "clean".into(),
        }];
        let cand = vec![ReplayEntry {
            name: "b".into(),
            fingerprint: 2,
            label: "clean".into(),
        }];
        let cmp = compare(&base, &cand);
        assert_eq!(cmp.drifted, vec!["a".to_string(), "b".to_string()]);
        assert!(!cmp.ok());
    }

    #[test]
    fn attack_and_mbc_tag_validators_are_strict() {
        assert!(valid_attack("T1055"));
        assert!(valid_attack("T1547.001"));
        assert!(!valid_attack("T105"));
        assert!(!valid_attack("T1055.1"));
        assert!(!valid_attack("1055"));
        assert!(valid_mbc("E1055"));
        assert!(valid_mbc("B0023"));
        assert!(!valid_mbc("e1055"));
        assert!(!valid_mbc("E105"));
    }
}
