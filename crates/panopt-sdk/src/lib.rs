//! # panopt-sdk
//!
//! PANOPT 对外门面：一个 `Engine` 贯穿「有界解析 → 快路径 → 预算化模拟 → 规则 → 判定」。
//! 同时提供 Rust API、C ABI 与批量并行调度。
//!
//! 设计红线：模拟执行产生的事件一律是 `attempted`；预算耗尽或执行不完整时输出
//! 「分析不完整」，绝不退化成「未见恶意」；分数只是排序索引，证据链与置信度并列输出。
//!
//! `Engine::new()` 默认驱动 [`RealEmulator`]（P2/P3 的真实解析 + 虚拟内存 + x86-64
//! 子集解释器 + OS ABI 层）。P1 的 `NullEmulator` / `ScriptedEmulator` 仍可用于
//! 契约测试与轨迹回放，通过 [`Emulator`] trait 的默认方法零改动兼容。

pub mod audit;
pub mod corpus;
pub mod coverage;
pub mod fuzz;
pub mod isolation;
pub mod ledger;
pub mod release;
pub mod ruleset;
pub mod sandbox;

pub mod report {
    use panopt_core::budget::Usage;
    use panopt_core::verdict::Verdict;

    #[derive(Debug, Clone, PartialEq)]
    pub struct Report {
        pub verdict: Verdict,
        pub file_kind: String,
        pub emulated: bool,
        pub event_count: usize,
        pub usage: Usage,
        /// 停止原因：fast_path / cached / halted / *_exhausted / load_failed / cpu_fault …
        pub stop_reason: String,
        /// 模拟是否跑完整。false 时 verdict 必须是 Incomplete。
        pub complete: bool,
        /// 写后执行触发的内存 dump 数量（疑似脱壳产物）。
        pub dumps: usize,
        pub instructions: u64,
        /// CAPE JSON 兼容轨迹，可直接喂给 `capa -f cape`。
        pub cape_json: String,
        pub notes: Vec<String>,
        /// 0.25.0 / WP3.5：返回值来自编造环境的事件数（= override + builtin）。
        /// 0.24.0 及之前这个数字完全不存在于报告里 —— 环境欺骗不可观测。
        pub spoofed_events: u32,
        /// 其中 `return_override` 显式覆盖的次数。
        pub spoofed_override_events: u32,
        /// 其中返回值本身取自 `SpoofConfig`（固有编造）的次数。
        pub spoofed_builtin_events: u32,
        /// 0.27.0 / WP3.7：命中但未实现的 opcode（hex）。已实现 opcode 不含。
        pub unsupported_opcodes: Vec<String>,
    }

    impl Report {
        /// 未进入模拟的分支统一构造；`complete` 默认 false（fail-closed）。
        pub fn minimal(verdict: Verdict, file_kind: String, stop_reason: &str) -> Self {
            Self {
                verdict,
                file_kind,
                emulated: false,
                event_count: 0,
                usage: empty_usage(),
                stop_reason: stop_reason.into(),
                complete: false,
                dumps: 0,
                instructions: 0,
                cape_json: String::new(),
                notes: Vec::new(),
                spoofed_events: 0,
                spoofed_override_events: 0,
                spoofed_builtin_events: 0,
                unsupported_opcodes: Vec::new(),
            }
        }

        pub fn to_json(&self) -> String {
            format!(
                "{{\"label\":\"{}\",\"confidence\":{},\"score\":{},\"attack\":{},\"mbc\":{},\
                 \"evidence_count\":{},\"api_coverage\":{},\"incomplete_reason\":{},\
                 \"emulated\":{},\"event_count\":{},\"fuel_used\":{},\"virtual_ms\":{},\
                 \"complete\":{},\"stop_reason\":\"{}\",\"dumps\":{},\"instructions\":{},\"notes\":{},\
                 \"spoofed_events\":{},\"spoofed_override_events\":{},\"spoofed_builtin_events\":{},\
                 \"unsupported_opcodes\":{},\
                 \"evidence\":{}}}",
                self.verdict.label.as_str(),
                self.verdict.confidence,
                self.verdict.score,
                str_list(&self.verdict.attack),
                str_list(&self.verdict.mbc),
                self.verdict.evidence.len(),
                self.verdict.api_coverage,
                match &self.verdict.incomplete_reason {
                    Some(s) => format!("\"{}\"", panopt_core::event::esc(s)),
                    None => "null".into(),
                },
                self.emulated,
                self.event_count,
                self.usage.fuel_used,
                self.usage.virtual_ms,
                self.complete,
                panopt_core::event::esc(&self.stop_reason),
                self.dumps,
                self.instructions,
                str_list(&self.notes),
                self.spoofed_events,
                self.spoofed_override_events,
                self.spoofed_builtin_events,
                str_list(&self.unsupported_opcodes),
                evidence_list(&self.verdict.evidence),
            )
        }
    }

    /// 证据链明细，供 Python 研究层 `report.evidence` 契约消费。
    /// 只增字段不改既有字段位置（§3.4 兼容策略），旧 JSON 消费者忽略即可。
    fn evidence_list(v: &[panopt_core::verdict::Evidence]) -> String {
        let items: Vec<String> = v
            .iter()
            .map(|e| {
                format!(
                    "{{\"seq\":{},\"api\":\"{}\",\"detail\":\"{}\"}}",
                    e.seq,
                    panopt_core::event::esc(&e.api),
                    panopt_core::event::esc(&e.detail)
                )
            })
            .collect();
        format!("[{}]", items.join(","))
    }

    fn str_list(v: &[String]) -> String {
        let items: Vec<String> = v
            .iter()
            .map(|s| format!("\"{}\"", panopt_core::event::esc(s)))
            .collect();
        format!("[{}]", items.join(","))
    }

    fn empty_usage() -> Usage {
        Usage {
            fuel_used: 0,
            virtual_ms: 0,
            mem_used: 0,
        }
    }
}

pub mod engine {
    use super::coverage::CoverageReport;
    use super::report::Report;
    use panopt_analysis::{parse, rules, score};
    use panopt_core::budget::{Budget, BudgetMeter, Exhausted};
    use panopt_core::event::Event;
    use panopt_core::util::fnv1a_64;
    use panopt_core::verdict::Verdict;
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// 一次模拟的富输出。P1 只有 `Vec<Event>`，真实后端能给出完整性与覆盖率。
    #[derive(Debug, Clone, Default)]
    pub struct SimOutput {
        pub events: Vec<Event>,
        pub complete: bool,
        pub coverage: u8,
        pub stop_reason: String,
        pub dumps: usize,
        pub wx_hits: usize,
        pub instructions: u64,
        pub cape_json: String,
        pub notes: Vec<String>,
        /// 0.25.0 / WP3.5：返回值来自编造环境的事件数（= override + builtin）。
        pub spoofed_events: u32,
        /// 其中 `return_override` 显式覆盖的次数。
        pub spoofed_override_events: u32,
        /// 其中返回值本身取自 `SpoofConfig`（固有编造）的次数。
        pub spoofed_builtin_events: u32,
        /// 0.27.0 / WP3.7：命中但未实现的 opcode（hex）。已实现 opcode 不含。
        pub unsupported_opcodes: Vec<String>,
    }

    impl SimOutput {
        /// P1 后端的默认视图：认为执行完整、覆盖率满分。
        pub fn from_events(events: Vec<Event>) -> Self {
            Self {
                events,
                complete: true,
                coverage: 100,
                ..Default::default()
            }
        }
    }

    /// 可替换的模拟后端。只需实现 `run`；`run_full*` 有默认实现，
    /// 因此所有 P1 契约测试无需改动即可继续工作。
    pub trait Emulator: Send + Sync {
        fn run(&self, bytes: &[u8], meter: &mut BudgetMeter) -> Vec<Event>;

        fn run_full(&self, bytes: &[u8], meter: &mut BudgetMeter) -> SimOutput {
            SimOutput::from_events(self.run(bytes, meter))
        }

        /// `Engine` 已经 triage 过一次，把结构化 `Image` 传下来，避免重复解析。
        /// 默认忽略它并回落到 `run_full`，保持契约向后兼容。
        fn run_full_with_image(
            &self,
            bytes: &[u8],
            image: &panopt_analysis::format::Image,
            meter: &mut BudgetMeter,
        ) -> SimOutput {
            let _ = image;
            self.run_full(bytes, meter)
        }
    }

    /// P1 空后端：让契约可编译、可测，不假装有模拟能力。
    pub struct NullEmulator;
    impl Emulator for NullEmulator {
        fn run(&self, _bytes: &[u8], meter: &mut BudgetMeter) -> Vec<Event> {
            meter.tick(1);
            Vec::new()
        }
    }

    /// 注入预置轨迹，供单测 / 集成测试与「回放」使用。
    pub struct ScriptedEmulator {
        pub events: Vec<Event>,
    }
    impl Emulator for ScriptedEmulator {
        fn run(&self, _bytes: &[u8], meter: &mut BudgetMeter) -> Vec<Event> {
            meter.tick(self.events.len() as u64);
            self.events.clone()
        }
    }

    /// 真实后端：PE/ELF 加载 → 稀疏页虚拟内存 → x86-64 子集解释执行 →
    /// Windows API / Linux syscall 分发 → 统一轨迹 → 写后执行 dump。
    #[derive(Debug, Clone, Default)]
    pub struct RealEmulator {
        inner: panopt_os::Emulator,
    }

    impl RealEmulator {
        pub fn new() -> Self {
            Self::default()
        }
        pub fn with_spoof(spoof: panopt_os::SpoofConfig) -> Self {
            Self {
                inner: panopt_os::Emulator::with_spoof(spoof),
            }
        }
    }

    impl Emulator for RealEmulator {
        fn run(&self, bytes: &[u8], meter: &mut BudgetMeter) -> Vec<Event> {
            self.run_full(bytes, meter).events
        }

        fn run_full(&self, bytes: &[u8], meter: &mut BudgetMeter) -> SimOutput {
            match panopt_analysis::format::parse_image(
                bytes,
                &panopt_analysis::format::FormatLimits::default(),
            ) {
                Ok(img) => self.run_full_with_image(bytes, &img, meter),
                Err(e) => SimOutput {
                    complete: false,
                    coverage: 0,
                    stop_reason: "parse_error".into(),
                    notes: vec![e.to_string()],
                    ..Default::default()
                },
            }
        }

        fn run_full_with_image(
            &self,
            bytes: &[u8],
            image: &panopt_analysis::format::Image,
            meter: &mut BudgetMeter,
        ) -> SimOutput {
            match panopt_os::loader::load(bytes, image) {
                Ok(loaded) => {
                    let d = self.inner.run_loaded(loaded, meter);
                    SimOutput {
                        events: d.events,
                        complete: d.complete,
                        coverage: d.coverage,
                        stop_reason: d.stop_reason,
                        dumps: d.dumps.len(),
                        wx_hits: d.wx_hits,
                        instructions: d.instructions,
                        cape_json: d.cape_json,
                        notes: d.notes,
                        spoofed_events: d.spoofed_events,
                        spoofed_override_events: d.spoofed_override_events,
                        spoofed_builtin_events: d.spoofed_builtin_events,
                        unsupported_opcodes: d.unsupported_opcodes,
                    }
                }
                Err(e) => SimOutput {
                    complete: false,
                    coverage: 0,
                    stop_reason: "load_failed".into(),
                    notes: vec![e.to_string()],
                    ..Default::default()
                },
            }
        }
    }

    /// 0.25.0 / WP3.5：扫描选项。
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct ScanOptions {
        /// 跳过静态 triage 的快路径，**一定**进模拟。
        ///
        /// 快路径是性能优化，同时是攻击者可满足的绕过条件：低熵 + 无壳标记 +
        /// 无 W+X 节 + 导入数 > `parse::LOW_IMPORT_THRESHOLD` 的样本会被判
        /// `likely_clean` 并直接报 clean。0.25.0 实测：同一段注入链代码，3 个导入
        /// 判 Malicious，加一个 `IsDebuggerPresent` 变 4 个导入就判 Clean。
        ///
        /// 研究场景（「我要看这个样本到底做了什么」）应当打开它；批量初筛
        /// （「一百万个文件里挑可疑的」）应当保持默认，否则失去「快」的意义。
        pub force_emulate: bool,
    }

    pub struct Engine {
        rules: rules::RuleSet,
        emulator: Box<dyn Emulator>,
        cache: Mutex<HashMap<u64, Verdict>>,
    }

    impl Engine {
        /// 默认接真实模拟器；测试要隔离判定逻辑时用 `with_emulator` 注入脚本后端。
        pub fn new() -> Self {
            Self::with_emulator(Box::new(RealEmulator::new()))
        }

        pub fn with_emulator(emulator: Box<dyn Emulator>) -> Self {
            Self {
                rules: rules::RuleSet::compile(rules::builtin_rules())
                    .expect("内置规则必须通过编译期校验"),
                emulator,
                cache: Mutex::new(HashMap::new()),
            }
        }

        /// 0.23.0 / WP3.3：用**外部规则集**驱动判定（Detection as Code）。
        ///
        /// 规则必须先过 `RuleSet::compile` 的编译期校验，单事件规则与元数据越界
        /// 一律拒绝；返回 `Err` 而不是 panic，调用方（CLI / 回放门禁）据此 fail-closed。
        /// 判定路径、缓存与报告布局与 `new()` 完全一致，只换规则来源。
        pub fn with_rules(
            emulator: Box<dyn Emulator>,
            rules: Vec<rules::Rule>,
        ) -> Result<Self, &'static str> {
            Ok(Self {
                rules: rules::RuleSet::compile(rules)?,
                emulator,
                cache: Mutex::new(HashMap::new()),
            })
        }

        /// 0.23.0 / WP3.3：`with_rules` + 真实模拟器的常用组合。
        pub fn with_ruleset(rules: Vec<rules::Rule>) -> Result<Self, &'static str> {
            Self::with_rules(Box::new(RealEmulator::new()), rules)
        }

        /// 0.23.0 / WP3.3：当前引擎所用规则集的只读视图（供指纹 / lint / 覆盖度）。
        pub fn rules(&self) -> &[rules::Rule] {
            self.rules.rules()
        }

        /// 批量并行：无 GIL，单进程内共享只读规则集与快照。
        pub fn scan_batch(&self, samples: &[Vec<u8>], budget: Budget) -> Vec<Report> {
            std::thread::scope(|s| {
                let mut handles = Vec::with_capacity(samples.len());
                for sample in samples {
                    handles.push(s.spawn(move || self.scan(sample, budget)));
                }
                handles
                    .into_iter()
                    .map(|h| h.join().expect("worker panic"))
                    .collect()
            })
        }

        /// 默认扫描：静态 triage 命中 `likely_clean` 时走快路径不模拟。
        ///
        /// 0.25.0：快路径是**性能优化**，也是攻击者可满足的绕过条件（低熵 + 无壳
        /// 标记 + 无 W+X + 导入数 > `LOW_IMPORT_THRESHOLD`）。需要「一定模拟」的
        /// 研究场景请用 [`Engine::scan_with`] 配 `ScanOptions::force_emulate`。
        pub fn scan(&self, bytes: &[u8], budget: Budget) -> Report {
            self.scan_with(bytes, budget, ScanOptions::default())
        }

        /// 0.25.0 / WP3.5：带选项的扫描。
        pub fn scan_with(&self, bytes: &[u8], budget: Budget, opts: ScanOptions) -> Report {
            let key = fnv1a_64(bytes);
            if let Some(v) = self
                .cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&key)
            {
                let mut r = Report::minimal(v.clone(), "cached".into(), "cached");
                r.complete = true;
                return r;
            }

            let (triage, img) = match parse::triage_full(bytes, &parse::ParseLimits::default()) {
                Ok(t) => t,
                Err(e) => {
                    let mut v = Verdict::clean();
                    v.mark_incomplete(format!("parse_error: {e}"));
                    return Report::minimal(v, "invalid".into(), "parse_error");
                }
            };

            let kind = format!("{:?}", triage.kind);
            // 未知格式既不能判 clean，也不该浪费一次模拟。
            if triage.kind == parse::FileKind::Unknown {
                let mut v = Verdict::clean();
                v.mark_incomplete("unknown_format");
                return Report::minimal(v, kind, "unknown_format");
            }
            // 红线：连可加载段或入口点都没有，说明头部残缺 / 解析降级。
            // 这类输入根本没被分析过，绝不能落到快路径上被报成 clean。
            if img.sections.is_empty() || img.entry_rva == 0 {
                let mut v = Verdict::clean();
                v.mark_incomplete("no_executable_layout");
                return Report::minimal(v, kind, "no_executable_layout");
            }
            // 快路径：绝大多数样本到此为止，不进模拟。
            // 0.25.0：force_emulate 时跳过这道闸门 —— 静态特征可以被攻击者满足，
            // 研究场景必须能强制看行为。
            if !opts.force_emulate && triage.likely_clean() {
                let v = Verdict::clean();
                self.remember(key, &v);
                let mut r = Report::minimal(v, kind, "fast_path");
                r.complete = true;
                return r;
            }

            let mut meter = BudgetMeter::new(budget);
            let sim = self.emulator.run_full_with_image(bytes, &img, &mut meter);
            let event_count = sim.events.len();
            let matches = self.rules.eval(&sim.events);
            let mut v = score::score(&matches, sim.coverage);

            // 红线一：执行不完整（加载失败 / CPU fault / 预算熔断）绝不报 clean。
            if !sim.complete {
                let why = if sim.stop_reason.is_empty() || sim.stop_reason == "none" {
                    "emulation_incomplete".to_string()
                } else {
                    sim.stop_reason.clone()
                };
                v.mark_incomplete(why);
            }
            // 红线二：三重预算任一触发，同样标记不完整，并保留已有证据链。
            if meter.exhausted() != Exhausted::None {
                v.mark_incomplete(reason(meter.exhausted()));
            }

            let report = Report {
                verdict: v.clone(),
                file_kind: kind,
                emulated: true,
                event_count,
                usage: meter.usage(),
                stop_reason: sim.stop_reason,
                complete: sim.complete,
                dumps: sim.dumps,
                instructions: sim.instructions,
                cape_json: sim.cape_json,
                notes: sim.notes,
                spoofed_events: sim.spoofed_events,
                spoofed_override_events: sim.spoofed_override_events,
                spoofed_builtin_events: sim.spoofed_builtin_events,
                unsupported_opcodes: sim.unsupported_opcodes,
            };
            self.remember(key, &v);
            report
        }

        /// 0.12.0 / H2-WP2.2：给出本次输入的 ABI 覆盖率缺口报表。
        ///
        /// 独立跑一次模拟、不读 verdict 缓存，避免缓存只保留 `Verdict` 导致事件丢失；
        /// 也不改 `Report::to_json()` / C ABI，纯增量 API。
        pub fn coverage_report(&self, bytes: &[u8], budget: Budget) -> CoverageReport {
            let (triage, img) = match parse::triage_full(bytes, &parse::ParseLimits::default()) {
                Ok(t) => t,
                Err(_) => {
                    return CoverageReport::from_events_with_status(
                        &[],
                        false,
                        false,
                        "parse_error",
                    )
                }
            };
            if triage.kind == parse::FileKind::Unknown {
                return CoverageReport::from_events_with_status(
                    &[],
                    false,
                    false,
                    "unknown_format",
                );
            }
            if img.sections.is_empty() || img.entry_rva == 0 {
                return CoverageReport::from_events_with_status(
                    &[],
                    false,
                    false,
                    "no_executable_layout",
                );
            }
            if triage.likely_clean() {
                return CoverageReport::from_events_with_status(&[], false, false, "fast_path");
            }
            let mut meter = BudgetMeter::new(budget);
            let sim = self.emulator.run_full_with_image(bytes, &img, &mut meter);
            CoverageReport::from_events_with_status(
                &sim.events,
                true,
                sim.complete,
                sim.stop_reason,
            )
        }

        fn remember(&self, key: u64, v: &Verdict) {
            self.cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(key, v.clone());
        }
        pub fn cache_len(&self) -> usize {
            self.cache.lock().unwrap_or_else(|e| e.into_inner()).len()
        }
    }

    impl Default for Engine {
        fn default() -> Self {
            Self::new()
        }
    }

    fn reason(e: Exhausted) -> &'static str {
        match e {
            Exhausted::Fuel => "fuel_exhausted",
            Exhausted::Wall => "virtual_time_exhausted",
            Exhausted::Memory => "memory_exhausted",
            Exhausted::None => "none",
        }
    }
}

/// C ABI 的**实现层**。产品构建 `panic = "abort"`，崩溃隔离由外部 worker 进程负责，
/// 因此这里不做 `catch_unwind`（给了也是虚假安全感）。
///
/// 注意：`#[no_mangle]` 导出符号已下沉到独立的 `panopt-capi` crate（仅 `cdylib`）。
/// 本模块保留纯 Rust 实现与单测，`extern "C"` 签名不变，但不再导出全局 C 符号 ——
/// 这样 `panopt-sdk` 可以只产出 `rlib`，避开 cargo#6313 同名输出冲突
/// （`rlib + cdylib` 双 crate-type 在 `--all-targets --release` 下会把依赖 crate
/// 链接成两份不同实例，报 "multiple versions of crate panopt_core"）。
/// C 侧可见的 `panopt_scan` / `panopt_version` 名字、参数、结构体布局均零变化。
pub mod capi {
    use super::engine::Engine;
    use panopt_core::budget::Budget;

    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct PanoptResult {
        pub label: i32, // 0 clean / 1 suspicious / 2 malicious / 3 incomplete
        pub confidence: u8,
        pub score: u16,
        pub evidence_count: u32,
        pub api_coverage: u8,
        pub emulated: u8,
        pub reserved: u8,
    }

    pub const ERR_NULL: i32 = -1;
    pub const ERR_LEN: i32 = -2;
    /// ABI 版本号，语义与 `panopt_version()` 一致，供门面 crate 直接复用。
    pub const ABI_VERSION: u32 = 0x00_01_00;

    pub extern "C" fn panopt_version() -> u32 {
        ABI_VERSION
    }

    /// # Safety
    /// `data` 必须指向至少 `len` 字节可读内存；`out` 必须是有效可写指针。
    pub unsafe extern "C" fn panopt_scan(
        data: *const u8,
        len: usize,
        out: *mut PanoptResult,
    ) -> i32 {
        if data.is_null() || out.is_null() {
            return ERR_NULL;
        }
        if len == 0 || len > isize::MAX as usize {
            return ERR_LEN;
        }
        let bytes = std::slice::from_raw_parts(data, len);
        let report = Engine::new().scan(bytes, Budget::quick());
        *out = PanoptResult {
            label: match report.verdict.label {
                panopt_core::verdict::Label::Clean => 0,
                panopt_core::verdict::Label::Suspicious => 1,
                panopt_core::verdict::Label::Malicious => 2,
                panopt_core::verdict::Label::Incomplete => 3,
            },
            confidence: report.verdict.confidence,
            score: report.verdict.score,
            evidence_count: report.verdict.evidence.len() as u32,
            api_coverage: report.verdict.api_coverage,
            emulated: u8::from(report.emulated),
            reserved: 0,
        };
        0
    }
}

pub use coverage::{CoverageGap, CoverageReport, GapKind};
pub use engine::{
    Emulator, Engine, NullEmulator, RealEmulator, ScanOptions, ScriptedEmulator, SimOutput,
};
pub use report::Report;

#[cfg(test)]
mod tests {
    use super::*;
    use panopt_core::budget::{Budget, BudgetMeter};
    use panopt_core::event::{Event, EventKind, GuestOs};
    use panopt_core::verdict::Label;
    use panopt_os::fixtures::{self, SampleKind};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// 干净样本改用 P3 合成工厂的结构完整 PE。P1 时代的最小 MZ 头没有节表和
    /// 入口点，按现行 fail-closed 红线应判「分析不完整」，不该再拿来测快路径。
    fn pe() -> Vec<u8> {
        fixtures::build(SampleKind::Clean, GuestOs::Windows)
    }
    fn packed() -> Vec<u8> {
        let mut b = pe();
        b.extend_from_slice(b"UPX0 UPX1 packed payload");
        b.extend((0..=255u8).cycle().take(2048));
        b
    }
    fn injection_events() -> Vec<Event> {
        vec![
            Event::new(1, EventKind::Api, "VirtualAllocEx"),
            Event::new(2, EventKind::Api, "WriteProcessMemory"),
            Event::new(3, EventKind::Api, "CreateRemoteThread"),
        ]
    }

    struct CountingEmulator {
        calls: Arc<AtomicUsize>,
        events: Vec<Event>,
    }
    impl Emulator for CountingEmulator {
        fn run(&self, _b: &[u8], m: &mut BudgetMeter) -> Vec<Event> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            m.tick(self.events.len() as u64);
            self.events.clone()
        }
    }

    #[test]
    fn to_json_exports_evidence_detail_for_python_research_layer() {
        // 0.9.0：冻结的 Python 契约要 report.evidence.seq/api/detail，
        // Rust 侧必须逐条导出，且特殊字符转义，旧字段位置不变。
        let e = Engine::with_emulator(Box::new(ScriptedEmulator {
            events: injection_events(),
        }));
        let r = e.scan(&packed(), Budget::research_default());
        let json = r.to_json();
        assert!(json.contains("\"evidence\":["));
        // 明细必须与 verdict.evidence 逐条对应；不硬编码归因名（判定层可能用规则名）。
        assert!(!r.verdict.evidence.is_empty());
        for ev in &r.verdict.evidence {
            assert!(json.contains(&format!("\"api\":\"{}\"", ev.api)));
            assert!(json.contains(&format!("\"detail\":\"{}\"", ev.detail)));
        }
        // evidence_count 必须与明细条数一致，Python 侧据此做一致性校验。
        assert!(json.contains(&format!("\"evidence_count\":{}", r.verdict.evidence.len())));
    }

    #[test]
    fn clean_sample_never_enters_emulation() {
        let e = Engine::with_emulator(Box::new(NullEmulator));
        let r = e.scan(&pe(), Budget::research_default());
        assert!(!r.emulated);
        assert_eq!(r.verdict.label, Label::Clean);
        assert_eq!(r.usage.fuel_used, 0);
        assert_eq!(r.stop_reason, "fast_path");
    }

    #[test]
    fn suspicious_sample_runs_emulator_and_produces_evidence() {
        let e = Engine::with_emulator(Box::new(ScriptedEmulator {
            events: injection_events(),
        }));
        let r = e.scan(&packed(), Budget::research_default());
        assert!(r.emulated);
        assert_eq!(r.event_count, 3);
        assert!(r.verdict.is_actionable());
        assert_eq!(r.verdict.evidence.len(), 3);
        assert!(r.to_json().contains("\"emulated\":true"));
    }

    #[test]
    fn budget_exhaustion_is_incomplete_not_clean() {
        let tiny = Budget {
            fuel: 2,
            wall_ms: 10_000,
            mem_bytes: 1 << 20,
        };
        let e = Engine::with_emulator(Box::new(ScriptedEmulator {
            events: injection_events(),
        }));
        let r = e.scan(&packed(), tiny);
        assert_eq!(r.verdict.label, Label::Incomplete);
        assert_eq!(
            r.verdict.incomplete_reason.as_deref(),
            Some("fuel_exhausted")
        );
        assert_eq!(r.verdict.evidence.len(), 3, "证据链不能因超时被丢弃");
    }

    #[test]
    fn cache_prevents_second_emulator_run() {
        let counter = Arc::new(AtomicUsize::new(0));
        let e = Engine::with_emulator(Box::new(CountingEmulator {
            calls: Arc::clone(&counter),
            events: injection_events(),
        }));
        let b = packed();
        e.scan(&b, Budget::research_default());
        assert_eq!(counter.load(Ordering::SeqCst), 1);
        let r = e.scan(&b, Budget::research_default());
        assert_eq!(
            counter.load(Ordering::SeqCst),
            1,
            "缓存命中不得再跑一次模拟"
        );
        assert_eq!(e.cache_len(), 1);
        assert_eq!(r.file_kind, "cached");
        assert!(!r.emulated);
    }

    #[test]
    fn batch_preserves_order_and_count() {
        let e = Engine::new();
        let samples = vec![pe(), packed(), pe()];
        let reports = e.scan_batch(&samples, Budget::research_default());
        assert_eq!(reports.len(), 3);
        assert_eq!(reports[0].verdict.label, Label::Clean);
        assert_eq!(reports[2].verdict.label, Label::Clean);
    }

    #[test]
    fn unknown_format_is_incomplete_not_clean() {
        let e = Engine::new();
        let r = e.scan(
            b"not an executable, just plain text",
            Budget::research_default(),
        );
        assert_eq!(r.verdict.label, Label::Incomplete);
        assert_eq!(
            r.verdict.incomplete_reason.as_deref(),
            Some("unknown_format")
        );
        assert!(!r.emulated, "未知格式不应进入模拟");
        assert!(!r.complete);
    }

    #[test]
    fn malformed_input_yields_incomplete_not_panic() {
        let e = Engine::new();
        let r = e.scan(&[1u8, 2, 3], Budget::research_default());
        assert_eq!(r.verdict.label, Label::Incomplete);
        assert!(r
            .verdict
            .incomplete_reason
            .as_deref()
            .unwrap()
            .contains("parse_error"));
    }

    // ---- 真实后端端到端（P4 闭环）----

    #[test]
    fn real_emulator_drives_windows_injection_to_malicious() {
        let e = Engine::new();
        let r = e.scan(
            &fixtures::build(SampleKind::Injection, GuestOs::Windows),
            Budget::research_default(),
        );
        assert!(r.emulated);
        assert!(r.complete, "{} / {:?}", r.stop_reason, r.notes);
        assert_eq!(r.stop_reason, "halted");
        assert!(r.event_count >= 3, "应产出完整注入链轨迹");
        assert_eq!(r.verdict.label, Label::Malicious, "{:?}", r.verdict);
        assert!(r.verdict.attack.iter().any(|t| t == "T1055"));
        assert_eq!(r.verdict.evidence.len(), 3, "证据链必须可展开到事件序号");
        assert!(r.cape_json.contains("\"status\":\"attempted\""));
        assert!(r.cape_json.contains("\"api\":\"VirtualAllocEx\""));
        assert!(r.to_json().contains("\"complete\":true"));
    }

    #[test]
    fn linux_syscall_trace_matches_cross_platform_rule() {
        // 同一进程（Linux 宿主）解析并模拟 ELF，能力标签把 syscall 归一到 Windows 规则。
        let e = Engine::new();
        let r = e.scan(
            &fixtures::build(SampleKind::Injection, GuestOs::Linux),
            Budget::research_default(),
        );
        assert!(r.complete, "{} / {:?}", r.stop_reason, r.notes);
        assert_eq!(r.verdict.label, Label::Malicious, "{:?}", r.verdict);
        assert!(r.cape_json.contains("\"api\":\"mmap\""));
        assert!(r.cape_json.contains("\"guest_os\":\"linux\""));
    }

    #[test]
    fn packed_sample_exports_real_memory_dump() {
        let e = Engine::new();
        let r = e.scan(
            &fixtures::build(SampleKind::Packed, GuestOs::Windows),
            Budget::research_default(),
        );
        assert!(r.dumps >= 1, "写后执行必须产出 dump: {:?}", r.notes);
        assert!(r.cape_json.contains("unpacked_image_header"));
    }

    #[test]
    fn virtual_clock_exhaustion_is_incomplete_not_clean() {
        let e = Engine::new();
        let r = e.scan(
            &fixtures::build(SampleKind::AntiAnalysis, GuestOs::Windows),
            Budget::research_default(),
        );
        assert!(!r.complete);
        assert_eq!(r.verdict.label, Label::Incomplete);
        assert!(r.event_count >= 1, "熔断前的部分轨迹必须保留");
        assert!(r.usage.virtual_ms >= 5_000);
    }

    #[test]
    fn malformed_executable_is_incomplete_not_clean() {
        for os in [GuestOs::Windows, GuestOs::Linux] {
            let e = Engine::new();
            let r = e.scan(
                &fixtures::build(SampleKind::Malformed, os),
                Budget::research_default(),
            );
            assert_eq!(r.verdict.label, Label::Incomplete, "{os:?}");
            assert!(!r.complete, "{os:?}");
        }
    }

    #[test]
    fn real_emulation_is_deterministic() {
        let b = fixtures::build(SampleKind::Injection, GuestOs::Windows);
        let a = Engine::new().scan(&b, Budget::research_default());
        let c = Engine::new().scan(&b, Budget::research_default());
        assert_eq!(a.cape_json, c.cape_json);
        assert_eq!(a.to_json(), c.to_json());
    }

    #[test]
    fn capi_rejects_null_and_zero_length() {
        unsafe {
            assert_eq!(
                capi::panopt_scan(std::ptr::null(), 0, std::ptr::null_mut()),
                capi::ERR_NULL
            );
            let mut out = capi::PanoptResult {
                label: -9,
                confidence: 0,
                score: 0,
                evidence_count: 0,
                api_coverage: 0,
                emulated: 0,
                reserved: 0,
            };
            let buf = [0u8; 4];
            assert_eq!(capi::panopt_scan(buf.as_ptr(), 0, &mut out), capi::ERR_LEN);
            assert_eq!(
                capi::panopt_scan(buf.as_ptr(), 4, std::ptr::null_mut()),
                capi::ERR_NULL
            );
        }
    }

    #[test]
    fn capi_roundtrip_on_valid_sample() {
        let mut out = capi::PanoptResult {
            label: -9,
            confidence: 0,
            score: 0,
            evidence_count: 0,
            api_coverage: 0,
            emulated: 0,
            reserved: 0,
        };
        let b = pe();
        let rc = unsafe { capi::panopt_scan(b.as_ptr(), b.len(), &mut out) };
        assert_eq!(rc, 0);
        assert_eq!(out.label, 0);
        assert_eq!(out.emulated, 0);
        assert!(capi::panopt_version() > 0);
    }
}
