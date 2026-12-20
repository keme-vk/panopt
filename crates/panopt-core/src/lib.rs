//! # panopt-core
//!
//! PANOPT 的基础契约层：错误、预算、事件流、判定结果、通用工具。
//! **零外部依赖、禁止 unsafe**，便于被所有上层 crate 与 FFI 边界信任。

#![forbid(unsafe_code)]

pub mod memprot;
pub mod reader;

pub mod error {
    use std::fmt;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        Truncated { offset: usize, need: usize },
        LimitExceeded { what: &'static str, limit: usize },
        Unsupported(&'static str),
        BudgetExhausted(&'static str),
        Internal(&'static str),
    }

    impl fmt::Display for Error {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Error::Truncated { offset, need } => {
                    write!(f, "输入在 offset {offset} 处截断，需要 {need} 字节")
                }
                Error::LimitExceeded { what, limit } => write!(f, "{what} 超过上限 {limit}"),
                Error::Unsupported(s) => write!(f, "不支持：{s}"),
                Error::BudgetExhausted(s) => write!(f, "预算耗尽：{s}"),
                Error::Internal(s) => write!(f, "内部错误：{s}"),
            }
        }
    }

    impl std::error::Error for Error {}
    pub type Result<T> = std::result::Result<T, Error>;
}

pub mod budget {
    /// 单次分析的硬预算。虚拟时钟下 `wall_ms` 是"虚拟毫秒"，不消耗真实等待。
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Budget {
        pub fuel: u64,
        pub wall_ms: u64,
        pub mem_bytes: usize,
    }

    impl Budget {
        pub const fn research_default() -> Self {
            Self {
                fuel: 100_000_000,
                wall_ms: 5_000,
                mem_bytes: 512 * 1024 * 1024,
            }
        }
        pub const fn quick() -> Self {
            Self {
                fuel: 2_000_000,
                wall_ms: 200,
                mem_bytes: 64 * 1024 * 1024,
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Exhausted {
        None,
        Fuel,
        Wall,
        Memory,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Usage {
        pub fuel_used: u64,
        pub virtual_ms: u64,
        pub mem_used: usize,
    }

    /// 三重预算计：指令数 / 虚拟时间 / 客户机内存，任一先到即熔断。
    #[derive(Debug, Clone)]
    pub struct BudgetMeter {
        limit: Budget,
        fuel_used: u64,
        virtual_ms: u64,
        mem_used: usize,
        reason: Exhausted,
    }

    impl BudgetMeter {
        pub fn new(limit: Budget) -> Self {
            Self {
                limit,
                fuel_used: 0,
                virtual_ms: 0,
                mem_used: 0,
                reason: Exhausted::None,
            }
        }

        /// 扣除 `insns` 条指令；返回 false 表示必须停止。加饱和，防溢出回绕。
        pub fn tick(&mut self, insns: u64) -> bool {
            if self.reason != Exhausted::None {
                return false;
            }
            self.fuel_used = self.fuel_used.saturating_add(insns);
            if self.fuel_used >= self.limit.fuel {
                self.reason = Exhausted::Fuel;
                return false;
            }
            true
        }

        pub fn alloc(&mut self, n: usize) -> bool {
            if self.reason != Exhausted::None {
                return false;
            }
            let next = self.mem_used.saturating_add(n);
            if next > self.limit.mem_bytes {
                self.reason = Exhausted::Memory;
                return false;
            }
            self.mem_used = next;
            true
        }

        /// 虚拟时钟推进。Sleep/RDTSC 只推进这里，不真的睡。
        pub fn advance_clock(&mut self, ms: u64) -> bool {
            if self.reason != Exhausted::None {
                return false;
            }
            self.virtual_ms = self.virtual_ms.saturating_add(ms);
            if self.virtual_ms >= self.limit.wall_ms {
                self.reason = Exhausted::Wall;
                return false;
            }
            true
        }

        pub fn exhausted(&self) -> Exhausted {
            self.reason
        }
        pub fn usage(&self) -> Usage {
            Usage {
                fuel_used: self.fuel_used,
                virtual_ms: self.virtual_ms,
                mem_used: self.mem_used,
            }
        }
    }
}

pub mod event {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Arch {
        X86,
        X86_64,
        Arm,
        Arm64,
    }
    impl Arch {
        pub fn as_str(self) -> &'static str {
            match self {
                Arch::X86 => "x86",
                Arch::X86_64 => "x86_64",
                Arch::Arm => "arm",
                Arch::Arm64 => "arm64",
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum GuestOs {
        Windows,
        Linux,
        MacOS,
    }
    impl GuestOs {
        pub fn as_str(self) -> &'static str {
            match self {
                GuestOs::Windows => "windows",
                GuestOs::Linux => "linux",
                GuestOs::MacOS => "macos",
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum EventKind {
        Api,
        Syscall,
        MemWrite,
        MemExec,
        File,
        Registry,
        Network,
        Process,
    }
    impl EventKind {
        pub fn as_str(self) -> &'static str {
            match self {
                EventKind::Api => "api",
                EventKind::Syscall => "syscall",
                EventKind::MemWrite => "mem_write",
                EventKind::MemExec => "mem_exec",
                EventKind::File => "file",
                EventKind::Registry => "registry",
                EventKind::Network => "network",
                EventKind::Process => "process",
            }
        }
    }

    /// 与宿主 OS 无关的统一事件。模拟执行里 **永远是 attempted**（打算做），
    /// 真实沙箱轨迹才允许 observed；二者不得混用。
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Event {
        pub seq: u64,
        pub tid: u32,
        pub arch: Arch,
        pub guest_os: GuestOs,
        pub kind: EventKind,
        pub name: String,
        pub args: Vec<(String, String)>,
        pub retval: i64,
        pub caller_pc: u64,
        pub module: String,
        pub observed: bool,
        pub tags: Vec<String>,
    }

    impl Event {
        pub fn new(seq: u64, kind: EventKind, name: impl Into<String>) -> Self {
            Self {
                seq,
                tid: 0,
                arch: Arch::X86_64,
                guest_os: GuestOs::Windows,
                kind,
                name: name.into(),
                args: Vec::new(),
                retval: 0,
                caller_pc: 0,
                module: String::new(),
                observed: false,
                tags: Vec::new(),
            }
        }
        pub fn with_arg(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
            self.args.push((k.into(), v.into()));
            self
        }
        /// CAPE JSON 兼容的最小字段集，供 capa `-f cape` 消费。
        pub fn cape_json(&self) -> String {
            let args = self
                .args
                .iter()
                .map(|(k, v)| format!("\"{}\":\"{}\"", esc(k), esc(v)))
                .collect::<Vec<_>>()
                .join(",");
            // tags 必须导出：`norm:*` 能力标签是跨平台规则复用的唯一依据，
            // 丢掉它「轨迹 → 回放」就不闭合，Linux syscall 轨迹再也命不中 Windows 规则。
            let tags = self
                .tags
                .iter()
                .map(|t| format!("\"{}\"", esc(t)))
                .collect::<Vec<_>>()
                .join(",");
            format!(
                "{{\"seq\":{},\"tid\":{},\"arch\":\"{}\",\"guest_os\":\"{}\",\"kind\":\"{}\",\
                 \"api\":\"{}\",\"arguments\":{{{}}},\"retval\":{},\"caller_pc\":\"{:#x}\",\
                 \"module\":\"{}\",\"tags\":[{}],\"status\":\"{}\"}}",
                self.seq,
                self.tid,
                self.arch.as_str(),
                self.guest_os.as_str(),
                self.kind.as_str(),
                esc(&self.name),
                args,
                self.retval,
                self.caller_pc,
                esc(&self.module),
                tags,
                if self.observed {
                    "observed"
                } else {
                    "attempted"
                }
            )
        }
    }

    pub fn esc(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for c in s.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
                c => out.push(c),
            }
        }
        out
    }
}

pub mod verdict {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Label {
        Clean,
        Suspicious,
        Malicious,
        Incomplete,
    }
    impl Label {
        pub fn as_str(self) -> &'static str {
            match self {
                Label::Clean => "clean",
                Label::Suspicious => "suspicious",
                Label::Malicious => "malicious",
                Label::Incomplete => "incomplete",
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Evidence {
        pub seq: u64,
        pub api: String,
        pub detail: String,
    }

    /// 分数只是排序索引，不是结论；标签、证据链、置信度、覆盖度必须并列输出。
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Verdict {
        pub label: Label,
        pub confidence: u8,
        pub score: u16,
        pub attack: Vec<String>,
        pub mbc: Vec<String>,
        pub evidence: Vec<Evidence>,
        pub ioc: Vec<String>,
        pub api_coverage: u8,
        pub incomplete_reason: Option<String>,
    }

    impl Verdict {
        pub fn clean() -> Self {
            Self {
                label: Label::Clean,
                confidence: 100,
                score: 0,
                attack: vec![],
                mbc: vec![],
                evidence: vec![],
                ioc: vec![],
                api_coverage: 100,
                incomplete_reason: None,
            }
        }
        pub fn set_confidence(&mut self, c: u8) {
            self.confidence = c.min(100);
        }
        pub fn add_evidence(&mut self, e: Evidence) {
            self.evidence.push(e);
        }
        /// 执行不完整时输出"分析不完整"，绝不退化成"未见恶意"。
        pub fn mark_incomplete(&mut self, reason: impl Into<String>) {
            self.label = Label::Incomplete;
            self.incomplete_reason = Some(reason.into());
        }
        pub fn is_actionable(&self) -> bool {
            matches!(self.label, Label::Suspicious | Label::Malicious)
        }
    }
}

pub mod util {
    pub fn fnv1a_64(bytes: &[u8]) -> u64 {
        let mut h: u64 = 0xcbf29ce484222325;
        for &b in bytes {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        h
    }

    /// 香农熵（bit/byte）。全同字节 = 0，均匀分布 = 8。
    pub fn shannon_entropy(bytes: &[u8]) -> f32 {
        if bytes.is_empty() {
            return 0.0;
        }
        let mut counts = [0u32; 256];
        for &b in bytes {
            counts[b as usize] += 1;
        }
        let n = bytes.len() as f32;
        counts
            .iter()
            .filter(|&&c| c > 0)
            .map(|&c| {
                let p = c as f32 / n;
                -p * p.log2()
            })
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- budget ----
    #[test]
    fn budget_fuel_exhausts_exactly_at_limit() {
        let mut m = budget::BudgetMeter::new(budget::Budget {
            fuel: 10,
            wall_ms: 100,
            mem_bytes: 1024,
        });
        assert!(m.tick(9));
        assert!(!m.tick(1)); // 恰好到上限即停
        assert_eq!(m.exhausted(), budget::Exhausted::Fuel);
        assert_eq!(m.usage().fuel_used, 10);
    }

    #[test]
    fn budget_fuel_does_not_overflow_wrap() {
        let mut m = budget::BudgetMeter::new(budget::Budget {
            fuel: u64::MAX,
            wall_ms: 1,
            mem_bytes: 1,
        });
        m.tick(u64::MAX - 1);
        m.tick(1000); // 必须饱和而非回绕成小值
        assert_eq!(m.usage().fuel_used, u64::MAX);
        assert_eq!(m.exhausted(), budget::Exhausted::Fuel);
    }

    #[test]
    fn budget_memory_and_clock_are_independent_trips() {
        let mut m = budget::BudgetMeter::new(budget::Budget {
            fuel: 1000,
            wall_ms: 50,
            mem_bytes: 100,
        });
        assert!(m.alloc(60));
        assert!(!m.alloc(41));
        assert_eq!(m.exhausted(), budget::Exhausted::Memory);

        let mut c = budget::BudgetMeter::new(budget::Budget {
            fuel: 1000,
            wall_ms: 50,
            mem_bytes: 100,
        });
        assert!(c.advance_clock(49));
        assert!(!c.advance_clock(1));
        assert_eq!(c.exhausted(), budget::Exhausted::Wall);
    }

    #[test]
    fn once_exhausted_every_gate_refuses() {
        let mut m = budget::BudgetMeter::new(budget::Budget::quick());
        assert!(!m.tick(budget::Budget::quick().fuel));
        assert!(!m.tick(1));
        assert!(!m.alloc(1));
        assert!(!m.advance_clock(1));
    }

    #[test]
    fn presets_are_sane() {
        let d = budget::Budget::research_default();
        let q = budget::Budget::quick();
        assert!(d.fuel > q.fuel && d.wall_ms > q.wall_ms && d.mem_bytes > q.mem_bytes);
    }

    // ---- event ----
    #[test]
    fn cape_json_fields_and_attempted_default() {
        let e = event::Event::new(7, event::EventKind::Api, "VirtualAlloc")
            .with_arg("flProtect", "0x40");
        let s = e.cape_json();
        assert!(s.contains("\"seq\":7"));
        assert!(s.contains("\"api\":\"VirtualAlloc\""));
        assert!(s.contains("\"flProtect\":\"0x40\""));
        assert!(s.contains("\"status\":\"attempted\"")); // 模拟执行默认 attempted
        assert!(s.contains("\"caller_pc\":\"0x0\""));
    }

    #[test]
    fn cape_json_escapes_hostile_strings() {
        let e = event::Event::new(1, event::EventKind::File, "C:\\a\"b\n\x01");
        let s = e.cape_json();
        assert!(s.contains("C:\\\\a\\\"b\\n\\u0001"));
    }

    #[test]
    fn observed_flag_is_explicit() {
        let mut e = event::Event::new(1, event::EventKind::Network, "connect");
        assert!(!e.observed);
        e.observed = true;
        assert!(e.cape_json().contains("\"status\":\"observed\""));
    }

    /// REG-003：CAPE JSON 导出曾丢 `tags`，导致 trace → replay 后能力标签消失。
    #[test]
    fn cape_json_exports_tags_for_replay() {
        let mut e = event::Event::new(9, event::EventKind::Syscall, "mmap");
        e.tags = vec!["cap:alloc_exec".into(), "norm:VirtualAllocEx".into()];
        let s = e.cape_json();
        assert!(s.contains("\"tags\":[\"cap:alloc_exec\",\"norm:VirtualAllocEx\"]"));
        assert!(s.contains("\"api\":\"mmap\""), "原始名不得被归一化改写");
        assert!(s.contains("\"status\":\"attempted\""));
    }

    /// REG-003 编号锚点；保留原测试名以稳定既有文档中的命令。
    #[test]
    fn reg_003_cape_json_exports_tags() {
        cape_json_exports_tags_for_replay();
    }

    // ---- verdict ----
    #[test]
    fn incomplete_keeps_evidence_and_never_becomes_clean() {
        let mut v = verdict::Verdict::clean();
        v.add_evidence(verdict::Evidence {
            seq: 3,
            api: "NtWriteVirtualMemory".into(),
            detail: "跨进程写".into(),
        });
        v.mark_incomplete("budget_exhausted");
        assert_eq!(v.label, verdict::Label::Incomplete);
        assert_eq!(v.evidence.len(), 1);
        assert_eq!(v.incomplete_reason.as_deref(), Some("budget_exhausted"));
        assert!(!v.is_actionable());
    }

    #[test]
    fn confidence_is_clamped_to_100() {
        let mut v = verdict::Verdict::clean();
        v.set_confidence(200);
        assert_eq!(v.confidence, 100);
    }

    // ---- util ----
    #[test]
    fn fnv1a_has_stable_golden_values() {
        assert_eq!(util::fnv1a_64(b""), 0xcbf29ce484222325);
        assert_eq!(util::fnv1a_64(b"a"), 0xaf63dc4c8601ec8c);
        assert_eq!(util::fnv1a_64(b"MZ"), util::fnv1a_64(b"MZ"));
    }

    #[test]
    fn entropy_bounds() {
        assert_eq!(util::shannon_entropy(&[]), 0.0);
        assert_eq!(util::shannon_entropy(&[0u8; 1024]), 0.0);
        let uniform: Vec<u8> = (0..=255u8).collect();
        assert!((util::shannon_entropy(&uniform) - 8.0).abs() < 1e-4);
    }

    // ---- error ----
    #[test]
    fn error_display_is_informative() {
        let e = error::Error::Truncated {
            offset: 64,
            need: 4,
        };
        assert!(e.to_string().contains("64"));
        assert!(e.to_string().contains("4"));
    }

    /// G6 覆盖率补齐：把对外暴露的枚举 `as_str` / `Prot` 八种组合 /
    /// `Reader` 边界读与 `Error` Display 的剩余分支一次走完，
    /// 避免「core ≥ 90%」只停在纸面目标上。
    #[test]
    fn public_accessor_and_reader_edge_surfaces_are_exercised() {
        assert_eq!(
            error::Error::LimitExceeded {
                what: "x",
                limit: 8
            }
            .to_string(),
            "x 超过上限 8"
        );
        assert_eq!(error::Error::Unsupported("y").to_string(), "不支持：y");
        assert_eq!(
            error::Error::BudgetExhausted("fuel").to_string(),
            "预算耗尽：fuel"
        );
        assert_eq!(error::Error::Internal("z").to_string(), "内部错误：z");

        assert_eq!(event::Arch::X86.as_str(), "x86");
        assert_eq!(event::Arch::X86_64.as_str(), "x86_64");
        assert_eq!(event::Arch::Arm.as_str(), "arm");
        assert_eq!(event::Arch::Arm64.as_str(), "arm64");
        assert_eq!(event::GuestOs::Windows.as_str(), "windows");
        assert_eq!(event::GuestOs::Linux.as_str(), "linux");
        assert_eq!(event::GuestOs::MacOS.as_str(), "macos");
        assert_eq!(event::EventKind::Api.as_str(), "api");
        assert_eq!(event::EventKind::Syscall.as_str(), "syscall");
        assert_eq!(event::EventKind::MemWrite.as_str(), "mem_write");
        assert_eq!(event::EventKind::MemExec.as_str(), "mem_exec");
        assert_eq!(event::EventKind::File.as_str(), "file");
        assert_eq!(event::EventKind::Registry.as_str(), "registry");
        assert_eq!(event::EventKind::Network.as_str(), "network");
        assert_eq!(event::EventKind::Process.as_str(), "process");
        assert_eq!(event::esc("a\r\t\n\\\""), "a\\r\\t\\n\\\\\\\"");

        assert_eq!(verdict::Label::Clean.as_str(), "clean");
        assert_eq!(verdict::Label::Suspicious.as_str(), "suspicious");
        assert_eq!(verdict::Label::Malicious.as_str(), "malicious");
        assert_eq!(verdict::Label::Incomplete.as_str(), "incomplete");

        use memprot::Prot;
        let cases = [
            (
                Prot {
                    read: true,
                    write: true,
                    exec: true,
                },
                "RWX",
            ),
            (
                Prot {
                    read: true,
                    write: true,
                    exec: false,
                },
                "RW-",
            ),
            (
                Prot {
                    read: true,
                    write: false,
                    exec: true,
                },
                "R-X",
            ),
            (
                Prot {
                    read: true,
                    write: false,
                    exec: false,
                },
                "R--",
            ),
            (
                Prot {
                    read: false,
                    write: true,
                    exec: true,
                },
                "-WX",
            ),
            (
                Prot {
                    read: false,
                    write: true,
                    exec: false,
                },
                "-W-",
            ),
            (
                Prot {
                    read: false,
                    write: false,
                    exec: true,
                },
                "--X",
            ),
            (Prot::NONE, "---"),
        ];
        for (p, want) in cases {
            assert_eq!(p.as_str(), want);
        }
        assert!(Prot::RWX.is_wx());
        assert!(!Prot::RX.is_wx());

        let buf = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let mut le = reader::Reader::new(&buf, reader::Endian::Little);
        assert_eq!(le.len(), 8);
        assert!(!le.is_empty());
        assert_eq!(le.remaining(), 8);
        assert_eq!(le.u64e().unwrap(), 0x0807_0605_0403_0201);
        let mut be = reader::Reader::new(&buf, reader::Endian::Big);
        assert_eq!(be.u64e().unwrap(), 0x0102_0304_0506_0708);
        let at = reader::Reader::new(&buf, reader::Endian::Little);
        assert_eq!(at.u16le_at(0).unwrap(), 0x0201);
        assert_eq!(at.u64le_at(0).unwrap(), 0x0807_0605_0403_0201);
        assert!(at.slice_at(7, 2).is_err());
        let mut seek = reader::Reader::new(&buf, reader::Endian::Little);
        assert!(seek.seek(9).is_err());
        assert!(seek.skip(8).is_ok());
        assert_eq!(seek.remaining(), 0);
    }
}
