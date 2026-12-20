//! 统一轨迹：与宿主 OS 无关的事件流 + CAPE JSON 导出 + API 覆盖率统计。
//!
//! - `seq` 由 `Trace` 统一分配，保证同一输入连续回放完全一致（L3 golden）；
//! - `tid` 由调用方按入口点切换，TLS callback / 导出函数轨迹不会混成一个线程；
//! - 模拟事件一律 `attempted`，`observed` 只在回放真实沙箱轨迹时才置位；
//! - 未实现 API 是**一等公民**：命中即计数，直接压低 `api_coverage`，
//!   上层据此降置信度，避免"未实现的调用走了假路径还给出高置信结论"（R1）。

use panopt_core::event::{Arch, Event, EventKind, GuestOs};
use std::collections::BTreeMap;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone)]
pub struct Trace {
    pub events: Vec<Event>,
    pub unimplemented: BTreeMap<String, u32>,
    pub total_calls: u32,
    pub implemented_calls: u32,
    seq: u64,
    /// 当前入口点对应的虚拟线程号；`push` 会把它写进每个事件。
    pub tid: u32,
    pub arch: Arch,
    pub guest_os: GuestOs,
    /// 反模拟 / 环境欺骗触发的分支单独标记来源，不与普通事件混为一谈。
    ///
    /// 0.25.0 / WP3.5：等于 `spoofed_override_events + spoofed_builtin_events`。
    /// 0.24.0 及之前只统计 `return_override` 命中，固有编造（`IsDebuggerPresent`
    /// 返回 `debugger_present` 等）完全不计数也不打标 —— 报告因此隐瞒了
    /// 「判定建立在编造环境之上」这一事实。
    pub spoofed_events: u32,
    /// `return_override` 显式覆盖返回值的次数（分析师主动改写）。
    pub spoofed_override_events: u32,
    /// 返回值本身取自 `SpoofConfig` 的次数（固有编造）。
    pub spoofed_builtin_events: u32,
}

impl Trace {
    pub fn new(arch: Arch, guest_os: GuestOs) -> Self {
        Self {
            events: Vec::new(),
            unimplemented: BTreeMap::new(),
            total_calls: 0,
            implemented_calls: 0,
            seq: 0,
            tid: 0,
            arch,
            guest_os,
            spoofed_events: 0,
            spoofed_override_events: 0,
            spoofed_builtin_events: 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn push(
        &mut self,
        kind: EventKind,
        name: impl Into<String>,
        args: Vec<(String, String)>,
        retval: i64,
        caller_pc: u64,
        module: &str,
        tags: &[&str],
    ) -> u64 {
        let mut e = Event::new(self.seq, kind, name);
        e.seq = self.seq;
        e.tid = self.tid;
        e.arch = self.arch;
        e.guest_os = self.guest_os;
        e.args = args;
        e.retval = retval;
        e.caller_pc = caller_pc;
        e.module = module.into();
        e.tags = tags.iter().map(|s| (*s).to_string()).collect();
        e.observed = false; // 模拟执行的语义红线
        self.seq += 1;
        self.events.push(e);
        self.seq - 1
    }

    pub fn record_call(&mut self, implemented: bool) {
        self.total_calls = self.total_calls.saturating_add(1);
        if implemented {
            self.implemented_calls = self.implemented_calls.saturating_add(1);
        }
    }

    pub fn note_unimplemented(&mut self, name: &str) {
        *self.unimplemented.entry(name.to_string()).or_insert(0) += 1;
    }

    /// 覆盖率 = 已实现调用 / 全部调用。零调用时返回 100（没有证据说明覆盖不足）。
    pub fn coverage(&self) -> u8 {
        if self.total_calls == 0 {
            return 100;
        }
        ((self.implemented_calls as u64 * 100) / self.total_calls as u64).min(100) as u8
    }

    pub fn top_missing(&self, n: usize) -> Vec<(&String, &u32)> {
        let mut v: Vec<_> = self.unimplemented.iter().collect();
        v.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        v.into_iter().take(n).collect()
    }

    /// CAPE JSON 兼容导出，`capa -f cape` 可直接消费。
    pub fn to_cape_json(&self) -> String {
        let calls = self
            .events
            .iter()
            .map(|e| e.cape_json())
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"schema_version\":{},\"arch\":\"{}\",\"guest_os\":\"{}\",\"status\":\"attempted\",\
             \"api_coverage\":{},\"total_calls\":{},\"implemented_calls\":{},\"calls\":[{}]}}",
            SCHEMA_VERSION,
            self.arch.as_str(),
            self.guest_os.as_str(),
            self.coverage(),
            self.total_calls,
            self.implemented_calls,
            calls
        )
    }

    /// 逐行 JSON，便于流式写入大轨迹。
    pub fn to_jsonl(&self) -> String {
        self.events
            .iter()
            .map(|e| e.cape_json())
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seq_is_monotonic_and_deterministic() {
        let mut a = Trace::new(Arch::X86_64, GuestOs::Windows);
        a.push(EventKind::Api, "A", vec![], 0, 0, "m", &[]);
        a.push(EventKind::Api, "B", vec![], 0, 0, "m", &[]);
        let mut b = Trace::new(Arch::X86_64, GuestOs::Windows);
        b.push(EventKind::Api, "A", vec![], 0, 0, "m", &[]);
        b.push(EventKind::Api, "B", vec![], 0, 0, "m", &[]);
        assert_eq!(a.to_jsonl(), b.to_jsonl());
        assert_eq!(a.events[1].seq, 1);
    }

    #[test]
    fn tid_changes_are_carried_into_events() {
        let mut t = Trace::new(Arch::X86_64, GuestOs::Windows);
        t.push(EventKind::Api, "main", vec![], 0, 0, "m", &[]);
        t.tid = 2;
        t.push(EventKind::Process, "TLS#0", vec![], 0, 0, "m", &[]);
        assert_eq!(t.events[0].tid, 0);
        assert_eq!(t.events[1].tid, 2);
        assert!(t.to_cape_json().contains("\"tid\":2"));
    }

    #[test]
    fn all_emulated_events_are_attempted() {
        let mut t = Trace::new(Arch::X86, GuestOs::Linux);
        t.push(EventKind::Syscall, "mmap", vec![], 0, 0, "", &[]);
        assert!(t.events.iter().all(|e| !e.observed));
        assert!(t.to_cape_json().contains("\"status\":\"attempted\""));
    }

    #[test]
    fn coverage_drops_with_unimplemented_calls() {
        let mut t = Trace::new(Arch::X86_64, GuestOs::Windows);
        assert_eq!(t.coverage(), 100);
        for _ in 0..4 {
            t.record_call(true);
        }
        for _ in 0..6 {
            t.record_call(false);
            t.note_unimplemented("NtFoo");
        }
        assert_eq!(t.coverage(), 40);
        assert_eq!(t.top_missing(1)[0].0, "NtFoo");
    }

    #[test]
    fn cape_json_is_well_formed_shell() {
        let mut t = Trace::new(Arch::X86_64, GuestOs::Windows);
        t.push(
            EventKind::Api,
            "CreateFileW",
            vec![],
            1,
            0x401000,
            "kernel32",
            &["cap:file"],
        );
        let s = t.to_cape_json();
        assert!(s.starts_with('{') && s.ends_with('}'));
        assert!(s.contains("\"calls\":[{"));
        assert!(s.contains("\"api\":\"CreateFileW\""));
        assert!(s.contains("\"schema_version\":1"));
    }
}
