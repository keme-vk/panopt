//! 0.12.0 / H2-WP2.2：ABI 覆盖率缺口聚合与 Top-N 报表。
//!
//! 0.8.0 把覆盖深度拆成 `Emulated` / `Observed` / `Unknown`，0.11.0 又把 34 个高价值
//! 调用升成真桩。但此前缺口只散落在 `notes` 与个别事件标签里，既不能跨样本聚合，
//! 也分不清「表外未知（Unknown）」和「已登记但未模拟副作用（Observed）」。
//!
//! 本模块把两类缺口收成一张可复核的表：
//! - `Unknown`：事件带 `unimplemented`；事件上的 `abi_unknown:api#N` / `abi_unknown:syscall#N`
//!   标签给出精确编号，避免把所有未知 API 都挤成 `UnknownApi`；
//! - `Observed`：事件带 `observed_only`，按调用名归并；
//! - `Emulated`：既无浅层标签又带 `cap:` 的 ABI 事件，只计数、不进缺口表。
//!
//! 不引入 serde / 第三方依赖；输出字段顺序固定，便于 golden diff 与 CI 文本断言。

use panopt_core::event::{Event, EventKind};
use std::collections::BTreeMap;

pub const COVERAGE_SCHEMA_VERSION: u32 = 1;
const UNKNOWN_TAG_PREFIX: &str = "abi_unknown:";

/// 缺口类型。顺序即排序优先级：unknown 比 observed 更紧急。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GapKind {
    Unknown,
    Observed,
}

impl GapKind {
    pub fn as_str(self) -> &'static str {
        match self {
            GapKind::Unknown => "unknown",
            GapKind::Observed => "observed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageGap {
    /// `api#9999` / `syscall#9999` 或已登记的调用名。
    pub name: String,
    pub count: u64,
    pub kind: GapKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageReport {
    pub schema_version: u32,
    /// 本次是否真的进入模拟；fast_path / 解析失败为 false。
    pub emulated: bool,
    /// 模拟是否完整。批量合并时取 AND，绝不把不完整样本洗白。
    pub complete: bool,
    pub stop_reason: String,
    pub total_calls: u64,
    /// 表内调用数：emulated_calls + observed_calls。
    pub known_calls: u64,
    pub emulated_calls: u64,
    pub observed_calls: u64,
    pub unknown_calls: u64,
    /// 已按 count 降序、kind、name 排好；调用方无需再排序。
    pub gaps: Vec<CoverageGap>,
}

impl Default for CoverageReport {
    fn default() -> Self {
        Self {
            schema_version: COVERAGE_SCHEMA_VERSION,
            emulated: false,
            complete: false,
            stop_reason: "not_analyzed".into(),
            total_calls: 0,
            known_calls: 0,
            emulated_calls: 0,
            observed_calls: 0,
            unknown_calls: 0,
            gaps: Vec::new(),
        }
    }
}

impl CoverageReport {
    /// 从模拟事件构造报表；默认视作一次完整模拟。
    pub fn from_events(events: &[Event]) -> Self {
        Self::from_events_with_status(events, true, true, "events")
    }

    pub fn from_events_with_status(
        events: &[Event],
        emulated: bool,
        complete: bool,
        stop_reason: impl Into<String>,
    ) -> Self {
        let mut out = Self {
            emulated,
            complete,
            stop_reason: stop_reason.into(),
            ..Default::default()
        };

        let mut acc: BTreeMap<(GapKind, String), u64> = BTreeMap::new();
        for event in events {
            if !is_abi_call(event) {
                continue;
            }
            out.total_calls = out.total_calls.saturating_add(1);
            if event.tags.iter().any(|t| t == "unimplemented") {
                out.unknown_calls = out.unknown_calls.saturating_add(1);
                *acc.entry((GapKind::Unknown, gap_name(event))).or_insert(0) += 1;
            } else if event.tags.iter().any(|t| t == "observed_only") {
                out.observed_calls = out.observed_calls.saturating_add(1);
                out.known_calls = out.known_calls.saturating_add(1);
                *acc.entry((GapKind::Observed, event.name.clone()))
                    .or_insert(0) += 1;
            } else {
                out.emulated_calls = out.emulated_calls.saturating_add(1);
                out.known_calls = out.known_calls.saturating_add(1);
            }
        }
        out.gaps = acc
            .into_iter()
            .map(|((kind, name), count)| CoverageGap { name, count, kind })
            .collect();
        sort_gaps(&mut out.gaps);
        out
    }

    /// 批量合并。统计项相加；`complete` 取 AND，`emulated` 取 OR。
    pub fn merge(&mut self, other: &Self) {
        if self.stop_reason == "not_analyzed" {
            self.emulated = other.emulated;
            self.complete = other.complete;
            self.stop_reason = other.stop_reason.clone();
        } else {
            self.emulated |= other.emulated;
            self.complete &= other.complete;
            self.stop_reason = "merged".into();
        }
        self.total_calls = self.total_calls.saturating_add(other.total_calls);
        self.known_calls = self.known_calls.saturating_add(other.known_calls);
        self.emulated_calls = self.emulated_calls.saturating_add(other.emulated_calls);
        self.observed_calls = self.observed_calls.saturating_add(other.observed_calls);
        self.unknown_calls = self.unknown_calls.saturating_add(other.unknown_calls);

        let mut acc: BTreeMap<(GapKind, String), u64> = BTreeMap::new();
        for gap in self.gaps.iter().chain(other.gaps.iter()) {
            let key = (gap.kind, gap.name.clone());
            let next = acc
                .get(&key)
                .copied()
                .unwrap_or(0)
                .saturating_add(gap.count);
            acc.insert(key, next);
        }
        self.gaps = acc
            .into_iter()
            .map(|((kind, name), count)| CoverageGap { name, count, kind })
            .collect();
        sort_gaps(&mut self.gaps);
    }

    /// 取 Top-N。`n == 0` 返回空表；排序已在构造与合并时完成。
    pub fn top(&self, n: usize) -> Vec<CoverageGap> {
        let mut gaps = self.gaps.clone();
        if n < gaps.len() {
            gaps.truncate(n);
        }
        gaps
    }

    /// 稳定 JSON。`top = None` 输出全量，`Some(n)` 输出 Top-N。
    pub fn to_json_with_top(&self, top: Option<usize>) -> String {
        let gaps = self.top(top.unwrap_or(usize::MAX));
        let items: Vec<String> = gaps
            .iter()
            .map(|g| {
                format!(
                    "{{\"name\":\"{}\",\"count\":{},\"kind\":\"{}\"}}",
                    panopt_core::event::esc(&g.name),
                    g.count,
                    g.kind.as_str()
                )
            })
            .collect();
        let top_n = match top {
            Some(n) => n.to_string(),
            None => "null".to_string(),
        };
        format!(
            "{{\"schema_version\":{},\"emulated\":{},\"complete\":{},\"stop_reason\":\"{}\",\
             \"total_calls\":{},\"known_calls\":{},\"emulated_calls\":{},\
             \"observed_calls\":{},\"unknown_calls\":{},\"top_n\":{},\"gaps\":[{}]}}",
            self.schema_version,
            self.emulated,
            self.complete,
            panopt_core::event::esc(&self.stop_reason),
            self.total_calls,
            self.known_calls,
            self.emulated_calls,
            self.observed_calls,
            self.unknown_calls,
            top_n,
            items.join(",")
        )
    }

    pub fn to_json(&self) -> String {
        self.to_json_with_top(None)
    }
}

/// 只统计 ABI 调用事件。内部事件（脱壳 dump、CPU fault）即使带 `cap:` 也不算调用。
fn is_abi_call(event: &Event) -> bool {
    if !matches!(
        event.kind,
        EventKind::Api
            | EventKind::Syscall
            | EventKind::File
            | EventKind::Registry
            | EventKind::Network
            | EventKind::Process
    ) {
        return false;
    }
    if !event.tags.iter().any(|t| t.starts_with("cap:")) {
        return false;
    }
    !matches!(
        event.name.as_str(),
        "write_then_exec" | "unpacked_image_header" | "emulation_fault"
    )
}

fn gap_name(event: &Event) -> String {
    for tag in &event.tags {
        if let Some(name) = tag.strip_prefix(UNKNOWN_TAG_PREFIX) {
            return name.to_string();
        }
    }
    event.name.clone()
}

fn sort_gaps(gaps: &mut [CoverageGap]) {
    gaps.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.name.cmp(&b.name))
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use panopt_core::event::{EventKind, GuestOs};

    fn tagged(name: &str, tags: &[&str]) -> Event {
        let mut e = Event::new(1, EventKind::Api, name);
        e.guest_os = GuestOs::Windows;
        e.tags = tags.iter().map(|s| (*s).to_string()).collect();
        e
    }

    #[test]
    fn classifies_emulated_observed_and_unknown_calls() {
        let events = vec![
            tagged("VirtualAllocEx", &["cap:alloc_exec", "norm:VirtualAllocEx"]),
            tagged("GetProcAddress", &["cap:discovery", "observed_only"]),
            tagged(
                "UnknownApi",
                &["cap:micro", "unimplemented", "abi_unknown:api#9999"],
            ),
            tagged(
                "UnknownApi",
                &["cap:micro", "unimplemented", "abi_unknown:api#9999"],
            ),
            // 内部脱壳事件带 cap: 但不是 ABI 调用，不得污染总数。
            tagged("write_then_exec", &["cap:alloc_exec", "unpack"]),
        ];
        let r = CoverageReport::from_events(&events);
        assert_eq!(r.total_calls, 4);
        assert_eq!(r.known_calls, 2);
        assert_eq!(r.emulated_calls, 1);
        assert_eq!(r.observed_calls, 1);
        assert_eq!(r.unknown_calls, 2);
        assert_eq!(r.gaps.len(), 2);
        assert_eq!(r.gaps[0].kind, GapKind::Unknown);
        assert_eq!(r.gaps[0].name, "api#9999");
        assert_eq!(r.gaps[0].count, 2);
        assert_eq!(r.gaps[1].kind, GapKind::Observed);
        assert_eq!(r.gaps[1].name, "GetProcAddress");
    }

    #[test]
    fn merge_is_commutative_and_top_n_is_deterministic() {
        let a = CoverageReport::from_events(&[
            tagged("A", &["cap:micro", "observed_only"]),
            tagged("B", &["cap:micro", "observed_only"]),
        ]);
        let b = CoverageReport::from_events(&[
            tagged("A", &["cap:micro", "observed_only"]),
            tagged(
                "UnknownApi",
                &["cap:micro", "unimplemented", "abi_unknown:syscall#9999"],
            ),
        ]);
        let mut ab = a.clone();
        ab.merge(&b);
        let mut ba = b.clone();
        ba.merge(&a);
        assert_eq!(ab, ba, "批量合并不应依赖样本顺序");
        assert_eq!(ab.total_calls, 4);
        assert_eq!(ab.top(1)[0].name, "A");
        assert_eq!(ab.top(1)[0].count, 2);
        assert_eq!(ab.top(99).len(), 3);
        assert!(ab.top(0).is_empty());
    }

    #[test]
    fn json_is_stable_and_escapes_gap_names() {
        let mut r = CoverageReport::from_events(&[tagged(
            "UnknownApi",
            &["cap:micro", "unimplemented", "abi_unknown:api#7\"x"],
        )]);
        r.complete = false;
        r.stop_reason = "fuel_exhausted".into();
        let full = r.to_json();
        assert_eq!(full, r.to_json(), "同一报表必须逐字节确定");
        assert!(full.contains("\"schema_version\":1"));
        assert!(full.contains("\"complete\":false"));
        assert!(full.contains("\"unknown_calls\":1"));
        assert!(full.contains("\"name\":\"api#7\\\"x\""));
        let top = r.to_json_with_top(Some(1));
        assert!(top.contains("\"top_n\":1"));
    }
}
