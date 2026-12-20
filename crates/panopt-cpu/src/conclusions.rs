//! 严格档差异的人工结论归档（0.16.0 / H2-WP2.1）。
//!
//! WP2.1 的验收门槛是「双后端同输入轨迹一致**或有人工结论**」。0.15.0 首次真后端差分
//! 在严格档产生 205 处差异，但原始 diff 列表本身不构成「人工结论」——它只说明哪里不同，
//! 没说明哪些差异是允许的、哪些必须定论。本模块把每处差异归档到两类：
//!
//! - [`Disposition::KnownNoise`]：真 CPU 与子集解释器必然不同、语义档已论证可忽略的字段
//!   （RFLAGS 未用位、RDTSC / CPUID 宿主值、R8–R15、wx/SMC 研究信号、仅诊断文本不同的故障）；
//! - [`Disposition::NeedsReview`]：客户机可见语义差异（ABI 寄存器、RIP、页身份/内容、控制流、
//!   故障码本身），必须有人工结论，不能自动放行。
//!
//! 分类规则与 [`crate::differential::ComparisonProfile::Semantic`] 的忽略清单**严格对齐**：
//! 若语义档判定相等，则严格档的每一处差异都必须可归为 `KnownNoise`；只要出现一处
//! `NeedsReview`，语义档也必然报差异，门禁就不会假绿。这层对应关系由单测钉死。

use crate::differential::{
    semantic_ignores_memory, semantic_volatile_regs, Diff, DiffKind, DiffReport, DiffSuite,
};

/// 差异处置类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    /// 已论证的宿主相关噪声，语义档忽略，无需逐条人工结论。
    KnownNoise,
    /// 客户机可见语义差异，必须有人工结论。
    NeedsReview,
}

impl Disposition {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KnownNoise => "known_noise",
            Self::NeedsReview => "needs_review",
        }
    }
}

/// 一条带结论的差异。
#[derive(Debug, Clone)]
pub struct ClassifiedDiff {
    pub diff: Diff,
    pub disposition: Disposition,
    /// 结论依据（稳定英文标识，便于 CI 文本断言与趋势统计）。
    pub reason: &'static str,
}

/// 单 case 的结论汇总。
#[derive(Debug, Clone)]
pub struct CaseConclusion {
    pub case: &'static str,
    pub backend_left: &'static str,
    pub backend_right: &'static str,
    pub total: usize,
    pub known_noise: usize,
    pub needs_review: usize,
    pub items: Vec<ClassifiedDiff>,
}

impl CaseConclusion {
    pub fn accepted(&self) -> bool {
        self.needs_review == 0
    }

    fn from_report(r: &DiffReport) -> Self {
        let items: Vec<ClassifiedDiff> = r
            .diffs
            .iter()
            .map(|d| {
                let (disposition, reason) = classify_for_case(r.case, d);
                ClassifiedDiff {
                    diff: d.clone(),
                    disposition,
                    reason,
                }
            })
            .collect();
        let known_noise = items
            .iter()
            .filter(|c| c.disposition == Disposition::KnownNoise)
            .count();
        Self {
            case: r.case,
            backend_left: r.left,
            backend_right: r.right,
            total: items.len(),
            known_noise,
            needs_review: items.len() - known_noise,
            items,
        }
    }
}

/// 整组差分的结论汇总。
#[derive(Debug, Clone)]
pub struct ConclusionReport {
    pub cases: Vec<CaseConclusion>,
}

impl ConclusionReport {
    pub fn from_suite(suite: &DiffSuite) -> Self {
        Self {
            cases: suite
                .reports
                .iter()
                .map(CaseConclusion::from_report)
                .collect(),
        }
    }

    pub fn total(&self) -> usize {
        self.cases.iter().map(|c| c.total).sum()
    }

    pub fn known_noise(&self) -> usize {
        self.cases.iter().map(|c| c.known_noise).sum()
    }

    pub fn needs_review(&self) -> usize {
        self.cases.iter().map(|c| c.needs_review).sum()
    }

    /// 全部差异都有结论（没有 `NeedsReview`）时为 `true`。
    pub fn accepted(&self) -> bool {
        self.needs_review() == 0
    }

    /// 稳定单行 JSON。字段顺序固定，便于 golden diff 与 CI 文本断言。
    pub fn to_json(&self, verbose: bool) -> String {
        let mut s = String::new();
        s.push_str("{\"schema_version\":1,\"total\":");
        s.push_str(&self.total().to_string());
        s.push_str(",\"known_noise\":");
        s.push_str(&self.known_noise().to_string());
        s.push_str(",\"needs_review\":");
        s.push_str(&self.needs_review().to_string());
        s.push_str(",\"accepted\":");
        s.push_str(if self.accepted() { "true" } else { "false" });
        s.push_str(",\"cases\":[");
        for (i, c) in self.cases.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str("{\"case\":\"");
            s.push_str(&esc(c.case));
            s.push_str("\",\"total\":");
            s.push_str(&c.total.to_string());
            s.push_str(",\"known_noise\":");
            s.push_str(&c.known_noise.to_string());
            s.push_str(",\"needs_review\":");
            s.push_str(&c.needs_review.to_string());
            s.push_str(",\"accepted\":");
            s.push_str(if c.accepted() { "true" } else { "false" });
            if verbose {
                s.push_str(",\"items\":[");
                for (j, item) in c.items.iter().enumerate() {
                    if j > 0 {
                        s.push(',');
                    }
                    s.push_str("{\"step\":");
                    s.push_str(&item.diff.step.to_string());
                    s.push_str(",\"kind\":\"");
                    s.push_str(item.diff.kind.as_str());
                    s.push_str("\",\"field\":\"");
                    s.push_str(&esc(&item.diff.field));
                    s.push_str("\",\"disposition\":\"");
                    s.push_str(item.disposition.as_str());
                    s.push_str("\",\"reason\":\"");
                    s.push_str(item.reason);
                    s.push_str("\"}");
                }
                s.push(']');
            }
            s.push('}');
        }
        s.push_str("]}");
        s
    }
}

/// 把一处严格档差异归档。规则与语义档忽略清单一一对应：凡语义档忽略的字段归 `KnownNoise`，
/// 其余（客户机可见语义）归 `NeedsReview`。
pub fn classify(d: &Diff) -> (Disposition, &'static str) {
    classify_for_case("", d)
}

/// 带 case 名的归档：`rdtsc_cpuid` 的输出寄存器（RAX/RBX/RCX/RDX）是宿主相关值，
/// 语义档按 case 声明跳过，因此严格档对应差异也归 `KnownNoise`。
fn classify_for_case(case: &str, d: &Diff) -> (Disposition, &'static str) {
    match d.kind {
        DiffKind::Flags => (
            Disposition::KnownNoise,
            "rflags_unused_bits_are_host_specific",
        ),
        DiffKind::Rdtsc => (Disposition::KnownNoise, "rdtsc_is_host_timestamp"),
        DiffKind::Cpuid => (Disposition::KnownNoise, "cpuid_is_host_feature_set"),
        DiffKind::Registers if is_volatile_reg(case, &d.field) => (
            Disposition::KnownNoise,
            "rdtsc_cpuid_output_registers_are_host_specific",
        ),
        DiffKind::Registers if high_byte_of_abi_register(&d.field) => (
            Disposition::KnownNoise,
            "r8_r15_are_not_abi_argument_registers",
        ),
        DiffKind::Memory
            if d.field == "write_then_exec"
                || d.field == "self_modifying"
                || d.field == "page_research_flags" =>
        {
            (
                Disposition::KnownNoise,
                "wx_smc_are_interpreter_research_signals",
            )
        }
        DiffKind::EndReason if same_fault_code(&d.left, &d.right) => (
            Disposition::KnownNoise,
            "same_fault_code_diagnostic_text_differs",
        ),
        // 0.16.0：step 里的 Fault(...) 与 EndReason 同理——裸故障码相同、仅诊断文本不同。
        // 其余 step 差异（case / record_count 等）仍是真正的控制流分叉，保持 NeedsReview。
        DiffKind::Step if d.field == "step" && same_step_fault_code(&d.left, &d.right) => (
            Disposition::KnownNoise,
            "same_step_fault_code_diagnostic_text_differs",
        ),
        DiffKind::Step => (Disposition::NeedsReview, "control_flow_divergence"),
        DiffKind::Rip => (Disposition::NeedsReview, "instruction_pointer_divergence"),
        DiffKind::Registers => (Disposition::NeedsReview, "abi_register_divergence"),
        // 0.32.0：XMM 是 SSE2 计算结果的客户机可见载体，语义档也逐位比较，
        // 因此严格档的 XMM 差异是真语义分叉，必须 NeedsReview。
        DiffKind::Xmm => (Disposition::NeedsReview, "xmm_register_divergence"),
        // 0.16.0：逐指令 halted 位是解释器内部状态机字段；真 CPU 后端执行 HLT 后天然停机，
        // 不会在快照里回写这个布尔位。停机语义由 EndReason=Halt 的比较兜底，语义档也不比此字段。
        DiffKind::Halted => (
            Disposition::KnownNoise,
            "halted_flag_is_interpreter_internal_state",
        ),
        // 0.30.0：PUSHF 写入的 RFLAGS 镜像含真 CPU 恒 1 位、IF 等未建模位；
        // 语义档按 case 跳过该页摘要，严格档对应差异同样归 KnownNoise。
        DiffKind::Memory
            if semantic_ignores_memory(case)
                && (d.field == "pages" || d.field == "semantic_pages") =>
        {
            (
                Disposition::KnownNoise,
                "pushf_rflags_mirror_has_unmodeled_bits",
            )
        }
        DiffKind::Memory => (Disposition::NeedsReview, "guest_memory_divergence"),
        DiffKind::EndReason => (Disposition::NeedsReview, "end_reason_divergence"),
    }
}

/// 该寄存器是否在当前 case 的语义档 volatile 清单内。
fn is_volatile_reg(case: &str, field: &str) -> bool {
    let Some(rest) = field.strip_prefix("regs[") else {
        return false;
    };
    let Some(idx) = rest.strip_suffix(']') else {
        return false;
    };
    let Ok(i) = idx.parse::<usize>() else {
        return false;
    };
    semantic_volatile_regs(case).contains(&i)
}

/// `regs[8]`..`regs[15]` 是语义档忽略的调用者保存寄存器。
fn high_byte_of_abi_register(field: &str) -> bool {
    let Some(rest) = field.strip_prefix("regs[") else {
        return false;
    };
    let Some(idx) = rest.strip_suffix(']') else {
        return false;
    };
    idx.parse::<usize>()
        .map(|i| (8..16).contains(&i))
        .unwrap_or(false)
}

/// 两侧故障码相同（仅诊断文本不同）。`left`/`right` 来自 `EndReason::label()`，
/// 形如 `fault:UD2：样本主动触发未定义指令`；只比第一个 `：`/`:` 之前的故障码。
fn same_fault_code(left: &str, right: &str) -> bool {
    let (Some(l), Some(r)) = (left.strip_prefix("fault:"), right.strip_prefix("fault:")) else {
        return false;
    };
    let lcode = l.split(['：', ':']).next().unwrap_or(l);
    let rcode = r.split(['：', ':']).next().unwrap_or(r);
    lcode == rcode
}

/// step 差异的左右值形如 `Fault("UD2：样本主动触发未定义指令")`。
/// 两侧都表示 Fault 且裸故障码相同时归为噪声；诊断文本不构成客户机语义差异。
fn same_step_fault_code(left: &str, right: &str) -> bool {
    match (step_fault_code(left), step_fault_code(right)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

fn step_fault_code(s: &str) -> Option<&str> {
    // 形如 `Fault("UD2：诊断文本")`：去前缀 `Fault("` 与后缀 `")`。
    let inner = s.strip_prefix("Fault(\"")?.strip_suffix("\")")?;
    Some(inner.split(['：', ':']).next().unwrap_or(inner))
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Interpreted;
    use crate::differential::{
        cases, compare_traces_with, run_case, ComparisonProfile, FaultInjector, FaultMode,
    };

    fn diff(kind: DiffKind, field: &str, left: &str, right: &str) -> Diff {
        Diff {
            step: 1,
            kind,
            field: field.into(),
            left: left.into(),
            right: right.into(),
        }
    }

    // 0.30.0：PUSHF 栈镜像的 RFLAGS 未建模位语义档归一化、严格档归档为 KnownNoise；
    // 其它 case 的页内容差异仍是客户机可见语义，不得自动放行。
    #[test]
    fn c4_pushf_stack_mirror_noise_is_archived_but_other_memory_diffs_are_not() {
        let pushf = diff(DiffKind::Memory, "pages", "[a]", "[b]");
        let (disp, reason) = classify_for_case("pushf_popf_lahf", &pushf);
        assert_eq!(disp, Disposition::KnownNoise);
        assert_eq!(reason, "pushf_rflags_mirror_has_unmodeled_bits");

        let semantic_field = diff(DiffKind::Memory, "semantic_pages", "[a]", "[b]");
        assert_eq!(
            classify_for_case("pushf_popf_lahf", &semantic_field).0,
            Disposition::KnownNoise
        );

        let ordinary = diff(DiffKind::Memory, "pages", "[a]", "[b]");
        assert_eq!(
            classify_for_case("nop_halt", &ordinary).0,
            Disposition::NeedsReview
        );
    }

    #[test]
    fn c1_known_noise_fields_are_classified_as_noise() {
        assert_eq!(
            classify(&diff(DiffKind::Flags, "flags", "0x1", "0x2")).0,
            Disposition::KnownNoise
        );
        assert_eq!(
            classify(&diff(DiffKind::Rdtsc, "rdtsc", "1", "2")).0,
            Disposition::KnownNoise
        );
        assert_eq!(
            classify(&diff(DiffKind::Cpuid, "cpuid", "[1]", "[2]")).0,
            Disposition::KnownNoise
        );
        assert_eq!(
            classify(&diff(DiffKind::Registers, "regs[12]", "0x1", "0x2")).0,
            Disposition::KnownNoise
        );
        assert_eq!(
            classify(&diff(DiffKind::Memory, "write_then_exec", "[]", "[x]")).0,
            Disposition::KnownNoise
        );
        assert_eq!(
            classify(&diff(
                DiffKind::EndReason,
                "end",
                "fault:UD2：样本主动触发未定义指令",
                "fault:UD2"
            ))
            .0,
            Disposition::KnownNoise
        );
        // 0.16.0：真后端执行 HLT 后不回写内部 halted 位，停机语义由 EndReason 兜底。
        assert_eq!(
            classify(&diff(DiffKind::Halted, "halted", "true", "false")).0,
            Disposition::KnownNoise
        );
        // 0.16.0：step 的 Fault 文本仅诊断不同、裸故障码同为 UD2。
        assert_eq!(
            classify(&diff(
                DiffKind::Step,
                "step",
                "Fault(\"UD2：样本主动触发未定义指令\")",
                "Fault(\"UD2\")"
            ))
            .0,
            Disposition::KnownNoise
        );
    }

    #[test]
    fn c2_semantic_fields_require_review() {
        assert_eq!(
            classify(&diff(DiffKind::Registers, "regs[0]", "0x1", "0x2")).0,
            Disposition::NeedsReview
        );
        assert_eq!(
            classify(&diff(DiffKind::Rip, "rip", "0x1", "0x2")).0,
            Disposition::NeedsReview
        );
        assert_eq!(
            classify(&diff(DiffKind::Memory, "pages", "a", "b")).0,
            Disposition::NeedsReview
        );
        // 故障码本身不同，必须人工结论。
        assert_eq!(
            classify(&diff(DiffKind::EndReason, "end", "fault:UD2", "fault:UD0")).0,
            Disposition::NeedsReview
        );
        // step 裸故障码不同，仍是控制流分叉，必须人工结论。
        assert_eq!(
            classify(&diff(
                DiffKind::Step,
                "step",
                "Fault(\"UD2\")",
                "Fault(\"UD0\")"
            ))
            .0,
            Disposition::NeedsReview
        );
        // 非 Fault 的 step 差异（case / record_count）不得被放宽。
        assert_eq!(
            classify(&diff(DiffKind::Step, "record_count", "3", "5")).0,
            Disposition::NeedsReview
        );
    }

    #[test]
    fn c3_real_backend_strict_diffs_are_all_known_noise() {
        // 用「同后端 + 宿主噪声」模拟真后端：严格档有差异、语义档相等，
        // 此时严格档所有差异必须可归为 KnownNoise，结论 accepted。
        let mut b = Interpreted::default();
        let c = cases().iter().find(|c| c.name == "rdtsc_cpuid").unwrap();
        let local = run_case(&mut b, c, 256);
        let mut noisy = local.clone();
        for r in noisy.records.iter_mut() {
            r.after.rdtsc = 0xdead;
            r.after.cpuid[0] = 0xbeef;
            r.after.flags |= 0x8000_0000;
            for reg in r.after.regs.iter_mut().skip(8) {
                *reg ^= 0xff;
            }
            for p in r.after.mem.pages.iter_mut() {
                p.written = !p.written;
            }
        }
        assert!(
            !compare_traces_with(&local, &noisy, ComparisonProfile::Strict)
                .diffs
                .is_empty()
        );
        assert!(compare_traces_with(&local, &noisy, ComparisonProfile::Semantic).equal());

        let report = crate::differential::compare_traces(&local, &noisy);
        let suite = DiffSuite {
            backend_left: local.backend,
            backend_right: "simulated-host",
            max_steps: 256,
            reports: vec![report],
        };
        let conclusions = ConclusionReport::from_suite(&suite);
        assert!(conclusions.total() > 0);
        assert_eq!(conclusions.needs_review(), 0);
        assert!(conclusions.accepted());
        let json = conclusions.to_json(true);
        assert!(json.contains("\"needs_review\":0"));
        assert!(json.contains("\"accepted\":true"));
        assert!(json.contains("rdtsc_is_host_timestamp"));
    }

    #[test]
    fn c4_fault_injection_is_never_accepted() {
        let mut right = FaultInjector::new(
            Interpreted::default(),
            1,
            FaultMode::Reg { index: 0, delta: 1 },
        );
        let suite = crate::differential::run_pair(&mut Interpreted::default(), &mut right, 256);
        let conclusions = ConclusionReport::from_suite(&suite);
        assert!(!conclusions.accepted());
        assert!(conclusions.needs_review() > 0);
        assert!(conclusions.cases.iter().any(|c| c
            .items
            .iter()
            .any(|i| i.reason == "abi_register_divergence")));
    }

    #[test]
    fn c5_json_is_stable_and_escaped() {
        let suite = crate::differential::run_pair(
            &mut Interpreted::default(),
            &mut Interpreted::default(),
            256,
        );
        let report = ConclusionReport::from_suite(&suite);
        let a = report.to_json(true);
        assert_eq!(a, report.to_json(true));
        assert!(a.starts_with("{\"schema_version\":1"));
        assert!(a.contains("\"total\":0"));
        assert!(!a.contains('\n'));
    }
}
