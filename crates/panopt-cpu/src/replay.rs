//! PFBT 外部后端轨迹见证（0.19.0 / H2-WP2.1）。
//!
//! 0.15.0 的 PFBT v1 让外部真后端能把逐指令状态送进 `panopt-cpu::differential`，
//! 但那条路径只服务于「离线差分」，不经过 `panopt-os::Emulator` 的 ABI 桩与轨迹生成。
//! 本模块把 PFBT 轨迹包装成 `CpuBackend`：内置解释器照常执行，但每一步的执行前后
//! 状态必须与外部轨迹在选定档位上兼容；任一不兼容就返回 `Step::Fault`，上层按
//! 「分析不完整」fail-closed。
//!
//! **边界**：这是「外部轨迹见证主执行路径」，不是外部后端实时接管执行。PFBT v1
//! 只携带页内容摘要而非整页字节，不能据其恢复完整内存；因此见证后端不伪造
//! 「真后端已执行」的结论，而是用差异门禁约束主路径。

use crate::backend::{CpuBackend, Interpreted};
use crate::differential::{
    capture_backend_state, compare_traces_with, end_reason_from_step, BackendTrace,
    ComparisonProfile, EndReason, StepRecord,
};
use crate::memory::GuestMemory;
use crate::x86::{Cpu, Step};

const WITNESS_BACKEND: &str = "pfbt-witness-v1";

fn one_step_trace(case: &'static str, backend: &'static str, r: &StepRecord) -> BackendTrace {
    BackendTrace {
        backend,
        case,
        records: vec![r.clone()],
        end: end_reason_from_step(&r.step).unwrap_or(EndReason::StepLimit),
    }
}

/// 用 PFBT v1 外部轨迹逐指令见证内置解释器的执行。
#[derive(Debug, Clone)]
pub struct PfbtWitnessBackend {
    inner: Interpreted,
    trace: BackendTrace,
    profile: ComparisonProfile,
    index: usize,
    mismatch: Option<String>,
}

impl PfbtWitnessBackend {
    pub fn new(trace: BackendTrace) -> Self {
        Self::with_profile(trace, ComparisonProfile::Semantic)
    }

    pub fn with_profile(trace: BackendTrace, profile: ComparisonProfile) -> Self {
        Self {
            inner: Interpreted::default(),
            trace,
            profile,
            index: 0,
            mismatch: None,
        }
    }

    pub fn consumed(&self) -> usize {
        self.index
    }

    pub fn expected_steps(&self) -> usize {
        self.trace.records.len()
    }

    pub fn mismatch(&self) -> Option<&str> {
        self.mismatch.as_deref()
    }

    pub fn external_backend(&self) -> &str {
        self.trace.backend
    }

    pub fn case(&self) -> &'static str {
        self.trace.case
    }

    fn fail(&mut self, step: u64, detail: String) -> Step {
        let msg = format!("PFBT 见证失败 step {step}: {detail}");
        self.mismatch = Some(msg.clone());
        Step::Fault(msg)
    }
}

impl CpuBackend for PfbtWitnessBackend {
    fn name(&self) -> &'static str {
        WITNESS_BACKEND
    }

    fn step(&mut self, cpu: &mut Cpu, mem: &mut GuestMemory) -> Step {
        if let Some(msg) = &self.mismatch {
            return Step::Fault(msg.clone());
        }
        let Some(record) = self.trace.records.get(self.index) else {
            return self.fail(
                self.index as u64 + 1,
                "外部轨迹记录已耗尽，主执行路径不得继续".into(),
            );
        };
        let before = capture_backend_state(cpu, mem);
        let step = self.inner.step(cpu, mem);
        let after = capture_backend_state(cpu, mem);
        let actual = one_step_trace(
            self.trace.case,
            WITNESS_BACKEND,
            &StepRecord {
                index: record.index,
                before,
                step: step.clone(),
                after,
            },
        );
        let expected = one_step_trace(self.trace.case, self.trace.backend, record);
        let report = compare_traces_with(&actual, &expected, self.profile);
        if !report.equal() {
            let fields = report
                .diffs
                .iter()
                .map(|d| format!("{}={}|{}", d.field, d.left, d.right))
                .collect::<Vec<_>>()
                .join(",");
            return self.fail(record.index, fields);
        }
        self.index += 1;
        step
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::differential::{cases, run_case, setup_case};

    fn trace_for(name: &str) -> BackendTrace {
        let c = cases().iter().find(|c| c.name == name).expect("case 存在");
        run_case(&mut Interpreted::default(), c, 256)
    }

    fn drive(mut backend: PfbtWitnessBackend, case_name: &str) -> PfbtWitnessBackend {
        let c = cases()
            .iter()
            .find(|c| c.name == case_name)
            .expect("case 存在");
        let (mut cpu, mut mem) = setup_case(c);
        for _ in 0..backend.expected_steps() {
            let step = backend.step(&mut cpu, &mut mem);
            if step == Step::Halt || matches!(step, Step::Fault(_)) {
                break;
            }
        }
        backend
    }

    #[test]
    fn w1_interpreter_trace_passes_witness() {
        let backend = drive(
            PfbtWitnessBackend::new(trace_for("mov_add_halt")),
            "mov_add_halt",
        );
        assert!(backend.mismatch().is_none());
        assert_eq!(backend.consumed(), backend.expected_steps());
        assert_eq!(backend.name(), "pfbt-witness-v1");
    }

    #[test]
    fn w2_tampered_rip_fails_closed() {
        let mut trace = trace_for("nop_halt");
        trace.records[0].after.rip ^= 0x1;
        let backend = drive(PfbtWitnessBackend::new(trace), "nop_halt");
        assert!(backend.mismatch().is_some());
        assert!(backend.mismatch().unwrap().contains("rip"));
        assert!(backend.consumed() < backend.expected_steps());
    }

    #[test]
    fn w3_semantic_noise_still_passes() {
        let mut trace = trace_for("nop_halt");
        for r in trace.records.iter_mut() {
            r.after.rdtsc = 0x1234;
            r.after.cpuid = [1, 2, 3, 4];
        }
        let backend = drive(PfbtWitnessBackend::new(trace), "nop_halt");
        assert!(backend.mismatch().is_none());
        assert_eq!(backend.consumed(), backend.expected_steps());
    }

    #[test]
    fn w4_strict_profile_rejects_noise() {
        let mut trace = trace_for("nop_halt");
        for r in trace.records.iter_mut() {
            r.after.rdtsc = 0x1234;
        }
        let backend = drive(
            PfbtWitnessBackend::with_profile(trace, ComparisonProfile::Strict),
            "nop_halt",
        );
        assert!(backend.mismatch().is_some());
    }

    #[test]
    fn w5_exhausted_trace_fails_closed() {
        let mut trace = trace_for("nop_halt");
        trace.records.clear();
        let (mut cpu, mut mem) = setup_case(&cases()[0]);
        let mut backend = PfbtWitnessBackend::new(trace);
        assert!(matches!(backend.step(&mut cpu, &mut mem), Step::Fault(_)));
        assert!(backend.mismatch().is_some());
    }
}
