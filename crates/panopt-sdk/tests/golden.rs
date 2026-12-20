//! G8 黄金轨迹门禁：把「确定性 + 可复核」从计划占位变成 CI 里真正会红的断言。
//!
//! 三条保证：
//! 1. **基线固化** —— 12 个合成样本的规范化报告 + CAPE 轨迹指纹写死在 `GOLDEN`，
//!    任何判定或轨迹漂移都会让测试失败，且**禁止一键覆盖**（必须走 diff 评审）。
//! 2. **逐字节确定性** —— 同一输入连跑两次、`quick` / `research` 两种预算各自重跑，
//!    轨迹与报告必须完全一致。
//! 3. **确定性复杂度上界** —— 锁死指令数、事件数、轨迹体积、dump 数、虚拟时间与内存，
//!    防止某次「优化」让单样本成本无声膨胀。这些是**确定性护栏**，不是墙钟性能指标
//!    （墙钟基准由 `panopt bench` 与 CI G7 负责）。
//!
//! 指纹覆盖判定的全部公开字段与整段 CAPE JSON，因此规则、打分、能力标签、加载器、
//! 解释器的任何行为变化都逃不过这道门。

use panopt_core::budget::Budget;
use panopt_core::verdict::Label;
use panopt_os::fixtures;
use panopt_sdk::release::report_fingerprint as fingerprint;
use panopt_sdk::Engine;

/// 2026-11-11 采集的基线（`Budget::research_default()`）。
/// 变更本表 = 变更判定真值，必须在 PR 里附逐字段 diff 理由与评审批准。
#[rustfmt::skip]
const GOLDEN: &[(&str, u64)] = &[
    ("clean_windows.exe",           0x65675a62203f3514u64), // clean       ev=0 ins=0  fast_path
    // ---- 0.26.0 / WP3.5：以下 9 条指纹漂移，**判定逐字段零变化** ----
    // 漂移唯一来源是新增的调用约定披露行（notes）：
    //   Windows：「入口点栈顶已布置返回地址哨兵 0x7ffe0000（单条 hlt）…」
    //   Linux  ：「Linux 入口点按 _start 约定调用：RSP 指向 argc/argv/envp/auxv …」
    // label / score / evidence / instructions / stop_reason / complete / event_count
    // 12 条全部与 0.25.0 逐条一致；`ins` 与 `ev` 零变化证明返回地址哨兵**没有改变
    // 执行路径**（合成样本一律 `hlt` 收尾，走不到 `ret`）。
    // 3 条未漂移：clean_windows（fast_path）、malformed_*（parse_error /
    // no_executable_layout）—— 都没进 loader，自然没有调用约定可披露。
    ("packed_windows.exe",          0xc0fe02a6b96d58a9u64), // clean       ev=4 ins=19 halted
    ("injection_windows.exe",       0xea14a72d9ac2af86u64), // malicious   ev=3 ins=20 halted
    ("persistence_windows.exe",     0xd638c295be4d15dbu64), // suspicious  ev=2 ins=13 halted
    // 0.25.0 / WP3.5：指纹 0x3b835e2c474b8aef → 0xf0a45523bfa3b60a。
    // **判定零变化**（incomplete / score 0 / evidence 0 / virtual_time_exhausted 全部不变），
    // 漂移只来自披露增强：cape_json 里 IsDebuggerPresent 的 tags 新增 `spoofed:builtin`，
    // notes 新增「环境欺骗」披露行。其余 11 条逐条未动。
    // 0.26.0 再漂一次（→ 0xb59d9d1bcf0800db），同样只因哨兵披露行，判定仍零变化。
    ("anti_analysis_windows.exe",   0xb59d9d1bcf0800dbu64), // incomplete  ev=2 ins=5  virtual_time_exhausted
    ("malformed_windows.exe",       0x0b610229c71cf644u64), // incomplete  ev=0 ins=0  parse_error
    ("clean_linux.elf",             0xdd919bc5b6c71853u64), // clean       ev=1 ins=3  halted
    ("packed_linux.elf",            0xd0b768a441075effu64), // clean       ev=5 ins=24 halted
    ("injection_linux.elf",         0x7b78529bf746dd65u64), // malicious   ev=4 ins=16 halted
    ("persistence_linux.elf",       0x5b8493d8fc995bb5u64), // clean       ev=3 ins=7  halted（能力边界：Linux 侧持久化规则尚未覆盖）
    ("anti_analysis_linux.elf",     0x9af4e4d5d2712f10u64), // clean       ev=3 ins=7  halted（能力边界：Linux 侧反模拟未识别）
    ("malformed_linux.elf",         0x294001b63e29a409u64), // incomplete  ev=0 ins=0  no_executable_layout
];

// 确定性复杂度上界。实测峰值：ins=24、ev=5、trajectory 数百字节、virtual_ms=60000。
const MAX_INSTRUCTIONS: u64 = 1_000;
const MAX_EVENTS: usize = 256;
const MAX_TRACE_BYTES: usize = 32 * 1024;
const MAX_DUMPS: usize = 8;
const MAX_VIRTUAL_MS: u64 = 100_000;

#[test]
fn golden_traces_match_committed_baseline() {
    let samples = fixtures::all();
    assert_eq!(
        samples.len(),
        GOLDEN.len(),
        "样本数量变化必须走 golden 评审，不能静默增删"
    );
    for (i, ((name, bytes), (want_name, want_hash))) in samples.iter().zip(GOLDEN).enumerate() {
        assert_eq!(name, want_name, "第 {i} 个样本名变化，golden 需重新评审");
        // 每次用全新 Engine，排除 verdict 缓存对指纹的干扰。
        let r = Engine::new().scan(bytes, Budget::research_default());
        let got = fingerprint(&r);
        assert_eq!(
            got, *want_hash,
            "{name}: 轨迹/判定发生漂移\n  got  0x{got:016x}\n  want 0x{want_hash:016x}\n\
             若为有意变更，须提交逐字段 golden diff 并经评审批准；禁止一键覆盖。"
        );
    }
}

/// 0.25.0 / WP3.5：披露增强**不得**改变判定。
///
/// `anti_analysis_windows.exe` 的指纹因新增 `spoofed:builtin` 标签与环境欺骗
/// 披露行而漂移，但判定必须逐位不变 —— 否则「加披露」就等于「改结论」，
/// 那是把可观测性做成了行为变更。
#[test]
fn disclosure_change_did_not_alter_the_verdict() {
    let (_, bytes) = fixtures::all()
        .into_iter()
        .find(|(n, _)| n == "anti_analysis_windows.exe")
        .expect("fixture 必须存在");
    let r = Engine::new().scan(&bytes, Budget::research_default());

    // 0.24.0 固化的判定，逐字段钉死。
    assert_eq!(r.verdict.label.as_str(), "incomplete");
    assert_eq!(r.verdict.score, 0);
    assert!(r.verdict.evidence.is_empty());
    assert_eq!(r.stop_reason, "virtual_time_exhausted");
    assert_eq!(r.event_count, 2);

    // 披露确实生效（否则上面几行「没变」只是因为什么都没做）。
    assert!(r.spoofed_builtin_events >= 1, "固有编造必须被计数");
    assert!(r.cape_json.contains("spoofed:builtin"), "轨迹必须打标");
    assert!(
        r.notes.iter().any(|n| n.contains("环境欺骗")),
        "报告必须主动披露"
    );
}

/// 0.26.0 / WP3.5：调用约定披露生效，但**判定逐字段零变化**。
///
/// 与 0.25.0 的 `disclosure_change_did_not_alter_the_verdict` 同构：既钉死判定没动，
/// 也断言披露确实生效 —— 否则「没变」只是因为什么都没做。
#[test]
fn calling_convention_disclosure_did_not_alter_the_verdict() {
    let (_, bytes) = fixtures::all()
        .into_iter()
        .find(|(n, _)| n == "injection_windows.exe")
        .expect("fixture 必须存在");
    let r = Engine::new().scan(&bytes, Budget::research_default());

    // 0.25.0 固化的判定，逐字段钉死。
    assert_eq!(r.verdict.label.as_str(), "malicious");
    assert_eq!(r.verdict.score, 810);
    assert_eq!(r.verdict.evidence.len(), 3);
    assert_eq!(r.stop_reason, "halted");
    assert_eq!(r.instructions, 20);
    assert_eq!(r.event_count, 3);
    assert!(r.complete);

    // 披露确实生效。
    assert!(
        r.notes.iter().any(|n| n.contains("返回地址哨兵")),
        "返回地址哨兵必须在 notes 里披露：notes={:?}",
        r.notes
    );
    // 合成样本用 hlt 收尾，走不到 ret —— 哨兵不得改变执行路径。
    assert!(
        !r.notes.iter().any(|n| n.contains("CPU fault")),
        "哨兵不得引入故障：notes={:?}",
        r.notes
    );
}

/// 0.26.0 / WP3.5：Linux 侧 `_start` 约定披露同样不得改变判定。
#[test]
fn linux_calling_convention_disclosure_did_not_alter_the_verdict() {
    let (_, bytes) = fixtures::all()
        .into_iter()
        .find(|(n, _)| n == "injection_linux.elf")
        .expect("fixture 必须存在");
    let r = Engine::new().scan(&bytes, Budget::research_default());

    assert_eq!(r.verdict.label.as_str(), "malicious");
    assert_eq!(r.verdict.score, 810);
    assert_eq!(r.verdict.evidence.len(), 3);
    assert_eq!(r.stop_reason, "halted");
    assert_eq!(r.instructions, 16);
    assert_eq!(r.event_count, 4);
    assert!(
        r.notes.iter().any(|n| n.contains("_start")),
        "Linux 调用约定必须在 notes 里披露：notes={:?}",
        r.notes
    );
}

#[test]
fn same_input_yields_byte_identical_output() {
    for (name, bytes) in fixtures::all() {
        let a = Engine::new().scan(&bytes, Budget::research_default());
        let b = Engine::new().scan(&bytes, Budget::research_default());
        assert_eq!(a.cape_json, b.cape_json, "{name}: CAPE 轨迹不确定");
        assert_eq!(a.to_json(), b.to_json(), "{name}: 报告不确定");

        // 换预算也不得改变「同输入同轨迹」这一性质（允许判定因预算而 Incomplete）。
        let q = Engine::new().scan(&bytes, Budget::quick());
        if q.complete && a.complete {
            assert_eq!(q.cape_json, a.cape_json, "{name}: quick/research 轨迹分叉");
        }
    }
}

#[test]
fn deterministic_complexity_stays_within_declared_bounds() {
    let budget = Budget::research_default();
    for (name, bytes) in fixtures::all() {
        let r = Engine::new().scan(&bytes, budget);
        assert!(r.instructions <= MAX_INSTRUCTIONS, "{name}: 指令数膨胀");
        assert!(r.event_count <= MAX_EVENTS, "{name}: 事件数膨胀");
        assert!(r.cape_json.len() <= MAX_TRACE_BYTES, "{name}: 轨迹体积膨胀");
        assert!(r.dumps <= MAX_DUMPS, "{name}: dump 数膨胀");
        assert!(r.usage.virtual_ms <= MAX_VIRTUAL_MS, "{name}: 虚拟时间膨胀");
        assert!(r.usage.fuel_used <= budget.fuel, "{name}: fuel 超预算");
        assert!(r.usage.mem_used <= budget.mem_bytes, "{name}: 内存超预算");
        // 红线复验：执行不完整绝不报 clean。
        if !r.complete {
            assert_eq!(
                r.verdict.label,
                Label::Incomplete,
                "{name}: 不完整却报了非 Incomplete"
            );
        }
    }
}

#[test]
fn fingerprint_is_sensitive_to_trace_and_verdict_tampering() {
    // 这道测试证明 G8 不是摆设：哪怕只往轨迹里塞一个空格、或把分数加一，指纹都会变。
    let (_, bytes) = fixtures::all()
        .into_iter()
        .find(|(n, _)| n == "injection_windows.exe")
        .expect("fixture 必须存在");
    let base = Engine::new().scan(&bytes, Budget::research_default());
    let base_hash = fingerprint(&base);

    let mut tampered_trace = base.clone();
    tampered_trace.cape_json.push(' ');
    assert_ne!(
        fingerprint(&tampered_trace),
        base_hash,
        "轨迹改动必须被检出"
    );

    let mut tampered_score = base.clone();
    tampered_score.verdict.score += 1;
    assert_ne!(
        fingerprint(&tampered_score),
        base_hash,
        "判定改动必须被检出"
    );
}
