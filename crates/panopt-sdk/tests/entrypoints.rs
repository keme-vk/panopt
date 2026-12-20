//! 0.22.0 / WP3.5：导出入口点真实地址与「只跑 DllMain 漏报」门禁。
//!
//! 0.21.0 及之前 `parse_pe_exports` 只读 `AddressOfNames` 取名字，从不读
//! `AddressOfFunctions`，于是 loader 把**每个**导出入口点都填成 `entry_rva`。
//! 后果：一个有 N 个导出的 PE 会「跑 N+1 个入口点」，其中 N 次重复跑主入口，
//! 导出函数里的逻辑零覆盖 —— 正是 WP3.5 要防的漏报。
//!
//! 本文件用一条合成负样本钉死三件事：
//! 1. 导出入口点地址 = `AddressOfFunctions` 真实 RVA，且与主入口**不同**；
//! 2. 行为藏在导出函数里时，全入口点遍历**必须**捕获；
//! 3. 只跑主入口（`entrypoint_limit = 1`）**必然漏报** —— 证明修复不是空转。
//!
//! 样本刻意不进 `fixtures::all()`，12 条 golden 基线保持零变动。

use panopt_core::budget::Budget;
use panopt_core::verdict::Label;
use panopt_os::emulation::{Emulator, EmulatorConfig};
use panopt_os::fixtures;
use panopt_os::loader::load_bytes;

/// 样本主入口只有一个 `hlt`，导出函数 `RunPayload` 里是进程注入链。
fn sample() -> Vec<u8> {
    fixtures::build_export_hidden_pe()
}

#[test]
fn export_entrypoint_gets_its_own_real_rva_not_the_main_entry() {
    let b = sample();
    let l = load_bytes(&b).expect("导出样本必须能加载");

    let main = l
        .entrypoints
        .iter()
        .find(|e| e.kind == "entrypoint")
        .expect("必须有主入口");
    let export = l
        .entrypoints
        .iter()
        .find(|e| e.kind == "export")
        .expect("必须有导出入口点");

    // 核心断言：导出地址必须来自 AddressOfFunctions，而不是复用 entry_rva。
    assert_ne!(
        export.addr, main.addr,
        "导出入口点仍指向主入口 —— 0.21.0 的假地址缺陷没有修好"
    );
    // 主入口 RVA = 0x1000，导出函数紧随其后（8 字节对齐后）。
    assert_eq!(
        main.addr, 0x1_4000_1000,
        "主入口地址应为 image_base + 0x1000"
    );
    assert_eq!(
        export.addr, 0x1_4000_1008,
        "导出入口点应为 image_base + 导出函数真实 RVA"
    );
    assert!(
        export.name.starts_with("RunPayload"),
        "导出入口点名字应来自 AddressOfNames，实际 {}",
        export.name
    );
}

#[test]
fn behaviour_hidden_in_export_is_caught_by_full_entrypoint_walk() {
    let b = sample();
    let r = panopt_sdk::Engine::new().scan(&b, Budget::research_default());

    assert_eq!(
        r.verdict.label,
        Label::Malicious,
        "导出函数里的注入链必须被捕获，实际 {:?}（证据 {:?}）",
        r.verdict.label,
        r.verdict.evidence
    );
    assert!(
        !r.verdict.evidence.is_empty(),
        "必须有证据链，单靠标签不足以证明捕获"
    );
    assert!(
        r.verdict
            .evidence
            .iter()
            .any(|e| e.api == "process_injection_chain"),
        "证据里必须出现 process_injection_chain"
    );
}

/// 关键反证：如果只跑主入口（0.21.0 的实际行为），这个样本**必然漏报**。
/// 这条测试让「修复有效」变成可证伪的断言，而不是自我安慰。
#[test]
fn main_entry_only_would_miss_the_export_payload() {
    let b = sample();
    let loaded = load_bytes(&b).expect("加载");

    let mut emu = Emulator::new();
    emu.config = EmulatorConfig {
        entrypoint_limit: 1, // 只跑主入口
        ..EmulatorConfig::default()
    };

    let mut meter = panopt_core::budget::BudgetMeter::new(Budget::research_default());
    let detail = emu.run_loaded(loaded, &mut meter);

    let injection_events = detail
        .events
        .iter()
        .filter(|e| e.kind == panopt_core::event::EventKind::Process)
        .count();
    assert_eq!(
        injection_events, 0,
        "只跑主入口不应产生任何进程事件（主入口只有一个 hlt），实际 {injection_events} 条 —— \
         样本构造有问题，这条反证会恒真"
    );
    assert!(
        !detail
            .events
            .iter()
            .any(|e| e.name.contains("VirtualAllocEx")),
        "主入口里没有注入调用，不应出现 VirtualAllocEx"
    );
}

/// 12 条 golden 基线必须零变动：导出样本不进 `all()`。
#[test]
fn golden_corpus_stays_at_twelve_samples() {
    assert_eq!(
        fixtures::all().len(),
        12,
        "导出负样本必须只由本文件驱动，不能进 all()，否则 golden 需重新评审"
    );
}

/// 转发器 / 空槽（`rva == 0`）不得被执行 —— 执行 0 地址等于编造行为。
#[test]
fn zero_rva_export_is_not_executed() {
    let mut b = fixtures::build_export_hidden_pe();
    // 把 AddressOfFunctions[0] 改成 0（转发器 / 空槽）。
    // 导出目录在 .idata 的 RVA 0x2500，函数表在 0x2540。
    let func_off = 0x600 + (0x2540 - 0x2000);
    b[func_off..func_off + 4].copy_from_slice(&0u32.to_le_bytes());

    let l = load_bytes(&b).expect("带空槽导出表仍应能加载");
    assert!(
        !l.entrypoints.iter().any(|e| e.kind == "export"),
        "rva=0 的导出是转发器或空槽，不得作为入口点执行"
    );
    assert!(
        l.notes
            .iter()
            .any(|n| n.contains("转发器") || n.contains("空槽")),
        "被跳过的导出必须体现在 notes 里，不能静默消失，实际 {:?}",
        l.notes
    );
}
