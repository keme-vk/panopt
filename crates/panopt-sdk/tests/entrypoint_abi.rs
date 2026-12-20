//! 0.26.0 / WP3.5：**入口点调用约定**门禁。
//!
//! 0.25.0 及之前，loader 只设置 `RIP` 与 `RSP` 就开跑入口点 —— 三个后果：
//!
//! 1. **参数寄存器全零**。TLS 回调的规范签名是
//!    `TlsCallback(PVOID DllHandle, DWORD Reason, PVOID Reserved)`，其中 `Reason`
//!    必须是 `DLL_PROCESS_ATTACH`(1)。`Reason` 恒为 0 时，任何
//!    `if (Reason == DLL_PROCESS_ATTACH)` 的分支都走错 —— 实测把藏在 TLS 回调里的
//!    进程注入链判成 `Clean`（**真实漏报**）。
//! 2. **栈顶没有返回地址**。真实样本的 TLS 回调 / `DllMain` / 导出函数几乎都以 `ret`
//!    结尾，而 `ret` 会弹出零页上的 0 跳进地址 0 —— 实测 `stop_reason=cpu_fault`、
//!    `complete=false`、判定被降级成 `incomplete`。合成语料过去一律用 `hlt` 收尾，
//!    所以这条系统性缺陷从未被暴露。
//! 3. **主入口点被塞了一个编造的 PEB 地址**（`RDX = 0x7ffd_0000`）。系统调用 EXE
//!    入口点时 RDX 并不保证指向 PEB，该地址也从未映射任何内容（样本读它会 fault），
//!    而且多入口点执行时 `Cpu::new()` 会把它清零 —— 行为自相矛盾。
//!
//! 本文件把三条都钉死，并明确区分「规范有取值」与「规范无取值 / 未知」：
//! 后者必须按零传递**并披露**，绝不猜一个看起来合理的值。

use panopt_core::budget::Budget;
use panopt_os::loader::{self, Entrypoint};
use panopt_sdk::Engine;

/// 决定性验证 1：TLS 回调的 `Reason` 必须是 `DLL_PROCESS_ATTACH`。
///
/// 同一份字节在「参数正确」与「参数全零」下必须给出两种判定 —— 这证明 `Reason`
/// 真的进了执行路径，而不是只写进某个字段。
#[test]
fn tls_callback_reason_decides_whether_the_payload_runs() {
    let bytes = panopt_os::fixtures::build_tls_reason_branch_pe();
    let r = Engine::new().scan(&bytes, Budget::research_default());

    assert_eq!(
        r.verdict.label.as_str(),
        "malicious",
        "Reason=DLL_PROCESS_ATTACH 时注入链必须暴露：score={} evidence={:?} stop={}",
        r.verdict.score,
        r.verdict.evidence,
        r.stop_reason
    );
    assert!(
        !r.verdict.evidence.is_empty(),
        "必须有证据支撑，不能只靠分数"
    );
    assert!(r.complete, "不得因参数缺失退化成 incomplete");
}

/// 决定性验证 2：`DllHandle` 必须是映像基址（非零）。
#[test]
fn tls_callback_module_handle_is_the_image_base() {
    let bytes = panopt_os::fixtures::build_tls_module_handle_pe();
    let r = Engine::new().scan(&bytes, Budget::research_default());

    assert_eq!(
        r.verdict.label.as_str(),
        "malicious",
        "DllHandle 非零时注入链必须暴露：score={} evidence={:?}",
        r.verdict.score,
        r.verdict.evidence
    );
}

/// 决定性验证 3：以 `ret` 结尾的入口点必须**正常返回**，不得跳进零页。
///
/// 这是影响面最大的一条：真实回调几乎全部以 `ret` 收尾。
#[test]
fn ret_terminated_entrypoint_returns_instead_of_faulting() {
    let bytes = panopt_os::fixtures::build_ret_terminated_pe();
    let r = Engine::new().scan(&bytes, Budget::research_default());

    assert_eq!(
        r.stop_reason, "halted",
        "ret 必须落到返回地址哨兵并正常停机，不得 cpu_fault：notes={:?}",
        r.notes
    );
    assert!(r.complete, "ret 结尾的入口点必须算完整执行");
    assert_eq!(
        r.verdict.label.as_str(),
        "malicious",
        "注入链证据不得因收尾指令是 ret 而丢失：score={} evidence={:?}",
        r.verdict.score,
        r.verdict.evidence
    );
    assert!(
        !r.notes.iter().any(|n| n.contains("CPU fault")),
        "不得出现取指失败：notes={:?}",
        r.notes
    );
}

/// loader 层直接断言：三类入口点的参数取值必须符合规范。
#[test]
fn loader_assigns_spec_mandated_arguments_per_entrypoint_kind() {
    let bytes = panopt_os::fixtures::build_tls_reason_branch_pe();
    let loaded = loader::load_bytes(&bytes).expect("样本必须可加载");

    let ep = loaded
        .entrypoints
        .iter()
        .find(|e| e.kind == "tls_callback")
        .expect("规范 VA 写法的 TLS 回调必须成为入口点");

    assert_eq!(
        ep.args[0], loaded.image_base,
        "DllHandle 必须是映像基址 {:#x}，实际 {:#x}",
        loaded.image_base, ep.args[0]
    );
    assert_eq!(
        ep.args[1],
        loader::DLL_PROCESS_ATTACH,
        "Reason 必须是 DLL_PROCESS_ATTACH(1)，实际 {}",
        ep.args[1]
    );
    assert_eq!(ep.args[2], 0, "Reserved 规范上为 NULL");
}

/// 主入口点规范上**无参数** —— 不得被塞任何编造值（含 0.25.0 的伪 PEB）。
#[test]
fn primary_entrypoint_is_called_without_arguments() {
    let bytes = panopt_os::fixtures::build_module_handle_branch_pe();
    let loaded = loader::load_bytes(&bytes).expect("样本必须可加载");

    let ep = loaded
        .entrypoints
        .iter()
        .find(|e| e.kind == "entrypoint")
        .expect("必须有主入口点");

    assert_eq!(
        ep.args,
        [0, 0, 0],
        "系统直接调用 EXE 入口点，不传参数；0.25.0 的 RDX=0x7ffd_0000 是编造"
    );
    assert_eq!(
        loaded.cpu.regs[panopt_cpu::x86::RDX],
        0,
        "初始 CPU 状态不得残留伪 PEB 地址"
    );
}

/// 诚实性：未知参数按零传递必须**披露**，不能静默。
#[test]
fn entrypoint_calling_convention_is_disclosed_in_notes() {
    let bytes = panopt_os::fixtures::build_tls_reason_branch_pe();
    let r = Engine::new().scan(&bytes, Budget::research_default());

    assert!(
        r.notes.iter().any(|n| n.contains("DLL_PROCESS_ATTACH")),
        "TLS 回调的参数取值必须在 notes 里披露：notes={:?}",
        r.notes
    );
    assert!(
        r.notes.iter().any(|n| n.contains("返回地址哨兵")),
        "返回地址哨兵必须在 notes 里披露：notes={:?}",
        r.notes
    );
}

/// 导出函数的实参未知 —— 必须按零传递并披露，不得猜测。
#[test]
fn export_arguments_are_zero_and_disclosed() {
    let bytes = panopt_os::fixtures::build_export_hidden_pe();
    let loaded = loader::load_bytes(&bytes).expect("样本必须可加载");

    for ep in loaded.entrypoints.iter().filter(|e| e.kind == "export") {
        assert_eq!(
            ep.args,
            [0, 0, 0],
            "导出 {} 的实参由调用方决定，模拟时未知 —— 不得猜测",
            ep.name
        );
    }
    assert!(
        loaded.notes.iter().any(|n| n.contains("按零参数调用")),
        "未知参数按零传递必须在 notes 里披露：notes={:?}",
        loaded.notes
    );
}

/// Linux 入口点按 `_start` 约定：RSP 指向 argc，不压返回地址。
#[test]
fn linux_entrypoint_keeps_the_abi_initial_stack_layout() {
    let bytes = panopt_os::fixtures::build(SampleKind::Clean, GuestOs::Linux);
    let loaded = loader::load_bytes(&bytes).expect("ELF 样本必须可加载");

    let sp = loaded.cpu.regs[panopt_cpu::x86::RSP];
    let argc = loaded.mem.read_u64(sp).expect("RSP 处必须可读（argc）");
    assert_eq!(argc, 1, "RSP 必须指向 argc=1，压返回地址会破坏 ABI 初始栈");

    let ep: &Entrypoint = loaded
        .entrypoints
        .iter()
        .find(|e| e.kind == "entrypoint")
        .expect("必须有 e_entry");
    assert_eq!(ep.args, [0, 0, 0], "_start 规范上不传寄存器参数");
    assert!(
        loaded.notes.iter().any(|n| n.contains("_start")),
        "Linux 调用约定必须在 notes 里披露：notes={:?}",
        loaded.notes
    );
}

/// 12 条 golden 基线不得因本版改动而增减。
#[test]
fn golden_corpus_stays_at_twelve_samples() {
    assert_eq!(
        panopt_os::fixtures::all().len(),
        12,
        "新增负样本一律不进 all()，golden 基线保持 12 条"
    );
}

/// 退回验证：把 TLS 回调的 `Reason` 改回 0，判定必须随之改变。
///
/// 这条证明前面的 `malicious` 是**参数生效**的结果，而不是样本无论如何都恶意。
#[test]
fn zeroing_the_reason_argument_changes_the_verdict() {
    use panopt_core::event::GuestOs as _GuestOs;
    let _ = _GuestOs::Windows;

    let bytes = panopt_os::fixtures::build_tls_reason_branch_pe();
    let mut loaded = loader::load_bytes(&bytes).expect("样本必须可加载");

    // 模拟 0.25.0 的缺陷状态：把 TLS 回调参数清零。
    for ep in loaded.entrypoints.iter_mut() {
        if ep.kind == "tls_callback" {
            ep.args = [0, 0, 0];
        }
    }

    let emu = panopt_os::emulation::Emulator::default();
    let mut meter = panopt_core::budget::BudgetMeter::new(Budget::research_default());
    let detail = emu.run_loaded(loaded, &mut meter);

    assert_eq!(
        detail.stop_reason, "halted",
        "参数清零后样本走 exit 分支，应正常停机：notes={:?}",
        detail.notes
    );
    assert_eq!(
        detail.events.len(),
        1,
        "只应留下 entrypoint 事件，注入链三步必须全部不发生：events={:?}",
        detail
            .events
            .iter()
            .map(|e| e.name.clone())
            .collect::<Vec<_>>()
    );
}

use panopt_core::event::GuestOs;
use panopt_os::fixtures::SampleKind;
