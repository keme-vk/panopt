//! 0.24.0 / WP3.5：全入口点收口 —— TLS 回调、转发器、纯序号导出。
//!
//! 0.22.0 修掉了「导出入口点复用 `entry_rva`」这一个缺陷，但 WP3.5 的「只跑 DllMain
//! 漏报」门槛还剩三条路径没验证。0.24.0 用探针逐条实证，**三条都是真实缺陷**：
//!
//! | 缺口 | 探针实测 | 性质 |
//! |---|---|---|
//! | TLS 回调 | 规范写法（`AddressOfCallBacks`=VA）→ `tls_callbacks=[]` | 真实漏报 |
//! | 转发器 | RVA 落在导出目录内 → 被当普通函数 | 编造行为（把 ASCII 当指令跑） |
//! | 纯序号导出 | `n_funcs=2 / n_names=1` 只产出 1 条 | 漏报 |
//!
//! 每条都配一条**反证**：证明「如果修复没做，这个样本必然漏报 / 必然编造」。
//! 没有反证的门禁是恒真的 —— 而恒真的门禁等于没验证（0.22.0 的教训）。
//!
//! 样本刻意不进 `fixtures::all()`，12 条 golden 基线保持零变动。

use panopt_analysis::format::{parse_image, FormatLimits};
use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::event::EventKind;
use panopt_core::verdict::Label;
use panopt_os::emulation::{Emulator, EmulatorConfig};
use panopt_os::fixtures;
use panopt_os::loader::load_bytes;

const IMAGE_BASE: u64 = 0x1_4000_0000;

// ---------------------------------------------------------------- TLS 回调

/// 规范写法：字段与数组元素**都是 VA**（0.23.0 及之前解析器当 RVA，零回调）。
#[test]
fn tls_callback_uses_va_and_is_normalised_to_rva() {
    let b = fixtures::build_tls_hidden_pe();
    let img = parse_image(&b, &FormatLimits::default()).expect("必须能解析");

    assert_eq!(
        img.tls_callbacks.len(),
        1,
        "规范 VA 写法的 TLS 回调必须被解析出来 —— 0.23.0 及之前这里是 0（真实漏报）"
    );
    // 归一化后必须是 **RVA**（不是 VA），loader 才能无脑加 image_base。
    let cb = img.tls_callbacks[0];
    assert!(
        cb < IMAGE_BASE,
        "tls_callbacks 必须存归一化后的 RVA，实际 {cb:#x} 看起来仍是 VA"
    );
    assert_eq!(cb, 0x1008, "回调 RVA 应为主入口 hlt 之后对齐处的注入链");
    assert!(
        !img.notes.iter().any(|n| n.contains("不是 VA")),
        "规范写法不该触发非规范兼容 note：{:?}",
        img.notes
    );
}

/// TLS 回调成为真实入口点，且地址不等于主入口。
#[test]
fn tls_callback_becomes_a_real_entrypoint_distinct_from_main() {
    let b = fixtures::build_tls_hidden_pe();
    let l = load_bytes(&b).expect("必须能加载");

    let main = l
        .entrypoints
        .iter()
        .find(|e| e.kind == "entrypoint")
        .expect("必须有主入口");
    let tls = l
        .entrypoints
        .iter()
        .find(|e| e.kind == "tls_callback")
        .expect("必须有 TLS 回调入口点");

    assert_ne!(tls.addr, main.addr, "TLS 回调不得复用主入口地址");
    assert_eq!(main.addr, IMAGE_BASE + 0x1000);
    assert_eq!(tls.addr, IMAGE_BASE + 0x1008);
}

/// 行为藏在 TLS 回调里时，全入口点遍历必须捕获。
#[test]
fn behaviour_hidden_in_tls_callback_is_caught() {
    let b = fixtures::build_tls_hidden_pe();
    let r = panopt_sdk::Engine::new().scan(&b, Budget::research_default());

    assert_eq!(
        r.verdict.label,
        Label::Malicious,
        "TLS 回调里的注入链必须被捕获，实际 {:?}（证据 {:?}）",
        r.verdict.label,
        r.verdict.evidence
    );
    assert!(
        r.verdict
            .evidence
            .iter()
            .any(|e| e.api == "process_injection_chain"),
        "证据里必须出现 process_injection_chain"
    );
}

/// 关键反证：只跑主入口时必须零进程事件 —— 否则上面那条捕获测试恒真。
#[test]
fn main_entry_only_would_miss_the_tls_payload() {
    let b = fixtures::build_tls_hidden_pe();
    let loaded = load_bytes(&b).expect("加载");

    let mut emu = Emulator::new();
    emu.config = EmulatorConfig {
        entrypoint_limit: 1,
        ..EmulatorConfig::default()
    };
    let mut meter = BudgetMeter::new(Budget::research_default());
    let detail = emu.run_loaded(loaded, &mut meter);

    let proc_events = detail
        .events
        .iter()
        .filter(|e| e.kind == EventKind::Process)
        .count();
    assert_eq!(
        proc_events, 0,
        "只跑主入口不应产生任何进程事件（主入口只有一个 hlt），实际 {proc_events} 条 —— \
         样本构造有问题，这条反证会恒真"
    );
}

// ---------------------------------------------------------------- 转发器

/// 转发器必须被识别，且**不作为入口点执行**。
#[test]
fn forwarder_export_is_recognised_and_never_executed() {
    let b = fixtures::build_forwarder_export_pe();
    let img = parse_image(&b, &FormatLimits::default()).expect("必须能解析");

    let fwd = img
        .exports
        .iter()
        .find(|e| e.name == "ForwardedSleep")
        .expect("必须有转发器导出");
    assert_eq!(
        fwd.forwarder.as_deref(),
        Some("KERNEL32.Sleep"),
        "转发目标必须被读出（0.23.0 及之前完全没有这个字段）"
    );
    assert!(
        !fwd.is_executable(),
        "转发器的 RVA 指向字符串，绝不能当代码执行"
    );
    assert!(
        img.notes.iter().any(|n| n.contains("转发器")),
        "转发器必须在 notes 里留痕：{:?}",
        img.notes
    );

    let l = load_bytes(&b).expect("必须能加载");
    assert!(
        !l.entrypoints
            .iter()
            .any(|e| e.name.starts_with("ForwardedSleep")),
        "转发器不得进入入口点列表 —— 0.23.0 及之前它会被执行（把 ASCII 当指令跑）"
    );
    assert!(
        l.entrypoints
            .iter()
            .any(|e| e.name.starts_with("RunPayload")),
        "同表里的真实代码导出仍须作为入口点"
    );
    assert!(
        l.notes.iter().any(|n| n.contains("转发器")),
        "loader 侧也必须留痕：{:?}",
        l.notes
    );
}

/// 反证：转发器 RVA 确实落在导出目录内 —— 否则上面那条识别测试恒真。
#[test]
fn forwarder_rva_really_lies_inside_the_export_directory() {
    let b = fixtures::build_forwarder_export_pe();
    let img = parse_image(&b, &FormatLimits::default()).expect("必须能解析");
    let dir = img.dir(0).copied().expect("必须有导出目录");
    let fwd = img
        .exports
        .iter()
        .find(|e| e.name == "ForwardedSleep")
        .expect("必须有转发器导出");

    assert!(
        fwd.rva >= dir.rva && fwd.rva < dir.rva + dir.size,
        "转发器 RVA {:#x} 必须落在导出目录 [{:#x}, {:#x}) 内，否则识别逻辑无从触发",
        fwd.rva,
        dir.rva,
        dir.rva + dir.size
    );
}

/// 转发器样本仍须捕获真实导出里的行为（证明跳过转发器没有误伤）。
#[test]
fn forwarder_sample_still_catches_the_real_export_payload() {
    let b = fixtures::build_forwarder_export_pe();
    let r = panopt_sdk::Engine::new().scan(&b, Budget::research_default());
    assert_eq!(
        r.verdict.label,
        Label::Malicious,
        "跳过转发器不应误伤真实导出里的注入链，实际 {:?}",
        r.verdict.label
    );
}

// ---------------------------------------------------------------- 纯序号导出

/// `NumberOfFunctions > NumberOfNames` 时，无名导出必须被枚举。
#[test]
fn ordinal_only_export_is_enumerated() {
    let b = fixtures::build_ordinal_export_pe();
    let img = parse_image(&b, &FormatLimits::default()).expect("必须能解析");

    assert_eq!(
        img.exports.len(),
        2,
        "n_funcs=2 必须产出 2 条导出 —— 0.23.0 及之前只遍历 n_names，无名导出会被整条丢弃"
    );
    let unnamed = img
        .exports
        .iter()
        .find(|e| e.name.starts_with("ordinal#"))
        .expect("无名导出必须用 ordinal#N 占位，不能静默消失");
    assert!(
        unnamed.is_executable(),
        "纯序号导出指向真实代码，必须可执行"
    );
}

/// 纯序号导出里的行为必须被捕获。
#[test]
fn behaviour_hidden_in_ordinal_export_is_caught() {
    let b = fixtures::build_ordinal_export_pe();
    let r = panopt_sdk::Engine::new().scan(&b, Budget::research_default());
    assert_eq!(
        r.verdict.label,
        Label::Malicious,
        "纯序号导出里的注入链必须被捕获，实际 {:?}",
        r.verdict.label
    );
}

/// 反证：枚举确实走 `AddressOfFunctions` 而不是 `AddressOfNames`。
#[test]
fn exports_are_enumerated_from_the_function_table_not_the_name_table() {
    let b = fixtures::build_ordinal_export_pe();
    let img = parse_image(&b, &FormatLimits::default()).expect("必须能解析");
    let named = img
        .exports
        .iter()
        .filter(|e| !e.name.starts_with("ordinal#"))
        .count();
    assert_eq!(named, 1, "样本构造：应恰好 1 条有名字的导出");
    assert_eq!(
        img.exports.len() - named,
        1,
        "另 1 条只能来自 AddressOfFunctions 枚举"
    );
}

// ---------------------------------------------------------------- 基线不变量

/// 12 条 golden 基线必须零变动：三条负样本都不进 `all()`。
#[test]
fn golden_corpus_stays_at_twelve_samples() {
    assert_eq!(
        fixtures::all().len(),
        12,
        "WP3.5 负样本必须只由本文件驱动，不能进 all()，否则 golden 需重新评审"
    );
}

/// 0.22.0 的导出入口点修复不得被本轮改动破坏。
#[test]
fn export_real_rva_fix_from_0220_still_holds() {
    let b = fixtures::build_export_hidden_pe();
    let l = load_bytes(&b).expect("加载");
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
    assert_ne!(export.addr, main.addr, "0.22.0 的导出真实 RVA 修复被回退");
    assert_eq!(export.addr, IMAGE_BASE + 0x1008);
}
