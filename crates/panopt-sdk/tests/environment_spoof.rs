//! 0.25.0 / WP3.5：环境欺骗可观测性与有效性门禁。
//!
//! 两条独立主张，分开证明：
//!
//! 1. **可观测**（披露）：编造的环境值必须在轨迹上打标、在报告里计数、在 notes 里
//!    主动声明。0.24.0 及之前 `IsDebuggerPresent` 返回 `SpoofConfig::debugger_present`
//!    却不打任何标签、报告里连字段都没有 —— 等于隐瞒「判定建立在编造环境之上」。
//! 2. **有效**（改变判定）：`SpoofConfig` 的文档一直写着「可强制触发条件性恶意行为」，
//!    但从未端到端验证过。**同一份字节**在两种 spoof 下必须给出两种判定。
//!
//! 第 2 条是本版的核心：如果编造的环境值改不了判定，「环境欺骗」就只是文档里的
//! 一句话。反过来说，一旦它能改判定，就必须同时被披露 —— 否则分析师会把
//! 「模拟结果」当成「对真实环境的观测」。

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::event::GuestOs;
use panopt_os::emulation::Emulator as OsEmulator;
use panopt_os::environment::SpoofConfig;
use panopt_sdk::{Engine, RealEmulator, ScanOptions};

/// 决定性验证：同一份字节，两种 `SpoofConfig`，两种判定。
#[test]
fn spoof_config_changes_the_verdict_on_identical_bytes() {
    let bytes = panopt_os::fixtures::build_conditional_anti_analysis_pe();

    // 默认 spoof：debugger_present = false → 样本认为「没被调试」→ 注入链暴露。
    let plain = Engine::new();
    let a = plain.scan(&bytes, Budget::research_default());
    assert_eq!(
        a.verdict.label.as_str(),
        "malicious",
        "未检测到调试器时注入链必须暴露：score={} evidence={:?}",
        a.verdict.score,
        a.verdict.evidence
    );
    assert!(
        !a.verdict.evidence.is_empty(),
        "必须有证据支撑，不能只靠分数"
    );

    // 同一个 Engine 类型、同一份字节，只改 spoof：debugger_present = true
    // → 样本走「检测到调试器」分支 → 提前退出 → 零注入证据。
    let spoof = SpoofConfig {
        debugger_present: true,
        ..Default::default()
    };
    let emu = Engine::with_emulator(Box::new(RealEmulator::with_spoof(spoof)));
    let b = emu.scan(&bytes, Budget::research_default());

    assert_ne!(
        a.verdict.label, b.verdict.label,
        "环境欺骗必须能改变判定 —— 否则 SpoofConfig 只是文档里的一句话"
    );
    assert_eq!(
        b.verdict.label.as_str(),
        "clean",
        "检测到调试器时样本提前退出，必须判 clean：score={} evidence={:?}",
        b.verdict.score,
        b.verdict.evidence
    );
    assert!(
        b.verdict.evidence.is_empty(),
        "提前退出分支不得留下注入证据：{:?}",
        b.verdict.evidence
    );

    // 反证不恒真：两次扫描的注入链 API 事件数必须真的不同。
    let inj_a = a.cape_json.matches("VirtualAllocEx").count();
    let inj_b = b.cape_json.matches("VirtualAllocEx").count();
    assert!(inj_a >= 1, "默认分支必须真的调用了注入链");
    assert_eq!(inj_b, 0, "提前退出分支不得调用注入链");
}

/// 编造的环境值必须被标记、计数并披露。
#[test]
fn builtin_spoof_is_tagged_counted_and_disclosed_in_report() {
    let bytes = panopt_os::fixtures::build_conditional_anti_analysis_pe();
    let engine = Engine::new();
    let r = engine.scan(&bytes, Budget::research_default());

    // 报告层字段（0.24.0 及之前这三个字段根本不存在）。
    assert!(
        r.spoofed_builtin_events >= 1,
        "IsDebuggerPresent 取自 SpoofConfig，必须计入固有编造：{}",
        r.spoofed_builtin_events
    );
    assert_eq!(r.spoofed_override_events, 0, "未设 return_override");
    assert_eq!(
        r.spoofed_events,
        r.spoofed_override_events + r.spoofed_builtin_events,
        "总数必须等于两类之和"
    );

    // 轨迹层标签。
    assert!(
        r.cape_json.contains("spoofed:builtin"),
        "编造值必须在轨迹上打 spoofed:builtin，否则与真实桩返回值无法区分"
    );
    assert!(
        !r.cape_json.contains("spoofed:override"),
        "未设 override 时不该出现 override 标签"
    );

    // notes 层主动披露。
    assert!(
        r.notes.iter().any(|n| n.contains("环境欺骗")),
        "报告必须主动声明判定依赖编造环境，不能只在标签里藏着：{:?}",
        r.notes
    );

    // JSON 契约：Python 研究层与外部消费者能看到这三个字段。
    let j = r.to_json();
    assert!(
        j.contains("\"spoofed_events\":"),
        "to_json 必须导出披露字段"
    );
    assert!(j.contains("\"spoofed_override_events\":"));
    assert!(j.contains("\"spoofed_builtin_events\":"));
}

/// `return_override` 与固有编造必须**分开**计数 —— 混在一起就无法回答
/// 「多少是分析师主动改的、多少是环境本来就这样」。
#[test]
fn override_and_builtin_spoof_are_counted_separately() {
    let bytes = panopt_os::fixtures::build_conditional_anti_analysis_pe();
    let mut spoof = SpoofConfig::default();
    // 显式覆盖成与 debugger_present 相同的值：override 命中，但值没变。
    spoof.return_override.insert("IsDebuggerPresent".into(), 0);
    let engine = Engine::with_emulator(Box::new(RealEmulator::with_spoof(spoof)));
    let r = engine.scan(&bytes, Budget::research_default());

    assert_eq!(
        r.spoofed_override_events, 1,
        "return_override 命中必须计数，即使覆盖值与原值相同"
    );
    assert_eq!(r.spoofed_builtin_events, 1, "固有编造同样计数");
    assert_eq!(r.spoofed_events, 2);
    assert!(r.cape_json.contains("spoofed:override"));
    assert!(r.cape_json.contains("spoofed:builtin"));
}

/// 非编造事件不得被打 spoofed 标签 —— 标签失去区分度比不打更糟。
#[test]
fn non_spoofed_events_stay_unmarked() {
    let bytes = panopt_os::fixtures::build_conditional_anti_analysis_pe();
    let engine = Engine::new();
    let r = engine.scan(&bytes, Budget::research_default());

    // 注入链三步是模拟执行的固有语义（attempted 已声明），不是「欺骗」。
    for api in ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"] {
        let seg = r
            .cape_json
            .split("\"api\":\"")
            .find(|s| s.starts_with(api))
            .unwrap_or_else(|| panic!("轨迹必须含 {api}"));
        let tags_part = seg.split("\"tags\":[").nth(1).unwrap_or("");
        let tags = tags_part.split(']').next().unwrap_or("");
        assert!(
            !tags.contains("spoofed"),
            "{api} 不是编造环境值，不得打 spoofed 标签：[{tags}]"
        );
    }
}

/// 判据本身必须钉死，不能只靠「样本恰好覆盖」。
#[test]
fn builtin_spoof_judgement_is_pinned() {
    // 取自 SpoofConfig 字段的返回值 → 固有编造。
    for n in [
        "IsDebuggerPresent",
        "GetSystemTime",
        "GetComputerNameW",
        "GetComputerNameExW",
        "GetUserNameW",
        "gettimeofday",
        "clock_gettime",
    ] {
        assert!(SpoofConfig::is_builtin_spoofed(n), "{n} 必须判为固有编造");
    }
    // 伪 VFS / 注册表 / 网络 sink / 进程表是模拟执行的固有语义，不是「欺骗」。
    for n in [
        "CreateFileW",
        "RegSetValueEx",
        "RegOpenKeyExW",
        "VirtualAllocEx",
        "WSAConnect",
        "nanosleep",
        "mmap",
        "connect",
    ] {
        assert!(
            !SpoofConfig::is_builtin_spoofed(n),
            "{n} 是模拟固有语义，不得判为编造（否则标签失去区分度）"
        );
    }
}

/// 条件性样本必须靠**真实条件跳转** —— 用无条件跳过或直接 hlt 构造的样本
/// 证明不了「编造的环境值改变了执行路径」。
#[test]
fn conditional_sample_uses_a_real_conditional_branch() {
    let bytes = panopt_os::fixtures::build_conditional_anti_analysis_pe();
    // TEST RAX,RAX = 48 85 C0；JNZ rel8 = 75 xx。
    assert!(
        bytes.windows(3).any(|w| w == [0x48, 0x85, 0xC0]),
        "样本必须含 TEST RAX,RAX"
    );
    assert!(
        bytes.windows(2).any(|w| w[0] == 0x75),
        "样本必须含 JNZ rel8"
    );

    // 并且两个分支都真的可达：改 spoof 必须走出不同事件数。
    let s = SpoofConfig {
        debugger_present: true,
        ..Default::default()
    };
    let mut m1 = BudgetMeter::new(Budget::research_default());
    let d_false = OsEmulator::with_spoof(SpoofConfig::default()).run_bytes(&bytes, &mut m1);
    let mut m2 = BudgetMeter::new(Budget::research_default());
    let d_true = OsEmulator::with_spoof(s).run_bytes(&bytes, &mut m2);
    assert!(
        d_false.events.len() > d_true.events.len(),
        "两个分支的事件数必须不同（{} vs {}），否则条件跳转没生效",
        d_false.events.len(),
        d_true.events.len()
    );
}

/// golden 必须仍是 12 条 —— 条件性负样本刻意不进 `all()`。
#[test]
fn golden_corpus_stays_at_twelve_samples() {
    assert_eq!(
        panopt_os::fixtures::all().len(),
        12,
        "负样本不得进 all()，否则 golden 基线被静默改变"
    );
    let names: Vec<String> = panopt_os::fixtures::all()
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    assert!(
        !names.iter().any(|n| n.contains("conditional")),
        "条件性负样本不得出现在 golden 里：{names:?}"
    );
}

/// 反模拟探测**刻意不定罪** —— 这条测试把决策钉死，防止后人「顺手加条规则」。
///
/// `anti_analysis` 覆盖 `Sleep` / `GetTickCount` / `OutputDebugStringW` 等在良性
/// 程序里极常见的 API，「≥2 个探测 API」的组合规则会系统性误报。环境探测本身
/// 不是恶意行为，它是**条件性行为的开关**；价值在于配合 spoof 逼出后续行为，
/// 而不在于给探测本身定罪。
#[test]
fn anti_analysis_probing_alone_never_convicts() {
    let bytes = panopt_os::fixtures::build(
        panopt_os::fixtures::SampleKind::AntiAnalysis,
        GuestOs::Windows,
    );
    let engine = Engine::new();
    let r = engine.scan(&bytes, Budget::research_default());
    assert!(
        r.verdict.evidence.is_empty(),
        "单纯的环境探测不得产生证据：{:?}",
        r.verdict.evidence
    );
    assert_ne!(
        r.verdict.label.as_str(),
        "malicious",
        "单纯的环境探测不得判 malicious（判 incomplete 是预算熔断所致）"
    );

    // 内置规则集里不得出现以 anti_analysis 探测 API 为 required 的规则。
    for rule in panopt_analysis::rules::builtin_rules() {
        for name in &rule.required {
            assert!(
                !SpoofConfig::is_builtin_spoofed(name),
                "规则 {} 引用了环境探测 API {name} —— 会系统性误报，见 ADR 0023",
                rule.name
            );
        }
    }
}

// ---------------------------------------------------------------------------
// 0.25.0 / WP3.5：静态 triage 快路径的绕过（真实漏报）
// ---------------------------------------------------------------------------

/// 同一段注入链代码，3 个导入 vs 4 个导入，判定必须一致。
///
/// 0.24.0 及之前 `low_imports` 阈值是 3：4 个导入的注入链被判 `likely_clean`
/// → `fast_path` **跳过模拟** → 报 Clean。攻击者只要多用一个 API 导入就能完全
/// 绕过模拟。0.25.0 把阈值提到 `LOW_IMPORT_THRESHOLD`（8）。
#[test]
fn adding_one_import_no_longer_bypasses_emulation() {
    // 4 导入：注入链 + IsDebuggerPresent。
    let four = panopt_os::fixtures::build_conditional_anti_analysis_pe();
    // 3 导入：纯注入链。
    let three =
        panopt_os::fixtures::build(panopt_os::fixtures::SampleKind::Injection, GuestOs::Windows);

    let (t4, img4) =
        panopt_analysis::parse::triage_full(&four, &panopt_analysis::parse::ParseLimits::default())
            .expect("4 导入样本必须能解析");
    let (t3, img3) = panopt_analysis::parse::triage_full(
        &three,
        &panopt_analysis::parse::ParseLimits::default(),
    )
    .expect("3 导入样本必须能解析");
    assert_eq!(img3.imports.len(), 3, "对照样本必须是 3 导入");
    assert_eq!(img4.imports.len(), 4, "被测样本必须是 4 导入");

    assert!(
        t3.low_imports && t4.low_imports,
        "3 与 4 导入都必须算「导入异常少」—— 0.24.0 的阈值 3 让 4 导入漏判"
    );
    assert!(
        !t4.likely_clean(),
        "4 导入的注入链绝不能被静态 triage 判为 likely_clean（否则跳过模拟 = 漏报）"
    );

    // 端到端：两者都必须真的进模拟并判 malicious。
    for (label, bytes) in [("3 导入", &three), ("4 导入", &four)] {
        let engine = Engine::new();
        let r = engine.scan(bytes, Budget::research_default());
        assert_ne!(
            r.stop_reason, "fast_path",
            "{label}：绝不能走快路径跳过模拟"
        );
        assert_eq!(
            r.verdict.label.as_str(),
            "malicious",
            "{label}：注入链必须被捕获（stop={} score={}）",
            r.stop_reason,
            r.verdict.score
        );
    }
}

/// 阈值本身必须钉死，且不得回退到 3。
#[test]
fn low_import_threshold_is_pinned_and_not_reverted() {
    let t = panopt_analysis::parse::LOW_IMPORT_THRESHOLD;
    assert!(
        t >= 8,
        "阈值 {t} 太小 —— 0.24.0 的 3 会让「多用一个 API 导入」成为绕过手段"
    );
    // 阈值必须真的被 triage 使用，而不是只定义不用。
    let bytes = panopt_os::fixtures::build_conditional_anti_analysis_pe();
    let (t, img) = panopt_analysis::parse::triage_full(
        &bytes,
        &panopt_analysis::parse::ParseLimits::default(),
    )
    .expect("必须能解析");
    assert_eq!(img.imports.len(), 4);
    assert!(t.low_imports, "4 导入必须落在阈值内");
}

/// `force_emulate` 必须真的绕过静态 triage。
///
/// 阈值修正只是把绕过门槛从 4 抬到 9 —— **静态特征永远可以被攻击者满足**。
/// 研究场景要真正保证「一定模拟」，只能靠这个开关。
#[test]
fn force_emulate_bypasses_static_triage() {
    // 构造一个必然 `likely_clean` 的样本：干净样本（0 导入、低熵、无 W+X）。
    let clean =
        panopt_os::fixtures::build(panopt_os::fixtures::SampleKind::Clean, GuestOs::Windows);
    let (t, _) = panopt_analysis::parse::triage_full(
        &clean,
        &panopt_analysis::parse::ParseLimits::default(),
    )
    .expect("必须能解析");
    assert!(
        t.likely_clean(),
        "对照样本必须真的命中 likely_clean，否则这个测试证明不了 force_emulate 有用"
    );

    let engine = Engine::new();
    let fast = engine.scan(&clean, Budget::research_default());
    assert_eq!(fast.stop_reason, "fast_path", "默认必须走快路径");

    // 换一个新 Engine 排除 verdict 缓存干扰（缓存按样本字节键控，与选项无关）。
    let engine2 = Engine::new();
    let forced = engine2.scan_with(
        &clean,
        Budget::research_default(),
        ScanOptions {
            force_emulate: true,
        },
    );
    assert_ne!(
        forced.stop_reason, "fast_path",
        "force_emulate 必须跳过静态 triage 的快路径"
    );
    assert!(forced.emulated, "force_emulate 必须真的进模拟");
}
