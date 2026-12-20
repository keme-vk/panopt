//! 规则 Detection as Code 门禁（0.23.0 / WP3.3 / R12）。
//!
//! 三条保证：
//! 1. **基线固化** —— 内置规则集的 `PANOPT-RULES1` 指纹与 12 条合成样本的回放指纹
//!    写死在 `BASELINE_*`，任何规则或判定漂移都会让测试失败，且**禁止一键覆盖**
//!    （必须走逐字段 diff 评审）。
//! 2. **外部规则集可往返** —— `to_text` → `parse` → `to_text` 逐字节一致，
//!    规则集才能进 git、可 diff、可评审。
//! 3. **静默失效必须变红** —— 删掉一条规则、把一条规则降级为单事件、引用识别面外
//!    的名字，都必须在**加载期 / 回放期**被抓住，而不是等到线上漏报。
//!
//! 诚实边界：12 条样本是宿主无关的合成样本，回放证明的是「规则改动不会静默改变既有
//! 判定」，**不是**检出率，也不代表真实恶意样本上的任何能力。

use panopt_analysis::rules::{builtin_rules, Rule};
use panopt_sdk::ruleset;

/// 2026-12-04 采集的内置规则集指纹（`PANOPT-RULES1` 规范化文本的 SHA-256）。
/// 变更本值 = 变更规则真值，必须在 PR 里附规则 diff 与评审批准。
const BASELINE_RULESET_FINGERPRINT: &str =
    "ec73e75f4382e84b5dc8d5d144039dea59201b85ecdd8d3ec26041241bc3dd98";

/// 12 条合成样本在**内置规则集**下的回放指纹（`research_default` 预算）。
/// 与 `tests/golden.rs` 的 `GOLDEN` 逐条一致 —— 规则回放走的就是同一条判定路径。
#[rustfmt::skip]
const BASELINE_REPLAY: &[(&str, u64, &str)] = &[
    ("clean_windows.exe",         0x65675a62203f3514u64, "clean"),
    // 0.26.0 / WP3.5：以下 9 条指纹漂移，**标签与判定均未变**，漂移只来自
    // 新增的入口点调用约定披露行（返回地址哨兵 / _start 约定）。与 `tests/golden.rs`
    // 逐条一致。
    ("packed_windows.exe",        0xc0fe02a6b96d58a9u64, "clean"),
    ("injection_windows.exe",     0xea14a72d9ac2af86u64, "malicious"),
    ("persistence_windows.exe",   0xd638c295be4d15dbu64, "suspicious"),
    // 0.25.0：0x3b835e2c474b8aef → 0xf0a45523bfa3b60a。**标签与判定均未变**
    // （仍 incomplete），漂移只来自环境欺骗披露（`spoofed:builtin` 标签 + notes 行）。
    // 0.26.0 再漂一次（→ 0xb59d9d1bcf0800db），仍 incomplete。
    ("anti_analysis_windows.exe", 0xb59d9d1bcf0800dbu64, "incomplete"),
    ("malformed_windows.exe",     0x0b610229c71cf644u64, "incomplete"),
    ("clean_linux.elf",           0xdd919bc5b6c71853u64, "clean"),
    ("packed_linux.elf",          0xd0b768a441075effu64, "clean"),
    ("injection_linux.elf",       0x7b78529bf746dd65u64, "malicious"),
    ("persistence_linux.elf",     0x5b8493d8fc995bb5u64, "clean"),
    ("anti_analysis_linux.elf",   0x9af4e4d5d2712f10u64, "clean"),
    ("malformed_linux.elf",       0x294001b63e29a409u64, "incomplete"),
];

#[test]
fn builtin_ruleset_fingerprint_matches_committed_baseline() {
    let got = ruleset::builtin_fingerprint();
    assert_eq!(
        got, BASELINE_RULESET_FINGERPRINT,
        "内置规则集指纹漂移\n  got  {got}\n  want {BASELINE_RULESET_FINGERPRINT}\n\
         若为有意变更，须提交规则逐字段 diff 并经评审批准；禁止一键覆盖。"
    );
}

#[test]
fn builtin_replay_matches_committed_baseline() {
    let entries = ruleset::replay(&builtin_rules()).expect("回放必须成功");
    assert_eq!(
        entries.len(),
        BASELINE_REPLAY.len(),
        "样本数量变化必须走评审，不能静默增删"
    );
    for (got, (name, fp, label)) in entries.iter().zip(BASELINE_REPLAY) {
        assert_eq!(&got.name, name, "样本名变化，需重新评审");
        assert_eq!(
            got.fingerprint, *fp,
            "{name}: 规则回放指纹漂移\n  got  0x{:016x}\n  want 0x{fp:016x}\n\
             若为有意变更，须提交逐字段 diff 并经评审批准；禁止一键覆盖。",
            got.fingerprint
        );
        assert_eq!(&got.label, label, "{name}: 判定标签漂移");
    }
}

#[test]
fn external_ruleset_roundtrips_byte_identically() {
    let rules = builtin_rules();
    let text = ruleset::to_text(&rules);
    assert!(text.starts_with("PANOPT-RULES1\n"), "首行必须是 schema");
    assert_eq!(
        text.lines().count(),
        rules.len() + 1,
        "一行一条规则 + schema"
    );
    let back = ruleset::parse(&text).expect("必须能解析");
    assert_eq!(back, rules);
    assert_eq!(ruleset::to_text(&back), text, "往返必须逐字节一致");
    assert_eq!(ruleset::fingerprint(&back), ruleset::fingerprint(&rules));
}

#[test]
fn parse_rejects_a_non_ruleset_file() {
    assert!(ruleset::parse("").is_err());
    assert!(ruleset::parse("PANOC1\n").is_err());
    assert!(ruleset::parse("PANOPT-RULES1\nnot-a-rule\n").is_err());
}

#[test]
fn builtin_ruleset_passes_lint_clean() {
    let r = ruleset::lint(&builtin_rules());
    assert!(
        r.findings.is_empty(),
        "内置规则集必须零 lint 发现：{}",
        r.to_json()
    );
    assert!(r.ok());
    assert_eq!((r.errors(), r.warnings()), (0, 0));
}

#[test]
fn dropping_a_rule_is_caught_by_replay_not_silently_accepted() {
    // 反证：删掉注入链规则后，两条 injection 样本会从 malicious 掉到 clean。
    // 如果回放门禁没红，就等于 R12「规则改动静默失效」从未被解决。
    let mut rules = builtin_rules();
    rules.retain(|r| r.name != "process_injection_chain");
    let cmp = ruleset::compare_with_builtin(&rules).expect("回放必须成功");
    assert!(!cmp.ok(), "删规则必须被判为漂移");
    assert_eq!(cmp.drifted.len(), 2, "应恰好是两条 injection 样本");
    for (base, cand) in &cmp.entries {
        if base.name.contains("injection") {
            assert_eq!(base.label, "malicious");
            assert_eq!(
                cand.label, "clean",
                "{}: 这正是静默漏报的样子，门禁必须抓住它",
                base.name
            );
        }
    }
    assert_ne!(cmp.baseline_fingerprint, cmp.ruleset_fingerprint);
}

#[test]
fn a_single_event_rule_is_rejected_before_it_can_ever_run() {
    let mut rules = builtin_rules();
    rules[0].required.truncate(1);
    // lint 报错……
    let r = ruleset::lint(&rules);
    assert!(r.findings.iter().any(|f| f.code == "R-SINGLE"));
    assert!(!r.ok());
    // ……且引擎构造直接拒绝，两道防线结论一致。
    assert!(panopt_sdk::Engine::with_ruleset(rules.clone()).is_err());
    // 回放同样 fail-closed，不给「带病上线」留口子。
    assert!(ruleset::replay(&rules).is_err());
}

#[test]
fn a_rule_naming_an_unknown_api_is_rejected() {
    let mut rules = builtin_rules();
    rules[0].required = vec!["TotallyMadeUpApi".into(), "AlsoFake".into()];
    let r = ruleset::lint(&rules);
    let unknown = r
        .findings
        .iter()
        .filter(|f| f.code == "R-UNKNOWN-NAME")
        .count();
    assert_eq!(unknown, 2, "两个假名字都必须被点名");
    assert!(!r.ok());
}

#[test]
fn coverage_report_covers_every_declared_tag() {
    let rules = builtin_rules();
    let c = ruleset::coverage(&rules);
    assert_eq!(c.rule_count, 6);
    let attack: usize = c.attack.iter().map(|(_, n)| n).sum();
    let mbc: usize = c.mbc.iter().map(|(_, n)| n).sum();
    assert_eq!(attack, rules.iter().map(|r| r.attack.len()).sum::<usize>());
    assert_eq!(mbc, rules.iter().map(|r| r.mbc.len()).sum::<usize>());
    // 报表必须自带诚实声明，防止被当成「检出覆盖」引用。
    assert!(c.to_json().contains("不是对真实样本的检出覆盖"));
}

#[test]
fn fingerprint_changes_on_any_field_or_order_change() {
    let rules = builtin_rules();
    let base = ruleset::fingerprint(&rules);

    let mutations: Vec<(&str, Vec<Rule>)> = vec![
        ("confidence", {
            let mut r = rules.clone();
            r[0].confidence -= 1;
            r
        }),
        ("severity", {
            let mut r = rules.clone();
            r[0].severity = 2;
            r
        }),
        ("weight", {
            let mut r = rules.clone();
            r[0].weight = 1;
            r
        }),
        ("required", {
            let mut r = rules.clone();
            r[0].required.pop();
            r
        }),
        ("attack", {
            let mut r = rules.clone();
            r[0].attack.push("T9999".into());
            r
        }),
        ("mbc", {
            let mut r = rules.clone();
            r[0].mbc.clear();
            r[0].mbc.push("Z0001".into());
            r
        }),
        ("objective", {
            let mut r = rules.clone();
            r[0].objective = "impact".into();
            r
        }),
        ("order", {
            let mut r = rules.clone();
            r.swap(0, 1);
            r
        }),
    ];
    for (what, mutated) in mutations {
        assert_ne!(
            ruleset::fingerprint(&mutated),
            base,
            "{what} 改动必须改变指纹"
        );
    }
    assert_eq!(ruleset::fingerprint(&rules), base, "同输入必须同指纹");
}
