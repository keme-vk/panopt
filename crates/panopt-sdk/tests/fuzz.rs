//! G9：确定性 fuzz 验收（0.10.0 / H1-WP1.6 收口）。
//!
//! 断言口径：不 panic、种子可复现、每个入口都跑过、畸形输入不制造干净假结论。
//! 注意本文件只在 debug 测试构建下有「catch_unwind 有效」的语义；
//! release 的 panic=abort 不参与（见 ADR 0008）。

use panopt_sdk::fuzz::{fuzz, fuzz_all, run_one, seed_corpus, Target, MAX_INPUT};
use std::str::FromStr;

#[test]
fn g9_all_targets_zero_panics_across_seeds() {
    for seed in [0u64, 1, 42, 0xdead_beef, u64::MAX] {
        for r in fuzz_all(seed, 1000) {
            assert_eq!(
                r.panics,
                0,
                "seed={seed} target={} 出现 panic",
                r.target.as_str()
            );
            assert_eq!(r.iters, 1000);
        }
    }
}

#[test]
fn g9_every_target_is_reachable_by_name() {
    for name in ["parse", "reader", "mem", "cpu", "engine"] {
        let t = Target::from_str(name).unwrap();
        let r = fuzz(t, 7, 100);
        assert_eq!(r.target.as_str(), name);
        assert_eq!(r.panics, 0);
    }
    assert!(Target::from_str("bogus").is_err());
    assert_eq!(Target::all().len(), 5);
}

#[test]
fn g9_same_seed_is_byte_reproducible() {
    // fuzz() 内部用固定种子；两次独立调用应完全等价。
    let a = fuzz_all(0x1234_5678, 300);
    let b = fuzz_all(0x1234_5678, 300);
    assert_eq!(a, b);
    // JSON 汇总也必须逐字节一致（CLI 冒烟依赖这一点）。
    let ja: Vec<String> = a.iter().map(|r| r.to_json()).collect();
    let jb: Vec<String> = b.iter().map(|r| r.to_json()).collect();
    assert_eq!(ja, jb);
}

#[test]
fn g9_seed_corpus_is_bounded_and_covered() {
    let corpus = seed_corpus();
    assert!(corpus.len() >= 4);
    for c in &corpus {
        assert!(c.len() <= MAX_INPUT);
        // 种子本身也不得让任何入口 panic。
        for &t in Target::all() {
            assert!(run_one(t, c), "种子输入触发 panic: target={}", t.as_str());
        }
    }
}

#[test]
fn g9_mutation_never_exceeds_input_cap() {
    // 直接驱动大量变异，确认长度上限硬生效（防 OOM 是 fuzz 自身的安全底线）。
    let corpus = seed_corpus();
    let mut mutator = panopt_sdk::fuzz::Mutator::new(99);
    for _ in 0..2000 {
        assert!(mutator.mutate(&corpus).len() <= MAX_INPUT);
    }
}
