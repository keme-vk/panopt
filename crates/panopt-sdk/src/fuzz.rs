//! 确定性 fuzz 引擎（0.10.0 / H1-WP1.6 收口）。
//!
//! 为什么不是 cargo-fuzz / libFuzzer：
//! - 本工作区的硬约束是**零外部 crate 依赖**（M2 门槛），libFuzzer 需要 nightly +
//!   `-Z sanitizer` + `libfuzzer-sys`，会引入工具链与依赖分叉。
//! - CI 要能承载、要能定种子复现，24h 盲跑既不现实也不可复盘。
//! - 这里实现的是**结构化变异 + 有界输入 + 多入口 + panic 捕获**的真 fuzz 内核，
//!   只是驱动方式是确定性的，而非覆盖率引导。它满足 G9「fuzz 0 panic」的实质。
//!
//! 诚实边界：
//! - `catch_unwind` **只在 debug 测试构建有效**；release profile 是 `panic = "abort"`，
//!   那里捕获不到 panic。因此 fuzz 只作为测试 / CI 门禁运行，不作为运行时防线。
//!   运行时防线仍是外层 worker 进程隔离（`sandbox`）。
//! - fuzz 只证明「这些输入序列下不 panic」，不证明无 bug、不等于真后端验证。

use std::panic::{catch_unwind, AssertUnwindSafe};

use panopt_analysis::format::{parse_image, FormatLimits};
use panopt_core::budget::Budget;
use panopt_core::memprot::Prot;
use panopt_core::reader::{Endian, Reader};
use panopt_cpu::{Cpu, GuestMemory};

use crate::engine::Engine;

/// 单次 fuzz 输入的长度上限。防止变异把长度放大到 OOM（自身先 DoS 就失去意义）。
pub const MAX_INPUT: usize = 64 * 1024;

/// xorshift64*：小、快、确定性、种子可复现。
#[derive(Debug, Clone)]
pub struct Xorshift(u64);

impl Xorshift {
    pub fn new(seed: u64) -> Self {
        // 种子 0 会让 xorshift 退化成全 0，映射到非零常量。
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }
}

/// fuzz 目标入口。每个入口独立可点名，便于 CI 定位回归来源。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Parse,
    Reader,
    Mem,
    Cpu,
    Engine,
}

impl Target {
    pub fn as_str(self) -> &'static str {
        match self {
            Target::Parse => "parse",
            Target::Reader => "reader",
            Target::Mem => "mem",
            Target::Cpu => "cpu",
            Target::Engine => "engine",
        }
    }
    pub fn all() -> &'static [Target] {
        &[
            Target::Parse,
            Target::Reader,
            Target::Mem,
            Target::Cpu,
            Target::Engine,
        ]
    }
    fn parse(s: &str) -> Option<Self> {
        match s {
            "parse" => Some(Target::Parse),
            "reader" => Some(Target::Reader),
            "mem" => Some(Target::Mem),
            "cpu" => Some(Target::Cpu),
            "engine" => Some(Target::Engine),
            _ => None,
        }
    }
}

impl std::str::FromStr for Target {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // "all" 由 CLI 层用 Target::all() 展开，不作为单一目标解析。
        Target::parse(s).ok_or_else(|| format!("未知 fuzz 目标：{s}"))
    }
}

/// 变异算子：对一个种子做随机变换。所有算子都保持长度 ≤ MAX_INPUT。
pub struct Mutator {
    rng: Xorshift,
}

impl Mutator {
    pub fn new(seed: u64) -> Self {
        Self {
            rng: Xorshift::new(seed),
        }
    }

    /// 从种子语料里取一条并变异。
    pub fn mutate(&mut self, corpus: &[Vec<u8>]) -> Vec<u8> {
        let base = &corpus[self.rng.below(corpus.len())];
        let mut b = base.clone();
        let ops = 1 + self.rng.below(6);
        for _ in 0..ops {
            if b.is_empty() {
                b.push(self.rng.next_u64() as u8);
                continue;
            }
            match self.rng.below(5) {
                0 => self.bit_flip(&mut b),
                1 => self.byte_replace(&mut b),
                2 => self.splice(&mut b),
                3 => self.delete_range(&mut b),
                _ => self.insert_range(&mut b),
            }
            if b.len() > MAX_INPUT {
                b.truncate(MAX_INPUT);
            }
        }
        b
    }

    fn bit_flip(&mut self, b: &mut [u8]) {
        let i = self.rng.below(b.len());
        b[i] ^= 1u8 << self.rng.below(8);
    }

    fn byte_replace(&mut self, b: &mut [u8]) {
        let i = self.rng.below(b.len());
        b[i] = self.rng.next_u64() as u8;
    }

    /// 复制一段覆盖到另一处（模拟结构化字段的重叠写）。
    fn splice(&mut self, b: &mut [u8]) {
        let len = 1 + self.rng.below(b.len().min(64));
        let src = self.rng.below(b.len() - len + 1);
        let dst = self.rng.below(b.len() - len + 1);
        for k in 0..len {
            b[dst + k] = b[src + k];
        }
    }

    fn delete_range(&mut self, b: &mut Vec<u8>) {
        if b.len() <= 1 {
            return;
        }
        let len = 1 + self.rng.below(b.len().min(32));
        let at = self.rng.below(b.len() - len + 1);
        b.copy_within(at + len.., at);
        b.truncate(b.len() - len);
    }

    fn insert_range(&mut self, b: &mut Vec<u8>) {
        if b.len() + 32 > MAX_INPUT {
            return;
        }
        let len = 1 + self.rng.below(32);
        let at = self.rng.below(b.len() + 1);
        let mut ins: Vec<u8> = (0..len).map(|_| self.rng.next_u64() as u8).collect();
        b.splice(at..at, ins.drain(..));
    }
}

/// 最小种子语料：合成样本不是必须的（保持模块独立），用格式头 + 极值字段构造。
pub fn seed_corpus() -> Vec<Vec<u8>> {
    let mut c = Vec::new();
    // 空 / 极小输入
    c.push(Vec::new());
    c.push(vec![0u8; 16]);
    // 伪装 PE：MZ + e_lfanew + PE\\0\\0 + COFF 节数极值
    let mut pe = vec![0u8; 512];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x84..0x86].copy_from_slice(&0xffffu16.to_le_bytes());
    c.push(pe);
    // 伪装 ELF： magic + class64 + 极值 e_shnum / e_phnum
    let mut elf = vec![0u8; 256];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[0x3c..0x3e].copy_from_slice(&0xffffu16.to_le_bytes());
    elf[0x38..0x3a].copy_from_slice(&0xffffu16.to_le_bytes());
    c.push(elf);
    // 全 0xff（触发各种越界与无符号饱和路径）
    c.push(vec![0xffu8; 256]);
    c
}

/// 对单个入口执行一次输入。panic 被捕获并返回 false（调用方统计）。
pub fn run_one(target: Target, bytes: &[u8]) -> bool {
    let outcome = catch_unwind(AssertUnwindSafe(|| match target {
        Target::Parse => {
            let limits = FormatLimits::default();
            let _ = parse_image(bytes, &limits);
        }
        Target::Reader => {
            let mut r = Reader::new(bytes, Endian::Little);
            let _ = r.u8();
            let _ = r.u32e();
            let _ = r.bytes(8);
            let _ = r.cstr(0, 64);
            let _ = r.slice_at(r.len().saturating_sub(1), 2);
            let _ = r.seek(bytes.len() + 4);
        }
        Target::Mem => {
            let mut m = GuestMemory::new(0x1000, 0x1000).with_max_pages(16);
            let _ = m.map(0x1000, 64, Prot::RW, "fuzz");
            let _ = m.write(0x1000, bytes);
            let _ = m.set_prot(0x1000, 64, Prot::RX);
            let mut out = [0u8; 32];
            let _ = m.read(0x1000, &mut out);
            let _ = m.wx_hits();
        }
        Target::Cpu => {
            let mut m = GuestMemory::new(0x1000, 0x1000).with_max_pages(16);
            let _ = m.map(0x1000, 256, Prot::RX, "fuzz");
            let _ = m.write(0x1000, bytes);
            let mut cpu = Cpu::new();
            let mut meter = panopt_core::budget::BudgetMeter::new(Budget::quick());
            let _ = cpu.run(&mut m, &mut meter, 32);
        }
        Target::Engine => {
            let e = Engine::new();
            let r = e.scan(bytes, Budget::quick());
            if !r.complete && r.verdict.label != panopt_core::verdict::Label::Incomplete {
                panic!("不完整分析却给出非 incomplete 判定");
            }
        }
    }));
    outcome.is_ok()
}

/// 一次 fuzz 运行的汇总结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuzzReport {
    pub target: Target,
    pub seed: u64,
    pub iters: usize,
    pub panics: usize,
}

impl FuzzReport {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"target\":\"{}\",\"seed\":{},\"iters\":{},\"panics\":{},\"ok\":{}}}",
            self.target.as_str(),
            self.seed,
            self.iters,
            self.panics,
            self.panics == 0
        )
    }
}

/// 对单一目标跑 iters 轮，返回 panic 计数。种子相同 => 输入序列相同。
pub fn fuzz(target: Target, seed: u64, iters: usize) -> FuzzReport {
    let corpus = seed_corpus();
    let mut mutator = Mutator::new(seed);
    let mut panics = 0usize;
    for _ in 0..iters {
        let input = mutator.mutate(&corpus);
        if !run_one(target, &input) {
            panics += 1;
        }
    }
    FuzzReport {
        target,
        seed,
        iters,
        panics,
    }
}

/// 全部入口各跑 iters 轮。
pub fn fuzz_all(seed: u64, iters: usize) -> Vec<FuzzReport> {
    Target::all()
        .iter()
        .map(|&t| fuzz(t, seed, iters))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_seed_produces_identical_input_sequence() {
        let corpus = seed_corpus();
        let mut a = Mutator::new(42);
        let mut b = Mutator::new(42);
        for _ in 0..100 {
            assert_eq!(a.mutate(&corpus), b.mutate(&corpus));
        }
    }

    #[test]
    fn different_seeds_diverge() {
        let corpus = seed_corpus();
        let mut a = Mutator::new(1);
        let mut b = Mutator::new(2);
        let mut differ = false;
        for _ in 0..32 {
            if a.mutate(&corpus) != b.mutate(&corpus) {
                differ = true;
                break;
            }
        }
        assert!(differ, "不同种子应产生不同序列");
    }

    #[test]
    fn mutation_respects_max_input() {
        let corpus = seed_corpus();
        let mut m = Mutator::new(7);
        for _ in 0..500 {
            assert!(m.mutate(&corpus).len() <= MAX_INPUT);
        }
    }

    #[test]
    fn fuzz_each_target_has_zero_panics() {
        for &t in Target::all() {
            let r = fuzz(t, 0x1234_5678, 2000);
            assert_eq!(r.panics, 0, "{} 入口出现 panic", t.as_str());
            assert_eq!(r.iters, 2000);
        }
    }

    #[test]
    fn fuzz_report_json_shape() {
        let r = fuzz(Target::Parse, 1, 5);
        let j = r.to_json();
        assert!(j.contains("\"target\":\"parse\""));
        assert!(j.contains("\"panics\":0"));
        assert!(j.contains("\"ok\":true"));
    }

    #[test]
    fn catch_unwind_detects_panic() {
        // 证明捕获机制本身有效，否则上面的 0 panic 可能是假象。
        assert!(catch_unwind(AssertUnwindSafe(|| panic!("probe"))).is_err());
        assert!(catch_unwind(AssertUnwindSafe(|| 1 + 1)).is_ok());
    }
}
