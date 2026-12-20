//! 合成语料集与哈希清单（0.17.0 / H2-WP2.3 基础设施）。
//!
//! **诚实边界（先读）**：
//! - 这里生成的是**从 12 个无害合成 PoC 结构化变异出来的合成语料**，
//!   **不是真实恶意样本集**。形态标签（`seed_kind`）继承自父样本，
//!   **不是 ground truth**，因此本模块**不计算检出率 / 误报率**，
//!   也不产出任何「PANOPT 能检出 X% 恶意代码」的结论。
//! - 真实恶意样本集仍受安全红线约束（隔离 VM + 来源授权 + 哈希清单），
//!   本模块只是它接入前必须有的**可复现生成 + 哈希清单 + 篡改检测**底座。
//! - CI **只存哈希清单**（`to_json()`），不存语料字节；字节可在任意时刻由
//!   `(seed, count)` 确定性重建，清单用于比对重建是否漂移。
//! - SHA-256 为纯 std 实现（零外部 crate 依赖，M2 门槛）。它是**完整性校验**，
//!   不是密码学安全承诺：语料来自本地确定性生成，不抵抗敌手刻意碰撞。

use crate::fuzz::{Mutator, MAX_INPUT};
use panopt_os::fixtures::{all as all_seeds, SampleKind};
use std::collections::BTreeMap;

/// 清单 schema 标识。字段顺序固定，便于 golden diff / CI 文本断言。
pub const SCHEMA: &str = "PANOC1";
/// 生成器标识（进入清单，用于判断重建工具版本）。
pub const GENERATOR: &str = "panopt-corpus/0.17.0";
/// 唯一来源标记：全部语料都是合成变异，没有一条来自真实样本。
pub const SOURCE_SYNTHETIC: &str = "synthetic";

// ---------------------------------------------------------------- SHA-256

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// 纯 std SHA-256，返回 32 字节摘要。用于语料完整性校验，非密码学安全承诺。
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d) = (h[0], h[1], h[2], h[3]);
        let (mut e, mut f, mut g, mut hh) = (h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// SHA-256 的 64 位小写十六进制表示。
pub fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

// ---------------------------------------------------------------- 清单类型

/// 单条语料条目。所有字段顺序固定，JSON 稳定输出。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusEntry {
    /// 稳定编号 `SYN-000001`，与生成顺序一一对应。
    pub id: String,
    /// 落盘文件名（`{id}_{父样本名}`，重建时同名）。
    pub name: String,
    /// 来源标记。当前恒为 `synthetic`，没有任何真实样本。
    pub source: String,
    /// 父样本形态（clean / packed / injection / persistence / anti_analysis / malformed）。
    /// **不是 ground truth**，仅用于分层抽样，不能据此算检出率。
    pub seed_kind: String,
    /// 客户机 OS（windows / linux）。
    pub guest_os: String,
    /// 能力标签（继承父样本），同样不是 ground truth。
    pub label: String,
    /// 内容 SHA-256（64 位小写十六进制）。
    pub sha256: String,
    /// 字节数。
    pub size: usize,
    /// 第几代变异（同一父样本第几个变体），从 0 起。
    pub variant: usize,
}

/// 语料清单。CI 只保存 `to_json()` 文本，不保存字节。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusManifest {
    pub schema: String,
    pub generator: String,
    pub seed: u64,
    pub count: usize,
    /// 恒为 true：本清单里没有一条真实样本。
    pub synthetic_only: bool,
    pub entries: Vec<CorpusEntry>,
}

impl CorpusManifest {
    /// 从 `(seed, count)` 确定性重建整份语料与清单。
    ///
    /// 种子来自 `panopt_os::fixtures::all()` 的 12 个无害合成 PoC；
    /// 变异复用 0.10.0 的 `Mutator`（同样的 5 算子、同样的有界长度）。
    /// 相同 `(seed, count)` 必然产出相同字节与相同清单。
    pub fn generate(seed: u64, count: usize) -> (Self, Vec<(String, Vec<u8>)>) {
        let seeds = all_seeds();
        debug_assert_eq!(seeds.len(), 12, "种子语料应为 12 个合成 PoC");
        let seed_bytes: Vec<Vec<u8>> = seeds.iter().map(|(_, b)| b.clone()).collect();
        let mut mutator = Mutator::new(seed);
        let kinds = SampleKind::ALL;

        let mut entries = Vec::with_capacity(count);
        let mut files = Vec::with_capacity(count);
        for i in 0..count {
            let parent_idx = i % seeds.len();
            let (parent_name, _) = &seeds[parent_idx];
            let kind = kinds[parent_idx % kinds.len()];
            let os = if parent_idx < kinds.len() {
                "windows"
            } else {
                "linux"
            };
            let bytes = mutator.mutate(&seed_bytes);
            debug_assert!(bytes.len() <= MAX_INPUT, "变异长度必须受界");
            let id = format!("SYN-{:06}", i + 1);
            let name = format!("{id}_{parent_name}");
            let entry = CorpusEntry {
                id: id.clone(),
                name: name.clone(),
                source: SOURCE_SYNTHETIC.into(),
                seed_kind: kind.as_str().into(),
                guest_os: os.into(),
                label: format!("cap:synthetic_{}", kind.as_str()),
                sha256: sha256_hex(&bytes),
                size: bytes.len(),
                variant: i / seeds.len(),
            };
            entries.push(entry);
            files.push((name, bytes));
        }

        (
            Self {
                schema: SCHEMA.into(),
                generator: GENERATOR.into(),
                seed,
                count,
                synthetic_only: true,
                entries,
            },
            files,
        )
    }

    /// 校验给定 `(name, bytes)` 是否与清单逐条哈希一致。
    pub fn verify(&self, files: &[(String, Vec<u8>)]) -> VerifyReport {
        let actual: BTreeMap<&str, &[u8]> = files
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let expected: BTreeMap<&str, &CorpusEntry> =
            self.entries.iter().map(|e| (e.name.as_str(), e)).collect();
        let mut matched = 0usize;
        let mut mismatched = 0usize;
        let mut missing = 0usize;
        for (name, entry) in &expected {
            match actual.get(name) {
                None => missing += 1,
                Some(bytes) => {
                    if sha256_hex(bytes) == entry.sha256 && bytes.len() == entry.size {
                        matched += 1;
                    } else {
                        mismatched += 1;
                    }
                }
            }
        }
        let extra = actual
            .keys()
            .filter(|n| !expected.contains_key(**n))
            .count();
        VerifyReport {
            schema: self.schema.clone(),
            total: self.entries.len(),
            matched,
            mismatched,
            missing,
            extra,
            all_match: mismatched == 0 && missing == 0 && extra == 0,
        }
    }

    /// 按 `source` / `seed_kind` / `guest_os` 分层统计，稳定 JSON。
    pub fn stats(&self) -> String {
        let mut by_source: BTreeMap<&str, usize> = BTreeMap::new();
        let mut by_kind: BTreeMap<&str, usize> = BTreeMap::new();
        let mut by_os: BTreeMap<&str, usize> = BTreeMap::new();
        for e in &self.entries {
            *by_source.entry(&e.source).or_insert(0) += 1;
            *by_kind.entry(&e.seed_kind).or_insert(0) += 1;
            *by_os.entry(&e.guest_os).or_insert(0) += 1;
        }
        let fmt = |m: &BTreeMap<&str, usize>| -> String {
            let body: Vec<String> = m
                .iter()
                .map(|(k, v)| format!("{{\"key\":\"{k}\",\"count\":{v}}}"))
                .collect();
            format!("[{}]", body.join(","))
        };
        format!(
            "{{\"schema\":\"{}\",\"seed\":{},\"count\":{},\"synthetic_only\":true,\"by_source\":{},\"by_seed_kind\":{},\"by_guest_os\":{}}}",
            self.schema,
            self.seed,
            self.count,
            fmt(&by_source),
            fmt(&by_kind),
            fmt(&by_os),
        )
    }

    /// 稳定 JSON：字段顺序固定，CI 可直接 golden diff。
    pub fn to_json(&self) -> String {
        let body: Vec<String> = self
            .entries
            .iter()
            .map(|e| {
                format!(
                    "{{\"id\":\"{}\",\"name\":\"{}\",\"source\":\"{}\",\"seed_kind\":\"{}\",\"guest_os\":\"{}\",\"label\":\"{}\",\"sha256\":\"{}\",\"size\":{},\"variant\":{}}}",
                    e.id,
                    e.name,
                    e.source,
                    e.seed_kind,
                    e.guest_os,
                    e.label,
                    e.sha256,
                    e.size,
                    e.variant,
                )
            })
            .collect();
        format!(
            "{{\"schema\":\"{}\",\"generator\":\"{}\",\"seed\":{},\"count\":{},\"synthetic_only\":true,\"entries\":[{}]}}",
            self.schema,
            self.generator,
            self.seed,
            self.count,
            body.join(","),
        )
    }
}

/// 校验结果。只有 `all_match` 为真才说明语料未被篡改且无缺失/多余。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub schema: String,
    pub total: usize,
    pub matched: usize,
    pub mismatched: usize,
    pub missing: usize,
    pub extra: usize,
    pub all_match: bool,
}

impl VerifyReport {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"schema\":\"{}\",\"total\":{},\"matched\":{},\"mismatched\":{},\"missing\":{},\"extra\":{},\"all_match\":{}}}",
            self.schema,
            self.total,
            self.matched,
            self.mismatched,
            self.missing,
            self.extra,
            self.all_match,
        )
    }
}

// ---------------------------------------------------------------- 单测

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        let mut s = String::new();
        for b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    #[test]
    fn c1_sha256_matches_standard_vectors() {
        // NIST 标准测试向量：空串、"abc"、56 字节（跨块填充边界）。
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // 改动一个比特，摘要必须完全不同。
        assert_ne!(sha256_hex(b"abc"), sha256_hex(b"abd"));
    }

    #[test]
    fn c2_generate_is_deterministic_for_same_seed() {
        let (m1, f1) = CorpusManifest::generate(12345, 64);
        let (m2, f2) = CorpusManifest::generate(12345, 64);
        assert_eq!(m1.to_json(), m2.to_json(), "相同种子清单必须逐字节一致");
        assert_eq!(
            f1.iter()
                .map(|(n, b)| (n.clone(), sha256_hex(b)))
                .collect::<Vec<_>>(),
            f2.iter()
                .map(|(n, b)| (n.clone(), sha256_hex(b)))
                .collect::<Vec<_>>()
        );
        // 不同种子必须漂移。
        let (m3, _) = CorpusManifest::generate(54321, 64);
        assert_ne!(m1.to_json(), m3.to_json());
    }

    #[test]
    fn c3_manifest_reaches_1000_and_is_synthetic_only() {
        let (m, f) = CorpusManifest::generate(2026, 1000);
        assert_eq!(m.count, 1000);
        assert_eq!(m.entries.len(), 1000);
        assert_eq!(f.len(), 1000);
        assert!(m.synthetic_only, "清单必须诚实标记：没有真实样本");
        assert!(m.entries.iter().all(|e| e.source == SOURCE_SYNTHETIC));
        assert!(m.entries.iter().all(|e| e.sha256.len() == 64));
        assert!(m.entries.iter().all(|e| e.id.starts_with("SYN-")));
        assert!(m.entries.iter().all(|e| e.size <= MAX_INPUT));
        // 1000 / 12 父样本 → 每个父样本至少 83 个变体。
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for e in &m.entries {
            *counts.entry(&e.seed_kind).or_insert(0) += 1;
        }
        assert_eq!(counts.len(), 6, "6 种父样本形态均需覆盖");
        assert!(counts.values().all(|v| *v >= 83));
    }

    #[test]
    fn c4_verify_detects_tamper_missing_and_extra() {
        let (m, mut f) = CorpusManifest::generate(777, 24);
        assert!(m.verify(&f).all_match, "原样重建必须全匹配");

        // 篡改一个字节 → mismatched。
        f[3].1[0] ^= 0xff;
        let r = m.verify(&f);
        assert!(!r.all_match);
        assert_eq!(r.mismatched, 1);
        f[3].1[0] ^= 0xff;

        // 缺一条 → missing。
        let shorter = &f[..f.len() - 1];
        let r = m.verify(shorter);
        assert_eq!(r.missing, 1);
        assert!(!r.all_match);

        // 多一条 → extra。
        let mut longer = f.clone();
        longer.push(("SYN-999999_extra".into(), vec![0u8; 8]));
        let r = m.verify(&longer);
        assert_eq!(r.extra, 1);
        assert!(!r.all_match);
    }

    #[test]
    fn c5_stable_json_and_stats() {
        let (m, _) = CorpusManifest::generate(42, 12);
        let json = m.to_json();
        assert!(json.starts_with("{\"schema\":\"PANOC1\""));
        assert!(json.contains("\"synthetic_only\":true"));
        assert_eq!(m.to_json(), json, "重复序列化必须稳定");
        let stats = m.stats();
        assert!(stats.contains("\"by_source\":[{\"key\":\"synthetic\",\"count\":12}]"));
        assert!(stats.contains("\"by_guest_os\":"));
        assert!(stats.contains("\"by_seed_kind\":"));
    }

    #[test]
    fn c6_zero_count_is_valid_empty_manifest() {
        let (m, f) = CorpusManifest::generate(1, 0);
        assert_eq!(m.count, 0);
        assert!(f.is_empty());
        assert!(m.verify(&f).all_match);
        assert!(m.to_json().contains("\"entries\":[]"));
    }
}
