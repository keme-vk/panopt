//! 0.48.0 前置工具：浮点期望值表（PANOPT-FVECT1）契约门禁。
//!
//! 本文件**不实现任何浮点 opcode**，只钉死期望值表的格式与完整性：
//! - schema / version / 字段齐全；
//! - digest 与规范化序列一致（防篡改/防漂移）；
//! - 每条记录的位模式宽度正确（f32=8 hex、f64=16 hex）；
//! - 边界向量在册（±0 / ±inf / NaN / 次正规 / 最大有限值）。
//!
//! 表由 `differential/float_vectors.py` 从 Berkeley TestFloat 3e（BSD-3-Clause）
//! 生成，纯数据无传染性。零外部 crate，手工 JSON 子集解析。

use std::path::Path;

const TABLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../differential/float_vectors.json"
);

fn fnv1a(data: &[u8]) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325u64;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01B3);
    }
    h
}

/// 从 JSON 文本里取出所有 op 对象的规范化片段（顺序即文件顺序）。
/// 只识别本表生成的固定字段顺序，不做通用 JSON 解析。
fn canonical_ops(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("\"op\":") {
        let obj_start = rest[..i].rfind('{').unwrap_or(0);
        let end = rest[i..].find('}').map(|p| i + p + 1).unwrap_or(rest.len());
        let obj = &rest[obj_start..end];
        let field = |key: &str| -> Option<String> {
            let needle = format!("\"{key}\":");
            let j = obj.find(&needle)? + needle.len();
            let r = obj[j..].trim_start();
            if let Some(r) = r.strip_prefix('"') {
                let e = r.find('"')?;
                Some(r[..e].to_string())
            } else if r.starts_with("null") {
                Some("-".to_string()) // 与 Python 的 `b or '-'` 一致
            } else {
                None
            }
        };
        let (op, a, b, expect, flags) = (
            field("op").unwrap_or_default(),
            field("a").unwrap_or_default(),
            field("b").unwrap_or_default(),
            field("expect").unwrap_or_default(),
            field("flags").unwrap_or_default(),
        );
        out.push(format!("{op}|{a}|{b}|{expect}|{flags}\n"));
        rest = &rest[end..];
    }
    out
}

fn json_str(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":");
    let i = text.find(&needle)? + needle.len();
    let r = text[i..].trim_start();
    let r = r.strip_prefix('"')?;
    let e = r.find('"')?;
    Some(r[..e].to_string())
}

#[test]
fn float_vector_table_schema_and_digest() {
    let p = Path::new(TABLE);
    let text = std::fs::read_to_string(p).expect("float_vectors.json 必须在册");
    assert_eq!(json_str(&text, "schema").as_deref(), Some("PANOPT-FVECT1"));
    let ops = canonical_ops(&text);
    assert!(ops.len() >= 2000, "期望值表条目过少: {}", ops.len());
    let digest = format!("0x{:016x}", fnv1a(ops.join("").as_bytes()));
    assert_eq!(json_str(&text, "digest").as_deref(), Some(digest.as_str()));
}

#[test]
fn float_vector_table_bit_patterns_and_boundaries() {
    let text = std::fs::read_to_string(TABLE).expect("表必须可读");
    // 逐条校验位模式宽度（通过 canonical 片段反解）
    for frag in canonical_ops(&text) {
        let parts: Vec<&str> = frag.trim_end_matches('\n').split('|').collect();
        assert_eq!(parts.len(), 5, "字段数错误: {frag}");
        let width = if parts[0].starts_with("f32_") { 8 } else { 16 };
        for v in [parts[1], parts[2], parts[3]] {
            if v == "-" {
                continue; // sqrt 无 b
            }
            assert_eq!(v.len(), width, "位模式宽度错误: {v}");
            assert!(u64::from_str_radix(v, 16).is_ok() || v.len() == 16);
        }
    }
    // 边界在册（f32）—— 用规范化片段检查，避免与 JSON 空白格式耦合
    let frags = canonical_ops(&text);
    for bits in [
        "80000000", "00000000", "7f800000", "ff800000", "7fc00000", "00000001", "7f7fffff",
    ] {
        assert!(
            frags.iter().any(|f| { f.split('|').any(|v| v == bits) }),
            "缺 f32 边界位模式 {bits}"
        );
    }
    // -0 + +0 = +0（交叉验证抓出过的真实错误，钉死）
    assert!(
        canonical_ops(&text)
            .iter()
            .any(|f| f == "f32_add|80000000|00000000|00000000|00\n"),
        "-0 + +0 必须等于 +0（IEEE-754 6.3）"
    );
}
