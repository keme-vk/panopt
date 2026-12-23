//! 0.58.0：FMA3 addsub 期望值表（PANOPT-FVECT4）契约 + 解释器全量消费。
//!
//! 表由 `differential/float_vectors_fma_addsub.py` 生成：复用 FVECT3 的 Python
//! `fractions.Fraction` 精确有理数单舍入（RNE）逐 lane 计算，lane 奇偶符号与
//! 顺序/NaN 优先级来自 0.58.0 真机探针（见 ADR 0058）。纯数据 JSON，零外部 crate，
//! 本文件手工 JSON 子集解析。
//!
//! 为什么有这张表：Unicorn 2.1.4 不支持 VEX FMA3（`UC_ERR_INSN_INVALID`），不能当
//! 真后端（ADR 0056 / 0057 / 0058 已登记）。5202 行另经真机 AVX/FMA 指令全量探针
//! 5202/5202 一致（ADR 0058 验证一节）；`--host-probe` 对非 NaN 行用 libm fma 复验。

use std::path::Path;

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use panopt_cpu::x86::Step;
use panopt_cpu::{Cpu, GuestMemory};

const TABLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../differential/float_vectors_fma_addsub.json"
);

fn fnv1a(data: &[u8]) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325u64;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01B3);
    }
    h
}

fn json_str(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":");
    let i = text.find(&needle)? + needle.len();
    let r = text[i..].trim_start();
    let r = r.strip_prefix('"')?;
    let e = r.find('"')?;
    Some(r[..e].to_string())
}

/// 解析全部 op 对象（`op|a|b|c|expect` 五元组）；字段顺序无关，容忍空白/换行。
fn load_rows(text: &str) -> Vec<(String, String, String, String, String)> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("\"op\":") {
        let start = rest[..i].rfind('{').unwrap_or(0);
        let end = rest[i..].find('}').map(|p| i + p + 1).unwrap_or(rest.len());
        let obj = &rest[start..end];
        let field = |key: &str| -> String {
            let needle = format!("\"{key}\":");
            let j = obj.find(&needle).unwrap_or(0) + needle.len();
            let r = obj[j..].trim_start();
            let r = r.strip_prefix('"').expect("字段应为字符串");
            let e = r.find('"').expect("字符串未闭合");
            r[..e].to_string()
        };
        out.push((
            field("op"),
            field("a"),
            field("b"),
            field("c"),
            field("expect"),
        ));
        rest = &rest[end..];
    }
    out
}

fn canonical(rows: &[(String, String, String, String, String)]) -> String {
    let mut s = String::new();
    for (op, a, b, c, e) in rows {
        s.push_str(&format!("{op}|{a}|{b}|{c}|{e}\n"));
    }
    s
}

fn hex_u128(s: &str) -> u128 {
    u128::from_str_radix(s, 16).expect("hex 位模式")
}

fn setup(code: &[u8]) -> (Cpu, GuestMemory) {
    let mut m = GuestMemory::new(0x0010_0000, 0x0001_0000);
    m.map(0x1000, 0x1000, Prot::RX, "code").unwrap();
    m.map(0x2000, 0x1000, Prot::RW, "data").unwrap();
    m.write_init(0x1000, code).unwrap();
    let mut c = Cpu::new();
    c.rip = 0x1000;
    (c, m)
}

fn run_with(
    code: &[u8],
    init: impl FnOnce(&mut Cpu, &mut GuestMemory),
) -> (Cpu, GuestMemory, Step) {
    let (mut c, mut m) = setup(code);
    init(&mut c, &mut m);
    let mut meter = BudgetMeter::new(Budget {
        fuel: 1_000_000,
        wall_ms: 10_000,
        mem_bytes: 1 << 20,
    });
    let (_, s) = c.run(&mut m, &mut meter, 100_000);
    (c, m, s)
}

/// 3 字节 VEX（C4 E2，pp=66，L=0，vvvv=xmm2），W 位选单/双精度；
/// ModRM C1：reg=0（dst xmm0），rm=1（xmm1）。字段约定：a=xmm0(dst), b=xmm1(rm), c=xmm2(vvvv)。
fn fma_code(op2: u8, w: bool) -> [u8; 6] {
    let byte2 = ((w as u8) << 7) | ((!2u8 & 0xf) << 3) | 0b001;
    [0xC4, 0xE2, byte2, op2, 0xC1, 0xF4]
}

fn run_fma(op2: u8, w: bool, a: u128, b: u128, c: u128) -> (u128, Step) {
    let (cpu, _, s) = run_with(&fma_code(op2, w), |c_, _| {
        c_.xmm[0] = a;
        c_.xmm[1] = b;
        c_.xmm[2] = c;
    });
    (cpu.xmm[0], s)
}

#[test]
fn float_vectors_fma_addsub_schema_and_digest() {
    let p = Path::new(TABLE);
    let text = std::fs::read_to_string(p).expect("float_vectors_fma_addsub.json 必须在册");
    assert_eq!(json_str(&text, "schema").as_deref(), Some("PANOPT-FVECT4"));
    assert_eq!(json_str(&text, "version").as_deref(), Some("0.58.0"));
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 5202, "f64 6×578 + f32 6×289");
    let digest = format!("0x{:016x}", fnv1a(canonical(&rows).as_bytes()));
    assert_eq!(json_str(&text, "digest").as_deref(), Some(digest.as_str()));

    // 各 op 行数：f64 每 op 578、f32 每 op 289（每种组合按 lane 打包）
    for op in [
        "f64_fmaddsub132",
        "f64_fmaddsub213",
        "f64_fmaddsub231",
        "f64_fmsubadd132",
        "f64_fmsubadd213",
        "f64_fmsubadd231",
    ] {
        assert_eq!(rows.iter().filter(|r| r.0 == op).count(), 578, "{op}");
    }
    for op in [
        "f32_fmaddsub132",
        "f32_fmaddsub213",
        "f32_fmaddsub231",
        "f32_fmsubadd132",
        "f32_fmsubadd213",
        "f32_fmsubadd231",
    ] {
        assert_eq!(rows.iter().filter(|r| r.0 == op).count(), 289, "{op}");
    }
}

#[test]
fn fma3_addsub_matches_fvect4_table() {
    let text = std::fs::read_to_string(TABLE).expect("float_vectors_fma_addsub.json 必须在册");
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 5202);

    let mut checked = 0usize;
    for (op, a_txt, b_txt, c_txt, e_txt) in &rows {
        let (op2, w): (u8, bool) = match op.as_str() {
            "f32_fmaddsub132" => (0x96, false),
            "f32_fmsubadd132" => (0x97, false),
            "f32_fmaddsub213" => (0xA6, false),
            "f32_fmsubadd213" => (0xA7, false),
            "f32_fmaddsub231" => (0xB6, false),
            "f32_fmsubadd231" => (0xB7, false),
            "f64_fmaddsub132" => (0x96, true),
            "f64_fmsubadd132" => (0x97, true),
            "f64_fmaddsub213" => (0xA6, true),
            "f64_fmsubadd213" => (0xA7, true),
            "f64_fmaddsub231" => (0xB6, true),
            "f64_fmsubadd231" => (0xB7, true),
            other => panic!("未知 op: {other}"),
        };
        let a = hex_u128(a_txt);
        let b = hex_u128(b_txt);
        let c = hex_u128(c_txt);
        let e = hex_u128(e_txt);
        let (r, s) = run_fma(op2, w, a, b, c);
        assert_eq!(s, Step::Halt, "{op} 需正常停机");
        assert_eq!(
            r, e,
            "{op} a={a:032x} b={b:032x} c={c:032x}: 期望 {e:032x} 实际 {r:032x}"
        );
        checked += 1;
    }
    assert_eq!(checked, 5202, "FVECT4 全量行数");
}
