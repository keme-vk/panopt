//! 0.57.0：FMA3 期望值表（PANOPT-FVECT3）契约 + 解释器全量消费。
//!
//! 表由 `differential/float_vectors_fma.py` 生成：Python 用 `fractions.Fraction`
//! 精确有理数按 IEEE-754 单舍入 RNE + Intel SDM FMA NaN 规则逐位计算，另用宿主
//! libm 的 `fma`/`fmaf` 交叉验证（非 NaN 行全匹配）。纯数据 JSON，零外部 crate，
//! 本文件手工 JSON 子集解析。
//!
//! 为什么有这张表：**Unicorn 2.1.4 对 VEX FMA3 报 `UC_ERR_INSN_INVALID`**，不能当
//! FMA3 的差分真后端（ADR 0056 / 0057 已登记）；期望值来自独立复算而非同一实现。

use std::path::Path;

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use panopt_cpu::x86::Step;
use panopt_cpu::{Cpu, GuestMemory};

const TABLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../differential/float_vectors_fma.json"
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

/// 132 顺序的 VFMADD：`C4 E2 69/E9 98/99 C1`
/// = 打包（98, W=0 PS / W=1 PD）或标量（99, W=0 SS / W=1 SD）。
/// operand 约定（132）：dst ← dst × rm + vvvv
///   xmm0 = a（dst 兼 rm 的 dst），xmm1 = b（rm），xmm2 = c（vvvv）。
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
fn float_vectors_fma_schema_and_digest() {
    let p = Path::new(TABLE);
    let text = std::fs::read_to_string(p).expect("float_vectors_fma.json 必须在册");
    assert_eq!(json_str(&text, "schema").as_deref(), Some("PANOPT-FVECT3"));
    assert_eq!(json_str(&text, "version").as_deref(), Some("0.58.0"));
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 4624, "2312 f64_fma + 2312 f32_fma");
    assert_eq!(rows.len(), 4624, "17×17×8×2");
    let digest = format!("0x{:016x}", fnv1a(canonical(&rows).as_bytes()));
    assert_eq!(json_str(&text, "digest").as_deref(), Some(digest.as_str()));

    // 抽样锚点：1×1+1=2、1×1+0=1、NaN 传播行
    assert!(rows.iter().any(|r| r.0 == "f64_fma"
        && r.1 == "3ff0000000000000"
        && r.2 == "3ff0000000000000"
        && r.3 == "3ff0000000000000"
        && r.4 == "4000000000000000"));
    assert!(rows.iter().any(|r| r.0 == "f32_fma"
        && r.1 == "3f800000"
        && r.2 == "3f800000"
        && r.3 == "00000000"
        && r.4 == "3f800000"));
    assert!(rows.iter().any(|r| r.0 == "f32_fma" && r.4 == "7fc00001"));
    // 0.58.0 / REG-016：无效运算（0×inf 等）的期望改为 x86 负 indefinite
    // （0.57.0 的 FVECT3 曾写正 QNaN 0x7fc00000 / 0x7ff8000000000000，真机探针反证）
    assert!(rows.iter().any(|r| r.0 == "f32_fma" && r.4 == "ffc00000"));
    assert!(rows
        .iter()
        .any(|r| r.0 == "f64_fma" && r.4 == "fff8000000000000"));
    assert!(
        !rows
            .iter()
            .any(|r| r.0.starts_with("f32") && (r.4 == "7fc00000" || r.4 == "7ff8000000000000")),
        "无效运算不得再期望正 QNaN"
    );
}

#[test]
fn fma3_matches_fvect3_table() {
    let text = std::fs::read_to_string(TABLE).expect("float_vectors_fma.json 必须在册");
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 4624);

    let mut checked64 = 0usize;
    let mut checked32 = 0usize;
    for (op, a_txt, b_txt, c_txt, e_txt) in &rows {
        let a = hex_u128(a_txt);
        let b = hex_u128(b_txt);
        let c = hex_u128(c_txt);
        let e = hex_u128(e_txt);
        match op.as_str() {
            "f64_fma" => {
                // 打包 PD：VFMADD132PD C4 E2 E9 98 C1（132: dst = dst×rm+vvvv）
                let (r, s) = run_fma(0x98, true, a, b, c);
                assert_eq!(s, Step::Halt, "f64_fma 需正常停机: {a:x}/{b:x}/{c:x}");
                assert_eq!(
                    r as u64, e as u64,
                    "f64_fma a={a:016x} b={b:016x} c={c:016x}: 期望 {e:016x} 实际 {:016x}",
                    r as u64
                );
                checked64 += 1;
            }
            "f32_fma" => {
                // 打包 PS：VFMADD132PS C4 E2 69 98 C1（132: dst = dst×rm+vvvv）
                let (r, s) = run_fma(0x98, false, a, b, c);
                assert_eq!(s, Step::Halt, "f32_fma 需正常停机");
                assert_eq!(
                    r as u32, e as u32,
                    "f32_fma a={a:08x} b={b:08x} c={c:08x}: 期望 {e:08x} 实际 {:08x}",
                    r as u32
                );
                checked32 += 1;
            }
            other => panic!("未知 op: {other}"),
        }
    }
    assert_eq!(checked64, 2312, "f64_fma 行数");
    assert_eq!(checked32, 2312, "f32_fma 行数");
}
