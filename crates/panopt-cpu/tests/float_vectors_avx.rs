//! 0.61.0：AVX VEX.128 子集期望值表（PANOPT-FVECT7）契约 + 解释器全量消费。
//!
//! 表由 `differential/float_vectors_avx.py` 生成：Python 标准库独立复算（struct 位
//! 操作 + 精确有理数 Fraction 的 IEEE 舍入）；另经 `--host-probe` 在真机以**同语义
//! 的旧式 SSE 形式**（VEX 的 vvvv=第一源 → SSE 的 dest 初值；rm → 第二源）逐行执行
//! 比对 128 位结果，510/510 一致（ADR 0061 记录沙箱 avx 标志缺 osxsave 导致 VEX 指令
//! 直接 SIGILL，故探针用传统指令验证语义表，VEX 解码由本测试与 Unicorn 桥覆盖）。
//!
//! 为什么有这张表：Unicorn 2.1.4 对 VEX.128 的多数指令返回错误结果（ADR 0056 实测，
//! 三个 AVX 差分 case 已加入 Unicorn 跳过白名单），AVX 正确性由本表 + 单元测试锚定。

use std::path::Path;

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use panopt_cpu::x86::Step;
use panopt_cpu::{Cpu, GuestMemory};

const TABLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../differential/float_vectors_avx.json"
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

/// 解析全部 op 对象（`op|a|b|expect|imm` 五元组）。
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
            field("expect"),
            field("imm"),
        ));
        rest = &rest[end..];
    }
    out
}

fn canonical(rows: &[(String, String, String, String, String)]) -> String {
    let mut s = String::new();
    for (op, a, b, e, imm) in rows {
        s.push_str(&format!("{op}|{a}|{b}|{e}|{imm}\n"));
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

/// VEX 2 字节前缀：C5 [R=1 vvvv L=0 pp]。
fn vex2(vvvv: u8, pp: u8) -> [u8; 2] {
    [0xC5, 0x80 | (((!vvvv) & 0xF) << 3) | pp]
}

/// 按 `op` 名查 (opcode, pp)。
fn op_table(op: &str) -> (u8, u8) {
    use std::collections::HashMap;
    let mut t: HashMap<&'static str, (u8, u8)> = HashMap::new();
    for (n, oc, pp) in [
        ("vaddps", 0x58u8, 0u8),
        ("vaddpd", 0x58, 1),
        ("vaddss", 0x58, 2),
        ("vaddsd", 0x58, 3),
        ("vsubps", 0x5C, 0),
        ("vsubpd", 0x5C, 1),
        ("vsubss", 0x5C, 2),
        ("vsubsd", 0x5C, 3),
        ("vmulps", 0x59, 0),
        ("vmulpd", 0x59, 1),
        ("vmulss", 0x59, 2),
        ("vmulsd", 0x59, 3),
        ("vdivps", 0x5E, 0),
        ("vdivpd", 0x5E, 1),
        ("vdivss", 0x5E, 2),
        ("vdivsd", 0x5E, 3),
        ("vsqrtps", 0x51, 0),
        ("vsqrtpd", 0x51, 1),
        ("vsqrtss", 0x51, 2),
        ("vsqrtsd", 0x51, 3),
        ("vminps", 0x5D, 0),
        ("vminpd", 0x5D, 1),
        ("vminss", 0x5D, 2),
        ("vminsd", 0x5D, 3),
        ("vmaxps", 0x5F, 0),
        ("vmaxpd", 0x5F, 1),
        ("vmaxss", 0x5F, 2),
        ("vmaxsd", 0x5F, 3),
        ("vcmp_ps", 0xC2, 0),
        ("vcmp_pd", 0xC2, 1),
        ("vcmp_ss", 0xC2, 2),
        ("vcmp_sd", 0xC2, 3),
        ("vandps", 0x54, 0),
        ("vandpd", 0x54, 1),
        ("vandnps", 0x55, 0),
        ("vandnpd", 0x55, 1),
        ("vorps", 0x56, 0),
        ("vorpd", 0x56, 1),
        ("vxorps", 0x57, 0),
        ("vxorpd", 0x57, 1),
        ("vcvtps2pd", 0x5A, 0),
        ("vcvtpd2ps", 0x5A, 1),
        ("vcvtss2sd", 0x5A, 2),
        ("vcvtsd2ss", 0x5A, 3),
        ("vcvtdq2ps", 0x5B, 0),
        ("vcvtps2dq", 0x5B, 1),
        ("vcvttps2dq", 0x5B, 2),
        ("vcvtdq2pd", 0xE6, 2),
        ("vcvtpd2dq", 0xE6, 3),
        ("vcvttpd2dq", 0xE6, 1),
        ("vcvtsi2ss", 0x2A, 2),
        ("vcvtsi2sd", 0x2A, 3),
        ("vcvtss2si", 0x2D, 2),
        ("vcvtsd2si", 0x2D, 3),
        ("vcvttss2si", 0x2C, 2),
        ("vcvttsd2si", 0x2C, 3),
    ] {
        t.insert(n, (oc, pp));
    }
    *t.get(op).unwrap_or_else(|| panic!("未知 op: {op}"))
}

fn is_ignore_vvvv(op: &str) -> bool {
    matches!(
        op,
        "vcvtps2pd"
            | "vcvtpd2ps"
            | "vcvtss2sd"
            | "vcvtsd2ss"
            | "vcvtdq2ps"
            | "vcvtps2dq"
            | "vcvttps2dq"
            | "vcvtdq2pd"
            | "vcvtpd2dq"
            | "vcvttpd2dq"
    )
}

/// 非 GPR 形态：xmm0 = 目的（初值任意脏值），xmm1 = a（vvvv），xmm2 = b（rm）。
/// 单源 CVT（表 a=源）：源放 xmm2（rm），xmm0 = 目的。
fn run_vex_row(op: &str, a: u128, b: u128, imm: u8) -> (Cpu, Step) {
    let (oc, pp) = op_table(op);
    let vvvv = if is_ignore_vvvv(op) { 0xF } else { 1 };
    let mut code: Vec<u8> = Vec::new();
    code.extend_from_slice(&vex2(vvvv, pp));
    code.push(oc);
    code.push(0xC2); // mod=3, reg=xmm0(0), rm=xmm2(2)
    if oc == 0xC2 {
        code.push(imm);
    }
    code.push(0xF4);
    // 单源 CVT 的行约定：a = 源（rm 位置）。其余行 a = vvvv、b = rm。
    let unary = is_unary_src(op);
    let (s1, s2) = if unary { (0, a) } else { (a, b) };
    let _ = unary;
    let (cpu, _, s) = run_with(&code, |c, _| {
        c.xmm[0] = 0x5A5A_5A5A_5A5A_5A5A_5A5A_5A5A_5A5A;
        c.xmm[1] = s1;
        c.xmm[2] = s2;
    });
    (cpu, s)
}

fn is_unary_src(op: &str) -> bool {
    matches!(
        op,
        "vcvtps2pd"
            | "vcvtpd2ps"
            | "vcvtss2sd"
            | "vcvtsd2ss"
            | "vcvtdq2ps"
            | "vcvtps2dq"
            | "vcvttps2dq"
            | "vcvtdq2pd"
            | "vcvtpd2dq"
            | "vcvttpd2dq"
    )
}

/// 2A：GPR → xmm（xmm0 目的，vvvv = xmm1 提供高半，rm = eax = 表 a 的低 32 位）。
fn run_vex_from_gpr(op: &str, a: u128, b: u128) -> (Cpu, Step) {
    let (oc, pp) = op_table(op);
    // vvvv = 1（xmm1 高半来源）；pp = F3(2)/F2(3)；rm = eax（mod=3 reg=0 rm=0）
    let code = [0xC5, 0x80 | ((!1u8 & 0xF) << 3) | pp, oc, 0xC0, 0xF4];
    let (cpu, _, s) = run_with(&code, |c, _| {
        c.xmm[0] = 0x5A5A_5A5A_5A5A_5A5A_5A5A_5A5A_5A5A_5A5A;
        c.xmm[1] = b;
        c.regs[0] = (a & 0xFFFF_FFFF) as u64; // RAX
    });
    (cpu, s)
}

/// 2C/2D：xmm 标量 → GPR（xmm0 目的/结果在 eax；rm = xmm2 = 表 a）。
fn run_vex_to_gpr(op: &str, a: u128) -> (Cpu, Step) {
    let (oc, pp) = op_table(op);
    let code = [0xC5, 0x80 | (0xF << 3) | pp, oc, 0xC0, 0xF4];
    // reg=eax(0), rm=xmm0(0) → 0xC0；a 是源（xmm0）
    let (cpu, _, s) = run_with(&code, |c, _| {
        c.xmm[0] = a;
    });
    (cpu, s)
}

#[test]
fn float_vectors_avx_schema_and_digest() {
    let p = Path::new(TABLE);
    let text = std::fs::read_to_string(p).expect("float_vectors_avx.json 必须在册");
    assert_eq!(json_str(&text, "schema").as_deref(), Some("PANOPT-FVECT7"));
    assert_eq!(json_str(&text, "version").as_deref(), Some("0.61.0"));
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 510, "FVECT7 全量行数");
    let digest = format!("0x{:016x}", fnv1a(canonical(&rows).as_bytes()));
    assert_eq!(json_str(&text, "digest").as_deref(), Some(digest.as_str()));

    // 抽样锚点：1+2=3（vaddps 首行）、延时、NaN 传播、比较全 1
    assert!(rows
        .iter()
        .any(|r| r.0 == "vaddps" && r.3.ends_with("40400000")));
    assert!(rows.iter().any(|r| r.0 == "vcmp_ps" && r.4 == "0"));
    assert!(rows.iter().any(|r| r.0 == "vcmp_ps" && r.4 == "3"));
    assert!(rows.iter().any(|r| r.0 == "vcmp_ss"));
    assert!(rows.iter().any(|r| r.0 == "vcvtsd2ss"));
    assert!(rows.iter().any(|r| r.0 == "vcvtsi2ss"));
    assert!(rows.iter().any(|r| r.0 == "vcvttss2si"));
}

#[test]
fn avx_matches_fvect7_table() {
    let text = std::fs::read_to_string(TABLE).expect("float_vectors_avx.json 必须在册");
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 510);

    for (op, a_txt, b_txt, e_txt, imm_txt) in &rows {
        let a = hex_u128(a_txt);
        let b = hex_u128(b_txt);
        let e = hex_u128(e_txt);
        let imm = u8::from_str_radix(imm_txt, 16).unwrap_or(0);
        let (got, _s) = match op.as_str() {
            "vcvtsi2ss" | "vcvtsi2sd" => {
                let (cpu, s) = run_vex_from_gpr(op, a, b);
                assert_eq!(s, Step::Halt, "{op} 需正常停机");
                (cpu.xmm[0], s)
            }
            "vcvtss2si" | "vcvtsd2si" | "vcvttss2si" | "vcvttsd2si" => {
                let (cpu, s) = run_vex_to_gpr(op, a);
                assert_eq!(s, Step::Halt, "{op} 需正常停机");
                ((cpu.regs[0] & 0xFFFF_FFFF) as u128, s)
            }
            _ => {
                let (cpu, s) = run_vex_row(op, a, b, imm);
                assert_eq!(s, Step::Halt, "{op} 需正常停机 (a={a:032x} b={b:032x})");
                (cpu.xmm[0], s)
            }
        };
        let expect = match op.as_str() {
            "vcvtss2si" | "vcvtsd2si" | "vcvttss2si" | "vcvttsd2si" => e & 0xFFFF_FFFF,
            _ => e,
        };
        assert_eq!(
            got, expect,
            "{op} imm={imm} a={a:032x} b={b:032x}: 期望 {expect:032x} 实际 {got:032x}"
        );
    }
}
