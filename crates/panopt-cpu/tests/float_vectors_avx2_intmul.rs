//! 0.70.0：AVX2 整数乘加/水平减法/符号/绝对值/舍入乘法期望值表（PANOPT-FVECT15）契约 + 全量消费。
//!
//! 表由 `differential/float_vectors_avx2_intmul.py` 生成：独立 Python 逐 lane 语义模型，
//! 再由 `--host-probe` 在真 CPU 上以精确 VEX3 编码字节逐行核对 256 位结果、源向量、
//! 64 字节内存与 EFLAGS（624/624 通过，见 ADR 0070）。族清单：
//! - 双源：0F38 04 VPMADDUBSW、05 VPHSUBW、06 VPHSUBD、07 VPHSUBSW、
//!   08 VPSIGNB、09 VPSIGNW、0A VPSIGND、0B VPMULHRSW、28 VPMULDQ、40 VPMULLD；
//! - 单源：0F38 1C VPABSB、1D VPABSW、1E VPABSD；
//! - 13 opcode × L=0/1 = 26 形态；pp=66、W 忽略；双源 vvvv 任意，单源 vvvv 必须为 0；
//!   L=0 写 XMM 并清零 YMM 高半；源向量与内存源不修改；不写 EFLAGS
//! - pp≠66 或单源 vvvv≠0 在宿主真机 #UD → 解释器显式 Fault + `unsupported_opcodes` 留痕
//!
//! 行格式：`op|l|kind|reg|src|mem|expect|flags`（flags 恒为 `-`）。

use std::path::Path;

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use panopt_cpu::x86::Step;
use panopt_cpu::{Cpu, GuestMemory};

const TABLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../differential/float_vectors_avx2_intmul.json"
);

const DATA: u64 = 0x2000;
const INIT_FLAGS: u64 = 0x202;
const ALL_ARITH_FLAGS: u64 = (1 << 0) | (1 << 2) | (1 << 4) | (1 << 6) | (1 << 7) | (1 << 11);
const DIRTY: u128 = 0xDEAD_BEEF_5A5A_5A5A_5A5A_5A5A_5A5A_5A5A;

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

type Row = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
);

fn load_rows(text: &str) -> Vec<Row> {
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
            field("l"),
            field("kind"),
            field("reg"),
            field("src"),
            field("mem"),
            field("expect"),
            field("flags"),
        ));
        rest = &rest[end..];
    }
    out
}

fn canonical(rows: &[Row]) -> String {
    let mut s = String::new();
    for (op, l, kind, reg, src, mem, expect, flags) in rows {
        s.push_str(&format!(
            "{op}|{l}|{kind}|{reg}|{src}|{mem}|{expect}|{flags}\n"
        ));
    }
    s
}

fn split256(hex: &str) -> (u128, u128) {
    assert_eq!(hex.len(), 64, "256 位应 64 hex: {hex}");
    (
        u128::from_str_radix(&hex[32..], 16).expect("hex 位模式"),
        u128::from_str_radix(&hex[..32], 16).expect("hex 位模式"),
    )
}

fn setup(code: &[u8]) -> (Cpu, GuestMemory) {
    let mut m = GuestMemory::new(0x0010_0000, 0x0001_0000);
    m.map(0x1000, 0x1000, Prot::RX, "code").unwrap();
    m.map(DATA, 0x1000, Prot::RW, "data").unwrap();
    m.write_init(0x1000, code).unwrap();
    let mut c = Cpu::new();
    c.rip = 0x1000;
    c.flags = INIT_FLAGS;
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

fn vex3(l: u8, w: u8, vvvv: u8, pp: u8, op: u8, modrm: u8, disp8: Option<u8>) -> Vec<u8> {
    let b2 = (w << 7) | ((vvvv ^ 0xf) << 3) | (l << 2) | pp;
    let mut v = vec![0xC4, 0xE2, b2, op, modrm];
    match modrm >> 6 {
        1 => v.push(disp8.unwrap_or(0)),
        2 => v.extend_from_slice(&0i32.to_le_bytes()),
        _ => {}
    }
    v.push(0xF4);
    v
}

fn variant_info(name: &str) -> (u8, u8, bool) {
    // (opcode, L, unary)
    match name {
        "vpmaddubsw_l0" => (0x04, 0, false),
        "vpmaddubsw_l1" => (0x04, 1, false),
        "vphsubw_l0" => (0x05, 0, false),
        "vphsubw_l1" => (0x05, 1, false),
        "vphsubd_l0" => (0x06, 0, false),
        "vphsubd_l1" => (0x06, 1, false),
        "vphsubsw_l0" => (0x07, 0, false),
        "vphsubsw_l1" => (0x07, 1, false),
        "vpsignb_l0" => (0x08, 0, false),
        "vpsignb_l1" => (0x08, 1, false),
        "vpsignw_l0" => (0x09, 0, false),
        "vpsignw_l1" => (0x09, 1, false),
        "vpsignd_l0" => (0x0A, 0, false),
        "vpsignd_l1" => (0x0A, 1, false),
        "vpmulhrsw_l0" => (0x0B, 0, false),
        "vpmulhrsw_l1" => (0x0B, 1, false),
        "vpabsb_l0" => (0x1C, 0, true),
        "vpabsb_l1" => (0x1C, 1, true),
        "vpabsw_l0" => (0x1D, 0, true),
        "vpabsw_l1" => (0x1D, 1, true),
        "vpabsd_l0" => (0x1E, 0, true),
        "vpabsd_l1" => (0x1E, 1, true),
        "vpmuldq_l0" => (0x28, 0, false),
        "vpmuldq_l1" => (0x28, 1, false),
        "vpmulld_l0" => (0x40, 0, false),
        "vpmulld_l1" => (0x40, 1, false),
        _ => panic!("未知 op: {name}"),
    }
}

fn code_for(op: &str, kind: &str) -> Vec<u8> {
    let (code, l, unary) = variant_info(op);
    let modrm = if kind == "reg" { 0xC2 } else { 0x06 };
    vex3(l, 0, if unary { 0 } else { 1 }, 1, code, modrm, None)
}

fn hex_bytes(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex 位模式"))
        .collect()
}

/// 表中 `mem` 为 64 字节内存源的小端整数 hex；写入内存需先解析再反转。
fn mem_bytes_from_hex(hex: &str) -> Vec<u8> {
    let mut v = hex_bytes(hex);
    v.reverse();
    v
}

fn exec_row(r: &Row) -> (Cpu, GuestMemory, Step) {
    let code = code_for(&r.0, &r.2);
    let mem_bytes = mem_bytes_from_hex(&r.5);
    run_with(&code, |c, m| {
        c.regs[panopt_cpu::x86::RSI] = DATA;
        let (lo, hi) = split256(&r.3);
        c.xmm[0] = lo; // 目的初值
        c.ymm_hi[0] = hi;
        c.xmm[1] = lo; // VEX.vvvv=1 第一源
        c.ymm_hi[1] = hi;
        let (slo, shi) = split256(&r.4);
        c.xmm[2] = slo;
        c.ymm_hi[2] = shi;
        m.write_init(DATA, &mem_bytes).unwrap();
    })
}

#[test]
fn float_vectors_avx2_intmul_schema_and_digest() {
    let text =
        std::fs::read_to_string(Path::new(TABLE)).expect("float_vectors_avx2_intmul.json 必须在册");
    assert_eq!(json_str(&text, "schema").as_deref(), Some("PANOPT-FVECT15"));
    assert_eq!(json_str(&text, "version").as_deref(), Some("0.70.0"));
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 624);
    let digest = format!("0x{:016x}", fnv1a(canonical(&rows).as_bytes()));
    assert_eq!(json_str(&text, "digest").as_deref(), Some(digest.as_str()));
    assert!(rows.iter().all(|r| {
        (r.1 == "0" || r.1 == "1")
            && r.3.len() == 64
            && r.4.len() == 64
            && r.6.len() == 64
            && r.5.len() == 128
            && (r.2 == "reg" || r.2 == "mem")
            && r.7 == "-"
    }));
    // L=0 与饱和/舍入/绝对值边界锚点行必须在册
    let l0 = rows
        .iter()
        .find(|r| r.0 == "vpmaddubsw_l0" && r.6 == "0".repeat(64))
        .expect("全 0 锚点行必须在册");
    assert_eq!(l0.1, "0");
    let sat = rows
        .iter()
        .find(|r| r.0 == "vpmaddubsw_l1" && r.6.ends_with("8000000080000000"))
        .expect("VPMADDUBSW 饱和 0x8000 锚点行必须在册");
    assert_eq!(sat.1, "1");
    let abs = rows
        .iter()
        .find(|r| r.0 == "vpabsd_l0" && r.6.ends_with("7f8000007f800000"))
        .expect("VPABSD 绝对值边界锚点行必须在册");
    assert_eq!(abs.1, "0");
}

#[test]
fn avx2_intmul_matches_fvect15_table() {
    let text =
        std::fs::read_to_string(Path::new(TABLE)).expect("float_vectors_avx2_intmul.json 必须在册");
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 624);
    for (i, r) in rows.iter().enumerate() {
        let (cpu, mem, step) = exec_row(r);
        assert_eq!(step, Step::Halt, "行 {i} ({}) 需正常停机: {step:?}", r.0);
        assert_eq!(
            format!("{:032x}{:032x}", cpu.ymm_hi[0], cpu.xmm[0]),
            r.6,
            "行 {i} ({}) 256 位寄存器结果不符",
            r.0
        );
        if r.1 == "0" {
            assert_eq!(cpu.ymm_hi[0], 0, "行 {i} L=0 需清 YMM 高半");
        }
        assert_eq!(
            format!("{:032x}{:032x}", cpu.ymm_hi[1], cpu.xmm[1]),
            r.3,
            "行 {i} ({}) VEX.vvvv 源向量不应被修改",
            r.0
        );
        assert_eq!(
            format!("{:032x}{:032x}", cpu.ymm_hi[2], cpu.xmm[2]),
            r.4,
            "行 {i} ({}) rm 源向量不应被修改",
            r.0
        );
        let mut got_mem = [0u8; 64];
        mem.read(DATA, &mut got_mem).unwrap();
        assert_eq!(
            got_mem.to_vec(),
            mem_bytes_from_hex(&r.5),
            "行 {i} ({}) 内存源不应被修改",
            r.0
        );
        assert_eq!(
            cpu.flags & ALL_ARITH_FLAGS,
            0,
            "行 {i} ({}) 不应写算术标志",
            r.0
        );
    }
}

#[test]
fn avx2_intmul_illegal_forms_fault_and_record() {
    let bad: &[(&str, Vec<u8>)] = &[
        ("pp=none", vex3(1, 0, 1, 0, 0x04, 0x06, None)),
        ("pp=F3", vex3(1, 0, 1, 2, 0x40, 0x06, None)),
        ("pp=F2", vex3(1, 0, 1, 3, 0x28, 0x06, None)),
        ("vpabsb vvvv=1", vex3(1, 0, 1, 1, 0x1C, 0x06, None)),
        ("vpabsd vvvv=7 L=0", vex3(0, 0, 7, 1, 0x1E, 0x06, None)),
    ];
    for (name, code) in bad {
        let (cpu, _, step) = run_with(code, |c, _| {
            c.regs[panopt_cpu::x86::RSI] = DATA;
        });
        assert!(matches!(step, Step::Fault(_)), "{name} 必须 Fault");
        assert!(!cpu.unsupported_opcodes.is_empty(), "{name} 必须留痕");
    }
    // W=1 在真机合法且与 W=0 语义相同（VEX.W 忽略）。
    for (op, vvvv) in [(0x40u8, 1u8), (0x1Cu8, 0u8), (0x0Bu8, 1u8)] {
        let w0 = vex3(1, 0, vvvv, 1, op, 0x06, None);
        let w1 = vex3(1, 1, vvvv, 1, op, 0x06, None);
        let init = |c: &mut Cpu, m: &mut GuestMemory| {
            c.regs[panopt_cpu::x86::RSI] = DATA;
            c.xmm[1] = 0x7F80_8001_A5A5_5A5A_8000_FFFF_0000_1234u128;
            c.ymm_hi[1] = 0xFFFF_8000_0F0F_F0F0_1234_5678_9ABC_DEF0u128;
            c.xmm[2] = 0x8001_7F80_5A5A_A5A5_FFFF_8000_1234_0000u128;
            c.ymm_hi[2] = 0x8000_FFFF_F0F0_0F0F_9ABC_DEF0_1234_5678u128;
            let buf = [0x81u8; 32];
            m.write_init(DATA, &buf).unwrap();
        };
        let (c0, _, s0) = run_with(&w0, init);
        let (c1, _, s1) = run_with(&w1, init);
        assert_eq!(s0, Step::Halt);
        assert_eq!(s1, Step::Halt);
        assert_eq!(c0.xmm[0], c1.xmm[0]);
        assert_eq!(c0.ymm_hi[0], c1.ymm_hi[0]);
    }
}

#[test]
fn avx2_intmul_boundary_disp_vvvv_and_dest_alias() {
    // 内存源越界 → Fault。
    let code = vex3(1, 0, 1, 1, 0x40, 0x06, None); // VPMULLD ymm 读 32 字节
    let (_, _, step) = run_with(&code, |c, _| {
        c.regs[panopt_cpu::x86::RSI] = DATA + 0x1000 - 16;
    });
    assert!(matches!(step, Step::Fault(_)), "内存源读越界应 Fault");

    // disp8 内存源 + L=0 高半清零：VPMULLD xmm0, xmm1, [rsi+16]。
    let code_disp = vex3(0, 0, 1, 1, 0x40, 0x46, Some(16));
    let (cpu, _, step) = run_with(&code_disp, |c, m| {
        c.regs[panopt_cpu::x86::RSI] = DATA;
        c.xmm[0] = DIRTY;
        c.ymm_hi[0] = DIRTY;
        c.xmm[1] = 0x0000_0001_0000_0001_0000_0001_0000_0001u128; // 各 32 位 lane 乘 1
        for (i, v) in [1u32, 2, 3, 4].iter().enumerate() {
            m.write_init(DATA + 16 + (4 * i) as u64, &v.to_le_bytes())
                .unwrap();
        }
    });
    assert_eq!(step, Step::Halt);
    assert_eq!(cpu.xmm[0], 0x0000_0004_0000_0003_0000_0002_0000_0001u128);
    assert_eq!(cpu.ymm_hi[0], 0, "L=0 需清 YMM 高半");

    // VEX.vvvv=3 使用 ymm3 为第一源：VPSIGND ymm0, ymm3, ymm2。
    let code_v3 = vex3(1, 0, 3, 1, 0x0A, 0xC2, None);
    let (cpu, _, step) = run_with(&code_v3, |c, _| {
        c.xmm[3] = 0xFFFF_FFFF_0000_0007u128;
        c.xmm[2] = 0x8000_0000_0000_0001u128;
    });
    assert_eq!(step, Step::Halt);
    assert_eq!(cpu.xmm[0], 0x0000_0001_0000_0007u128);
    assert_eq!(cpu.xmm[3], 0xFFFF_FFFF_0000_0007u128, "vvvv 源不应被修改");

    // 目的与第一源同寄存器（vvvv=1, modrm=0xCA → VPMULLD xmm1, xmm1, xmm2）：先读源再写目的。
    let code_alias = vex3(0, 0, 1, 1, 0x40, 0xCA, None);
    let (cpu, _, step) = run_with(&code_alias, |c, _| {
        c.xmm[1] = 0x0000_0003_0000_0002u128;
        c.xmm[2] = 0x0000_0005_0000_0007u128;
    });
    assert_eq!(step, Step::Halt);
    assert_eq!(cpu.xmm[1], 0x0000_000F_0000_000Eu128);
    assert_eq!(cpu.ymm_hi[1], 0, "L=0 需清 YMM 高半");
}
