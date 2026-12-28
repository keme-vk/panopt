//! 0.74.0：EVEX/AVX-512 写掩码 {k1..k7} / 归零 {z} 浮点算术期望值表（PANOPT-FVECT19）
//! 契约 + 全量消费，以及 KMOVW/KMOVD/KMOVQ 语义锚点（见 ADR 0074）。
//!
//! 表由 `differential/float_vectors_avx512_fp_mask.py` 生成：独立 Python 精确有理数
//! IEEE-754 RNE 语义模型，再由 `--host-probe` 在真 CPU 上以精确 EVEX 编码字节逐行
//! 核对 256 位目的/源向量、k0..k7、64 字节内存与 EFLAGS（2016/2016 通过）。
//! 行格式：`op|l|kind|dst|reg|src|mem|aaa|kmask|z|expect|flags`（flags 恒为 `-`）。

use std::path::Path;

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use panopt_cpu::x86::{Step, RSI};
use panopt_cpu::{Cpu, GuestMemory};

const TABLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../differential/float_vectors_avx512_fp_mask.json"
);

const DATA: u64 = 0x2000;
const INIT_FLAGS: u64 = 0x202;
const ALL_ARITH_FLAGS: u64 = (1 << 0) | (1 << 2) | (1 << 4) | (1 << 6) | (1 << 7) | (1 << 11);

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
            field("dst"),
            field("reg"),
            field("src"),
            field("mem"),
            field("aaa"),
            field("kmask"),
            field("z"),
            field("expect"),
            field("flags"),
        ));
        rest = &rest[end..];
    }
    out
}

fn canonical(rows: &[Row]) -> String {
    let mut s = String::new();
    for (op, l, kind, dst, reg, src, mem, aaa, kmask, z, expect, flags) in rows {
        s.push_str(&format!(
            "{op}|{l}|{kind}|{dst}|{reg}|{src}|{mem}|{aaa}|{kmask}|{z}|{expect}|{flags}\n"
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

fn evex(p0: u8, p1: u8, p2: u8, op: u8, modrm: u8) -> Vec<u8> {
    let mut v = vec![0x62, p0, p1, p2, op, modrm];
    match modrm >> 6 {
        1 => v.push(0),
        2 => v.extend_from_slice(&0i32.to_le_bytes()),
        _ => {}
    }
    v.push(0xF4);
    v
}

fn variant_info(name: &str) -> (u8, u8, u8, bool) {
    let (base, rest) = if let Some(b) = name.strip_suffix("_b_l0") {
        (b, "l0")
    } else if let Some(b) = name.strip_suffix("_b_l1") {
        (b, "l1")
    } else {
        (name, "l0")
    };
    let op = match &base[1..3] {
        "ad" => 0x58,
        "su" => 0x5C,
        "mu" => 0x59,
        "di" => 0x5E,
        "mi" => 0x5D,
        _ => 0x5F,
    };
    let (bits, scalar) = if base.ends_with("ss") || base.ends_with("ps") {
        (32u8, base.ends_with("ss"))
    } else {
        (64u8, base.ends_with("sd"))
    };
    let l = match rest {
        "l0" => 0,
        "l1" => 1,
        _ => panic!("未知 L: {name}"),
    };
    (op, l, bits, scalar)
}

fn p1_for(bits: u8, scalar: bool) -> u8 {
    let w = if bits == 64 { 1u8 } else { 0 };
    let pp = match (scalar, bits) {
        (true, 32) => 2u8,
        (true, 64) => 3u8,
        (false, 32) => 0u8,
        _ => 1u8,
    };
    (w << 7) | ((1 ^ 0xf) << 3) | (1 << 2) | pp
}

fn code_for(r: &Row) -> Vec<u8> {
    let (code, l, bits, scalar) = variant_info(&r.0);
    let z = r.9.parse::<u8>().unwrap();
    let aaa = r.7.parse::<u8>().unwrap();
    let p2 = if scalar {
        (z << 7) | 0x08 | aaa
    } else {
        (z << 7) | (l << 5) | (1 << 4) | (1 << 3) | aaa
    };
    let modrm = if scalar && r.2 == "reg" { 0xC2 } else { 0x06 };
    evex(0xF1, p1_for(bits, scalar), p2, code, modrm)
}

fn hex_bytes(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex 位模式"))
        .collect()
}

fn mem_bytes_from_hex(hex: &str) -> Vec<u8> {
    let mut v = hex_bytes(hex);
    v.reverse();
    v
}

fn exec_row(r: &Row) -> (Cpu, GuestMemory, Step) {
    let code = code_for(r);
    let mem_bytes = mem_bytes_from_hex(&r.6);
    run_with(&code, |c, m| {
        c.regs[RSI] = DATA;
        let (lo, hi) = split256(&r.3);
        c.xmm[0] = lo;
        c.ymm_hi[0] = hi;
        let (rlo, rhi) = split256(&r.4);
        c.xmm[1] = rlo;
        c.ymm_hi[1] = rhi;
        let (slo, shi) = split256(&r.5);
        c.xmm[2] = slo;
        c.ymm_hi[2] = shi;
        c.kregs[r.7.parse::<usize>().unwrap()] = u64::from_str_radix(&r.8, 16).unwrap();
        m.write_init(DATA, &mem_bytes).unwrap();
    })
}

#[test]
fn float_vectors_avx512_fp_mask_schema_and_digest() {
    let text = std::fs::read_to_string(Path::new(TABLE))
        .expect("float_vectors_avx512_fp_mask.json 必须在册");
    assert_eq!(json_str(&text, "schema").as_deref(), Some("PANOPT-FVECT19"));
    assert_eq!(json_str(&text, "version").as_deref(), Some("0.74.0"));
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 2016);
    let digest = format!("0x{:016x}", fnv1a(canonical(&rows).as_bytes()));
    assert_eq!(json_str(&text, "digest").as_deref(), Some(digest.as_str()));
    assert!(rows.iter().all(|r| {
        (r.1 == "0" || r.1 == "1")
            && (r.2 == "reg" || r.2 == "mem")
            && r.3.len() == 64
            && r.4.len() == 64
            && r.5.len() == 64
            && r.6.len() == 128
            && (1..=7).contains(&r.7.parse::<u8>().unwrap())
            && r.8.len() == 4
            && (r.9 == "0" || r.9 == "1")
            && r.10.len() == 64
            && r.11 == "-"
    }));
    // 合并/归零锚点行必须在册（kmask=0x0000，z=0/1）
    let merge = rows
        .iter()
        .find(|r| r.0 == "vaddps_b_l0" && r.7 == "1" && r.8 == "0000" && r.9 == "0")
        .expect("k1=0 合并锚点行必须在册");
    assert_eq!(&merge.10[..32], "0".repeat(32), "L=0 时 YMM 高半需清零");
    assert_eq!(
        &merge.10[32..],
        &merge.3[32..],
        "全部 lane 禁用且 z=0 时低 128 位目的不变"
    );
    let zero = rows
        .iter()
        .find(|r| r.0 == "vaddps_b_l0" && r.7 == "1" && r.8 == "0000" && r.9 == "1")
        .expect("k1=0 归零锚点行必须在册");
    assert_eq!(
        zero.10,
        format!("{:064x}", 0u128),
        "全部 lane 禁用且 z=1 时结果全零"
    );
}

#[test]
fn avx512_fp_mask_matches_fvect19_table() {
    let text = std::fs::read_to_string(Path::new(TABLE))
        .expect("float_vectors_avx512_fp_mask.json 必须在册");
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 2016);
    for (i, r) in rows.iter().enumerate() {
        let (cpu, mem, step) = exec_row(r);
        assert_eq!(step, Step::Halt, "行 {i} ({}) 需正常停机: {step:?}", r.0);
        assert_eq!(
            format!("{:032x}{:032x}", cpu.ymm_hi[0], cpu.xmm[0]),
            r.10,
            "行 {i} ({}) 256 位寄存器结果不符",
            r.0
        );
        if r.1 == "0" {
            assert_eq!(cpu.ymm_hi[0], 0, "行 {i} L=0 需清 YMM 高半");
        }
        assert_eq!(
            format!("{:032x}{:032x}", cpu.ymm_hi[1], cpu.xmm[1]),
            r.4,
            "行 {i} ({}) EVEX.vvvv 源向量不应被修改",
            r.0
        );
        assert_eq!(
            format!("{:032x}{:032x}", cpu.ymm_hi[2], cpu.xmm[2]),
            r.5,
            "行 {i} ({}) rm 源向量不应被修改",
            r.0
        );
        let mut expected_kregs = [0u64; 8];
        expected_kregs[r.7.parse::<usize>().unwrap()] = u64::from_str_radix(&r.8, 16).unwrap();
        assert_eq!(
            cpu.kregs, expected_kregs,
            "行 {i} ({}) k0..k7 不应被修改",
            r.0
        );
        let mut got_mem = [0u8; 64];
        mem.read(DATA, &mut got_mem).unwrap();
        assert_eq!(
            got_mem.to_vec(),
            mem_bytes_from_hex(&r.6),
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
fn avx512_fp_mask_kmov_semantic_anchors() {
    // KMOVW r8d→k1（C4 C1 78 92 C8）：低 16 位写入 k1 并零扩展到 64 位。
    let (c, _, s) = run_with(&[0xC4, 0xC1, 0x78, 0x92, 0xC8, 0xF4], |c, _| {
        c.regs[8] = 0x1122_3344_5566_7788;
    });
    assert_eq!(s, Step::Halt);
    assert_eq!(c.kregs[1], 0x7788);
    assert_eq!(c.regs[8], 0x1122_3344_5566_7788);
    assert_eq!(c.flags & ALL_ARITH_FLAGS, 0);

    // KMOVD r8d→k2（C4 C1 7B 92 D0）：低 32 位。
    let (c, _, s) = run_with(&[0xC4, 0xC1, 0x7B, 0x92, 0xD0, 0xF4], |c, _| {
        c.regs[8] = 0x1122_3344_5566_7788;
    });
    assert_eq!(s, Step::Halt);
    assert_eq!(c.kregs[2], 0x5566_7788);

    // KMOVQ r8→k3（C4 C1 FB 92 D8）：全 64 位。
    let (c, _, s) = run_with(&[0xC4, 0xC1, 0xFB, 0x92, 0xD8, 0xF4], |c, _| {
        c.regs[8] = 0x1122_3344_5566_7788;
    });
    assert_eq!(s, Step::Halt);
    assert_eq!(c.kregs[3], 0x1122_3344_5566_7788);

    // KMOVW k1→r8d（C5 78 93 C1）：低 16 位写入 r8d，零扩展到 r8。
    let (c, _, s) = run_with(&[0xC5, 0x78, 0x93, 0xC1, 0xF4], |c, _| {
        c.kregs[1] = 0x1122_3344_5566_7788;
        c.regs[8] = u64::MAX;
    });
    assert_eq!(s, Step::Halt);
    assert_eq!(c.regs[8], 0x7788);

    // KMOVQ k1→r8（C4 61 FB 93 C1）：全 64 位。
    let (c, _, s) = run_with(&[0xC4, 0x61, 0xFB, 0x93, 0xC1, 0xF4], |c, _| {
        c.kregs[1] = 0x1122_3344_5566_7788;
    });
    assert_eq!(s, Step::Halt);
    assert_eq!(c.regs[8], 0x1122_3344_5566_7788);

    // KMOVW k1←[rsi]（C5 F8 90 0E）、KMOVD k2←[rsi]（C4 E1 F9 90 0E）、
    // KMOVQ k3→[rsi]（C4 E1 F8 91 0E）。
    let (c, m, s) = run_with(&[0xC5, 0xF8, 0x90, 0x0E, 0xF4], |c, m| {
        c.regs[RSI] = DATA;
        m.write_init(DATA, &[0x34, 0x12, 0x78, 0x56, 0x11, 0x22, 0x33, 0x44])
            .unwrap();
    });
    assert_eq!(s, Step::Halt);
    assert_eq!(c.kregs[1], 0x1234);
    let mut out = [0u8; 8];
    m.read(DATA, &mut out).unwrap();
    assert_eq!(&out, &[0x34, 0x12, 0x78, 0x56, 0x11, 0x22, 0x33, 0x44]);

    let (_, m, s) = run_with(&[0xC4, 0xE1, 0xF8, 0x91, 0x0E, 0xF4], |c, m| {
        c.regs[RSI] = DATA;
        c.kregs[1] = 0x1122_3344_5566_7788;
        m.write_init(DATA, &[0xAA; 8]).unwrap();
    });
    assert_eq!(s, Step::Halt);
    m.read(DATA, &mut out).unwrap();
    assert_eq!(&out, &0x1122_3344_5566_7788u64.to_le_bytes());

    // k0 仍是普通可写 k 寄存器：KMOVW k1←k0（C5 F8 90 C8）。
    let (c, _, s) = run_with(&[0xC5, 0xF8, 0x90, 0xC8, 0xF4], |c, _| {
        c.kregs[0] = 0x1122_3344_5566_7788;
    });
    assert_eq!(s, Step::Halt);
    assert_eq!(c.kregs[0], 0x1122_3344_5566_7788);
    assert_eq!(c.kregs[1], 0x7788);

    // KMOV 非法形态必须 Fault + 留痕：vvvv≠1111b、L=1、pp/W 错配、mod=3 的 0x91、
    // 0x92 内存源、0x93 内存源、k≥8。
    for (name, code) in [
        ("vvvv 错", vec![0xC5, 0xF0, 0x92, 0xC8, 0xF4]),
        ("L=1", vec![0xC5, 0xFC, 0x92, 0xC8, 0xF4]),
        ("pp/W 错配", vec![0xC4, 0xE1, 0x7B, 0x90, 0xC8, 0xF4]),
        ("0x91 mod=3", vec![0xC5, 0xF8, 0x91, 0xC1, 0xF4]),
        ("0x92 内存源", vec![0xC5, 0xF8, 0x92, 0x0E, 0xF4]),
        ("0x93 内存源", vec![0xC5, 0xF8, 0x93, 0x0E, 0xF4]),
        ("k 寄存器越界", vec![0xC4, 0x61, 0xF8, 0x90, 0xC1, 0xF4]),
    ] {
        let (c, _, s) = run_with(&code, |c, _| c.regs[RSI] = DATA);
        assert!(matches!(s, Step::Fault(_)), "{name} 必须 Fault");
        assert!(!c.unsupported_opcodes.is_empty(), "{name} 必须留痕");
    }
}

#[test]
fn avx512_fp_mask_boundary_scalar_high_and_z_aaa0() {
    // 标量 z=0 且 k 位禁用：低 32 位取目的旧值，XMM[127:32] 恒取自第一源。
    let code = evex(0xF1, p1_for(32, true), 0x09, 0x58, 0xC2);
    let hi_tag = 0xDEAD_BEEF_CAFE_BABEu128;
    let (c, _, s) = run_with(&code, |c, _| {
        c.xmm[0] = 0xAAAA_AAAA | (0x5555_5555u128 << 32);
        c.xmm[1] = 1.0f32.to_bits() as u128 | (hi_tag << 32);
        c.xmm[2] = 2.0f32.to_bits() as u128;
        c.kregs[1] = 0;
    });
    assert_eq!(s, Step::Halt);
    assert_eq!(c.xmm[0], 0xAAAA_AAAA | (hi_tag << 32));
    assert_eq!(c.ymm_hi[0], 0);

    // 标量 z=1 且 k 位禁用：低 32 位清零，高位仍取自第一源。
    let code = evex(0xF1, p1_for(32, true), 0x89, 0x58, 0xC2);
    let (c, _, s) = run_with(&code, |c, _| {
        c.xmm[0] = 0xAAAA_AAAA | (0x5555_5555u128 << 32);
        c.xmm[1] = 1.0f32.to_bits() as u128 | (hi_tag << 32);
        c.xmm[2] = 2.0f32.to_bits() as u128;
        c.kregs[1] = 0;
    });
    assert_eq!(s, Step::Halt);
    assert_eq!(c.xmm[0], hi_tag << 32);

    // z=1 且 aaa=0 → 真机 #UD + 报表留痕。
    let (c, _, s) = run_with(&evex(0xF1, p1_for(32, false), 0x88, 0x58, 0x06), |c, _| {
        c.regs[RSI] = DATA;
    });
    assert!(matches!(s, Step::Fault(_)));
    assert!(!c.unsupported_opcodes.is_empty());

    // KMOVW 初始化 k1=0b0101 + VADDPS k1 合并掩码（L=1）：禁用 lane 保留目的旧值。
    let mut code = vec![0xC4, 0xC1, 0x78, 0x92, 0xC8]; // kmovw k1, r8d
    code.extend(evex(0xF1, p1_for(32, false), 0x29, 0x58, 0xC2)); // vaddps ymm0, ymm1, ymm2 {k1}
    let (c, _, s) = run_with(&code, |c, _| {
        c.regs[8] = 0b0101;
        c.xmm[0] = 0xAA00_AA00_AA00_AA00_AA00_AA00_AA00_AA00;
        c.ymm_hi[0] = 0xAA00_AA00_AA00_AA00_AA00_AA00_AA00_AA00;
        let one = 1.0f32.to_bits() as u128;
        let two = 2.0f32.to_bits() as u128;
        c.xmm[1] = one | (one << 32) | (one << 64) | (one << 96);
        c.ymm_hi[1] = one | (one << 32) | (one << 64) | (one << 96);
        c.xmm[2] = two | (two << 32) | (two << 64) | (two << 96);
        c.ymm_hi[2] = two | (two << 32) | (two << 64) | (two << 96);
    });
    assert_eq!(s, Step::Halt);
    let three = 3.0f32.to_bits() as u128;
    let expected_lo = three | (0xAA00_AA00u128 << 32) | (three << 64) | (0xAA00_AA00u128 << 96);
    assert_eq!(c.xmm[0], expected_lo);
    assert_eq!(
        c.ymm_hi[0], 0xAA00_AA00_AA00_AA00_AA00_AA00_AA00_AA00,
        "k1=0b0101 高 4 lane 全禁用，应保留目的旧值"
    );
    assert_eq!(c.kregs[1], 0b0101);
}
