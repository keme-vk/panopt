//! 0.73.0：EVEX/AVX-512 标量 SS/SD + 内存源广播 {1toN} 期望值表（PANOPT-FVECT18）契约 + 全量消费。
//!
//! 表由 `differential/float_vectors_avx512_fp_scalar_bcast.py` 生成：独立 Python 精确有理数
//! IEEE-754 RNE 语义模型，再由 `--host-probe` 在真 CPU 上以精确 EVEX 编码字节逐行
//! 核对 256 位目的/源向量、64 字节内存与 EFLAGS（864/864 通过，见 ADR 0073）。族清单：
//! - 标量：6 opcode × SS(pp=2,W=0)/SD(pp=3,W=1) × L=0 = 12 形态；P2=0x08；
//!   仅写低 32/64 位，XMM[127:bits] 取自 EVEX.vvvv 第一源，YMM 高半清零；
//! - 广播：6 opcode × PS(pp=0,W=0)/PD(pp=1,W=1) × L=0/1 = 24 形态；P2=(L'L<<5)|0x18；
//!   从 [rsi] 读 4/8 字节并广播到全部 lane；L=0 写 XMM 并清零 YMM 高半；
//! - EVEX.vvvv 第一源、ModRM.rm 第二源；源向量与内存源不修改；不写 EFLAGS；
//! - 真机 #UD 形态（pp/W 错配、z=1 且 aaa=0、P1 bit2=0、L'L=11、标量 b=1）
//!   与超出子集的合法 EVEX 形态（512 位/写掩码/标量 L=1/寄存器扩展）均显式 Fault
//!   + `unsupported_opcodes` 留痕。
//!
//! 行格式：`op|l|kind|dst|reg|src|mem|expect|flags`（flags 恒为 `-`）。

use std::path::Path;

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use panopt_cpu::x86::Step;
use panopt_cpu::{Cpu, GuestMemory};

const TABLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../differential/float_vectors_avx512_fp_scalar_bcast.json"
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
            field("expect"),
            field("flags"),
        ));
        rest = &rest[end..];
    }
    out
}

fn canonical(rows: &[Row]) -> String {
    let mut s = String::new();
    for (op, l, kind, dst, reg, src, mem, expect, flags) in rows {
        s.push_str(&format!(
            "{op}|{l}|{kind}|{dst}|{reg}|{src}|{mem}|{expect}|{flags}\n"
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

fn evex(p0: u8, p1: u8, p2: u8, op: u8, modrm: u8, disp8: Option<u8>) -> Vec<u8> {
    let mut v = vec![0x62, p0, p1, p2, op, modrm];
    match modrm >> 6 {
        1 => v.push(disp8.unwrap_or(0)),
        2 => v.extend_from_slice(&0i32.to_le_bytes()),
        _ => {}
    }
    v.push(0xF4);
    v
}

fn variant_info(name: &str) -> (u8, u8, u8, bool) {
    // (opcode, L, lane_bits, scalar)
    let (base, rest) = if let Some(b) = name.strip_suffix("_b_l0") {
        (b, "l0")
    } else if let Some(b) = name.strip_suffix("_b_l1") {
        (b, "l1")
    } else {
        (name, "l0")
    };
    let (op, bits, scalar) = match base {
        "vaddss" | "vaddsd" | "vsubss" | "vsubsd" | "vmulss" | "vmulsd" | "vdivss" | "vdivsd"
        | "vminss" | "vminsd" | "vmaxss" | "vmaxsd" => {
            let op = match &base[1..3] {
                "ad" => 0x58,
                "su" => 0x5C,
                "mu" => 0x59,
                "di" => 0x5E,
                "mi" => 0x5D,
                _ => 0x5F,
            };
            (op, if base.ends_with("ss") { 32u8 } else { 64u8 }, true)
        }
        "vaddps" | "vsubps" | "vmulps" | "vdivps" | "vminps" | "vmaxps" | "vaddpd" | "vsubpd"
        | "vmulpd" | "vdivpd" | "vminpd" | "vmaxpd" => {
            let op = match &base[1..3] {
                "ad" => 0x58,
                "su" => 0x5C,
                "mu" => 0x59,
                "di" => 0x5E,
                "mi" => 0x5D,
                _ => 0x5F,
            };
            (op, if base.ends_with("ps") { 32u8 } else { 64u8 }, false)
        }
        _ => panic!("未知 op: {name}"),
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

fn code_for(op: &str, kind: &str) -> Vec<u8> {
    let (code, l, bits, scalar) = variant_info(op);
    let p2 = if scalar {
        0x08
    } else {
        (l << 5) | (1 << 4) | (1 << 3)
    };
    let modrm = if scalar && kind == "reg" { 0xC2 } else { 0x06 };
    evex(0xF1, p1_for(bits, scalar), p2, code, modrm, None)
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
    let mem_bytes = mem_bytes_from_hex(&r.6);
    run_with(&code, |c, m| {
        c.regs[panopt_cpu::x86::RSI] = DATA;
        let (lo, hi) = split256(&r.3);
        c.xmm[0] = lo; // 目的初值
        c.ymm_hi[0] = hi;
        let (rlo, rhi) = split256(&r.4);
        c.xmm[1] = rlo; // EVEX.vvvv=1 第一源
        c.ymm_hi[1] = rhi;
        let (slo, shi) = split256(&r.5);
        c.xmm[2] = slo;
        c.ymm_hi[2] = shi;
        m.write_init(DATA, &mem_bytes).unwrap();
    })
}

#[test]
fn float_vectors_avx512_fp_scalar_bcast_schema_and_digest() {
    let text = std::fs::read_to_string(Path::new(TABLE))
        .expect("float_vectors_avx512_fp_scalar_bcast.json 必须在册");
    assert_eq!(json_str(&text, "schema").as_deref(), Some("PANOPT-FVECT18"));
    assert_eq!(json_str(&text, "version").as_deref(), Some("0.73.0"));
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 864);
    let digest = format!("0x{:016x}", fnv1a(canonical(&rows).as_bytes()));
    assert_eq!(json_str(&text, "digest").as_deref(), Some(digest.as_str()));
    assert!(rows.iter().all(|r| {
        (r.1 == "0" || r.1 == "1")
            && (r.2 == "reg" || r.2 == "mem")
            && r.3.len() == 64
            && r.4.len() == 64
            && r.5.len() == 64
            && r.6.len() == 128
            && r.7.len() == 64
            && r.8 == "-"
    }));
    // 广播 4 lane 全 1.0 与标量低 32 位锚点行必须在册
    let bcast = rows
        .iter()
        .find(|r| r.0 == "vaddps_b_l0" && r.7.ends_with("00000001000000010000000100000001"))
        .expect("VADDPS 广播 L=0 锚点行必须在册");
    assert_eq!(bcast.1, "0");
    assert_eq!(bcast.2, "mem");
    let scalar = rows
        .iter()
        .find(|r| r.0 == "vaddss" && r.7.ends_with("00000000000000000000000000000001"))
        .expect("VADDSS 标量锚点行必须在册");
    assert_eq!(scalar.1, "0");
}

#[test]
fn avx512_fp_scalar_bcast_matches_fvect18_table() {
    let text = std::fs::read_to_string(Path::new(TABLE))
        .expect("float_vectors_avx512_fp_scalar_bcast.json 必须在册");
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 864);
    for (i, r) in rows.iter().enumerate() {
        let (cpu, mem, step) = exec_row(r);
        assert_eq!(step, Step::Halt, "行 {i} ({}) 需正常停机: {step:?}", r.0);
        assert_eq!(
            format!("{:032x}{:032x}", cpu.ymm_hi[0], cpu.xmm[0]),
            r.7,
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
fn avx512_fp_scalar_bcast_illegal_and_out_of_scope_forms_fault_and_record() {
    let base_p1 = p1_for(32, false);
    let scalar_p1 = p1_for(32, true);
    let bad: &[(&str, Vec<u8>)] = &[
        (
            "pp/W 错配 pp=0 W=1",
            evex(0xF1, 0xF4, 0x08, 0x58, 0x06, None),
        ),
        (
            "pp/W 错配 pp=1 W=0",
            evex(0xF1, 0x75, 0x08, 0x5F, 0x06, None),
        ),
        (
            "pp/W 错配 pp=2 W=1",
            evex(0xF1, 0xF6, 0x08, 0x58, 0x06, None),
        ),
        (
            "pp/W 错配 pp=3 W=0",
            evex(0xF1, 0x77, 0x08, 0x58, 0x06, None),
        ),
        (
            "P1 bit2=0",
            evex(0xF1, base_p1 & !0x04, 0x08, 0x58, 0x06, None),
        ),
        ("L'L=11", evex(0xF1, base_p1, 0x68, 0x58, 0x06, None)),
        ("z=1 aaa=0", evex(0xF1, base_p1, 0x88, 0x58, 0x06, None)),
        (
            "z=1 aaa=1 标量 b=1 内存源 #UD",
            evex(0xF1, scalar_p1, 0x98, 0x58, 0x06, None),
        ),
        (
            "标量 L'L=10 且 z=1 aaa=0 真机 #UD",
            evex(0xF1, scalar_p1, 0xC8, 0x58, 0x06, None),
        ),
        (
            "aaa=1 标量 L'L=01 且 b=1 内存源真机 #UD",
            evex(0xF1, scalar_p1, 0x39, 0x58, 0x06, None),
        ),
        (
            "标量 b=1 内存源 #UD",
            evex(0xF1, scalar_p1, 0x18, 0x58, 0x06, None),
        ),
        (
            "标量 b=1 寄存器源合法超子集（真机忽略 b 位）",
            evex(0xF1, scalar_p1, 0x18, 0x58, 0xC2, None),
        ),
        (
            "标量 L'L=01 且 z=1 aaa=0 真机 #UD",
            evex(0xF1, scalar_p1, 0x88, 0x58, 0x06, None),
        ),
        ("V'=0", evex(0xF1, base_p1, 0x00, 0x58, 0x06, None)),
        (
            "P0≠0xF1 寄存器扩展",
            evex(0xE1, base_p1, 0x08, 0x58, 0x06, None),
        ),
        ("map=0F38", evex(0xF2, base_p1, 0x08, 0x58, 0x06, None)),
        (
            "op=0x51 未实现",
            evex(0xF1, base_p1, 0x08, 0x51, 0x06, None),
        ),
        ("REX 前缀在 EVEX 前", {
            let mut v = vec![0x48];
            v.extend(evex(0xF1, base_p1, 0x08, 0x58, 0x06, None));
            v
        }),
    ];
    for (name, code) in bad {
        let (cpu, _, step) = run_with(code, |c, _| {
            c.regs[panopt_cpu::x86::RSI] = DATA;
        });
        assert!(matches!(step, Step::Fault(_)), "{name} 必须 Fault");
        if *name != "REX 前缀在 EVEX 前" {
            assert!(!cpu.unsupported_opcodes.is_empty(), "{name} 必须留痕");
            assert!(
                cpu.unsupported_opcodes
                    .iter()
                    .any(|&v| (v & 0xff00) == 0x0f00),
                "{name} 留痕需含 0x0fXX"
            );
        }
    }
}

#[test]
fn avx512_fp_scalar_bcast_boundary_disp_and_dest_alias() {
    // disp8 内存源广播 + L=0 高半清零：VADDPS xmm0, xmm1, [rsi+16]{1to4}。
    let code_disp = evex(0xF1, p1_for(32, false), 0x18, 0x58, 0x46, Some(16));
    let (cpu, _, step) = run_with(&code_disp, |c, m| {
        c.regs[panopt_cpu::x86::RSI] = DATA;
        c.xmm[0] = DIRTY;
        c.ymm_hi[0] = DIRTY;
        let one = 1.0f32.to_bits() as u128;
        c.xmm[1] = one | (one << 32) | (one << 64) | (one << 96);
        m.write_init(DATA + 16, &2.0f32.to_bits().to_le_bytes())
            .unwrap();
    });
    assert_eq!(step, Step::Halt);
    assert_eq!(
        cpu.xmm[0],
        (3.0f32.to_bits() as u128)
            | ((3.0f32.to_bits() as u128) << 32)
            | ((3.0f32.to_bits() as u128) << 64)
            | ((3.0f32.to_bits() as u128) << 96),
        "disp8 广播四 lane 结果不符"
    );
    assert_eq!(cpu.ymm_hi[0], 0, "L=0 需清 YMM 高半");

    // 标量仅写低 32 位，XMM[127:32] 取自 EVEX.vvvv 第一源。
    let code_ss = evex(0xF1, p1_for(32, true), 0x08, 0x58, 0x06, None);
    let (cpu, _, step) = run_with(&code_ss, |c, m| {
        c.regs[panopt_cpu::x86::RSI] = DATA;
        c.xmm[0] = DIRTY;
        c.ymm_hi[0] = DIRTY;
        c.xmm[1] = (1.0f32.to_bits() as u128) | (DIRTY & !0xFFFF_FFFFu128);
        c.ymm_hi[1] = DIRTY;
        m.write_init(DATA, &2.0f32.to_bits().to_le_bytes()).unwrap();
    });
    assert_eq!(step, Step::Halt);
    assert_eq!(
        cpu.xmm[0],
        (3.0f32.to_bits() as u128) | (DIRTY & !0xFFFF_FFFFu128),
        "标量高位应来自第一源"
    );
    assert_eq!(cpu.ymm_hi[0], 0, "标量需清 YMM 高半");
    assert_eq!(
        cpu.xmm[1],
        (1.0f32.to_bits() as u128) | (DIRTY & !0xFFFF_FFFFu128)
    );

    // 目的与第一源同寄存器（vvvv=1, modrm=0xCA → VADDSD xmm1, xmm1, xmm2）。
    let code_alias = evex(0xF1, p1_for(64, true), 0x08, 0x58, 0xCA, None);
    let (cpu, _, step) = run_with(&code_alias, |c, _| {
        c.xmm[1] = (2.0f64.to_bits() as u128) | (DIRTY & !0xFFFF_FFFF_FFFF_FFFFu128);
        c.xmm[2] = 3.0f64.to_bits() as u128;
    });
    assert_eq!(step, Step::Halt);
    assert_eq!(
        cpu.xmm[1],
        (5.0f64.to_bits() as u128) | (DIRTY & !0xFFFF_FFFF_FFFF_FFFFu128)
    );
    assert_eq!(cpu.ymm_hi[1], 0, "标量需清 YMM 高半");

    // b=1 且 mod=3（寄存器源）时真机忽略 b 位，按普通寄存器源打包执行。
    let code_b_reg = evex(0xF1, p1_for(32, false), 0x18, 0x58, 0xC2, None);
    let (cpu, _, step) = run_with(&code_b_reg, |c, _| {
        c.xmm[1] = (1.0f32.to_bits() as u128)
            | ((2.0f32.to_bits() as u128) << 32)
            | ((3.0f32.to_bits() as u128) << 64)
            | ((4.0f32.to_bits() as u128) << 96);
        c.xmm[2] = (10.0f32.to_bits() as u128)
            | ((20.0f32.to_bits() as u128) << 32)
            | ((30.0f32.to_bits() as u128) << 64)
            | ((40.0f32.to_bits() as u128) << 96);
    });
    assert_eq!(step, Step::Halt);
    assert_eq!(
        cpu.xmm[0],
        (11.0f32.to_bits() as u128)
            | ((22.0f32.to_bits() as u128) << 32)
            | ((33.0f32.to_bits() as u128) << 64)
            | ((44.0f32.to_bits() as u128) << 96),
        "b=1 寄存器源应忽略 b 位"
    );
}
