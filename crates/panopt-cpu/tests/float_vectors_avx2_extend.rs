//! 0.69.0：AVX2 256 位窄到宽符号/零扩展搬移期望值表（PANOPT-FVECT14）契约 + 全量消费。
//!
//! 表由 `differential/float_vectors_avx2_extend.py` 生成：独立 Python 逐 lane 语义模型，
//! 再由 `--host-probe` 在真 CPU 上以精确 VEX3 编码字节逐行核对 256 位结果、源向量、
//! 64 字节内存与 EFLAGS（576/576 通过，见 ADR 0069）。族清单：
//! - 0F38 20..25：VPMOVSXBW/BD/BQ/WD/WQ/DQ，L=0/1
//! - 0F38 30..35：VPMOVZXBW/BD/BQ/WD/WQ/DQ，L=0/1
//! - VEX.vvvv 必须为 0、pp=66、W 忽略；源字节数由 opcode 与 L 决定；
//!   L=0 写 XMM 并清零 YMM 高半；源向量与内存源不修改；不写 EFLAGS
//! - pp≠66 或 vvvv≠0 在宿主真机 #UD → 解释器显式 Fault + `unsupported_opcodes` 留痕
//!
//! 行格式：`op|l|kind|reg|src|mem|expect|flags`（flags 恒为 `-`）。

use std::path::Path;

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use panopt_cpu::x86::Step;
use panopt_cpu::{Cpu, GuestMemory};

const TABLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../differential/float_vectors_avx2_extend.json"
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

fn variant_info(name: &str) -> (u8, u8) {
    // (opcode, L)
    match name {
        "vpmovsxbw_l0" => (0x20, 0),
        "vpmovsxbw_l1" => (0x20, 1),
        "vpmovsxbd_l0" => (0x21, 0),
        "vpmovsxbd_l1" => (0x21, 1),
        "vpmovsxbq_l0" => (0x22, 0),
        "vpmovsxbq_l1" => (0x22, 1),
        "vpmovsxwd_l0" => (0x23, 0),
        "vpmovsxwd_l1" => (0x23, 1),
        "vpmovsxwq_l0" => (0x24, 0),
        "vpmovsxwq_l1" => (0x24, 1),
        "vpmovsxdq_l0" => (0x25, 0),
        "vpmovsxdq_l1" => (0x25, 1),
        "vpmovzxbw_l0" => (0x30, 0),
        "vpmovzxbw_l1" => (0x30, 1),
        "vpmovzxbd_l0" => (0x31, 0),
        "vpmovzxbd_l1" => (0x31, 1),
        "vpmovzxbq_l0" => (0x32, 0),
        "vpmovzxbq_l1" => (0x32, 1),
        "vpmovzxwd_l0" => (0x33, 0),
        "vpmovzxwd_l1" => (0x33, 1),
        "vpmovzxwq_l0" => (0x34, 0),
        "vpmovzxwq_l1" => (0x34, 1),
        "vpmovzxdq_l0" => (0x35, 0),
        "vpmovzxdq_l1" => (0x35, 1),
        _ => panic!("未知 op: {name}"),
    }
}

fn code_for(op: &str, kind: &str) -> Vec<u8> {
    let (code, l) = variant_info(op);
    let modrm = if kind == "reg" { 0xC2 } else { 0x06 };
    vex3(l, 0, 0, 1, code, modrm, None)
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
        c.xmm[0] = lo;
        c.ymm_hi[0] = hi;
        let (slo, shi) = split256(&r.4);
        c.xmm[2] = slo;
        c.ymm_hi[2] = shi;
        m.write_init(DATA, &mem_bytes).unwrap();
    })
}

#[test]
fn float_vectors_avx2_extend_schema_and_digest() {
    let text =
        std::fs::read_to_string(Path::new(TABLE)).expect("float_vectors_avx2_extend.json 必须在册");
    assert_eq!(json_str(&text, "schema").as_deref(), Some("PANOPT-FVECT14"));
    assert_eq!(json_str(&text, "version").as_deref(), Some("0.69.0"));
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 576);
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
    // L=0 锚点：目的高半必须为 0；全 0x00 / 全 0xFF 正负扩展锚点行必须在册。
    let l0 = rows
        .iter()
        .find(|r| r.0 == "vpmovsxbw_l0" && r.6 == "0".repeat(64))
        .expect("全 0 锚点行必须在册");
    assert_eq!(l0.1, "0");
    let l1 = rows
        .iter()
        .find(|r| r.0 == "vpmovsxbw_l1" && r.6 == "ffff".repeat(16))
        .expect("全 0xFF 符号扩展锚点行必须在册");
    assert_eq!(l1.1, "1");
    let zx = rows
        .iter()
        .find(|r| r.0 == "vpmovzxbq_l1" && r.6 == "00000000000000ff".repeat(4))
        .expect("VPMOVZXBQ 全 0xFF 零扩展锚点行必须在册");
    assert_eq!(zx.1, "1");
}

#[test]
fn avx2_extend_matches_fvect14_table() {
    let text =
        std::fs::read_to_string(Path::new(TABLE)).expect("float_vectors_avx2_extend.json 必须在册");
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 576);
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
            format!("{:032x}{:032x}", cpu.ymm_hi[2], cpu.xmm[2]),
            r.4,
            "行 {i} ({}) 源向量不应被修改",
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
fn avx2_extend_illegal_forms_fault_and_record() {
    let bad: &[(&str, Vec<u8>)] = &[
        ("pp=none", vex3(1, 0, 0, 0, 0x20, 0x06, None)),
        ("pp=F3", vex3(1, 0, 0, 2, 0x30, 0x06, None)),
        ("pp=F2", vex3(1, 0, 0, 3, 0x25, 0x06, None)),
        ("vvvv=1", vex3(1, 0, 1, 1, 0x20, 0x06, None)),
        ("vvvv=7 L=0", vex3(0, 0, 7, 1, 0x33, 0x06, None)),
    ];
    for (name, code) in bad {
        let (cpu, _, step) = run_with(code, |c, _| {
            c.regs[panopt_cpu::x86::RSI] = DATA;
        });
        assert!(matches!(step, Step::Fault(_)), "{name} 必须 Fault");
        assert!(!cpu.unsupported_opcodes.is_empty(), "{name} 必须留痕");
    }
    // W=1 在真机合法且与 W=0 语义相同（VEX.W 忽略）。
    let w0 = vex3(1, 0, 0, 1, 0x20, 0x06, None);
    let w1 = vex3(1, 1, 0, 1, 0x20, 0x06, None);
    let init = |c: &mut Cpu, m: &mut GuestMemory| {
        c.regs[panopt_cpu::x86::RSI] = DATA;
        let pat = [0x81, 0xA6, 0xCB, 0xF0, 0x15, 0x3A, 0x5F, 0x84];
        let mut buf = [0u8; 16];
        buf[..8].copy_from_slice(&pat);
        buf[8..].copy_from_slice(&pat);
        m.write_init(DATA, &buf).unwrap();
    };
    let (c0, _, s0) = run_with(&w0, init);
    let (c1, _, s1) = run_with(&w1, init);
    assert_eq!(s0, Step::Halt);
    assert_eq!(s1, Step::Halt);
    assert_eq!(c0.xmm[0], c1.xmm[0]);
    assert_eq!(c0.ymm_hi[0], c1.ymm_hi[0]);
}

#[test]
fn avx2_extend_boundary_disp_and_dest_alias() {
    // 源字节数越界 → Fault。
    let code = vex3(1, 0, 0, 1, 0x20, 0x06, None); // VPMOVSXBW ymm 读 16 字节
    let (_, _, step) = run_with(&code, |c, _| {
        c.regs[panopt_cpu::x86::RSI] = DATA + 0x1000 - 8;
    });
    assert!(matches!(step, Step::Fault(_)), "源读越界应 Fault");

    // disp8 内存源 + L=0 高半清零：VPMOVSXDQ xmm, [rsi+16] 读 8 字节 → 2×64 位符号扩展。
    let code_disp = vex3(0, 0, 0, 1, 0x25, 0x46, Some(16));
    let (cpu, _, step) = run_with(&code_disp, |c, m| {
        c.regs[panopt_cpu::x86::RSI] = DATA;
        c.xmm[0] = DIRTY;
        c.ymm_hi[0] = DIRTY;
        m.write_init(DATA + 16, &0xFFFF_FF80_0000_0001u64.to_le_bytes())
            .unwrap();
        m.write_init(DATA + 24, &0x1122_3344_5566_7788u64.to_le_bytes())
            .unwrap();
    });
    assert_eq!(step, Step::Halt);
    // 只读 [rsi+16..+24]：lane0=0x00000001 → 0x0000000000000001，
    // lane1=0xFFFFFF80 → 0xFFFFFFFFFFFFFF80（符号扩展）。
    assert_eq!(cpu.xmm[0], 0xFFFF_FFFF_FFFF_FF80_0000_0000_0000_0001u128);
    assert_eq!(cpu.ymm_hi[0], 0, "L=0 需清 YMM 高半");

    // 目的与源同寄存器（reg=2, mod=3 rm=2 → ModRM=0xD2）：先读源再写目的。
    let code_alias = vex3(1, 0, 0, 1, 0x22, 0xD2, None); // VPMOVSXBQ ymm2, xmm2 读 4 字节
    let (cpu, _, step) = run_with(&code_alias, |c, _| {
        c.xmm[2] = 0x0000_FF80_7F80u128; // 低 4 字节 = 80 7F 80 FF
        c.ymm_hi[2] = DIRTY;
    });
    assert_eq!(step, Step::Halt);
    // 4 个 8→64 符号扩展 lane：80→FFFF_FFFF_FFFF_FF80、7F→0000_0000_0000_007F、
    // 80→FFFF_FFFF_FFFF_FF80、FF→FFFF_FFFF_FFFF_FFFF
    assert_eq!(cpu.xmm[2], 0x0000_0000_0000_007F_FFFF_FFFF_FFFF_FF80u128);
    assert_eq!(cpu.ymm_hi[2], 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FF80u128);
}
