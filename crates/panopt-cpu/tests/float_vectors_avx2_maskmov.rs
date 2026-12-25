//! 0.68.0：AVX2 256 位掩码加载/存储期望值表（PANOPT-FVECT13）契约 + 全量消费。
//!
//! 表由 `differential/float_vectors_avx2_maskmov.py` 生成：独立 Python 逐 lane 语义模型，
//! 再由 `--host-probe` 在真 CPU 上以精确 VEX3 编码字节逐行核对 256 位结果、64 字节内存
//! 与 EFLAGS（288/288 通过，见 ADR 0068）。族清单：
//! - 0F38 8C W=0/1 VPMASKMOVD/Q load，L=0/1
//! - 0F38 2C/2D W=0 VMASKMOVPS/PD load，L=0/1
//! - 0F38 2E/2F W=0 VMASKMOVPS/PD store，L=0/1
//! - 32 位 lane 掩码位 bit31、64 位 lane 掩码位 bit63；load 禁用 lane 清零目的，
//!   store 禁用 lane 保留内存；禁用 lane 不访存；源/掩码向量不修改；不写 EFLAGS
//! - 浮点形态 W=1 与 pp≠1 在宿主真机 #UD → 解释器显式 Fault + `unsupported_opcodes` 留痕
//!
//! 行格式：`op|kind|reg|mask|mem|expect|expect_mem|flags`（flags 恒为 `-`）。

use std::path::Path;

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use panopt_cpu::x86::Step;
use panopt_cpu::{Cpu, GuestMemory};

const TABLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../differential/float_vectors_avx2_maskmov.json"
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
            field("kind"),
            field("reg"),
            field("mask"),
            field("mem"),
            field("expect"),
            field("expect_mem"),
            field("flags"),
        ));
        rest = &rest[end..];
    }
    out
}

fn canonical(rows: &[Row]) -> String {
    let mut s = String::new();
    for (op, kind, reg, mask, mem, expect, expect_mem, flags) in rows {
        s.push_str(&format!(
            "{op}|{kind}|{reg}|{mask}|{mem}|{expect}|{expect_mem}|{flags}\n"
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

fn variant_info(name: &str) -> (u8, u8, u8) {
    // (opcode, W, L)
    match name {
        "vpmaskmovd_w0_l0" => (0x8C, 0, 0),
        "vpmaskmovd_w0_l1" => (0x8C, 0, 1),
        "vpmaskmovd_w1_l0" => (0x8C, 1, 0),
        "vpmaskmovd_w1_l1" => (0x8C, 1, 1),
        "vmaskmovps_load_l0" => (0x2C, 0, 0),
        "vmaskmovps_load_l1" => (0x2C, 0, 1),
        "vmaskmovpd_load_l0" => (0x2D, 0, 0),
        "vmaskmovpd_load_l1" => (0x2D, 0, 1),
        "vmaskmovps_store_l0" => (0x2E, 0, 0),
        "vmaskmovps_store_l1" => (0x2E, 0, 1),
        "vmaskmovpd_store_l0" => (0x2F, 0, 0),
        "vmaskmovpd_store_l1" => (0x2F, 0, 1),
        _ => panic!("未知 op: {name}"),
    }
}

fn code_for(op: &str) -> Vec<u8> {
    let (code, w, l) = variant_info(op);
    vex3(l, w, 1, 1, code, 0x06, None)
}

fn hex_bytes(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex 位模式"))
        .collect()
}

/// 表中 `mem` / `expect_mem` 为 64 字节内存源的小端整数 hex；写入内存需先解析再反转。
fn mem_bytes_from_hex(hex: &str) -> Vec<u8> {
    let mut v = hex_bytes(hex);
    v.reverse();
    v
}

fn exec_row(r: &Row) -> (Cpu, GuestMemory, Step) {
    let code = code_for(&r.0);
    let mem_bytes = mem_bytes_from_hex(&r.4);
    run_with(&code, |c, m| {
        c.regs[panopt_cpu::x86::RSI] = DATA;
        let (lo, hi) = split256(&r.2);
        c.xmm[0] = lo;
        c.ymm_hi[0] = hi;
        c.xmm[1] = split256(&r.3).0;
        c.ymm_hi[1] = split256(&r.3).1;
        m.write_init(DATA, &mem_bytes).unwrap();
    })
}

#[test]
fn float_vectors_avx2_maskmov_schema_and_digest() {
    let text = std::fs::read_to_string(Path::new(TABLE))
        .expect("float_vectors_avx2_maskmov.json 必须在册");
    assert_eq!(json_str(&text, "schema").as_deref(), Some("PANOPT-FVECT13"));
    assert_eq!(json_str(&text, "version").as_deref(), Some("0.68.0"));
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 288);
    let digest = format!("0x{:016x}", fnv1a(canonical(&rows).as_bytes()));
    assert_eq!(json_str(&text, "digest").as_deref(), Some(digest.as_str()));
    assert!(rows.iter().all(|r| {
        r.2.len() == 64
            && r.3.len() == 64
            && r.5.len() == 64
            && r.4.len() == 128
            && r.6.len() == 128
            && (r.1 == "load" || r.1 == "store")
            && r.7 == "-"
    }));
    // 手工锚点：掩码全 0 的 load 清零目的，store 保留内存原值（与 gather 不同）。
    let off_load = rows
        .iter()
        .find(|r| r.0 == "vpmaskmovd_w0_l1" && r.3 == "0".repeat(64))
        .expect("VPMASKMOVD 全禁用锚点行必须在册");
    assert_eq!(off_load.5, "0".repeat(64));
    assert_eq!(off_load.6, off_load.4);
    let off_store = rows
        .iter()
        .find(|r| r.0 == "vmaskmovps_store_l1" && r.3 == "0".repeat(64))
        .expect("VMASKMOVPS store 全禁用锚点行必须在册");
    assert_eq!(off_store.5, off_store.2);
    assert_eq!(off_store.6, off_store.4);
}

#[test]
fn avx2_maskmov_matches_fvect13_table() {
    let text = std::fs::read_to_string(Path::new(TABLE))
        .expect("float_vectors_avx2_maskmov.json 必须在册");
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 288);
    for (i, r) in rows.iter().enumerate() {
        let (cpu, mem, step) = exec_row(r);
        assert_eq!(step, Step::Halt, "行 {i} ({}) 需正常停机: {step:?}", r.0);
        assert_eq!(
            format!("{:032x}{:032x}", cpu.ymm_hi[0], cpu.xmm[0]),
            r.5,
            "行 {i} ({}) 256 位寄存器结果不符",
            r.0
        );
        let mut got_mem = [0u8; 64];
        mem.read(DATA, &mut got_mem).unwrap();
        let expected_mem = mem_bytes_from_hex(&r.6);
        assert_eq!(
            got_mem.to_vec(),
            expected_mem,
            "行 {i} ({}) 内存结果不符",
            r.0
        );
        assert_eq!(
            format!("{:032x}{:032x}", cpu.ymm_hi[1], cpu.xmm[1]),
            r.3,
            "行 {i} ({}) 掩码向量不应被修改",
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
fn avx2_maskmov_illegal_forms_fault_and_record() {
    let bad: &[(&str, Vec<u8>)] = &[
        ("vmaskmovps load W=1", vex3(1, 1, 1, 1, 0x2C, 0x06, None)),
        ("vmaskmovpd load W=1", vex3(1, 1, 1, 1, 0x2D, 0x06, None)),
        ("vmaskmovps store W=1", vex3(1, 1, 1, 1, 0x2E, 0x06, None)),
        ("vmaskmovpd store W=1", vex3(1, 1, 1, 1, 0x2F, 0x06, None)),
        ("pp=none", vex3(1, 0, 1, 0, 0x8C, 0x06, None)),
        ("pp=F3", vex3(1, 0, 1, 2, 0x2E, 0x06, None)),
        ("寄存器形式 mod=3", vex3(1, 0, 1, 1, 0x8C, 0xC6, None)),
    ];
    for (name, code) in bad {
        let (cpu, _, step) = run_with(code, |c, _| {
            c.regs[panopt_cpu::x86::RSI] = DATA;
            c.xmm[1] = u128::MAX;
        });
        assert!(matches!(step, Step::Fault(_)), "{name} 必须 Fault");
        assert!(!cpu.unsupported_opcodes.is_empty(), "{name} 必须留痕");
    }
}

#[test]
fn avx2_maskmov_boundary_disp_and_mask_alias() {
    // 启用 lane 越界 → 内存读写 Fault；禁用 lane 不访存（即使地址越界）。
    let code = vex3(1, 0, 1, 1, 0x8C, 0x06, None);
    let (_, _, step) = run_with(&code, |c, _| {
        c.regs[panopt_cpu::x86::RSI] = DATA + 0x1000;
        c.xmm[1] = 0x8000_0000u128;
    });
    assert!(matches!(step, Step::Fault(_)), "启用 lane 越界应 Fault");

    let (cpu, _, step) = run_with(&code, |c, _| {
        c.regs[panopt_cpu::x86::RSI] = DATA + 0x1000;
        c.xmm[0] = DIRTY;
        c.ymm_hi[0] = DIRTY;
        c.xmm[1] = 0;
    });
    assert_eq!(step, Step::Halt);
    assert_eq!(cpu.xmm[0], 0, "禁用 lane 清零目的");
    assert_eq!(cpu.ymm_hi[0], 0, "L=1 高半禁用 lane 清零目的");

    // disp8 偏移 + 64 位 lane：第 1 个启用 lane 读 [rsi+16+8]。
    let code_disp = vex3(1, 1, 1, 1, 0x8C, 0x46, Some(16));
    let (cpu, _, step) = run_with(&code_disp, |c, m| {
        c.regs[panopt_cpu::x86::RSI] = DATA;
        c.xmm[0] = DIRTY;
        c.ymm_hi[0] = DIRTY;
        c.xmm[1] = 0;
        c.ymm_hi[1] = 1u128 << 127; // 256 位下第 3 个 64 位 lane（高半第 1 个）启用
                                    // 地址 = rsi + disp8(16) + 8*3 = DATA + 40
        m.write_init(DATA + 40, &0x1122_3344_5566_7788u64.to_le_bytes())
            .unwrap();
    });
    assert_eq!(step, Step::Halt);
    assert_eq!(cpu.xmm[0], 0);
    assert_eq!(cpu.ymm_hi[0], 0x1122_3344_5566_7788u128 << 64);

    // store 时 dst 与 mask 同寄存器（reg=1, vvvv=1）：源值即掩码，store 不修改寄存器。
    let code_alias = vex3(1, 0, 1, 1, 0x2E, 0x0E, None);
    let (cpu, mem, step) = run_with(&code_alias, |c, m| {
        c.regs[panopt_cpu::x86::RSI] = DATA;
        c.xmm[1] = 0x8000_0000u128;
        m.write_init(DATA, &[0xAA; 64]).unwrap();
    });
    assert_eq!(step, Step::Halt);
    assert_eq!(cpu.xmm[1], 0x8000_0000u128);
    let mut got = [0u8; 64];
    mem.read(DATA, &mut got).unwrap();
    assert_eq!(got[0..4], [0, 0, 0, 0x80]);
    assert_eq!(got[4..], [0xAA; 60]);
}
