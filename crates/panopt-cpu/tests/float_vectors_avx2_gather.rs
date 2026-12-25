//! 0.67.0：AVX2 256 位 gather 期望值表（PANOPT-FVECT12）契约 + 全量消费。
//!
//! 表由 `differential/float_vectors_avx2_gather.py` 生成：独立 Python 逐 lane 语义模型，
//! 再由 `--host-probe` 在真 CPU 上以精确 VEX+VSIB 编码字节逐行核对 256 位结果与 EFLAGS
//! （384/384 通过，见 ADR 0067）。族清单：
//! - 0F38 90 W=0/1 VPGATHERDD/QD/DQ/QQ，scale=4/8，L=0/1
//! - 0F38 92 W=0/1 VGATHERDPS/QPS/DPD/QDPD，scale=4/8，L=0/1
//! - 索引 lane 恒 32 位零扩展；mask 位为各数据 lane 最高位；gather 后 mask 向量清零
//! - op=0x91 / 0x93 在宿主真机 #UD → 解释器显式 Fault + `unsupported_opcodes` 留痕
//!
//! 行格式：`op|dst|idx|mask|mem|expect|expect_mask|flags`（flags 恒为 `-`）。

use std::path::Path;

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use panopt_cpu::x86::Step;
use panopt_cpu::{Cpu, GuestMemory};

const TABLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../differential/float_vectors_avx2_gather.json"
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
            field("dst"),
            field("idx"),
            field("mask"),
            field("mem"),
            field("expect"),
            field("expect_mask"),
            field("flags"),
        ));
        rest = &rest[end..];
    }
    out
}

fn canonical(rows: &[Row]) -> String {
    let mut s = String::new();
    for (op, dst, idx, mask, mem, expect, expect_mask, flags) in rows {
        s.push_str(&format!(
            "{op}|{dst}|{idx}|{mask}|{mem}|{expect}|{expect_mask}|{flags}\n"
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

#[allow(clippy::too_many_arguments)]
fn vex3(
    map: u8,
    pp: u8,
    l: u8,
    w: u8,
    vvvv: u8,
    r: u8,
    x: u8,
    b: u8,
    op: u8,
    modrm: u8,
    sib: u8,
) -> Vec<u8> {
    let b1 = ((r ^ 1) << 7) | ((x ^ 1) << 6) | ((b ^ 1) << 5) | map;
    let b2 = (w << 7) | ((vvvv ^ 0xf) << 3) | (l << 2) | pp;
    let mut v = vec![0xC4, b1, b2, op, modrm, sib];
    if (modrm >> 6) == 1 {
        v.push(0);
    } else if (modrm >> 6) == 2 {
        v.extend_from_slice(&0i32.to_le_bytes());
    }
    v.push(0xF4);
    v
}

fn variant_info(name: &str) -> (u8, u8, u8) {
    match name {
        "vpgatherdd" => (0x90, 0, 4),
        "vpgatherqd" => (0x90, 0, 8),
        "vpgatherdq" => (0x90, 1, 4),
        "vpgatherqq" => (0x90, 1, 8),
        "vgatherdps" => (0x92, 0, 4),
        "vgatherqps" => (0x92, 0, 8),
        "vgatherdpd" => (0x92, 1, 4),
        "vgatherqpd" => (0x92, 1, 8),
        _ => panic!("未知 op: {name}"),
    }
}

fn code_for(op: &str) -> Vec<u8> {
    let (name, l_s) = op.rsplit_once("_l").expect("op 形如 vpgatherdd_l1");
    let l: u8 = l_s.parse().expect("L 为 0 或 1");
    let (code, w, scale) = variant_info(name);
    let sib = ((if scale == 4 { 2u8 } else { 3u8 }) << 6) | (2 << 3) | 6;
    vex3(2, 1, l, w, 3, 0, 0, 0, code, 0x04, sib)
}

/// 表中 `mem` 为 64 字节内存源的小端整数 hex；写入内存需先解析为大端字节再反转。
fn mem_bytes_from_hex(hex: &str) -> Vec<u8> {
    let mut v = Vec::from_hex(hex);
    v.reverse();
    v
}

fn exec_row(r: &Row) -> (Cpu, GuestMemory, Step) {
    let code = code_for(&r.0);
    let mem_bytes = mem_bytes_from_hex(&r.4);
    run_with(&code, |c, m| {
        c.regs[panopt_cpu::x86::RSI] = DATA;
        c.xmm[0] = split256(&r.1).0;
        c.ymm_hi[0] = split256(&r.1).1;
        c.xmm[2] = split256(&r.2).0;
        c.ymm_hi[2] = split256(&r.2).1;
        c.xmm[3] = split256(&r.3).0;
        c.ymm_hi[3] = split256(&r.3).1;
        m.write_init(DATA, &mem_bytes).unwrap();
    })
}

trait HexBytes {
    fn from_hex(s: &str) -> Self;
}
impl HexBytes for Vec<u8> {
    fn from_hex(s: &str) -> Self {
        assert_eq!(s.len() % 2, 0);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex 位模式"))
            .collect()
    }
}

#[test]
fn float_vectors_avx2_gather_schema_and_digest() {
    let text =
        std::fs::read_to_string(Path::new(TABLE)).expect("float_vectors_avx2_gather.json 必须在册");
    assert_eq!(json_str(&text, "schema").as_deref(), Some("PANOPT-FVECT12"));
    assert_eq!(json_str(&text, "version").as_deref(), Some("0.67.0"));
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 384);
    let digest = format!("0x{:016x}", fnv1a(canonical(&rows).as_bytes()));
    assert_eq!(json_str(&text, "digest").as_deref(), Some(digest.as_str()));
    assert!(rows.iter().all(|r| {
        r.1.len() == 64
            && r.2.len() == 64
            && r.3.len() == 64
            && r.5.len() == 64
            && r.6.len() == 64
            && r.4.len() == 128
            && r.7 == "-"
    }));
    // 手工锚点：全 lane 禁用时 dst 保持原值、mask 清零。
    let off = rows
        .iter()
        .find(|r| r.0 == "vpgatherdd_l1" && r.3 == "0".repeat(64))
        .expect("VPGATHERDD 全禁用锚点行必须在册");
    assert_eq!(off.5, off.1);
    assert_eq!(off.6, "0".repeat(64));
}

#[test]
fn avx2_gather_matches_fvect12_table() {
    let text =
        std::fs::read_to_string(Path::new(TABLE)).expect("float_vectors_avx2_gather.json 必须在册");
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 384);
    for (i, r) in rows.iter().enumerate() {
        let (cpu, _, step) = exec_row(r);
        assert_eq!(step, Step::Halt, "行 {i} ({}) 需正常停机: {step:?}", r.0);
        assert_eq!(
            format!("{:032x}{:032x}", cpu.ymm_hi[0], cpu.xmm[0]),
            r.5,
            "行 {i} ({}) 256 位结果不符",
            r.0
        );
        assert_eq!(
            format!("{:032x}{:032x}", cpu.ymm_hi[3], cpu.xmm[3]),
            r.6,
            "行 {i} ({}) mask 向量结果不符",
            r.0
        );
        assert_eq!(
            format!("{:032x}{:032x}", cpu.ymm_hi[2], cpu.xmm[2]),
            r.2,
            "行 {i} ({}) 索引向量不应被修改",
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
fn avx2_gather_illegal_forms_fault_and_record() {
    let bad: &[(&str, Vec<u8>)] = &[
        (
            "vpgatherqd op=0x91",
            vex3(2, 1, 1, 0, 3, 0, 0, 0, 0x91, 0x04, 0xD6),
        ),
        (
            "vpgatherqq op=0x91",
            vex3(2, 1, 1, 1, 3, 0, 0, 0, 0x91, 0x04, 0xD6),
        ),
        (
            "vgatherqps op=0x93",
            vex3(2, 1, 0, 0, 3, 0, 0, 0, 0x93, 0x04, 0xD6),
        ),
        (
            "vgatherqpd op=0x93",
            vex3(2, 1, 1, 1, 3, 0, 0, 0, 0x93, 0x04, 0xD6),
        ),
        ("pp=none", vex3(2, 0, 1, 0, 3, 0, 0, 0, 0x90, 0x04, 0x96)),
        ("pp=F3", vex3(2, 2, 1, 0, 3, 0, 0, 0, 0x92, 0x04, 0x96)),
        (
            "非 VSIB (mod=3)",
            vex3(2, 1, 1, 0, 3, 0, 0, 0, 0x90, 0xCC, 0),
        ),
        (
            "非 VSIB (rm!=4)",
            vex3(2, 1, 1, 0, 3, 0, 0, 0, 0x90, 0x06, 0),
        ),
        ("scale=1", vex3(2, 1, 1, 0, 3, 0, 0, 0, 0x90, 0x04, 0x06)),
        ("scale=2", vex3(2, 1, 1, 0, 3, 0, 0, 0, 0x90, 0x04, 0x46)),
    ];
    for (name, code) in bad {
        let (cpu, _, step) = run_with(code, |c, _| {
            c.regs[panopt_cpu::x86::RSI] = DATA;
            c.xmm[2] = 0;
            c.xmm[3] = u128::MAX;
        });
        assert!(matches!(step, Step::Fault(_)), "{name} 必须 Fault");
        assert!(!cpu.unsupported_opcodes.is_empty(), "{name} 必须留痕");
    }
}

#[test]
fn avx2_gather_memory_boundary_disp_and_mask_alias() {
    // 启用 lane 的索引越界 → 内存读取 Fault。
    let code = vex3(2, 1, 1, 0, 3, 0, 0, 0, 0x90, 0x04, 0x96);
    let (_, _, step) = run_with(&code, |c, _| {
        c.regs[panopt_cpu::x86::RSI] = DATA;
        c.xmm[2] = 0x400;
        c.xmm[3] = 0x8000_0000u128;
    });
    assert!(
        matches!(step, Step::Fault(_)),
        "启用 lane 越界索引必须 Fault"
    );

    // 禁用 lane 的越界索引不触发故障，dst 保持原值而 mask 清零。
    let (cpu, _, step) = run_with(&code, |c, _| {
        c.regs[panopt_cpu::x86::RSI] = DATA;
        c.xmm[0] = DIRTY;
        c.ymm_hi[0] = DIRTY;
        c.xmm[2] = u128::MAX;
        c.ymm_hi[2] = u128::MAX;
        c.xmm[3] = 0;
        c.ymm_hi[3] = 0;
    });
    assert_eq!(step, Step::Halt);
    assert_eq!(cpu.xmm[0], DIRTY);
    assert_eq!(cpu.ymm_hi[0], DIRTY);
    assert_eq!(cpu.xmm[3], 0);

    // disp8 偏移 + W=1 scale=4：第 0 个 64 位 lane 取 [rsi+16+4*1]。
    let mut code_disp = vex3(2, 1, 0, 1, 3, 0, 0, 0, 0x90, 0x44, 0x96);
    code_disp[6] = 16; // disp8 = 16
    let (cpu, _, step) = run_with(&code_disp, |c, m| {
        c.regs[panopt_cpu::x86::RSI] = DATA;
        c.xmm[0] = 0;
        c.ymm_hi[0] = DIRTY;
        c.xmm[2] = 1;
        c.xmm[3] = 1u128 << 63;
        // 地址 = rsi + disp8(16) + scale(4)*idx(1) = DATA + 20
        m.write_init(DATA + 20, &0x1122_3344_5566_7788u64.to_le_bytes())
            .unwrap();
    });
    assert_eq!(step, Step::Halt);
    assert_eq!(cpu.xmm[0], 0x1122_3344_5566_7788);
    assert_eq!(cpu.ymm_hi[0], 0);

    // dst 与 mask 同寄存器（reg=3, vvvv=3）：真机标定 mask 清零覆盖 dst。
    let code_alias = vex3(2, 1, 1, 0, 3, 0, 0, 0, 0x90, 0x2C, 0x96);
    let (cpu, _, step) = run_with(&code_alias, |c, m| {
        c.regs[panopt_cpu::x86::RSI] = DATA;
        c.xmm[2] = 0;
        c.xmm[3] = 0x8000_0000u128;
        m.write_init(DATA, &0xCAFE_BABEu32.to_le_bytes()).unwrap();
    });
    assert_eq!(step, Step::Halt);
    assert_eq!(cpu.xmm[3], 0);
    assert_eq!(cpu.ymm_hi[3], 0);
}
