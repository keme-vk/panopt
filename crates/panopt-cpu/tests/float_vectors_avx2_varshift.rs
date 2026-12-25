//! 0.66.0：AVX2 256 位变量移位期望值表（PANOPT-FVECT11）契约 + 全量消费。
//!
//! 表由 `differential/float_vectors_avx2_varshift.py` 生成：独立 Python 逐 lane 语义模型，
//! 再由 `--host-probe` 在真 CPU 上以精确 VEX 编码字节逐行核对 256 位结果与 EFLAGS
//! （480/480 通过，见 ADR 0066）。族清单：
//! - 0F38 47 W=0/1 VPSLLVD/Q（vvvv=data、rm=count，L=0/1）
//! - 0F38 45 W=0/1 VPSRLVD/Q（vvvv=data、rm=count，L=0/1）
//! - 0F38 46 W=0 VPSRAVD（vvvv=data、rm=count，L=0/1；W=1 非法）
//! - 左移/逻辑右移 count >= lane bits 结果为 0；算术右移等效 count = min(count, bits-1)
//!
//! 行格式：`op|a|b|imm|expect|flags`（a=vvvv=data、b=rm=count；imm/flags 恒为 `-`）。

use std::path::Path;

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use panopt_cpu::x86::Step;
use panopt_cpu::{Cpu, GuestMemory};

const TABLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../differential/float_vectors_avx2_varshift.json"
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

fn load_rows(text: &str) -> Vec<(String, String, String, String, String, String)> {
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
            field("imm"),
            field("expect"),
            field("flags"),
        ));
        rest = &rest[end..];
    }
    out
}

fn canonical(rows: &[(String, String, String, String, String, String)]) -> String {
    let mut s = String::new();
    for (op, a, b, imm, e, fl) in rows {
        s.push_str(&format!("{op}|{a}|{b}|{imm}|{e}|{fl}\n"));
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
) -> Vec<u8> {
    let b1 = ((r ^ 1) << 7) | ((x ^ 1) << 6) | ((b ^ 1) << 5) | map;
    let b2 = (w << 7) | ((vvvv ^ 0xf) << 3) | (l << 2) | pp;
    vec![0xC4, b1, b2, op, modrm, 0xF4]
}

fn code_for(op: &str) -> Vec<u8> {
    let (name, l_s) = op.rsplit_once("_l").expect("op 形如 vpsllvd_l1");
    let l: u8 = l_s.parse().expect("L 为 0 或 1");
    let (code, w) = match name {
        "vpsllvd" => (0x47u8, 0u8),
        "vpsllvq" => (0x47u8, 1u8),
        "vpsrlvd" => (0x45u8, 0u8),
        "vpsrlvq" => (0x45u8, 1u8),
        "vpsravd" => (0x46u8, 0u8),
        _ => panic!("未知 op: {op}"),
    };
    vex3(2, 1, l, w, 1, 0, 0, 0, code, 0xC2)
}

fn exec_row(op: &str, a: (u128, u128), b: (u128, u128)) -> (Cpu, GuestMemory, Step) {
    let code = code_for(op);
    run_with(&code, |c, _| {
        c.xmm[0] = DIRTY;
        c.ymm_hi[0] = DIRTY;
        c.xmm[1] = a.0;
        c.ymm_hi[1] = a.1;
        c.xmm[2] = b.0;
        c.ymm_hi[2] = b.1;
    })
}

#[test]
fn float_vectors_avx2_varshift_schema_and_digest() {
    let text = std::fs::read_to_string(Path::new(TABLE))
        .expect("float_vectors_avx2_varshift.json 必须在册");
    assert_eq!(json_str(&text, "schema").as_deref(), Some("PANOPT-FVECT11"));
    assert_eq!(json_str(&text, "version").as_deref(), Some("0.66.0"));
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 480);
    let digest = format!("0x{:016x}", fnv1a(canonical(&rows).as_bytes()));
    assert_eq!(json_str(&text, "digest").as_deref(), Some(digest.as_str()));
    assert!(rows.iter().all(|r| {
        r.1.len() == 64 && r.2.len() == 64 && r.4.len() == 64 && r.3 == "-" && r.5 == "-"
    }));
    // 手工锚点 1：count 全 0 时 VPSRAVD 恒等。
    let id = rows
        .iter()
        .find(|r| r.0 == "vpsravd_l1" && r.2 == "0".repeat(64))
        .expect("VPSRAVD count=0 锚点行必须在册");
    assert_eq!(id.4, id.1);
    // 手工锚点 2：VPSLLVD count >= lane bits 时结果全 0。
    let zero = rows
        .iter()
        .find(|r| r.0 == "vpsllvd_l1" && r.1 == "f".repeat(64) && r.2 == "f".repeat(64))
        .expect("VPSLLVD 饱和锚点行必须在册");
    assert_eq!(zero.4, "0".repeat(64));
}

#[test]
fn avx2_varshift_matches_fvect11_table() {
    let text = std::fs::read_to_string(Path::new(TABLE))
        .expect("float_vectors_avx2_varshift.json 必须在册");
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 480);
    for (i, r) in rows.iter().enumerate() {
        let (cpu, _, step) = exec_row(&r.0, split256(&r.1), split256(&r.2));
        assert_eq!(step, Step::Halt, "行 {i} ({}) 需正常停机: {step:?}", r.0);
        assert_eq!(
            format!("{:032x}{:032x}", cpu.ymm_hi[0], cpu.xmm[0]),
            r.4,
            "行 {i} ({}) 256 位结果不符",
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
fn avx2_varshift_illegal_forms_fault_and_record() {
    let bad: &[(&str, Vec<u8>)] = &[
        ("vpsravd W=1 L=1", vex3(2, 1, 1, 1, 1, 0, 0, 0, 0x46, 0xC2)),
        ("vpsravd W=1 L=0", vex3(2, 1, 0, 1, 1, 0, 0, 0, 0x46, 0xC2)),
        ("vpsllvd pp=none", vex3(2, 0, 1, 0, 1, 0, 0, 0, 0x47, 0xC2)),
        ("vpsllvq pp=66+66", vex3(2, 2, 1, 1, 1, 0, 0, 0, 0x47, 0xC2)),
        ("vpsrlvd pp=F2", vex3(2, 3, 1, 0, 1, 0, 0, 0, 0x45, 0xC2)),
        ("vpsrlvq pp=none", vex3(2, 0, 1, 1, 1, 0, 0, 0, 0x45, 0xC2)),
        ("vpsravd pp=F3", vex3(2, 3, 0, 0, 1, 0, 0, 0, 0x46, 0xC2)),
    ];
    for (name, code) in bad {
        let (cpu, _, step) = run_with(code, |c, _| {
            c.xmm[1] = 0x1111;
            c.xmm[2] = 0x2222;
        });
        assert!(matches!(step, Step::Fault(_)), "{name} 必须 Fault");
        assert!(!cpu.unsupported_opcodes.is_empty(), "{name} 必须留痕");
    }
}

#[test]
fn avx2_varshift_memory_boundary_and_l0_zero_high() {
    // 内存源 count=L=1 从 [rax] 读 32 字节；跨页必须 Fault。
    let code = vex3(2, 1, 1, 0, 1, 0, 0, 0, 0x47, 0x00);
    let (_, _, step) = run_with(&code, |c, _| {
        c.regs[panopt_cpu::x86::RAX] = 0x2FF8;
        c.xmm[1] = 0x1234;
    });
    assert!(matches!(step, Step::Fault(_)), "跨页 count 源必须 Fault");

    // L=0 正常内存源：低 128 按 16 字节 count 移，YMM 高半清零。
    let code_l0 = vex3(2, 1, 0, 0, 1, 0, 0, 0, 0x47, 0x00);
    let (cpu, _, step) = run_with(&code_l0, |c, m| {
        c.regs[panopt_cpu::x86::RAX] = DATA;
        c.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0000_0001;
        c.ymm_hi[1] = DIRTY;
        let counts = 3u32.to_le_bytes();
        m.write_init(DATA, &counts.repeat(4)).unwrap();
    });
    assert_eq!(step, Step::Halt);
    assert_eq!(cpu.xmm[0], 8);
    assert_eq!(cpu.ymm_hi[0], 0);
}
