//! 0.76.0：AVX-512 opmask 加/交错/移位指令族期望值表（PANOPT-FVECT21）
//! 契约 + 全量消费，以及宽度截断 / k0 可读写 / EFLAGS 保持 / 非法形态锚点（见 ADR 0076）。
//!
//! 表由 `differential/float_vectors_avx512_opmask_arith.py` 生成：独立 Python 精确位运算
//! 语义模型，再由 `--host-probe` 在真 CPU 上以精确 VEX 编码字节逐行核对 k0..k7、
//! EFLAGS 与 64 字节守卫页相邻数据区（576/576 通过）。
//! 行格式：`op|width|k1|k2|k3|imm|kvals|expect|flags`（kvals 为 k0..k7 初值，flags 恒 00）。

use std::path::Path;

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use panopt_cpu::x86::Step;
use panopt_cpu::{Cpu, GuestMemory};

const TABLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../differential/float_vectors_avx512_opmask_arith.json"
);

const DATA: u64 = 0x2000;
/// 预置全部 ALU 状态位（OF/SF/PF/AF/ZF/CF），核对全族保持。
const INIT_FLAGS: u64 = 0x202 | 0x8d5;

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
            field("width"),
            field("k1"),
            field("k2"),
            field("k3"),
            field("imm"),
            field("kvals"),
            field("expect"),
            field("flags"),
        ));
        rest = &rest[end..];
    }
    out
}

fn canonical(rows: &[Row]) -> String {
    let mut s = String::new();
    for (op, width, k1, k2, k3, imm, kvals, expect, flags) in rows {
        s.push_str(&format!(
            "{op}|{width}|{k1}|{k2}|{k3}|{imm}|{kvals}|{expect}|{flags}\n"
        ));
    }
    s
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

fn opcode(op: &str) -> u8 {
    match op {
        "KADD" => 0x4a,
        "KUNPCK" => 0x4b,
        "KSHIFTL" => 0x32,
        "KSHIFTR" => 0x30,
        _ => panic!("未知 op: {op}"),
    }
}

/// 精确 VEX 编码（与 FVECT21 生成器一致）：
/// KADD W `c5 (0x84|f)`、D `c4 e1 (0x85|f)`、Q `c4 e1 (0x84|f)`；
/// KUNPCK BW `c5 (0x8d|f)`、WD `c5 (0x8c|f)`、DQ `c4 e1 (0x84|f)`；
/// KSHIFT W/D/Q `c4 e3 (W?f9:79) (0x30|0x31|0x32|0x33) /r ib`。
fn vex_ka(op: &str, width: &str, vvvv: u8, rm: u8, dst: u8, imm: u8) -> Vec<u8> {
    let f = ((!vvvv) & 0xf) << 3;
    let mut v = match op {
        "KADD" => match width {
            "W" => vec![0xc5, 0x84 | f],
            "D" => vec![0xc4, 0xe1, 0x85 | f],
            "Q" => vec![0xc4, 0xe1, 0x84 | f],
            _ => panic!("未知 width: {width}"),
        },
        "KUNPCK" => match width {
            "BW" => vec![0xc5, 0x85 | f],
            "WD" => vec![0xc5, 0x84 | f],
            "DQ" => vec![0xc4, 0xe1, 0x84 | f],
            _ => panic!("未知 width: {width}"),
        },
        "KSHIFTL" | "KSHIFTR" => {
            let (opb, wbit) = match (op, width) {
                ("KSHIFTR", "W") => (0x30, 0x80),
                ("KSHIFTR", "D") => (0x31, 0),
                ("KSHIFTR", "Q") => (0x31, 0x80),
                ("KSHIFTL", "W") => (0x32, 0x80),
                ("KSHIFTL", "D") => (0x33, 0),
                ("KSHIFTL", "Q") => (0x33, 0x80),
                _ => panic!("未知 width: {width}"),
            };
            vec![0xc4, 0xe3, wbit | (0xf << 3) | 0x01, opb]
        }
        _ => panic!("未知 op: {op}"),
    };
    if !matches!(op, "KSHIFTL" | "KSHIFTR") {
        v.push(opcode(op));
    }
    v.push(0xc0 | ((dst & 7) << 3) | (rm & 7));
    if matches!(op, "KSHIFTL" | "KSHIFTR") {
        v.push(imm);
    }
    v.push(0xF4);
    v
}

fn load_table() -> (String, Vec<Row>) {
    let text = std::fs::read_to_string(Path::new(TABLE)).expect("FVECT21 JSON 应存在");
    let schema = json_str(&text, "schema").expect("schema");
    let digest = json_str(&text, "digest").expect("digest");
    let rows = load_rows(&text);
    assert_eq!(schema, "PANOPT-FVECT21");
    assert_eq!(
        digest,
        format!("0x{:016x}", fnv1a(canonical(&rows).as_bytes()))
    );
    assert_eq!(rows.len(), 576);
    (digest, rows)
}

#[test]
fn fvect21_schema_digest_and_row_count() {
    let (digest, rows) = load_table();
    assert_eq!(digest, "0xb0c39dab2ae86f32");
    let mut forms = std::collections::BTreeSet::new();
    for (op, width, ..) in &rows {
        forms.insert((op.as_str(), width.as_str()));
    }
    assert_eq!(forms.len(), 12, "12 个形态族");
    for form in [
        ("KADD", "W"),
        ("KADD", "D"),
        ("KADD", "Q"),
        ("KUNPCK", "BW"),
        ("KUNPCK", "WD"),
        ("KUNPCK", "DQ"),
        ("KSHIFTL", "W"),
        ("KSHIFTL", "D"),
        ("KSHIFTL", "Q"),
        ("KSHIFTR", "W"),
        ("KSHIFTR", "D"),
        ("KSHIFTR", "Q"),
    ] {
        assert!(forms.contains(&form), "缺少形态 {form:?}");
    }
    assert_eq!(opcode("KADD"), 0x4a);
    assert_eq!(opcode("KUNPCK"), 0x4b);
    assert_eq!(opcode("KSHIFTR"), 0x30);
    assert_eq!(opcode("KSHIFTL"), 0x32);
}

#[test]
fn fvect21_rows_drive_interpreter() {
    let (_, rows) = load_table();
    for (op, width, k1, k2, k3, imm, kvals, expect, flags) in &rows {
        let k2v = u8::from_str_radix(k2, 16).unwrap();
        let k3v = u8::from_str_radix(k3, 16).unwrap();
        // KSHIFT 的源在 ModRM.rm（=行 k2），KADD/KUNPCK 的第二源在 ModRM.rm（=行 k3）
        let rm = if op.starts_with("KSHIFT") { k2v } else { k3v };
        let code = vex_ka(
            op,
            width,
            k2v,
            rm,
            u8::from_str_radix(k1, 16).unwrap(),
            u8::from_str_radix(imm, 16).unwrap(),
        );
        let init_k: Vec<u64> = kvals
            .split(',')
            .map(|v| u64::from_str_radix(v, 16).unwrap())
            .collect();
        assert_eq!(init_k.len(), 8);
        let dst = u8::from_str_radix(k1, 16).unwrap() as usize;
        let (c, _, step) = run_with(&code, |c, _| {
            c.kregs.copy_from_slice(&init_k);
            c.flags = INIT_FLAGS;
        });
        assert!(
            matches!(step, Step::Halt),
            "{op}/{width} 非正常停机: {step:?}"
        );
        let mut want: [u64; 8] = init_k.try_into().expect("kvals 应 8 项");
        want[dst] = u64::from_str_radix(expect, 16).unwrap();
        assert_eq!(c.kregs, want, "{op}/{width} kregs 不符");
        assert_eq!(u64::from_str_radix(flags, 16).unwrap(), 0);
        assert_eq!(
            c.flags & 0x8d5,
            INIT_FLAGS & 0x8d5,
            "{op}/{width} ALU EFLAGS 应保持"
        );
        assert_eq!(
            c.flags & !0x8d5,
            0x202,
            "{op}/{width} 不应修改其它 EFLAGS 位"
        );
    }
}

#[test]
fn vex_ka_illegal_forms_fault_and_report() {
    // 非法/超子集形态（真机 #UD 或超子集合法但非规范）：L/pp/W 错配、
    // map=0F38、vvvv≥8、vvvv≠1111b、mod≠3、R/X/B 扩展。
    let illegal: Vec<(&str, Vec<u8>)> = vec![
        ("KADD L=0（#UD）", vec![0xc5, 0xe8, 0x4a, 0xcb, 0xF4]),
        ("KUNPCK L=0（#UD）", vec![0xc5, 0xe8, 0x4b, 0xcb, 0xF4]),
        (
            "KADD pp=F2 W=0（#UD）",
            vec![0xc4, 0xe1, 0x8f, 0x4a, 0xcb, 0xF4],
        ),
        (
            "KUNPCK pp=66 W=1（#UD）",
            vec![0xc4, 0xe1, 0xed, 0x4b, 0xcb, 0xF4],
        ),
        (
            "KADD pp=F2（#UD）",
            vec![0xc4, 0xe1, 0x8e, 0x4a, 0xcb, 0xF4],
        ),
        (
            "KADD map=0F38（#UD）",
            vec![0xc4, 0xe2, 0xec, 0x4a, 0xcb, 0xF4],
        ),
        (
            "KADD vvvv≥8（#UD）",
            vec![0xc4, 0xe1, 0x0c, 0x4a, 0xcb, 0xF4],
        ),
        ("KADD mod≠3（#UD）", vec![0xc5, 0xec, 0x4a, 0x0b, 0xF4]),
        (
            "KADD VEX.B 扩展（#UD）",
            vec![0xc4, 0xc1, 0xec, 0x4a, 0xcb, 0xF4],
        ),
        (
            "KSHIFTL L=1（#UD）",
            vec![0xc4, 0xe3, 0xfd, 0x33, 0xca, 0x03, 0xF4],
        ),
        (
            "KSHIFTL pp=0（#UD）",
            vec![0xc4, 0xe3, 0xf8, 0x33, 0xca, 0x03, 0xF4],
        ),
        (
            "KSHIFTL map=0F（#UD）",
            vec![0xc4, 0xe1, 0xf9, 0x33, 0xca, 0x03, 0xF4],
        ),
        (
            "KSHIFTL vvvv≠1111b（#UD）",
            vec![0xc4, 0xe3, 0x71, 0x33, 0xca, 0x03, 0xF4],
        ),
        (
            "KSHIFT mod≠3（#UD）",
            vec![0xc4, 0xe3, 0xf9, 0x31, 0x0a, 0x03, 0xF4],
        ),
        (
            "KSHIFTR pp=0 W=0（#UD）",
            vec![0xc4, 0xe3, 0x78, 0x30, 0xca, 0x03, 0xF4],
        ),
        (
            "KSHIFTR VEX.R 扩展（#UD）",
            vec![0xc4, 0x63, 0xf9, 0x31, 0xca, 0x03, 0xF4],
        ),
    ];
    for (name, code) in illegal {
        let (c, _, step) = run_with(&code, |c, _| {
            c.kregs = [
                0x1111, 0x2222, 0x3333, 0x4444, 0x5555, 0x6666, 0x7777, 0x8888,
            ];
        });
        assert!(
            matches!(step, Step::Fault(_)),
            "{name} 应 Fault，实得 {step:?}"
        );
        assert!(
            !c.unsupported_opcodes.is_empty(),
            "{name} 应留痕 unsupported_opcodes"
        );
    }
}

#[test]
fn vex_ka_width_boundaries_and_k0_writable() {
    // KADDW k0,k2,k3：k0 作为普通目的可写，16 位截断并零扩展。
    let (c, _, step) = run_with(&vex_ka("KADD", "W", 2, 3, 0, 0), |c, _| {
        c.kregs = [0, 0, 0x0001_8002, 0x0000_8003, 0, 0, 0, 0];
    });
    assert!(matches!(step, Step::Halt));
    assert_eq!(c.kregs[0], 0x0005, "KADDW 16 位截断，k0 可写");

    // KADDD：32 位加法无进位（不写 CF）
    let (c, _, step) = run_with(&vex_ka("KADD", "D", 2, 3, 1, 0), |c, _| {
        c.kregs = [
            0,
            0,
            0xffff_ffff_ffff_ffff,
            0x0000_0000_0000_0001,
            0,
            0,
            0,
            0,
        ];
        c.flags = INIT_FLAGS;
    });
    assert!(matches!(step, Step::Halt));
    assert_eq!(c.kregs[1], 0, "KADDD 32 位回绕");
    assert_eq!(c.flags & 0x8d5, INIT_FLAGS & 0x8d5, "KADD 不改 EFLAGS");

    // KUNPCKWD k1,k2,k3：k2 低 16 位在高半、k3 低 16 位在低半
    let (c, _, step) = run_with(&vex_ka("KUNPCK", "WD", 2, 3, 1, 0), |c, _| {
        c.kregs = [0, 0, 0xdead_0004, 0xbeef_0008, 0, 0, 0, 0];
    });
    assert!(matches!(step, Step::Halt));
    assert_eq!(c.kregs[1], 0x0004_0008, "KUNPCKWD 交错顺序 k2 高 / k3 低");

    // KUNPCKDQ：32 位交错成 64 位
    let (c, _, step) = run_with(&vex_ka("KUNPCK", "DQ", 2, 3, 1, 0), |c, _| {
        c.kregs = [
            0,
            0,
            0x0001_0002_0003_0004,
            0x0005_0006_0007_0008,
            0,
            0,
            0,
            0,
        ];
    });
    assert!(matches!(step, Step::Halt));
    assert_eq!(c.kregs[1], 0x0003_0004_0007_0008, "KUNPCKDQ 32 位交错");

    // KSHIFTLD imm=32 ≥ 32 → 归零；KSHIFTRQ imm=3 → 64 位逻辑右移
    let (c, _, step) = run_with(&vex_ka("KSHIFTL", "D", 0, 2, 1, 32), |c, _| {
        c.kregs = [0, 0, 0xffff_ffff_ffff_ffff, 0, 0, 0, 0, 0];
    });
    assert!(matches!(step, Step::Halt));
    assert_eq!(c.kregs[1], 0, "KSHIFTLD imm≥32 → 0");

    let (c, _, step) = run_with(&vex_ka("KSHIFTR", "Q", 0, 2, 0, 3), |c, _| {
        c.kregs = [0, 0, 0x0001_0002_0003_0004, 0, 0, 0, 0, 0];
    });
    assert!(matches!(step, Step::Halt));
    assert_eq!(c.kregs[0], 0x0000_2000_4000_6000, "KSHIFTRQ imm=3，k0 可写");
}
