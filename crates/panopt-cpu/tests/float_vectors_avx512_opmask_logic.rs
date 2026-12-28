//! 0.75.0：AVX-512 opmask 逻辑/测试指令族期望值表（PANOPT-FVECT20）
//! 契约 + 全量消费，以及宽度截断 / k0 可读写 / EFLAGS 语义锚点（见 ADR 0075）。
//!
//! 表由 `differential/float_vectors_avx512_opmask_logic.py` 生成：独立 Python 位运算
//! 语义模型，再由 `--host-probe` 在真 CPU 上以精确 VEX 编码字节逐行核对 k0..k7、
//! EFLAGS 与 64 字节守卫页相邻数据区（672/672 通过）。
//! 行格式：`op|width|k1|k2|k3|kvals|expect|flags`（kvals 为 k0..k7 初值，flags 为 ZF/CF 位掩码）。

use std::path::Path;

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use panopt_cpu::x86::Step;
use panopt_cpu::{Cpu, GuestMemory};

const TABLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../differential/float_vectors_avx512_opmask_logic.json"
);

const DATA: u64 = 0x2000;
/// 预置全部 ALU 状态位（OF/SF/PF/AF/ZF/CF），核对逻辑指令保留、KTEST/KORTEST 清空。
const INIT_FLAGS: u64 = 0x202 | 0x8d5;
const ZF: u64 = 1 << 6;
const CF: u64 = 1 << 0;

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
            field("width"),
            field("k1"),
            field("k2"),
            field("k3"),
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
    for (op, width, k1, k2, k3, kvals, expect, flags) in rows {
        s.push_str(&format!(
            "{op}|{width}|{k1}|{k2}|{k3}|{kvals}|{expect}|{flags}\n"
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
        "KAND" => 0x41,
        "KANDN" => 0x42,
        "KNOT" => 0x44,
        "KOR" => 0x45,
        "KXOR" => 0x47,
        "KORTEST" => 0x98,
        "KTEST" => 0x99,
        _ => panic!("未知 op: {op}"),
    }
}

fn is_ternary(op: &str) -> bool {
    matches!(op, "KAND" | "KANDN" | "KOR" | "KXOR")
}

/// 精确 VEX 编码（与 FVECT20 生成器一致）：
/// 三源 W `c5 (0x84|f)`、D `c4 e1 (0x85|f)`、Q `c4 e1 (0x84|f)`；
/// 单源/测试 W `c5 f8`、D `c4 e1 f9`、Q `c4 e1 f8`。
fn vex_kl(op: &str, width: &str, vvvv: u8, dst: u8, src: u8) -> Vec<u8> {
    let opc = opcode(op);
    let modrm = 0xc0 | ((dst & 7) << 3) | (src & 7);
    let mut v = if is_ternary(op) {
        let f = ((!vvvv) & 0xf) << 3;
        match width {
            "W" => vec![0xc5, 0x84 | f],
            "D" => vec![0xc4, 0xe1, 0x85 | f],
            "Q" => vec![0xc4, 0xe1, 0x84 | f],
            _ => panic!("未知 width: {width}"),
        }
    } else {
        match width {
            "W" => vec![0xc5, 0xf8],
            "D" => vec![0xc4, 0xe1, 0xf9],
            "Q" => vec![0xc4, 0xe1, 0xf8],
            _ => panic!("未知 width: {width}"),
        }
    };
    v.extend_from_slice(&[opc, modrm, 0xF4]);
    v
}

fn load_table() -> (String, Vec<Row>) {
    let text = std::fs::read_to_string(Path::new(TABLE)).expect("FVECT20 JSON 应存在");
    let schema = json_str(&text, "schema").expect("schema");
    let digest = json_str(&text, "digest").expect("digest");
    let rows = load_rows(&text);
    assert_eq!(schema, "PANOPT-FVECT20");
    assert_eq!(
        digest,
        format!("0x{:016x}", fnv1a(canonical(&rows).as_bytes()))
    );
    assert_eq!(rows.len(), 672);
    (digest, rows)
}

#[test]
fn fvect20_schema_digest_and_row_count() {
    let (digest, rows) = load_table();
    assert_eq!(digest, "0x23a3cb2af8073065");
    let mut forms = std::collections::BTreeSet::new();
    for (op, width, ..) in &rows {
        forms.insert((op.as_str(), width.as_str()));
    }
    assert_eq!(forms.len(), 21, "7 opcode × W/D/Q = 21 形态");
    for op in ["KAND", "KANDN", "KOR", "KXOR", "KNOT", "KORTEST", "KTEST"] {
        for width in ["W", "D", "Q"] {
            assert!(forms.contains(&(op, width)), "缺少形态 {op}/{width}");
        }
    }
}

#[test]
fn fvect20_rows_drive_interpreter() {
    let (_, rows) = load_table();
    for (op, width, k1, k2, k3, kvals, expect, flags) in &rows {
        let code = vex_kl(
            op,
            width,
            u8::from_str_radix(k3, 16).unwrap(),
            u8::from_str_radix(k1, 16).unwrap(),
            u8::from_str_radix(k2, 16).unwrap(),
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
        if op != "KTEST" && op != "KORTEST" {
            want[dst] = u64::from_str_radix(expect, 16).unwrap();
        }
        assert_eq!(c.kregs, want, "{op}/{width} kregs 不符");
        let want_flags = if op == "KTEST" || op == "KORTEST" {
            u64::from_str_radix(flags, 16).unwrap()
        } else {
            INIT_FLAGS & 0x8d5
        };
        assert_eq!(c.flags & 0x8d5, want_flags, "{op}/{width} ALU EFLAGS 不符");
        assert_eq!(
            c.flags & !0x8d5,
            0x202,
            "{op}/{width} 不应修改其它 EFLAGS 位"
        );
    }
}

#[test]
fn vex_kl_illegal_forms_fault_and_report() {
    // 非法编码矩阵（真机 #UD）：L 错配、pp/W 错配、map≠0F、vvvv≥8、mod≠3、R/X/B 扩展
    let illegal: Vec<(&str, Vec<u8>)> = vec![
        ("三源 KAND L=0（#UD）", vec![0xc5, 0xe8, 0x41, 0xcb, 0xF4]),
        ("单源 KNOT L=1（#UD）", vec![0xc5, 0xfc, 0x44, 0xcb, 0xF4]),
        ("单源 KTEST L=1（#UD）", vec![0xc5, 0xfc, 0x99, 0xcb, 0xF4]),
        (
            "KAND pp/F2 错配（#UD）",
            vec![0xc4, 0xe1, 0x87, 0x41, 0xcb, 0xF4],
        ),
        (
            "KAND pp/F3 错配（#UD）",
            vec![0xc4, 0xe1, 0x86, 0x41, 0xcb, 0xF4],
        ),
        (
            "KAND W=0 pp=66 错配（#UD）",
            vec![0xc4, 0xe1, 0x6d, 0x41, 0xcb, 0xF4],
        ),
        (
            "KAND map=0F38（#UD）",
            vec![0xc4, 0xe2, 0x6d, 0x41, 0xcb, 0xF4],
        ),
        (
            "KAND vvvv≥8（#UD）",
            vec![0xc4, 0xe1, 0x04, 0x41, 0xcb, 0xF4],
        ),
        ("KNOT vvvv≠1111b（#UD）", vec![0xc5, 0xe8, 0x44, 0xcb, 0xF4]),
        (
            "KAND mod≠3 内存源（#UD）",
            vec![0xc5, 0xec, 0x41, 0x0b, 0xF4],
        ),
        (
            "KAND VEX.B 扩展（#UD）",
            vec![0xc4, 0xc1, 0xec, 0x41, 0xcb, 0xF4],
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
fn vex_kl_width_boundaries_and_k0_writable() {
    // Intel SDM 2.5.1.1 / 真机核准：k0 是可读写的普通 opmask 寄存器，
    // KANDQ k0,k0,k2 → k0 ← k0 & k2，其余 k 不变。
    let (c, _, step) = run_with(&vex_kl("KAND", "Q", 0, 0, 2), |c, _| {
        c.kregs = [
            0x0000_0000_0000_ffff,
            0xffff_ffff_ffff_ffff,
            0x0123_4567_89ab_cdef,
            0,
            0,
            0,
            0,
            0,
        ];
    });
    assert!(matches!(step, Step::Halt));
    assert_eq!(
        c.kregs[0], 0x0000_0000_0000_cdef,
        "k0 作为普通目的应正常写入"
    );
    assert_eq!(c.kregs[1], u64::MAX, "KANDQ 目的 k0 时其余 k 不变");

    // KNOTW k1,k2：仅低 16 位取反，高位清零
    let (c, _, step) = run_with(&vex_kl("KNOT", "W", 0, 1, 2), |c, _| {
        c.kregs = [
            0,
            0xffff_ffff_ffff_ffff,
            0x1234_5678_9abc_def0,
            0,
            0,
            0,
            0,
            0,
        ];
    });
    assert!(matches!(step, Step::Halt));
    assert_eq!(c.kregs[1], 0x210f, "KNOTW 低 16 位取反并零扩展");
    assert_eq!(
        c.flags & (ZF | CF),
        INIT_FLAGS & (ZF | CF),
        "KNOT 不改 EFLAGS"
    );

    // KTESTD k1,k2：仅 32 位参与 ZF/CF，高位忽略；不写 k
    let (c, _, step) = run_with(&vex_kl("KTEST", "D", 0, 1, 2), |c, _| {
        c.kregs = [
            0,
            0xffff_ffff_0000_0000,
            0x0000_0000_0000_0001,
            0,
            0,
            0,
            0,
            0,
        ];
        c.flags = INIT_FLAGS | CF;
    });
    assert!(matches!(step, Step::Halt));
    assert_eq!(c.kregs[1], 0xffff_ffff_0000_0000, "KTEST 不写 k");
    assert_eq!(
        c.flags & (ZF | CF),
        ZF,
        "32 位 k1&k2=0 → ZF=1，k2⊄k1 → CF=0"
    );

    // KORTESTQ k1,k2：并集全 1 → CF=1、ZF=0
    let (c, _, step) = run_with(&vex_kl("KORTEST", "Q", 0, 1, 2), |c, _| {
        c.kregs = [
            0,
            0xaaaa_aaaa_aaaa_aaaa,
            0x5555_5555_5555_5555,
            0,
            0,
            0,
            0,
            0,
        ];
    });
    assert!(matches!(step, Step::Halt));
    assert_eq!(c.flags & (ZF | CF), CF);
}
