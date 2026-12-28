//! 0.77.0：AVX-512BW 字节 opmask 形态期望值表（PANOPT-FVECT22）
//! 契约 + 全量消费，以及 8 位截断 / k0 可读写 / EFLAGS 语义 / 非法形态锚点（见 ADR 0077）。
//!
//! 表由 `differential/float_vectors_avx512_opmask_byte.py` 生成：独立 Python 精确位运算
//! 语义模型，再由 `--host-probe` 在真 CPU 上以精确 VEX 编码字节逐行核对 k0..k7、
//! GPR rax/rbx/rcx/rdx、EFLAGS 与 64 字节守卫页相邻数据区（600/600 通过）。
//! 行格式：`op|width|dst|src|imm|kvals|gprs|mem|expect_k|expect_gpr|expect_mem|flags`。

use std::path::Path;

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use panopt_cpu::x86::{Step, RSI};
use panopt_cpu::{Cpu, GuestMemory};

const TABLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../differential/float_vectors_avx512_opmask_byte.json"
);

const DATA: u64 = 0x2000;
/// 预置全部 ALU 状态位（OF/SF/PF/AF/ZF/CF），非 ALU 位 0x202 保持。
const INIT_FLAGS: u64 = 0x202 | 0x8d5;
const ALU_FLAGS: u64 = 0x8d5;
const GPR_ENC: [u64; 4] = [0, 3, 1, 2];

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
            field("width"),
            field("dst"),
            field("src"),
            field("imm"),
            field("kvals"),
            field("gprs"),
            field("mem"),
            field("expect_k"),
            field("expect_gpr"),
            field("expect_mem"),
            field("flags"),
        ));
        rest = &rest[end..];
    }
    out
}

fn canonical(rows: &[Row]) -> String {
    let mut s = String::new();
    for (op, width, dst, src, imm, kvals, gprs, mem, ek, eg, em, flags) in rows {
        s.push_str(&format!(
            "{op}|{width}|{dst}|{src}|{imm}|{kvals}|{gprs}|{mem}|{ek}|{eg}|{em}|{flags}\n"
        ));
    }
    s
}

fn data_bytes(mem: u64) -> [u8; 64] {
    let mut d = [0u8; 64];
    for chunk in d.chunks_exact_mut(8) {
        chunk.copy_from_slice(&0x0123_4567_89ab_cdefu64.to_le_bytes());
    }
    d[..8].copy_from_slice(&mem.to_le_bytes());
    d
}

fn setup(code: &[u8], mem: u64) -> (Cpu, GuestMemory) {
    let mut m = GuestMemory::new(0x0010_0000, 0x0001_0000);
    m.map(0x1000, 0x1000, Prot::RX, "code").unwrap();
    m.map(DATA, 0x1000, Prot::RW, "data").unwrap();
    m.write_init(0x1000, code).unwrap();
    m.write_init(DATA, &data_bytes(mem)).unwrap();
    let mut c = Cpu::new();
    c.rip = 0x1000;
    c.flags = INIT_FLAGS;
    c.regs[RSI] = DATA;
    (c, m)
}

fn run_with(
    code: &[u8],
    mem: u64,
    init: impl FnOnce(&mut Cpu, &mut GuestMemory),
) -> (Cpu, GuestMemory, Step) {
    let (mut c, mut m) = setup(code, mem);
    init(&mut c, &mut m);
    let mut meter = BudgetMeter::new(Budget {
        fuel: 1_000_000,
        wall_ms: 10_000,
        mem_bytes: 1 << 20,
    });
    let (_, s) = c.run(&mut m, &mut meter, 100_000);
    (c, m, s)
}

fn parse_list(s: &str, n: usize) -> Vec<u64> {
    let v: Vec<u64> = s
        .split(',')
        .map(|x| u64::from_str_radix(x, 16).unwrap())
        .collect();
    assert_eq!(v.len(), n);
    v
}

fn ter_opcode(op: &str) -> u8 {
    match op {
        "KANDB" => 0x41,
        "KANDNB" => 0x42,
        "KORB" => 0x45,
        "KXORB" => 0x47,
        "KADDB" => 0x4a,
        _ => panic!("未知三源 op: {op}"),
    }
}

/// 精确 VEX 编码（与 FVECT22 生成器一致）。
fn vex_kb(r: &Row) -> Vec<u8> {
    let (op, dst, src, imm) = (
        r.0.as_str(),
        u8::from_str_radix(&r.2, 16).unwrap() & 7,
        u8::from_str_radix(&r.3, 16).unwrap() & 7,
        u8::from_str_radix(&r.4, 16).unwrap(),
    );
    let mut v = match op {
        "KANDB" | "KANDNB" | "KORB" | "KXORB" | "KADDB" => {
            let f = ((!src) & 0xf) << 3;
            vec![0xc5, 0x85 | f, ter_opcode(op), 0xc0 | (dst << 3) | 3]
        }
        "KNOTB" | "KTESTB" | "KORTESTB" => {
            let opb = match op {
                "KNOTB" => 0x44,
                "KORTESTB" => 0x98,
                _ => 0x99,
            };
            vec![0xc5, 0xf9, opb, 0xc0 | (dst << 3) | src]
        }
        "KSHIFTLB" | "KSHIFTRB" => {
            let opb = if op == "KSHIFTLB" { 0x32 } else { 0x30 };
            vec![0xc4, 0xe3, 0x79, opb, 0xc0 | (dst << 3) | src, imm]
        }
        "KMOVB_KK" => vec![0xc5, 0xf9, 0x90, 0xc0 | (dst << 3) | src],
        "KMOVB_M2K" => vec![0xc5, 0xf9, 0x90, 0x06 | (dst << 3)],
        "KMOVB_K2M" => vec![0xc5, 0xf9, 0x91, 0x06 | (dst << 3)],
        "KMOVB_G2K" => vec![
            0xc5,
            0xf9,
            0x92,
            0xc0 | (dst << 3) | GPR_ENC[src as usize] as u8,
        ],
        "KMOVB_K2G" => {
            vec![
                0xc5,
                0xf9,
                0x93,
                0xc0 | ((GPR_ENC[dst as usize] as u8) << 3) | src,
            ]
        }
        _ => panic!("未知 op: {op}"),
    };
    v.push(0xF4);
    v
}

fn load_table() -> (String, Vec<Row>) {
    let text = std::fs::read_to_string(Path::new(TABLE)).expect("FVECT22 JSON 应存在");
    let schema = json_str(&text, "schema").expect("schema");
    let digest = json_str(&text, "digest").expect("digest");
    let rows = load_rows(&text);
    assert_eq!(schema, "PANOPT-FVECT22");
    assert_eq!(
        digest,
        format!("0x{:016x}", fnv1a(canonical(&rows).as_bytes()))
    );
    assert_eq!(rows.len(), 600);
    (digest, rows)
}

#[test]
fn fvect22_schema_digest_and_row_count() {
    let (digest, rows) = load_table();
    assert_eq!(digest, "0x2c10c9652c2e555d");
    let mut forms = std::collections::BTreeSet::new();
    for (op, width, ..) in &rows {
        forms.insert((op.as_str(), width.as_str()));
    }
    assert_eq!(forms.len(), 15, "15 个字节形态");
    for form in [
        "KANDB",
        "KANDNB",
        "KORB",
        "KXORB",
        "KADDB",
        "KNOTB",
        "KTESTB",
        "KORTESTB",
        "KSHIFTLB",
        "KSHIFTRB",
        "KMOVB_KK",
        "KMOVB_M2K",
        "KMOVB_K2M",
        "KMOVB_G2K",
        "KMOVB_K2G",
    ] {
        assert!(forms.contains(&(form, "B")), "缺少形态 {form}");
    }
}

#[test]
fn fvect22_rows_drive_interpreter() {
    let (_, rows) = load_table();
    for r in &rows {
        let code = vex_kb(r);
        let init_k = parse_list(&r.5, 8);
        let init_g = parse_list(&r.6, 4);
        let init_m = u64::from_str_radix(&r.7, 16).unwrap();
        let want_k = parse_list(&r.8, 8);
        let want_g = parse_list(&r.9, 4);
        let want_m = u64::from_str_radix(&r.10, 16).unwrap();
        let want_fl = u64::from_str_radix(&r.11, 16).unwrap();
        let (c, m, step) = run_with(&code, init_m, |c, _| {
            c.kregs.copy_from_slice(&init_k);
            for (i, &v) in init_g.iter().enumerate() {
                c.regs[GPR_ENC[i] as usize] = v;
            }
            c.flags = INIT_FLAGS;
        });
        assert!(matches!(step, Step::Halt), "{} 非正常停机: {step:?}", r.0);
        assert_eq!(c.kregs, want_k.as_slice(), "{} kregs 不符", r.0);
        let got_g: Vec<u64> = GPR_ENC.iter().map(|&i| c.regs[i as usize]).collect();
        assert_eq!(got_g, want_g, "{} GPR 不符", r.0);
        assert_eq!(c.regs[RSI], DATA, "{} rsi 基址应保持", r.0);
        assert_eq!(c.flags & ALU_FLAGS, want_fl, "{} ALU EFLAGS 不符", r.0);
        assert_eq!(c.flags & !ALU_FLAGS, 0x202, "{} 非 ALU 位应保持", r.0);
        let mut buf = [0u8; 64];
        m.read(DATA, &mut buf).unwrap();
        assert_eq!(buf, data_bytes(want_m), "{} 内存/守卫区不符", r.0);
    }
}

#[test]
fn vex_kb_illegal_forms_fault_and_report() {
    let illegal: Vec<(&str, Vec<u8>)> = vec![
        ("KANDB L=0（#UD）", vec![0xc5, 0xe8, 0x41, 0xcb, 0xF4]),
        ("KNOTB L=1（#UD）", vec![0xc5, 0xfd, 0x44, 0xcb, 0xF4]),
        (
            "KTESTB pp=F3 W=0（#UD）",
            vec![0xc4, 0xe1, 0x8b, 0x99, 0xcb, 0xF4],
        ),
        (
            "KADDB pp=F2 W=0（#UD）",
            vec![0xc4, 0xe1, 0x8f, 0x4a, 0xcb, 0xF4],
        ),
        (
            "KSHIFTRB pp=0 W=0（#UD）",
            vec![0xc4, 0xe3, 0x78, 0x30, 0xca, 0x03, 0xF4],
        ),
        (
            "KSHIFTLB L=1（#UD）",
            vec![0xc4, 0xe3, 0xfb, 0x32, 0xca, 0x03, 0xF4],
        ),
        (
            "KSHIFTLB vvvv≠1111b（#UD）",
            vec![0xc4, 0xe3, 0x71, 0x32, 0xca, 0x03, 0xF4],
        ),
        (
            "KMOVB vvvv≠1111b（#UD）",
            vec![0xc5, 0xf1, 0x90, 0xca, 0xF4],
        ),
        ("KMOVB L=1（#UD）", vec![0xc5, 0xfd, 0x90, 0xca, 0xF4]),
        (
            "KMOVB 0x91 mod=3（#UD）",
            vec![0xc5, 0xf9, 0x91, 0xca, 0xF4],
        ),
        (
            "KMOVB 0x92 mod≠3（#UD）",
            vec![0xc5, 0xf9, 0x92, 0x0e, 0xF4],
        ),
        (
            "KMOVB 0x93 mod≠3（#UD）",
            vec![0xc5, 0xf9, 0x93, 0x0e, 0xF4],
        ),
        ("KANDB mod≠3（#UD）", vec![0xc5, 0xed, 0x41, 0x0b, 0xF4]),
        (
            "KADDB VEX.B 扩展（k8..15 未实现）",
            vec![0xc4, 0xc1, 0xed, 0x4a, 0xcb, 0xF4],
        ),
    ];
    for (name, code) in illegal {
        let (c, _, step) = run_with(&code, 0, |c, _| {
            c.kregs = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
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
fn vex_kb_width_boundaries_k0_and_flags_anchors() {
    // KMOVB k1,eax：取 GPR 低 8 位零扩展；不写 EFLAGS。
    let (c, _, step) = run_with(&[0xc5, 0xf9, 0x92, 0xc8, 0xF4], 0, |c, _| {
        c.regs[0] = 0xdead_beef_0000_abcd;
    });
    assert!(matches!(step, Step::Halt));
    assert_eq!(c.kregs[1], 0xcd, "KMOVB 取低 8 位并写 k1");
    assert_eq!(
        c.flags & ALU_FLAGS,
        INIT_FLAGS & ALU_FLAGS,
        "KMOVB 不改 EFLAGS"
    );

    // KMOVB k0,eax：k0 作为普通目的可写。
    let (c, _, step) = run_with(&[0xc5, 0xf9, 0x92, 0xc0, 0xF4], 0, |c, _| {
        c.regs[0] = 0x0000_0000_0000_00ff;
    });
    assert!(matches!(step, Step::Halt));
    assert_eq!(c.kregs[0], 0xff, "KMOVB 写 k0");

    // KMOVB eax,k3：低 8 位零扩展到 64 位 GPR。
    let (c, _, step) = run_with(&[0xc5, 0xf9, 0x93, 0xc3, 0xF4], 0, |c, _| {
        c.regs[0] = u64::MAX;
        c.kregs[3] = 0xffff_ffff_ffff_ff3c;
    });
    assert!(matches!(step, Step::Halt));
    assert_eq!(c.regs[0], 0x3c, "KMOVB 写 GPR 零扩展高 56 位");

    // KTESTB k2,k3：清空 ALU 状态位后 ZF=(k2&k3)==0、CF=((~k2)&k3)==0。
    let (c, _, step) = run_with(&[0xc5, 0xf9, 0x99, 0xd3, 0xF4], 0, |c, _| {
        c.kregs[2] = 0x0f;
        c.kregs[3] = 0xf0;
        c.flags = INIT_FLAGS;
    });
    assert!(matches!(step, Step::Halt));
    assert_eq!(c.kregs[2], 0x0f, "KTESTB 不写 k");
    assert_eq!(c.flags & ALU_FLAGS, 0x40, "ZF=1 CF=0");
    assert_eq!(c.flags & !ALU_FLAGS, 0x202);

    // KORTESTB k2,k3：并集全 1 → ZF=0 CF=1。
    let (c, _, step) = run_with(&[0xc5, 0xf9, 0x98, 0xd3, 0xF4], 0, |c, _| {
        c.kregs[2] = 0x0f;
        c.kregs[3] = 0xf0;
    });
    assert!(matches!(step, Step::Halt));
    assert_eq!(c.flags & ALU_FLAGS, 0x01, "ZF=0 CF=1");

    // KSHIFTLB/KSHIFTRB：imm≥8 → 0；8 位截断并零扩展。
    let (c, _, step) = run_with(&[0xc4, 0xe3, 0x79, 0x32, 0xca, 0x08, 0xF4], 0, |c, _| {
        c.kregs[2] = 0xff;
        c.flags = INIT_FLAGS;
    });
    assert!(matches!(step, Step::Halt));
    assert_eq!(c.kregs[1], 0, "KSHIFTLB imm=8 → 0");
    assert_eq!(
        c.flags & ALU_FLAGS,
        INIT_FLAGS & ALU_FLAGS,
        "KSHIFTLB 不改 EFLAGS"
    );
}
