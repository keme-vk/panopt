//! 0.65.0：AVX2 256 位整数洗牌/广播/混合期望值表（PANOPT-FVECT10）契约 + 全量消费。
//!
//! 表由 `differential/float_vectors_avx2_perm.py` 生成：独立 Python 逐 lane 语义模型，
//! 再由 `--host-probe` 在真 CPU 上以精确 VEX 编码字节逐行核对 256 位结果与 EFLAGS
//! （552/552 通过，见 ADR 0065）。族清单：
//! - 0F38 36 VPERMD（data=rm 全 256 位 8 选 1、idx=vvvv，sel=idx&7，L=1）
//! - 0F3A 00 VPERMQ（源=rm，每半 4 选 1，低半 imm[3:0]、高半 imm[7:4]，L=1、vvvv=0）
//! - 0F3A 46 VPERM2I128（[vvvv.lo,vvvv.hi,rm.lo,rm.hi]，imm[3]/[7] 清零，L=1）
//! - 0F3A 02 VPBLENDD（逐 dword 按 imm8 选 rm/vvvv，高半 imm>>4，L=0/1）
//! - 0F38 78/79/58/59 VPBROADCASTB/W/D/Q（寄存器或内存源，L=0/1、vvvv=0）
//! - 0F38 5A VBROADCASTI128（仅内存 m128，L=1、vvvv=0）
//!
//! 行格式：`op|a|b|imm|expect|flags`（a=vvvv、b=rm 或内存源；flags 恒为 `-`）。

use std::path::Path;

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use panopt_cpu::x86::Step;
use panopt_cpu::{Cpu, GuestMemory};

const TABLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../differential/float_vectors_avx2_perm.json"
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
    imm: Option<u8>,
) -> Vec<u8> {
    let b1 = ((r ^ 1) << 7) | ((x ^ 1) << 6) | ((b ^ 1) << 5) | map;
    let b2 = (w << 7) | ((vvvv ^ 0xf) << 3) | (l << 2) | pp;
    let mut out = vec![0xC4, b1, b2, op, modrm];
    if let Some(v) = imm {
        out.push(v);
    }
    out.push(0xF4);
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// ymm1=a, ymm2=b；dst=reg=0, vvvv=1, rm=2
    Vvvv1Rm2,
    /// ymm2=b；dst=reg=0, vvvv=0, rm=2
    Vvvv0Rm2,
    /// [rax]=b 低 nbytes；dst=reg=0, vvvv=0, rm=[rax]
    Mem(usize),
}

fn code_for(op: &str, imm: u8) -> (Vec<u8>, Mode) {
    let (name, l_s) = op.rsplit_once("_l").expect("op 形如 vpermd_l1");
    let l: u8 = l_s.parse().expect("L 为 0 或 1");
    match name {
        "vpermd" => (
            vex3(2, 1, 1, 0, 1, 0, 0, 0, 0x36, 0xC2, None),
            Mode::Vvvv1Rm2,
        ),
        "vpermq" => (
            vex3(3, 1, 1, 1, 0, 0, 0, 0, 0x00, 0xC2, Some(imm)),
            Mode::Vvvv0Rm2,
        ),
        "vperm2i128" => (
            vex3(3, 1, 1, 0, 1, 0, 0, 0, 0x46, 0xC2, Some(imm)),
            Mode::Vvvv1Rm2,
        ),
        "vpblendd" => (
            vex3(3, 1, l, 0, 1, 0, 0, 0, 0x02, 0xC2, Some(imm)),
            Mode::Vvvv1Rm2,
        ),
        "vbroadcasti128_mem" => (
            vex3(2, 1, 1, 0, 0, 0, 0, 0, 0x5A, 0x00, None),
            Mode::Mem(16),
        ),
        _ => {
            let (opcode, nbytes) = match name {
                "vpbroadcastb_reg" | "vpbroadcastb_mem" => (0x78u8, 1usize),
                "vpbroadcastw_reg" | "vpbroadcastw_mem" => (0x79u8, 2usize),
                "vpbroadcastd_reg" | "vpbroadcastd_mem" => (0x58u8, 4usize),
                "vpbroadcastq_reg" | "vpbroadcastq_mem" => (0x59u8, 8usize),
                _ => panic!("未知 op: {op}"),
            };
            if name.ends_with("_mem") {
                (
                    vex3(2, 1, l, 0, 0, 0, 0, 0, opcode, 0x00, None),
                    Mode::Mem(nbytes),
                )
            } else {
                (
                    vex3(2, 1, l, 0, 0, 0, 0, 0, opcode, 0xC2, None),
                    Mode::Vvvv0Rm2,
                )
            }
        }
    }
}

fn exec_row(op: &str, a: (u128, u128), b: (u128, u128), imm: u8) -> (Cpu, GuestMemory, Step) {
    let (code, mode) = code_for(op, imm);
    run_with(&code, |c, m| {
        c.regs[panopt_cpu::x86::RAX] = DATA;
        c.xmm[0] = DIRTY;
        c.ymm_hi[0] = DIRTY;
        match mode {
            Mode::Vvvv1Rm2 => {
                c.xmm[1] = a.0;
                c.ymm_hi[1] = a.1;
                c.xmm[2] = b.0;
                c.ymm_hi[2] = b.1;
            }
            Mode::Vvvv0Rm2 => {
                c.xmm[2] = b.0;
                c.ymm_hi[2] = b.1;
            }
            Mode::Mem(nbytes) => {
                let mut data = [0u8; 16];
                let raw = b.0.to_le_bytes();
                data[..nbytes].copy_from_slice(&raw[..nbytes]);
                m.write_init(DATA, &data).unwrap();
            }
        }
    })
}

#[test]
fn float_vectors_avx2_perm_schema_and_digest() {
    let text =
        std::fs::read_to_string(Path::new(TABLE)).expect("float_vectors_avx2_perm.json 必须在册");
    assert_eq!(json_str(&text, "schema").as_deref(), Some("PANOPT-FVECT10"));
    assert_eq!(json_str(&text, "version").as_deref(), Some("0.65.0"));
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 552);
    let digest = format!("0x{:016x}", fnv1a(canonical(&rows).as_bytes()));
    assert_eq!(json_str(&text, "digest").as_deref(), Some(digest.as_str()));
    assert!(rows.iter().all(|r| {
        r.1.len() == 64 && r.2.len() == 64 && r.4.len() == 64 && r.3.len() == 2 && r.5 == "-"
    }));
    // 手工锚点 1：VPERMD vvvv=0（每 lane 索引 0），结果应全取 rm 的 dword0。
    let permd_anchor = rows
        .iter()
        .find(|r| r.0 == "vpermd_l1" && r.1 == "0".repeat(64))
        .expect("VPERMD 锚点行必须在册");
    let rm0 = &permd_anchor.2[56..64];
    assert_eq!(
        permd_anchor.4,
        rm0.repeat(8),
        "VPERMD 每 lane 索引 0 应全取 rm 的 dword0"
    );
    // 手工锚点 2：VPBROADCASTB 寄存器源取 b 的最低字节重复 32 次。
    let bcast_anchor = rows
        .iter()
        .find(|r| r.0 == "vpbroadcastb_reg_l1")
        .expect("VPBROADCASTB 锚点行必须在册");
    assert_eq!(bcast_anchor.4, bcast_anchor.2[62..64].repeat(32));
}

#[test]
fn avx2_perm_matches_fvect10_table() {
    let text =
        std::fs::read_to_string(Path::new(TABLE)).expect("float_vectors_avx2_perm.json 必须在册");
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 552);
    for (i, r) in rows.iter().enumerate() {
        let imm = u8::from_str_radix(&r.3, 16).unwrap();
        let (cpu, _, step) = exec_row(&r.0, split256(&r.1), split256(&r.2), imm);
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
fn avx2_perm_illegal_forms_fault_and_record() {
    // (名称, 编码, 设置 rip 后的内存/寄存器初始化)
    let bad: &[(&str, Vec<u8>)] = &[
        ("vpermd L=0", vex3(2, 1, 0, 0, 1, 0, 0, 0, 0x36, 0xC2, None)),
        ("vpermd W=1", vex3(2, 1, 1, 1, 1, 0, 0, 0, 0x36, 0xC2, None)),
        (
            "vpermq L=0",
            vex3(3, 1, 0, 1, 0, 0, 0, 0, 0x00, 0xC2, Some(0x1b)),
        ),
        (
            "vpermq vvvv!=0",
            vex3(3, 1, 1, 1, 1, 0, 0, 0, 0x00, 0xC2, Some(0x1b)),
        ),
        (
            "vperm2i128 L=0",
            vex3(3, 1, 0, 0, 1, 0, 0, 0, 0x46, 0xC2, Some(0x21)),
        ),
        (
            "vperm2i128 W=1",
            vex3(3, 1, 1, 1, 1, 0, 0, 0, 0x46, 0xC2, Some(0x21)),
        ),
        (
            "vpblendd W=1",
            vex3(3, 1, 1, 1, 1, 0, 0, 0, 0x02, 0xC2, Some(0x5a)),
        ),
        (
            "vpbroadcastb vvvv!=0",
            vex3(2, 1, 1, 0, 1, 0, 0, 0, 0x78, 0xC2, None),
        ),
        (
            "vpbroadcastb W=1",
            vex3(2, 1, 1, 1, 0, 0, 0, 0, 0x78, 0xC2, None),
        ),
        (
            "vbroadcasti128 reg",
            vex3(2, 1, 1, 0, 0, 0, 0, 0, 0x5A, 0xC2, None),
        ),
        (
            "vbroadcasti128 L=0",
            vex3(2, 1, 0, 0, 0, 0, 0, 0, 0x5A, 0x00, None),
        ),
        (
            "vpermd pp=none",
            vex3(2, 0, 1, 0, 1, 0, 0, 0, 0x36, 0xC2, None),
        ),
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
fn avx2_perm_memory_boundary_and_vpermq_w0() {
    // VPERMQ W=0 与 W=1 同语义（真机核准）
    let b = (0x2222_2222_1111_1111u128, 0x4444_4444_3333_3333u128);
    let (c1, _, s1) = exec_row("vpermq_l1", (0, 0), b, 0x1B);
    let code_w0 = vex3(3, 1, 1, 0, 0, 0, 0, 0, 0x00, 0xC2, Some(0x1B));
    let (c0, _, s0) = run_with(&code_w0, |c, _| {
        c.xmm[2] = b.0;
        c.ymm_hi[2] = b.1;
    });
    assert_eq!(s0, Step::Halt);
    assert_eq!(s1, Step::Halt);
    assert_eq!(c0.xmm[0], c1.xmm[0]);
    assert_eq!(c0.ymm_hi[0], c1.ymm_hi[0]);

    // 广播内存源跨页读取必须 Fault
    let code = vex3(2, 1, 1, 0, 0, 0, 0, 0, 0x5A, 0x00, None);
    let (_, _, step) = run_with(&code, |c, _| {
        c.regs[panopt_cpu::x86::RAX] = 0x2FF8; // 跨过 DATA 页尾 0x3000
    });
    assert!(
        matches!(step, Step::Fault(_)),
        "VBROADCASTI128 跨页源必须 Fault"
    );
}
