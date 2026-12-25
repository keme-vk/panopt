//! 0.64.0：AVX VEX 0F38/0F3A 浮点洗牌/广播/混合/测试期望值表（PANOPT-FVECT9）
//! 契约 + 全量消费。
//!
//! 表由 `differential/float_vectors_avx_perm.py` 生成：独立 Python 逐 lane 语义模型，
//! 再由 `--host-probe` 在真 CPU 上以精确 VEX 编码字节逐行核对 256 位结果和
//! EFLAGS(CF/ZF)（448/448 通过，见 ADR 0064）。14 个形态族：
//! - 0F38 0C/0D VPERMILPS/PD reg（data=vvvv, idx=rm）
//! - 0F38 0E/0F VTESTPS/PD（vvvv=0 必需；不写目的，只写 CF/ZF）
//! - 0F38 18/19/1A VBROADCASTSS/SD/F128（内存源）
//! - 0F3A 04/05 VPERMILPS/PD imm8（源=rm）
//! - 0F3A 06 VPERM2F128（L=1）
//! - 0F3A 0C/0D VBLENDPS/PD
//! - 0F3A 18/19 VINSERTF128 / VEXTRACTF128（L=1；VEXTRACTF128 源=ModRM.reg、目的=ModRM.rm）
//!
//! 行格式：`op|a|b|imm|expect|flags`（a/b/expect 为 256 位十六进制，flags 为
//! `CF,ZF` 或 `-`）。精确编码与寄存器槽位约定与生成器 `encode_row` 一一对应。

use std::path::Path;

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use panopt_cpu::x86::{Step, RAX};
use panopt_cpu::{Cpu, GuestMemory};

const TABLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../differential/float_vectors_avx_perm.json"
);

const DATA: u64 = 0x2000;
const CF: u64 = 1 << 0;
const PF: u64 = 1 << 2;
const AF: u64 = 1 << 4;
const ZF: u64 = 1 << 6;
const SF: u64 = 1 << 7;
const OF: u64 = 1 << 11;
const ALL_ARITH_FLAGS: u64 = CF | PF | AF | ZF | SF | OF;
const INIT_FLAGS: u64 = 0x202;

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

/// 解析全部行对象（`op|a|b|imm|expect|flags` 六元组）；字段顺序无关，容忍空白/换行。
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

/// 64 hex（高半在前）→ (低 128, 高 128)。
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

/// 精确 VEX3 编码（与 `differential/float_vectors_avx_perm.py::vex3` 一致）。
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
    out.push(0xF4); // HLT
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// ymm0=a, ymm1=b；dst=reg=0, vvvv=0, rm=1
    Vvvv0Rm1,
    /// ymm1=a, ymm2=b；dst=reg=0, vvvv=1, rm=2
    Vvvv1Rm2,
    /// ymm0=脏, ymm1=a, ymm2=b；src=ModRM.reg=1, dst=ModRM.rm=0
    Extract,
    /// ymm0=a, ymm1=b；rm=[rax] 指向内存源
    Mem(usize),
}

/// 行 `op`（含 `_l0`/`_l1` 后缀）→ (精确编码, 槽位模式)。
fn code_for(op: &str, imm: u8) -> (Vec<u8>, Mode) {
    let (name, l_s) = op.rsplit_once("_l").expect("op 形如 vpermilps_imm_l1");
    let l: u8 = l_s.parse().expect("L 为 0 或 1");
    // 除 VBROADCAST 外都要求 vvvv=1 或 0，按表生成器 encode_row 精确还原
    match name {
        "vpermilps_imm" => (
            vex3(3, 1, l, 0, 0, 0, 0, 0, 0x04, 0xC1, Some(imm)),
            Mode::Vvvv0Rm1,
        ),
        "vpermilpd_imm" => (
            vex3(3, 1, l, 0, 0, 0, 0, 0, 0x05, 0xC1, Some(imm)),
            Mode::Vvvv0Rm1,
        ),
        "vpermilps_reg" => (
            vex3(2, 1, l, 0, 1, 0, 0, 0, 0x0C, 0xC2, None),
            Mode::Vvvv1Rm2,
        ),
        "vpermilpd_reg" => (
            vex3(2, 1, l, 0, 1, 0, 0, 0, 0x0D, 0xC2, None),
            Mode::Vvvv1Rm2,
        ),
        "vtestps" => (
            vex3(2, 1, l, 0, 0, 0, 0, 0, 0x0E, 0xC1, None),
            Mode::Vvvv0Rm1,
        ),
        "vtestpd" => (
            vex3(2, 1, l, 0, 0, 0, 0, 0, 0x0F, 0xC1, None),
            Mode::Vvvv0Rm1,
        ),
        "vblendps" => (
            vex3(3, 1, l, 0, 1, 0, 0, 0, 0x0C, 0xC2, Some(imm)),
            Mode::Vvvv1Rm2,
        ),
        "vblendpd" => (
            vex3(3, 1, l, 0, 1, 0, 0, 0, 0x0D, 0xC2, Some(imm)),
            Mode::Vvvv1Rm2,
        ),
        "vperm2f128" => (
            vex3(3, 1, 1, 0, 1, 0, 0, 0, 0x06, 0xC2, Some(imm)),
            Mode::Vvvv1Rm2,
        ),
        "vinsertf128" => (
            vex3(3, 1, 1, 0, 1, 0, 0, 0, 0x18, 0xC2, Some(imm)),
            Mode::Vvvv1Rm2,
        ),
        "vextractf128" => (
            vex3(3, 1, 1, 0, 0, 0, 0, 0, 0x19, 0xC8, Some(imm)),
            Mode::Extract,
        ),
        "vbroadcastss" => (vex3(2, 1, l, 0, 0, 0, 0, 0, 0x18, 0x00, None), Mode::Mem(4)),
        "vbroadcastsd" => (vex3(2, 1, 1, 0, 0, 0, 0, 0, 0x19, 0x00, None), Mode::Mem(8)),
        "vbroadcastf128" => (
            vex3(2, 1, 1, 0, 0, 0, 0, 0, 0x1A, 0x00, None),
            Mode::Mem(16),
        ),
        _ => panic!("未知 op: {op}"),
    }
}

fn exec_row(op: &str, a: (u128, u128), b: (u128, u128), imm: u8) -> (Cpu, GuestMemory, Step) {
    let (code, mode) = code_for(op, imm);
    run_with(&code, |c, m| {
        c.regs[RAX] = DATA;
        match mode {
            Mode::Extract => {
                c.xmm[0] = 0xDEAD_BEEF;
                c.xmm[1] = a.0;
                c.ymm_hi[1] = a.1;
                c.xmm[2] = b.0;
                c.ymm_hi[2] = b.1;
            }
            Mode::Vvvv1Rm2 => {
                c.xmm[1] = a.0;
                c.ymm_hi[1] = a.1;
                c.xmm[2] = b.0;
                c.ymm_hi[2] = b.1;
            }
            Mode::Vvvv0Rm1 => {
                c.xmm[0] = a.0;
                c.ymm_hi[0] = a.1;
                c.xmm[1] = b.0;
                c.ymm_hi[1] = b.1;
            }
            Mode::Mem(nbytes) => {
                c.xmm[0] = a.0;
                c.ymm_hi[0] = a.1;
                c.xmm[1] = b.0;
                c.ymm_hi[1] = b.1;
                let mut data = [0u8; 16];
                let raw = b.0.to_le_bytes();
                data[..nbytes].copy_from_slice(&raw[..nbytes]);
                m.write_init(DATA, &data).unwrap();
            }
        }
    })
}

#[test]
fn float_vectors_avx_perm_schema_and_digest() {
    let text =
        std::fs::read_to_string(Path::new(TABLE)).expect("float_vectors_avx_perm.json 必须在册");
    assert_eq!(json_str(&text, "schema").as_deref(), Some("PANOPT-FVECT9"));
    assert_eq!(json_str(&text, "version").as_deref(), Some("0.64.0"));
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 448);
    let digest = format!("0x{:016x}", fnv1a(canonical(&rows).as_bytes()));
    assert_eq!(json_str(&text, "digest").as_deref(), Some(digest.as_str()));
    assert!(rows
        .iter()
        .all(|r| { r.1.len() == 64 && r.2.len() == 64 && r.4.len() == 64 && r.3.len() == 2 }));
    // 手工锚点 1：VPERMILPS imm8=0x1B（lane0←3, lane1←2, lane2←1, lane3←0）
    // 源低 128 位 lane0..3 = 3f800000, bf800000, 00000000, 80000000
    let src = "8000000000000000bf8000003f800000";
    let perm_anchor = rows
        .iter()
        .find(|r| r.0 == "vpermilps_imm_l0" && r.3 == "1b" && r.2.starts_with(src))
        .expect("VPERMILPS imm8=1B 锚点行必须在册");
    assert_eq!(
        perm_anchor.4,
        format!(
            "{:032x}{:032x}",
            0u128, 0x3f80_0000_bf80_0000_0000_0000_8000_0000u128
        ),
        "0x1B 应把 lane0←3, lane1←2, lane2←1, lane3←0"
    );
    // 手工锚点 2：VBLENDPS imm8=0x55（奇 lane 取 rm，偶 lane 取 vvvv）
    let a = "7fc000008000000000000000bf800000";
    let blend_anchor = rows
        .iter()
        .find(|r| r.0 == "vblendps_l0" && r.3 == "55" && r.1.starts_with(a))
        .expect("VBLENDPS imm8=55 锚点行必须在册");
    assert_eq!(
        blend_anchor.4,
        format!(
            "{:032x}{:032x}",
            0u128, 0x7fc0_0000_0000_0002_0000_0000_7fff_ffffu128
        ),
        "0x55 应偶 lane 取 vvvv、奇 lane 取 rm"
    );
    // 手工锚点 3：VTESTPS 目的寄存器不变，CF=1, ZF=0
    let test_anchor = rows
        .iter()
        .find(|r| r.0 == "vtestps_l0" && r.5 == "1,0")
        .expect("VTESTPS CF=1,ZF=0 锚点行必须在册");
    assert_eq!(test_anchor.4, test_anchor.1, "VTEST 不写目的寄存器");
}

#[test]
fn vex_perm_ext_matches_fvect9_table() {
    let text =
        std::fs::read_to_string(Path::new(TABLE)).expect("float_vectors_avx_perm.json 必须在册");
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 448);

    let mut checked = 0usize;
    let mut seen = std::collections::BTreeSet::new();
    for (op, a_txt, b_txt, imm_txt, e_txt, fl_txt) in &rows {
        let imm = u8::from_str_radix(imm_txt, 16).expect("imm8 十六进制");
        let a = split256(a_txt);
        let b = split256(b_txt);
        let (e_lo, e_hi) = split256(e_txt);
        let (cpu, _, s) = exec_row(op, a, b, imm);
        assert_eq!(
            s,
            Step::Halt,
            "{op} 需正常停机: a={a_txt} b={b_txt} imm={imm_txt}"
        );
        assert_eq!(
            (cpu.xmm[0], cpu.ymm_hi[0]),
            (e_lo, e_hi),
            "{op} a={a_txt} b={b_txt} imm={imm_txt}: 期望 {e_txt} 实际 lo={:032x} hi={:032x}",
            cpu.xmm[0],
            cpu.ymm_hi[0]
        );
        let expected_flags = if fl_txt == "-" {
            0
        } else {
            let mut parts = fl_txt.split(',');
            let cf: u64 = parts.next().unwrap().parse().expect("CF");
            let zf: u64 = parts.next().unwrap().parse().expect("ZF");
            (cf * CF) | (zf * ZF)
        };
        assert_eq!(
            cpu.flags & ALL_ARITH_FLAGS,
            expected_flags,
            "{op} a={a_txt} b={b_txt} imm={imm_txt}: 期望 flags={fl_txt} 实际={:#x}",
            cpu.flags & ALL_ARITH_FLAGS
        );
        seen.insert(op.rsplit_once("_l").unwrap().0.to_string());
        checked += 1;
    }
    assert_eq!(checked, 448, "每行都要驱动");
    assert_eq!(seen.len(), 14, "14 个形态族都出现过");
}

#[test]
fn vex_perm_ext_illegal_forms_fault_and_record() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        // VTESTPS vvvv!=0 → #UD
        (
            "vtestps vvvv!=0",
            vex3(2, 1, 0, 0, 1, 0, 0, 0, 0x0E, 0xC1, None),
        ),
        // VEXTRACTF128 vvvv!=0 → #UD
        (
            "vextractf128 vvvv!=0",
            vex3(3, 1, 1, 0, 1, 0, 0, 0, 0x19, 0xC8, Some(0)),
        ),
        // VPERM2F128 L=0 → #UD
        (
            "vperm2f128 L=0",
            vex3(3, 1, 0, 0, 1, 0, 0, 0, 0x06, 0xC2, Some(0)),
        ),
        // VINSERTF128 L=0 → #UD
        (
            "vinsertf128 L=0",
            vex3(3, 1, 0, 0, 1, 0, 0, 0, 0x18, 0xC2, Some(0)),
        ),
        // VBROADCASTSD L=0 → #UD
        (
            "vbroadcastsd L=0",
            vex3(2, 1, 0, 0, 0, 0, 0, 0, 0x19, 0x00, None),
        ),
        // VBROADCASTF128 L=0 → #UD
        (
            "vbroadcastf128 L=0",
            vex3(2, 1, 0, 0, 0, 0, 0, 0, 0x1A, 0x00, None),
        ),
        // 非 66 前缀 → #UD
        (
            "vblendps pp=0",
            vex3(3, 0, 0, 0, 1, 0, 0, 0, 0x0C, 0xC2, Some(0)),
        ),
        // W=1 → #UD
        (
            "vpermilps W=1",
            vex3(3, 1, 0, 1, 0, 0, 0, 0, 0x04, 0xC1, Some(0)),
        ),
        // VEX.256 VBROADCASTSS 寄存器源 → #UD
        (
            "vbroadcastss ymm reg",
            vex3(2, 1, 1, 0, 0, 0, 0, 0, 0x18, 0xC0, None),
        ),
    ];
    for (name, code) in cases {
        let (cpu, _, s) = run_with(&code, |c, _| {
            c.xmm[0] = 0x1122_3344_5566_7788;
            c.ymm_hi[0] = 0x99AA_BBCC_DDEE_FF00;
        });
        assert!(matches!(s, Step::Fault(_)), "{name} 必须 Fault，got {s:?}");
        assert!(
            !cpu.unsupported_opcodes.is_empty(),
            "{name} 必须留痕 unsupported_opcodes"
        );
        assert_eq!(
            cpu.xmm[0], 0x1122_3344_5566_7788,
            "{name} Fault 前不得改目的"
        );
        assert_eq!(
            cpu.ymm_hi[0], 0x99AA_BBCC_DDEE_FF00,
            "{name} Fault 前不得改高半"
        );
        assert_eq!(cpu.flags & ALL_ARITH_FLAGS, 0, "{name} Fault 前不得改标志");
    }
}

#[test]
fn vex_perm_ext_memory_operand_and_boundary() {
    // VBROADCASTSS ymm0, [rax]（L=1）：读 4 字节并复制到全部 8 个 32 位 lane。
    let (cpu, _, s) = run_with(&vex3(2, 1, 1, 0, 0, 0, 0, 0, 0x18, 0x00, None), |c, m| {
        c.regs[RAX] = DATA;
        m.write_init(DATA, &0xDEAD_BEEFu32.to_le_bytes()).unwrap();
    });
    assert_eq!(s, Step::Halt);
    assert_eq!(cpu.xmm[0], 0xDEAD_BEEF_DEAD_BEEF_DEAD_BEEF_DEAD_BEEF);
    assert_eq!(cpu.ymm_hi[0], cpu.xmm[0]);

    // VPERMILPS imm8 内存源（L=1）：[rax] 32 字节，imm8=0x1B
    let mut src = [0u8; 32];
    for i in 0..8u32 {
        src[(i * 4) as usize..(i * 4 + 4) as usize].copy_from_slice(&(0x1000 + i).to_le_bytes());
    }
    let (cpu, _, s) = run_with(
        &vex3(3, 1, 1, 0, 0, 0, 0, 0, 0x04, 0x00, Some(0x1B)),
        |c, m| {
            c.regs[RAX] = DATA;
            m.write_init(DATA, &src).unwrap();
        },
    );
    assert_eq!(s, Step::Halt);
    // 每半 0x1B：lane0←3(0x1003), lane1←2(0x1002), lane2←1(0x1001), lane3←0(0x1000)
    let lo: u128 = (0x1000u128 << 96) | (0x1001u128 << 64) | (0x1002u128 << 32) | 0x1003u128;
    let hi: u128 = (0x1004u128 << 96) | (0x1005u128 << 64) | (0x1006u128 << 32) | 0x1007u128;
    assert_eq!(cpu.xmm[0], lo);
    assert_eq!(cpu.ymm_hi[0], hi);

    // 跨页读失败 → Fault（fail-closed，不改目的）
    let (cpu, _, s) = run_with(&vex3(2, 1, 1, 0, 0, 0, 0, 0, 0x1A, 0x00, None), |c, _| {
        c.regs[RAX] = 0x2FF8; // data 页尾仅余 8 字节，VBROADCASTF128 需 16 字节
        c.xmm[0] = 0xCAFE_BABE;
    });
    assert!(
        matches!(s, Step::Fault(_)),
        "跨页 16 字节读必须 Fault: {s:?}"
    );
    assert_eq!(cpu.xmm[0], 0xCAFE_BABE);
}
