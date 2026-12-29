//! 0.80.0：EVEX 扩展寄存器 xmm/ymm/zmm16..31 + 浮点算术期望值表（PANOPT-FVECT25）
//! 契约 + 全量消费，以及 VZEROUPPER/VZEROALL 清扩展寄存器高半锚点（见 ADR 0080）。
//!
//! 表由 `differential/float_vectors_avx512_ext_regs.py` 生成：独立 Python 精确有理数
//! IEEE-754 RNE 语义模型，再由 `--host-probe` 在真 CPU 上以精确 EVEX 编码字节逐行核对
//! 全部 32 个 zmm0..31、k0..k7、64 字节内存与 EFLAGS（600/600 通过）。
//! 行格式：`op|mode|dst|vvvv|rm|kind|dst_in|vvvv_in|rm_in|mem|aaa|kmask|z|expect|flags`。

use std::path::Path;

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use panopt_cpu::x86::{Step, RSI};
use panopt_cpu::{Cpu, GuestMemory};

const TABLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../differential/float_vectors_avx512_ext_regs.json"
);
const DIGEST: &str = "0x5bfaf32923dac7f4";
const COUNT: usize = 600;
const DATA: u64 = 0x2000;
const INIT_FLAGS: u64 = 0x202 | 0x8D5;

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
            field("mode"),
            field("dst"),
            field("vvvv"),
            field("rm"),
            field("kind"),
            field("dst_in"),
            field("vvvv_in"),
            field("rm_in"),
            field("mem"),
            field("aaa"),
            field("kmask"),
            field("z"),
            field("expect"),
            field("flags"),
        ));
        rest = &rest[end..];
    }
    out
}

fn canonical(rows: &[Row]) -> String {
    let mut s = String::new();
    for r in rows {
        s.push_str(&format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
            r.0, r.1, r.2, r.3, r.4, r.5, r.6, r.7, r.8, r.9, r.10, r.11, r.12, r.13, r.14
        ));
    }
    s
}

fn split512(hex: &str) -> [u128; 4] {
    assert_eq!(hex.len(), 128, "512 位应 128 hex: {hex}");
    let mut out = [0u128; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u128::from_str_radix(&hex[i * 32..(i + 1) * 32], 16).expect("hex 位模式");
    }
    out.reverse();
    out
}

fn set_zmm(c: &mut Cpu, i: usize, halves: [u128; 4]) {
    c.xmm[i] = halves[0];
    c.ymm_hi[i] = halves[1];
    c.zmm_hi256[i] = [halves[2], halves[3]];
}

fn get_zmm(c: &Cpu, i: usize) -> [u128; 4] {
    [c.xmm[i], c.ymm_hi[i], c.zmm_hi256[i][0], c.zmm_hi256[i][1]]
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

fn evex(p0: u8, p1: u8, p2: u8, op: u8, modrm: u8) -> Vec<u8> {
    let mut v = vec![0x62, p0, p1, p2, op, modrm];
    match modrm >> 6 {
        1 => v.push(0),
        2 => v.extend_from_slice(&0i32.to_le_bytes()),
        _ => {}
    }
    v.push(0xF4);
    v
}

/// 返回 `(opcode, kind, bits, pp, w, packed)`。
fn variant_info(name: &str) -> (u8, u8, u8, u8, u8, bool) {
    let op = match &name[1..3] {
        "ad" => 0x58,
        "su" => 0x5C,
        "mu" => 0x59,
        "di" => 0x5E,
        "mi" => 0x5D,
        _ => 0x5F,
    };
    let kind = if name.contains("packed") { 0u8 } else { 1 };
    let bits = if name.ends_with("32") { 32u8 } else { 64u8 };
    let pp = match (kind, bits) {
        (0, 32) => 0,
        (0, 64) => 1,
        (1, 32) => 2,
        _ => 3,
    };
    let w = if bits == 64 { 1u8 } else { 0 };
    (op, kind, bits, pp, w, kind == 0)
}

fn code_for(r: &Row) -> Vec<u8> {
    let (op, _, _, pp, w, packed) = variant_info(&r.0);
    let dst: u8 = r.2.parse().unwrap();
    let vvvv: u8 = r.3.parse().unwrap();
    let rm: u8 = r.4.parse().unwrap();
    let aaa: u8 = r.10.parse().unwrap();
    let z: u8 = r.12.parse().unwrap();
    let mut p0 = 0xF1u8;
    if dst & 8 != 0 {
        p0 &= !0x80;
    }
    if dst & 16 != 0 {
        p0 &= !0x10;
    }
    if r.5 == "reg" {
        if rm & 16 != 0 {
            p0 &= !0x40;
        }
        if rm & 8 != 0 {
            p0 &= !0x20;
        }
    }
    let p1 = (w << 7) | (((vvvv & 15) ^ 0xF) << 3) | (1 << 2) | pp;
    let bcast = if packed && r.5 == "mem" { 1u8 } else { 0 };
    let p2 = (z << 7) | (2 << 5) | (bcast << 4) | (if vvvv & 16 != 0 { 0 } else { 0x08 }) | aaa;
    let modrm = if r.5 == "mem" {
        0x06
    } else {
        0xC0 | ((dst & 7) << 3) | (rm & 7)
    };
    evex(p0, p1, p2, op, modrm)
}

fn hex_bytes(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex 位模式"))
        .collect()
}

fn mem_bytes_from_hex(hex: &str) -> Vec<u8> {
    let mut v = hex_bytes(hex);
    v.reverse();
    v
}

fn exec_row(r: &Row) -> (Cpu, GuestMemory, Step) {
    let code = code_for(r);
    let dst: usize = r.2.parse().unwrap();
    let vvvv: usize = r.3.parse().unwrap();
    let rm: usize = r.4.parse().unwrap();
    let dst_in = split512(&r.6);
    let vvvv_in = split512(&r.7);
    let rm_in = split512(&r.8);
    let data = mem_bytes_from_hex(&r.9);
    let aaa = r.10.parse::<usize>().unwrap();
    let kmask = u64::from_str_radix(&r.11, 16).unwrap();
    run_with(&code, |c, m| {
        c.regs[RSI] = DATA;
        set_zmm(c, dst, dst_in);
        set_zmm(c, vvvv, vvvv_in);
        if r.5 == "reg" {
            set_zmm(c, rm, rm_in);
        }
        if aaa != 0 {
            c.kregs[aaa] = kmask;
        }
        m.write_init(DATA, &data).unwrap();
    })
}

#[test]
fn fvect25_schema_digest_and_row_count() {
    let text = std::fs::read_to_string(Path::new(TABLE)).expect("FVECT25 JSON 可读");
    assert_eq!(json_str(&text, "schema").as_deref(), Some("PANOPT-FVECT25"));
    assert_eq!(json_str(&text, "version").as_deref(), Some("0.80.0"));
    let rows = load_rows(&text);
    assert_eq!(rows.len(), COUNT);
    assert_eq!(text.matches("\"op\":").count(), COUNT);
    let digest = format!("0x{:016x}", fnv1a(canonical(&rows).as_bytes()));
    assert_eq!(digest, DIGEST);
    assert_eq!(json_str(&text, "digest").as_deref(), Some(DIGEST));
}

#[test]
fn fvect25_rows_drive_interpreter() {
    let text = std::fs::read_to_string(Path::new(TABLE)).expect("FVECT25 JSON 可读");
    let rows = load_rows(&text);
    for (i, r) in rows.iter().enumerate() {
        let dst: usize = r.2.parse().unwrap();
        let vvvv: usize = r.3.parse().unwrap();
        let rm: usize = r.4.parse().unwrap();
        let (c, m, s) = exec_row(r);
        assert_eq!(s, Step::Halt, "行 {i} {} {} 必须正常停机", r.0, r.5);
        let want = split512(&r.13);
        assert_eq!(get_zmm(&c, dst), want, "行 {i} {} zmm{dst} 512 位", r.0);
        // 其余 31 个寄存器均保持初值
        for reg in 0..32 {
            if reg == dst {
                continue;
            }
            let expect = if reg == vvvv {
                split512(&r.7)
            } else if r.5 == "reg" && reg == rm {
                split512(&r.8)
            } else {
                [0; 4]
            };
            assert_eq!(get_zmm(&c, reg), expect, "行 {i} 非目的 zmm{reg} 不改写");
        }
        let aaa = r.10.parse::<usize>().unwrap();
        let kmask = u64::from_str_radix(&r.11, 16).unwrap();
        for (k, &got) in c.kregs.iter().enumerate() {
            assert_eq!(
                got,
                if k == aaa && aaa != 0 { kmask } else { 0 },
                "行 {i} k{k}"
            );
        }
        assert_eq!(c.flags, INIT_FLAGS, "行 {i} EFLAGS 不变");
        let mut out = [0u8; 64];
        m.read(DATA, &mut out).unwrap();
        assert_eq!(
            out.as_slice(),
            mem_bytes_from_hex(&r.9).as_slice(),
            "行 {i} 内存不变"
        );
    }
}

#[test]
fn evex_ext_regs_illegal_forms_fault_and_report() {
    for (name, code) in [
        ("L'L=11 #UD", evex(0xF1, 0x76, 0x68, 0x58, 0xC2)),
        ("z=1 aaa=0 #UD", evex(0xF1, 0x76, 0xC8, 0x58, 0xC2)),
        ("pp=2 W=1 #UD", evex(0xF1, 0xF6, 0x48, 0x58, 0xC2)),
        ("P1 bit2=0 #UD", evex(0xF1, 0x72, 0x48, 0x58, 0xC2)),
        ("map=0F38 未实现", evex(0xF2, 0x76, 0x48, 0x58, 0xC2)),
        // 0.81.0：op=0x51（EVEX VSQRT* + {er}/{sae}）已实现，旧负例移除（见 ADR 0081 / FVECT26）。
        ("标量 b=1 内存源 #UD", evex(0xF1, 0x76, 0x58, 0x58, 0x06)),
        (
            "标量 b=1 寄存器源 {ru-sae} 超子集",
            evex(0xA1, 0x76, 0x50, 0x58, 0xC2),
        ),
    ] {
        let (c, _, s) = run_with(&code, |c, _| c.regs[RSI] = DATA);
        assert!(matches!(s, Step::Fault(_)), "{name} 必须 Fault");
        assert!(!c.unsupported_opcodes.is_empty(), "{name} 必须留痕");
    }
    // REX 前缀在 EVEX 前 → #UD，不进报表
    let mut code = vec![0x48];
    code.extend(evex(0xA1, 0x76, 0x50, 0x58, 0xC2));
    let (c, _, s) = run_with(&code, |_, _| {});
    assert!(matches!(s, Step::Fault(_)));
    assert!(c.unsupported_opcodes.is_empty());
}

#[test]
fn evex_ext_regs_boundaries_and_vzero_high_clear() {
    let full = 0xDEAD_BEEF_CAFE_BABE_1234_5678_9ABC_DEF0u128;
    let one = 1.0f32.to_bits() as u128;
    let two = 2.0f32.to_bits() as u128;
    let three = 3.0f32.to_bits() as u128;

    // 62 A1 76 40 58 C2：vaddss xmm16,xmm17(V'=0),xmm18(X̄=0,B̄=1)（L'L=10）
    let (c, _, s) = run_with(&evex(0xA1, 0x76, 0x40, 0x58, 0xC2), |c, _| {
        set_zmm(c, 16, [full, full, full, full]);
        set_zmm(c, 17, [one, full, full, full]);
        set_zmm(c, 18, [two, full, full, full]);
    });
    assert_eq!(s, Step::Halt);
    assert_eq!(c.xmm[16], three, "低 32 位为 1.0+2.0");
    assert_eq!(c.ymm_hi[16], 0, "YMM 高半清零");
    assert_eq!(c.zmm_hi256[16], [0; 2], "ZMM[511:256] 清零");
    assert_eq!(c.ymm_hi[17], full, "第一源高半不被写入");

    // 真机核准：VZEROUPPER 清全部 32 个 ZMM[511:128] 保留全部 XMM[127:0]；
    // VZEROALL 额外清 xmm0..15，但保留 xmm16..31 低 128 位。
    for (name, code) in [
        ("VZEROUPPER", vec![0xC5, 0xF8, 0x77, 0xF4]),
        ("VZEROALL", vec![0xC5, 0xFC, 0x77, 0xF4]),
    ] {
        let (c, _, s) = run_with(&code, |c, _| {
            for i in 0..32 {
                set_zmm(c, i, [one, full, full, full]);
            }
        });
        assert_eq!(s, Step::Halt, "{name}");
        for i in 0..16 {
            assert_eq!(
                c.xmm[i],
                if name == "VZEROALL" { 0 } else { one },
                "{name} zmm{i} 低 128 位"
            );
            assert_eq!(c.ymm_hi[i], 0, "{name} zmm{i} YMM 高半清零");
            assert_eq!(c.zmm_hi256[i], [0; 2], "{name} zmm{i} ZMM[511:256] 清零");
        }
        for i in 16..32 {
            assert_eq!(c.xmm[i], one, "{name} zmm{i} 低 128 位保持");
            assert_eq!(c.ymm_hi[i], 0, "{name} zmm{i} YMM 高半清零");
            assert_eq!(c.zmm_hi256[i], [0; 2], "{name} zmm{i} ZMM[511:256] 清零");
        }
    }
}
