//! 0.81.0：EVEX `VSQRT*`（0x51）+ `{er}/{sae}` 静态舍入期望值表（PANOPT-FVECT26）
//! 契约 + 全量消费，以及非法形态与舍入模式边界（见 ADR 0081）。
//!
//! 表由 `differential/float_vectors_avx512_sqrt_er.py` 生成：独立 Python 精确有理数
//! 整数平方根 + RNE/RD/RU/RZ 四种舍入模型，再由 `--host-probe` 在真 CPU 上以精确
//! EVEX 编码字节逐行核对全部 32 个 zmm0..31、k0..k7、64 字节内存与 EFLAGS（600/600）。
//! 行格式：`op|mode|ll|b|dst|vvvv|rm|src|dst_in|vvvv_in|rm_in|mem|aaa|kmask|z|expect|flags`。

use std::path::Path;

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use panopt_cpu::x86::{Step, RSI};
use panopt_cpu::{Cpu, GuestMemory};

const TABLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../differential/float_vectors_avx512_sqrt_er.json"
);
const DIGEST: &str = "0x8d566bd02dc5d70e";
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
            field("ll"),
            field("b"),
            field("dst"),
            field("vvvv"),
            field("rm"),
            field("src"),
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
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
            r.0,
            r.1,
            r.2,
            r.3,
            r.4,
            r.5,
            r.6,
            r.7,
            r.8,
            r.9,
            r.10,
            r.11,
            r.12,
            r.13,
            r.14,
            r.15,
            r.16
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

fn run_with(
    code: &[u8],
    init: impl FnOnce(&mut Cpu, &mut GuestMemory),
) -> (Cpu, GuestMemory, Step) {
    let mut m = GuestMemory::new(0x0010_0000, 0x0001_0000);
    m.map(0x1000, 0x1000, Prot::RX, "code").unwrap();
    m.map(DATA, 0x1000, Prot::RW, "data").unwrap();
    m.write_init(0x1000, code).unwrap();
    let mut c = Cpu::new();
    c.rip = 0x1000;
    c.flags = INIT_FLAGS;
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

fn code_for(r: &Row) -> Vec<u8> {
    let (pp, w) = match r.1.as_str() {
        "PS" => (0u8, 0u8),
        "PD" => (1, 1),
        "SS" => (2, 0),
        _ => (3, 1),
    };
    let ll: u8 = r.2.parse().unwrap();
    let b: u8 = r.3.parse().unwrap();
    let dst: u8 = r.4.parse().unwrap();
    let vvvv: u8 = r.5.parse().unwrap();
    let rm: u8 = r.6.parse().unwrap();
    let aaa: u8 = r.12.parse().unwrap();
    let z: u8 = r.14.parse().unwrap();
    let mut p0 = 0xF1u8;
    if dst & 8 != 0 {
        p0 &= !0x80;
    }
    if dst & 16 != 0 {
        p0 &= !0x10;
    }
    if r.7 == "reg" {
        if rm & 16 != 0 {
            p0 &= !0x40;
        }
        if rm & 8 != 0 {
            p0 &= !0x20;
        }
    }
    let p1 = (w << 7) | (((vvvv & 15) ^ 0xF) << 3) | (1 << 2) | pp;
    let p2 = (z << 7) | (ll << 5) | (b << 4) | (if vvvv & 16 != 0 { 0 } else { 0x08 }) | aaa;
    let modrm = if r.7 == "mem" {
        0x06 | ((dst & 7) << 3)
    } else {
        0xC0 | ((dst & 7) << 3) | (rm & 7)
    };
    evex(p0, p1, p2, 0x51, modrm)
}

fn hex_bytes(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex 位模式"))
        .collect()
}

fn exec_row(r: &Row) -> (Cpu, GuestMemory, Step) {
    let code = code_for(r);
    let dst: usize = r.4.parse().unwrap();
    let vvvv: usize = r.5.parse().unwrap();
    let rm: usize = r.6.parse().unwrap();
    let aaa = r.12.parse::<usize>().unwrap();
    let kmask = u64::from_str_radix(&r.13, 16).unwrap();
    run_with(&code, |c, m| {
        c.regs[RSI] = DATA;
        set_zmm(c, dst, split512(&r.8));
        set_zmm(c, vvvv, split512(&r.9));
        if r.7 == "reg" {
            set_zmm(c, rm, split512(&r.10));
        }
        if aaa != 0 {
            c.kregs[aaa] = kmask;
        }
        m.write_init(DATA, &hex_bytes(&r.11)).unwrap();
    })
}

#[test]
fn fvect26_schema_digest_and_row_count() {
    let text = std::fs::read_to_string(Path::new(TABLE)).expect("FVECT26 JSON 可读");
    assert_eq!(json_str(&text, "schema").as_deref(), Some("PANOPT-FVECT26"));
    assert_eq!(json_str(&text, "version").as_deref(), Some("0.81.0"));
    let rows = load_rows(&text);
    assert_eq!(rows.len(), COUNT);
    assert_eq!(text.matches("\"op\":").count(), COUNT);
    let digest = format!("0x{:016x}", fnv1a(canonical(&rows).as_bytes()));
    assert_eq!(digest, DIGEST);
    assert_eq!(json_str(&text, "digest").as_deref(), Some(DIGEST));
}

#[test]
fn fvect26_rows_drive_interpreter() {
    let text = std::fs::read_to_string(Path::new(TABLE)).expect("FVECT26 JSON 可读");
    let rows = load_rows(&text);
    for (i, r) in rows.iter().enumerate() {
        let dst: usize = r.4.parse().unwrap();
        let vvvv: usize = r.5.parse().unwrap();
        let rm: usize = r.6.parse().unwrap();
        let (c, m, s) = exec_row(r);
        assert_eq!(s, Step::Halt, "行 {i} {} {} 必须正常停机", r.0, r.7);
        let want = split512(&r.15);
        assert_eq!(get_zmm(&c, dst), want, "行 {i} {} zmm{dst} 512 位", r.0);
        for reg in 0..32 {
            if reg == dst {
                continue;
            }
            let expect = if reg == vvvv {
                split512(&r.9)
            } else if r.7 == "reg" && reg == rm {
                split512(&r.10)
            } else {
                [0; 4]
            };
            assert_eq!(get_zmm(&c, reg), expect, "行 {i} 非目的 zmm{reg} 不改写");
        }
        let aaa = r.12.parse::<usize>().unwrap();
        let kmask = u64::from_str_radix(&r.13, 16).unwrap();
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
            hex_bytes(&r.11).as_slice(),
            "行 {i} 内存不变"
        );
    }
}

#[test]
fn evex_sqrt_illegal_forms_fault_and_report() {
    for (name, code) in [
        (
            "打包 L'L=11 非 {er} #UD",
            evex(0xF1, 0x7C, 0x68, 0x51, 0xC2),
        ),
        ("z=1 aaa=0 #UD", evex(0xF1, 0x76, 0xC8, 0x51, 0xC2)),
        ("pp=2 W=1 #UD", evex(0xF1, 0xF6, 0x48, 0x51, 0xC2)),
        ("pp=0 W=1 #UD", evex(0xF1, 0xFC, 0x48, 0x51, 0xC2)),
        ("P1 bit2=0 #UD", evex(0xF1, 0x78, 0x48, 0x51, 0xC2)),
        ("map=0F38 未实现", evex(0xF2, 0x7C, 0x48, 0x51, 0xC2)),
        ("打包 V'=0 #UD", evex(0xF1, 0x74, 0x40, 0x51, 0xC2)),
        ("打包 vvvv≠1111b #UD", evex(0xF1, 0x6C, 0x48, 0x51, 0xC2)),
        ("标量 b=1 内存源 #UD", evex(0xF1, 0x76, 0x58, 0x51, 0x06)),
    ] {
        let (c, _, s) = run_with(&code, |c, _| c.regs[RSI] = DATA);
        assert!(matches!(s, Step::Fault(_)), "{name} 必须 Fault");
        assert!(!c.unsupported_opcodes.is_empty(), "{name} 必须留痕");
    }
    // REX 前缀在 EVEX 前 → #UD，不进报表
    let mut code = vec![0x48];
    code.extend(evex(0xF1, 0x7C, 0x38, 0x51, 0xC2));
    let (c, _, s) = run_with(&code, |_, _| {});
    assert!(matches!(s, Step::Fault(_)));
    assert!(c.unsupported_opcodes.is_empty());
}

#[test]
fn evex_sqrt_er_rounding_and_scalar_boundaries() {
    let two = 2.0f64.to_bits() as u128;
    let two_pd = two | (two << 64);
    let top = 0xDEAD_BEEF_CAFE_BABE_1234_5678_9ABC_DEF0u128;
    // 62 F1 EF (38/58/78) 51 C1：vsqrtsd xmm0,xmm1,xmm1{rn/rd/ru/rz-sae}
    for (ll, want) in [
        (0u8, 0x3FF6_A09E_667F_3BCDu64), // RNE
        (1, 0x3FF6_A09E_667F_3BCC),      // RD / RZ
        (2, 0x3FF6_A09E_667F_3BCD),      // RU
        (3, 0x3FF6_A09E_667F_3BCC),      // RZ
    ] {
        let p2 = (ll << 5) | 0x18;
        let (c, _, s) = run_with(&evex(0xF1, 0xEF, p2, 0x51, 0xC1), |c, _| {
            set_zmm(c, 1, [two, 0, 0, 0]);
            set_zmm(c, 2, [top, top, top, top]);
            set_zmm(c, 0, [top, top, top, top]);
        });
        assert_eq!(s, Step::Halt, "vsqrtsd {{er}} ll={ll}");
        assert_eq!(c.xmm[0] as u64, want, "vsqrtsd {{er}} ll={ll} 舍入结果");
        assert_eq!(c.xmm[0] >> 64, top >> 64, "XMM[127:64] 取自第一源");
        assert_eq!(c.ymm_hi[0], 0, "YMM 高半清零");
        assert_eq!(c.zmm_hi256[0], [0; 2], "ZMM[511:256] 清零");
    }
    // 打包 {er} 强制 512 位且写入全部 8 个 f64 lane
    let (c, _, s) = run_with(&evex(0xF1, 0xFD, 0x38, 0x51, 0xC2), |c, _| {
        set_zmm(c, 2, [two_pd; 4]);
    });
    assert_eq!(s, Step::Halt);
    let halves = [c.xmm[0], c.ymm_hi[0], c.zmm_hi256[0][0], c.zmm_hi256[0][1]];
    let want_half = 0x3FF6_A09E_667F_3BCCu128 | (0x3FF6_A09E_667F_3BCCu128 << 64);
    for half in &halves {
        assert_eq!(*half, want_half, "打包 {{rd-sae}} 512 位 lane");
    }
}
