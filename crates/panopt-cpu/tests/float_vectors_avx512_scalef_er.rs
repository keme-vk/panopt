//! 0.82.0：EVEX map=0F38 `VSCALEF*`（`0x2C`/`0x2D`）+ `{er}/{sae}` 静态舍入期望值表
//! （PANOPT-FVECT27）契约 + 全量消费，以及非法形态与舍入模式边界（见 ADR 0082）。
//!
//! 表由 `differential/float_vectors_avx512_scalef_er.py` 生成：独立 Python 精确有理数
//! 整数缩放 + floor 指数转换 + RNE/RD/RU/RZ 四种舍入模型，再由 `--host-probe` 在真 CPU 上
//! 以精确 EVEX 编码字节逐行核对全部 32 个 zmm0..31、k0..k7、64 字节内存与 EFLAGS（600/600）。
//! 行格式：`op|mode|ll|b|dst|vvvv|rm|src|dst_in|vvvv_in|rm_in|mem|aaa|kmask|z|expect|flags`。

use std::path::Path;

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use panopt_cpu::x86::{Step, RSI};
use panopt_cpu::{Cpu, GuestMemory};

const TABLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../differential/float_vectors_avx512_scalef_er.json"
);
const DIGEST: &str = "0x308a74642f121eeb";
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
    let w: u8 = if r.1 == "PD" || r.1 == "SD" { 1 } else { 0 };
    let op: u8 = if r.1 == "PS" || r.1 == "PD" {
        0x2c
    } else {
        0x2d
    };
    let ll: u8 = r.2.parse().unwrap();
    let b: u8 = r.3.parse().unwrap();
    let dst: u8 = r.4.parse().unwrap();
    let vvvv: u8 = r.5.parse().unwrap();
    let rm: u8 = r.6.parse().unwrap();
    let aaa: u8 = r.12.parse().unwrap();
    let z: u8 = r.14.parse().unwrap();
    let mut p0 = 0xF2u8;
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
    let p1 = (w << 7) | (((vvvv & 15) ^ 0xF) << 3) | (1 << 2) | 0x01;
    let p2 = (z << 7) | (ll << 5) | (b << 4) | (if vvvv & 16 != 0 { 0 } else { 0x08 }) | aaa;
    let modrm = if r.7 == "mem" {
        0x06 | ((dst & 7) << 3)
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
fn fvect27_schema_digest_and_row_count() {
    let text = std::fs::read_to_string(Path::new(TABLE)).expect("FVECT27 JSON 可读");
    assert_eq!(json_str(&text, "schema").as_deref(), Some("PANOPT-FVECT27"));
    assert_eq!(json_str(&text, "version").as_deref(), Some("0.82.0"));
    let rows = load_rows(&text);
    assert_eq!(rows.len(), COUNT);
    assert_eq!(text.matches("\"op\":").count(), COUNT);
    let digest = format!("0x{:016x}", fnv1a(canonical(&rows).as_bytes()));
    assert_eq!(digest, DIGEST);
    assert_eq!(json_str(&text, "digest").as_deref(), Some(DIGEST));
}

#[test]
fn fvect27_rows_drive_interpreter() {
    let text = std::fs::read_to_string(Path::new(TABLE)).expect("FVECT27 JSON 可读");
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
fn evex_scalef_illegal_forms_fault_and_report() {
    for (name, code) in [
        (
            "打包 L'L=11 非 {er} #UD",
            evex(0xF2, 0x75, 0x68, 0x2C, 0xC2),
        ),
        ("z=1 aaa=0 #UD", evex(0xF2, 0x75, 0xC8, 0x2D, 0xC2)),
        ("pp=0 #UD", evex(0xF2, 0x74, 0x48, 0x2C, 0xC2)),
        ("pp=2 #UD", evex(0xF2, 0x76, 0x48, 0x2C, 0xC2)),
        ("pp=3 #UD", evex(0xF2, 0x77, 0x48, 0x2C, 0xC2)),
        ("P1 bit2=0 #UD", evex(0xF2, 0x70, 0x48, 0x2C, 0xC2)),
        ("map=0F3A 未实现", evex(0xF3, 0x75, 0x48, 0x2C, 0xC2)),
        ("标量 b=1 内存源 #UD", evex(0xF2, 0x75, 0x58, 0x2D, 0x06)),
    ] {
        let (c, _, s) = run_with(&code, |c, _| c.regs[RSI] = DATA);
        assert!(matches!(s, Step::Fault(_)), "{name} 必须 Fault");
        assert!(!c.unsupported_opcodes.is_empty(), "{name} 必须留痕");
    }
    // REX 前缀在 EVEX 前 → #UD，不进报表
    let mut code = vec![0x48];
    code.extend(evex(0xF2, 0x75, 0x38, 0x2C, 0xC2));
    let (c, _, s) = run_with(&code, |_, _| {});
    assert!(matches!(s, Step::Fault(_)));
    assert!(c.unsupported_opcodes.is_empty());
}

#[test]
fn evex_scalef_er_rounding_and_scalar_boundaries() {
    let top = 0xDEAD_BEEF_CAFE_BABE_1234_5678_9ABC_DEF0u128;
    // 62 F2 75 (08/28/48/68) 2C C2：vscalefps zmm0,zmm2,zmm1{rn/rd/ru/rz-sae}
    // lane0 = 0x00800003 * 2^-1（正次正规半进位），lane1 = 0x80800003 * 2^-1（负次正规），
    // lane2 = f32::MAX * 2^1（溢出边界），lane3 = (1+2^-23) * 2^0（精确）。
    for (ll, want) in [
        (0u8, [0x0040_0002u64, 0x8040_0002, 0x7F80_0000, 0x3F80_0001]), // RNE
        (1, [0x0040_0001, 0x8040_0002, 0x7F7F_FFFF, 0x3F80_0001]),      // RD
        (2, [0x0040_0002, 0x8040_0001, 0x7F80_0000, 0x3F80_0001]),      // RU
        (3, [0x0040_0001, 0x8040_0001, 0x7F7F_FFFF, 0x3F80_0001]),      // RZ
    ] {
        let p2 = (ll << 5) | 0x18;
        let a = [0x0080_0003u64, 0x8080_0003, 0x7F7F_FFFF, 0x3F80_0001];
        let mut z = [0u128; 4];
        for (i, &aa) in a.iter().enumerate() {
            z[0] |= (aa as u128) << (i * 32);
        }
        let mut e = [0u128; 4];
        let exp = [0xBF80_0000u64, 0xBF80_0000, 0x3F80_0000, 0x3F00_0000];
        for (i, &v) in exp.iter().enumerate() {
            e[0] |= (v as u128) << (i * 32);
        }
        let (c, _, s) = run_with(&evex(0xF2, 0x75, p2, 0x2C, 0xC2), |c, _| {
            set_zmm(c, 1, [z[0], top, top, top]);
            set_zmm(c, 2, [e[0], top, top, top]);
        });
        assert_eq!(s, Step::Halt, "vscalefps {{er}} ll={ll}");
        let lanes = [
            (c.xmm[0] as u32) as u64,
            ((c.xmm[0] >> 32) as u32) as u64,
            ((c.xmm[0] >> 64) as u32) as u64,
            ((c.xmm[0] >> 96) as u32) as u64,
        ];
        assert_eq!(lanes, want, "vscalefps {{er}} ll={ll} 舍入结果");
    }
    // 标量 `vscalefss xmm0{k1}{z}, xmm1, xmm2`：只写低 32 位，高位取自第一源，
    // ZMM[511:128] 清零；k1=0 归零，k1=1 按精确缩放写入。
    let (c, _, s) = run_with(&evex(0xF2, 0x75, 0x99, 0x2D, 0xC2), |c, _| {
        set_zmm(c, 1, [0xAAAA_AAAA_3F80_0001u128, top, top, top]);
        set_zmm(c, 2, [0x5555_5555_4000_0000u128, top, top, top]);
        c.kregs[1] = 1;
    });
    assert_eq!(s, Step::Halt);
    assert_eq!(
        c.xmm[0], 0xAAAA_AAAA_4080_0001u128,
        "标量 k1=1 缩放且高位取第一源"
    );
    assert_eq!(c.ymm_hi[0], 0, "YMM 高半清零");
    assert_eq!(c.zmm_hi256[0], [0; 2], "ZMM[511:256] 清零");
}
