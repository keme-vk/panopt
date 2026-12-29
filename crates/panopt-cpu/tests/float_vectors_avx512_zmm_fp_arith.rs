//! 0.78.0：EVEX.512（512 位 ZMM）打包浮点算术期望值表（PANOPT-FVECT23）
//! 契约 + 全量消费，以及 ZMM 高 256 位建模 / VZEROUPPER / EVEX.128/256 清零锚点（见 ADR 0078）。
//!
//! 表由 `differential/float_vectors_avx512_zmm_fp_arith.py` 生成：独立 Python 精确有理数
//! IEEE-754 RNE 语义模型，再由 `--host-probe` 在真 CPU 上以精确 EVEX 编码字节逐行核对
//! 512 位目的/源向量、k0..k7、64 字节内存与 EFLAGS（600/600 通过）。
//! 行格式：`op|kind|dst|reg|src|mem|aaa|kmask|z|expect|flags`（flags 恒为 `-`）。

use std::path::Path;

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use panopt_cpu::x86::{Step, RSI};
use panopt_cpu::{Cpu, GuestMemory};

const TABLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../differential/float_vectors_avx512_zmm_fp_arith.json"
);
const DIGEST: &str = "0x11036fe2f81b656f";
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
            field("kind"),
            field("dst"),
            field("reg"),
            field("src"),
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
    for (op, kind, dst, reg, src, mem, aaa, kmask, z, expect, flags) in rows {
        s.push_str(&format!(
            "{op}|{kind}|{dst}|{reg}|{src}|{mem}|{aaa}|{kmask}|{z}|{expect}|{flags}\n"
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
    // hex 字符串为小端 512 位整数：最后一个 32 hex 是最低 128 位
    out.reverse();
    out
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

fn variant_info(name: &str) -> (u8, u8) {
    let op = match &name[1..3] {
        "ad" => 0x58,
        "su" => 0x5C,
        "mu" => 0x59,
        "di" => 0x5E,
        "mi" => 0x5D,
        _ => 0x5F,
    };
    let bits = if name.ends_with("ps") { 32u8 } else { 64u8 };
    (op, bits)
}

fn p1_for(bits: u8) -> u8 {
    let w = if bits == 64 { 1u8 } else { 0 };
    let pp = if bits == 32 { 0u8 } else { 1u8 };
    (w << 7) | ((1 ^ 0xf) << 3) | (1 << 2) | pp
}

fn code_for(r: &Row) -> Vec<u8> {
    let (op, bits) = variant_info(&r.0);
    let z = r.8.parse::<u8>().unwrap();
    let aaa = r.6.parse::<u8>().unwrap();
    let b = if r.1 == "bcast" { 1u8 } else { 0 };
    let p2 = (z << 7) | (2 << 5) | (b << 4) | (1 << 3) | aaa;
    let modrm = if r.1 == "reg" { 0xC2 } else { 0x06 };
    evex(0xF1, p1_for(bits), p2, op, modrm)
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
    let dst = split512(&r.2);
    let reg = split512(&r.3);
    let src = split512(&r.4);
    let data = mem_bytes_from_hex(&r.5);
    let aaa = r.6.parse::<usize>().unwrap();
    let kmask = u64::from_str_radix(&r.7, 16).unwrap();
    run_with(&code, |c, m| {
        c.regs[RSI] = DATA;
        c.xmm[0] = dst[0];
        c.ymm_hi[0] = dst[1];
        c.zmm_hi256[0] = [dst[2], dst[3]];
        c.xmm[1] = reg[0];
        c.ymm_hi[1] = reg[1];
        c.zmm_hi256[1] = [reg[2], reg[3]];
        c.xmm[2] = src[0];
        c.ymm_hi[2] = src[1];
        c.zmm_hi256[2] = [src[2], src[3]];
        if aaa != 0 {
            c.kregs[aaa] = kmask;
        }
        m.write_init(DATA, &data).unwrap();
    })
}

#[test]
fn fvect23_schema_digest_and_row_count() {
    let text = std::fs::read_to_string(Path::new(TABLE)).expect("FVECT23 JSON 可读");
    assert_eq!(json_str(&text, "schema").as_deref(), Some("PANOPT-FVECT23"));
    assert_eq!(json_str(&text, "version").as_deref(), Some("0.78.0"));
    let rows = load_rows(&text);
    assert_eq!(rows.len(), COUNT);
    assert_eq!(text.matches("\"op\":").count(), COUNT);
    let digest = format!("0x{:016x}", fnv1a(canonical(&rows).as_bytes()));
    assert_eq!(digest, DIGEST);
    assert_eq!(json_str(&text, "digest").as_deref(), Some(DIGEST));
}

#[test]
fn fvect23_rows_drive_interpreter() {
    let text = std::fs::read_to_string(Path::new(TABLE)).expect("FVECT23 JSON 可读");
    let rows = load_rows(&text);
    for (i, r) in rows.iter().enumerate() {
        let (c, m, s) = exec_row(r);
        assert_eq!(s, Step::Halt, "行 {i} {} {} 必须正常停机", r.0, r.1);
        let want = split512(&r.9);
        assert_eq!(c.xmm[0], want[0], "行 {i} {} {} zmm0[127:0]", r.0, r.1);
        assert_eq!(c.ymm_hi[0], want[1], "行 {i} {} {} zmm0[255:128]", r.0, r.1);
        assert_eq!(
            c.zmm_hi256[0],
            [want[2], want[3]],
            "行 {i} {} {} zmm0[511:256]",
            r.0,
            r.1
        );
        let reg = split512(&r.3);
        let src = split512(&r.4);
        assert_eq!(c.xmm[1], reg[0]);
        assert_eq!(c.ymm_hi[1], reg[1]);
        assert_eq!(c.zmm_hi256[1], [reg[2], reg[3]]);
        assert_eq!(c.xmm[2], src[0]);
        assert_eq!(c.ymm_hi[2], src[1]);
        assert_eq!(c.zmm_hi256[2], [src[2], src[3]]);
        assert_eq!(c.xmm[3], 0);
        assert_eq!(c.ymm_hi[3], 0);
        assert_eq!(c.zmm_hi256[3], [0; 2]);
        let aaa = r.6.parse::<usize>().unwrap();
        let kmask = u64::from_str_radix(&r.7, 16).unwrap();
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
            mem_bytes_from_hex(&r.5).as_slice(),
            "行 {i} 内存不变"
        );
    }
}

#[test]
fn vex_zmm_illegal_forms_fault_and_report() {
    for (name, code) in [
        ("z=1 aaa=0 #UD", evex(0xF1, 0x74, 0xC8, 0x58, 0xC2)),
        ("pp=0 W=1 #UD", evex(0xF1, 0xF4, 0x48, 0x58, 0xC2)),
        ("pp=1 W=0 #UD", evex(0xF1, 0x75, 0x48, 0x58, 0xC2)),
        (
            "pp=2 W=0 标量 L=10 且 z=1 aaa=0 真机 #UD",
            evex(0xF1, 0x76, 0xC8, 0x58, 0xC2),
        ),
        (
            "pp=3 W=1 标量 L=10 内存源且 z=1 aaa=0 真机 #UD",
            evex(0xF1, 0xF7, 0xC8, 0x58, 0x06),
        ),
        ("P1 bit2=0 #UD", evex(0xF1, 0x70, 0x48, 0x58, 0xC2)),
        ("L'L=11 #UD", evex(0xF1, 0x74, 0x68, 0x58, 0xC2)),
        ("map=0F38 #UD/未实现", evex(0xF2, 0x74, 0x48, 0x58, 0xC2)),
        ("V'=0 合法超子集", evex(0xF1, 0x74, 0x40, 0x58, 0xC2)),
        (
            "P0≠0xF1 扩展寄存器合法超子集",
            evex(0xE1, 0x74, 0x48, 0x58, 0xC2),
        ),
        ("op=0x51 未实现", evex(0xF1, 0x74, 0x48, 0x51, 0xC2)),
    ] {
        let (c, _, s) = run_with(&code, |c, _| c.regs[RSI] = DATA);
        assert!(matches!(s, Step::Fault(_)), "{name} 必须 Fault");
        assert!(!c.unsupported_opcodes.is_empty(), "{name} 必须留痕");
    }
    // REX 前缀在 EVEX 前 → #UD，不进报表
    let mut code = vec![0x48];
    code.extend(evex(0xF1, 0x74, 0x48, 0x58, 0xC2));
    let (c, _, s) = run_with(&code, |_, _| {});
    assert!(matches!(s, Step::Fault(_)));
    assert!(c.unsupported_opcodes.is_empty());
}

#[test]
fn vex_zmm_boundaries_evex128_256_clear_high_and_vzeroupper() {
    let full = 0xDEAD_BEEF_CAFE_BABE_1234_5678_9ABC_DEF0u128;
    let one = 1.0f32.to_bits() as u128;
    let two = 2.0f32.to_bits() as u128;
    let three = 3.0f32.to_bits() as u128;

    // EVEX.128 / EVEX.256 写目的同步清 ZMM[511:256]（真机核准）
    for (name, p2, lanes) in [("L'L=00", 0x08u8, 4usize), ("L'L=01", 0x28u8, 8usize)] {
        let (c, _, s) = run_with(&evex(0xF1, 0x74, p2, 0x58, 0xC2), |c, _| {
            c.xmm[0] = full;
            c.ymm_hi[0] = full;
            c.zmm_hi256[0] = [full, full];
            for i in 0..lanes {
                let shift = ((i % 4) * 32) as u32;
                if i < 4 {
                    c.xmm[1] |= one << shift;
                    c.xmm[2] |= two << shift;
                } else {
                    c.ymm_hi[1] |= one << shift;
                    c.ymm_hi[2] |= two << shift;
                }
            }
        });
        assert_eq!(s, Step::Halt, "{name}");
        assert_eq!(c.zmm_hi256[0], [0; 2], "{name} 清 ZMM[511:256]");
        let want = three | (three << 32) | (three << 64) | (three << 96);
        assert_eq!(c.xmm[0], want, "{name} 低 128 位");
        assert_eq!(
            c.ymm_hi[0],
            if lanes == 8 { want } else { 0 },
            "{name} 高 128 位"
        );
    }

    // VZEROUPPER（C5 F8 77）清 ZMM[511:128]，保留 XMM[127:0]
    let (c, _, s) = run_with(&[0xC5, 0xF8, 0x77, 0xF4], |c, _| {
        c.xmm[0] = full;
        c.ymm_hi[0] = full;
        c.zmm_hi256[0] = [full, full];
        c.xmm[1] = full;
        c.ymm_hi[1] = full;
        c.zmm_hi256[1] = [full, full];
    });
    assert_eq!(s, Step::Halt);
    assert_eq!(c.xmm[0], full);
    assert_eq!(c.ymm_hi[0], 0);
    assert_eq!(c.zmm_hi256[0], [0; 2]);
    assert_eq!(c.xmm[1], full);
    assert_eq!(c.ymm_hi[1], 0);
    assert_eq!(c.zmm_hi256[1], [0; 2]);

    // b=1 且寄存器源时真机忽略 b 位，按普通寄存器源打包执行
    let (c, _, s) = run_with(&evex(0xF1, 0x74, 0x58, 0x58, 0xC2), |c, _| {
        c.xmm[1] = one | (one << 32) | (one << 64) | (one << 96);
        c.ymm_hi[1] = one | (one << 32) | (one << 64) | (one << 96);
        c.zmm_hi256[1] = [one | (one << 32) | (one << 64) | (one << 96); 2];
        c.xmm[2] = two | (two << 32) | (two << 64) | (two << 96);
        c.ymm_hi[2] = two | (two << 32) | (two << 64) | (two << 96);
        c.zmm_hi256[2] = [two | (two << 32) | (two << 64) | (two << 96); 2];
    });
    assert_eq!(s, Step::Halt);
    let want = three | (three << 32) | (three << 64) | (three << 96);
    assert_eq!(c.xmm[0], want);
    assert_eq!(c.ymm_hi[0], want);
    assert_eq!(c.zmm_hi256[0], [want, want]);
}
