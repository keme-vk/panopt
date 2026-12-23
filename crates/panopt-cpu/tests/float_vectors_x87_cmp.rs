//! 0.60.0：x87 比较/条件码 + FILD/FIST/FISTTP 期望值表（PANOPT-FVECT6）契约 + 解释器全量消费。
//!
//! 表由 `differential/float_vectors_x87_cmp.py` 生成：独立 Python 模型复算；
//! 另经 `--host-probe` 在真机 x87（gcc 内联 asm）上逐行执行比对
//! 「结果 + 状态字 x87_sw&0x47FF + EFLAGS&0x8D5」，6483/6483 一致（ADR 0060）。
//! 纯数据 JSON，零外部 crate，本文件手工 JSON 子集解析。
//!
//! 行格式（7 字段）：`op|a|b|cw|expect|flags|extra`
//! - flags = 状态字 `x87_sw & 0x47FF`（屏蔽 TOP 0x3800）；
//! - extra = FCMOV 行的 EFLAGS 十六进制（其余 `-`）；
//! - fcomi 系 expect = `EFLAGS & 0x8D5`（CF|PF|AF|ZF|SF|OF），其余 expect 为结果位模式或 `-`。

use std::path::Path;

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use panopt_cpu::x86::Step;
use panopt_cpu::{Cpu, GuestMemory};

const TABLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../differential/float_vectors_x87_cmp.json"
);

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

type Row = (String, String, String, String, String, String, String);

/// 解析全部行（`op|a|b|cw|expect|flags|extra` 七元组）。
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
            field("a"),
            field("b"),
            field("cw"),
            field("expect"),
            field("flags"),
            field("extra"),
        ));
        rest = &rest[end..];
    }
    out
}

fn canonical(rows: &[Row]) -> String {
    let mut s = String::new();
    for (op, a, b, cw, e, f, x) in rows {
        s.push_str(&format!("{op}|{a}|{b}|{cw}|{e}|{f}|{x}\n"));
    }
    s
}

fn hex_u128(s: &str) -> u128 {
    u128::from_str_radix(s, 16).expect("hex 位模式")
}

const DATA_BASE: u64 = 0x2000;

/// `[rbx+disp]` 的 ModRM（x87 的 reg 字段是 opcode 扩展）。
fn mrm(reg: u8, disp: u8) -> Vec<u8> {
    if disp == 0 {
        vec![(reg << 3) | 3]
    } else {
        vec![0x40 | (reg << 3) | 3, disp]
    }
}

fn put_hex(data: &mut [u8], off: usize, hex: &str) {
    let n = hex.len() / 2;
    let v = hex_u128(hex);
    let bytes = v.to_le_bytes();
    data[off..off + n].copy_from_slice(&bytes[..n]);
}

/// 构造一行 FVECT6 的执行程序与数据。
/// 数据布局：a@+0x00，b@+0x10，out@+0x20，cw@+0x40。
fn build_program(op: &str, a: &str, b: &str, cw_hex: &str) -> (Vec<u8>, Vec<u8>) {
    let cw = u16::from_str_radix(cw_hex, 16).expect("cw hex");
    let mut data = vec![0u8; 0x60];
    data[0x40..0x42].copy_from_slice(&cw.to_le_bytes());
    // 公共前缀：FINIT（DB E3）；FLDCW [rbx+0x40]（D9 /5）。
    let mut code: Vec<u8> = vec![0xDB, 0xE3];
    code.push(0xD9);
    code.extend(mrm(5, 0x40));

    match op {
        "fcom" | "fucom" | "fcomi" | "fucomi" | "fcomip" | "fucomip" => {
            put_hex(&mut data, 0x00, a);
            put_hex(&mut data, 0x10, b);
            // 先压 b 再压 a → ST(0)=a、ST(1)=b。
            code.push(0xDB);
            code.extend(mrm(5, 0x10));
            code.push(0xDB);
            code.extend(mrm(5, 0x00));
            let ob: [u8; 2] = match op {
                "fcom" => [0xD8, 0xD1],
                "fucom" => [0xDD, 0xE1],
                "fcomi" => [0xDB, 0xF1],
                "fucomi" => [0xDB, 0xE9],
                "fcomip" => [0xDF, 0xF1],
                _ => [0xDF, 0xE9],
            };
            code.extend_from_slice(&ob);
            code.extend_from_slice(&[0xDF, 0xE0]); // FNSTSW AX
        }
        "ftst" | "fxam" => {
            if a != "-" {
                put_hex(&mut data, 0x00, a);
                code.push(0xDB);
                code.extend(mrm(5, 0x00));
            }
            code.extend_from_slice(if op == "ftst" {
                &[0xD9, 0xE4]
            } else {
                &[0xD9, 0xE5]
            });
            code.extend_from_slice(&[0xDF, 0xE0]);
        }
        "fild16" | "fild32" | "fild64" => {
            put_hex(&mut data, 0x00, a);
            match op {
                "fild16" => {
                    code.push(0xDF);
                    code.extend(mrm(0, 0x00));
                }
                "fild32" => {
                    code.push(0xDB);
                    code.extend(mrm(0, 0x00));
                }
                _ => {
                    code.push(0xDF);
                    code.extend(mrm(5, 0x00));
                }
            }
            code.extend_from_slice(&[0xDF, 0xE0]); // FNSTSW AX
            code.push(0xDB);
            code.extend(mrm(7, 0x20)); // FSTP m80 out
        }
        _ if op.starts_with("fist") => {
            put_hex(&mut data, 0x00, a);
            code.push(0xDB);
            code.extend(mrm(5, 0x00));
            let (o, r): (u8, u8) = match op {
                "fist16" => (0xDF, 2),
                "fistp16" => (0xDF, 3),
                "fisttp16" => (0xDF, 1),
                "fist32" => (0xDB, 2),
                "fistp32" => (0xDB, 3),
                "fisttp32" => (0xDB, 1),
                "fistp64" => (0xDF, 7),
                "fisttp64" => (0xDD, 1),
                other => panic!("未知 fist op: {other}"),
            };
            code.push(o);
            code.extend(mrm(r, 0x20));
            code.extend_from_slice(&[0xDF, 0xE0]); // FNSTSW AX
        }
        _ if op.starts_with("fcmov") => {
            put_hex(&mut data, 0x00, a);
            put_hex(&mut data, 0x10, b);
            code.push(0xDB);
            code.extend(mrm(5, 0x10));
            code.push(0xDB);
            code.extend(mrm(5, 0x00));
            let ob: [u8; 2] = match op {
                "fcmovb" => [0xDA, 0xC1],
                "fcmove" => [0xDA, 0xC9],
                "fcmovbe" => [0xDA, 0xD1],
                "fcmovu" => [0xDA, 0xD9],
                "fcmovnb" => [0xDB, 0xC1],
                "fcmovne" => [0xDB, 0xC9],
                "fcmovnbe" => [0xDB, 0xD1],
                "fcmovnu" => [0xDB, 0xD9],
                other => panic!("未知 fcmov op: {other}"),
            };
            code.extend_from_slice(&ob);
            code.extend_from_slice(&[0xDF, 0xE0]); // FNSTSW AX
            code.push(0xDB);
            code.extend(mrm(7, 0x20)); // FSTP m80 out
        }
        other => panic!("未知 op: {other}"),
    }
    code.push(0xF4); // HLT
    (code, data)
}

fn setup(code: &[u8], data: &[u8]) -> (Cpu, GuestMemory) {
    let mut m = GuestMemory::new(0x0010_0000, 0x0001_0000);
    m.map(0x1000, 0x1000, Prot::RX, "code").unwrap();
    m.map(DATA_BASE, 0x1000, Prot::RW, "data").unwrap();
    m.write_init(0x1000, code).unwrap();
    m.write(DATA_BASE, data).unwrap();
    let mut c = Cpu::new();
    c.rip = 0x1000;
    c.regs[3] = DATA_BASE; // RBX = 数据基址
    (c, m)
}

fn run_cpu(mut c: Cpu, mut m: GuestMemory) -> (Cpu, GuestMemory) {
    let mut meter = BudgetMeter::new(Budget {
        fuel: 1_000_000,
        wall_ms: 10_000,
        mem_bytes: 1 << 20,
    });
    let (_, s) = c.run(&mut m, &mut meter, 100_000);
    assert_eq!(s, Step::Halt, "程序应正常 HLT");
    (c, m)
}

fn run_prog(code: &[u8], data: &[u8]) -> (Cpu, GuestMemory) {
    let (c, m) = setup(code, data);
    run_cpu(c, m)
}

#[test]
fn float_vectors_x87_cmp_schema_and_digest() {
    let text =
        std::fs::read_to_string(Path::new(TABLE)).expect("float_vectors_x87_cmp.json 必须在册");
    assert_eq!(json_str(&text, "schema").as_deref(), Some("PANOPT-FVECT6"));
    assert_eq!(json_str(&text, "version").as_deref(), Some("0.60.0"));
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 6483, "FVECT6 全量行数");
    let digest = format!("0x{:016x}", fnv1a(canonical(&rows).as_bytes()));
    assert_eq!(json_str(&text, "digest").as_deref(), Some(digest.as_str()));

    let count = |op: &str| rows.iter().filter(|r| r.0 == op).count();
    // 比较类：27 值池全组合 729 行 × 6 op。
    for op in ["fcom", "fucom", "fcomi", "fucomi", "fcomip", "fucomip"] {
        assert_eq!(count(op), 729, "{op}");
    }
    assert_eq!(count("ftst"), 30);
    assert_eq!(count("fxam"), 31, "30 值 + 空栈 1");
    assert_eq!(count("fild16"), 12);
    assert_eq!(count("fild32"), 10);
    assert_eq!(count("fild64"), 10);
    // FIST 家族：57 值池 × 4 rc = 228 行/形态（FIST m64 不存在）。
    for op in [
        "fist16", "fist32", "fistp16", "fistp32", "fistp64", "fisttp16", "fisttp32", "fisttp64",
    ] {
        assert_eq!(count(op), 228, "{op}");
    }
    for op in [
        "fcmovb", "fcmove", "fcmovbe", "fcmovu", "fcmovnb", "fcmovne", "fcmovnbe", "fcmovnu",
    ] {
        assert_eq!(count(op), 24, "{op}");
    }
}

#[test]
fn x87_cmp_matches_fvect6_table() {
    let text =
        std::fs::read_to_string(Path::new(TABLE)).expect("float_vectors_x87_cmp.json 必须在册");
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 6483);

    let mut out16 = [0u8; 16];
    for (op, a, b, cw_hex, expect, flags_hex, extra) in &rows {
        let flags = u16::from_str_radix(flags_hex, 16).expect("flags hex");
        let (code, data) = build_program(op, a, b, cw_hex);
        let (mut c, m) = setup(&code, &data);
        if op.starts_with("fcmov") {
            c.flags = u64::from_str_radix(extra, 16).expect("eflags hex");
        }
        let (c, m) = run_cpu(c, m);
        assert_eq!(c.regs[0] >> 16, 0, "{op} FNSTSW AX 不得改高位");
        let captured = (c.regs[0] & 0xFFFF) as u16;
        match op.as_str() {
            "fcom" | "fucom" | "ftst" | "fxam" => {
                assert_eq!(captured & 0x47FF, flags, "{op} a={a} b={b}: 状态字不符");
            }
            "fcomi" | "fucomi" | "fcomip" | "fucomip" => {
                assert_eq!(captured & 0x47FF, flags, "{op} a={a} b={b}: 状态字不符");
                let ef = u16::from_str_radix(expect, 16).expect("eflags hex");
                assert_eq!(
                    (c.flags & 0x8D5) as u16,
                    ef,
                    "{op} a={a} b={b}: EFLAGS 不符"
                );
            }
            _ if op.starts_with("fild") || op.starts_with("fcmov") => {
                assert_eq!(captured & 0x47FF, flags, "{op} a={a} b={b}: 状态字不符");
                m.read(DATA_BASE + 0x20, &mut out16).unwrap();
                let got = u128::from_le_bytes(out16) & ((1u128 << 80) - 1);
                assert_eq!(
                    got,
                    hex_u128(expect),
                    "{op} a={a} b={b} cw={cw_hex}: 结果不符"
                );
            }
            _ if op.starts_with("fist") => {
                assert_eq!(
                    captured & 0x47FF,
                    flags,
                    "{op} a={a} cw={cw_hex}: 状态字不符"
                );
                m.read(DATA_BASE + 0x20, &mut out16).unwrap();
                let got = match op.as_str() {
                    "fist16" | "fistp16" | "fisttp16" => {
                        u16::from_le_bytes([out16[0], out16[1]]) as u128
                    }
                    "fist32" | "fistp32" | "fisttp32" => {
                        u32::from_le_bytes(out16[..4].try_into().unwrap()) as u128
                    }
                    _ => u64::from_le_bytes(out16[..8].try_into().unwrap()) as u128,
                };
                assert_eq!(got, hex_u128(expect), "{op} a={a} cw={cw_hex}: 结果不符");
            }
            other => panic!("未知 op: {other}"),
        }
        if op.starts_with("fcmov") {
            assert_eq!(
                c.flags,
                u64::from_str_radix(extra, 16).unwrap(),
                "FCMOV 不得改 EFLAGS"
            );
            assert_eq!(c.x87_sw & !0x3800, 0, "FCMOV 不得改状态字标志位");
        }
    }
}

fn put80(data: &mut [u8], off: usize, hex: &str) {
    let v = hex_u128(hex);
    data[off..off + 10].copy_from_slice(&v.to_le_bytes()[..10]);
}

fn read80(mem: &GuestMemory, addr: u64) -> u128 {
    let mut buf = [0u8; 16];
    mem.read(addr, &mut buf).unwrap();
    u128::from_le_bytes(buf) & ((1u128 << 80) - 1)
}

fn fld_m80(disp: u8) -> Vec<u8> {
    let mut c = vec![0xDB];
    c.extend(mrm(5, disp));
    c
}

/// 内存比较形态：FCOM/FCOMP m32（D8 /2、/3）与 m64（DC /2、/3），含弹栈与 DE。
#[test]
fn x87_compare_memory_forms() {
    // (op, reg, 内存值字节, 期望 flags, pop?)
    let m32 = 2.0f32.to_le_bytes();
    let m64 = 2.0f64.to_le_bytes();
    let cases: &[(u8, u8, &[u8], u16, bool)] = &[
        (0xD8, 2, &m32, 0x0100, false), // FCOM m32：1.5 < 2.0 → C0（0x47FF 掩掉 TOP）
        (0xD8, 3, &m32, 0x0100, true),  // FCOMP m32：弹栈
        (0xDC, 2, &m64, 0x0100, false), // FCOM m64
        (0xDC, 3, &m64, 0x0100, true),  // FCOMP m64
    ];
    for (op, reg, operand, expect_fl, pop) in cases {
        let mut data = vec![0u8; 0x60];
        put80(&mut data, 0x00, "3FFFC000000000000000"); // 1.5
        data[0x40..0x40 + operand.len()].copy_from_slice(operand);
        let mut code: Vec<u8> = vec![0xDB, 0xE3];
        code.extend(fld_m80(0x00));
        code.push(*op);
        code.push(0x40 | (reg << 3) | 3); // [rbx+0x40]（mod=01, rm=3, disp8=0x40）
        code.push(0x40);
        code.extend_from_slice(&[0xDF, 0xE0]);
        code.push(0xF4);
        let (cpu, _m) = run_prog(&code, &data);
        assert_eq!(
            (cpu.regs[0] & 0xFFFF) as u16 & 0x47FF,
            *expect_fl,
            "op={op:02x} reg={reg} 标志不符"
        );
        assert_eq!(cpu.x87_top, if *pop { 0 } else { 7 }, "弹栈行为");
    }
    // 对照：FCOM m32 2.0 vs 2.0 → 相等（ST0=2.0 先压入）
    let mut data = vec![0u8; 0x60];
    put80(&mut data, 0x00, "40008000000000000000"); // 2.0
    data[0x40..0x44].copy_from_slice(&m32);
    let mut code: Vec<u8> = vec![0xDB, 0xE3];
    code.extend(fld_m80(0x00));
    code.extend_from_slice(&[0xD8, 0x53, 0x40]); // FCOM m32 [rbx+0x40]
    code.extend_from_slice(&[0xDF, 0xE0]);
    code.push(0xF4);
    let (cpu, _m) = run_prog(&code, &data);
    assert_eq!(
        (cpu.regs[0] & 0xFFFF) as u16 & 0x47FF,
        0x4000,
        "相等 → C3=1"
    );
}

/// 寄存器比较形态：FCOM/FCOMP/FUCOM/FUCOMP ST(i)、FCOMPP/FUCOMPP、DC D0+i 别名。
#[test]
fn x87_compare_reg_forms_and_double_pop() {
    // 先压 b=2.0 再压 a=1.0 → ST0=1.0、ST1=2.0；a < b → C0=1。
    let mut data = vec![0u8; 0x60];
    put80(&mut data, 0x00, "3FFF8000000000000000"); // 1.0
    put80(&mut data, 0x10, "40008000000000000000"); // 2.0
    let base: Vec<u8> = {
        let mut c: Vec<u8> = vec![0xDB, 0xE3];
        c.extend(fld_m80(0x10));
        c.extend(fld_m80(0x00));
        c
    };
    // (指令字节, 期望低标志, 弹栈次数)
    let cases: &[([u8; 2], u16, u8)] = &[
        ([0xD8, 0xD1], 0x0100, 0), // FCOM ST(1)（不弹）
        ([0xD8, 0xD9], 0x0100, 1), // FCOMP ST(1)
        ([0xDC, 0xD1], 0x0100, 0), // FCOM ST(1)（DC 别名）
        ([0xDC, 0xD9], 0x0100, 1), // FCOMP ST(1)（DC 别名）
        ([0xDD, 0xE1], 0x0100, 0), // FUCOM ST(1)
        ([0xDD, 0xE9], 0x0100, 1), // FUCOMP ST(1)
        ([0xDE, 0xD9], 0x0100, 2), // FCOMPP（弹 2）
        ([0xDA, 0xE9], 0x0100, 2), // FUCOMPP（弹 2）
    ];
    for (inst, flags, pops) in cases {
        let mut code = base.clone();
        code.extend_from_slice(inst);
        code.extend_from_slice(&[0xDF, 0xE0]);
        code.push(0xF4);
        let (cpu, _m) = run_prog(&code, &data);
        assert_eq!(
            (cpu.regs[0] & 0xFFFF) as u16 & 0x47FF,
            *flags,
            "指令 {inst:02x?} 标志不符"
        );
        assert_eq!(cpu.x87_top, (6 + *pops) & 7, "指令 {inst:02x?} 弹栈次数");
    }
}

/// FCOMI/FUCOMI/FCOMIP/FUCOMIP：EFLAGS 位、C 位不改、I 版本弹栈、QNaN 的 IE 差异。
#[test]
fn x87_comi_variants_flags_and_pop() {
    const ONE: &str = "3FFF8000000000000000";
    const TWO: &str = "40008000000000000000";
    const QNAN: &str = "7FFFC000000000000001";
    // (指令字节, ST0, ST1, 期望 EFLAGS&0x8D5, 期望 sw&0x47FF, pop)
    type ComiCase = ([u8; 2], &'static str, &'static str, u16, u16, bool);
    let cases: &[ComiCase] = &[
        ([0xDB, 0xF1], ONE, TWO, 0x001, 0x0000, false), // FCOMI 1<2 → CF
        ([0xDB, 0xE9], ONE, TWO, 0x001, 0x0000, false), // FUCOMI
        ([0xDF, 0xF1], ONE, TWO, 0x001, 0x0000, true),  // FCOMIP（弹栈）
        ([0xDF, 0xE9], ONE, TWO, 0x001, 0x0000, true),  // FUCOMIP（弹栈）
        ([0xDB, 0xF1], TWO, ONE, 0x000, 0x0000, false), // 大于 → 全 0（AF/SF/OF 也清）
        ([0xDB, 0xF1], ONE, ONE, 0x040, 0x0000, false), // 等于 → ZF
        ([0xDB, 0xF1], QNAN, ONE, 0x045, 0x0001, false), // FCOMI QNaN → 无序 + IE
        ([0xDB, 0xE9], QNAN, ONE, 0x045, 0x0000, false), // FUCOMI QNaN 静默
        ([0xDB, 0xF1], ONE, QNAN, 0x045, 0x0001, false),
        ([0xDB, 0xE9], ONE, QNAN, 0x045, 0x0000, false),
    ];
    for (inst, va, vb, ef_exp, sw_exp, pop) in cases {
        let mut d = vec![0u8; 0x60];
        put80(&mut d, 0x00, va);
        put80(&mut d, 0x10, vb);
        let mut code: Vec<u8> = vec![0xDB, 0xE3];
        code.extend(fld_m80(0x10));
        code.extend(fld_m80(0x00));
        code.extend_from_slice(inst);
        code.extend_from_slice(&[0xDF, 0xE0]);
        code.push(0xF4);
        let (mut c, m) = setup(&code, &d);
        c.flags = 0x8D5; // 全 ALU 位初值 1：验证清 AF/SF/OF 并写 CF/PF/ZF
        let (cpu, _m) = run_cpu(c, m);
        assert_eq!(
            (cpu.flags & 0x8D5) as u16,
            *ef_exp,
            "{inst:02x?} EFLAGS 不符"
        );
        assert_eq!(
            (cpu.regs[0] & 0xFFFF) as u16 & 0x47FF,
            *sw_exp,
            "{inst:02x?} 状态字不符"
        );
        assert_eq!(
            cpu.x87_top,
            if *pop { 7 } else { 6 },
            "{inst:02x?} 弹栈行为"
        );
    }
}

/// FXAM 空栈返回 0101（不 Fault）；FTST 空栈 Fault 且置 IE|SF。
#[test]
fn x87_fxam_empty_and_ftst_empty_fault() {
    // FINIT; FXAM; FNSTSW AX; HLT（不压栈）
    let code = [0xDBu8, 0xE3, 0xD9, 0xE5, 0xDF, 0xE0, 0xF4];
    let (cpu, _m) = run_prog(&code, &[0u8; 0x60]);
    assert_eq!(
        (cpu.regs[0] & 0xFFFF) as u16 & 0x47FF,
        0x4100,
        "空栈 FXAM=0101"
    );
    assert_eq!(cpu.x87_sw & 0x0001, 0, "空栈 FXAM 不置 IE");

    // FINIT; FTST（空栈）→ Fault，状态字置 IE|SF
    let code2 = [0xDBu8, 0xE3, 0xD9, 0xE4, 0xF4];
    let (mut c, mut m) = setup(&code2, &[0u8; 0x60]);
    assert!(matches!(c.step(&mut m), Step::Ok)); // FINIT
    assert!(matches!(c.step(&mut m), Step::Fault(_))); // FTST 空栈
    assert_eq!(c.x87_sw & 0x41, 0x41, "空栈 FTST → IE|SF");
}

/// FCMOVcc：条件真/假与空 ST(i) 的 stack fault（真机：条件为假也置 IE|SF 并 Fault）。
#[test]
fn x87_fcmov_conditions_and_empty_stack_fault() {
    // (指令字节, EFLAGS 初值, 期望结果)
    let cases: &[[u8; 2]] = &[
        [0xDA, 0xC1],
        [0xDA, 0xC9],
        [0xDA, 0xD1],
        [0xDA, 0xD9],
        [0xDB, 0xC1],
        [0xDB, 0xC9],
        [0xDB, 0xD1],
        [0xDB, 0xD9],
    ];
    // 取：条件真 → ST0 变为 ST1；否则保持 ST0。
    let cond_true = |inst: [u8; 2], ef: u64| -> bool {
        let p = |b: u64| ef & b != 0;
        match inst {
            [0xDA, 0xC1] => p(0x1),
            [0xDA, 0xC9] => p(0x40),
            [0xDA, 0xD1] => p(0x1) || p(0x40),
            [0xDA, 0xD9] => p(0x4),
            [0xDB, 0xC1] => !p(0x1),
            [0xDB, 0xC9] => !p(0x40),
            [0xDB, 0xD1] => !p(0x1) && !p(0x40),
            _ => !p(0x4),
        }
    };
    let three = "4000C000000000000000"; // 3.0
    let five = "4000A000000000000000"; // 5.0
    for inst in cases {
        for ef in [0u64, 0x1, 0x40, 0x41, 0x4, 0x44] {
            let mut data = vec![0u8; 0x60];
            put80(&mut data, 0x00, five); // a=5.0
            put80(&mut data, 0x10, three); // b=3.0
            let mut code: Vec<u8> = vec![0xDB, 0xE3];
            code.extend(fld_m80(0x10)); // ST0=3
            code.extend(fld_m80(0x00)); // ST0=5, ST1=3
            code.extend_from_slice(inst);
            code.push(0xDB);
            code.extend(mrm(7, 0x20));
            code.push(0xF4);
            let (mut c, m) = setup(&code, &data);
            c.flags = ef;
            let (cpu, m) = run_cpu(c, m);
            let got = read80(&m, DATA_BASE + 0x20);
            let want = if cond_true(*inst, ef) {
                hex_u128(three)
            } else {
                hex_u128(five)
            };
            assert_eq!(got, want, "inst={inst:02x?} eflags={ef:#x}");
            assert_eq!(cpu.flags, ef, "FCMOV 不得改 EFLAGS");
        }
    }
    // 空 ST(i)：条件真与假都 Fault，且状态字置 IE|SF（真机探针确认）。
    for ef in [0u64, 0x1, 0x40] {
        let mut data = vec![0u8; 0x60];
        put80(&mut data, 0x00, five);
        let mut code: Vec<u8> = vec![0xDB, 0xE3];
        code.extend(fld_m80(0x00)); // 只有 ST(0)，ST(1) 空
        code.extend_from_slice(&[0xDB, 0xC1]); // FCMOVNB
        code.push(0xF4);
        let (mut c, mut m) = setup(&code, &data);
        c.flags = ef;
        assert!(matches!(c.step(&mut m), Step::Ok)); // FINIT
        assert!(matches!(c.step(&mut m), Step::Ok)); // FLD
        assert!(
            matches!(c.step(&mut m), Step::Fault(_)),
            "空 ST(1) 应 Fault"
        );
        assert_eq!(c.x87_sw & 0x41, 0x41, "IE|SF");
    }
}

/// FILD/FIST/FISTP/FISTTP 的内存宽度与弹栈行为（编码路径）。
#[test]
fn x87_fild_fist_forms_and_pop() {
    let mut data = vec![0u8; 0x60];
    data[0x00..0x02].copy_from_slice(&(-12345i16).to_le_bytes());
    data[0x08..0x10].copy_from_slice(&(-9876543210123i64).to_le_bytes());
    put80(&mut data, 0x50, "4001F000000000000000"); // 7.5
    let mut code: Vec<u8> = vec![0xDB, 0xE3];
    // FILD m16 [rbx]（DF /0）；FISTP m16 [rbx+0x30]（DF /3）
    code.extend_from_slice(&[0xDF, 0x03]);
    code.extend_from_slice(&[0xDF, 0x5B, 0x30]);
    // FILD m64 [rbx+0x08]（DF /5）；FISTTP m64 [rbx+0x38]（DD /1）
    code.extend_from_slice(&[0xDF, 0x6B, 0x08]);
    code.extend_from_slice(&[0xDD, 0x4B, 0x38]);
    // FLD m80 7.5；FIST m32（DB /2，不弹栈）；FISTP m32（DB /3，弹栈）
    code.extend(fld_m80(0x50));
    code.extend_from_slice(&[0xDB, 0x53, 0x40]);
    code.extend_from_slice(&[0xDB, 0x5B, 0x44]);
    code.extend_from_slice(&[0xDF, 0xE0]);
    code.push(0xF4);
    let (cpu, m) = run_prog(&code, &data);
    let mut b2 = [0u8; 2];
    m.read(DATA_BASE + 0x30, &mut b2).unwrap();
    assert_eq!(i16::from_le_bytes(b2), -12345, "FILD m16 → FISTP m16 往返");
    let mut b8 = [0u8; 8];
    m.read(DATA_BASE + 0x38, &mut b8).unwrap();
    assert_eq!(
        i64::from_le_bytes(b8),
        -9876543210123,
        "FILD m64 → FISTTP m64"
    );
    let mut b4 = [0u8; 4];
    m.read(DATA_BASE + 0x40, &mut b4).unwrap();
    assert_eq!(i32::from_le_bytes(b4), 8, "FIST m32 7.5 RNE → 8（不弹栈）");
    m.read(DATA_BASE + 0x44, &mut b4).unwrap();
    assert_eq!(
        i32::from_le_bytes(b4),
        8,
        "FISTP m32 仍为 8（验证 FIST 未弹栈）"
    );
    assert_eq!(cpu.x87_top, 0, "FISTP/FISTTP 弹栈后 TOP=0");
    assert_eq!(
        (cpu.regs[0] & 0xFFFF) as u16 & 0x47FF,
        0x220,
        "FIST 7.5 RNE → 8：PE|C1"
    );
}

#[test]
fn x87_cmp_unsupported_forms_extended_opcode() {
    // D9 E0 FCHS（取反）不在子集：Fault + unsupported_opcodes 记录 0xd9e0。
    let code = [0xD9u8, 0xE0, 0xF4];
    let (mut c, mut m) = setup(&code, &[0u8; 0x60]);
    assert!(matches!(c.step(&mut m), Step::Fault(_)));
    assert!(c.unsupported_opcodes.contains(&0xD9E0));
    // mod=3 的 FLD1（D9 E8）→ 0xd9e8。
    let code2 = [0xD9u8, 0xE8, 0xF4];
    let (mut c, mut m) = setup(&code2, &[0u8; 0x60]);
    assert!(matches!(c.step(&mut m), Step::Fault(_)));
    assert!(c.unsupported_opcodes.contains(&0xD9E8));
    // 对照：仍按原编码登记的单字节 opcode（0xd4 AAM）。
    let (mut c, mut m) = setup(&[0xD4u8, 0x0A, 0xF4], &[0u8; 0x60]);
    let _ = c.step(&mut m);
    assert!(c.unsupported_opcodes.contains(&0xD4));
}
