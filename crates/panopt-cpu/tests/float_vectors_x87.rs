//! 0.59.0：x87 四则/加载/存储/控制字期望值表（PANOPT-FVECT5）契约 + 解释器全量消费。
//!
//! 表由 `differential/float_vectors_x87.py` 生成：Python `fractions.Fraction`
//! 独立精确有理数复算；另经 `--host-probe` 在真机 x87（gcc 内联 asm）上逐行执行
//! 比对"结果位模式 + 状态字低标志位 + TOP"，5331/5331 一致（ADR 0059）。
//! 纯数据 JSON，零外部 crate，本文件手工 JSON 子集解析。
//!
//! 为什么有这张表：Unicorn 2.1.4 可执行 x87 但控制字 PC/RC 不生效（ADR 0056 实测），
//! 不能作为 x87 的真后端；且 PFBT v1 无 x87 状态字段。因此 x87 正确性由本表
//! （+ 真机探针）+ 单元测试锚定，差分 case `x87_fpu_subset` 加入 Unicorn 白名单跳过。

use std::path::Path;

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use panopt_cpu::x86::Step;
use panopt_cpu::{Cpu, GuestMemory};

const TABLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../differential/float_vectors_x87.json"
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

/// 解析全部 op 对象（`op|a|b|cw|expect|flags` 六元组）。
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
            field("cw"),
            field("expect"),
            field("flags"),
        ));
        rest = &rest[end..];
    }
    out
}

fn canonical(rows: &[(String, String, String, String, String, String)]) -> String {
    let mut s = String::new();
    for (op, a, b, cw, e, f) in rows {
        s.push_str(&format!("{op}|{a}|{b}|{cw}|{e}|{f}\n"));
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

/// 构造一行 FVECT5 的执行程序与数据（数据布局：a@+0, b@+0x10, out@+0x20, cw@+0x40）。
fn build_program(op: &str, a_hex: &str, b_hex: &str, cw: u16) -> (Vec<u8>, Vec<u8>) {
    let mut data = vec![0u8; 0x48];
    match op {
        "fadd" | "fsub" | "fsubr" | "fmul" | "fdiv" | "fdivr" => {
            data[0..10].copy_from_slice(&hex_u128(a_hex).to_le_bytes()[..10]);
            data[0x10..0x1A].copy_from_slice(&hex_u128(b_hex).to_le_bytes()[..10]);
        }
        "fld32" => {
            let w = u32::from_str_radix(a_hex, 16).expect("f32 hex");
            data[0..4].copy_from_slice(&w.to_le_bytes());
        }
        "fld64" => {
            let w = u64::from_str_radix(a_hex, 16).expect("f64 hex");
            data[0..8].copy_from_slice(&w.to_le_bytes());
        }
        "fst32" | "fst64" => {
            data[0..10].copy_from_slice(&hex_u128(a_hex).to_le_bytes()[..10]);
        }
        other => panic!("未知 op: {other}"),
    }
    data[0x40..0x42].copy_from_slice(&cw.to_le_bytes());

    let mut code = Vec::new();
    // FINIT（DB E3）：每行从确定状态开始（也覆盖 FINIT 指令）。
    code.extend_from_slice(&[0xDB, 0xE3]);
    // FLDCW [rbx+0x40]（D9 /5）
    code.push(0xD9);
    code.extend(mrm(5, 0x40));
    match op {
        "fadd" | "fsub" | "fsubr" | "fmul" | "fdiv" | "fdivr" => {
            // 先压 b 再压 a → ST0=a、ST1=b；D8 形式计算 ST0 = a op b。
            code.push(0xDB);
            code.extend(mrm(5, 0x10));
            code.push(0xDB);
            code.extend(mrm(5, 0x00));
            let opbytes: [u8; 2] = match op {
                "fadd" => [0xD8, 0xC1],
                "fsub" => [0xD8, 0xE1],
                "fsubr" => [0xD8, 0xE9],
                "fmul" => [0xD8, 0xC9],
                "fdiv" => [0xD8, 0xF1],
                _ => [0xD8, 0xF9],
            };
            code.extend_from_slice(&opbytes);
            // 探针口径：先 FNSTSW（FSTP m80 会清 C1，不能放在它后面取标志）。
            code.extend_from_slice(&[0xDF, 0xE0]);
            // FSTP m80 [rbx+0x20]（DB /7）
            code.push(0xDB);
            code.extend(mrm(7, 0x20));
        }
        "fld32" => {
            code.push(0xD9); // FLD m32 [rbx]（D9 /0）
            code.extend(mrm(0, 0x00));
            code.extend_from_slice(&[0xDF, 0xE0]);
            code.push(0xDB);
            code.extend(mrm(7, 0x20));
        }
        "fld64" => {
            code.push(0xDD); // FLD m64 [rbx]（DD /0）
            code.extend(mrm(0, 0x00));
            code.extend_from_slice(&[0xDF, 0xE0]);
            code.push(0xDB);
            code.extend(mrm(7, 0x20));
        }
        "fst32" => {
            code.push(0xDB); // FLD m80 [rbx]（DB /5）
            code.extend(mrm(5, 0x00));
            code.push(0xD9); // FSTP m32 [rbx+0x20]（D9 /3）
            code.extend(mrm(3, 0x20));
            code.extend_from_slice(&[0xDF, 0xE0]);
        }
        "fst64" => {
            code.push(0xDB);
            code.extend(mrm(5, 0x00));
            code.push(0xDD); // FSTP m64 [rbx+0x20]（DD /3）
            code.extend(mrm(3, 0x20));
            code.extend_from_slice(&[0xDF, 0xE0]);
        }
        _ => unreachable!(),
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

fn run_prog(code: &[u8], data: &[u8]) -> (Cpu, GuestMemory) {
    let (mut c, mut m) = setup(code, data);
    let mut meter = BudgetMeter::new(Budget {
        fuel: 1_000_000,
        wall_ms: 10_000,
        mem_bytes: 1 << 20,
    });
    let (_, s) = c.run(&mut m, &mut meter, 100_000);
    assert_eq!(s, Step::Halt, "程序应正常 HLT");
    (c, m)
}

#[test]
fn float_vectors_x87_schema_and_digest() {
    let p = Path::new(TABLE);
    let text = std::fs::read_to_string(p).expect("float_vectors_x87.json 必须在册");
    assert_eq!(json_str(&text, "schema").as_deref(), Some("PANOPT-FVECT5"));
    assert_eq!(json_str(&text, "version").as_deref(), Some("0.59.0"));
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 5331, "FVECT5 全量行数");
    let digest = format!("0x{:016x}", fnv1a(canonical(&rows).as_bytes()));
    assert_eq!(json_str(&text, "digest").as_deref(), Some(digest.as_str()));

    // 各 op 行数：6 个算术 op 各 27² 默认 + 5 cw × 24 对；fld32 15、fld64 14、
    // fst32/fst64 各 4 rc × 26 值。
    for op in ["fadd", "fsub", "fsubr", "fmul", "fdiv", "fdivr"] {
        assert_eq!(rows.iter().filter(|r| r.0 == op).count(), 849, "{op}");
    }
    assert_eq!(rows.iter().filter(|r| r.0 == "fld32").count(), 15);
    assert_eq!(rows.iter().filter(|r| r.0 == "fld64").count(), 14);
    assert_eq!(rows.iter().filter(|r| r.0 == "fst32").count(), 104);
    assert_eq!(rows.iter().filter(|r| r.0 == "fst64").count(), 104);
}

#[test]
fn x87_matches_fvect5_table() {
    let text = std::fs::read_to_string(TABLE).expect("float_vectors_x87.json 必须在册");
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 5331);

    let mut out16 = [0u8; 16];
    for (op, a, b, cw_hex, expect, flags_hex) in &rows {
        let cw = u16::from_str_radix(cw_hex, 16).expect("cw hex");
        let flags = u16::from_str_radix(flags_hex, 16).expect("flags hex");
        let (code, data) = build_program(op, a, b, cw);
        let (cpu, mem) = run_prog(&code, &data);
        assert_eq!(cpu.regs[0] >> 16, 0, "{op} FNSTSW AX 不得改高位");
        // FNSTSW 在测试 op 之后、最终 FSTP m80 之前取值（fst* 行则在存储后取）。
        let captured = (cpu.regs[0] & 0xFFFF) as u16;
        if matches!(op.as_str(), "fst32" | "fst64") {
            assert_eq!(captured, cpu.x87_sw, "{op} FNSTSW AX 与 x87_sw 不一致");
        }
        // 状态字低标志（屏蔽 TOP 0x3800、B bit15）。
        assert_eq!(
            captured & 0x47FF,
            flags,
            "{op} a={a} b={b} cw={cw_hex}: 状态字不符"
        );
        mem.read(DATA_BASE + 0x20, &mut out16).unwrap();
        match op.as_str() {
            "fst32" => {
                let got = u32::from_le_bytes([out16[0], out16[1], out16[2], out16[3]]);
                let e = u32::from_str_radix(expect, 16).unwrap();
                assert_eq!(got, e, "fst32 a={a} cw={cw_hex}");
            }
            "fst64" => {
                let got = u64::from_le_bytes(out16[..8].try_into().unwrap());
                let e = u64::from_str_radix(expect, 16).unwrap();
                assert_eq!(got, e, "fst64 a={a} cw={cw_hex}");
            }
            _ => {
                let got = u128::from_le_bytes(out16) & ((1u128 << 80) - 1);
                let e = hex_u128(expect);
                assert_eq!(got, e, "{op} a={a} b={b} cw={cw_hex}: 结果不符");
            }
        }
    }
}

#[test]
fn x87_finit_fldcw_fnstcw_fxch_and_stack() {
    // FINIT/FLDCW/FNSTCW/FXCH/FLD ST(i)/FSTP ST(i) 编码与语义。
    // 程序：FINIT；FLDCW [rbx+0x40](0x077F)；FNSTCW [rbx+0x30]；
    //       FLD m80 a；FLD m80 b；FXCH ST(1)；FLD ST(1)；FSTP ST(2)；FSTP m80 out；HLT
    let mut data = vec![0u8; 0x48];
    let a: [u8; 10] = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0xFF, 0x3F]; // 1.0
    let b: [u8; 10] = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0xC0, 0x00, 0x40]; // 3.0
    data[0..10].copy_from_slice(&a);
    data[0x10..0x1A].copy_from_slice(&b);
    data[0x40..0x42].copy_from_slice(&0x077Fu16.to_le_bytes());
    let mut code: Vec<u8> = Vec::new();
    code.extend_from_slice(&[0xDB, 0xE3]); // FINIT
    code.push(0xD9);
    code.extend(mrm(5, 0x40)); // FLDCW
    code.push(0xD9);
    code.extend(mrm(7, 0x30)); // FNSTCW [rbx+0x30]
    code.push(0xDB);
    code.extend(mrm(5, 0x00)); // FLD a
    code.push(0xDB);
    code.extend(mrm(5, 0x10)); // FLD b → ST0=3, ST1=1
    code.extend_from_slice(&[0xD9, 0xC9]); // FXCH ST(1) → ST0=1, ST1=3
    code.extend_from_slice(&[0xD9, 0xC1]); // FLD ST(1) → ST0=3, ST1=1, ST2=3
    code.extend_from_slice(&[0xDD, 0xDA]); // FSTP ST(2) → ST2=3(覆盖), pop → ST0=1, ST1=3
    code.push(0xDB);
    code.extend(mrm(7, 0x20)); // FSTP m80 out → out=1 (原 ST0)
    code.extend_from_slice(&[0xDF, 0xE0]); // FNSTSW AX
    code.push(0xF4);
    let (cpu, mem) = run_prog(&code, &data);
    let mut out = [0u8; 16];
    mem.read(DATA_BASE + 0x20, &mut out).unwrap();
    // 1.0 的 80 位表示：3FFF 8000000000000000
    assert_eq!(
        u128::from_le_bytes(out) & ((1u128 << 80) - 1),
        0x3FFF_8000_0000_0000_0000
    );
    let mut cw_buf = [0u8; 2];
    mem.read(DATA_BASE + 0x30, &mut cw_buf).unwrap();
    assert_eq!(
        u16::from_le_bytes(cw_buf),
        0x077F,
        "FNSTCW 写回本实例控制字"
    );
    assert_eq!(cpu.x87_cw, 0x077F);
    assert_eq!(cpu.x87_top, 7, "FINIT 后 3 次压栈 2 次弹栈：TOP=7");
    assert_eq!((cpu.x87_sw >> 11) & 7, 7);
}

#[test]
fn x87_flw_control_word_sanitized_and_finit_reset() {
    // FLDCW 真机掩码：0xFFFF → 0x1F7F；0x0000 → 0x0040；FINIT 复位 0x037F。
    let mut data = vec![0u8; 0x48];
    data[0x40..0x42].copy_from_slice(&0xFFFFu16.to_le_bytes());
    data[0x42..0x44].copy_from_slice(&0x0000u16.to_le_bytes());
    let mut code: Vec<u8> = Vec::new();
    code.push(0xD9);
    code.extend(mrm(5, 0x40)); // FLDCW 0xFFFF
    code.push(0xD9);
    code.extend(mrm(7, 0x30)); // FNSTCW out
    code.extend_from_slice(&[0xDB, 0xE3]); // FINIT → 0x037F
    code.push(0xD9);
    code.extend(mrm(7, 0x32));
    code.push(0xD9);
    code.extend(mrm(5, 0x42)); // FLDCW 0x0000
    code.extend_from_slice(&[0xDF, 0xE0]); // FNSTSW AX
    code.push(0xF4);
    let (cpu, mem) = run_prog(&code, &data);
    let mut b = [0u8; 4];
    mem.read(DATA_BASE + 0x30, &mut b).unwrap();
    assert_eq!(u16::from_le_bytes([b[0], b[1]]), 0x1F7F);
    assert_eq!(u16::from_le_bytes([b[2], b[3]]), 0x037F);
    assert_eq!(cpu.x87_cw, 0x0040);
    assert_eq!(
        cpu.regs[0] & 0xFFFF,
        0,
        "FINIT 清状态字（FLDCW 不影响状态字）"
    );
}

#[test]
fn x87_stack_faults_are_fail_closed() {
    // 空栈读取：FADD ST0,ST1 → Fault 且状态字 IE|SF 置位。
    let (code, data) = ([0xD8u8, 0xC1, 0xF4], vec![0u8; 0x48]);
    let (mut c, mut m) = setup(&code, &data);
    let s = c.step(&mut m);
    assert!(matches!(s, Step::Fault(_)), "空栈运算必须 Fault");
    assert_ne!(c.x87_sw & 0x41, 0, "空栈 Fault 应置 IE|SF");

    // 栈溢出：连续 9 次 FLD m80 [rbx]，第 9 次 Fault 且 IE|SF 置位。
    let mut code: Vec<u8> = Vec::new();
    for _ in 0..9 {
        code.push(0xDB);
        code.extend(mrm(5, 0x00));
    }
    code.push(0xF4);
    let (mut c, mut m) = setup(&code, &[0u8; 0x48]);
    let mut saw_fault = false;
    for _ in 0..9 {
        match c.step(&mut m) {
            Step::Fault(e) => {
                assert!(e.contains("栈溢出"), "第 9 次 FLD 应为栈溢出 Fault: {e}");
                saw_fault = true;
                break;
            }
            Step::Ok => {}
            other => panic!("意外结束: {other:?}"),
        }
    }
    assert!(saw_fault, "9 连 FLD 必须触发栈溢出 Fault");
    assert_ne!(c.x87_sw & 0x41, 0);
    assert_eq!(c.x87_top, 0, "8 次压栈后 TOP 回到 0");
}

#[test]
fn x87_unsupported_forms_register_extended_opcode() {
    // D8 /2 FCOM m32（D8 13）不在子集：Fault + unsupported_opcodes 记录 0xd813。
    let code = [0xD8u8, 0x13, 0xF4];
    let (mut c, mut m) = setup(&code, &[0u8; 0x48]);
    let s = c.step(&mut m);
    assert!(matches!(s, Step::Fault(_)));
    assert!(c.unsupported_opcodes.contains(&0xD813));
    // mod=3 的 FCOM ST(1)（D8 D1）→ 0xd8d1。
    let code2 = [0xD8u8, 0xD1, 0xF4];
    let (mut c, mut m) = setup(&code2, &[0u8; 0x48]);
    let s = c.step(&mut m);
    assert!(matches!(s, Step::Fault(_)));
    assert!(c.unsupported_opcodes.contains(&0xD8D1));
    // 对照：真正未实现的单字节 opcode 仍按原编码登记（0xd4 AAM）。
    let (mut c, mut m) = setup(&[0xD4u8, 0x0A, 0xF4], &[0u8; 0x48]);
    let _ = c.step(&mut m);
    assert!(c.unsupported_opcodes.contains(&0xD4));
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

/// 内存算术形式（D8/DC + mod!=3）：FADD/FSUB/FSUBR/FMUL/FDIV/FDIVR m32/m64。
#[test]
fn x87_memory_arith_forms() {
    // (opcode, reg, operand bytes, 80-bit ST0 初值, 期望结果, 期望低标志)
    type ArithCase<'a> = (u8, u8, &'a [u8], &'a str, &'a str, u16);
    let cases: &[ArithCase<'_>] = &[
        (
            0xD8,
            0,
            &0x4000_0000u32.to_le_bytes(),
            "4000c000000000000000",
            "4001a000000000000000",
            0,
        ), // FADD m32 3+2
        (
            0xDC,
            4,
            &0x4000_000000000000u64.to_le_bytes(),
            "4000c000000000000000",
            "3fff8000000000000000",
            0,
        ), // FSUB m64 3-2
        (
            0xDC,
            5,
            &0x4000_000000000000u64.to_le_bytes(),
            "4000c000000000000000",
            "bfff8000000000000000",
            0,
        ), // FSUBR m64 2-3
        (
            0xDC,
            1,
            &0x4000_000000000000u64.to_le_bytes(),
            "4000c000000000000000",
            "4001c000000000000000",
            0,
        ), // FMUL m64 3*2
        (
            0xD8,
            6,
            &0x4000_0000u32.to_le_bytes(),
            "4000c000000000000000",
            "3fffc000000000000000",
            0,
        ), // FDIV m32 3/2
        (
            0xD8,
            7,
            &0x4000_0000u32.to_le_bytes(),
            "4000c000000000000000",
            "3ffeaaaaaaaaaaaaaaab",
            0x220,
        ), // FDIVR m32 2/3
        // FADD m32 次正规（0x00000001）：结果 3.0 不变但 DE|PE（真机探针 sw=0x0022）
        (
            0xD8,
            0,
            &1u32.to_le_bytes(),
            "4000c000000000000000",
            "4000c000000000000000",
            0x022,
        ),
        // FADD m32 SNaN（0x7F800001）：静默化并保留 payload，IE（真机探针）
        (
            0xD8,
            0,
            &0x7F80_0001u32.to_le_bytes(),
            "3fff8000000000000000",
            "7fffc000010000000000",
            0x001,
        ),
    ];
    for (op, reg, operand, st0_hex, expect, flags) in cases {
        let mut data = vec![0u8; 0x48];
        put80(&mut data, 0x00, st0_hex);
        data[0x40..0x40 + operand.len()].copy_from_slice(operand);
        let mut code = vec![0xDB, 0xE3, 0xDB, 0x2B]; // FINIT; FLD m80 [rbx]
        code.push(*op);
        code.extend(mrm(*reg, 0x40));
        code.extend_from_slice(&[0xDF, 0xE0]); // FNSTSW AX
        code.extend_from_slice(&[0xDB, 0x7B, 0x20]); // FSTP m80 [rbx+0x20]
        code.push(0xF4);
        let (cpu, mem) = run_prog(&code, &data);
        assert_eq!(
            read80(&mem, DATA_BASE + 0x20),
            hex_u128(expect),
            "op={op:02x} reg={reg} 结果不符"
        );
        assert_eq!(
            ((cpu.regs[0] & 0xFFFF) as u16) & 0x47FF,
            *flags,
            "op={op:02x} reg={reg} 标志不符"
        );
    }
}

/// DC/DE 的 ST(i) 方向与弹出形态（真机编码：DC /4=FSUBR、/5=FSUB、/6=FDIVR、/7=FDIV；
/// DE 同 reg 映射并弹栈）。
#[test]
fn x87_dc_de_operand_direction_and_pop_forms() {
    // 先压 b=3.0 再压 a=2.0 → ST0=2、ST1=3。
    // (op, reg, expect, flags, discard_before_store)
    let cases: &[(u8, u8, &str, u16, bool)] = &[
        (0xDC, 0, "4001a000000000000000", 0, true), // DC C1 FADD ST(1),ST = 5
        (0xDC, 1, "4001c000000000000000", 0, true), // DC C9 FMUL = 6
        (0xDC, 4, "bfff8000000000000000", 0, true), // DC E1 FSUBR ST(1),ST = 2-3 = -1
        (0xDC, 5, "3fff8000000000000000", 0, true), // DC E9 FSUB ST(1),ST = 3-2 = 1
        (0xDC, 6, "3ffeaaaaaaaaaaaaaaab", 0x220, true), // DC F1 FDIVR = 2/3
        (0xDC, 7, "3fffc000000000000000", 0, true), // DC F9 FDIV = 3/2
        (0xDE, 0, "4001a000000000000000", 0, false), // DE C1 FADDP = 5（弹栈后结果在 ST0）
        (0xDE, 1, "4001c000000000000000", 0, false), // DE C9 FMULP = 6
        (0xDE, 4, "bfff8000000000000000", 0, false), // DE E1 FSUBRP = -1
        (0xDE, 5, "3fff8000000000000000", 0, false), // DE E9 FSUBP = 1
        (0xDE, 6, "3ffeaaaaaaaaaaaaaaab", 0x220, false), // DE F1 FDIVRP = 2/3
        (0xDE, 7, "3fffc000000000000000", 0, false), // DE F9 FDIVP = 3/2
    ];
    for (op, reg, expect, flags, discard) in cases {
        let mut data = vec![0u8; 0x48];
        put80(&mut data, 0x00, "40008000000000000000"); // a=2.0
        put80(&mut data, 0x10, "4000c000000000000000"); // b=3.0
        let mut code: Vec<u8> = vec![0xDB, 0xE3]; // FINIT
        code.extend_from_slice(&[0xDB, 0x6B, 0x10]); // FLD m80 [rbx+0x10] (b=3)
        code.extend_from_slice(&[0xDB, 0x2B]); // FLD m80 [rbx] (a=2)
        code.push(*op);
        code.push(0xC1 + (reg << 3)); // mod=3, reg, rm=1
        code.extend_from_slice(&[0xDF, 0xE0]); // FNSTSW AX
        if *discard {
            code.extend_from_slice(&[0xDD, 0xD8]); // FSTP ST(0)：丢弃原 ST0，取 ST1 结果
        }
        code.extend_from_slice(&[0xDB, 0x7B, 0x20]); // FSTP m80 out
        code.push(0xF4);
        let (cpu, mem) = run_prog(&code, &data);
        assert_eq!(
            read80(&mem, DATA_BASE + 0x20),
            hex_u128(expect),
            "op={op:02x} reg={reg} 结果不符"
        );
        assert_eq!(
            ((cpu.regs[0] & 0xFFFF) as u16) & 0x47FF,
            *flags,
            "op={op:02x} reg={reg} 标志不符"
        );
    }
}

/// ST(i)（i=2）方向：D8 C2 FADD ST(0),ST(2)；DE C2 FADDP ST(2),ST(0)。
#[test]
fn x87_st_index_two_forms() {
    // 依次压 1.0、2.0、3.0 → ST0=3、ST1=2、ST2=1。
    let mut data = vec![0u8; 0x48];
    put80(&mut data, 0x00, "3fff8000000000000000"); // 1.0
    put80(&mut data, 0x10, "40008000000000000000"); // 2.0
    put80(&mut data, 0x18, "4000c000000000000000"); // 3.0
    let mut code: Vec<u8> = vec![0xDB, 0xE3];
    code.extend_from_slice(&[0xDB, 0x2B]); // FLD 1.0
    code.extend_from_slice(&[0xDB, 0x6B, 0x10]); // FLD 2.0
    code.extend_from_slice(&[0xDB, 0x6B, 0x18]); // FLD 3.0
    code.extend_from_slice(&[0xD8, 0xC2]); // FADD ST(0),ST(2) = 3+1 = 4
    code.extend_from_slice(&[0xDF, 0xE0]);
    code.extend_from_slice(&[0xDB, 0x7B, 0x20]); // FSTP m80 out
    code.push(0xF4);
    let (_cpu, mem) = run_prog(&code, &data);
    assert_eq!(read80(&mem, DATA_BASE + 0x20), 0x4001_8000_0000_0000_0000);

    // DE C2 FADDP ST(2),ST(0)：ST2 = ST2+ST0 = 1+3 = 4，弹栈后 ST0=2、ST1=4；
    // 再丢弃 ST0 后输出 4。
    let mut code: Vec<u8> = vec![0xDB, 0xE3];
    code.extend_from_slice(&[0xDB, 0x2B]);
    code.extend_from_slice(&[0xDB, 0x6B, 0x10]);
    code.extend_from_slice(&[0xDB, 0x6B, 0x18]);
    code.extend_from_slice(&[0xDE, 0xC2]); // FADDP ST(2),ST
    code.extend_from_slice(&[0xDD, 0xD8]); // FSTP ST(0) 丢弃 2.0
    code.extend_from_slice(&[0xDF, 0xE0]);
    code.extend_from_slice(&[0xDB, 0x7B, 0x20]);
    code.push(0xF4);
    let (_cpu, mem) = run_prog(&code, &data);
    assert_eq!(read80(&mem, DATA_BASE + 0x20), 0x4001_8000_0000_0000_0000);
}
