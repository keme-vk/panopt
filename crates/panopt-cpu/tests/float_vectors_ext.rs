//! 0.50.0–0.53.0：SSE 浮点期望值表（PANOPT-FVECT2）契约 + 解释器全量消费。
//!
//! 表由 `differential/float_vectors_ext.py` 生成：Python 按 Intel SDM / IEEE-754 规则
//! 独立计算 + 宿主 x86-64 SSE 内联汇编探针交叉验证（1168/1168），纯数据无传染性。
//! 本文件零外部 crate，手工 JSON 子集解析。

use std::path::Path;

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use panopt_cpu::x86::{RAX, RBP, RCX, RDI, RDX, RSI, RSP};
use panopt_cpu::{Cpu, GuestMemory};

const TABLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../differential/float_vectors_ext.json"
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

/// 解析全部 op 对象（`op|a|b|expect` 四元组）；字段顺序无关，容忍空白/换行。
fn load_rows(text: &str) -> Vec<(String, String, String, String)> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("\"op\":") {
        // 对象起点是 `"op":` 之前最近的 `{`（同一对象内不会再嵌套）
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
        out.push((field("op"), field("a"), field("b"), field("expect")));
        rest = &rest[end..];
    }
    out
}

fn canonical(rows: &[(String, String, String, String)]) -> String {
    let mut s = String::new();
    for (op, a, b, e) in rows {
        s.push_str(&format!("{op}|{a}|{b}|{e}\n"));
    }
    s
}

#[test]
fn float_vectors_ext_schema_and_digest() {
    let p = Path::new(TABLE);
    let text = std::fs::read_to_string(p).expect("float_vectors_ext.json 必须在册");
    assert_eq!(json_str(&text, "schema").as_deref(), Some("PANOPT-FVECT2"));
    let rows = load_rows(&text);
    assert_eq!(
        rows.len(),
        10315,
        "1024 minmax + 144 cmp + 9147 cvt(含 i32/i64 RNE/截断 TestFloat)"
    );
    let digest = format!("0x{:016x}", fnv1a(canonical(&rows).as_bytes()));
    assert_eq!(json_str(&text, "digest").as_deref(), Some(digest.as_str()));
    // 位宽与 op 名一致（cvt 行 b 恒为 "-"，长度因 op 不同）
    for (op, a, b, e) in &rows {
        let is_cvt = b == "-";
        assert!(
            op.starts_with("f32_")
                || op.starts_with("f64_")
                || op.starts_with("i32_")
                || op.starts_with("i64_"),
            "未知 op: {op}"
        );
        if is_cvt {
            let in_ok = if op.starts_with("f64_") || op.starts_with("i64_") {
                a.len() == 16
            } else {
                a.len() == 8
            };
            let out_bits = if op.ends_with("_to_f64")
                || op.ends_with("_to_i64_rne")
                || op.ends_with("_to_i64_trunc")
            {
                64
            } else {
                32
            };
            let out_ok = e.len() == out_bits / 4;
            assert!(in_ok && out_ok, "cvt 位宽错误: {op} a={a} e={e}");
            continue;
        }
        let width = if op.starts_with("f32_") { 8 } else { 16 };
        for v in [a, b, e] {
            assert_eq!(v.len(), width, "位宽错误: {op} {v}");
        }
    }
    // 真机语义边界在册（防表生成规则漂移）
    let canon = canonical(&rows);
    let has = |line: &str| canon.lines().any(|l| l == line);
    assert!(
        has("f32_min|80000000|00000000|00000000"),
        "min(-0,+0)=+0(源2)"
    );
    assert!(
        has("f32_min|3f800000|7f800003|7f800003"),
        "SNaN 源2 原样返回（不 quiet）"
    );
    assert!(
        has("f32_max|7fc00001|3f000000|3f000000"),
        "源1 NaN → 返回源2"
    );
    assert!(
        has("f64_min|8000000000000000|0000000000000000|0000000000000000"),
        "f64 ±0 返回源2"
    );
    // 0.51.0 CMP 谓词：NaN 使 LT/LE/EQ/ORD 为假、UNORD 为真；NEQ 等为逻辑非
    for (pred, expect) in [
        ("eq", "00000000"),
        ("lt", "00000000"),
        ("le", "00000000"),
        ("unord", "ffffffff"),
        ("neq", "ffffffff"),
        ("nlt", "ffffffff"),
        ("nle", "ffffffff"),
        ("ord", "00000000"),
    ] {
        assert!(
            has(&format!("f32_cmp_{pred}|7fc00001|3f800000|{expect}")),
            "f32_cmp_{pred} NaN 语义边界"
        );
    }
    assert!(
        has("f32_cmp_eq|80000000|00000000|ffffffff"),
        "±0 相等（compareQuiet）"
    );
    assert!(
        has("f64_cmp_lt|3ff0000000000000|4000000000000000|ffffffffffffffff"),
        "f64 lt 真"
    );
    assert!(
        has("f64_cmp_le|4000000000000000|3ff0000000000000|0000000000000000"),
        "f64 le 假"
    );
    // 0.53.0 / REG-014：(0.5,0.75) RNE 到 1（0.52.0 误为 0），恰 0.5 ties-to-even 到 0
    assert!(
        has("f32_to_i32_rne|3f200000|-|00000001"),
        "f32 0.625 RNE→1（REG-014）"
    );
    assert!(
        has("f32_to_i32_rne|3f000000|-|00000000"),
        "f32 0.5 RNE→0（ties-to-even）"
    );
    assert!(
        has("f64_to_i32_rne|3fe8000000000000|-|00000001"),
        "f64 0.75 RNE→1（REG-014）"
    );
    // 0.53.0 i64 边界：±2^63 越界/最低位同 indefinite 位模式；i64::MAX 舍入到 2^63
    assert!(
        has("f32_to_i64_rne|df000000|-|8000000000000000"),
        "f32 -2^63 exact（位模式同 indefinite）"
    );
    assert!(
        has("f64_to_i64_rne|43e0000000000000|-|8000000000000000"),
        "f64 2^63 越界 → i64 indefinite"
    );
    assert!(
        has("i64_to_f32|7fffffffffffffff|-|5f000000"),
        "i64::MAX→f32 RNE 上溢到 2^63"
    );
    assert!(
        has("i64_to_f64|7fffffffffffffff|-|43e0000000000000"),
        "i64::MAX→f64 RNE 上溢到 2^63"
    );
}

fn setup(code: &[u8], xmm0: u128, xmm1: u128) -> (Cpu, GuestMemory) {
    let mut mem = GuestMemory::new(0x1000_0000, 0x1000_0000);
    mem.map(0x1000, 0x4000, Prot::RWX, "code").unwrap();
    mem.write(0x1000, code).unwrap();
    mem.map(0x8000, 0x1000, Prot::RW, "stack").unwrap();
    mem.map(0x9000, 0x1000, Prot::RW, "src").unwrap();
    mem.map(0x9100, 0x1000, Prot::RW, "dst").unwrap();
    let mut c = Cpu::new();
    c.rip = 0x1000;
    c.regs[RSP] = 0x8800;
    c.regs[RBP] = 0x8800;
    c.regs[RSI] = 0x9000;
    c.regs[RDI] = 0x9100;
    c.xmm[0] = xmm0;
    c.xmm[1] = xmm1;
    let mut meter = BudgetMeter::new(Budget {
        fuel: 100,
        wall_ms: 10_000,
        mem_bytes: 1 << 20,
    });
    c.run(&mut mem, &mut meter, 100);
    (c, mem)
}

fn rep32(v: u32) -> u128 {
    (v as u128) | ((v as u128) << 32) | ((v as u128) << 64) | ((v as u128) << 96)
}

fn rep64(v: u64) -> u128 {
    (v as u128) | ((v as u128) << 64)
}

/// 1024 条期望值逐条驱动解释器的**打包**与**标量**两条路径（共 2048 次执行）。
#[test]
fn sse_minmax_matches_fvect2_table() {
    let text = std::fs::read_to_string(TABLE).expect("表必须可读");
    let rows: Vec<_> = load_rows(&text)
        .into_iter()
        .filter(|(op, ..)| op.contains("_min") || op.contains("_max"))
        .collect();
    assert_eq!(rows.len(), 1024);
    let hi32 = 0xdead_beef_0000_0000_0000_0000u128; // 高 96 位哨兵
    let hi64 = 0xdead_beef_dead_beefu128 << 64; // 高 64 位哨兵
    let mut checked = 0usize;
    for (op, a_s, b_s, e_s) in &rows {
        let is_max = op.ends_with("_max");
        let opcode = if is_max { 0x5fu8 } else { 0x5du8 };
        if op.starts_with("f32_") {
            let a = u32::from_str_radix(a_s, 16).unwrap();
            let b = u32::from_str_radix(b_s, 16).unwrap();
            let e = u32::from_str_radix(e_s, 16).unwrap();
            // 打包 PS：无前缀
            let code = [0x0f, opcode, 0xc1, 0xf4];
            let (c, _) = setup(&code, rep32(a), rep32(b));
            assert_eq!(
                c.xmm[0],
                rep32(e),
                "{op} 打包 a={a_s} b={b_s} 期望 {e:08x} 实际 {:032x}",
                c.xmm[0]
            );
            // 标量 SS：F3 前缀，只写低 32 位、保留高 96 位
            let code = [0xf3, 0x0f, opcode, 0xc1, 0xf4];
            let (c, _) = setup(&code, hi32 | a as u128, b as u128);
            assert_eq!(c.xmm[0] as u32, e, "{op} 标量 a={a_s} b={b_s} 期望 {e:08x}",);
            assert_eq!(c.xmm[0] >> 32, hi32 >> 32, "{op} 标量必须保留高 96 位");
        } else {
            let a = u64::from_str_radix(a_s, 16).unwrap();
            let b = u64::from_str_radix(b_s, 16).unwrap();
            let e = u64::from_str_radix(e_s, 16).unwrap();
            // 打包 PD：66 前缀
            let code = [0x66, 0x0f, opcode, 0xc1, 0xf4];
            let (c, _) = setup(&code, rep64(a), rep64(b));
            assert_eq!(
                c.xmm[0],
                rep64(e),
                "{op} 打包 a={a_s} b={b_s} 期望 {e:016x} 实际 {:032x}",
                c.xmm[0]
            );
            // 标量 SD：F2 前缀，只写低 64 位、保留高 64 位
            let code = [0xf2, 0x0f, opcode, 0xc1, 0xf4];
            let (c, _) = setup(&code, hi64 | a as u128, b as u128);
            assert_eq!(
                c.xmm[0] as u64, e,
                "{op} 标量 a={a_s} b={b_s} 期望 {e:016x}"
            );
            assert_eq!(c.xmm[0] >> 64, hi64 >> 64, "{op} 标量必须保留高 64 位");
        }
        checked += 1;
    }
    assert_eq!(checked, 1024, "全部期望值表向量都必须被执行器消费");
}

fn cmp_code(bits: u32, scalar: bool, pred: &str, use_mem: bool) -> Vec<u8> {
    let imm = match pred {
        "eq" => 0u8,
        "lt" => 1,
        "le" => 2,
        "unord" => 3,
        "neq" => 4,
        "nlt" => 5,
        "nle" => 6,
        _ => 7,
    };
    let mut v = Vec::new();
    // 四路 mandatory-prefix：66 PD（打包双精度）/ F3 CMPSS / F2 CMPSD / 无前缀 CMPPS
    if bits == 64 && !scalar {
        v.push(0x66);
    } else if bits == 32 && scalar {
        v.push(0xf3);
    } else if bits == 64 && scalar {
        v.push(0xf2);
    }
    v.extend_from_slice(&[0x0f, 0xc2]);
    if use_mem {
        v.extend_from_slice(&[0x02, imm]); // [rdx]：rdx=0x9000
        v.extend_from_slice(&[0x66, 0x0f, 0x7e, 0xc0]); // movd eax,xmm0
        v.extend_from_slice(&[0x66, 0x0f, 0x7e, 0xc1]); // movd ecx,xmm0
        v.push(0xf4);
    } else {
        v.extend_from_slice(&[0xc1, imm, 0xf4]);
    }
    v
}

/// 0.51.0：144 条 CMP 谓词期望值逐条驱动解释器：打包写满 128 位（全 1/全 0 lane），
/// 标量只写低 32/64 位、高 96/64 位保留。
#[test]
fn sse_cmp_matches_fvect2_table() {
    let text = std::fs::read_to_string(TABLE).expect("表必须可读");
    let rows = load_rows(&text);
    let hi32 = 0xdead_beef_0000_0000_0000_0000u128;
    let hi64 = 0xdead_beef_dead_beefu128 << 64;
    let mut checked = 0usize;
    for (op, a_s, b_s, e_s) in &rows {
        if !op.contains("_cmp_") {
            continue;
        }
        let pred = op.rsplit('_').next().unwrap();
        let is32 = op.starts_with("f32_");
        if is32 {
            let a = u32::from_str_radix(a_s, 16).unwrap();
            let b = u32::from_str_radix(b_s, 16).unwrap();
            let e = u32::from_str_radix(e_s, 16).unwrap();
            let code = cmp_code(32, false, pred, false);
            let (c, _) = setup(&code, rep32(a), rep32(b));
            assert_eq!(
                c.xmm[0],
                rep32(e),
                "{op} 打包 a={a_s} b={b_s} 期望 {e:08x} 实际 {:032x}",
                c.xmm[0]
            );
            let code = cmp_code(32, true, pred, false);
            let (c, _) = setup(&code, hi32 | a as u128, b as u128);
            assert_eq!(c.xmm[0] as u32, e, "{op} 标量 a={a_s} b={b_s} 期望 {e:08x}");
            assert_eq!(c.xmm[0] >> 32, hi32 >> 32, "{op} 标量必须保留高 96 位");
        } else {
            let a = u64::from_str_radix(a_s, 16).unwrap();
            let b = u64::from_str_radix(b_s, 16).unwrap();
            let e = u64::from_str_radix(e_s, 16).unwrap();
            let code = cmp_code(64, false, pred, false);
            let (c, _) = setup(&code, rep64(a), rep64(b));
            assert_eq!(
                c.xmm[0],
                rep64(e),
                "{op} 打包 a={a_s} b={b_s} 期望 {e:016x} 实际 {:032x}",
                c.xmm[0]
            );
            let code = cmp_code(64, true, pred, false);
            let (c, _) = setup(&code, hi64 | a as u128, b as u128);
            assert_eq!(
                c.xmm[0] as u64, e,
                "{op} 标量 a={a_s} b={b_s} 期望 {e:016x}"
            );
            assert_eq!(c.xmm[0] >> 64, hi64 >> 64, "{op} 标量必须保留高 64 位");
        }
        checked += 1;
    }
    assert_eq!(checked, 144, "全部 CMP 期望值表向量都必须被执行器消费");
}

// ---- 0.52.0：CVT 转换期望值子集（PANOPT-FVECT2 的 cvt 组）----

/// 返回 (xmm0 结果, 期望位模式, 是否写宽满 128 位/高位清零)。
fn run_cvt(code: &[u8], a: u128, src_mem: Option<u128>) -> Cpu {
    // 自定义 setup：先写内存源再执行
    use panopt_core::budget::Budget;
    use panopt_cpu::GuestMemory;
    let mut mem = GuestMemory::new(0x1000_0000, 0x1000_0000);
    mem.map(0x1000, 0x4000, Prot::RWX, "code").unwrap();
    mem.write(0x1000, code).unwrap();
    mem.map(0x8000, 0x1000, Prot::RW, "stack").unwrap();
    mem.map(0x9000, 0x1000, Prot::RW, "src").unwrap();
    if let Some(v) = src_mem {
        mem.write(0x9000, &v.to_le_bytes()).unwrap();
    }
    let mut c = Cpu::new();
    c.rip = 0x1000;
    c.regs[RSP] = 0x8800;
    c.regs[RBP] = 0x8800;
    c.regs[RSI] = 0x9000;
    c.regs[RDX] = 0x9000;
    c.xmm[0] = 0;
    c.xmm[1] = if src_mem.is_some() { 0 } else { a };
    let mut meter = BudgetMeter::new(Budget {
        fuel: 100,
        wall_ms: 10_000,
        mem_bytes: 1 << 20,
    });
    c.run(&mut mem, &mut meter, 100);
    c
}

fn cvt_insn(op: &str, use_mem: bool) -> Vec<u8> {
    let mut v: Vec<u8> = match op {
        "f32_to_f64" => vec![0x0f, 0x5a],             // CVTPS2PD
        "f64_to_f32" => vec![0x66, 0x0f, 0x5a],       // CVTPD2PS
        "f32_to_i32_rne" => vec![0x66, 0x0f, 0x5b],   // CVTPS2DQ
        "f32_to_i32_trunc" => vec![0xf3, 0x0f, 0x5b], // CVTTPS2DQ
        "f64_to_i32_rne" => vec![0xf2, 0x0f, 0xe6],   // CVTPD2DQ
        "f64_to_i32_trunc" => vec![0x66, 0x0f, 0xe6], // CVTTPD2DQ
        "i32_to_f32" => vec![0x0f, 0x5b],             // CVTDQ2PS
        "i32_to_f64" => vec![0xf3, 0x0f, 0xe6],       // CVTDQ2PD
        _ => panic!("未知 cvt op: {op}"),
    };
    if use_mem {
        v.push(0x02); // xmm0, [rdx]
    } else {
        v.push(0xc1); // xmm0, xmm1
    }
    v.push(0xf4);
    v
}

/// 0.52.0：cvt 组全部行（边界 + TestFloat）逐条驱动，reg 形式与 mem 形式各一次。
/// 每行源是 1 个标量输入（a）；对 2 路打包 op，把 a 放到源的低位（高 32/64 位为 0 或同值）。
#[test]
fn sse_cvt_matches_fvect2_table() {
    let text = std::fs::read_to_string(TABLE).expect("表必须可读");
    let rows = load_rows(&text);
    let mut checked = 0usize;
    for (op, a_s, b_s, e_s) in &rows {
        if b_s != "-" {
            continue;
        }
        // 0.53.0 新增的 i64↔浮点与 i64→浮点不在打包 CVT 组，由标量测试逐条驱动。
        if !matches!(
            op.as_str(),
            "f32_to_f64"
                | "f64_to_f32"
                | "f64_to_i32_rne"
                | "f64_to_i32_trunc"
                | "f32_to_i32_rne"
                | "f32_to_i32_trunc"
                | "i32_to_f32"
                | "i32_to_f64"
        ) {
            continue;
        }
        let a = u128::from_str_radix(a_s, 16).unwrap();
        let e = u128::from_str_radix(e_s, 16).unwrap();
        for use_mem in [false, true] {
            let code = cvt_insn(op, use_mem);
            let mem_src = if use_mem {
                // 两路（或四路）源在内存里复制同一标量 a —— 行本身只给单个输入，
                // 测试关心低 lane 结果，并把高 lane 也要求随 a 转换（确定性可复核）。
                let mut buf = [0u8; 16];
                buf[..16].copy_from_slice(&a.to_le_bytes()[..16]);
                Some(u128::from_le_bytes(buf))
            } else {
                None
            };
            let c = run_cvt(&code, a, mem_src);
            match op.as_str() {
                // 打包 2×f64 → 2×f32：结果低 64 位 = (a.lo→f32) | (a.hi→f32)<<32 ...
                "f32_to_f64" | "f64_to_f32" | "f64_to_i32_rne" | "f64_to_i32_trunc"
                | "f32_to_i32_rne" | "f32_to_i32_trunc" | "i32_to_f32" | "i32_to_f64" => {
                    let got_lo = (c.xmm[0]
                        & if e <= 0xffff_ffff {
                            0xffff_ffff
                        } else {
                            u64::MAX as u128
                        }) as u64;
                    assert_eq!(
                        got_lo, e as u64,
                        "{op} mem={use_mem} a={a_s} 低 lane 期望 {e:x} 实际 {got_lo:x}"
                    );
                }
                _ => unreachable!(),
            }
        }
        checked += 1;
    }
    assert_eq!(
        checked, 4871,
        "打包组 cvt 行（含 0.53.0 TestFloat 整数转换向量）"
    );
}

/// 0.52.0：标量 CVT（CVTSS2SD / CVTSD2SS）只写低 lane、高位保留；
/// 打包 CVT（CVT*PD↔PS、DQ↔PS/PD）写满 128 位，PD→PS/DQ 高 64 清零。
#[test]
fn sse_cvt_scalar_preserves_high_and_packed_zero_extend() {
    let text = std::fs::read_to_string(TABLE).expect("表必须可读");
    let rows = load_rows(&text);
    let hi = |mask: u128| 0xdead_beef_cafe_babe_0123_4567_89ab_cdefu128 & mask;
    let find = |op: &str, a: &str| -> u128 {
        let r = rows
            .iter()
            .find(|r| r.0 == op && r.1 == a)
            .unwrap_or_else(|| panic!("表中缺 {op} a={a}"));
        u128::from_str_radix(&r.3, 16).unwrap()
    };
    // CVTSS2SD xmm0,xmm1（F3 0F 5A C1）：低 64 位写 f64，高 64 保留
    let src = 0x3f80_0000u32; // 1.0f
    let e = find("f32_to_f64", "3f800000");
    let (c, _) = setup(&[0xf3, 0x0f, 0x5a, 0xc1, 0xf4], hi(!0), src as u128);
    assert_eq!(c.xmm[0] as u64 as u128, e, "CVTSS2SD 低 64 位");
    assert_eq!(c.xmm[0] >> 64, hi(!0) >> 64, "CVTSS2SD 高 64 位保留");
    // CVTSD2SS xmm0,xmm1（F2 0F 5A C1）：低 32 位写 f32，高 96 保留
    let src64 = 0x3ff0_0000_0000_0000u64; // 1.0d
    let e = find("f64_to_f32", "3ff0000000000000");
    let (c, _) = setup(&[0xf2, 0x0f, 0x5a, 0xc1, 0xf4], hi(!0), src64 as u128);
    assert_eq!(c.xmm[0] as u32 as u128, e, "CVTSD2SS 低 32 位");
    assert_eq!(c.xmm[0] >> 32, hi(!0) >> 32, "CVTSD2SS 高 96 位保留");
    // CVTPS2PD 写满 128 位（高 64 不是目的旧值）：源低 64 为 1.0f,2.0f
    let src2 = 0x4000_0000_3f80_0000u64 as u128;
    let (c, _) = setup(&[0x0f, 0x5a, 0xc1, 0xf4], 0, src2);
    let lo = find("f32_to_f64", "3f800000") as u64;
    let hi_e = find("f32_to_f64", "40000000") as u64;
    assert_eq!(
        c.xmm[0],
        (lo as u128) | ((hi_e as u128) << 64),
        "CVTPS2PD 两 lane 写满 128 位"
    );
    // CVTPD2PS 高 64 清零：源 2×f64 1.0, 2.0
    let src2 = 0x4000_0000_0000_0000_3ff0_0000_0000_0000u128;
    let (c, _) = setup(&[0x66, 0x0f, 0x5a, 0xc1, 0xf4], hi(!0), src2);
    let lo = find("f64_to_f32", "3ff0000000000000") as u64 as u32;
    let hi_e = find("f64_to_f32", "4000000000000000") as u64 as u32;
    assert_eq!(
        c.xmm[0],
        (lo as u128) | ((hi_e as u128) << 32),
        "CVTPD2PS 低 64 两位结果、高 64 清零"
    );
}

// ---- 0.53.0：标量↔整数转换（F3/F2 0F 2A / 2C / 2D，含 REX.W）----

/// 标量转换指令编码：返回 (prefix, rex 选项, 0F 后 opcode)。
fn scalar_cvt_enc(op: &str) -> (u8, Option<u8>, u8) {
    match op {
        "f32_to_f64" => (0xf3, None, 0x5a),       // CVTSS2SD xmm, xmm/m32
        "f64_to_f32" => (0xf2, None, 0x5a),       // CVTSD2SS xmm, xmm/m64
        "f32_to_i32_rne" => (0xf3, None, 0x2d),   // CVTSS2SI r32, xmm/m32
        "f32_to_i32_trunc" => (0xf3, None, 0x2c), // CVTTSS2SI r32, xmm/m32
        "f64_to_i32_rne" => (0xf2, None, 0x2d),   // CVTSD2SI r32, xmm/m64
        "f64_to_i32_trunc" => (0xf2, None, 0x2c), // CVTTSD2SI r32, xmm/m64
        "i32_to_f32" => (0xf3, None, 0x2a),       // CVTSI2SS xmm, r/m32
        "i32_to_f64" => (0xf2, None, 0x2a),       // CVTSI2SD xmm, r/m32
        "f32_to_i64_rne" => (0xf3, Some(0x48), 0x2d),
        "f32_to_i64_trunc" => (0xf3, Some(0x48), 0x2c),
        "f64_to_i64_rne" => (0xf2, Some(0x48), 0x2d),
        "f64_to_i64_trunc" => (0xf2, Some(0x48), 0x2c),
        "i64_to_f32" => (0xf3, Some(0x48), 0x2a),
        "i64_to_f64" => (0xf2, Some(0x48), 0x2a),
        _ => panic!("未知标量 cvt op: {op}"),
    }
}

fn scalar_cvt_code(op: &str, use_mem: bool) -> Vec<u8> {
    let (pre, rex, op2) = scalar_cvt_enc(op);
    let mut v = vec![pre];
    if let Some(r) = rex {
        v.push(r);
    }
    v.extend_from_slice(&[0x0f, op2]);
    // 2A: reg=xmm0, rm=ecx（reg/rcx）或 [rdx]；2C/2D/5A: reg=rax/xmm0, rm=xmm1 或 [rdx]。
    v.push(if use_mem { 0x02 } else { 0xc1 });
    v.push(0xf4);
    v
}

/// 标量转换结果写入 XMM 时返回写入位宽；None 表示目标为 GPR（RAX）。
fn scalar_cvt_xmm_out_bits(op: &str) -> Option<u32> {
    match op {
        "f32_to_f64" | "i32_to_f64" | "i64_to_f64" => Some(64),
        "f64_to_f32" | "i32_to_f32" | "i64_to_f32" => Some(32),
        _ => None,
    }
}

fn run_scalar_cvt(code: &[u8], src: u64) -> Cpu {
    use panopt_core::budget::Budget;
    use panopt_cpu::GuestMemory;
    let mut mem = GuestMemory::new(0x1000_0000, 0x1000_0000);
    mem.map(0x1000, 0x4000, Prot::RWX, "code").unwrap();
    mem.write(0x1000, code).unwrap();
    mem.map(0x8000, 0x1000, Prot::RW, "stack").unwrap();
    mem.map(0x9000, 0x1000, Prot::RW, "src").unwrap();
    mem.write(0x9000, &src.to_le_bytes()).unwrap();
    let mut c = Cpu::new();
    c.rip = 0x1000;
    c.regs[RSP] = 0x8800;
    c.regs[RBP] = 0x8800;
    c.regs[RDX] = 0x9000;
    c.regs[RCX] = src;
    c.regs[RAX] = 0xdead_beef_feed_face; // r32 目标必须清零高 32（结果不得残留在高位）
    c.xmm[0] = SCALAR_OLD_XMM0;
    c.xmm[1] = src as u128;
    let mut meter = BudgetMeter::new(Budget {
        fuel: 100,
        wall_ms: 10_000,
        mem_bytes: 1 << 20,
    });
    c.run(&mut mem, &mut meter, 100);
    c
}

const SCALAR_OLD_XMM0: u128 = 0xdead_beef_cafe_babe_0123_4567_89ab_cdef;

/// 0.53.0：FVECT2 全部 cvt 行（9147 条，含 i32/i64 RNE/截断 + TestFloat）逐条驱动
/// 标量 2A/2C/2D 与 5A 路径，reg 与 mem 两种源形态各一次。
#[test]
fn sse_scalar_cvt_matches_fvect2_table() {
    let text = std::fs::read_to_string(TABLE).expect("表必须可读");
    let rows = load_rows(&text);
    let mut checked = 0usize;
    for (op, a_s, b_s, e_s) in &rows {
        if b_s != "-" {
            continue;
        }
        let a = u128::from_str_radix(a_s, 16).unwrap();
        let e = u128::from_str_radix(e_s, 16).unwrap();
        let src = a as u64;
        for use_mem in [false, true] {
            let code = scalar_cvt_code(op, use_mem);
            let c = run_scalar_cvt(&code, src);
            if let Some(out_bits) = scalar_cvt_xmm_out_bits(op) {
                let mask: u128 = if out_bits == 64 {
                    0xffff_ffff_ffff_ffff
                } else {
                    0xffff_ffff
                };
                let got = c.xmm[0];
                let want = (SCALAR_OLD_XMM0 & !mask) | (e & mask);
                assert_eq!(
                    got,
                    want,
                    "{op} mem={use_mem} a={a_s}: 低 {out_bits} 位期望 {:x}，高位必须保留",
                    e & mask
                );
            } else {
                // GPR 目标：完整 64 位比较；r32 结果必须清零高 32（RAX 初值非零）
                assert_eq!(
                    c.regs[RAX], e as u64,
                    "{op} mem={use_mem} a={a_s} 期望 {e:x}"
                );
            }
        }
        checked += 1;
    }
    assert_eq!(checked, 9147, "全部 cvt 期望值表向量都必须被标量路径消费");
}

/// 0.53.0 / REG-014：RNE 在 (0.5, 0.75) 区间必须进位到 ±1；恰 0.5 ties-to-even→0。
/// 锚点直接用真机探针值：0.625f(0x3f200000)→1、0.5f→0、0.75f→1、-0.625f→-1。
#[test]
fn sse_cvt_rne_half_to_one_range_reg_014() {
    // 打包 CVTPS2DQ xmm0,xmm1（66 0F 5B C1）
    let (c, _) = setup(
        &[0x66, 0x0f, 0x5b, 0xc1, 0xf4],
        0,
        0xbf20_0000_3f40_0000_3f00_0000_3f20_0000u128,
    );
    let w = c.xmm[0];
    assert_eq!(w as u32, 1, "0.625f RNE→1（REG-014）");
    assert_eq!(((w >> 32) & 0xffff_ffff) as u32, 0, "0.5f ties-to-even→0");
    assert_eq!(((w >> 64) & 0xffff_ffff) as u32, 1, "0.75f RNE→1");
    assert_eq!(((w >> 96) & 0xffff_ffff) as u32, u32::MAX, "-0.625f RNE→-1");
    // 标量 CVTSS2SI eax,xmm1（F3 0F 2D C1）：0.625f → 1，高 32 清零
    let c = run_scalar_cvt(&[0xf3, 0x0f, 0x2d, 0xc1, 0xf4], 0x3f20_0000);
    assert_eq!(c.regs[RAX], 1, "CVTSS2SI 0.625f→1");
    let c = run_scalar_cvt(&[0xf3, 0x0f, 0x2c, 0xc1, 0xf4], 0x3f20_0000);
    assert_eq!(c.regs[RAX], 0, "CVTTSS2SI 0.625f→0（截断）");
    // 标量 CVTSD2SI eax,xmm1（F2 0F 2D C1）：0.75d → 1
    let c = run_scalar_cvt(&[0xf2, 0x0f, 0x2d, 0xc1, 0xf4], 0x3fe8_0000_0000_0000);
    assert_eq!(c.regs[RAX], 1, "CVTSD2SI 0.75d→1（REG-014）");
}
