//! 0.63.0：FMA3 的 YMM 形态（VEX.256，L=1）期望值表（PANOPT-FVECT8）契约 + 全量消费。
//!
//! 表由 `differential/float_vectors_fma256.py` 生成：Python 复用 FVECT3 的
//! `fractions.Fraction` 精确有理数单舍入 RNE + Intel SDM 的 FMA NaN/无效运算规则，
//! 逐 lane 独立算出 256 位期望（8×f32 / 4×f64），另用宿主 libm 的 `fma`/`fmaf`
//! 对「无 NaN 的行」交叉验证（全量 NaN 行由真机 `-mfma` 复核，见 ADR 0063）。
//!
//! 为什么需要这张表：**Unicorn 2.1.4 对 VEX FMA3 报 `UC_ERR_INSN_INVALID`**，不能当
//! 真后端（ADR 0056/0057/0062）；FVECT3/FVECT4 只覆盖 128 位 XMM 形态。
//!
//! 驱动约定（与 FVECT3/FVECT4 同构）：行内 a=xmm0(dst)、b=xmm1(rm)、c=xmm2(vvvv)，
//! 指令 `C4 E2 [W vvvv=2 L=1 pp=1] op2 C1`，即 `dst=ymm0, rm=ymm1, vvvv=ymm2`。

use std::path::Path;

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use panopt_cpu::x86::Step;
use panopt_cpu::{Cpu, GuestMemory};

const TABLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../differential/float_vectors_fma256.json"
);

const DATA: u64 = 0x2000;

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

/// 解析全部 op 对象（`op|a|b|c|expect` 五元组）；字段顺序无关，容忍空白/换行。
fn load_rows(text: &str) -> Vec<(String, String, String, String, String)> {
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
            field("c"),
            field("expect"),
        ));
        rest = &rest[end..];
    }
    out
}

fn canonical(rows: &[(String, String, String, String, String)]) -> String {
    let mut s = String::new();
    for (op, a, b, c, e) in rows {
        s.push_str(&format!("{op}|{a}|{b}|{c}|{e}\n"));
    }
    s
}

fn hex_u128(s: &str) -> u128 {
    u128::from_str_radix(s, 16).expect("hex 位模式")
}

/// 4 个 f32 位模式 → 128 位（lane0 最低）。256 位行里低/高半各由 4 lane 组成。
fn pack4_f32(xs: [u32; 4]) -> u128 {
    (0..4).fold(0u128, |acc, i| acc | ((xs[i] as u128) << (i * 32)))
}

/// 把 4-lane 的 128 位半扩成 256 位行的 64 hex（高半在前，lane 小端）。
fn hex256_from_half(half: u128) -> String {
    format!("{half:032x}{half:032x}")
}

/// 64 hex 的 256 位 → (低 128, 高 128)；按 lane 小端（hex 的末 32 位是低 128 位）。
fn split256(hex: &str) -> (u128, u128) {
    assert_eq!(hex.len(), 64, "256 位应 64 hex: {hex}");
    (hex_u128(&hex[32..]), hex_u128(&hex[..32]))
}

fn setup(code: &[u8]) -> (Cpu, GuestMemory) {
    let mut m = GuestMemory::new(0x0010_0000, 0x0001_0000);
    m.map(0x1000, 0x1000, Prot::RX, "code").unwrap();
    m.map(DATA, 0x1000, Prot::RW, "data").unwrap();
    m.write_init(0x1000, code).unwrap();
    let mut c = Cpu::new();
    c.rip = 0x1000;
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

/// `op` 名（`f32_fmadd132` 等）→ (opcode, W)。opcode 低 nibble：6=addsub、7=subadd、
/// 8=fmadd、A=fmsub、C=fnmadd、E=fnmsub；高 nibble：9=132、A=213、B=231。
fn opcode_for(op: &str) -> (u8, bool) {
    let (prec, rest) = op.split_once('_').expect("op 形如 f32_fmadd132");
    let w = prec == "f64";
    let (variant, order) = rest.split_at(rest.len() - 3);
    let base: u8 = match order {
        "132" => 0x90,
        "213" => 0xa0,
        "231" => 0xb0,
        _ => panic!("未知 order: {order}"),
    };
    let low: u8 = match variant {
        "fmaddsub" => 0x06,
        "fmsubadd" => 0x07,
        "fmadd" => 0x08,
        "fmsub" => 0x0a,
        "fnmadd" => 0x0c,
        "fnmsub" => 0x0e,
        _ => panic!("未知 variant: {variant}"),
    };
    (base | low, w)
}

/// VEX.256 FMA3：`C4 E2 [W vvvv=2 L=1 pp=1] op2 C1` → dst=ymm0、rm=ymm1、vvvv=ymm2。
fn fma256_code(op2: u8, w: bool) -> [u8; 6] {
    let byte2 = ((w as u8) << 7) | ((!2u8 & 0xf) << 3) | 0b101;
    [0xC4, 0xE2, byte2, op2, 0xC1, 0xF4]
}

#[test]
fn float_vectors_fma256_schema_and_digest() {
    let p = Path::new(TABLE);
    let text = std::fs::read_to_string(p).expect("float_vectors_fma256.json 必须在册");
    assert_eq!(json_str(&text, "schema").as_deref(), Some("PANOPT-FVECT8"));
    assert_eq!(json_str(&text, "version").as_deref(), Some("0.63.0"));
    let rows = load_rows(&text);
    // 36 形态（6 运算 × 3 顺序 × f32/f64）× 每形态 56 个向量（34 旋转 + 9 特殊 + 13 非 NaN 旋转）
    assert_eq!(rows.len(), 2016, "36×56");
    let digest = format!("0x{:016x}", fnv1a(canonical(&rows).as_bytes()));
    assert_eq!(json_str(&text, "digest").as_deref(), Some(digest.as_str()));
    assert!(rows.iter().all(|r| r.1.len() == 64 && r.4.len() == 64));

    // 锚点（按位写出期望，不经生成器路径）
    let one_hex = hex256_from_half(pack4_f32([0x3F80_0000; 4]));
    // fmsub132：1×1 −(−1) = 2（全 8 lane）；表里特殊向量 #7 是 a=1,b=1,c=−1
    let neg_one_hex = hex256_from_half(pack4_f32([0xBF80_0000; 4]));
    let anchor = rows
        .iter()
        .find(|r| r.0 == "f32_fmsub132" && r.1 == one_hex && r.2 == one_hex && r.3 == neg_one_hex)
        .expect("f32_fmsub132 的 (1,1,−1) 行必须在册");
    assert_eq!(
        anchor.4,
        hex256_from_half(pack4_f32([0x4000_0000; 4])),
        "1×1−(−1) 应为全 2.0"
    );
    // 零符号：a=+0,b=−0,c=−0 → 132 得 −0（0x80000000 全 lane）
    let pos_zero_hex = hex256_from_half(pack4_f32([0x0000_0000; 4]));
    let neg_zero_hex = hex256_from_half(pack4_f32([0x8000_0000; 4]));
    assert!(
        rows.iter().any(|r| r.0 == "f32_fmadd132"
            && r.1 == pos_zero_hex
            && r.2 == neg_zero_hex
            && r.3 == neg_zero_hex
            && r.4 == neg_zero_hex),
        "（+0）×（−0）+（−0）应为 −0"
    );
    // 无效运算行：0×inf + 1 → 负 indefinite（0xffc00000 全 lane）
    let indef_hex = hex256_from_half(pack4_f32([0xFFC0_0000; 4]));
    assert!(
        rows.iter()
            .any(|r| r.0 == "f32_fmadd132" && r.4 == indef_hex),
        "0×inf 应期望 x86 负 indefinite"
    );
    // sNaN 在 a：quiet 化并保留 payload（0x7fc00001 全 lane）
    let q1_hex = hex256_from_half(pack4_f32([0x7FC0_0001; 4]));
    assert!(rows.iter().any(|r| r.0 == "f32_fmadd132" && r.4 == q1_hex));
    // 精确乘积溢出：max×max + 1 → +inf（0x7f800000 全 lane）
    let inf_hex = hex256_from_half(pack4_f32([0x7F80_0000; 4]));
    assert!(
        rows.iter().any(|r| r.0 == "f32_fmadd132" && r.4 == inf_hex),
        "max×max+1 应期望 +inf"
    );
}

#[test]
fn fma3_ymm_matches_fvect8_table() {
    let text = std::fs::read_to_string(TABLE).expect("float_vectors_fma256.json 必须在册");
    let rows = load_rows(&text);
    assert_eq!(rows.len(), 2016);

    let mut checked = 0usize;
    let mut seen: std::collections::BTreeSet<(u8, bool)> = std::collections::BTreeSet::new();
    for (op, a_txt, b_txt, c_txt, e_txt) in &rows {
        let (op2, w) = opcode_for(op);
        let (a_lo, a_hi) = split256(a_txt);
        let (b_lo, b_hi) = split256(b_txt);
        let (c_lo, c_hi) = split256(c_txt);
        let (e_lo, e_hi) = split256(e_txt);
        let (cpu, _, s) = run_with(&fma256_code(op2, w), |c_, _| {
            c_.xmm[0] = a_lo;
            c_.ymm_hi[0] = a_hi;
            c_.xmm[1] = b_lo;
            c_.ymm_hi[1] = b_hi;
            c_.xmm[2] = c_lo;
            c_.ymm_hi[2] = c_hi;
        });
        assert_eq!(
            s,
            Step::Halt,
            "{op} 需正常停机: a={a_txt} b={b_txt} c={c_txt}"
        );
        assert_eq!(
            (cpu.xmm[0], cpu.ymm_hi[0]),
            (e_lo, e_hi),
            "{op} a={a_txt} b={b_txt} c={c_txt}: 期望 {e_txt} 实际 lo={:032x} hi={:032x}",
            cpu.xmm[0],
            cpu.ymm_hi[0]
        );
        // 只写 dst：源寄存器（rm/vvvv）两半都不许被踩
        assert_eq!(cpu.xmm[1], b_lo, "{op} 不得改 rm 低半");
        assert_eq!(cpu.ymm_hi[1], b_hi, "{op} 不得改 rm 高半");
        assert_eq!(cpu.xmm[2], c_lo, "{op} 不得改 vvvv 低半");
        assert_eq!(cpu.ymm_hi[2], c_hi, "{op} 不得改 vvvv 高半");
        seen.insert((op2, w));
        checked += 1;
    }
    assert_eq!(checked, 2016, "每行都要驱动");
    assert_eq!(seen.len(), 36, "36 个打包形态（18 opcode × PS/PD）都出现过");
}

#[test]
fn fma3_ymm_scalar_with_l1_faults_and_records_opcode() {
    // SDM：标量 VEX FMA3（低 nibble 奇 9/B/D/F）要求 L=0；L=1 → #UD。
    for op2 in [0x99u8, 0x9b, 0x9d, 0x9f, 0xa9, 0xab, 0xb9, 0xbf] {
        let code = fma256_code(op2, false);
        let (cpu, _, s) = run_with(&code, |c_, _| {
            c_.xmm[0] = 0x1111_2222_3333_4444_5555_6666_7777_8888;
            c_.xmm[1] = 1;
            c_.xmm[2] = 2;
        });
        assert!(
            matches!(s, Step::Fault(_)),
            "标量 FMA3 + L=1 必须 Fault（op2={op2:02X}），got {s:?}"
        );
        assert!(
            cpu.unsupported_opcodes.contains(&(0x0f00 | op2 as u16)),
            "必须把 0x0f{op2:02X} 记进 unsupported_opcodes（op2={op2:02X}）"
        );
        // fail-closed：Fault 前不得改目的寄存器
        assert_eq!(cpu.xmm[0], 0x1111_2222_3333_4444_5555_6666_7777_8888);
        assert_eq!(cpu.ymm_hi[0], 0);
    }
}

#[test]
fn fma3_ymm_memory_operand_reads_32_bytes() {
    // vfmadd132ps ymm0, ymm1, [rdx]：a=ymm0=(1..8)，rm=[rdx]=(1,1,1,1, 2,2,2,2)，vvvv=ymm1=0.5
    // → 结果 lane：1*1+0.5=1.5 … 4.5；高半：5*2+0.5=10.5 … 16.5（两半不同，能抓到半混用）
    let mut data = vec![0u8; 64];
    let a = [1.0f32, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0];
    let mem = [1.0f32, 1.0, 1.0, 1.0, 2.0, 2.0, 2.0, 2.0];
    for i in 0..8 {
        data[i * 4..i * 4 + 4].copy_from_slice(&a[i].to_le_bytes());
        data[32 + i * 4..36 + i * 4].copy_from_slice(&mem[i].to_le_bytes());
    }
    let code = [
        0x48, 0xBA, 0x20, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rdx, 0x2020
        0xC4, 0xE2, 0x6D, 0x98, 0x02, // vfmadd132ps ymm0, ymm1, [rdx]（mod=00 rm=010）
        0xF4,
    ];
    // 注意：rdx=0x2020 指向 data+0x20 的 mem 块
    let bits = |xs: [f32; 4]| -> u128 { pack4_f32(xs.map(|x| x.to_bits())) };
    let (cpu, _, s) = run_with(&code, |c_, m| {
        m.write_init(DATA, &data).unwrap();
        c_.xmm[0] = bits([a[0], a[1], a[2], a[3]]);
        c_.ymm_hi[0] = bits([a[4], a[5], a[6], a[7]]);
        let half = pack4_f32([0.5f32.to_bits(); 4]);
        // vvvv=2 → 第三操作数在 ymm2（C4 E2 6D 的 vvvv 字段=2）
        c_.xmm[2] = half;
        c_.ymm_hi[2] = half;
    });
    assert_eq!(s, Step::Halt);
    let got_lo: Vec<f32> = (0..4)
        .map(|i| f32::from_bits((cpu.xmm[0] >> (i * 32)) as u32))
        .collect();
    let got_hi: Vec<f32> = (0..4)
        .map(|i| f32::from_bits((cpu.ymm_hi[0] >> (i * 32)) as u32))
        .collect();
    assert_eq!(got_lo, vec![1.5, 2.5, 3.5, 4.5]);
    assert_eq!(got_hi, vec![10.5, 12.5, 14.5, 16.5]);
}

#[test]
fn fma3_ymm_memory_straddling_unmapped_page_faults() {
    // [rdx] 只余 16 字节在页内：256 位读要 32 字节 → 必须 Fault（fail-closed，不得半读）
    let code = [
        0x48, 0xBA, 0xF0, 0x2F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rdx, 0x2FF0
        0xC4, 0xE2, 0x6D, 0x98, 0x02, // vfmadd132ps ymm0, ymm1, [rdx]
        0xF4,
    ];
    let (cpu, _, s) = run_with(&code, |c_, _| {
        c_.xmm[0] = 0x3F80_0000;
        c_.ymm_hi[0] = 0x3F80_0000;
    });
    assert!(
        matches!(s, Step::Fault(_)),
        "跨页 32 字节读必须 Fault: {s:?}"
    );
    assert_eq!(cpu.xmm[0], 0x3F80_0000, "Fault 前不得写目的寄存器");
    assert_eq!(cpu.ymm_hi[0], 0x3F80_0000);
}

#[test]
fn fma3_ymm_in_place_dst_equals_sources() {
    // vfmadd132ps ymm0, ymm0, ymm0（ModRM C0，vvvv=0）：a=b=c=ymm0 → x*x + x
    let code = [0xC4, 0xE2, 0x7D, 0x98, 0xC0, 0xF4];
    let mut a = [0u8; 32];
    for i in 0..8 {
        a[i * 4..i * 4 + 4].copy_from_slice(&((i + 1) as f32).to_le_bytes());
    }
    let (cpu, _, s) = run_with(&code, |c_, _| {
        c_.xmm[0] = u128::from_le_bytes(a[..16].try_into().unwrap());
        c_.ymm_hi[0] = u128::from_le_bytes(a[16..].try_into().unwrap());
    });
    assert_eq!(s, Step::Halt);
    let mut got = Vec::new();
    for i in 0..4 {
        got.push(f32::from_bits((cpu.xmm[0] >> (i * 32)) as u32));
    }
    for i in 0..4 {
        got.push(f32::from_bits((cpu.ymm_hi[0] >> (i * 32)) as u32));
    }
    assert_eq!(
        got,
        (1..=8).map(|x| (x * x + x) as f32).collect::<Vec<f32>>(),
        "in-place 132：x*x + x"
    );
}
