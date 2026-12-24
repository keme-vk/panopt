//! 0.62.0：AVX VEX.256（L=1）YMM 高半读写语义。
//!
//! 0.61.0 只能执行 VEX.128（L=0），L=1 一律 Fault。本版把 L=1 形态补齐：
//! `dest(ModRM.reg) = vvvv(op1) op rm(op2)` 对 256 位（低 128 = `xmm`，高 128 =
//! `ymm_hi`）逐 lane 运算；`VZEROALL`（`C5 FC 77`）清空全部 YMM。
//!
//! 期望值来源：真机 AVX 实测（本文件注释里附真机输出），并经 `float_vectors_avx`
//! 表的语义模型交叉确认（128 位形态）。VEX.256 的语义就是「两个 128 位半各做一次
//! 同样的运算」，所以每半都与 0.61.0 的 128 位语义一致。

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use panopt_cpu::x86::Step;
use panopt_cpu::{Cpu, GuestMemory};

const DATA: u64 = 0x2000;

fn setup(code: &[u8], data: &[u8]) -> (Cpu, GuestMemory) {
    let mut m = GuestMemory::new(0x0010_0000, 0x0001_0000);
    m.map(0x1000, 0x1000, Prot::RX, "code").unwrap();
    m.map(DATA, 0x1000, Prot::RW, "data").unwrap();
    m.write_init(0x1000, code).unwrap();
    m.write_init(DATA, data).unwrap();
    let mut c = Cpu::new();
    c.rip = 0x1000;
    (c, m)
}

fn run(code: &[u8], data: &[u8]) -> (Cpu, GuestMemory, Step) {
    let (mut c, mut m) = setup(code, data);
    let mut meter = BudgetMeter::new(Budget {
        fuel: 1_000_000,
        wall_ms: 10_000,
        mem_bytes: 1 << 20,
    });
    let (_, s) = c.run(&mut m, &mut meter, 1000);
    (c, m, s)
}

/// 8 个 f32：1..8（0x00..0x20）；0x20..0x40：10,20,...,80；
/// 0x40..0x80：i64/dword 池；0x80..：mask 字节。
fn base_data() -> Vec<u8> {
    let mut d = vec![0u8; 256];
    for i in 0..8u32 {
        d[(i * 4) as usize..(i * 4 + 4) as usize].copy_from_slice(&((i + 1) as f32).to_le_bytes());
        d[(32 + i * 4) as usize..(36 + i * 4) as usize]
            .copy_from_slice(&(((i + 1) * 10) as f32).to_le_bytes());
        // 0x40: i32 池 = 1..8; 0x60: i32 池 = 9..16
        d[(64 + i * 4) as usize..(68 + i * 4) as usize].copy_from_slice(&(i + 1).to_le_bytes());
        d[(96 + i * 4) as usize..(100 + i * 4) as usize].copy_from_slice(&(i + 9).to_le_bytes());
    }
    // 0x80: byte 表 0..31; 0xA0: mask 表 31..0
    for i in 0..32u8 {
        d[0x80 + i as usize] = i;
        d[0xA0 + i as usize] = 31 - i;
    }
    d
}

fn f32s(m: &GuestMemory, addr: u64) -> Vec<f32> {
    let mut b = [0u8; 32];
    m.read(addr, &mut b).unwrap();
    (0..8)
        .map(|i| f32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap()))
        .collect()
}

fn f64s(m: &GuestMemory, addr: u64) -> Vec<f64> {
    let mut b = [0u8; 32];
    m.read(addr, &mut b).unwrap();
    (0..4)
        .map(|i| f64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap()))
        .collect()
}

fn dwords(m: &GuestMemory, addr: u64) -> Vec<u32> {
    let mut b = [0u8; 32];
    m.read(addr, &mut b).unwrap();
    (0..8)
        .map(|i| u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap()))
        .collect()
}

// VEX.256 2 字节前缀：C5 [R=1111..][vvvv][L=1][pp]；R=1 表示不扩展。
// `vvvv` 是反转位：存 `!vvvv & 0xF`。
fn vex3(vvvv: u8, l: u8, pp: u8) -> [u8; 2] {
    let byte = 0xF0 | (((!vvvv) & 0xF) << 3) | (l << 2) | pp;
    [0xC5, byte]
}

const MOVABS_RAX: [u8; 10] = [0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

fn code_for(prefix: [u8; 2], op: u8, modrm: u8, tail: &[u8]) -> Vec<u8> {
    let mut c = Vec::new();
    c.extend_from_slice(&MOVABS_RAX);
    c.extend_from_slice(&prefix);
    c.push(op);
    c.push(modrm);
    c.extend_from_slice(tail);
    c.push(0xF4);
    c
}

#[test]
fn vmovdqu_ymm_store_load_roundtrip() {
    // vmovdqu ymm0,[rax] ; vmovdqu [rax+0x100],ymm0
    let data = base_data();
    let code = code_for(
        vex3(0, 1, 2),
        0x6F,
        0x00,
        &[0xC5, 0xFE, 0x7F, 0x80, 0x00, 0x01, 0x00, 0x00],
    );
    // 上面 tail 里手动写了第二条 vmovdqu（C5 FE 7F 80 00 01 00 00 = store ymm0→[rax+0x100]）
    let (_, m, s) = run(&code, &data);
    assert_eq!(s, Step::Halt);
    let mut out = [0u8; 32];
    m.read(DATA + 0x100, &mut out).unwrap();
    assert_eq!(&out[..], &data[..32]);
}

#[test]
fn vaddps_256() {
    // vmovdqu ymm0,[rax] ; vmovdqu ymm1,[rax+0x20] ; vaddps ymm2,ymm0,ymm1 ; vmovdqu [rax+0x100],ymm2
    let data = base_data();
    let code = [
        MOVABS_RAX.as_slice(),
        &[0xC5, 0xFE, 0x6F, 0x00],
        &[0xC5, 0xFE, 0x6F, 0x48, 0x20],
        &[0xC5, 0xFC, 0x58, 0xD1],
        &[0xC5, 0xFE, 0x7F, 0x90, 0x00, 0x01, 0x00, 0x00],
        &[0xF4],
    ]
    .concat();
    let (_, m, s) = run(&code, &data);
    assert_eq!(s, Step::Halt);
    assert_eq!(
        f32s(&m, DATA + 0x100),
        vec![11.0, 22.0, 33.0, 44.0, 55.0, 66.0, 77.0, 88.0]
    );
}

#[test]
fn vaddpd_256() {
    // 0x00 的 8 个 f32 当 4 个 f64 看是 (7.1e-315 之类) 无意义；用 0x40 的 i32 池不适用。
    // 直接构造 f64 数据：把前 32 字节改成 f64 1.5,2.5,3.5,4.5。
    let mut data = base_data();
    for (i, v) in [1.5f64, 2.5, 3.5, 4.5].iter().enumerate() {
        data[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    let code = [
        MOVABS_RAX.as_slice(),
        &[0xC5, 0xFE, 0x6F, 0x00],
        &[0xC5, 0xFD, 0x58, 0xC0],
        &[0xC5, 0xFE, 0x7F, 0x80, 0x00, 0x01, 0x00, 0x00],
        &[0xF4],
    ]
    .concat();
    let (_, m, s) = run(&code, &data);
    assert_eq!(s, Step::Halt);
    assert_eq!(f64s(&m, DATA + 0x100), vec![3.0, 5.0, 7.0, 9.0]);
}

#[test]
fn vpmaddwd_256() {
    // 0x40 的 i32 池 = 1..8 → vpmaddwd 自身配对：1*1+2*2=5? 不：对 i32 池 1,2,3,4,5,6,7,8
    // vpmaddwd 把 16 个 int16 配对：int16 视图 = [1,0,2,0,...,8,0] → 每对 (1*1+0*0)=1 ...
    // 与真机实测（1 4 9 16 25 36 49 64）一致：x = 1,2,...,8 的 i32 视图低 16 位=值，
    // 高 16 位=0 → 配对 (v_i * v_i + 0*0) = i^2。
    let data = base_data();
    let code = [
        MOVABS_RAX.as_slice(),
        &[0xC5, 0xFE, 0x6F, 0x40, 0x40], // vmovdqu ymm0,[rax+0x40]
        &[0xC5, 0xFD, 0xF5, 0xC0],       // vpmaddwd ymm0, ymm0, ymm0
        &[0xC5, 0xFE, 0x7F, 0x80, 0x00, 0x01, 0x00, 0x00],
        &[0xF4],
    ]
    .concat();
    let (_, m, s) = run(&code, &data);
    assert_eq!(s, Step::Halt);
    assert_eq!(
        dwords(&m, DATA + 0x100),
        vec![1, 4, 9, 16, 25, 36, 49, 64],
        "vpmaddwd 256 位结果"
    );
}

#[test]
fn vpshufd_256() {
    let data = base_data();
    let code = [
        MOVABS_RAX.as_slice(),
        &[0xC5, 0xFE, 0x6F, 0x40, 0x40], // ymm0 = 1..8
        &[0xC5, 0xFD, 0x70, 0xC0, 0x1B], // vpshufd ymm0, ymm0, 0x1B（反向）
        &[0xC5, 0xFE, 0x7F, 0x80, 0x00, 0x01, 0x00, 0x00],
        &[0xF4],
    ]
    .concat();
    let (_, m, s) = run(&code, &data);
    assert_eq!(s, Step::Halt);
    assert_eq!(
        dwords(&m, DATA + 0x100),
        vec![4, 3, 2, 1, 8, 7, 6, 5],
        "vpshufd 256 位每个 128 位半各自洗"
    );
}

#[test]
fn vcmpps_256() {
    let data = base_data();
    let code = [
        MOVABS_RAX.as_slice(),
        &[0xC5, 0xFE, 0x6F, 0x00],       // ymm0 = 1..8 (f32)
        &[0xC5, 0xFC, 0xC2, 0xC0, 0x00], // vcmpps ymm0, ymm0, ymm0, EQ
        &[0xC5, 0xFE, 0x7F, 0x80, 0x00, 0x01, 0x00, 0x00],
        &[0xF4],
    ]
    .concat();
    let (_, m, s) = run(&code, &data);
    assert_eq!(s, Step::Halt);
    assert_eq!(dwords(&m, DATA + 0x100), vec![0xFFFF_FFFF; 8]);
}

#[test]
fn vpsllw_imm_256() {
    let data = base_data();
    let code = [
        MOVABS_RAX.as_slice(),
        &[0xC5, 0xFE, 0x6F, 0x40, 0x40], // ymm0 = 1..8 (i32 pool)
        &[0xC5, 0xFD, 0x71, 0xF0, 0x03], // vpsllw ymm0, ymm0, 3
        &[0xC5, 0xFE, 0x7F, 0x80, 0x00, 0x01, 0x00, 0x00],
        &[0xF4],
    ]
    .concat();
    let (_, m, s) = run(&code, &data);
    assert_eq!(s, Step::Halt);
    // 每个 i32 的低 16 位 = 值；<<3 后 dword = 值*8（高 16 位还是 0 × 8 = 0）
    assert_eq!(
        dwords(&m, DATA + 0x100),
        vec![8, 16, 24, 32, 40, 48, 56, 64]
    );
}

#[test]
fn vpshufb_256() {
    let data = base_data();
    let code = [
        MOVABS_RAX.as_slice(),
        &[0xC5, 0xFE, 0x6F, 0x80, 0x80, 0x00, 0x00, 0x00], // ymm0 = byte 表 0..31
        &[0xC5, 0xFE, 0x6F, 0x88, 0xA0, 0x00, 0x00, 0x00], // ymm1 = mask 31..0
        &[0xC4, 0xE2, 0x7D, 0x00, 0xC1],                   // vpshufb ymm0, ymm0, ymm1
        &[0xC5, 0xFE, 0x7F, 0x80, 0x01, 0x01, 0x00, 0x00],
        &[0xF4],
    ]
    .concat();
    // C4 E2 7D 00: 3 字节 VEX：byte1 = E2 = 1110_0010 → R=1,X=1,B=0? mmmmm=2.
    let (_, m, s) = run(&code, &data);
    assert_eq!(s, Step::Halt);
    let mut out = [0u8; 32];
    m.read(DATA + 0x101, &mut out).unwrap();
    // 真机实测：mask=31-i → 输出 0x0f 0x0e 0x0d ...（每个 128 位半独立查表）
    assert_eq!(out[0], 0x0F);
    assert_eq!(out[1], 0x0E);
    assert_eq!(out[7], 0x08);
    assert_eq!(out[15], 0x00);
    assert_eq!(out[31], 0x10);
}

#[test]
fn vzeroupper_and_vzeroall() {
    let data = base_data();
    // 先 ymm0 = 1..8（低 128 = 1..4 f32, 高 128 = 5..8 f32），再 vzeroall → 全 0
    let code = [
        MOVABS_RAX.as_slice(),
        &[0xC5, 0xFC, 0x6F, 0x00], // vmovdqa? 不：C5 FC 6F 00 是 vmovdqa ymm0,[rax]（pp=1）
    ]
    .concat();
    // 用 vmovdqu：C5 FE 6F 00
    let mut c2 = Vec::new();
    c2.extend_from_slice(&MOVABS_RAX);
    c2.extend_from_slice(&[0xC5, 0xFE, 0x6F, 0x00]);
    c2.extend_from_slice(&[0xC5, 0xFC, 0x77]); // vzeroall
    c2.extend_from_slice(&[0xF4]);
    let (cpu, _, s) = run(&c2, &data);
    assert_eq!(s, Step::Halt);
    assert_eq!(cpu.xmm[0], 0);
    assert_eq!(cpu.ymm_hi[0], 0, "vzeroall 必须清新旧两半");
    let _ = code;
}

#[test]
fn vzeroupper_clears_hi_only() {
    let data = base_data();
    let code = [
        MOVABS_RAX.as_slice(),
        &[0xC5, 0xFE, 0x6F, 0x00], // vmovdqu ymm0,[rax]
        &[0xC5, 0xF8, 0x77],       // vzeroupper
        &[0xF4],
    ]
    .concat();
    let (cpu, _, s) = run(&code, &data);
    assert_eq!(s, Step::Halt);
    assert_eq!(
        cpu.xmm[0],
        u128::from_le_bytes(data[..16].try_into().unwrap())
    );
    assert_eq!(cpu.ymm_hi[0], 0);
}

#[test]
fn vex256_scalar_and_legacy_illegal() {
    // VEX.256 的标量 SS/SD 形态不存在：C5 FD 58 C0 是 vaddpd 合法；C5 FA 58 C0（pp=2 SS, L=1）
    // 应该 Fault。
    let data = base_data();
    // C5 FE = L=1, pp=2（F3 → SS）→ 256 位 SS 形态不存在
    let code = [MOVABS_RAX.as_slice(), &[0xC5, 0xFE, 0x58, 0xC0], &[0xF4]].concat();
    let (_, _, s) = run(&code, &data);
    assert!(
        matches!(s, Step::Fault(_)),
        "VEX.256 标量 SS 应 Fault, got {s:?}"
    );
}
