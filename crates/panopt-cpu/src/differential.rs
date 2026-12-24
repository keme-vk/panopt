//! CPU 后端差分骨架（0.14.0 / H2-WP2.1）。
//!
//! `CpuBackend` 只要求实现者产出 `Step` 并把客户机可见状态同步回 `Cpu` / `GuestMemory`。
//! 本模块在这个最小契约之上定义**可比较语义**：逐指令记录执行前后的状态快照，
//! 再用同一组确定性 `ProgramCase` 对两个后端做逐字段对照。
//!
//! 边界（写在这里，避免未来误读）：
//! - 这不是"真 CPU 后端"本身。当前左右两侧仍是内置解释器；接入 icicle-emu /
//!   Unicorn / WHP 时，适配层只需实现 `CpuBackend`，本框架与 CI 门禁原样复用。
//! - 差分对象是**客户机可见状态**，不是宿主进程状态；页内容用稳定 FNV-1a 摘要
//!   比较，避免把整页 4 KiB 字节塞进报告。
//! - `FaultInjector` 是自检装置：它故意制造一处状态偏差，用来证明门禁真的会失败，
//!   而不是"两边都跑同一个函数所以永远相等"的假阳性。

use crate::backend::CpuBackend;
use crate::memory::{GuestMemory, WriteThenExec};
use crate::x86::{Cpu, Step, RAX, RBP, RBX, RCX, RDI, RDX, RSI, RSP};
use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use std::fmt::Write as _;

const NO_REGS: &[(usize, u64)] = &[];
const CODE_ADDR: u64 = 0x0010_0000;
const DATA_ADDR: u64 = 0x0020_0000;
const STACK_ADDR: u64 = 0x0030_0000;
const STACK_SIZE: u64 = 0x1000;

/// 0.32.0 / WP3.7：SSE2 case 的两组 128 位操作数（各 16 字节，小端）。
/// A 用于 XMM0，B 用于 XMM1；B 放在 data+0x10。
/// - PADDD：lane0 `ffffffff+1→0`（wrap，不进位）、lane2 `7fffffff+1→80000000`。
/// - PXOR：lane0 `ffffffff^1→fffffffe`。
const SSE_A_B: &[u8] = &[
    // A → XMM0
    0xff, 0xff, 0xff, 0xff, 0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0x7f, 0x10, 0x00, 0x00, 0x00,
    // B → XMM1
    0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00,
];

/// 0.33.0 / WP3.7：PCMPEQD 用的两组 32 位 lane。
/// lane0 与 lane2 相等、lane1 与 lane3 不等，确保结果不是全 0/全 1 的退化情形。
const SSE_EQ_A_B: &[u8] = &[
    // A → XMM0
    0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
    // B → XMM1
    0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00,
];

/// 0.34.0 / WP3.7：16 位 lane 移位 values。后半 16 字节保留寄存器计数形式的
/// count 数据（1/2/16/0/17/3/15/4），但差分 case 改用立即数形式规避 Unicorn
/// 2.1.4 的寄存器计数 quirk；解释器两种形式都实现。符号位由 0x8000 提供。
const SSE_SHIFT_W_AB: &[u8] = &[
    // values → XMM0
    0xff, 0xff, 0x01, 0x00, 0xff, 0x7f, 0x10, 0x00, 0x00, 0x80, 0x02, 0x00, 0x01, 0x00, 0x20, 0x00,
    // 保留 count 数据（立即数形式不加载）
    0x01, 0x00, 0x02, 0x00, 0x10, 0x00, 0x00, 0x00, 0x11, 0x00, 0x03, 0x00, 0x0f, 0x00, 0x04, 0x00,
];

/// 0.34.0 / WP3.7：32 位 lane 移位 values。后半保留寄存器计数形式的 count
/// （lane2=32 用于超界断言），差分 case 使用立即数形式。
const SSE_SHIFT_D_AB: &[u8] = &[
    // values → XMM0
    0xff, 0xff, 0xff, 0xff, 0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0x7f, 0x10, 0x00, 0x00, 0x00,
    // 保留 count 数据（立即数形式不加载）
    0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// 0.34.0 / WP3.7：64 位 lane 移位 values。后半保留寄存器计数形式的 count
/// （1/4），差分 case 使用立即数形式；高 lane 结果可逐位断言。
const SSE_SHIFT_Q_AB: &[u8] = &[
    // values → XMM0
    0xff, 0xff, 0xff, 0xff, 0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0x7f, 0x10, 0x00, 0x00, 0x00,
    // 保留 count 数据（立即数形式不加载）
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// 0.35.0 / WP3.7：SSE2 饱和加减数据。A 含 0x7f / 0x80 / 0xff / 0x00 等上下界，
/// B 全 1，确保 8 位与 16 位 lane 同时出现正饱和、负饱和与正常值。
const SSE_SAT_AB: &[u8] = &[
    // A → XMM0
    0x7f, 0x80, 0x00, 0xff, 0x01, 0x7e, 0x7f, 0x80, 0x7f, 0x80, 0x00, 0xff, 0x01, 0x7e, 0x7f, 0x80,
    // B → XMM1
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
];

/// 0.35.0 / WP3.7：饱和高 lane 专用数据。低 8 字节为 0（结果正常），高 8 字节
/// 放饱和边界，用于证明 lane8..15 的结果也进入逐位差分视野。
const SSE_SAT_HIGH_AB: &[u8] = &[
    // A → XMM0
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7f, 0x80, 0x00, 0xff, 0x7f, 0x80, 0x00, 0xff,
    // B → XMM1
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
];

/// 0.36.0 / WP3.7：乘法用的两组 16 位 lane，含正数、负数（0xfffe / 0x8000）
/// 与边界（0x7fff），使 PMULLW 低 16 位与 PMULHW 高 16 位都不退化。
const SSE_MUL_AB: &[u8] = &[
    // A → XMM0
    0x02, 0x00, 0xfe, 0xff, 0x03, 0x00, 0x00, 0x80, 0x10, 0x00, 0xff, 0x7f, 0x01, 0x00, 0x00, 0x00,
    // B → XMM1
    0x04, 0x00, 0x03, 0x00, 0xfd, 0xff, 0x02, 0x00, 0x05, 0x00, 0x06, 0x00, 0x07, 0x00, 0x08, 0x00,
];

/// 0.36.0 / WP3.7：无符号 min/max 用的两组 8 位 lane，0x00/0xff/0x7f/0x80
/// 交替，确保逐 lane 的 min 与 max 产生不同结果。
const SSE_MINMAX_U_AB: &[u8] = &[
    // A → XMM0
    0x00, 0xff, 0x7f, 0x80, 0x01, 0xfe, 0x55, 0xaa, 0x12, 0xed, 0x34, 0xbc, 0x78, 0x87, 0xf0, 0x0f,
    // B → XMM1
    0xff, 0x00, 0x80, 0x7f, 0x02, 0xfd, 0xaa, 0x55, 0x0f, 0xf0, 0x87, 0x78, 0xbc, 0x34, 0xed, 0x12,
];

/// 0.36.0 / WP3.7：有符号 min/max 用的两组 16 位 lane，含 -32768/32767/-2 等，
/// 验证有符号比较与无符号比较结果不同（0x8000 < 0x0001 有符号成立）。
const SSE_MINMAX_S_AB: &[u8] = &[
    // A → XMM0
    0x02, 0x00, 0xfe, 0xff, 0x03, 0x00, 0x00, 0x80, 0x10, 0x00, 0xff, 0x7f, 0x01, 0x00, 0x00, 0x80,
    // B → XMM1
    0x04, 0x00, 0x03, 0x00, 0xfd, 0xff, 0x02, 0x00, 0x05, 0x00, 0x06, 0x00, 0x07, 0x00, 0x08, 0x00,
];

/// 0.37.0 / WP3.7：PACKSSWB / PACKUSWB 用的两组 16 位源 lane。
/// 含 -32768(0x8000)/32767(0x7fff)/256(0x0100)/-128(0xff80)/-100(0xff9c)
/// 等边界，确保有符号饱和到 [-128,127] 与无符号钳到 [0,255] 结果不同。
const SSE_PACK16_AB: &[u8] = &[
    // A → XMM0
    0x02, 0x00, 0xfe, 0xff, 0x03, 0x00, 0x00, 0x80, 0x10, 0x00, 0xff, 0x7f, 0x00, 0x01, 0x00, 0x00,
    // B → XMM1
    0x80, 0xff, 0x01, 0x00, 0xff, 0x00, 0xff, 0xff, 0x18, 0x00, 0x80, 0x00, 0x01, 0x01, 0x9c, 0xff,
];

/// 0.37.0 / WP3.7：PACKSSDW 用的两组 32 位源 lane。
/// 含 i32 的 -2/32768/2147483647/-32768/-1 等，验证饱和到 16 位有符号。
const SSE_PACK32_AB: &[u8] = &[
    // A → XMM0
    0x02, 0x00, 0x00, 0x00, 0xfe, 0xff, 0xff, 0xff, 0x00, 0x80, 0x00, 0x00, 0xff, 0xff, 0xff, 0x7f,
    // B → XMM1
    0x00, 0x80, 0xff, 0xff, 0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
];

/// 0.39.0 / WP3.7：PMULUDQ 用的两组 32 位 lane（低 32 位参与无符号乘）。
/// A 的低 dword = 3/2/1/0，B = 8/7/6/5；每 64 位 lane 取低 32 位相乘：
/// lane0 = 3*8 = 0x18，lane1 = 1*6 = 0x6。
const SSE_MULUDQ_AB: &[u8] = &[
    // A → XMM0
    0x03, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // B → XMM1
    0x08, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00,
];

/// 0.38.0 / WP3.7：PUNPCKL*/PUNPCKH* 交错用的两组字节 lane。
/// A=00..0f、B=10..1f 逐字节递增，便于逐 lane 交叉印证交错顺序与 L/H 半边。
const SSE_PUNPCK_AB: &[u8] = &[
    // A → XMM0
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    // B → XMM1
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];

/// 0.39.0 / WP3.7：PSHUFB 的 32 字节数据：前 16 = 被查表源 A（00..0f），
/// 后 16 = mask（第 12 字节 bit7 置位 → 该字节结果清零）。
const SSE_PSHUFB_AB: &[u8] = &[
    // A → XMM0（被查表源）
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    // mask → XMM1
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x80, 0x0d, 0x0e, 0x0f,
];

/// 0.41.0 / WP3.7：PSHUFLW / PSHUFHW 的 32 字节数据（16 位 word lane）。
/// A = word0..7 = 0x1000..0x1007，B = 0x2000..0x2007 —— 两源的 word 都带
/// 「来源哨兵」（0x1xxx / 0x2xxx），这样"未洗的那一半到底取自哪一路"能一眼
/// 看出来，也便于 d26 断言定位。
const SSE_PSHUF_W_AB: &[u8] = &[
    // A → XMM0：word0..7 = 1000 1001 1002 1003 1004 1005 1006 1007（小端）
    0x00, 0x10, 0x01, 0x10, 0x02, 0x10, 0x03, 0x10, 0x04, 0x10, 0x05, 0x10, 0x06, 0x10, 0x07, 0x10,
    // B → XMM1：word0..7 = 2000 2001 2002 2003 2004 2005 2006 2007（小端）
    0x00, 0x20, 0x01, 0x20, 0x02, 0x20, 0x03, 0x20, 0x04, 0x20, 0x05, 0x20, 0x06, 0x20, 0x07, 0x20,
];

/// 一个可复现的客户机程序。所有字节都是静态数据，不依赖文件、时间或宿主环境。
#[derive(Debug, Clone, Copy)]
pub struct ProgramCase {
    pub name: &'static str,
    pub code: &'static [u8],
    pub data: &'static [u8],
    pub code_addr: u64,
    pub data_addr: u64,
    pub stack_addr: u64,
    pub stack_size: u64,
    pub init_regs: &'static [(usize, u64)],
}

const fn case(
    name: &'static str,
    code: &'static [u8],
    data: &'static [u8],
    init_regs: &'static [(usize, u64)],
) -> ProgramCase {
    ProgramCase {
        name,
        code,
        data,
        code_addr: CODE_ADDR,
        data_addr: DATA_ADDR,
        stack_addr: STACK_ADDR,
        stack_size: STACK_SIZE,
        init_regs,
    }
}

/// 0.35.0 / WP3.7（0.36.0 泛化复用）：生成一条「op_a → EAX 物化 +
/// op_b → ECX 物化」的差分 case。两条指令各自从 data 重新加载 A，避免前一条
/// 结果污染后一条，使两个 opcode 的结果可分别由 `rax`/`rcx` 逐位断言。
macro_rules! lane_case2 {
    ($name:expr, $data:expr, $op_a:expr, $op_b:expr) => {
        case(
            $name,
            &[
                0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rdx, data_addr
                0xF3, 0x0F, 0x6F, 0x02, // movdqu xmm0, [rdx]  ← A
                0x48, 0x83, 0xC2, 0x10, // add rdx, 0x10 → 指向 B
                0xF3, 0x0F, 0x6F, 0x0A, // movdqu xmm1, [rdx]  ← B
                0x66, 0x0F, $op_a, 0xC1, // 第一条 XMM 二元运算 xmm0, xmm1
                0x66, 0x0F, 0x7E, 0xC0, // movd eax, xmm0  ← 第一条结果物化
                0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0, 0, 0,
                0, // movabs rdx, data_addr（复位指针）
                0xF3, 0x0F, 0x6F, 0x02, // movdqu xmm0, [rdx]  ← reload A
                0x66, 0x0F, $op_b, 0xC1, // 第二条 XMM 二元运算 xmm0, xmm1
                0x66, 0x0F, 0x7E, 0xC1, // movd ecx, xmm0  ← 第二条结果物化
                0xF4,
            ],
            $data,
            NO_REGS,
        )
    };
}

/// 0.48.0 / WP3.7：SSE 标量浮点差分数据。
/// 前 16 字节为 f32 四个值（1.0/2.0/3.0/4.0），随后 16 字节为 f64 两个值
/// （1.0/2.0），再后为边界值（+0/-0/次正规/最大有限）。全部来自 IEEE-754
/// 公开语义，期望值在 float_vectors.json（TestFloat 权威）。
const SSE_SCALAR_FP: &[u8] = &[
    // f32: 1.0 2.0 3.0 4.0
    0x00, 0x00, 0x80, 0x3f, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x40, 0x40, 0x00, 0x00, 0x80, 0x40,
    // f64: 1.0 2.0
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x3f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40,
];

/// 0.50.0 / WP3.7：SSE 浮点位逻辑 + 极值（MIN/MAX）差分数据（64 字节）。
/// 0x00 A f32 = [1.0, +0, QNaN payload 1, 2.0]
/// 0x10 B f32 = [2.0, -0, 1.0, 2.0]
/// 0x20 P     = [0x7f800001(SNaN), 0xff00ff00, 0x12345678, 0x9abcdef0]
/// 0x30 Q     = [0xffffffff, 0x0f0f0f0f, 0x0f0f0f0f, 0x00000000]
/// 真机探针期望：minps lanes = [1.0, -0(源2), 1.0(源2), 2.0]；
/// maxps lanes = [2.0(源2), -0(源2), …]；andps P0&Q0 = SNaN 原样（不 quiet）；
/// andnps = ~P & Q。
const SSE_FP_LOGIC_MINMAX: &[u8] = &[
    // A f32
    0x00, 0x00, 0x80, 0x3f, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0xc0, 0x7f, 0x00, 0x00, 0x00, 0x40,
    // B f32
    0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x80, 0x3f, 0x00, 0x00, 0x00, 0x40,
    // P（含 SNaN 位模式）
    0x01, 0x00, 0x80, 0x7f, 0x00, 0xff, 0x00, 0xff, 0x78, 0x56, 0x34, 0x12, 0xf0, 0xde, 0xbc, 0x9a,
    // Q
    0xff, 0xff, 0xff, 0xff, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x00, 0x00, 0x00, 0x00,
];

/// 0.50.0 / WP3.7：SSE 标量极值（MINSS/MAXSS/MINSD/MAXSD）差分数据（96 字节）。
/// 0x00 S1 = f32 1.0 + 高 96 位哨兵 [11111111,22222222,33333333]
/// 0x10 S2 = f32 2.0
/// 0x20 S3 = f32 SNaN 0x7f800002 + 哨兵
/// 0x30 S4 = f64 1.0 + 高 64 位哨兵 0x1122334455667788
/// 0x40 S5 = f64 2.0
/// 0x50 S6 = f64 QNaN 0x7ff8000000000001
const SSE_FP_MINMAX_SCALAR: &[u8] = &[
    // S1
    0x00, 0x00, 0x80, 0x3f, 0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x22, 0x22, 0x33, 0x33, 0x33, 0x33,
    // S2
    0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // S3（SNaN 0x7f800002 + 哨兵）
    0x02, 0x00, 0x80, 0x7f, 0x44, 0x44, 0x44, 0x44, 0x55, 0x55, 0x55, 0x55, 0x66, 0x66, 0x66, 0x66,
    // S4：f64 1.0 + 高 64 位哨兵 0x1122334455667788
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x3f, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
    // S5：f64 2.0
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // S6：f64 QNaN 0x7ff8000000000001
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// 0.51.0 / WP3.7：SSE 浮点比较差分数据（96 字节）。
/// 32 位段（0x00–0x2F，4×f32 per slot）：
///   A32 = [1.0, 2.0, QNaN(0x7fc00001), -0.0]
///   B32 = [2.0, 1.0, 1.0, +0.0]
///   结果（cmp 谓词见 case 注释）：EQ=[0,0,0,all1] LT=[all1,0,0,0] LE=[all1,0,0,all1]
///   UNORD=[0,0,all1,0] NEQ=[all1,all1,all1,0] NLT=[0,all1,all1,all1]
///   NLE=[0,all1,all1,0] ORD=[all1,all1,0,all1]
/// 64 位段（0x30–0x7F，2×f64 per slot）：
///   A64 = [1.0, +0.0]  B64 = [2.0, -0.0]；EQ=[0,all1] LT=[all1,0]
const SSE_FP_CMP_PREDS: &[u8] = &[
    // A32
    0x00, 0x00, 0x80, 0x3f, 0x00, 0x00, 0x00, 0x40, 0x01, 0x00, 0xc0, 0x7f, 0x00, 0x00, 0x00, 0x80,
    // B32
    0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x80, 0x3f, 0x00, 0x00, 0x80, 0x3f, 0x00, 0x00, 0x00, 0x00,
    // 16 字节零填充（保持 32 位段 0x30 对齐）
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // A64: 1.0, +0.0
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x3f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // B64: 2.0, -0.0
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
];

/// 0.51.0 / WP3.7：UCOMI/COMI 标志差分数据（64 字节）。
/// 0x00 A32 = [1.0, QNaN] 的混合 lane 仅用于标量低 lane：0x00=1.0，0x10=2.0，
/// 0x20=QNaN，0x30=1.0（f64 段起，低 8 字节 1.0）。
/// 具体：
///   0x00 S1 = f32 1.0 + 哨兵      0x10 S2 = f32 2.0
///   0x20 S3 = f32 QNaN            0x30 S4 = f64 1.0 + 哨兵
///   0x40 S5 = f64 2.0             0x50 S6 = f64 QNaN
///     0x60 S7 = f64 -0.0           0x70 S8 = f64 +0.0
const SSE_FP_CMP_FLAGS: &[u8] = &[
    // S1：f32 1.0 + 高 96 位哨兵
    0x00, 0x00, 0x80, 0x3f, 0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x22, 0x22, 0x33, 0x33, 0x33, 0x33,
    // S2：f32 2.0
    0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // S3：f32 QNaN 0x7fc00001 + 哨兵
    0x01, 0x00, 0xc0, 0x7f, 0x44, 0x44, 0x44, 0x44, 0x55, 0x55, 0x55, 0x55, 0x66, 0x66, 0x66, 0x66,
    // S4：f64 1.0 + 高 64 位哨兵
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x3f, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
    // S5：f64 2.0
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // S6：f64 QNaN 0x7ff8000000000001
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // S7：f64 -0.0 + 哨兵
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
    // S8：f64 +0.0
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// 0.52.0 / WP3.7：CVT 转换差分数据（128 字节）。
/// 0x00: A32 = 4×f32 [2.5, 3.5, -1.5, QNaN(0x7fc00001)]   → CVTPS2DQ/CVTTPS2DQ/CVTPS2PD
/// 0x10: B32 = 4×f32 [1.0, -0.0, 2^31, SNaN(0x7f800001)]   → 边界 lane
/// 0x20: A64 = 2×f64 [2.5, -2.5]                            → CVTPD2DQ/CVTTPD2DQ/CVTPD2PS
/// 0x30: B64 = 2×f64 [3.5, QNaN(0x7ff8000000000001)]       → RNE 边界 + NaN
/// 0x40: C32 = 4×i32 [-1, 0x7fffffff, 0x80000000, 42]      → CVTDQ2PS/CVTDQ2PD
/// 0x50: D32 = 4×f32 [1.0, 2.0, 0.5, 3.0]                  → CVTPS2PD 两 lane
const SSE_FP_CVT: &[u8] = &[
    // A32: 2.5, 3.5, -1.5, QNaN
    0x00, 0x00, 0x20, 0x40, 0x00, 0x00, 0x60, 0x40, 0x00, 0x00, 0xC0, 0xBF, 0x01, 0x00, 0xC0, 0x7F,
    // B32: 1.0, -0.0, 2^31, SNaN
    0x00, 0x00, 0x80, 0x3F, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x4F, 0x01, 0x00, 0x80, 0x7F,
    // A64: 2.5, -2.5
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0xC0,
    // B64: 3.5, QNaN
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x40, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF8, 0x7F,
    // C32: -1, 0x7fffffff, 0x80000000, 42
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F, 0x00, 0x00, 0x00, 0x80, 0x2A, 0x00, 0x00, 0x00,
    // D32: 1.0, 2.0, 0.5, 3.0
    0x00, 0x00, 0x80, 0x3F, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x3F, 0x00, 0x00, 0x40, 0x40,
];

/// 0.53.0 / WP3.7：标量↔整数转换差分数据（0x60 字节）。
/// 0x00: f32 2.5        0x04: f32 -2.75      0x08: f32 2^32 (0x4f800000)
/// 0x0C: f32 2^31       0x10: f64 2.5         0x18: f64 -(2^40+1.5)
/// 0x20: f64 2^32+1     0x28: f64 2^63        0x30: f64 0.75
/// 0x38: f64 -2.75      0x40: 16 字节哨兵（0x11*4,0x22*4,0x33*4,0x44*4）
/// 0x50: f32 QNaN 0x7fc00001
const SSE_CVT_GPR: &[u8] = &[
    // 0x00 f32 2.5, 0x04 f32 -2.75, 0x08 f32 2^32, 0x0C f32 2^31
    0x00, 0x00, 0x20, 0x40, 0x00, 0x00, 0x30, 0xC0, 0x00, 0x00, 0x80, 0x4F, 0x00, 0x00, 0x00, 0x4F,
    // 0x10 f64 2.5, 0x18 f64 -(2^40+1.5) = 0xc270000000001800
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x40, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00, 0x70, 0xC2,
    // 0x20 f64 2^32+1 = 0x41f0000000100000, 0x28 f64 2^63 = 0x43e0000000000000
    0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0xF0, 0x41, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xE0, 0x43,
    // 0x30 f64 0.75 = 0x3fe8000000000000, 0x38 f64 -2.75 = 0xc006000000000000
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xE8, 0x3F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0xC0,
    // 0x40 哨兵 16 字节
    0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x22, 0x22, 0x33, 0x33, 0x33, 0x33, 0x44, 0x44, 0x44, 0x44,
    // 0x50 f32 QNaN 0x7fc00001 + 12 字节填充
    0x01, 0x00, 0xC0, 0x7F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// 0.54.0 / WP3.7：SSE 浮点加载/存储差分数据。
/// 0x00 起 16 字节模式 A；0x10 起 16 字节模式 B；0x20 起 16 字节全 0（store 目标）；0x30 起哨兵。
const SSE_FP_MOV: &[u8] = &[
    // 0x00 A
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x03, 0x40,
    // 0x10 B
    0xaa, 0xaa, 0xbb, 0xbb, 0xcc, 0xcc, 0xdd, 0xdd, 0xee, 0xee, 0xff, 0xff, 0x00, 0x11, 0x22, 0x33,
    // 0x20 全 0（store 目标）
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // 0x30 哨兵 0x5A ×16（store 边界检查）
    0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A,
    // 0x40 哨兵 0xA5 ×16
    0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5,
];

/// 0.55.0 / WP3.7：SSE 搬移/解包/重复差分数据。
/// 0x00 起 16 字节 A（4 个不同 u32 lane）；0x10 起 16 字节 B；0x20 起 16 字节哨兵（store 目标）；
/// 0x40 起 16 字节另一组哨兵（store 边界检查）。
const SSE_FP_SHUFFLE: &[u8] = &[
    // 0x00 A: lane0..3 = 0x44332211, 0x88776655, 0xccbbaa99, 0x00ffeedd
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
    // 0x10 B: lane0..3 = 0x44332211, 0x88776655, 0xccbbaa99, 0x00ffeedd（与 A 同? no）
    0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44, 0xee, 0xff, 0x00, 0x11, 0x55, 0x66, 0x77, 0x88,
    // 0x20 哨兵 0x5A ×16（store 目标）
    0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A,
    // 0x30 哨兵 0xA5 ×16
    0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5,
    // 0x40 哨兵 0xC3 ×16（第二 store 目标）
    0xC3, 0xC3, 0xC3, 0xC3, 0xC3, 0xC3, 0xC3, 0xC3, 0xC3, 0xC3, 0xC3, 0xC3, 0xC3, 0xC3, 0xC3, 0xC3,
];

/// 0.57.0 / WP3.7：FMA3 标量差分数据（128 字节）。
/// 0x00 f32 a=1+2^-23 (0x3f800001), b=1+2^-23, c=-(1+2^-22) (0xbf800002) → 132/213/231 顺序判别
/// 0x10 f64 A=1+2^-52 (0x3ff0000000000001), C=-(1+2^-51) (0xbff0000000000002) → 132 SD 单舍入 2^-104
/// 0x20 f32 qNaN 0x7fc00001, 1.0, 1.0 → NaN 传播（vvvv=qNaN）
/// 0x30 f64 1.0, 2.0 → 占位
const SSE_FP_FMA_SCALAR: &[u8] = &[
    0x01, 0x00, 0x80, 0x3F, 0x01, 0x00, 0x80, 0x3F, 0x02, 0x00, 0x80, 0xBF, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0x3F, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0xBF,
    0x01, 0x00, 0xC0, 0x7F, 0x00, 0x00, 0x80, 0x3F, 0x00, 0x00, 0x80, 0x3F, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0x3F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// 0.57.0 / WP3.7：FMA3 打包差分数据（128 字节）。
/// 0x00 PS A=[1,2,3,4] 0x10 PS B=[2,2,1,2] 0x20 PS C=[2,0.5,1,3]
/// 0x30 PD A=[1,2] 0x40 PD B=[3,4] 0x50 PD C=[2,0.5]
const SSE_FP_FMA_PACKED: &[u8] = &[
    0x00, 0x00, 0x80, 0x3F, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x40, 0x40, 0x00, 0x00, 0x80, 0x40,
    0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x80, 0x3F, 0x00, 0x00, 0x00, 0x40,
    0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x3F, 0x00, 0x00, 0x80, 0x3F, 0x00, 0x00, 0x40, 0x40,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0x3F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x40,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xE0, 0x3F,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// 0.58.0 / WP3.7：FMA3 addsub 差分数据（128 字节）。
/// 0x00 PS dst A=[1,2,3,4]；0x10 PS rm B=[100,200,300,400]；0x20 PS vvvv C=[10,20,30,40]。
/// 132：A×B ± C → VFMADDSUB 偶减奇加 [90,420,870,1640]，VFMSUBADD [110,380,930,1560]；
/// 213：C×A ± B → 偶减奇加 [-90,240,-210,560]；231：C×B ± A → [999,4002,8997,16004] 等。
const SSE_FP_FMA_ADDSUB: &[u8] = &[
    // 0x00 A32 = 1, 2, 3, 4
    0x00, 0x00, 0x80, 0x3F, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x40, 0x40, 0x00, 0x00, 0x80, 0x40,
    // 0x10 B32 = 100, 200, 300, 400
    0x00, 0x00, 0xC8, 0x42, 0x00, 0x00, 0x48, 0x43, 0x00, 0x00, 0x96, 0x43, 0x00, 0x00, 0xC8, 0x43,
    // 0x20 C32 = 10, 20, 30, 40
    0x00, 0x00, 0x20, 0x41, 0x00, 0x00, 0xA0, 0x41, 0x00, 0x00, 0xF0, 0x41, 0x00, 0x00, 0x20, 0x42,
    // 0x30..0x80 零填充
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// 0.59.0 / WP3.7：x87 FPU 最小子集差分数据（0x5A 字节）。
/// +0x00 80 位 2.0；+0x10 80 位 3.0；+0x20 Part1 输出（10 字节）；+0x30 控制字 0x0A7F
/// （PC=53 位、RC=向 +inf）；+0x40 f64 0.5；+0x48 f32 1.5；+0x50 Part2 输出（10 字节）。
const X87_FPU_DATA: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x7F, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xE0, 0x3F, 0x00, 0x00, 0xC0, 0x3F, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// 0.60.0 / WP3.7：x87 比较/条件码 + FILD/FIST 差分数据（0x80 字节）。
/// +0x00 80 位 1.5；+0x10 80 位 2.5；+0x20 80 位 1.0；+0x30 f32 2.5；+0x34 i32 -12345；
/// +0x40 控制字 0x037F；+0x50 FISTP m32 输出；+0x54 FISTTP m32 输出；
/// +0x60 FCMOV 输出（80 位 1.5）。
const X87_CMP_DATA: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0xFF, 0x3F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xA0, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0xFF, 0x3F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x20, 0x40, 0xC7, 0xCF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x7F, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// 0.49.0 / WP3.7：SSE 打包浮点差分数据（A32/B32/A64/B64 各 16 字节）。
/// f32：A=[1,2,3,4] B=[2,2,1,2]；f64：A=[1,2] B=[3,4]。
const SSE_PACKED_FP: &[u8] = &[
    // A f32
    0x00, 0x00, 0x80, 0x3f, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x40, 0x40, 0x00, 0x00, 0x80, 0x40,
    // B f32
    0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x80, 0x3f, 0x00, 0x00, 0x00, 0x40,
    // A f64: 1.0 2.0
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x3f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40,
    // B f64: 3.0 4.0
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x40,
];

/// 0.61.0 / WP3.7：AVX（VEX.128）差分数据（256 字节，均为 16 字节对齐边界的操作数）。
/// - 0x00 A f32 1,2,3,4；0x10 B f32 10,20,30,40；0x20 C f32 100,200,300,400
/// - 0x30 ints 1,2,3,4；0x40 ints 5,6,7,8
/// - 0x50 f32 1.5,2.5,-3.5,4.0；0x60 f32 1.9,2.9,-3.9,-4.0
/// - 0x70 f64 1.5,2.5；0x80 f64 1.9,2.9
/// - 0x90 0xFF00FF00×4；0xA0 0x0FF00FF0×4
/// - 0xB0 bytes 0..15；0xC0 bytes 15..0
/// - 0xD0 u64 1,2；0xE0 u64 3,4
/// - 0xF0 dword 0x80000000,0x7FFFFFFF,0,0x80000000（movmskps）
const AVX_DATA: &[u8] = &[
    0x00, 0x00, 0x80, 0x3F, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x40, 0x40, 0x00, 0x00, 0x80, 0x40,
    0x00, 0x00, 0x20, 0x41, 0x00, 0x00, 0xA0, 0x41, 0x00, 0x00, 0xF0, 0x41, 0x00, 0x00, 0x20, 0x42,
    0x00, 0x00, 0xC8, 0x42, 0x00, 0x00, 0x48, 0x43, 0x00, 0x00, 0x96, 0x43, 0x00, 0x00, 0xC8, 0x43,
    0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
    0x05, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00,
    0x00, 0x00, 0xC0, 0x3F, 0x00, 0x00, 0x20, 0x40, 0x00, 0x00, 0x60, 0xC0, 0x00, 0x00, 0x80, 0x40,
    0x33, 0x33, 0xF3, 0x3F, 0x9A, 0x99, 0x39, 0x40, 0x9A, 0x99, 0x79, 0xC0, 0x00, 0x00, 0x80, 0xC0,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF8, 0x3F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x40,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0xFE, 0x3F, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x07, 0x40,
    0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF,
    0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x0F, 0x0E, 0x0D, 0x0C, 0x0B, 0x0A, 0x09, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x80, 0xFF, 0xFF, 0xFF, 0x7F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
];

/// 0.62.0 / WP3.7：VEX.256（YMM）差分数据：512 字节，输入 4 块 × 32 字节 + 输出 6 块 × 32 字节。
///
/// - 0x000 A f32[8] = 1,2,3,4,5,6,7,8
/// - 0x020 B f32[8] = 10,20,30,40,50,60,70,80
/// - 0x040 P u32[8] = 0xFF00FF00 × 8（vpsllw 输入）
/// - 0x060 Q u32[8] = 0x0FF00FF0 × 8（vandnps 输入）
/// - 0x080 vaddps 结果；0x0A0 vsubps；0x0C0 vminps；0x0E0 vmaxps；0x100 vpsllw；0x120 vandnps
const AVX256_DATA: &[u8] = &[
    // 0x000 A
    0x00, 0x00, 0x80, 0x3F, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x40, 0x40, 0x00, 0x00, 0x80, 0x40,
    0x00, 0x00, 0xA0, 0x40, 0x00, 0x00, 0xC0, 0x40, 0x00, 0x00, 0xE0, 0x40, 0x00, 0x00, 0x00, 0x41,
    // 0x020 B
    0x00, 0x00, 0x20, 0x41, 0x00, 0x00, 0xA0, 0x41, 0x00, 0x00, 0xF0, 0x41, 0x00, 0x00, 0x20, 0x42,
    0x00, 0x00, 0x48, 0x42, 0x00, 0x00, 0x70, 0x42, 0x00, 0x00, 0x8C, 0x42, 0x00, 0x00, 0xA0, 0x42,
    // 0x040 P = 0xFF00FF00 × 8
    0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF,
    0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF,
    // 0x060 Q = 0x0FF00FF0 × 8
    0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F,
    0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F,
    // 0x080..0x140 输出区，初值全 0（6 × 32 字节）
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// 0.63.0 / WP3.7：FMA3 YMM（VEX.256）差分数据：512 字节，输入 6 块 × 32 字节 + 输出 3 块 × 32 字节。
///
/// - 0x000 A f32[8] = 1..8
/// - 0x020 B f32[8] = 8..1
/// - 0x040 C f32[8] = 0.5 × 8
/// - 0x060 D f64[4] = 1,2,3,4
/// - 0x080 E f64[4] = 0.5,1.5,2.5,3.5
/// - 0x0A0 N f32[8] = 0x7F800001（SNaN，vmovdqu 读入）
/// - 0x0C0 vfmadd132ps 结果；0x0E0 vfmaddsub213pd 结果；0x100 vfmadd132ps（vvvv=SNaN）结果
const FMA256_DATA: &[u8] = &[
    // 0x000 A
    0x00, 0x00, 0x80, 0x3F, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x40, 0x40, 0x00, 0x00, 0x80, 0x40,
    0x00, 0x00, 0xA0, 0x40, 0x00, 0x00, 0xC0, 0x40, 0x00, 0x00, 0xE0, 0x40, 0x00, 0x00, 0x00, 0x41,
    // 0x020 B
    0x00, 0x00, 0x00, 0x41, 0x00, 0x00, 0xE0, 0x40, 0x00, 0x00, 0xC0, 0x40, 0x00, 0x00, 0xA0, 0x40,
    0x00, 0x00, 0x80, 0x40, 0x00, 0x00, 0x40, 0x40, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x80, 0x3F,
    // 0x040 C
    0x00, 0x00, 0x00, 0x3F, 0x00, 0x00, 0x00, 0x3F, 0x00, 0x00, 0x00, 0x3F, 0x00, 0x00, 0x00, 0x3F,
    0x00, 0x00, 0x00, 0x3F, 0x00, 0x00, 0x00, 0x3F, 0x00, 0x00, 0x00, 0x3F, 0x00, 0x00, 0x00, 0x3F,
    // 0x060 D
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0x3F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x40,
    // 0x080 E
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xE0, 0x3F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF8, 0x3F,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x40,
    // 0x0A0 N（SNaN 0x7F800001 × 8）
    0x01, 0x00, 0x80, 0x7F, 0x01, 0x00, 0x80, 0x7F, 0x01, 0x00, 0x80, 0x7F, 0x01, 0x00, 0x80, 0x7F,
    0x01, 0x00, 0x80, 0x7F, 0x01, 0x00, 0x80, 0x7F, 0x01, 0x00, 0x80, 0x7F, 0x01, 0x00, 0x80, 0x7F,
    // 0x0C0..0x200 输出区（3 块）+ 尾垫，初值全 0
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

static CASES: &[ProgramCase] = &[
    case("nop_halt", &[0x90, 0x90, 0xF4], &[], NO_REGS),
    case(
        "mov_add_halt",
        &[0xB8, 0x05, 0, 0, 0, 0x48, 0x83, 0xC0, 0x03, 0xF4],
        &[],
        NO_REGS,
    ),
    case(
        "flags_cmp_jz",
        &[
            0x31, 0xC0, // xor eax, eax
            0x83, 0xC0, 0x01, // add eax, 1
            0x83, 0xF8, 0x01, // cmp eax, 1
            0x74, 0x01, // jz +1
            0x90, // 被跳过
            0xF4, // hlt
        ],
        &[],
        NO_REGS,
    ),
    case(
        "stack_push_pop",
        &[
            0x48, 0xB8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, // movabs rax
            0x50, // push rax
            0x58, // pop rax
            0xF4, // hlt
        ],
        &[],
        NO_REGS,
    ),
    case(
        "memory_write_read",
        &[
            0x48, 0xB8, 0x34, 0x12, 0, 0, 0, 0, 0, 0, // movabs rax, 0x1234
            0x48, 0xBA, 0x00, 0x00, 0x20, 0, 0, 0, 0, 0, // movabs rdx, data_addr
            0x48, 0x89, 0x02, // mov [rdx], rax
            0x48, 0x8B, 0x0A, // mov rcx, [rdx]
            0xF4, // hlt
        ],
        &[0xAA, 0xBB, 0xCC, 0xDD],
        NO_REGS,
    ),
    case("jmp_forward", &[0xEB, 0x01, 0x90, 0xF4], &[], NO_REGS),
    case(
        "call_ret",
        &[0xE8, 0x01, 0, 0, 0, 0x90, 0xC3, 0xF4],
        &[],
        NO_REGS,
    ),
    case("abi_call", &[0xCC, 0x2A, 0, 0, 0, 0xF4], &[], NO_REGS),
    case(
        "syscall_exit",
        &[
            0x48, 0xC7, 0xC0, 0x3C, 0, 0, 0, // mov rax, 60
            0x0F, 0x05, // syscall
            0xF4,
        ],
        &[],
        NO_REGS,
    ),
    case("rdtsc_cpuid", &[0x0F, 0x31, 0x0F, 0xA2, 0xF4], &[], NO_REGS),
    case("ud2_fault", &[0x0F, 0x0B, 0xF4], &[], NO_REGS),
    case(
        "flags_carry",
        &[
            0x48, 0xB9, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x48, 0x83, 0xC1,
            0x01, // add rcx, 1 -> CF
            0xF4,
        ],
        &[],
        NO_REGS,
    ),
    // ---- 0.16.0：扩展覆盖更多已实现 opcode ----
    case(
        "xor_sub_cmp",
        &[
            0x31, 0xC0, // xor eax, eax
            0xB9, 0x05, 0, 0, 0, // mov ecx, 5
            0x29, 0xC8, // sub eax, ecx
            0x83, 0xF8, 0x00, // cmp eax, 0（不写回）
            0xF4,
        ],
        &[],
        NO_REGS,
    ),
    case(
        "test_jnz_not_taken",
        &[
            0x31, 0xC0, // xor eax, eax -> ZF=1
            0x85, 0xC0, // test eax, eax -> ZF=1
            0x75, 0x05, // jnz +5（不跳，跳过下一条 mov）
            0xB8, 0x01, 0, 0, 0, // mov eax, 1
            0xF4,
        ],
        &[],
        NO_REGS,
    ),
    case("push_imm8_pop", &[0x6A, 0x2A, 0x58, 0xF4], &[], NO_REGS),
    case(
        "movzx_al",
        &[
            0xB0, 0x7F, // mov al, 0x7f
            0x0F, 0xB6, 0xC8, // movzx ecx, al
            0xF4,
        ],
        &[],
        NO_REGS,
    ),
    case(
        "shl_eax",
        &[
            0xB8, 0x01, 0, 0, 0, // mov eax, 1
            0xC1, 0xE0, 0x04, // shl eax, 4
            0xF4,
        ],
        &[],
        NO_REGS,
    ),
    case(
        "imul_eax_ecx",
        &[
            0xB8, 0x06, 0, 0, 0, // mov eax, 6
            0xB9, 0x07, 0, 0, 0, // mov ecx, 7
            0x0F, 0xAF, 0xC1, // imul eax, ecx
            0xF4,
        ],
        &[],
        NO_REGS,
    ),
    case(
        "lea_rip_relative",
        &[0x48, 0x8D, 0x05, 0x10, 0, 0, 0, 0xF4], // lea rax, [rip+0x10]
        &[],
        NO_REGS,
    ),
    case(
        "sub64_regs",
        &[
            0x48, 0xB8, 0x64, 0, 0, 0, 0, 0, 0, 0, // movabs rax, 100
            0x48, 0xB9, 0x25, 0, 0, 0, 0, 0, 0, 0, // movabs rcx, 37
            0x48, 0x29, 0xC8, // sub rax, rcx
            0xF4,
        ],
        &[],
        NO_REGS,
    ),
    case(
        "je_near_taken",
        &[
            0x31, 0xC0, // xor eax, eax -> ZF=1
            0x83, 0xC0, 0x01, // add eax, 1
            0x83, 0xF8, 0x01, // cmp eax, 1 -> ZF=1
            0x0F, 0x84, 0x05, 0, 0, 0, // je +5（跳过 mov eax,0）
            0xB8, 0, 0, 0, 0, // mov eax, 0（被跳过）
            0xF4,
        ],
        &[],
        NO_REGS,
    ),
    case(
        "and_or_xor",
        &[
            0xB8, 0x0F, 0, 0, 0, // mov eax, 0x0f
            0x83, 0xE0, 0x03, // and eax, 3
            0x83, 0xC8, 0x04, // or eax, 4
            0x83, 0xF0, 0x01, // xor eax, 1
            0xF4,
        ],
        &[],
        NO_REGS,
    ),
    case(
        "mov_al_bh",
        &[
            0xB0, 0x11, // mov al, 0x11
            0xB7, 0x22, // mov bh, 0x22
            0xF4,
        ],
        &[],
        NO_REGS,
    ),
    case(
        "multi_push_pop",
        &[
            0x6A, 0x11, // push 0x11
            0x6A, 0x22, // push 0x22
            0x58, // pop rax -> 0x22
            0x59, // pop rcx -> 0x11
            0xF4,
        ],
        &[],
        NO_REGS,
    ),
    // ---- 0.28.0 / WP2.1：把 0.27.0 新增 opcode 接入真后端差分 ----
    // 语义档只比前 8 通用寄存器 / RIP / 页内容摘要 / step 类型 / END 码；
    // RFLAGS 自身被忽略。因此 flags 敏感指令一律用 SETcc / 无条件 LOOP 把
    // 结果物化到寄存器才可比较；REP 串操作用 RCX=1 保持与真后端单指令 step
    // 对齐（多元素逐元素扣 fuel 语义由 opcode_coverage.rs 单测覆盖，见 ADR 0026）。
    // 纯 flags 写指令（PUSHF / BT 的 CF）不改可见寄存器，无法在语义档比较，
    // 继续由 opcode_coverage.rs 单测钉死，不纳入 PFBT 差分。
    case(
        "leave_restores_rsp_rbp",
        &[0xC9, 0xF4], // leave; hlt —— RBP 预置为 ret_slot，pop 回读 ret_addr
        &[],
        &[(RBP, STACK_ADDR + STACK_SIZE - 8)],
    ),
    case(
        "loop_thrice",
        &[
            0x48, 0xC7, 0xC1, 0x03, 0, 0, 0, // mov rcx, 3
            0xFF, 0xC8, // dec eax
            0xE2, 0xFC, // loop -4 → 回到 dec eax
            0xF4,
        ],
        &[],
        NO_REGS,
    ),
    case(
        "setcc_zf_materialize",
        &[0x31, 0xC0, 0x0F, 0x94, 0xC0, 0xF4], // xor eax,eax; sete al; hlt
        &[],
        NO_REGS,
    ),
    case(
        "cmovcc_move",
        &[
            0x31, 0xC0, // xor eax,eax → ZF=1
            0xBB, 0x07, 0, 0, 0, // mov ebx, 7
            0x0F, 0x44, 0xC3, // cmove eax, ebx
            0xF4,
        ],
        &[],
        NO_REGS,
    ),
    case("xchg_reg", &[0x87, 0xD8, 0xF4], &[], &[(RAX, 1), (RBX, 2)]), // xchg eax,ebx
    case(
        "movsxd_sign_extend",
        &[0x48, 0x63, 0xC3, 0xF4], // movsxd rax, ebx
        &[],
        &[(RBX, 0xFFFF_FFFE)],
    ),
    case(
        "bswap_rax",
        &[0x48, 0x0F, 0xC8, 0xF4], // bswap rax
        &[],
        &[(RAX, 0x1122_3344_5566_7788)],
    ),
    case("imul_imm8", &[0x6B, 0xC3, 0x03, 0xF4], &[], &[(RBX, 7)]), // imul eax,ebx,3
    case("mul_ebx", &[0xF7, 0xE3, 0xF4], &[], &[(RAX, 6), (RBX, 7)]), // mul ebx → edx:eax
    case(
        "div_ebx",
        &[0xF7, 0xF3, 0xF4], // div ebx
        &[],
        &[(RAX, 42), (RDX, 0), (RBX, 7)],
    ),
    case(
        "idiv_ebx_negative",
        &[0xF7, 0xFB, 0xF4], // idiv ebx → -7 / 2 = -3, 余 -1
        &[],
        &[(RAX, (-7i64) as u64), (RDX, u64::MAX), (RBX, 2)],
    ),
    case(
        "bsf_eax",
        &[0x0F, 0xBC, 0xC3, 0xF4],
        &[],
        &[(RBX, 0b10_1100)],
    ), // bsf eax,ebx → 2
    case(
        "bsr_eax",
        &[0x0F, 0xBD, 0xC3, 0xF4],
        &[],
        &[(RBX, 0b10_1100)],
    ), // bsr eax,ebx → 5
    case(
        "bts_mutates_eax",
        &[0x0F, 0xAB, 0xD8, 0xF4], // bts eax,ebx → eax = 1<<5（CF 被语义档忽略）
        &[],
        &[(RAX, 0), (RBX, 5)],
    ),
    case(
        "test_al_imm8_setcc",
        &[0xF6, 0xC0, 0x01, 0x0F, 0x94, 0xC0, 0xF4], // test al,1; sete al
        &[],
        &[(RAX, 0)],
    ),
    case(
        "rep_movsb_single",
        &[0xF3, 0xA4, 0xF4], // rep movsb（RCX=1）：源 → data+0x100
        b"Z",
        &[(RCX, 1), (RSI, DATA_ADDR), (RDI, DATA_ADDR + 0x100)],
    ),
    case(
        "repe_cmpsb_single",
        &[0xF3, 0xA6, 0xF4], // repe cmpsb（RCX=1）：两处同值 'A'
        b"A\0\0\0\0\0\0\0A",
        &[(RCX, 1), (RSI, DATA_ADDR), (RDI, DATA_ADDR + 8)],
    ),
    // ---- 0.29.0：ALU 标志语义修复的差分 case ----
    // flags 在语义档被忽略，统一用 SETcc 把 OF/PF/CF 物化到 RDX（前 8 通用寄存器）。
    case(
        "add_overflow_seto",
        &[
            0xB0, 0x7F, // mov al,0x7f
            0x04, 0x01, // add al,1 → 0x80, OF=1
            0x0F, 0x90, 0xC2, // seto dl → RDX=1
            0xF4,
        ],
        &[],
        NO_REGS,
    ),
    case(
        "sub_overflow_seto",
        &[
            0xB0, 0x80, // mov al,0x80 (-128)
            0x2C, 0x01, // sub al,1 → 0x7f, OF=1
            0x0F, 0x90, 0xC2, // seto dl
            0xF4,
        ],
        &[],
        NO_REGS,
    ),
    case(
        "sbb_carry_in_setb",
        &[
            0xB0, 0x01, 0x2C, 0x02, // mov al,1; sub al,2 → CF=1
            0xB0, 0x05, // mov al,5（不改 CF）
            0x1C, 0x05, // sbb al,5 → 5-5-1=0xff, CF=1
            0x0F, 0x92, 0xC2, // setb dl → RDX=1
            0xF4,
        ],
        &[],
        NO_REGS,
    ),
    case(
        "parity_even_setp",
        &[
            0xB0, 0x03, // mov al,3（2 个 1，偶数）
            0x04, 0x00, // add al,0 → PF=1
            0x0F, 0x9A, 0xC2, // setp dl → RDX=1
            0xF4,
        ],
        &[],
        NO_REGS,
    ),
    case(
        "parity_odd_setnp",
        &[
            0xB0, 0x07, // mov al,7（3 个 1，奇数）
            0x04, 0x00, // add al,0 → PF=0
            0x0F, 0x9B, 0xC2, // setnp dl → RDX=1
            0xF4,
        ],
        &[],
        NO_REGS,
    ),
    // ---- 0.30.0 / WP3.7：AF 用 LAHF 物化进 AH，补上无 SETcc 的差分缺口 ----
    case(
        "af_carry_lahf",
        &[
            0xB0, 0x0F, // mov al,0x0f
            0x04, 0x01, // add al,1 → AF=1、PF=0
            0x9F, // lahf → AH=0x12（SF:ZF:0:AF:0:PF:1:CF）
            0xF4,
        ],
        &[],
        NO_REGS,
    ),
    case(
        "af_borrow_lahf",
        &[
            0xB0, 0x00, // mov al,0
            0x2C, 0x01, // sub al,1 → AF=1、CF=1、PF=1、SF=1
            0x9F, // lahf → AH=0x97
            0xF4,
        ],
        &[],
        NO_REGS,
    ),
    case(
        "sahf_clears_aux",
        &[
            0xB0, 0x0F, 0x04, 0x01, // mov al,0x0f; add al,1 → AF=1
            0x9F, // lahf → AH=0x12
            0xB4, 0x02, // mov ah,0x02 → AF 位清零
            0x9E, // sahf → flags 的 AF 被清
            0x9F, // lahf 回读 → AH=0x02
            0xF4,
        ],
        &[],
        NO_REGS,
    ),
    case(
        "pushf_popf_lahf",
        &[
            0xB0, 0x0F, 0x04, 0x01, // mov al,0x0f; add al,1 → AF=1
            0x9C, // pushf → 栈上的 RFLAGS 镜像含真 CPU 未建模位
            0xB0, 0x00, // mov al,0（mov 不改 flags）
            0x9D, // popf → 恢复已建模位
            0x9F, // lahf → AH=0x12
            0xF4,
        ],
        &[],
        NO_REGS,
    ),
    // ---- 0.31.0 / WP3.7：ENTER 函数序言，补上仍处于遗留边界的栈帧指令 ----
    case(
        "enter_level0_frame",
        &[
            0xC8, 0x10, 0x00, 0x00, // enter 0x10,0 → RBP=RSP, RSP-=0x10
            0xF4,
        ],
        &[],
        &[(RBP, 0x0030_0800)],
    ),
    case(
        "enter_level1_frame",
        &[
            0xC8, 0x20, 0x00, 0x01, // enter 0x20,1 → 额外压 frameTemp
            0xF4,
        ],
        &[],
        &[(RBP, 0x0030_0800)],
    ),
    case(
        "enter_level2_frame",
        &[
            0xC8, 0x10, 0x00, 0x02, // enter 0x10,2 → 复制 [RBP-8] 外层帧
            0xF4,
        ],
        &[],
        &[(RBP, 0x0030_0900)],
    ),
    case(
        "enter_leave_roundtrip",
        &[
            0xC8, 0x30, 0x00, 0x00, // enter 0x30,0
            0xC9, // leave → 恢复 RSP/RBP
            0xF4,
        ],
        &[],
        &[(RBP, 0x0030_0800)],
    ),
    // ---- 0.32.0 / WP3.7：SSE2 最小可用子集，XMM 纳入逐位差分 ----
    // 编码说明：本子集解释器忽略 SSE 前缀（0F 6F/EF/FD 的语义与前缀无关），
    // 但 Unicorn 2.1.4 的 emu_start 对无前缀的内存型 0F 6F 与算术型 0F EF/FD
    // 存在「不提交结果」的 quirk，须加 F3（MOVDQU）/66 前缀才正确执行。
    // 采用带前缀编码后，两侧逐位语义一致，差分才具备可证伪性。
    case(
        "sse2_movdqa_load",
        &[
            0x48, 0xB8, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rax, data_addr
            0xF3, 0x0F, 0x6F, 0x00, // movdqu xmm0, [rax]  ← 小端加载 16 字节
            0x66, 0x0F, 0x7E, 0xC0, // movd eax, xmm0  ← 把低 32 位物化到 GPR
            0xF4,
        ],
        SSE_A_B,
        NO_REGS,
    ),
    case(
        "sse2_pxor_lanes",
        &[
            0x48, 0xB8, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rax, data_addr
            0xF3, 0x0F, 0x6F, 0x08, // movdqu xmm1, [rax]  ← A
            0x48, 0x83, 0xC0, 0x10, // add rax, 0x10 → 指向 B
            0xF3, 0x0F, 0x6F, 0x00, // movdqu xmm0, [rax]  ← B
            0x66, 0x0F, 0xEF, 0xC1, // pxor xmm0, xmm1
            0x66, 0x0F, 0x7E, 0xC0, // movd eax, xmm0
            0xF4,
        ],
        SSE_A_B,
        NO_REGS,
    ),
    case(
        "sse2_paddd_lanes",
        &[
            0x48, 0xB8, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rax, data_addr
            0xF3, 0x0F, 0x6F, 0x08, // movdqu xmm1, [rax]  ← A
            0x48, 0x83, 0xC0, 0x10, // add rax, 0x10 → 指向 B
            0xF3, 0x0F, 0x6F, 0x00, // movdqu xmm0, [rax]  ← B
            0x66, 0x0F, 0xFE, 0xC1, // paddd xmm0, xmm1（0F FE；0F FD 是 PADDW）
            0x66, 0x0F, 0x7E, 0xC0, // movd eax, xmm0
            0xF4,
        ],
        SSE_A_B,
        NO_REGS,
    ),
    case(
        "sse2_movd_from_xmm",
        &[
            0x48, 0xB8, 0x10, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rax, data_addr+0x10
            0xF3, 0x0F, 0x6F, 0x00, // movdqu xmm0, [rax]  ← B
            0x66, 0x0F, 0x7E, 0xC0, // movd eax, xmm0  ← 0x00000001
            0xF4,
        ],
        SSE_A_B,
        NO_REGS,
    ),
    // ---- 0.33.0 / WP3.7：SSE2 整数逻辑、减法与相等比较 ----
    // 同样沿用前缀编码规避 Unicorn 2.1.4 的无前缀 XMM quirk；解释器忽略前缀。
    case(
        "sse2_logic_lanes",
        &[
            0x48, 0xB8, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rax, data_addr
            0xF3, 0x0F, 0x6F, 0x00, // movdqu xmm0, [rax]  ← A
            0x48, 0x83, 0xC0, 0x10, // add rax, 0x10 → 指向 B
            0xF3, 0x0F, 0x6F, 0x08, // movdqu xmm1, [rax]  ← B
            0x66, 0x0F, 0xDB, 0xC1, // pand xmm0, xmm1
            0x66, 0x0F, 0xDF, 0xC1, // pandn xmm0, xmm1
            0x66, 0x0F, 0xEB, 0xC1, // por xmm0, xmm1
            0x66, 0x0F, 0x7E, 0xC0, // movd eax, xmm0
            0xF4,
        ],
        SSE_A_B,
        NO_REGS,
    ),
    case(
        "sse2_psubd_lanes",
        &[
            0x48, 0xB8, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rax, data_addr
            0xF3, 0x0F, 0x6F, 0x00, // movdqu xmm0, [rax]  ← A
            0x48, 0x83, 0xC0, 0x10, // add rax, 0x10 → 指向 B
            0xF3, 0x0F, 0x6F, 0x08, // movdqu xmm1, [rax]  ← B
            0x66, 0x0F, 0xFA, 0xC1, // psubd xmm0, xmm1
            0x66, 0x0F, 0x7E, 0xC0, // movd eax, xmm0
            0xF4,
        ],
        SSE_A_B,
        NO_REGS,
    ),
    case(
        "sse2_psubw_lanes",
        &[
            0x48, 0xB8, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rax, data_addr
            0xF3, 0x0F, 0x6F, 0x00, // movdqu xmm0, [rax]  ← A
            0x48, 0x83, 0xC0, 0x10, // add rax, 0x10 → 指向 B
            0xF3, 0x0F, 0x6F, 0x08, // movdqu xmm1, [rax]  ← B
            0x66, 0x0F, 0xF9, 0xC1, // psubw xmm0, xmm1
            0x66, 0x0F, 0x7E, 0xC0, // movd eax, xmm0
            0xF4,
        ],
        SSE_A_B,
        NO_REGS,
    ),
    case(
        "sse2_pcmpeqd_lanes",
        &[
            0x48, 0xB8, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rax, data_addr
            0xF3, 0x0F, 0x6F, 0x00, // movdqu xmm0, [rax]  ← A
            0x48, 0x83, 0xC0, 0x10, // add rax, 0x10 → 指向 B
            0xF3, 0x0F, 0x6F, 0x08, // movdqu xmm1, [rax]  ← B
            0x66, 0x0F, 0x76, 0xC1, // pcmpeqd xmm0, xmm1
            0x66, 0x0F, 0x7E, 0xC0, // movd eax, xmm0
            0xF4,
        ],
        SSE_EQ_A_B,
        NO_REGS,
    ),
    // ---- 0.34.0 / WP3.7：SSE2 64 位整数加减与 16/32/64 位移位 ----
    // 沿用 66/F3 前缀规避 Unicorn 2.1.4 的无前缀 XMM 提交 quirk；解释器忽略前缀。
    case(
        "sse2_paddq_lanes",
        &[
            0x48, 0xB8, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rax, data_addr
            0xF3, 0x0F, 0x6F, 0x00, // movdqu xmm0, [rax]  ← A
            0x48, 0x83, 0xC0, 0x10, // add rax, 0x10 → 指向 B
            0xF3, 0x0F, 0x6F, 0x08, // movdqu xmm1, [rax]  ← B
            0x66, 0x0F, 0xD4, 0xC1, // paddq xmm0, xmm1
            0x66, 0x0F, 0x7E, 0xC0, // movd eax, xmm0
            0xF4,
        ],
        SSE_A_B,
        NO_REGS,
    ),
    case(
        "sse2_psubq_lanes",
        &[
            0x48, 0xB8, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rax, data_addr
            0xF3, 0x0F, 0x6F, 0x00, // movdqu xmm0, [rax]  ← A
            0x48, 0x83, 0xC0, 0x10, // add rax, 0x10 → 指向 B
            0xF3, 0x0F, 0x6F, 0x08, // movdqu xmm1, [rax]  ← B
            0x66, 0x0F, 0xFB, 0xC1, // psubq xmm0, xmm1
            0x66, 0x0F, 0x7E, 0xC0, // movd eax, xmm0
            0xF4,
        ],
        SSE_A_B,
        NO_REGS,
    ),
    case(
        "sse2_word_shifts",
        &[
            0x48, 0xB8, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rax, data
            0xF3, 0x0F, 0x6F, 0x00, // movdqu xmm0, [rax]  ← values
            0x66, 0x0F, 0x71, 0xF0, 0x01, // psllw xmm0, 1
            0xF3, 0x0F, 0x6F, 0x00, // reload values（后续移位不能吃前一条结果）
            0x66, 0x0F, 0x71, 0xD0, 0x01, // psrlw xmm0, 1
            0xF3, 0x0F, 0x6F, 0x00, // reload values
            0x66, 0x0F, 0x71, 0xE0, 0x01, // psraw xmm0, 1
            0x66, 0x0F, 0x7E, 0xC0, // movd eax, xmm0
            0xF4,
        ],
        SSE_SHIFT_W_AB,
        NO_REGS,
    ),
    case(
        "sse2_dword_shifts",
        &[
            0x48, 0xB8, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rax, data
            0xF3, 0x0F, 0x6F, 0x00, // movdqu xmm0, [rax]  ← values
            0x66, 0x0F, 0x72, 0xF0, 0x02, // pslld xmm0, 2
            0xF3, 0x0F, 0x6F, 0x00, // reload values
            0x66, 0x0F, 0x72, 0xD0, 0x02, // psrld xmm0, 2
            0xF3, 0x0F, 0x6F, 0x00, // reload values
            0x66, 0x0F, 0x72, 0xE0, 0x02, // psrad xmm0, 2
            0x66, 0x0F, 0x7E, 0xC0, // movd eax, xmm0
            0xF4,
        ],
        SSE_SHIFT_D_AB,
        NO_REGS,
    ),
    case(
        "sse2_qword_shifts",
        &[
            0x48, 0xB8, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rax, data
            0xF3, 0x0F, 0x6F, 0x00, // movdqu xmm0, [rax]  ← values
            0x66, 0x0F, 0x73, 0xF0, 0x04, // psllq xmm0, 4
            0xF3, 0x0F, 0x6F, 0x00, // reload values
            0x66, 0x0F, 0x73, 0xD0, 0x04, // psrlq xmm0, 4
            0x66, 0x0F, 0x7E, 0xC0, // movd eax, xmm0
            0xF4,
        ],
        SSE_SHIFT_Q_AB,
        NO_REGS,
    ),
    // ---- 0.35.0 / WP3.7：SSE2 饱和整数加减。沿用 F3/66 前缀规避 Unicorn 提交
    // quirk；两条运算各自 reload A，结果分别物化到 eax / ecx 便于逐位断言。----
    lane_case2!("sse2_saddsb_saddsw", SSE_SAT_AB, 0xEC, 0xED),
    lane_case2!("sse2_saddusb_saddusw", SSE_SAT_AB, 0xDC, 0xDD),
    lane_case2!("sse2_ssubsb_ssubsw", SSE_SAT_AB, 0xE8, 0xE9),
    lane_case2!("sse2_ssubusb_ssubusw", SSE_SAT_AB, 0xD8, 0xD9),
    lane_case2!("sse2_saturate_high_lanes", SSE_SAT_HIGH_AB, 0xEC, 0xED),
    // ---- 0.36.0 / WP3.7：SSE2 整数乘法与 min/max 比较。沿用 lane_case2!：
    // 第一条结果物化到 eax、第二条到 ecx，两条各自 reload A。----
    lane_case2!("sse2_mul_low_high", SSE_MUL_AB, 0xD5, 0xE5),
    lane_case2!("sse2_minmax_unsigned", SSE_MINMAX_U_AB, 0xDA, 0xDE),
    lane_case2!("sse2_minmax_signed", SSE_MINMAX_S_AB, 0xEA, 0xEE),
    // ---- 0.37.0 / WP3.7：SSE2 打包窄化。PACK 高半来自源 rm、低半来自目的
    // reg，末态 xmm0 同时覆盖两半；eax/ecx 仍物化两条结果的低 32 位。----
    lane_case2!("sse2_pack_wb", SSE_PACK16_AB, 0x63, 0x67),
    lane_case2!("sse2_pack_dw", SSE_PACK32_AB, 0x6B, 0x6B),
    // ---- 0.38.0 / WP3.7：SSE2 PUNPCK 交错。L 取低半、H 取高半；目的 reg 元素
    // 在前、源 rm 元素在后；按 8/16/32/64 位 lane 交错。末态 xmm0 = 第二条结果。----
    lane_case2!("sse2_punpck_low_bw_wd", SSE_PUNPCK_AB, 0x60, 0x61),
    lane_case2!("sse2_punpck_low_dq_qdq", SSE_PUNPCK_AB, 0x62, 0x6C),
    lane_case2!("sse2_punpck_high_bw_wd", SSE_PUNPCK_AB, 0x68, 0x69),
    lane_case2!("sse2_punpck_high_dq_qdq", SSE_PUNPCK_AB, 0x6A, 0x6D),
    // ---- 0.39.0 / WP3.7：SSE2 洗牌 + PMULUDQ。四条指令形态各异（66 0F F4、
    // 66 0F 70 imm8、0F C6 imm8、66 0F 38 00 二级转义），无法用 lane_case2!
    // 的 `66 0F $op` 模板拼出，故直接写完整字节序列；每 case 两条指令，
    // 第一条结果物化 eax、第二条 ecx，末态 xmm0 = 第二条结果。----
    case(
        "sse2_pmuludq",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF3, 0x0F, 0x6F, 0x02,
            0x48, 0x83, 0xC2, 0x10, 0xF3, 0x0F, 0x6F, 0x0A, 0x66, 0x0F, 0xF4, 0xC1, 0x66, 0x0F,
            0x7E, 0xC0, 0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF3, 0x0F,
            0x6F, 0x02, 0x66, 0x0F, 0xF4, 0xC1, 0x66, 0x0F, 0x7E, 0xC1, 0xF4,
        ],
        SSE_MULUDQ_AB,
        NO_REGS,
    ),
    case(
        "sse2_pshufd",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF3, 0x0F, 0x6F, 0x02,
            0x48, 0x83, 0xC2, 0x10, 0xF3, 0x0F, 0x6F, 0x0A, 0x66, 0x0F, 0x70, 0xC1, 0x1B, 0x66,
            0x0F, 0x7E, 0xC0, 0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF3,
            0x0F, 0x6F, 0x02, 0x66, 0x0F, 0x70, 0xC1, 0xE4, 0x66, 0x0F, 0x7E, 0xC1, 0xF4,
        ],
        SSE_PUNPCK_AB,
        NO_REGS,
    ),
    case(
        "sse2_shufps",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF3, 0x0F, 0x6F, 0x02,
            0x48, 0x83, 0xC2, 0x10, 0xF3, 0x0F, 0x6F, 0x0A, 0x0F, 0xC6, 0xC1, 0x1B, 0x66, 0x0F,
            0x7E, 0xC0, 0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF3, 0x0F,
            0x6F, 0x02, 0x0F, 0xC6, 0xC1, 0xE4, 0x66, 0x0F, 0x7E, 0xC1, 0xF4,
        ],
        SSE_PUNPCK_AB,
        NO_REGS,
    ),
    // ---- 0.41.0 / WP3.7：PSHUFLW（F2 0F 70）/ PSHUFHW（F3 0F 70）----
    // 与 PSHUFD 同模板，只把 66 0F 70 换成 F2/F3 0F 70、imm8 取 0x1B。
    // 末态 xmm0 = 第二条结果，eax = 第一条结果低 32 位（0x66 0F 7E 物化）。
    case(
        "sse2_pshuflw",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF3, 0x0F, 0x6F, 0x02,
            0x48, 0x83, 0xC2, 0x10, 0xF3, 0x0F, 0x6F, 0x0A, 0xF2, 0x0F, 0x70, 0xC1, 0x1B, 0x66,
            0x0F, 0x7E, 0xC0, 0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF3,
            0x0F, 0x6F, 0x02, 0xF2, 0x0F, 0x70, 0xC1, 0x1B, 0x66, 0x0F, 0x7E, 0xC1, 0xF4,
        ],
        SSE_PSHUF_W_AB,
        NO_REGS,
    ),
    case(
        "sse2_pshufhw",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF3, 0x0F, 0x6F, 0x02,
            0x48, 0x83, 0xC2, 0x10, 0xF3, 0x0F, 0x6F, 0x0A, 0xF3, 0x0F, 0x70, 0xC1, 0x1B, 0x66,
            0x0F, 0x7E, 0xC0, 0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF3,
            0x0F, 0x6F, 0x02, 0xF3, 0x0F, 0x70, 0xC1, 0x1B, 0x66, 0x0F, 0x7E, 0xC1, 0xF4,
        ],
        SSE_PSHUF_W_AB,
        NO_REGS,
    ),
    case(
        "sse2_pshufb",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF3, 0x0F, 0x6F, 0x02,
            0x48, 0x83, 0xC2, 0x10, 0xF3, 0x0F, 0x6F, 0x0A, 0x66, 0x0F, 0x38, 0x00, 0xC1, 0x66,
            0x0F, 0x7E, 0xC0, 0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF3,
            0x0F, 0x6F, 0x02, 0x66, 0x0F, 0x38, 0x00, 0xC1, 0x66, 0x0F, 0x7E, 0xC1, 0xF4,
        ],
        SSE_PSHUFB_AB,
        NO_REGS,
    ),
    // ---- 0.42.0 / WP3.7：SSE2 字节/字补齐（PADDB/PSUBB、PCMPGTB/PCMPEQW）----
    // 与 PSHUFD 同模板；两条指令分别物化进 eax/ecx，末态 xmm0 = 第二条结果。
    case(
        "sse2_addsub_bytes",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF3, 0x0F, 0x6F, 0x02,
            0x48, 0x83, 0xC2, 0x10, 0xF3, 0x0F, 0x6F, 0x0A, 0x66, 0x0F, 0xFC, 0xC1, 0x66, 0x0F,
            0x7E, 0xC0, 0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF3, 0x0F,
            0x6F, 0x02, 0x66, 0x0F, 0xF8, 0xC1, 0x66, 0x0F, 0x7E, 0xC1, 0xF4,
        ],
        SSE_A_B,
        NO_REGS,
    ),
    case(
        "sse2_cmp_eq_gt",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF3, 0x0F, 0x6F, 0x02,
            0x48, 0x83, 0xC2, 0x10, 0xF3, 0x0F, 0x6F, 0x0A, 0x66, 0x0F, 0x64, 0xC1, 0x66, 0x0F,
            0x7E, 0xC0, 0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF3, 0x0F,
            0x6F, 0x02, 0x66, 0x0F, 0x75, 0xC1, 0x66, 0x0F, 0x7E, 0xC1, 0xF4,
        ],
        SSE_A_B,
        NO_REGS,
    ),
    // ---- 0.43.0 / WP3.7：SSE2 跨 lane 归约与平均 ----
    case(
        "sse2_pmaddwd_psadbw",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF3, 0x0F, 0x6F, 0x02,
            0x48, 0x83, 0xC2, 0x10, 0xF3, 0x0F, 0x6F, 0x0A, 0x66, 0x0F, 0xF5, 0xC1, 0x66, 0x0F,
            0x7E, 0xC0, 0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF3, 0x0F,
            0x6F, 0x02, 0x66, 0x0F, 0xF6, 0xC1, 0x66, 0x0F, 0x7E, 0xC1, 0xF4,
        ],
        SSE_A_B,
        NO_REGS,
    ),
    case(
        "sse2_pavg_bw",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF3, 0x0F, 0x6F, 0x02,
            0x48, 0x83, 0xC2, 0x10, 0xF3, 0x0F, 0x6F, 0x0A, 0x66, 0x0F, 0xE0, 0xC1, 0x66, 0x0F,
            0x7E, 0xC0, 0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF3, 0x0F,
            0x6F, 0x02, 0x66, 0x0F, 0xE3, 0xC1, 0x66, 0x0F, 0x7E, 0xC1, 0xF4,
        ],
        SSE_A_B,
        NO_REGS,
    ),
    // ---- 0.44.0 / WP3.7：SSE2 XMM↔GPR / 字节移位 / SHUFPD（清表）----
    // 每段重新加载 A（imm=0 取 A 低半 qword，结果非退化）。
    case(
        "sse2_shufpd_byte_shift",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rdx, data
            0xF3, 0x0F, 0x6F, 0x02, // movdqu xmm0, [rdx] ← A
            0x48, 0x83, 0xC2, 0x10, // add rdx,0x10
            0xF3, 0x0F, 0x6F, 0x0A, // movdqu xmm1, [rdx] ← B
            0x66, 0x0F, 0xC6, 0xC1, 0x00, // SHUFPD xmm0,xmm1,imm=0
            0x66, 0x0F, 0x7E, 0xC0, // movd eax,xmm0
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, // 复位 rdx
            0xF3, 0x0F, 0x6F, 0x02, // reload A
            0x66, 0x0F, 0x73, 0xF8, 0x03, // PSLLDQ xmm0,3
            0x66, 0x0F, 0x7E, 0xC8, // movd ecx,xmm0
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, // 复位 rdx
            0xF3, 0x0F, 0x6F, 0x02, // reload A
            0x66, 0x0F, 0x73, 0xD8, 0x03, // PSRLDQ xmm0,3
            0x66, 0x0F, 0x7E, 0xD0, // movd edx,xmm0
            0xF4,
        ],
        SSE_A_B,
        NO_REGS,
    ),
    case(
        "sse2_movmsk_pmovmskb",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rdx, data
            0xF3, 0x0F, 0x6F, 0x02, // movdqu xmm0,[rdx] ← A
            0x66, 0x0F, 0xD7, 0xC0, // PMOVMSKB eax,xmm0
            0x0F, 0x50, 0xC8, // MOVMSKPS ecx,xmm0（无前缀）
            0x66, 0x0F, 0x50, 0xD0, // MOVMSKPD edx,xmm0（66 前缀）
            0xF4,
        ],
        SSE_A_B,
        NO_REGS,
    ),
    case(
        "sse2_pextrw_pinsrw",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rdx, data
            0xF3, 0x0F, 0x6F, 0x02, // movdqu xmm0,[rdx] ← A
            0x66, 0x0F, 0xC5, 0xC0, 0x07, // PEXTRW eax,xmm0,7
            0xB9, 0x34, 0x12, 0x00, 0x00, // mov ecx,0x1234
            0x66, 0x0F, 0xC4, 0xC1, 0x03, // PINSRW xmm0,ecx,3
            0x66, 0x0F, 0x7E, 0xD0, // movd edx,xmm0
            0xF4,
        ],
        SSE_A_B,
        NO_REGS,
    ),
    // ---- 0.48.0 / WP3.7：SSE 标量浮点（F3=SS / F2=SD）----
    case(
        "sse_scalar_float_ss",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rdx, data
            0xF3, 0x0F, 0x10, 0x02, // movss xmm0,[rdx]        ← 1.0
            0xF3, 0x0F, 0x10, 0x4A, 0x04, // movss xmm1,[rdx+4]  ← 2.0
            0xF3, 0x0F, 0x58, 0xC1, // addss xmm0,xmm1 → 3.0
            0x66, 0x0F, 0x7E, 0xC0, // movd eax,xmm0
            0xF3, 0x0F, 0x10, 0x02, // movss xmm0,[rdx]        ← reload 1.0
            0xF3, 0x0F, 0x5C, 0xC1, // subss xmm0,xmm1 → -1.0
            0x66, 0x0F, 0x7E, 0xC1, // movd ecx,xmm0
            0xF3, 0x0F, 0x10, 0x02, // reload 1.0
            0xF3, 0x0F, 0x59, 0xC1, // mulss → 2.0
            0x66, 0x0F, 0x7E, 0xD0, // movd edx,xmm0
            0xF3, 0x0F, 0x10, 0x02, // reload 1.0
            0xF3, 0x0F, 0x5E, 0xC1, // divss → 0.5
            0x66, 0x0F, 0x7E, 0xF0, // movd esi,xmm0
            0xF3, 0x0F, 0x10, 0x4A, 0x0C, // movss xmm1,[rdx+12] ← 4.0
            0xF3, 0x0F, 0x51, 0xC9, // sqrtss xmm1,xmm1 → 2.0
            0x66, 0x0F, 0x7E, 0xD8, // movd ebx,xmm1
            0xF4,
        ],
        SSE_SCALAR_FP,
        NO_REGS,
    ),
    case(
        "sse_scalar_float_sd",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rdx, data
            0xF2, 0x0F, 0x10, 0x02, // movsd xmm0,[rdx]        ← 1.0
            0xF2, 0x0F, 0x10, 0x4A, 0x08, // movsd xmm1,[rdx+8]  ← 2.0
            0xF2, 0x0F, 0x58, 0xC1, // addsd xmm0,xmm1 → 3.0
            0x66, 0x0F, 0x7E,
            0xC0, // movd eax,xmm0（低 32 位物化；完整 64 位由单测覆盖）
            0xF2, 0x0F, 0x10, 0x02, // reload 1.0
            0xF2, 0x0F, 0x5C, 0xC1, // subsd → -1.0
            0x66, 0x0F, 0x7E, 0xC1, // movd ecx,xmm0
            0xF2, 0x0F, 0x10, 0x02, // reload 1.0
            0xF2, 0x0F, 0x59, 0xC1, // mulsd → 2.0
            0x66, 0x0F, 0x7E,
            0xD0, // movd edx,xmm0（注意：rdx 低 32 位被覆盖，但高位仍在；
            // 后续 movsd 用 [rdx] 会受影响 → 下面重新加载 rdx）
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0, 0, 0,
            0, // movabs rdx, data（复位指针）
            0xF2, 0x0F, 0x10, 0x02, // reload 1.0
            0xF2, 0x0F, 0x5E, 0xC1, // divsd → 0.5
            0x66, 0x0F, 0x7E, 0xF0, // movd esi,xmm0
            0xF2, 0x0F, 0x10, 0x4A, 0x08, // movsd xmm1,[rdx+8] ← 2.0
            0xF2, 0x0F, 0x51, 0xC9, // sqrtsd xmm1,xmm1 → sqrt(2)
            0x66, 0x0F, 0x7E, 0xD8, // movd ebx,xmm1
            0xF4,
        ],
        SSE_SCALAR_FP,
        NO_REGS,
    ),
    // ---- 0.49.0 / WP3.7：SSE 打包浮点（PS 无前缀 / PD 66 前缀）----
    case(
        "sse_packed_float_ps",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rdx, data
            0xF3, 0x0F, 0x6F, 0x02, // movdqu xmm0,[rdx]      ← A32
            0xF3, 0x0F, 0x6F, 0x4A, 0x10, // movdqu xmm1,[rdx+16]   ← B32
            0x0F, 0x58, 0xC1, // addps xmm0,xmm1        → 3,4,4,6
            0x66, 0x0F, 0x7E, 0xC0, // movd eax,xmm0
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC1, // movd ecx,xmm0
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC6, // movd esi,xmm0
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC3, // movd ebx,xmm0
            0xF3, 0x0F, 0x6F, 0x02, // reload A32 → xmm0（目的旧值）
            0x0F, 0x51, 0xC1, // sqrtps xmm0,xmm1       → √2,√2,1,√2（单源）
            0x66, 0x0F, 0x7E, 0xC7, // movd edi,xmm0
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC2, // movd edx,xmm0（最后一步，覆盖指针无妨）
            0xF4,
        ],
        SSE_PACKED_FP,
        NO_REGS,
    ),
    case(
        "sse_packed_float_pd",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rdx, data
            0xF3, 0x0F, 0x6F, 0x42, 0x20, // movdqu xmm0,[rdx+0x20] ← A64
            0xF3, 0x0F, 0x6F, 0x4A, 0x30, // movdqu xmm1,[rdx+0x30] ← B64
            0x66, 0x0F, 0x58, 0xC1, // addpd xmm0,xmm1        → 4,6
            0x66, 0x0F, 0x7E, 0xC0, // movd eax,xmm0
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC1, // movd ecx,xmm0
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC6, // movd esi,xmm0
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC3, // movd ebx,xmm0
            0xF3, 0x0F, 0x6F, 0x42, 0x20, // reload A64 → xmm0（目的旧值）
            0x66, 0x0F, 0x51, 0xC1, // sqrtpd xmm0,xmm1       → √3,2（单源）
            0x66, 0x0F, 0x7E, 0xC7, // movd edi,xmm0
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC5, // movd ebp,xmm0（√3 高 32 位）
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC2, // movd edx,xmm0（2.0 高 32 位）
            0xF4,
        ],
        SSE_PACKED_FP,
        NO_REGS,
    ),
    // ---- 0.52.0 / WP3.7：SSE 打包/格式转换（CVT* 无整数源组）----
    case(
        "sse_fp_cvt_ps_pd",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rdx, data
            0xF3, 0x0F, 0x6F, 0x42, 0x50, // movdqu xmm0,[rdx+0x50] ← D32 (1.0,2.0,0.5,3.0)
            0x0F, 0x5A, 0xC0, // cvtps2pd xmm0,xmm0 → 1.0d,2.0d
            0x66, 0x0F, 0x7E, 0xC0, // movd eax,xmm0 ← 1.0d 低 32
            0x66, 0x0F, 0x7E, 0xC1, // movd ecx,xmm0 ← 0（1.0d 高 32）
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC6, // movd esi,xmm0 ← 1.0d 的下一 dword（= 40000000）
            0xF3, 0x0F, 0x6F, 0x42, 0x20, // movdqu xmm0,[rdx+0x20] ← A64 (2.5,-2.5)
            0x66, 0x0F, 0x5A, 0xC0, // cvtpd2ps xmm0,xmm0 → 2.5f, -2.5f（高 64 清零）
            0x66, 0x0F, 0x7E, 0xC3, // movd ebx,xmm0 ← 2.5f = 40200000（不动 rdx）
            0xF3, 0x0F, 0x6F, 0x42,
            0x40, // movdqu xmm0,[rdx+0x40] ← C32 (-1,7fffffff,80000000,42)
            0xF3, 0x0F, 0x6F, 0x4A, 0x50, // movdqu xmm1,[rdx+0x50] ← D32 (1.0,2.0,0.5,3.0)
            0xF3, 0x0F, 0x5A, 0xC1, // cvtss2sd xmm0,xmm1 → 1.0d（高 64 保留）
            0x66, 0x0F, 0x7E, 0xC7, // movd edi,xmm0 ← 0（1.0d 低 32）
            0xF2, 0x0F, 0x5A, 0xC1, // cvtsd2ss xmm0,xmm1 → 2.0d→2.0f
            0x66, 0x0F, 0x7E, 0xC5, // movd ebp,xmm0 ← 40000000
            0xF4,
        ],
        SSE_FP_CVT,
        NO_REGS,
    ),
    case(
        "sse_fp_cvt_dq",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rdx, data
            0xF3, 0x0F, 0x6F, 0x02, // movdqu xmm0,[rdx]      ← A32 (2.5,3.5,-1.5,QNaN)
            0xF3, 0x0F, 0x6F, 0x4A, 0x10, // movdqu xmm1,[rdx+0x10] ← B32 (1.0,-0,2^31,SNaN)
            0x66, 0x0F, 0x5B, 0xC1, // cvtps2dq xmm0,xmm1 → [2,4,-2,80000000]
            0x66, 0x0F, 0x7E, 0xC0, // movd eax,xmm0 ← 2
            0xF3, 0x0F, 0x6F, 0x02, // reload A32 → xmm0
            0xF3, 0x0F, 0x5B, 0xC1, // cvttps2dq xmm0,xmm1 → [2,3,-1,80000000]
            0x66, 0x0F, 0x7E, 0xC1, // movd ecx,xmm0 ← 2
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC6, // movd esi,xmm0 ← 3（截断 3.5→3）
            0xF3, 0x0F, 0x6F, 0x42,
            0x40, // movdqu xmm0,[rdx+0x40] ← C32 (-1,7fffffff,80000000,42)
            0x0F, 0x5B, 0xC0, // cvtdq2ps xmm0,xmm0 → [-1.0,2^31 近似, -2^31, 42.0]
            0x66, 0x0F, 0x7E, 0xC7, // movd edi,xmm0 ← bf800000
            0xF3, 0x0F, 0x6F, 0x42, 0x40, // reload C32 → xmm0
            0xF3, 0x0F, 0xE6, 0xC0, // cvtdq2pd xmm0,xmm0 → -1.0d, 2^31d
            0xF3, 0x0F, 0x6F, 0x4A, 0x20, // movdqu xmm1,[rdx+0x20] ← A64 (2.5,-2.5)
            0x66, 0x0F, 0xE6, 0xC1, // cvttpd2dq xmm0,xmm1 → [2, -2]
            0x66, 0x0F, 0x7E, 0xC3, // movd ebx,xmm0 ← 2
            0xF2, 0x0F, 0xE6, 0xC1, // cvtpd2dq xmm0,xmm1 → [2, -2]（RNE）
            0x66, 0x0F, 0x7E, 0xC5, // movd ebp,xmm0 ← 2
            0xF4,
        ],
        SSE_FP_CVT,
        NO_REGS,
    ),
    // ---- 0.53.0 / WP3.7：标量↔整数转换（GPR↔XMM，含 REX.W）----
    case(
        "sse_cvt_gpr_ss",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rdx, data
            0xF3, 0x0F, 0x6F, 0x42, 0x40, // movdqu xmm0,[rdx+0x40] ← 哨兵
            0xB9, 0xF9, 0xFF, 0xFF, 0xFF, // mov ecx, -7
            0xF3, 0x0F, 0x2A, 0xC1, // cvtsi2ss xmm0,ecx（rm=GPR）→ 低 32=c0e00000
            0x66, 0x0F, 0x7E, 0xC0, // movd eax,xmm0 ← c0e00000
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC3, // movd ebx,xmm0 ← 22222222（高 96 保留）
            0x48, 0xB9, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0x7F, // movabs rcx, i64::MAX
            0xF3, 0x48, 0x0F, 0x2A, 0xC1, // cvtsi2ss xmm0,rcx（REX.W）→ 5f000000
            0x66, 0x0F, 0x7E, 0xC6, // movd esi,xmm0 ← 5f000000
            0xF3, 0x0F, 0x10, 0x0A, // movss xmm1,[rdx] ← 2.5f
            0xF3, 0x0F, 0x2D, 0xC1, // cvtss2si eax,xmm1 → 2（RNE）
            0xF3, 0x0F, 0x10, 0x4A, 0x04, // movss xmm1,[rdx+0x04] ← -2.75f
            0xF3, 0x0F, 0x2C, 0xF9, // cvttss2si edi,xmm1 → -2（截断）
            0xF3, 0x0F, 0x10, 0x4A, 0x08, // movss xmm1,[rdx+0x08] ← 2^32f
            0xF3, 0x48, 0x0F, 0x2D, 0xC1, // cvtss2si rax,xmm1 → 0x100000000
            0xF3, 0x48, 0x0F, 0x2C, 0xE9, // cvttss2si rbp,xmm1 → 0x100000000
            0xF3, 0x0F, 0x10, 0x4A, 0x0C, // movss xmm1,[rdx+0x0C] ← 2^31f
            0xF3, 0x0F, 0x2D, 0xC9, // cvtss2si ecx,xmm1 → 80000000（高 32 清零）
            0xF3, 0x0F, 0x10, 0x4A, 0x50, // movss xmm1,[rdx+0x50] ← QNaN
            0xF3, 0x0F, 0x2C, 0xD9, // cvttss2si ebx,xmm1 → 80000000（NaN）
            0xF4,
        ],
        SSE_CVT_GPR,
        NO_REGS,
    ),
    case(
        "sse_cvt_gpr_sd",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rdx, data
            0xF3, 0x0F, 0x6F, 0x42, 0x40, // movdqu xmm0,[rdx+0x40] ← 哨兵
            0xB9, 0xFF, 0xFF, 0xFF, 0x7F, // mov ecx, 0x7fffffff
            0xF2, 0x0F, 0x2A, 0xC1, // cvtsi2sd xmm0,ecx → 低 64=41dfffffffc00000
            0x66, 0x0F, 0x7E, 0xC0, // movd eax,xmm0 ← ffc00000
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC3, // movd ebx,xmm0 ← 41dfffff
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC6, // movd esi,xmm0 ← 33333333（高 64 保留）
            0x48, 0xB9, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0x7F, // movabs rcx, i64::MAX
            0xF2, 0x48, 0x0F, 0x2A, 0xC1, // cvtsi2sd xmm0,rcx（REX.W）→ 43e0000000000000
            0x66, 0x0F, 0x7E, 0xC7, // movd edi,xmm0 ← 00000000
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC5, // movd ebp,xmm0 ← 43e00000
            0xF2, 0x0F, 0x10, 0x4A, 0x10, // movsd xmm1,[rdx+0x10] ← 2.5d
            0xF2, 0x0F, 0x2D, 0xC1, // cvtsd2si eax,xmm1 → 2（RNE）
            0xF2, 0x0F, 0x10, 0x4A, 0x38, // movsd xmm1,[rdx+0x38] ← -2.75d
            0xF2, 0x0F, 0x2C, 0xD9, // cvttsd2si ebx,xmm1 → fffffffe
            0xF2, 0x0F, 0x10, 0x4A, 0x20, // movsd xmm1,[rdx+0x20] ← 2^32+1 d
            0xF2, 0x48, 0x0F, 0x2D, 0xC1, // cvtsd2si rax,xmm1 → 0x100000001
            0xF2, 0x0F, 0x10, 0x4A, 0x28, // movsd xmm1,[rdx+0x28] ← 2^63 d
            0xF2, 0x48, 0x0F, 0x2D, 0xF9, // cvtsd2si rdi,xmm1 → 8000000000000000
            0xF2, 0x0F, 0x10, 0x4A, 0x18, // movsd xmm1,[rdx+0x18] ← -(2^40+1.5)
            0xF2, 0x48, 0x0F, 0x2C, 0xF1, // cvttsd2si rsi,xmm1 → fffffeffffffffff
            0xF2, 0x48, 0x0F, 0x2D, 0xE9, // cvtsd2si rbp,xmm1 → fffffefffffffffe
            0xF2, 0x0F, 0x10, 0x4A, 0x30, // movsd xmm1,[rdx+0x30] ← 0.75d
            0xF2, 0x0F, 0x2D, 0xC9, // cvtsd2si ecx,xmm1 → 1（REG-014）
            0xF4,
        ],
        SSE_CVT_GPR,
        NO_REGS,
    ),
    // ---- 0.54.0 / WP3.7：SSE 浮点加载/存储（0F 10/11 四路 + 0F 28/29）----
    case(
        "sse_fp_movups_aps",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rdx, data
            0x0F, 0x10, 0x02, // MOVUPS xmm0,[rdx]        ← A（16B）
            0x0F, 0x28, 0x4A, 0x10, // MOVAPS xmm1,[rdx+0x10]   ← B（16B）
            0x0F, 0x29, 0x42, 0x20, // MOVAPS [rdx+0x20],xmm0   → 存 A
            0x66, 0x0F, 0x7E, 0xC0, // movd eax,xmm0            ← A 低 32 = 44332211
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC1, // movd ecx,xmm0            ← A 次 32 = 88776655
            0x66, 0x0F, 0x7E,
            0xCE, // movd esi,xmm1            ← B 低 32 = bbbbaaaa（rdx 保持指针）
            0x0F, 0x11, 0x4A, 0x30, // MOVUPS [rdx+0x30],xmm1   → 覆盖哨兵为 B
            0xF3, 0x0F, 0x10, 0x42,
            0x20, // MOVSS xmm0,[rdx+0x20] ← 低 32 of stored A（高 96 清零）
            0x66, 0x0F, 0x7E, 0xC6, // movd esi,xmm0            ← 回读 A 低 32
            0xF2, 0x0F, 0x10, 0x42, 0x20, // MOVSD xmm0,[rdx+0x20] ← 低 64 of stored A
            0x66, 0x0F, 0x7E, 0xC7, // movd edi,xmm0            ← 回读 A 低 32
            0xF4,
        ],
        SSE_FP_MOV,
        NO_REGS,
    ),
    case(
        "sse_fp_movss_store",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rdx, data
            0xF3, 0x0F, 0x10, 0x02, // MOVSS xmm0,[rdx]     ← A 低 32（高 96 清零）
            0xF3, 0x0F, 0x11, 0x42, 0x20, // MOVSS [rdx+0x20],xmm0 → 只写 4 字节
            0x8B, 0x42, 0x20, // mov eax,[rdx+0x20]   ← 4 字节回读 = A 低 32
            0x8B, 0x4A, 0x24, // mov ecx,[rdx+0x24]   ← 未改：仍 0（4..16 未写）
            0xF2, 0x0F, 0x10, 0x02, // MOVSD xmm0,[rdx]     ← A 低 64
            0xF2, 0x0F, 0x11, 0x42, 0x28, // MOVSD [rdx+0x28],xmm0 → 只写 8 字节
            0x48, 0x8B, 0x52, 0x28, // mov rdx,[rdx+0x28]   ← 8 字节回读 A 低 64
            0xF2, 0x48, 0x0F, 0x2A,
            0xC2, // cvtsi2sd xmm0,rdx  ← 把回读的位模式转回 f64 无效（仅测试指令流）
            0xF4,
        ],
        SSE_FP_MOV,
        NO_REGS,
    ),
    // ---- 0.55.0 / WP3.7：SSE 搬移 / 解包 / 重复（0F 12/13/14/15/16/17）----
    // 先 MOVUPS 装入 A/B（对齐 16 字节），再做 8 字节半宽搬移、UNPCK、DUP；
    // 每条后用 movd/mov 回读部分 lane 到 GPR，最后 HLT。
    case(
        "sse_fp_movlps_movhps",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rdx, data
            0x0F, 0x10, 0x02, // MOVUPS xmm0,[rdx]        ← A（16B）
            0x0F, 0x10, 0x4A, 0x10, // MOVUPS xmm1,[rdx+0x10]   ← B（16B）
            // MOVLPS xmm0,[rdx+0x40]：低 64 ← 哨兵 C3（0xC3C3…），高 64 保留 A 高半
            0x0F, 0x12, 0x42, 0x40,
            // MOVLPS [rdx+0x20],xmm0 → 8 字节 store（0x20..0x28），0x28..0x30 哨兵不动
            0x0F, 0x13, 0x42, 0x20,
            // MOVHPS xmm1,[rdx+0x40]：高 64 ← 哨兵 C3，低 64 保留 B 低半
            0x0F, 0x16, 0x4A, 0x40, // MOVHPS [rdx+0x30],xmm1 → 写 0x30..0x38
            0x0F, 0x17, 0x4A, 0x30,
            // MOVHLPS xmm2,xmm1：低 64 ← xmm1 高 64；MOVLHPS xmm3,xmm1：高 64 ← xmm1 低 64
            0x0F, 0x12, 0xD1, // MOVHLPS xmm2,xmm1
            0x0F, 0x29, 0x52,
            0x30, // MOVAPS [rdx+0x30],xmm2 → 16 字节（写 0x30..0x40）
            0x0F, 0x16, 0xD9, // MOVLHPS xmm3,xmm1（0F 16 /r: modrm 11_011_001 = 0xD9）
            0x0F, 0x29, 0x5A,
            0x20, // MOVAPS [rdx+0x20],xmm3 → 16 字节（写 0x20..0x30）
            // 回读：mov eax,[rdx+0x20] / mov ecx,[rdx+0x24] / mov esi,[rdx+0x30] / mov edi,[rdx+0x3c]
            0x8B, 0x42, 0x20, 0x8B, 0x4A, 0x24, 0x8B, 0x72, 0x30, 0x8B, 0x7A, 0x3C, 0xF4,
        ],
        SSE_FP_SHUFFLE,
        NO_REGS,
    ),
    case(
        "sse_fp_dup_unpck",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rdx, data
            0xF2, 0x0F, 0x12, 0x02, // MOVDDUP xmm0,[rdx]（m64 两份）
            0xF3, 0x0F, 0x12, 0x4A, 0x10, // MOVSLDUP xmm1,[rdx+0x10]（lane 0,0,2,2）
            0xF3, 0x0F, 0x16, 0x52, 0x10, // MOVSHDUP xmm2,[rdx+0x10]（lane 1,1,3,3）
            0x0F, 0x14, 0xD9, // UNPCKLPS xmm3,xmm1
            0x0F, 0x15, 0xDA, // UNPCKHPS xmm3,xmm2
            0x66, 0x0F, 0x14, 0xD9, // UNPCKLPD xmm3,xmm1
            0x66, 0x0F, 0x15, 0xDA, // UNPCKHPD xmm3,xmm2
            0x0F, 0x29, 0x5A,
            0x20, // MOVAPS [rdx+0x20],xmm3（store 16 字节，覆盖哨兵）
            // 回读 xmm0..xmm2 的低 32 到 GPR
            0x66, 0x0F, 0x7E, 0xC0, // movd eax,xmm0
            0x66, 0x0F, 0x7E, 0xC9, // movd ecx,xmm1
            0x66, 0x0F, 0x7E, 0xD6, // movd esi,xmm2
            0x8B, 0x7A, 0x20, // mov edi,[rdx+0x20]
            0xF4,
        ],
        SSE_FP_SHUFFLE,
        NO_REGS,
    ),
    // ---- 0.51.0 / WP3.7：SSE 浮点比较（CMP 谓词 / UCOMI 写 EFLAGS）----
    case(
        "sse_cmp_imm_predicates",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rdx, data
            0xF3, 0x0F, 0x6F, 0x02, // movdqu xmm0,[rdx]      ← A32
            0xF3, 0x0F, 0x6F, 0x4A, 0x10, // movdqu xmm1,[rdx+0x10] ← B32
            0x0F, 0xC2, 0xC1, 0x00, // cmpeqps xmm0,xmm1   → [0,0,0,all1]
            0x66, 0x0F, 0x7E, 0xC0, // movd eax,xmm0       ← 0（lane0）
            0xF3, 0x0F, 0x6F, 0x02, // reload A32 → xmm0
            0x0F, 0xC2, 0xC1, 0x01, // cmpltps xmm0,xmm1   → [all1,0,0,0]
            0x66, 0x0F, 0x7E, 0xC1, // movd ecx,xmm0       ← ffffffff
            0xF3, 0x0F, 0x6F, 0x02, // reload A32 → xmm0
            0x0F, 0xC2, 0xC1, 0x02, // cmpleps xmm0,xmm1   → [all1,0,0,all1]
            0x66, 0x0F, 0x7E, 0xC6, // movd esi,xmm0       ← ffffffff
            0xF3, 0x0F, 0x6F, 0x02, // reload A32 → xmm0
            0x0F, 0xC2, 0xC1, 0x03, // cmpunordps xmm0,xmm1 → [0,0,all1,0]
            0x66, 0x0F, 0x7E,
            0xC3, // movd ebx,xmm0       ← 0（lane0；lane2 由 xmm 移位读出）
            0x66, 0x0F, 0x73, 0xD8, 0x08, // psrldq xmm0,8 → lane2 到低
            0x66, 0x0F, 0x7E, 0xC3, // movd ebx,xmm0       ← ffffffff（lane2 UNORD）
            0xF3, 0x0F, 0x6F, 0x02, // reload A32 → xmm0
            0x0F, 0xC2, 0xC1, 0x04, // cmpneqps xmm0,xmm1  → [all1,all1,all1,0]
            0x66, 0x0F, 0x7E, 0xC7, // movd edi,xmm0       ← ffffffff
            0xF3, 0x0F, 0x6F, 0x02, // reload A32 → xmm0
            0x0F, 0xC2, 0xC1, 0x05, // cmpnltps xmm0,xmm1  → [0,all1,all1,all1]
            0x66, 0x0F, 0x7E, 0xC5, // movd ebp,xmm0       ← 0（lane0）
            0xF3, 0x0F, 0x6F, 0x02, // reload A32 → xmm0
            0x0F, 0xC2, 0xC1, 0x06, // cmpnleps xmm0,xmm1  → [0,all1,all1,0]
            0x66, 0x0F, 0x7E, 0xC5, // movd ebp,xmm0       ← 0（lane0）
            0xF3, 0x0F, 0x6F, 0x42, 0x30, // movdqu xmm0,[rdx+0x30] ← A64
            0xF3, 0x0F, 0x6F, 0x4A, 0x40, // movdqu xmm1,[rdx+0x40] ← B64
            0x66, 0x0F, 0xC2, 0xC1, 0x07, // cmpordpd xmm0,xmm1 → [all1q,all1q]
            0x66, 0x0F, 0x7E,
            0xC2, // movd edx,xmm0 ← ffffffff（末步覆盖指针无妨）
            0xF4,
        ],
        SSE_FP_CMP_PREDS,
        NO_REGS,
    ),
    case(
        "sse_fp_compare_flags",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rdx, data
            0xF3, 0x0F, 0x6F, 0x02, // movdqu xmm0,[rdx]      ← S1 (1.0)
            0xF3, 0x0F, 0x6F, 0x4A, 0x10, // movdqu xmm1,[rdx+0x10] ← S2 (2.0)
            0x0F, 0x2E, 0xC1, // ucomiss xmm0,xmm1：1<2 → CF=1,ZF=0,PF=0
            0x0F, 0x94, 0xC0, // sete al  → 0
            0x0F, 0x92, 0xC7, // setb bh  → 1（CF）
            0x0F, 0x9A, 0xC5, // setp ch  → 0（PF）
            0xF3, 0x0F, 0x6F, 0x02, // reload S1 → xmm0
            0xF3, 0x0F, 0x6F, 0x4A, 0x20, // movdqu xmm1,[rdx+0x20] ← S3 (QNaN)
            0x0F, 0x2E, 0xC1, // ucomiss：无序 → ZF=PF=CF=1
            0x0F, 0x94, 0xC6, // sete sil → 1
            0x0F, 0x92, 0xC3, // setb bl  → 1（CF）
            0x0F, 0x9A, 0xC2, // setp dl  → 1（PF）
            0xF3, 0x0F, 0x6F, 0x42, 0x30, // movdqu xmm0,[rdx+0x30] ← S4 (f64 1.0)
            0xF3, 0x0F, 0x6F, 0x4A, 0x40, // movdqu xmm1,[rdx+0x40] ← S5 (f64 2.0)
            0x66, 0x0F, 0x2E, 0xC1, // ucomisd：1<2 → CF=1
            0x0F, 0x92, 0xC7, // setb bh  → 1（覆盖前面的 bh=1，仍为 1）
            0xF3, 0x0F, 0x6F, 0x42, 0x50, // movdqu xmm0,[rdx+0x50] ← S6 (f64 QNaN)
            0x66, 0x0F, 0x2F, 0xC1, // comisd：无序 → ZF=PF=CF=1（与 UCOMI 同行为）
            0x0F, 0x9A, 0xC0, // setp al  → 1（PF）
            0xF3, 0x0F, 0x6F, 0x42, 0x60, // movdqu xmm0,[rdx+0x60] ← S7 (f64 -0.0)
            0xF3, 0x0F, 0x6F, 0x4A, 0x70, // movdqu xmm1,[rdx+0x70] ← S8 (f64 +0.0)
            0x66, 0x0F, 0x2E, 0xC1, // ucomisd：-0 == +0 → ZF=1（IEEE 比较相等）
            0x0F, 0x94, 0xC7, // sete bh  → 1（ZF）
            0xF4,
        ],
        SSE_FP_CMP_FLAGS,
        NO_REGS,
    ),
    // ---- 0.50.0 / WP3.7：SSE 浮点位逻辑 + 极值（MIN/MAX）----
    case(
        "sse_fp_logic_minmax",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rdx, data
            0xF3, 0x0F, 0x6F, 0x02, // movdqu xmm0,[rdx]      ← A
            0xF3, 0x0F, 0x6F, 0x4A, 0x10, // movdqu xmm1,[rdx+0x10] ← B
            0x0F, 0x5D, 0xC1, // minps xmm0,xmm1：lane0=1.0 lane1=-0(源2) lane2=1.0(源2)
            0x66, 0x0F, 0x7E, 0xC0, // movd eax,xmm0 ← 3f800000
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC1, // movd ecx,xmm0 ← 80000000（±0 返回源2）
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC6, // movd esi,xmm0 ← 3f800000（NaN 返回源2）
            0xF3, 0x0F, 0x6F, 0x02, // reload A → xmm0
            0xF3, 0x0F, 0x6F, 0x4A, 0x10, // reload B → xmm1
            0x0F, 0x5F, 0xC1, // maxps xmm0,xmm1：lane0=2.0(源2) lane1=-0(源2)
            0x66, 0x0F, 0x7E, 0xC3, // movd ebx,xmm0 ← 40000000
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC7, // movd edi,xmm0 ← 80000000
            0xF3, 0x0F, 0x6F, 0x42, 0x20, // movdqu xmm0,[rdx+0x20] ← P
            0xF3, 0x0F, 0x6F, 0x4A, 0x30, // movdqu xmm1,[rdx+0x30] ← Q
            0x0F, 0x54, 0xC1, // andps xmm0,xmm1
            0x66, 0x0F, 0x7E, 0xC5, // movd ebp,xmm0 ← 7f800001（SNaN 原样不 quiet）
            0xF3, 0x0F, 0x6F, 0x42, 0x20, // reload P → xmm0
            0xF3, 0x0F, 0x6F, 0x4A, 0x30, // reload Q → xmm1
            0x0F, 0x55, 0xC1, // andnps xmm0,xmm1（~dest & src）
            0x66, 0x0F, 0x7E,
            0xC2, // movd edx,xmm0 ← 807ffffe（末步覆盖指针无妨）
            0xF4,
        ],
        SSE_FP_LOGIC_MINMAX,
        NO_REGS,
    ),
    case(
        "sse_fp_minmax_scalar",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0, 0, 0, 0, // movabs rdx, data
            0xF3, 0x0F, 0x6F, 0x02, // movdqu xmm0,[rdx]      ← S1 (1.0 + 哨兵)
            0xF3, 0x0F, 0x6F, 0x4A, 0x10, // movdqu xmm1,[rdx+0x10] ← S2 (2.0)
            0xF3, 0x0F, 0x5D, 0xC1, // minss xmm0,xmm1 → 1.0，高 96 保留
            0x66, 0x0F, 0x7E, 0xC0, // movd eax,xmm0 ← 3f800000
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC1, // movd ecx,xmm0 ← 11111111（高位保留）
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC6, // movd esi,xmm0 ← 22222222（高位保留）
            0xF3, 0x0F, 0x6F, 0x02, // reload S1 → xmm0
            0xF3, 0x0F, 0x6F, 0x4A, 0x20, // movdqu xmm1,[rdx+0x20] ← S3 (SNaN)
            0xF3, 0x0F, 0x5F, 0xC1, // maxss xmm0,xmm1 → 源2 SNaN 原样
            0x66, 0x0F, 0x7E, 0xC7, // movd edi,xmm0 ← 7f800002
            0xF3, 0x0F, 0x6F, 0x42, 0x30, // movdqu xmm0,[rdx+0x30] ← S4 (f64 1.0+哨兵)
            0xF3, 0x0F, 0x6F, 0x4A, 0x40, // movdqu xmm1,[rdx+0x40] ← S5 (f64 2.0)
            0xF2, 0x0F, 0x5D, 0xC1, // minsd xmm0,xmm1 → 1.0，高 64 保留
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC5, // movd ebp,xmm0 ← 3ff00000
            0x66, 0x0F, 0x73, 0xD8, 0x08, // psrldq xmm0,8（累计 12 字节）
            0x66, 0x0F, 0x7E, 0xC3, // movd ebx,xmm0 ← 11223344（高 64 保留）
            0xF3, 0x0F, 0x6F, 0x42, 0x30, // reload S4 → xmm0
            0xF3, 0x0F, 0x6F, 0x4A, 0x50, // movdqu xmm1,[rdx+0x50] ← S6 (QNaN)
            0xF2, 0x0F, 0x5F, 0xC1, // maxsd xmm0,xmm1 → 源2 QNaN 原样
            0x66, 0x0F, 0x7E, 0xC2, // movd edx,xmm0 ← 00000001（末步覆盖指针）
            0xF4,
        ],
        SSE_FP_MINMAX_SCALAR,
        NO_REGS,
    ),
    // ---- 0.61.0 / WP3.7：AVX（VEX.128）子集（三条 case）----
    // 注意：Unicorn 2.1.4 的 VEX.128 译码有大量语义缺陷（实测：vaddss 忽略 vvvv 高半、
    // vmulps/vminps/vcmpps/vpshufb/vandps 等返回 0 或误值），PFBT v1 也无 YMM 高位字段
    // → AVX case 不能作为 Unicorn 真后端差分对象，桥接侧白名单跳过（unicorn_bridge.py）。
    // 正确性由 FVECT7 期望值表（独立 Python fractions 复算 + 真机 AVX 探针逐行交叉）与
    // float_vectors_avx 测试锚定（ADR 0061）。
    //
    // 内存偏移一律 <0x80 用 disp8，>=0x80 用 mod=10 disp32（disp8 是 i8，0x80 为 -128）。
    case(
        "avx_vex128_fp",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rdx, data
            0x0F, 0x10, 0x0A, // movups xmm1,[rdx]       A = 1,2,3,4
            0x0F, 0x10, 0x52, 0x10, // movups xmm2,[rdx+0x10]  B = 10,20,30,40
            0x0F, 0x10, 0x5A, 0x20, // movups xmm3,[rdx+0x20]  C = 100,200,300,400
            // vaddps xmm0,xmm1,xmm2 = 11,22,33,44 → [rdx+0x50]
            0xC5, 0xF0, 0x58, 0xC2, // vaddps xmm0,xmm1,xmm2
            0x0F, 0x11, 0x42, 0x50, // movups [rdx+0x50],xmm0
            // vsubps xmm0,xmm1,xmm2 = -9,-18,-27,-36 → [rdx+0x60]
            0xC5, 0xF0, 0x5C, 0xC2, // vsubps xmm0,xmm1,xmm2
            0x0F, 0x11, 0x42, 0x60, // movups [rdx+0x60],xmm0
            // vmulps xmm0,xmm1,xmm3 = 100,400,900,1600 → [rdx+0x70]
            0xC5, 0xF0, 0x59, 0xC3, // vmulps xmm0,xmm1,xmm3
            0x0F, 0x11, 0x42, 0x70, // movups [rdx+0x70],xmm0
            // vaddss xmm0,xmm1,xmm3：低 32 = 1+100=101.0，高 96 来自 vvvv=xmm1 的 2,3,4 → [rdx+0x80]
            0xC5, 0xF2, 0x58, 0xC3, // vaddss xmm0,xmm1,xmm3
            0x0F, 0x11, 0x82, 0x80, 0x00, 0x00, 0x00, // movups [rdx+0x80],xmm0
            // vminps xmm0,xmm1,xmm2 = 1,2,3,4 → [rdx+0x90]
            0xC5, 0xF0, 0x5D, 0xC2, // vminps xmm0,xmm1,xmm2
            0x0F, 0x11, 0x82, 0x90, 0x00, 0x00, 0x00, // movups [rdx+0x90],xmm0
            // vmaxps xmm0,xmm1,xmm3 = 100,200,300,400 → [rdx+0xA0]
            0xC5, 0xF0, 0x5F, 0xC3, // vmaxps xmm0,xmm1,xmm3
            0x0F, 0x11, 0x82, 0xA0, 0x00, 0x00, 0x00, // movups [rdx+0xA0],xmm0
            // vcmpps xmm0,xmm1,xmm2,imm0(EQ) → 全 0 → [rdx+0xB0]
            0xC5, 0xF0, 0xC2, 0xC2, 0x00, // vcmpps xmm0,xmm1,xmm2,eq
            0x0F, 0x11, 0x82, 0xB0, 0x00, 0x00, 0x00, // movups [rdx+0xB0],xmm0
            // vdivps xmm0,xmm1,xmm3 = 0.01 x4 → [rdx+0xC0]
            0xC5, 0xF0, 0x5E, 0xC3, // vdivps xmm0,xmm1,xmm3
            0x0F, 0x11, 0x82, 0xC0, 0x00, 0x00, 0x00, // movups [rdx+0xC0],xmm0
            // vsqrtps xmm0,xmm1 → 1,√2,√3,2 → [rdx+0xD0]
            0xC5, 0xF0, 0x51, 0xC1, // vsqrtps xmm0,xmm1
            0x0F, 0x11, 0x82, 0xD0, 0x00, 0x00, 0x00, // movups [rdx+0xD0],xmm0
            0xF4,
        ],
        AVX_DATA,
        NO_REGS,
    ),
    case(
        "avx_vex128_int",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rdx, data
            0xC5, 0xFA, 0x6F, 0x4A, 0x30, // vmovdqu xmm1,[rdx+0x30] = 1,2,3,4
            0xC5, 0xFA, 0x6F, 0x52, 0x40, // vmovdqu xmm2,[rdx+0x40] = 5,6,7,8
            // vpaddd xmm0,xmm1,xmm2 = 6,8,10,12 → [rdx+0x50]
            0xC5, 0xF1, 0xFE, 0xC2, // vpaddd xmm0,xmm1,xmm2
            0xC5, 0xFA, 0x7F, 0x42, 0x50, // vmovdqu [rdx+0x50],xmm0
            // vpsubd xmm0,xmm2,xmm1 = 4,4,4,4 → [rdx+0x60]（vvvv=2）
            0xC5, 0xE9, 0xFA, 0xC1, // vpsubd xmm0,xmm2,xmm1
            0xC5, 0xFA, 0x7F, 0x42, 0x60, // vmovdqu [rdx+0x60],xmm0
            // vpxor xmm0,xmm1,xmm2 → [rdx+0x70]
            0xC5, 0xF1, 0xEF, 0xC2, // vpxor xmm0,xmm1,xmm2
            0xC5, 0xFA, 0x7F, 0x42, 0x70, // vmovdqu [rdx+0x70],xmm0
            // vpand xmm0,xmm1,xmm2 → [rdx+0x80]
            0xC5, 0xF1, 0xDB, 0xC2, // vpand xmm0,xmm1,xmm2
            0xC5, 0xFA, 0x7F, 0x82, 0x80, 0x00, 0x00, 0x00, // vmovdqu [rdx+0x80],xmm0
            // vpandn xmm0,xmm1,xmm2（~xmm1 & xmm2）→ [rdx+0x90]
            0xC5, 0xF1, 0xDF, 0xC2, // vpandn xmm0,xmm1,xmm2
            0xC5, 0xFA, 0x7F, 0x42, 0x70, // vmovdqu [rdx+0x70],xmm0（覆盖；<0x80）
            // vpor xmm0,xmm1,xmm2 → [rdx+0xA0]
            0xC5, 0xF1, 0xEB, 0xC2, // vpor xmm0,xmm1,xmm2
            0xC5, 0xFA, 0x7F, 0x42, 0x60, // vmovdqu [rdx+0x60],xmm0
            // vpshufd xmm0,xmm2,0x1B（reverse）→ [rdx+0x10]
            0xC5, 0xF1, 0x70, 0xC2, 0x1B, // vpshufd xmm0,xmm2,0x1B
            0xC5, 0xFA, 0x7F, 0x42, 0x10, // vmovdqu [rdx+0x10],xmm0
            // vpshufb xmm0,xmm1,[rdx+0xB0]（表=xmm1=0..15? 不：xmm1=1,2,3,4 ints；mask=[0xB0]=0..15）
            0xC4, 0xE2, 0x71, 0x00, 0x82, 0xB0, 0x00, 0x00,
            0x00, // vpshufb xmm0,xmm1,[rdx+0xB0]
            0xC5, 0xFA, 0x7F, 0x42, 0x50, // vmovdqu [rdx+0x50],xmm0
            // vpsllw xmm1,xmm1,3（VEX.128.66.0F 71 /6 ib）→ [rdx+0x40]
            0xC5, 0xF1, 0x71, 0xF1, 0x03, // vpsllw xmm1,xmm1,3
            0xC5, 0xFA, 0x7F, 0x4A, 0x40, // vmovdqu [rdx+0x40],xmm1
            // vzeroupper（清全部 ymm 高位）
            0xC5, 0xF8, 0x77, // vzeroupper
            0xF4,
        ],
        AVX_DATA,
        NO_REGS,
    ),
    case(
        "avx_vex128_convert",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rdx, data
            // vcvtdq2ps xmm0,[rdx+0x30]（1,2,3,4）→ 1.0,2.0,3.0,4.0 → [rdx+0x10]
            0xC5, 0xF8, 0x5B, 0x42, 0x30, // vcvtdq2ps xmm0,[rdx+0x30]（pp=0；无 vvvv）
            0x0F, 0x11, 0x42, 0x10, // movups [rdx+0x10],xmm0
            // vcvttps2dq xmm0,[rdx+0x50]（1.5,2.5,-3.5,4.0）→ 1,2,-3,4
            0xC5, 0xFA, 0x5B, 0x42, 0x50, // vcvttps2dq xmm0,[rdx+0x50]（pp=2 F3）
            0x0F, 0x11, 0x42, 0x20, // movups [rdx+0x20],xmm0
            // vcvtps2dq xmm0,[rdx+0x60]（1.9,2.9,-3.9,-4.0）RNE → 2,3,-4,-4
            0xC5, 0xF9, 0x5B, 0x42, 0x60, // vcvtps2dq xmm0,[rdx+0x60]（pp=1 66）
            0x0F, 0x11, 0x42, 0x30, // movups [rdx+0x30],xmm0
            // vcvtdq2pd xmm0,[rdx+0x10]?? 已被覆盖；用 [rdx+0x30]? 也已被覆盖。
            // 改：先载入 [rdx+0x30]=1,2,3,4 的 int，做 cvtpd → [rdx+0x40]
            0xC5, 0xF2, 0xE6, 0x42,
            0x30, // vcvtdq2pd xmm0,[rdx+0x30]（pp=2 F3；读低 64 位=1,2）
            0x0F, 0x11, 0x42, 0x40, // movups [rdx+0x40],xmm0
            // vcvttpd2dq xmm0,[rdx+0x70]（f64 1.5,2.5）→ 1,2
            0xC5, 0xF9, 0xE6, 0x42, 0x70, // vcvttpd2dq xmm0,[rdx+0x70]（pp=1 66）
            0x0F, 0x11, 0x42, 0x50, // movups [rdx+0x50],xmm0
            // vcvtpd2dq xmm0,[rdx+0x80]（f64 1.9,2.9）RNE → 2,3
            0xC5, 0xFB, 0xE6, 0x82, 0x80, 0x00, 0x00,
            0x00, // vcvtpd2dq xmm0,[rdx+0x80]（pp=3 F2）
            0x0F, 0x11, 0x42, 0x60, // movups [rdx+0x60],xmm0
            // vcvtsd2ss xmm0,xmm1,xmm1：低 32=(f32)xmm1.low64（1.5f64→1.5f32），高 96 取 vvvv=xmm1
            0xC5, 0xFA, 0x6F, 0x4A, 0x70, // vmovdqu xmm1,[rdx+0x70] ← f64 1.5,2.5
            0xC5, 0xF3, 0x5A, 0xC1, // vcvtsd2ss xmm0,xmm1,xmm1（vvvv=1, rm=1, pp=3 F2）
            0x0F, 0x11, 0x42, 0x70, // movups [rdx+0x70],xmm0
            // vmurd: vmovd xmm0, eax (eax=2 from vcvtps2dq)
            0x8B, 0x42, 0x30, // mov eax,[rdx+0x30] = 2（vcvtps2dq 结果）
            0xC5, 0xF9, 0x6E, 0xC0, // vmovd xmm0,eax
            0xC5, 0xFA, 0x7F, 0x42, 0x00, // vmovdqu [rdx],xmm0（自由地址 0x00）
            0xF4,
        ],
        AVX_DATA,
        NO_REGS,
    ),
    // ---- 0.62.0 / WP3.7：AVX VEX.256（YMM 高半读写）----
    // 用 AVX256_DATA：0x000 A[8]f32=1..8、0x020 B[8]f32=10..80、0x040 P=0xFF00FF00×8、
    // 0x060 Q=0x0FF00FF0×8；输出 0x080 vaddps、0x0A0 vsubps、0x0C0 vminps、0x0E0 vmaxps、
    // 0x100 vpsllw、0x120 vandnps。每块 32 字节，互不重叠（写后不踩后续输入）。
    case(
        "avx_vex256_fp",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rdx, data
            0xC5, 0xFE, 0x6F, 0x02, // vmovdqu ymm0,[rdx]        A（0x000）
            0xC5, 0xFE, 0x6F, 0x4A, 0x20, // vmovdqu ymm1,[rdx+0x20]   B
            // vaddps ymm2, ymm0, ymm1 = 11..88 → [rdx+0x80]
            0xC5, 0xFC, 0x58, 0xD1, // vaddps ymm2,ymm0,ymm1
            0xC5, 0xFE, 0x7F, 0x92, 0x80, 0x00, 0x00, 0x00, // vmovdqu [rdx+0x80],ymm2
            // vsubps ymm3, ymm0, ymm1 = -9..-72 → [rdx+0xA0]
            0xC5, 0xFC, 0x5C, 0xD9, // vsubps ymm3,ymm0,ymm1
            0xC5, 0xFE, 0x7F, 0x9A, 0xA0, 0x00, 0x00, 0x00, // vmovdqu [rdx+0xA0],ymm3
            // vminps ymm4, ymm0, ymm1 = 1..8 → [rdx+0xC0]
            0xC5, 0xFC, 0x5D, 0xE1, // vminps ymm4,ymm0,ymm1
            0xC5, 0xFE, 0x7F, 0xA2, 0xC0, 0x00, 0x00, 0x00, // vmovdqu [rdx+0xC0],ymm4
            // vmaxps ymm5, ymm0, ymm1 = 10..80 → [rdx+0xE0]
            0xC5, 0xFC, 0x5F, 0xE9, // vmaxps ymm5,ymm0,ymm1
            0xC5, 0xFE, 0x7F, 0xAA, 0xE0, 0x00, 0x00, 0x00, // vmovdqu [rdx+0xE0],ymm5
            // vpsllw ymm6, ymm6, 4（输入 P=0xFF00FF00×8）→ [rdx+0x100]
            0xC5, 0xFE, 0x6F, 0x72, 0x40, // vmovdqu ymm6,[rdx+0x40]
            0xC5, 0xCD, 0x71, 0xF6, 0x04, // vpsllw ymm6,ymm6,4
            0xC5, 0xFE, 0x7F, 0xB2, 0x00, 0x01, 0x00, 0x00, // vmovdqu [rdx+0x100],ymm6
            // vandnps ymm7, ymm0, ymm7（输入 Q=0x0FF00FF0×8）→ [rdx+0x120]
            0xC5, 0xFE, 0x6F, 0x7A, 0x60, // vmovdqu ymm7,[rdx+0x60]
            0xC5, 0xFC, 0x55, 0xFF, // vandnps ymm7,ymm0,ymm7（ModRM FF：reg=7 rm=7）
            0xC5, 0xFE, 0x7F, 0xBA, 0x20, 0x01, 0x00, 0x00, // vmovdqu [rdx+0x120],ymm7
            0xC5, 0xFC, 0x77, // vzeroall：清全部 YMM（低与高 128 都清）
            0xF4,
        ],
        AVX256_DATA,
        NO_REGS,
    ),
    // ---- 0.63.0 / WP3.7：FMA3 的 YMM 形态（VEX.256，L=1）----
    // 用 FMA256_DATA：0x000 A f32=1..8、0x020 B f32=8..1、0x040 C f32=0.5×8、
    // 0x060 D f64=1..4、0x080 E f64=0.5/1.5/2.5/3.5、0x0A0 N f32=SNaN×8；
    // 输出 0x0C0 vfmadd132ps（A*B+C）、0x0E0 vfmaddsub213pd（E*D±E）、
    // 0x100 vfmadd132ps（vvvv=SNaN → quiet）。Unicorn 2.1.4 不支持 VEX FMA3 →
    // 桥白名单跳过此 case（见 ADR 0057/0063）。
    case(
        "fma3_ymm_packed",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rdx, data
            0xC5, 0xFE, 0x6F, 0x02, // vmovdqu ymm0,[rdx]        A
            0xC5, 0xFE, 0x6F, 0x4A, 0x20, // vmovdqu ymm1,[rdx+0x20]   B
            0xC5, 0xFE, 0x6F, 0x52, 0x40, // vmovdqu ymm2,[rdx+0x40]   C
            0xC4, 0xE2, 0x6D, 0x98, 0xC1, // vfmadd132ps ymm0,ymm2,ymm1 → A*B+C
            0xC5, 0xFE, 0x6F, 0x5A, 0x60, // vmovdqu ymm3,[rdx+0x60]   D
            0xC5, 0xFE, 0x6F, 0xA2, 0x80, 0x00, 0x00, 0x00, // vmovdqu ymm4,[rdx+0x80] E
            0xC4, 0xE2, 0xDD, 0xA6, 0xDC, // vfmaddsub213pd ymm3,ymm4,ymm4 → E*D±E
            0xC5, 0xFE, 0x7F, 0x82, 0xC0, 0x00, 0x00, 0x00, // vmovdqu [rdx+0xC0],ymm0
            0xC5, 0xFE, 0x7F, 0x9A, 0xE0, 0x00, 0x00, 0x00, // vmovdqu [rdx+0xE0],ymm3
            0xC5, 0xFE, 0x6F, 0xAA, 0xA0, 0x00, 0x00, 0x00, // vmovdqu ymm5,[rdx+0xA0] N(SNaN)
            0xC4, 0xE2, 0x55, 0x98, 0xC1, // vfmadd132ps ymm0,ymm5,ymm1 → NaN quiet
            0xC5, 0xFE, 0x7F, 0x82, 0x00, 0x01, 0x00, 0x00, // vmovdqu [rdx+0x100],ymm0
            0xC5, 0xFC, 0x77, // vzeroall
            0xF4,
        ],
        FMA256_DATA,
        NO_REGS,
    ),
    // ---- 0.57.0 / WP3.7：VEX FMA3（128 位 XMM 形态）----
    // 注意：Unicorn 2.1.4 对 FMA3 报 UC_ERR_INSN_INVALID，无法作为真后端对照；
    // FMA3 的正确性由 FVECT3 期望值表（独立 Python fractions 复算 + libm fma 探针）保证。
    case(
        "vex_fma3_scalar",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rdx, data
            // --- 132 SS：xmm0 = a*b + c → 0x28800000 (2^-46)
            0xF3, 0x0F, 0x10, 0x02, // movss xmm0,[rdx]   a = 1+2^-23
            0xF3, 0x0F, 0x10, 0x4A, 0x04, // movss xmm1,[rdx+4] b
            0xF3, 0x0F, 0x10, 0x52, 0x08, // movss xmm2,[rdx+8] c = -(1+2^-22)
            0xC4, 0xE2, 0x69, 0x99, 0xC1, // vfmadd132ss xmm0,xmm1,xmm2
            0x66, 0x0F, 0x7E, 0xC0, // movd eax,xmm0 ← 28800000
            // --- 213 SS：xmm0 = c*a + b → 0xb4800001
            0xF3, 0x0F, 0x10, 0x02, // reload a
            0xF3, 0x0F, 0x10, 0x4A, 0x04, // reload b
            0xF3, 0x0F, 0x10, 0x52, 0x08, // reload c
            0xC4, 0xE2, 0x69, 0xA9, 0xC1, // vfmadd213ss
            0x66, 0x0F, 0x7E, 0xC1, // movd ecx,xmm0 ← b4800001
            // --- 231 SS：xmm0 = c*b + a → 0xb4800001
            0xF3, 0x0F, 0x10, 0x02, // reload a
            0xF3, 0x0F, 0x10, 0x4A, 0x04, // reload b
            0xF3, 0x0F, 0x10, 0x52, 0x08, // reload c
            0xC4, 0xE2, 0x69, 0xB9, 0xC1, // vfmadd231ss
            0x66, 0x0F, 0x7E, 0xC6, // movd esi,xmm0 ← b4800001
            // --- 132 SD：A*A + C = 2^-104 = 0x3970000000000000 → edi(低32)=0, ebx(高32)=0x39700000
            0xF2, 0x0F, 0x10, 0x42, 0x10, // movsd xmm0,[rdx+0x10] A64
            0xF2, 0x0F, 0x10, 0x4A, 0x10, // movsd xmm1,[rdx+0x10] B64=A64
            0xF2, 0x0F, 0x10, 0x52, 0x18, // movsd xmm2,[rdx+0x18] C64
            0xC4, 0xE2, 0xE9, 0x99, 0xC1, // vfmadd132sd
            0x66, 0x0F, 0x7E, 0xC7, // movd edi,xmm0 ← 00000000
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC3, // movd ebx,xmm0 ← 39700000
            // --- NaN 传播：vvvv = qNaN → ebp = 0x7fc00001
            0xF3, 0x0F, 0x10, 0x02, // movss xmm0,[rdx] 1.0
            0xF3, 0x0F, 0x10, 0x4A, 0x04, // movss xmm1,[rdx+4] 1.0
            0xF3, 0x0F, 0x10, 0x52, 0x20, // movss xmm2,[rdx+0x20] qNaN
            0xC4, 0xE2, 0x69, 0x99, 0xC1, // vfmadd132ss → qNaN
            0x66, 0x0F, 0x7E, 0xC5, // movd ebp,xmm0 ← 7fc00001
            0xF4,
        ],
        SSE_FP_FMA_SCALAR,
        NO_REGS,
    ),
    case(
        "vex_fma3_packed",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rdx, data
            // --- 132 PS：A*B+C → [4, 4.5, 4, 11]，4 lane 全部物化
            0xF3, 0x0F, 0x6F, 0x02, // movdqu xmm0,[rdx]      A
            0xF3, 0x0F, 0x6F, 0x4A, 0x10, // movdqu xmm1,[rdx+0x10] B
            0xF3, 0x0F, 0x6F, 0x52, 0x20, // movdqu xmm2,[rdx+0x20] C
            0xC4, 0xE2, 0x69, 0x98, 0xC1, // vfmadd132ps
            0x66, 0x0F, 0x7E, 0xC0, // movd eax,xmm0 ← 40800000 (4.0)
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC1, // movd ecx,xmm0 ← 40900000 (4.5)
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC6, // movd esi,xmm0 ← 40800000 (4.0)
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC7, // movd edi,xmm0 ← 41300000 (11.0)
            // --- 213 PS：C*A+B → [4,3,4,14] lane0 → ebx = 40800000
            0xF3, 0x0F, 0x6F, 0x02, // reload A
            0xF3, 0x0F, 0x6F, 0x4A, 0x10, // reload B
            0xF3, 0x0F, 0x6F, 0x52, 0x20, // reload C
            0xC4, 0xE2, 0x69, 0xA9, 0xC1, // vfmadd213ps
            0x66, 0x0F, 0x7E, 0xC3, // movd ebx,xmm0 ← 40800000
            // --- 231 PS：C*B+A → [5,3,4,10] lane0 → ebp = 40a00000
            0xF3, 0x0F, 0x6F, 0x02, // reload A
            0xF3, 0x0F, 0x6F, 0x4A, 0x10, // reload B
            0xF3, 0x0F, 0x6F, 0x52, 0x20, // reload C
            0xC4, 0xE2, 0x69, 0xB9, 0xC1, // vfmadd231ps
            0x66, 0x0F, 0x7E, 0xC5, // movd ebp,xmm0 ← 40a00000
            0xF4,
        ],
        SSE_FP_FMA_PACKED,
        NO_REGS,
    ),
    // 0.58.0 / WP3.7：VEX FMA3 addsub（VFMADDSUB / VFMSUBADD，128 位 XMM）
    // 同样 Unicorn 不支持（其白名单跳过）；结果由 FVECT4 5202 行 + 真机探针保证。
    case(
        "vex_fma3_addsub",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rdx, data
            // --- 132 PS VFMADDSUB：A*B ± C，偶减奇加 → [90,420,870,1640]
            0xF3, 0x0F, 0x6F, 0x02, // movdqu xmm0,[rdx]      ← A（dst）
            0xF3, 0x0F, 0x6F, 0x4A, 0x10, // movdqu xmm1,[rdx+0x10] ← B（rm）
            0xF3, 0x0F, 0x6F, 0x52, 0x20, // movdqu xmm2,[rdx+0x20] ← C（vvvv）
            0xC4, 0xE2, 0x69, 0x96, 0xC1, // vfmaddsub132ps xmm0,xmm2,xmm1
            0x66, 0x0F, 0x7E, 0xC0, // movd eax,xmm0 ← 42b40000 (90.0)
            0x66, 0x0F, 0x73, 0xD8, 0x04, // psrldq xmm0,4
            0x66, 0x0F, 0x7E, 0xC1, // movd ecx,xmm0 ← 43d20000 (420.0)
            0x66, 0x0F, 0x73, 0xD8, 0x04, 0x66, 0x0F, 0x7E,
            0xC6, // movd esi,xmm0 ← 44598000 (870.0)
            0x66, 0x0F, 0x73, 0xD8, 0x04, 0x66, 0x0F, 0x7E,
            0xC7, // movd edi,xmm0 ← 44cd0000 (1640.0)
            // --- 132 PS VFMSUBADD：偶加奇减 → [110,380,930,1560]
            0xF3, 0x0F, 0x6F, 0x02, 0xF3, 0x0F, 0x6F, 0x4A, 0x10, 0xF3, 0x0F, 0x6F, 0x52, 0x20,
            0xC4, 0xE2, 0x69, 0x97, 0xC1, // vfmsubadd132ps
            0x66, 0x0F, 0x7E, 0xC3, // movd ebx,xmm0 ← 42dc0000 (110.0)
            0x66, 0x0F, 0x73, 0xD8, 0x04, 0x66, 0x0F, 0x7E,
            0xC5, // movd ebp,xmm0 ← 43be0000 (380.0)
            // --- 213 PS VFMADDSUB：C*A ± B → [-90,240,-210,560]，lane0 → r8d
            0xF3, 0x0F, 0x6F, 0x02, 0xF3, 0x0F, 0x6F, 0x4A, 0x10, 0xF3, 0x0F, 0x6F, 0x52, 0x20,
            0xC4, 0xE2, 0x69, 0xA6, 0xC1, // vfmaddsub213ps
            0x66, 0x41, 0x0F, 0x7E, 0xC0, // movd r8d,xmm0 ← c2b40000 (-90.0)
            // --- 231 PS VFMADDSUB：C*B ± A → [999,4002,8997,16004]，lane0 → r9d
            0xF3, 0x0F, 0x6F, 0x02, 0xF3, 0x0F, 0x6F, 0x4A, 0x10, 0xF3, 0x0F, 0x6F, 0x52, 0x20,
            0xC4, 0xE2, 0x69, 0xB6, 0xC1, // vfmaddsub231ps
            0x66, 0x41, 0x0F, 0x7E, 0xC1, // movd r9d,xmm0（ModRM C1：rm=1, B=1 → r9）
            // --- 231 PS VFMSUBADD：lane0 1001.0 → r10d
            0xF3, 0x0F, 0x6F, 0x02, 0xF3, 0x0F, 0x6F, 0x4A, 0x10, 0xF3, 0x0F, 0x6F, 0x52, 0x20,
            0xC4, 0xE2, 0x69, 0xB7, 0xC1, // vfmsubadd231ps
            0x66, 0x41, 0x0F, 0x7E, 0xC2, // movd r10d,xmm0（ModRM C2：rm=2, B=1 → r10）
            0x44, 0x89, 0xC2, // mov edx,r8d ← 213 lane0 -90.0 落进语义档比较的 RDX
            0xF4,
        ],
        SSE_FP_FMA_ADDSUB,
        NO_REGS,
    ),
    // 0.59.0 / WP3.7：x87 FPU 最小子集（80 位栈 + 控制字 + 四则 + 转换 + 状态字）。
    // Unicorn 2.1.4 控制字 PC/RC 不生效且 PFBT v1 无 x87 状态字段 → 白名单跳过；
    // 结果由 FVECT5 5331 行 + 真机探针 + float_vectors_x87 测试锚定（ADR 0059）。
    case(
        "x87_fpu_subset",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rdx, data
            // --- Part1：FINIT/FLDCW(0x0A7F: PC=53, RC=+inf)/FLD m80/FDIV/FNSTSW AX/FSTP m80
            0xDB, 0xE3, // finit
            0xD9, 0x6A, 0x30, // fldcw [rdx+0x30]
            0xDB, 0x6A, 0x10, // fld m80 [rdx+0x10] ← 3.0
            0xDB, 0x2A, // fld m80 [rdx] ← 2.0
            0xD8, 0xF1, // fdiv st(0),st(1) → 2/3 @PC53+inf = 3FFEAAAAAAAAAAAAB000
            0xDF, 0xE0, // fnstsw ax → 0x3220（TOP=6; PE|C1）
            0x89, 0xC1, // mov ecx,eax ← 语义档观察状态字
            0xDB, 0x7A, 0x20, // fstp m80 [rdx+0x20]
            0x48, 0x8B, 0x7A, 0x20, // mov rdi,[rdx+0x20] ← aaaaaaaaaaaab000
            0x0F, 0xB7, 0x72, 0x28, // movzx esi,word [rdx+0x28] ← 3ffe
            // --- Part2：FADD m32 + FXCH + DC 方向 + FSTP ST(0) + FSTP m80
            0xDB, 0xE3, // finit
            0xDB, 0x6A, 0x10, // fld m80 3.0
            0xD8, 0x42, 0x48, // fadd m32 [rdx+0x48] (1.5) → 4.5
            0xDB, 0x2A, // fld m80 2.0 → ST0=2, ST1=4.5
            0xD9, 0xC9, // fxch st(1) → ST0=4.5, ST1=2
            0xDC, 0xF1, // fdivr st(1),st → ST1=4.5/2=2.25
            0xDD, 0xD8, // fstp st(0) 丢弃 4.5 → ST0=2.25
            0xDB, 0x7A, 0x50, // fstp m80 [rdx+0x50] → 400090000000000000
            0x48, 0x8B, 0x42, 0x50, // mov rax,[rdx+0x50] ← 9000000000000000
            0x0F, 0xB7, 0x5A, 0x58, // movzx ebx,word [rdx+0x58] ← 4000
            0xF4,
        ],
        X87_FPU_DATA,
        NO_REGS,
    ),
    // 0.60.0 / WP3.7：x87 比较/条件码 + FILD/FIST/FISTTP/FCMOV 子集。
    // Unicorn 2.1.4 控制字不生效且 PFBT v1 无 x87 状态字段 → 白名单跳过；
    // 结果由 FVECT6 6483 行 + 真机探针 + float_vectors_x87_cmp 测试锚定（ADR 0060）。
    case(
        "x87_fpu_cmp",
        &[
            0x48, 0xBA, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rdx, data
            // --- Part A：FLDCW/FLD/FCOM m32/FNSTSW AX/ECX；FILD/FISTP m32/EAX
            0xDB, 0xE3, // finit
            0xD9, 0x6A, 0x40, // fldcw [rdx+0x40] = 0x037F
            0xDB, 0x2A, // fld m80 [rdx] ← 1.5
            0xD8, 0x52, 0x30, // fcom m32 [rdx+0x30] ← 2.5 → 1.5<2.5：C0 + TOP=7
            0xDF, 0xE0, // fnstsw ax
            0x89, 0xC1, // mov ecx,eax → 0x3900
            0xDD, 0xD8, // fstp st(0)
            // --- Part B：FCOMI/FUCOMI/LAHF；FCMOVNB（CF=0 取 ST1）/FSTP m80
            0xDB, 0xE3, // finit
            0xDB, 0x2A, // fld 1.5
            0xDB, 0x6A, 0x10, // fld m80 2.5 → ST0=2.5,ST1=1.5
            0xDB, 0xF1, // fcomi st,st(1) → 大于（CF=0,PF=0,ZF=0）
            0x9F, // lahf → AH=0x02
            0x0F, 0xB6, 0xF4, // movzx esi,ah → 0x02
            0xDB, 0xE9, // fucomi st,st(1) → 大于
            0xDB, 0xC1, // fcmovnb st,st(1) ← CF=0 取 ST1=1.5
            0xDB, 0x7A, 0x60, // fstp m80 [rdx+0x60] ← 1.5
            0x4C, 0x8B, 0x52, 0x60, // mov r10,[rdx+0x60] ← C000000000000000
            0x44, 0x0F, 0xB7, 0x5A, 0x68, // movzx r11d,word [rdx+0x68] ← 3FFF
            // --- Part C：FXAM/FTST → EDI/EBX；FISTTP m32 → R8
            0xDB, 0xE3, // finit
            0xDB, 0x2A, // fld 1.5
            0xD9, 0xE5, // fxam → 正规（正）：C2 + TOP=7 → 0x3C00
            0xDD, 0x7A,
            0x58, // fnstsw [rdx+0x58]（不碰 EAX，避免覆盖 Part A 的 FISTP 结果）
            0x8B, 0x7A, 0x58, // mov edi,[rdx+0x58]
            0xD9, 0xE4, // ftst → 1.5>0：全 0 + TOP=7 → 0x3800
            0xDD, 0x7A, 0x58, // fnstsw [rdx+0x58]
            0x8B, 0x5A, 0x58, // mov ebx,[rdx+0x58]
            0xDB, 0x4A, 0x54, // fisttp m32 [rdx+0x54] ← 1.5→1
            0x44, 0x8B, 0x42, 0x54, // mov r8d,[rdx+0x54] → 1
            // --- Part D：FCOMPP（弹两次）→ R9
            0xDB, 0xE3, // finit
            0xDB, 0x2A, // fld 1.5
            0xDB, 0x6A, 0x20, // fld m80 1.0 → ST0=1.0,ST1=1.5
            0xDE, 0xD9, // fcompp → 1.0<1.5：C0；弹两次 TOP=0
            0xDD, 0x7A, 0x58, // fnstsw [rdx+0x58]
            0x44, 0x8B, 0x4A, 0x58, // mov r9d,[rdx+0x58] → 0x0100
            // --- Part E：FILD/FISTP 往返放在最后（Part B 的 LAHF 会写 AH，不能提前写 EAX）
            0xDB, 0x42, 0x34, // fild m32 [rdx+0x34] ← -12345
            0xDB, 0x5A, 0x50, // fistp m32 [rdx+0x50]
            0x8B, 0x42, 0x50, // mov eax,[rdx+0x50] → 0xFFFFCFC7
            0xF4,
        ],
        X87_CMP_DATA,
        NO_REGS,
    ),
];

pub fn cases() -> &'static [ProgramCase] {
    CASES
}

/// 语义档下**故意非确定**的输出寄存器。
///
/// RDTSC 返回时间戳、CPUID 返回宿主 CPU 特性：真 CPU 与子集解释器必然给出不同
/// 数值，逐位比较没有语义意义。严格档仍逐位比较，语义档按本表跳过。
/// 只影响 `rdtsc_cpuid` 这个专门探测真 CPU 的 case；其它 case 一律空集。
pub fn semantic_volatile_regs(case_name: &str) -> &'static [usize] {
    match case_name {
        "rdtsc_cpuid" => &[0, 1, 2, 3], // RAX / RCX / RDX / RBX ← RDTSC、CPUID 结果
        _ => &[],
    }
}

/// 语义档下**故意忽略内存页摘要**的 case。
///
/// `PUSHF` 把 RFLAGS 镜像写入栈：真 CPU 会写入恒 1 位、IF 等本解释器未建模的位，
/// 逐字节摘要必然不同，但这些位不构成客户机可见语义。语义档按 case 跳过页摘要比对；
/// 严格档仍逐位比较并归档为已知噪声。其余 case 一律做完整内存比对。
pub fn semantic_ignores_memory(case_name: &str) -> bool {
    matches!(case_name, "pushf_popf_lahf")
}

/// 把 case 定义导出给独立进程里的外部后端，避免桥接侧重复硬编码字节。
/// 输出是紧凑单行 JSON，字段稳定；外部后端只需读它，不需要依赖本 crate。
pub fn emit_cases_json() -> String {
    let mut s = String::from("[");
    for (i, c) in CASES.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let _ = write!(s, "{{\"name\":\"{}\",\"code\":\"", json_escape(c.name));
        for b in c.code {
            let _ = write!(s, "{b:02x}");
        }
        s.push_str("\",\"data\":\"");
        for b in c.data {
            let _ = write!(s, "{b:02x}");
        }
        let _ = write!(
            s,
            "\",\"code_addr\":\"{:#x}\",\"data_addr\":\"{:#x}\",\"stack_addr\":\"{:#x}\",\"stack_size\":\"{:#x}\",\"init_regs\":[",
            c.code_addr, c.data_addr, c.stack_addr, c.stack_size
        );
        for (j, &(idx, v)) in c.init_regs.iter().enumerate() {
            if j > 0 {
                s.push(',');
            }
            let _ = write!(s, "[\"{idx}\",\"{v:#x}\"]");
        }
        s.push_str("]}");
    }
    s.push(']');
    s
}

/// 稳定 64 位摘要。只用于差分，不参与任何安全判定。
fn fnv1a(data: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in data {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageState {
    pub base: u64,
    pub prot: Prot,
    pub tag: String,
    pub written: bool,
    pub executed: bool,
    pub wx_reported: bool,
    pub data_hash: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryState {
    pub pages: Vec<PageState>,
    pub heap_used: u64,
    pub mapped_bytes: u64,
    pub wx: Vec<WriteThenExec>,
    pub smc: Vec<u64>,
}

/// 后端在某一条指令边界上的**客户机可见状态**。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendState {
    pub regs: [u64; 16],
    /// 0.32.0 / WP3.7：16 个 128 位 XMM 寄存器，逐位纳入客户机可见状态。
    pub xmm: [u128; 16],
    /// 0.61.0 / WP3.7：AVX YMM0..15 的高 128 位（只由 VZEROUPPER 清零，VEX 128 指令不动它）。
    /// 逐位纳入客户机可见状态（`xmm[i]` 是 YMM[i] 的低 128 位）。
    pub ymm_hi: [u128; 16],
    /// 0.61.0 / WP3.7：解释器内部「当前 VEX 指令的 vvvv」影子字段（VEX 子集的第三操作数）。
    /// 真 CPU 没有对应架构状态，语义档不比；严格档仍逐位比较，用来抓取影子状态泄露。
    pub vex_vvvv: u8,
    pub rip: u64,
    pub flags: u64,
    pub halted: bool,
    pub rdtsc: u64,
    pub cpuid: [u32; 4],
    pub mem: MemoryState,
}

/// 抓取当前客户机可见状态，供后端见证/差分复用。
pub fn capture_backend_state(cpu: &Cpu, mem: &GuestMemory) -> BackendState {
    let pages = mem
        .pages()
        .iter()
        .map(|(&base, p)| PageState {
            base,
            prot: p.prot,
            tag: p.tag.into(),
            written: p.written,
            executed: p.executed,
            wx_reported: p.wx_reported,
            data_hash: fnv1a(&p.data[..]),
        })
        .collect();
    BackendState {
        regs: cpu.regs,
        xmm: cpu.xmm,
        ymm_hi: cpu.ymm_hi,
        vex_vvvv: cpu.vex_vvvv,
        rip: cpu.rip,
        flags: cpu.flags,
        halted: cpu.halted,
        rdtsc: cpu.rdtsc,
        cpuid: [cpu.cpuid_eax, cpu.cpuid_ebx, cpu.cpuid_ecx, cpu.cpuid_edx],
        mem: MemoryState {
            pages,
            heap_used: mem.heap_used(),
            mapped_bytes: mem.mapped_bytes(),
            wx: mem.wx_hits().to_vec(),
            smc: mem.smc_hits().to_vec(),
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndReason {
    Halt,
    ApiCall { api_id: u32 },
    Syscall { number: u64 },
    Fault(String),
    StepLimit,
    BudgetExhausted,
}

impl EndReason {
    fn label(&self) -> String {
        match self {
            Self::Halt => "halt".into(),
            Self::ApiCall { api_id } => format!("api_call:{api_id}"),
            Self::Syscall { number } => format!("syscall:{number}"),
            Self::Fault(s) => format!("fault:{s}"),
            Self::StepLimit => "step_limit".into(),
            Self::BudgetExhausted => "budget_exhausted".into(),
        }
    }
}

/// 把一次 `Step` 映射为对应的结束原因，供单步见证比较复用。
pub fn end_reason_from_step(step: &Step) -> Option<EndReason> {
    match step {
        Step::Ok => None,
        Step::Halt => Some(EndReason::Halt),
        Step::ApiCall { api_id, .. } => Some(EndReason::ApiCall { api_id: *api_id }),
        Step::Syscall { number } => Some(EndReason::Syscall { number: *number }),
        Step::Fault(s) => Some(EndReason::Fault(s.clone())),
    }
}

#[derive(Debug, Clone)]
pub struct StepRecord {
    pub index: u64,
    pub before: BackendState,
    pub step: Step,
    pub after: BackendState,
}

#[derive(Debug, Clone)]
pub struct BackendTrace {
    pub backend: &'static str,
    pub case: &'static str,
    pub records: Vec<StepRecord>,
    pub end: EndReason,
}

/// 为一个确定性 case 构造初始 `Cpu` / `GuestMemory`，供见证后端复用。
pub fn setup_case(c: &ProgramCase) -> (Cpu, GuestMemory) {
    let mut mem = GuestMemory::new(0x0040_0000, 0x10_0000);
    mem.map(c.code_addr, 0x1000, Prot::RX, "code")
        .expect("diff case code map");
    mem.map(c.data_addr, 0x1000, Prot::RW, "data")
        .expect("diff case data map");
    mem.map(c.stack_addr, c.stack_size, Prot::RW, "stack")
        .expect("diff case stack map");
    // write_init 不设 written，避免差分基准被假 write-then-exec 污染。
    mem.write_init(c.code_addr, c.code)
        .expect("diff case code init");
    if !c.data.is_empty() {
        mem.write_init(c.data_addr, c.data)
            .expect("diff case data init");
    }
    // ABI 桩 `CC <id>` 按约定会先 pop 返回地址；栈必须预置一个合法 ret，
    // 否则差分基准会因为取指/弹栈失败而提前 Fault，掩盖真正的后端差异。
    let ret_slot = c.stack_addr + c.stack_size - 8;
    let ret_addr = c.code_addr + c.code.len().saturating_sub(1) as u64;
    mem.write_init(ret_slot, &ret_addr.to_le_bytes())
        .expect("diff case stack ret");
    let mut cpu = Cpu::new();
    cpu.rip = c.code_addr;
    cpu.regs[RSP] = ret_slot;
    for &(i, v) in c.init_regs {
        cpu.regs[i] = v;
    }
    (cpu, mem)
}

/// 在给定后端上跑完一个 case，记录每一步前后的可比较状态。
pub fn run_case<B: CpuBackend>(backend: &mut B, c: &ProgramCase, max_steps: u64) -> BackendTrace {
    let (mut cpu, mut mem) = setup_case(c);
    let mut meter = BudgetMeter::new(Budget {
        fuel: max_steps.saturating_add(2).max(64),
        wall_ms: u64::MAX,
        mem_bytes: 64 * 1024 * 1024,
    });
    let mut records = Vec::new();
    let mut end = EndReason::StepLimit;
    let mut n = 0u64;
    while n < max_steps {
        let before = capture_backend_state(&cpu, &mem);
        let step = backend.step(&mut cpu, &mut mem);
        n += 1;
        let after = capture_backend_state(&cpu, &mem);
        let stop = match &step {
            Step::Ok => None,
            Step::Halt => Some(EndReason::Halt),
            Step::ApiCall { api_id, .. } => Some(EndReason::ApiCall { api_id: *api_id }),
            Step::Syscall { number } => Some(EndReason::Syscall { number: *number }),
            Step::Fault(s) => Some(EndReason::Fault(s.clone())),
        };
        records.push(StepRecord {
            index: n,
            before,
            step,
            after,
        });
        if let Some(reason) = stop {
            end = reason;
            break;
        }
        if !meter.tick(1) {
            end = EndReason::BudgetExhausted;
            break;
        }
    }
    BackendTrace {
        backend: backend.name(),
        case: c.name,
        records,
        end,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultMode {
    Reg { index: usize, delta: u64 },
    Mem { addr: u64, value: u8 },
}

/// 故意制造一处客户机状态偏差的包装后端，用于证明差分门禁不是恒真。
#[derive(Debug, Clone)]
pub struct FaultInjector<B> {
    inner: B,
    at_step: u64,
    mode: FaultMode,
    count: u64,
}

impl<B> FaultInjector<B> {
    pub fn new(inner: B, at_step: u64, mode: FaultMode) -> Self {
        Self {
            inner,
            at_step,
            mode,
            count: 0,
        }
    }
}

impl<B: CpuBackend> CpuBackend for FaultInjector<B> {
    fn name(&self) -> &'static str {
        "fault-injected-x86_64"
    }
    fn step(&mut self, cpu: &mut Cpu, mem: &mut GuestMemory) -> Step {
        let s = self.inner.step(cpu, mem);
        self.count += 1;
        if self.count == self.at_step {
            match self.mode {
                FaultMode::Reg { index, delta } => {
                    if index < cpu.regs.len() {
                        cpu.regs[index] = cpu.regs[index].wrapping_add(delta);
                    }
                }
                FaultMode::Mem { addr, value } => {
                    let _ = mem.write_u8(addr, value);
                }
            }
        }
        s
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffKind {
    Step,
    Registers,
    /// 0.32.0：XMM 逐位差异（SSE2 客户机可见状态）。
    Xmm,
    Rip,
    Flags,
    Halted,
    Rdtsc,
    Cpuid,
    Memory,
    EndReason,
}

impl DiffKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Step => "step",
            Self::Registers => "registers",
            Self::Xmm => "xmm",
            Self::Rip => "rip",
            Self::Flags => "flags",
            Self::Halted => "halted",
            Self::Rdtsc => "rdtsc",
            Self::Cpuid => "cpuid",
            Self::Memory => "memory",
            Self::EndReason => "end_reason",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diff {
    pub step: u64,
    pub kind: DiffKind,
    pub field: String,
    pub left: String,
    pub right: String,
}

#[derive(Debug, Clone)]
pub struct DiffReport {
    pub case: &'static str,
    pub left: &'static str,
    pub right: &'static str,
    pub steps: usize,
    pub diffs: Vec<Diff>,
}

impl DiffReport {
    pub fn equal(&self) -> bool {
        self.diffs.is_empty()
    }

    pub fn to_json(&self) -> String {
        let mut s = String::new();
        s.push_str("{\"schema_version\":1,\"case\":\"");
        s.push_str(&json_escape(self.case));
        s.push_str("\",\"left\":\"");
        s.push_str(&json_escape(self.left));
        s.push_str("\",\"right\":\"");
        s.push_str(&json_escape(self.right));
        let _ = write!(
            s,
            "\",\"steps\":{},\"diffs\":{},\"equal\":{},\"items\":[",
            self.steps,
            self.diffs.len(),
            self.equal()
        );
        for (i, d) in self.diffs.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            let _ = write!(
                s,
                "{{\"step\":{},\"kind\":\"{}\",\"field\":\"",
                d.step,
                d.kind.as_str()
            );
            s.push_str(&json_escape(&d.field));
            s.push_str("\",\"left\":\"");
            s.push_str(&json_escape(&d.left));
            s.push_str("\",\"right\":\"");
            s.push_str(&json_escape(&d.right));
            s.push_str("\"}");
        }
        s.push_str("]}");
        s
    }
}

#[derive(Debug, Clone)]
pub struct DiffSuite {
    pub backend_left: &'static str,
    pub backend_right: &'static str,
    pub max_steps: u64,
    pub reports: Vec<DiffReport>,
}

impl DiffSuite {
    pub fn all_equal(&self) -> bool {
        self.reports.iter().all(DiffReport::equal)
    }
    pub fn total_diffs(&self) -> usize {
        self.reports.iter().map(|r| r.diffs.len()).sum()
    }
    pub fn total_steps(&self) -> usize {
        self.reports.iter().map(|r| r.steps).sum()
    }
    pub fn to_json(&self, verbose: bool) -> String {
        let mut s = String::new();
        s.push_str("{\"schema_version\":1,\"backend_left\":\"");
        s.push_str(&json_escape(self.backend_left));
        s.push_str("\",\"backend_right\":\"");
        s.push_str(&json_escape(self.backend_right));
        let _ = write!(
            s,
            "\",\"max_steps\":{},\"cases\":{},\"steps\":{},\"diffs\":{},\"equal\":{},\"reports\":[",
            self.max_steps,
            self.reports.len(),
            self.total_steps(),
            self.total_diffs(),
            self.all_equal()
        );
        for (i, r) in self.reports.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            if verbose {
                s.push_str(&r.to_json());
            } else {
                let _ = write!(
                    s,
                    "{{\"case\":\"{}\",\"steps\":{},\"diffs\":{},\"equal\":{}}}",
                    json_escape(r.case),
                    r.steps,
                    r.diffs.len(),
                    r.equal()
                );
            }
        }
        s.push_str("]}");
        s
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn push_diff(out: &mut Vec<Diff>, step: u64, kind: DiffKind, field: String, l: String, r: String) {
    out.push(Diff {
        step,
        kind,
        field,
        left: l,
        right: r,
    });
}

fn diff_state(step: u64, a: &BackendState, b: &BackendState, out: &mut Vec<Diff>) {
    for i in 0..16 {
        if a.regs[i] != b.regs[i] {
            push_diff(
                out,
                step,
                DiffKind::Registers,
                format!("regs[{i}]"),
                format!("{:#018x}", a.regs[i]),
                format!("{:#018x}", b.regs[i]),
            );
        }
    }
    // 0.32.0 / WP3.7：XMM 逐位比较，SSE2 结果不再逃出差分视野。
    for i in 0..16 {
        if a.xmm[i] != b.xmm[i] {
            push_diff(
                out,
                step,
                DiffKind::Xmm,
                format!("xmm[{i}]"),
                format!("{:#034x}", a.xmm[i]),
                format!("{:#034x}", b.xmm[i]),
            );
        }
    }
    // 0.61.0 / WP3.7：YMM 高 128 位逐位比较（AVX 客户机可见状态，VZEROUPPER 清零）。
    for i in 0..16 {
        if a.ymm_hi[i] != b.ymm_hi[i] {
            push_diff(
                out,
                step,
                DiffKind::Xmm,
                format!("ymm_hi[{i}]"),
                format!("{:#034x}", a.ymm_hi[i]),
                format!("{:#034x}", b.ymm_hi[i]),
            );
        }
    }
    // 0.61.0：vex_vvvv 是解释器的 VEX 解析影子字段（真 CPU/PFBT 无对应架构状态）——
    // 严格档比较（抓影子状态泄露），语义档不比（见 diff_state_semantic）。
    if a.vex_vvvv != b.vex_vvvv {
        push_diff(
            out,
            step,
            DiffKind::Flags,
            "vex_vvvv".into(),
            a.vex_vvvv.to_string(),
            b.vex_vvvv.to_string(),
        );
    }
    if a.rip != b.rip {
        push_diff(
            out,
            step,
            DiffKind::Rip,
            "rip".into(),
            format!("{:#018x}", a.rip),
            format!("{:#018x}", b.rip),
        );
    }
    if a.flags != b.flags {
        push_diff(
            out,
            step,
            DiffKind::Flags,
            "flags".into(),
            format!("{:#018x}", a.flags),
            format!("{:#018x}", b.flags),
        );
    }
    if a.halted != b.halted {
        push_diff(
            out,
            step,
            DiffKind::Halted,
            "halted".into(),
            a.halted.to_string(),
            b.halted.to_string(),
        );
    }
    if a.rdtsc != b.rdtsc {
        push_diff(
            out,
            step,
            DiffKind::Rdtsc,
            "rdtsc".into(),
            a.rdtsc.to_string(),
            b.rdtsc.to_string(),
        );
    }
    if a.cpuid != b.cpuid {
        push_diff(
            out,
            step,
            DiffKind::Cpuid,
            "cpuid".into(),
            format!("{:?}", a.cpuid),
            format!("{:?}", b.cpuid),
        );
    }
    let ma = &a.mem;
    let mb = &b.mem;
    // 页身份（base/prot/tag/内容摘要）与客户机语义相关；written/executed/wx_reported
    // 是本解释器研究信号，真 CPU 无对应概念。拆成两条差异，让人工结论能精确归档。
    let identity_a: Vec<_> = ma
        .pages
        .iter()
        .map(|p| (p.base, p.prot, p.tag.as_str(), p.data_hash))
        .collect();
    let identity_b: Vec<_> = mb
        .pages
        .iter()
        .map(|p| (p.base, p.prot, p.tag.as_str(), p.data_hash))
        .collect();
    if identity_a != identity_b {
        push_diff(
            out,
            step,
            DiffKind::Memory,
            "pages".into(),
            format!("{} pages {:?}", identity_a.len(), identity_a),
            format!("{} pages {:?}", identity_b.len(), identity_b),
        );
    }
    let flags_a: Vec<_> = ma
        .pages
        .iter()
        .map(|p| (p.base, p.written, p.executed, p.wx_reported))
        .collect();
    let flags_b: Vec<_> = mb
        .pages
        .iter()
        .map(|p| (p.base, p.written, p.executed, p.wx_reported))
        .collect();
    if flags_a != flags_b {
        push_diff(
            out,
            step,
            DiffKind::Memory,
            "page_research_flags".into(),
            format!("{flags_a:?}"),
            format!("{flags_b:?}"),
        );
    }
    if ma.heap_used != mb.heap_used {
        push_diff(
            out,
            step,
            DiffKind::Memory,
            "heap_used".into(),
            ma.heap_used.to_string(),
            mb.heap_used.to_string(),
        );
    }
    if ma.mapped_bytes != mb.mapped_bytes {
        push_diff(
            out,
            step,
            DiffKind::Memory,
            "mapped_bytes".into(),
            ma.mapped_bytes.to_string(),
            mb.mapped_bytes.to_string(),
        );
    }
    if ma.wx != mb.wx {
        push_diff(
            out,
            step,
            DiffKind::Memory,
            "write_then_exec".into(),
            format!("{:?}", ma.wx),
            format!("{:?}", mb.wx),
        );
    }
    if ma.smc != mb.smc {
        push_diff(
            out,
            step,
            DiffKind::Memory,
            "self_modifying".into(),
            format!("{:?}", ma.smc),
            format!("{:?}", mb.smc),
        );
    }
}

/// 严格档：逐字段对照（默认，保持 0.14.0 语义不变）。
pub fn compare_traces(a: &BackendTrace, b: &BackendTrace) -> DiffReport {
    compare_traces_with(a, b, ComparisonProfile::Strict)
}

/// 对照档位。严格档用于同实现/回归；语义档用于与外部真后端对照，
/// 忽略真 CPU 必然不同但与客户机语义无关的字段（flags 未用位、RDTSC、CPUID、
/// 未使用的 R8–R15、写后执行留痕等）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComparisonProfile {
    Strict,
    Semantic,
}

fn step_semantic(s: &Step) -> String {
    match s {
        Step::Ok => "ok".into(),
        Step::Halt => "halt".into(),
        Step::ApiCall { api_id, .. } => format!("api:{api_id}"),
        Step::Syscall { number } => format!("syscall:{number}"),
        Step::Fault(_) => "fault".into(),
    }
}

/// 语义档里的 END 标签。故障只比故障码（如 `UD2`），忽略解释器附加的中文说明：
/// 那是诊断文本，不是客户机可见状态；真后端只能给出裸故障码。
fn end_semantic(e: &EndReason) -> String {
    match e {
        EndReason::Fault(s) => {
            let code = s.split(['：', ':']).next().unwrap_or(s);
            format!("fault:{code}")
        }
        other => other.label(),
    }
}

fn diff_state_semantic(
    case: &str,
    step: u64,
    a: &BackendState,
    b: &BackendState,
    out: &mut Vec<Diff>,
) {
    // 前 8 个通用寄存器是 ABI 约定里的参数/返回寄存器，属于客户机可见语义。
    // 但 RDTSC/CPUID 的输出寄存器数值来自宿主，语义档按 case 声明跳过。
    let volatile = semantic_volatile_regs(case);
    for i in 0..8 {
        if volatile.contains(&i) {
            continue;
        }
        if a.regs[i] != b.regs[i] {
            push_diff(
                out,
                step,
                DiffKind::Registers,
                format!("regs[{i}]"),
                format!("{:#018x}", a.regs[i]),
                format!("{:#018x}", b.regs[i]),
            );
        }
    }
    // 0.32.0 / WP3.7：XMM 是客户机可见的 SIMD 语义，语义档同样逐位比较。
    // SSE2 计算不存在 RDTSC/CPUID 那种宿主相关输出，故无 volatile 例外。
    for i in 0..16 {
        if a.xmm[i] != b.xmm[i] {
            push_diff(
                out,
                step,
                DiffKind::Xmm,
                format!("xmm[{i}]"),
                format!("{:#034x}", a.xmm[i]),
                format!("{:#034x}", b.xmm[i]),
            );
        }
    }
    for i in 0..16 {
        if a.ymm_hi[i] != b.ymm_hi[i] {
            push_diff(
                out,
                step,
                DiffKind::Xmm,
                format!("ymm_hi[{i}]"),
                format!("{:#034x}", a.ymm_hi[i]),
                format!("{:#034x}", b.ymm_hi[i]),
            );
        }
    }
    if a.rip != b.rip {
        push_diff(
            out,
            step,
            DiffKind::Rip,
            "rip".into(),
            format!("{:#018x}", a.rip),
            format!("{:#018x}", b.rip),
        );
    }
    // 只比页身份、保护位、tag 与内容摘要；written/executed/wx_reported 是本
    // 解释器的研究信号，真 CPU 没有对应概念。PUSHF 写入的 RFLAGS 镜像含未建模位，
    // 语义档按 case 跳过（严格档仍逐位比较并归档）。
    if !semantic_ignores_memory(case) {
        let pa: Vec<_> = a
            .mem
            .pages
            .iter()
            .map(|p| (p.base, p.prot, p.tag.as_str(), p.data_hash))
            .collect();
        let pb: Vec<_> = b
            .mem
            .pages
            .iter()
            .map(|p| (p.base, p.prot, p.tag.as_str(), p.data_hash))
            .collect();
        if pa != pb {
            push_diff(
                out,
                step,
                DiffKind::Memory,
                "semantic_pages".into(),
                format!("{pa:?}"),
                format!("{pb:?}"),
            );
        }
    }
}

/// 按档位对同一 case 的两条轨迹对照。
pub fn compare_traces_with(
    a: &BackendTrace,
    b: &BackendTrace,
    profile: ComparisonProfile,
) -> DiffReport {
    let mut diffs = Vec::new();
    if a.case != b.case {
        push_diff(
            &mut diffs,
            0,
            DiffKind::Step,
            "case".into(),
            a.case.into(),
            b.case.into(),
        );
    }
    if a.records.len() != b.records.len() {
        push_diff(
            &mut diffs,
            0,
            DiffKind::Step,
            "record_count".into(),
            a.records.len().to_string(),
            b.records.len().to_string(),
        );
    }
    if let (Some(first), Some(other)) = (a.records.first(), b.records.first()) {
        match profile {
            ComparisonProfile::Strict => diff_state(0, &first.before, &other.before, &mut diffs),
            ComparisonProfile::Semantic => {
                diff_state_semantic(a.case, 0, &first.before, &other.before, &mut diffs)
            }
        }
    }
    for i in 0..a.records.len().min(b.records.len()) {
        let x = &a.records[i];
        let y = &b.records[i];
        let step_differs = match profile {
            ComparisonProfile::Strict => x.step != y.step,
            ComparisonProfile::Semantic => step_semantic(&x.step) != step_semantic(&y.step),
        };
        if step_differs {
            push_diff(
                &mut diffs,
                x.index,
                DiffKind::Step,
                "step".into(),
                format!("{:?}", x.step),
                format!("{:?}", y.step),
            );
        }
        match profile {
            ComparisonProfile::Strict => diff_state(x.index, &x.after, &y.after, &mut diffs),
            ComparisonProfile::Semantic => {
                diff_state_semantic(a.case, x.index, &x.after, &y.after, &mut diffs)
            }
        }
    }
    let end_differs = match profile {
        ComparisonProfile::Strict => a.end != b.end,
        ComparisonProfile::Semantic => end_semantic(&a.end) != end_semantic(&b.end),
    };
    if end_differs {
        push_diff(
            &mut diffs,
            a.records.len() as u64,
            DiffKind::EndReason,
            "end".into(),
            match profile {
                ComparisonProfile::Strict => a.end.label(),
                ComparisonProfile::Semantic => end_semantic(&a.end),
            },
            match profile {
                ComparisonProfile::Strict => b.end.label(),
                ComparisonProfile::Semantic => end_semantic(&b.end),
            },
        );
    }
    DiffReport {
        case: a.case,
        left: a.backend,
        right: b.backend,
        steps: a.records.len(),
        diffs,
    }
}

/// 跑完整组 case 并对照两个后端。未来接真后端时，调用方只需换掉 `right`。
///
/// 每个 case 都从克隆出的干净后端开始，避免上一个 case 的内部计数（例如
/// `FaultInjector` 的步数）泄漏到下一个 case，确保故障注入在每个 case 都可复现。
pub fn run_pair<A: CpuBackend + Clone, B: CpuBackend + Clone>(
    left: &mut A,
    right: &mut B,
    max_steps: u64,
) -> DiffSuite {
    let backend_left = left.name();
    let backend_right = right.name();
    let reports = CASES
        .iter()
        .map(|c| {
            let mut l = left.clone();
            let mut r = right.clone();
            let a = run_case(&mut l, c, max_steps);
            let b = run_case(&mut r, c, max_steps);
            compare_traces(&a, &b)
        })
        .collect();
    DiffSuite {
        backend_left,
        backend_right,
        max_steps,
        reports,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Interpreted;
    use crate::x86::RAX;

    #[test]
    fn d1_identical_backends_are_equal_on_all_cases() {
        let suite = run_pair(
            &mut Interpreted::default(),
            &mut Interpreted::default(),
            256,
        );
        assert_eq!(suite.reports.len(), CASES.len());
        assert!(suite.total_steps() > 0);
        assert!(suite.all_equal(), "{:?}", suite.reports);
    }

    #[test]
    fn d2_register_fault_is_detected() {
        let mut right = FaultInjector::new(
            Interpreted::default(),
            2,
            FaultMode::Reg {
                index: RAX,
                delta: 1,
            },
        );
        let suite = run_pair(&mut Interpreted::default(), &mut right, 256);
        assert!(!suite.all_equal());
        assert!(suite.total_diffs() > 0);
        assert!(suite.reports.iter().any(|r| {
            r.diffs
                .iter()
                .any(|d| d.kind == DiffKind::Registers && d.field == "regs[0]")
        }));
    }

    #[test]
    fn d3_memory_fault_is_detected() {
        let mut right = FaultInjector::new(
            Interpreted::default(),
            1,
            FaultMode::Mem {
                addr: DATA_ADDR,
                value: 0x7f,
            },
        );
        let suite = run_pair(&mut Interpreted::default(), &mut right, 256);
        assert!(suite.reports.iter().any(|r| {
            r.diffs.iter().any(|d| {
                d.kind == DiffKind::Memory && (d.field == "pages" || d.field == "write_then_exec")
            })
        }));
    }

    #[test]
    fn d4_cases_terminate_with_expected_reasons() {
        let mut b = Interpreted::default();
        let mut by_name = |name: &str| -> EndReason {
            let c = CASES.iter().find(|c| c.name == name).unwrap();
            run_case(&mut b, c, 256).end
        };
        assert_eq!(by_name("nop_halt"), EndReason::Halt);
        assert_eq!(by_name("abi_call"), EndReason::ApiCall { api_id: 42 });
        assert_eq!(by_name("syscall_exit"), EndReason::Syscall { number: 60 });
        assert!(matches!(by_name("ud2_fault"), EndReason::Fault(_)));
    }

    // 0.28.0：0.27.0 新增 opcode 的差分 case 全部在册且能正常停机。
    // 这条防止「加了 opcode 却忘了接进差分 case」——与 0.27.0 的
    // 「合成语料只用已实现子集」盲区同类。
    #[test]
    fn d7_new_opcode_cases_are_registered_and_terminate() {
        let new_cases = [
            "leave_restores_rsp_rbp",
            "loop_thrice",
            "setcc_zf_materialize",
            "cmovcc_move",
            "xchg_reg",
            "movsxd_sign_extend",
            "bswap_rax",
            "imul_imm8",
            "mul_ebx",
            "div_ebx",
            "idiv_ebx_negative",
            "bsf_eax",
            "bsr_eax",
            "bts_mutates_eax",
            "test_al_imm8_setcc",
            "rep_movsb_single",
            "repe_cmpsb_single",
        ];
        assert_eq!(new_cases.len(), 17);
        let mut b = Interpreted::default();
        for name in new_cases {
            let c = CASES
                .iter()
                .find(|c| c.name == name)
                .unwrap_or_else(|| panic!("新 opcode case 未接入差分: {name}"));
            let t = run_case(&mut b, c, 256);
            assert!(!t.records.is_empty(), "{name} 未产生任何 step");
            assert_eq!(t.end, EndReason::Halt, "{name} 未正常停机: {:?}", t.end);
        }
    }

    // 0.28.0：证明新 case 真的进入语义档比较链路——篡改一条新 opcode case
    // 的结果寄存器，语义档必须报 NeedsReview（regs 差异），而不是恒绿。
    #[test]
    fn d8_semantic_profile_detects_tampered_new_opcode_result() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "bswap_rax").unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.regs[RAX] ^= 0x1;
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "篡改新 opcode 结果却在语义档恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Registers && d.field == "regs[0]"));
    }

    // 0.29.0：ALU 标志修复的差分 case 必须全部在册、非空 step、正常 Halt。
    #[test]
    fn d9_alu_flag_cases_are_registered_and_terminate() {
        let names = [
            "add_overflow_seto",
            "sub_overflow_seto",
            "sbb_carry_in_setb",
            "parity_even_setp",
            "parity_odd_setnp",
        ];
        let mut b = Interpreted::default();
        for name in names {
            let c = CASES
                .iter()
                .find(|c| c.name == name)
                .unwrap_or_else(|| panic!("ALU 标志 case 未接入差分: {name}"));
            let t = run_case(&mut b, c, 256);
            assert!(!t.records.is_empty(), "{name} 未产生任何 step");
            assert_eq!(t.end, EndReason::Halt, "{name} 未正常停机: {:?}", t.end);
        }
    }

    // 0.29.0：篡改 add_overflow_seto 的结果寄存器 RDX（seto 物化值），语义档必须报差异。
    #[test]
    fn d10_semantic_profile_detects_tampered_alu_flag_result() {
        let mut b = Interpreted::default();
        let c = CASES
            .iter()
            .find(|c| c.name == "add_overflow_seto")
            .unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.regs[RDX] ^= 0x1;
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "篡改 ALU 标志物化结果却恒绿");
        // seto dl 物化到 RDX（索引 2），篡改后语义档必须指认 regs[2]。
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Registers && d.field == "regs[2]"));
    }

    // 0.30.0：LAHF/SAHF/PUSHF 的差分 case 必须全部在册、非空 step、正常 Halt。
    #[test]
    fn d11_lahf_flag_cases_are_registered_and_terminate() {
        let names = [
            "af_carry_lahf",
            "af_borrow_lahf",
            "sahf_clears_aux",
            "pushf_popf_lahf",
        ];
        let mut b = Interpreted::default();
        for name in names {
            let c = CASES
                .iter()
                .find(|c| c.name == name)
                .unwrap_or_else(|| panic!("LAHF 标志 case 未接入差分: {name}"));
            let t = run_case(&mut b, c, 256);
            assert!(!t.records.is_empty(), "{name} 未产生任何 step");
            assert_eq!(t.end, EndReason::Halt, "{name} 未正常停机: {:?}", t.end);
        }
    }

    // 0.30.0：篡改 af_carry_lahf 的 RAX 物化值，语义档必须指认 regs[0]。
    #[test]
    fn d12_semantic_profile_detects_tampered_lahf_result() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "af_carry_lahf").unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.regs[RAX] ^= 0x10; // 翻转 AH 的 AF 位
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "篡改 LAHF 物化结果却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| { d.kind == DiffKind::Registers && d.field == "regs[0]" }));
    }

    // 0.30.0：PUSHF 栈镜像含真 CPU 未建模位，语义档归一化、严格档保留。
    #[test]
    fn d13_pushf_stack_noise_is_normalized_in_semantic_profile() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "pushf_popf_lahf").unwrap();
        let local = run_case(&mut b, c, 256);
        let mut noisy = local.clone();
        for r in noisy.records.iter_mut() {
            for p in r.after.mem.pages.iter_mut() {
                p.data_hash ^= 0x01; // 模拟 RFLAGS 恒 1 位/IF 位造成的栈页摘要差异
            }
        }
        let semantic = compare_traces_with(&local, &noisy, ComparisonProfile::Semantic);
        assert!(semantic.equal(), "语义档应忽略 PUSHF 栈镜像的宿主噪声");
        let strict = compare_traces_with(&local, &noisy, ComparisonProfile::Strict);
        assert!(!strict.equal(), "严格档应保留 PUSHF 栈镜像差异供归档");
    }

    // 0.31.0：ENTER 的 4 个差分 case 必须全部在册、非空 step、正常 Halt。
    #[test]
    fn d14_enter_cases_are_registered_and_terminate() {
        let names = [
            "enter_level0_frame",
            "enter_level1_frame",
            "enter_level2_frame",
            "enter_leave_roundtrip",
        ];
        let mut b = Interpreted::default();
        for name in names {
            let c = CASES
                .iter()
                .find(|c| c.name == name)
                .unwrap_or_else(|| panic!("ENTER case 未接入差分: {name}"));
            let t = run_case(&mut b, c, 256);
            assert!(!t.records.is_empty(), "{name} 未产生任何 step");
            assert_eq!(t.end, EndReason::Halt, "{name} 未正常停机: {:?}", t.end);
        }
    }

    // 0.31.0：篡改 ENTER 建立的 RBP 帧指针，语义档必须指认 regs[5]。
    #[test]
    fn d15_semantic_profile_detects_tampered_enter_frame_pointer() {
        let mut b = Interpreted::default();
        let c = CASES
            .iter()
            .find(|c| c.name == "enter_level0_frame")
            .unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.regs[RBP] ^= 0x8;
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "篡改 ENTER 帧指针却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| { d.kind == DiffKind::Registers && d.field == "regs[5]" }));
    }

    // 0.32.0 / 0.33.0 / 0.34.0 / 0.36.0：21 个 SSE2 case 全部在册、正常 Halt，且 XMM 逐位结果符合语义。
    #[test]
    fn d16_sse2_cases_terminate_with_exact_xmm_results() {
        let mut b = Interpreted::default();
        let expect: &[(&str, u128, u64)] = &[
            // (name, 末态 xmm0, 末态 eax)
            (
                "sse2_movdqa_load",
                0x0000_0010_7fff_ffff_0000_0001_ffff_ffff,
                0xffff_ffff,
            ),
            (
                "sse2_pxor_lanes",
                0x0000_0030_7fff_fffe_0000_0003_ffff_fffe,
                0xffff_fffe,
            ),
            (
                "sse2_paddd_lanes",
                0x0000_0030_8000_0000_0000_0003_0000_0000,
                0x0000_0000,
            ),
            (
                "sse2_movd_from_xmm",
                0x0000_0020_0000_0001_0000_0002_0000_0001,
                0x0000_0001,
            ),
            // 0.33.0：逻辑链 PAND→PANDN→POR、32/16 位减法、32 位相等比较。
            (
                "sse2_logic_lanes",
                0x0000_0020_0000_0001_0000_0002_0000_0001,
                0x0000_0001,
            ),
            (
                "sse2_psubd_lanes",
                0xffff_fff0_7fff_fffe_ffff_ffff_ffff_fffe,
                0xffff_fffe,
            ),
            (
                "sse2_psubw_lanes",
                0x0000_fff0_7fff_fffe_0000_ffff_ffff_fffe,
                0xffff_fffe,
            ),
            (
                "sse2_pcmpeqd_lanes",
                0x0000_0000_ffff_ffff_0000_0000_ffff_ffff,
                0xffff_ffff,
            ),
            // 0.34.0：64 位加减与三组移位。移位 case 的末态是链上最后一条指令的结果。
            (
                "sse2_paddq_lanes",
                0x0000_0030_8000_0000_0000_0004_0000_0000,
                0x0000_0000,
            ),
            (
                "sse2_psubq_lanes",
                0xffff_fff0_7fff_fffe_ffff_ffff_ffff_fffe,
                0xffff_fffe,
            ),
            (
                "sse2_word_shifts",
                0x0010_0000_0001_c000_0008_3fff_0000_ffff,
                0x0000_ffff,
            ),
            (
                "sse2_dword_shifts",
                0x0000_0004_1fff_ffff_0000_0000_ffff_ffff,
                0xffff_ffff,
            ),
            (
                "sse2_qword_shifts",
                0x0000_0001_07ff_ffff_0000_0000_1fff_ffff,
                0x1fff_ffff,
            ),
            // 0.35.0：饱和加减。末态 xmm0 是 16 位运算结果，eax 是 8 位结果。
            // 期望值由 /tmp 独立语义计算器推导，不从解释器输出抄写。
            (
                "sse2_saddsb_saddsw",
                0x8180_7f02_0001_8180_8180_7f02_0001_8180,
                0x0001_817f,
            ),
            (
                "sse2_saddusb_saddusw",
                0x8180_7f02_ffff_8180_8180_7f02_ffff_8180,
                0xff01_8180,
            ),
            (
                "sse2_ssubsb_ssubsw",
                0x8000_7d00_fdff_8000_8000_7d00_fdff_8000,
                0xfeff_807e,
            ),
            (
                "sse2_ssubusb_ssubusw",
                0x7f7e_7d00_fdff_7f7e_7f7e_7d00_fdff_7f7e,
                0xfe00_7f7e,
            ),
            (
                "sse2_saturate_high_lanes",
                0x0001_8180_0001_8180_0101_0101_0101_0101,
                0x0101_0101,
            ),
            // 0.36.0：乘法低/高位与无符号/有符号 min-max。
            // 末态 xmm0 是第二条 opcode 结果，eax 是第一条结果；期望值独立推导。
            (
                "sse2_mul_low_high",
                0x0000_0000_0002_0000_ffff_ffff_ffff_0000,
                0xfffa_0008,
            ),
            (
                "sse2_minmax_unsigned",
                0x12f0_87bc_bc87_f012_aaaa_fe02_8080_ffff,
                0x7f7f_0000,
            ),
            (
                "sse2_minmax_signed",
                0x0008_0007_7fff_0010_0002_0003_0003_0004,
                0xfffe_0002,
            ),
            // 0.37.0：PACK 窄化打包。末态 xmm0 是第二条 opcode 的完整 128 位
            // 结果（低半来自目的 reg、高半来自源 rm），eax 是第一条结果低 32 位。
            (
                "sse2_pack_wb",
                0x00ff_8018_00ff_0100_00ff_ff10_0003_0002,
                0x8003_fe02,
            ),
            (
                "sse2_pack_dw",
                0xffff_7fff_0001_8000_7fff_7fff_fffe_0002,
                0xfffe_0002,
            ),
            // 0.38.0：PUNPCK 交错。末态 xmm0 是第二条 opcode 的完整 128 位
            // 交错结果（L=低半 / H=高半，目的 reg 元素在前、源 rm 在后），
            // eax 是第一条结果低 32 位。期望值由独立计算器 + Unicorn 探针推导。
            (
                "sse2_punpck_low_bw_wd",
                0x1716_0706_1514_0504_1312_0302_1110_0100,
                0x1101_1000,
            ),
            (
                "sse2_punpck_low_dq_qdq",
                0x1716_1514_1312_1110_0706_0504_0302_0100,
                0x0302_0100,
            ),
            (
                "sse2_punpck_high_bw_wd",
                0x1f1e_0f0e_1d1c_0d0c_1b1a_0b0a_1918_0908,
                0x1909_1808,
            ),
            (
                "sse2_punpck_high_dq_qdq",
                0x1f1e_1d1c_1b1a_1918_0f0e_0d0c_0b0a_0908,
                0x0b0a_0908,
            ),
            // 0.39.0：洗牌 + PMULUDQ。末态 xmm0 是第二条指令结果，
            // eax 是第一条指令结果低 32 位。期望值由独立 Python 计算器推导，
            // 并经 Unicorn 2.1.4 真后端逐位印证。
            (
                "sse2_pmuludq",
                0x0000_0000_0000_0006_0000_0000_0000_0018,
                0x0000_0018,
            ),
            (
                "sse2_pshufd",
                0x1f1e_1d1c_1b1a_1918_1716_1514_1312_1110,
                0x1f1e_1d1c,
            ),
            (
                "sse2_shufps",
                0x1f1e_1d1c_1b1a_1918_0706_0504_0302_0100,
                0x0f0e_0d0c,
            ),
            (
                "sse2_pshufb",
                0x0f0e_0d00_0b0a_0908_0706_0504_0302_0100,
                0x0302_0100,
            ),
            // 0.41.0：PSHUFLW / PSHUFHW（imm8 = 0x1B）。
            // 期望值来自独立 Python 计算器（16 位 word lane）并经 Unicorn 2.1.4 逐位印证。
            // PSHUFLW 0x1B：imm 位段自低起 (imm>>0)&3=3 → 结果 word0 = 源 word3；
            //   (imm>>2)&3=2 → word1 = 源 word2；(imm>>4)&3=1 → word2 = 源 word1；
            //   (imm>>6)&3=0 → word3 = 源 word0；
            //   高 4 word 取源 rm 原位 word4..7。
            // 源是 B（0x2000 系），保留高半也取 B 的 word4..7 ——
            // 所以 xmm0 的低 8 位是 b3 b2 b1 b0、高 8 位是 b4 b5 b6 b7。
            (
                "sse2_pshuflw",
                0x2007_2006_2005_2004_2000_2001_2002_2003,
                0x2002_2003,
            ),
            // 0.43.0：PMADDWD/PSADBW 跨 lane 归约、PAVGB/W 平均（+1 进位）。
            (
                "sse2_pmaddwd_psadbw",
                0x0000_0000_0000_038b_0000_0000_0000_03fc,
                0xffff_ffff,
            ),
            (
                "sse2_pavg_bw",
                0x0000_0018_4000_8000_0000_0002_8000_8000,
                0x8080_8080,
            ),
            // 0.44.0：SHUFPD/PSLLDQ/PSRLDQ、MOVMSK/PMOVMSKB、PEXTRW/PINSRW（清表）。
            // 期望值由 Unicorn 2.1.4 逐位印证（末态 eax 对 GPR 直写 case 是结果本身）。
            (
                "sse2_shufpd_byte_shift",
                0x0000_0000_0000_107f_ffff_ff00_0000_01ff,
                0x0000_0000, // SHUFPD imm=0 取 A 低半，movd eax 得 0
            ),
            (
                "sse2_movmsk_pmovmskb",
                0x0000_0010_7fff_ffff_0000_0001_ffff_ffff,
                0x0000_070f, // PMOVMSKB eax=0x70f；MOVMSKPS ecx=1；MOVMSKPD edx=0（见 d16 扩展）
            ),
            (
                "sse2_pextrw_pinsrw",
                0x0000_0010_7fff_ffff_1234_0001_ffff_ffff,
                0x0000_0000, // PEXTRW eax=xmm0 word7=0；xmm0 word3=0x1234 是核心断言
            ),
            // 0.42.0：PADDB/PSUBB（byte lane 回绕）与 PCMPGTB/PCMPEQW。
            // 期望值由独立 Python 计算器推导并经 Unicorn 2.1.4 逐位印证。
            (
                "sse2_addsub_bytes",
                0x0000_00f0_7fff_fffe_0000_00ff_ffff_fffe,
                0xffff_ff00,
            ),
            (
                "sse2_cmp_eq_gt",
                0xffff_0000_0000_0000_ffff_0000_0000_0000,
                0x0000_0000,
            ),
            // PSHUFHW 0x1B：低 4 word 取源 rm 原位 word0..3；
            //   高 4 word 按同一位段选源 word7,6,5,4。
            (
                "sse2_pshufhw",
                0x2004_2005_2006_2007_2003_2002_2001_2000,
                0x2001_2000,
            ),
        ];
        for &(name, want_xmm0, want_eax) in expect {
            let c = CASES
                .iter()
                .find(|c| c.name == name)
                .unwrap_or_else(|| panic!("SSE2 case 未接入差分: {name}"));
            let t = run_case(&mut b, c, 256);
            assert!(!t.records.is_empty(), "{name} 未产生任何 step");
            assert_eq!(t.end, EndReason::Halt, "{name} 未正常停机: {:?}", t.end);
            let last = &t.records.last().unwrap().after;
            assert_eq!(last.xmm[0], want_xmm0, "{name} 的 xmm0 逐位结果不符");
            assert_eq!(
                last.regs[RAX] & 0xffff_ffff,
                want_eax,
                "{name} 的 eax 物化值不符"
            );
        }
    }

    // 0.32.0：篡改 PADDD 结果的 XMM lane，语义档必须指认 xmm[0]。
    #[test]
    fn d17_semantic_profile_detects_tampered_xmm_result() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "sse2_paddd_lanes").unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.xmm[0] ^= 0x1; // 翻转 lane0 最低位
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "篡改 SSE2 XMM 结果却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Xmm && d.field == "xmm[0]"));
        // 严格档同样必须捕获，且归档归为 NeedsReview（真语义差异）。
        let strict = compare_traces_with(&local, &tampered, ComparisonProfile::Strict);
        assert!(strict.diffs.iter().any(|d| d.kind == DiffKind::Xmm));
    }

    // 0.33.0：篡改 PSUBD 的非低 32 位 lane，证明新增减法 lane 也在差分视野内。
    #[test]
    fn d18_semantic_profile_detects_tampered_psubd_high_lane() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "sse2_psubd_lanes").unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.xmm[0] ^= 0x1_0000_0000; // 翻转 lane1 最低位
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "篡改 PSUBD 高 lane 却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Xmm && d.field == "xmm[0]"));
    }

    // 0.34.0：篡改 PSRLQ 的高 64 位 lane，证明 64 位移位结果也进入逐位差分。
    #[test]
    fn d19_semantic_profile_detects_tampered_qword_shift_high_lane() {
        let mut b = Interpreted::default();
        let c = CASES
            .iter()
            .find(|c| c.name == "sse2_qword_shifts")
            .unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.xmm[0] ^= 0x1_0000_0000_0000_0000; // 翻转 lane1 最低位
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "篡改 PSRLQ 高 64 位 lane 却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Xmm && d.field == "xmm[0]"));
    }

    // 0.35.0 / 0.36.0：双 opcode case 把第一条结果物化到 eax、第二条到 ecx；
    // 两个结果必须同时逐位相等。期望值由独立语义计算器推导。
    #[test]
    fn d20_saturating_cases_exact_eax_ecx_results() {
        let mut b = Interpreted::default();
        let expect: &[(&str, u64, u64)] = &[
            ("sse2_saddsb_saddsw", 0x0001_817f, 0x0001_8180),
            ("sse2_saddusb_saddusw", 0xff01_8180, 0xffff_8180),
            ("sse2_ssubsb_ssubsw", 0xfeff_807e, 0xfdff_8000),
            ("sse2_ssubusb_ssubusw", 0xfe00_7f7e, 0xfdff_7f7e),
            ("sse2_saturate_high_lanes", 0x0101_0101, 0x0101_0101),
            // 0.36.0：PMULLW/PMULHW 与无符号/有符号 min-max。
            ("sse2_mul_low_high", 0xfffa_0008, 0xffff_0000),
            ("sse2_minmax_unsigned", 0x7f7f_0000, 0x8080_ffff),
            ("sse2_minmax_signed", 0xfffe_0002, 0x0003_0004),
            // 0.37.0：PACK 两条结果的低 32 位（sse2_pack_dw 两条同为 PACKSSDW）。
            ("sse2_pack_wb", 0x8003_fe02, 0x0003_0002),
            ("sse2_pack_dw", 0xfffe_0002, 0xfffe_0002),
            // 0.38.0：PUNPCK 两条结果的低 32 位（低/高 dq_qdq 两条首元素相同，
            // 但高 96 位不同，靠 d16 的完整 xmm0 断言区分）。
            ("sse2_punpck_low_bw_wd", 0x1101_1000, 0x1110_0100),
            ("sse2_punpck_low_dq_qdq", 0x0302_0100, 0x0302_0100),
            ("sse2_punpck_high_bw_wd", 0x1909_1808, 0x1918_0908),
            ("sse2_punpck_high_dq_qdq", 0x0b0a_0908, 0x0b0a_0908),
        ];
        for &(name, want_eax, want_ecx) in expect {
            let c = CASES
                .iter()
                .find(|c| c.name == name)
                .unwrap_or_else(|| panic!("双 opcode case 未接入差分: {name}"));
            let t = run_case(&mut b, c, 256);
            assert_eq!(t.end, EndReason::Halt, "{name} 未正常停机: {:?}", t.end);
            let last = &t.records.last().unwrap().after;
            assert_eq!(
                last.regs[RAX] & 0xffff_ffff,
                want_eax,
                "{name} 的 eax（第一条 opcode 结果）不符"
            );
            assert_eq!(
                last.regs[RCX] & 0xffff_ffff,
                want_ecx,
                "{name} 的 ecx（第二条 opcode 结果）不符"
            );
        }
    }

    // 0.35.0：翻转饱和高 lane（lane12）的字节，证明 lane8..15 的饱和结果
    // 也进入逐位差分视野，而不是只有低 lane 被比较。
    #[test]
    fn d21_semantic_profile_detects_tampered_saturate_high_lane() {
        let mut b = Interpreted::default();
        let c = CASES
            .iter()
            .find(|c| c.name == "sse2_saturate_high_lanes")
            .unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.xmm[0] ^= 0x1_0000_0000_0000_0000_0000_0000; // 翻转 lane12 最低位
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "篡改饱和高 lane 却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Xmm && d.field == "xmm[0]"));
    }

    // 0.36.0：翻转 PMULHW 高 16 位 lane（bit96）的结果，证明乘法高位结果
    // 也逐位进入差分视野，而不是只有低 lane 被比较。
    #[test]
    fn d22_semantic_profile_detects_tampered_mul_high_lane() {
        let mut b = Interpreted::default();
        let c = CASES
            .iter()
            .find(|c| c.name == "sse2_mul_low_high")
            .unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.xmm[0] ^= 0x1_0000_0000_0000_0000_0000_0000; // 翻转 lane6 最低位
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "篡改乘法高位 lane 却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Xmm && d.field == "xmm[0]"));
    }

    // 0.37.0：翻转 PACK 结果高半（bit96，来自源 rm 的高 16 位 lane）的字节，
    // 证明打包结果的高 64 位也逐位进入差分视野 —— 这是 PACK 与等宽 lane 运算
    // 的关键区别（高半不是来自目的 reg，而是第二源）。
    #[test]
    fn d23_semantic_profile_detects_tampered_pack_high_half() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "sse2_pack_wb").unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.xmm[0] ^= 0x1_0000_0000_0000_0000_0000_0000; // 翻转高半 lane 最低位
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "篡改 PACK 高半 lane 却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Xmm && d.field == "xmm[0]"));
    }

    // 0.38.0：翻转 PUNPCK 交错结果中来自第二源的奇数 lane（bit8 = lane1），
    // 证明交错后的双源元素也逐位进入差分视野 —— 若实现把目的 reg 与源 rm
    // 的交错顺序颠倒，本断言同样会失败。
    #[test]
    fn d24_semantic_profile_detects_tampered_punpck_interleave() {
        let mut b = Interpreted::default();
        let c = CASES
            .iter()
            .find(|c| c.name == "sse2_punpck_high_bw_wd")
            .unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.xmm[0] ^= 0x100; // 翻转 lane1（来自源 rm 的交错元素）最低位
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "篡改 PUNPCK 交错 lane 却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Xmm && d.field == "xmm[0]"));
    }

    /// 0.39.0：篡改洗牌/PMULUDQ 结果的高 dword lane，语义档必须指认 xmm[0]。
    /// 取 `sse2_pshufd` 的 lane3（bit96，来自源 rm 的 lane1），证明洗牌结果的
    /// 高 lane 也进了逐位比较视野（且与低 lane 篡改可区分）。
    #[test]
    fn d25_semantic_profile_detects_tampered_shuffle_high_lane() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "sse2_pshufd").unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.xmm[0] ^= 1u128 << 96; // 翻转 lane3 最低位
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "篡改 PSHUFD 高 dword lane 却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Xmm && d.field == "xmm[0]"));
    }

    /// 0.41.0：篡改 PSHUFLW/PSHUFHW 的 16 位 word lane（翻转 word2 最低位），
    /// 语义档必须指认 xmm[0]。word 粒度与 dword 粒度（d25）分开印证：
    /// 若实现退化成按 dword 洗牌，本断言翻转 word2 的 bit32 就会恒绿。
    #[test]
    fn d26_semantic_profile_detects_tampered_pshuf_word_lane() {
        for name in ["sse2_pshuflw", "sse2_pshufhw"] {
            let mut b = Interpreted::default();
            let c = CASES.iter().find(|c| c.name == name).unwrap();
            let local = run_case(&mut b, c, 256);
            let mut tampered = local.clone();
            for r in tampered.records.iter_mut() {
                r.after.xmm[0] ^= 1u128 << 32; // 翻转 word2 最低位
            }
            let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
            assert!(!report.equal(), "{name} 篡改 word lane 却恒绿");
            assert!(
                report
                    .diffs
                    .iter()
                    .any(|d| d.kind == DiffKind::Xmm && d.field == "xmm[0]"),
                "{name} 篡改 word lane 后未指认 xmm[0]"
            );
        }
    }

    /// 0.42.0：翻转 `sse2_addsub_bytes` 末态 XMM0 的 byte1（bit8）。
    /// d25 是 dword 粒度（bit96）、d26 是 word 粒度（bit32），本条是 byte 粒度：
    /// 若实现把 PADDB/PSUBB 错当 32/16 位 lane，逐位断言仍可能恒绿。
    #[test]
    fn d27_semantic_profile_detects_tampered_byte_lane() {
        let mut b = Interpreted::default();
        let c = CASES
            .iter()
            .find(|c| c.name == "sse2_addsub_bytes")
            .unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.xmm[0] ^= 1u128 << 8;
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "byte lane 篡改却恒绿");
        assert!(
            report
                .diffs
                .iter()
                .any(|d| d.kind == DiffKind::Xmm && d.field == "xmm[0]"),
            "byte lane 篡改后未指认 xmm[0]"
        );
    }

    /// 0.43.0：跨 lane 归约输出是 2×64 位，翻转 PSADBW lane1（bit64）。
    /// 若实现把 64 位 lane 错写成 32 位 dword，本断言会恒绿。
    #[test]
    fn d28_semantic_profile_detects_tampered_sad_lane() {
        let mut b = Interpreted::default();
        let c = CASES
            .iter()
            .find(|c| c.name == "sse2_pmaddwd_psadbw")
            .unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.xmm[0] ^= 1u128 << 64;
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "PSADBW 篡改 64 位 lane 却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Xmm && d.field == "xmm[0]"));
    }

    /// 0.44.0：首次 XMM→GPR 指令，PMOVMSKB 结果落在 RAX。翻转 bit7，
    /// 若差分只盯 XMM 而漏掉 GPR 写回，本断言会恒绿。
    #[test]
    fn d29_semantic_profile_detects_tampered_gpr_from_xmm_mask() {
        let mut b = Interpreted::default();
        let c = CASES
            .iter()
            .find(|c| c.name == "sse2_movmsk_pmovmskb")
            .unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.regs[RAX] ^= 0x80; // PMOVMSKB 结果 bit7
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "XMM→GPR 位篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Registers && d.field == "regs[0]"));
    }

    /// 0.48.0 / d30：篡改标量浮点物化到 GPR 的结果位，语义档必须抓到。
    /// 这条锚点证明标量浮点结果进入差分视野，不是"两边都跑同一函数恒绿"。
    #[test]
    fn d30_semantic_profile_detects_tampered_scalar_float_result() {
        let mut b = Interpreted::default();
        let c = CASES
            .iter()
            .find(|c| c.name == "sse_scalar_float_ss")
            .unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.regs[RAX] ^= 1; // addss 结果（3.0f = 40400000）最低位翻转
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "标量浮点结果位篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Registers && d.field == "regs[0]"));
    }

    /// 0.49.0 / d31：篡改打包浮点高 lane 物化结果（RBX=6.0f），语义档必须抓到。
    /// 证明 ADDPS 的全部 4 个 lane 都进入逐位差分视野，不是只比低 lane。
    #[test]
    fn d31_semantic_profile_detects_tampered_packed_float_result() {
        let mut b = Interpreted::default();
        let c = CASES
            .iter()
            .find(|c| c.name == "sse_packed_float_ps")
            .unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.regs[RBX] ^= 1; // addps lane3 结果 6.0f = 40c00000 最低位翻转
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "打包浮点高 lane 结果位篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Registers && d.field == "regs[3]"));
    }

    /// 0.50.0 / d32：篡改 sse_fp_logic_minmax 的 RBX（maxps lane0 = 2.0f 结果位），
    /// 语义档必须抓到——证明 MIN/MAX 结果物化进 GPR 并进入逐位差分视野。
    #[test]
    fn d32_semantic_profile_detects_tampered_fp_minmax_result() {
        let mut b = Interpreted::default();
        let c = CASES
            .iter()
            .find(|c| c.name == "sse_fp_logic_minmax")
            .unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.regs[RBX] ^= 1; // maxps lane0 结果 2.0f = 40000000 最低位翻转
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "MIN/MAX 物化结果位篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Registers && d.field == "regs[3]"));
    }

    /// 0.52.0 / d34：篡改 sse_fp_cvt_ps_pd 的 EAX（cvtps2pd 低 lane 1.0d 低 32 位），
    /// 语义档必须抓到——证明 CVT 结果物化进 GPR 并进入逐位差分视野。
    #[test]
    fn d34_semantic_profile_detects_tampered_cvt_result() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "sse_fp_cvt_ps_pd").unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.regs[RAX] ^= 1; // cvtps2pd 低 lane 1.0d bit0 翻转
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "CVT 物化结果位篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Registers && d.field == "regs[0]"));
    }

    /// 0.52.0 / d34（dq 侧）：篡改 sse_fp_cvt_dq 的 ECX（cvttps2dq lane0 = 2）——证明截断
    /// 转换的逐位结果进入差分视野。
    #[test]
    fn d34_semantic_profile_detects_tampered_cvt_trunc_result() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "sse_fp_cvt_dq").unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.regs[RCX] ^= 1; // cvttps2dq lane0 = 2 最低位翻转
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "CVTT 结果位篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Registers && d.field == "regs[1]"));
    }

    /// 0.53.0 / d35：篡改 sse_cvt_gpr_ss 的 RAX（cvtss2si REX.W 2^32f → 0x100000000），
    /// 语义档必须抓到——证明 GPR 目的转换结果进入逐位差分视野。
    #[test]
    fn d35_semantic_profile_detects_tampered_scalar_cvt_gpr_result() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "sse_cvt_gpr_ss").unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.regs[RAX] ^= 1; // 0x100000000 bit0 翻转
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "标量 CVT→GPR 结果位篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Registers && d.field == "regs[0]"));
    }

    /// 0.53.0 / d35（sd 侧）：篡改 sse_cvt_gpr_sd 的 RCX（cvtsd2si 0.75d → 1，REG-014），
    /// 证明 f64→GPR 的 RNE 结果位与 XMM 高保留物化进入差分视野。
    #[test]
    fn d35_semantic_profile_detects_tampered_scalar_cvt_sd_result() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "sse_cvt_gpr_sd").unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.regs[RCX] ^= 1; // 0.75d RNE → 1，bit0 翻转
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "CVTSD2SI 物化结果位篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Registers && d.field == "regs[1]"));
    }

    /// 0.54.0：sse_fp_movups_aps / sse_fp_movss_store 必须正常 Halt，且物化值符合探针语义。
    #[test]
    fn sse_fp_mov_cases_halt_with_probe_values() {
        for name in ["sse_fp_movups_aps", "sse_fp_movss_store"] {
            let mut b = Interpreted::default();
            let c = CASES.iter().find(|c| c.name == name).unwrap();
            let t = run_case(&mut b, c, 256);
            assert!(
                matches!(t.end, EndReason::Halt),
                "{name} 未 Halt: {:?}",
                t.end
            );
        }
        let mut b = Interpreted::default();
        let c = CASES
            .iter()
            .find(|c| c.name == "sse_fp_movups_aps")
            .unwrap();
        let t = run_case(&mut b, c, 256);
        let last = t.records.last().unwrap();
        assert_eq!(
            last.after.regs[RAX] as u32, 0x4433_2211,
            "MOVUPS 加载 A 低 32"
        );
        assert_eq!(
            last.after.regs[RCX] as u32, 0x8877_6655,
            "MOVUPS 加载 A 次 32"
        );
        assert_eq!(
            last.after.regs[RDX], 0x20_0000,
            "RDX 未被改写（仍是 data 指针）"
        );
        assert_eq!(last.after.regs[RSI] as u32, 0x4433_2211, "MOVSS 回读低 32");
        assert_eq!(last.after.regs[RDI] as u32, 0x4433_2211, "MOVSD 回读低 32");
    }

    /// 0.54.0 / d36：篡改 sse_fp_movups_aps 的 RAX（MOVUPS 加载 A 的低 32 = 0x44332211），
    /// 语义档必须抓到——证明 16 字节加载结果进入逐位差分视野。
    #[test]
    fn d36_semantic_profile_detects_tampered_movups_load_result() {
        let mut b = Interpreted::default();
        let c = CASES
            .iter()
            .find(|c| c.name == "sse_fp_movups_aps")
            .unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.regs[RAX] ^= 1; // 0x44332211 bit0 翻转
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "MOVUPS 加载结果位篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Registers && d.field == "regs[0]"));
    }

    /// 0.55.0：sse_fp_movlps_movhps / sse_fp_dup_unpck 必须正常 Halt，且回读 GPR 符合真机探针语义。
    #[test]
    fn sse_fp_shuffle_cases_halt_with_probe_values() {
        for name in ["sse_fp_movlps_movhps", "sse_fp_dup_unpck"] {
            let mut b = Interpreted::default();
            let c = CASES.iter().find(|c| c.name == name).unwrap();
            let t = run_case(&mut b, c, 256);
            assert!(
                matches!(t.end, EndReason::Halt),
                "{name} 未 Halt: {:?}",
                t.end
            );
        }
        // sse_fp_movlps_movhps 的最终状态（手算）：
        //   xmm0 初 0 ← A（MOVUPS）；xmm1 ← B；MOVLPS xmm0,[0x40] → xmm0.lo = C3 哨兵；
        //   MOVLPS [0x20],xmm0 → [0x20..0x28) = C3×8；
        //   MOVHPS xmm1,[0x40] → xmm1.hi = C3 哨兵；
        //   MOVHPS [0x30],xmm1 → [0x30..0x38) = C3×8；
        //   MOVHLPS xmm2,xmm1 → xmm2 = (lo=0xC3C3…, hi=xmm2 旧 0)；
        //   MOVAPS [0x30],xmm2 → 0x30..0x40 被 xmm2 覆盖（低 64 C3×8，高 64 0）；
        //   MOVLHPS xmm3,xmm1 → xmm3 = (lo=0, hi=xmm1.lo=B.lo)；
        //   MOVAPS [0x20],xmm3 → 0x20..0x30 = xmm3（0x20..0x28 = 0, 0x28..0x30 = B.lo）；
        //   mov eax,[0x20] → 0；mov ecx,[0x24] → 0；mov esi,[0x30] → 0xC3C3C3C3；
        //   mov edi,[0x3c] → 0。
        let mut b = Interpreted::default();
        let c = CASES
            .iter()
            .find(|c| c.name == "sse_fp_movlps_movhps")
            .unwrap();
        let t = run_case(&mut b, c, 256);
        let last = t.records.last().unwrap();
        assert_eq!(
            last.after.regs[RAX] as u32, 0,
            "xmm3 低 64 = 0 → [rdx+0x20]"
        );
        assert_eq!(last.after.regs[RCX] as u32, 0, "[rdx+0x24]");
        assert_eq!(
            last.after.regs[RSI] as u32, 0xC3C3_C3C3,
            "MOVHLPS 低 64 = xmm1 高 64（0xC3 哨兵）→ MOVAPS 存到 [rdx+0x30]"
        );
        assert_eq!(last.after.regs[RDI] as u32, 0, "[rdx+0x3c] 高 64 = 0");
        assert_eq!(last.after.regs[RDX], 0x20_0000, "RDX 仍是 data 指针");
    }

    /// 0.55.0 / d37：篡改 sse_fp_movlps_movhps 的 XMM（MOVHLPS 结果写回 xmm2）一个位，
    /// 语义档必须抓到——证明 0F 12/16 半宽搬移的结果进入逐位差分视野。
    #[test]
    fn d37_semantic_profile_detects_tampered_movlps_shuffle_xmm() {
        let mut b = Interpreted::default();
        let c = CASES
            .iter()
            .find(|c| c.name == "sse_fp_movlps_movhps")
            .unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.xmm[2] ^= 1;
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "MOVHLPS/MOVAPS 结果 XMM 位篡改却恒绿");
        assert!(report.diffs.iter().any(|d| d.kind == DiffKind::Xmm));
    }

    /// 0.55.0 / d37（DUP/UNPCK 侧）：篡改 sse_fp_dup_unpck 的 xmm3（UNPCK 结果）输出，
    /// 语义档必抓。
    #[test]
    fn d37_semantic_profile_detects_tampered_dup_unpck_xmm() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "sse_fp_dup_unpck").unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.xmm[3] ^= 1;
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "UNPCK 结果 XMM 位篡改却恒绿");
        assert!(report.diffs.iter().any(|d| d.kind == DiffKind::Xmm));
    }

    /// 0.54.0 / d36（store 侧）：篡改 sse_fp_movss_store 的 EAX（MOVSS store 后
    /// `mov eax,[rdx+0x20]` 回读 = A 低 32 = 0x44332211），证明 store 写内存后
    /// 回读进 GPR 的路径进入逐位差分视野。
    #[test]
    fn d36_semantic_profile_detects_tampered_movss_store_readback() {
        let mut b = Interpreted::default();
        let c = CASES
            .iter()
            .find(|c| c.name == "sse_fp_movss_store")
            .unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.regs[RAX] ^= 1; // store 回读结果 bit0 翻转
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "MOVSS store 回读结果位篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Registers && d.field == "regs[0]"));
    }

    /// 0.51.0 / d33：篡改 sse_cmp_imm_predicates 的 ECX（cmpltps lane0 = all1），
    /// 语义档必须抓到——证明 CMP 结果物化进 GPR 并进入逐位差分视野。
    #[test]
    fn d33_semantic_profile_detects_tampered_cmp_result() {
        let mut b = Interpreted::default();
        let c = CASES
            .iter()
            .find(|c| c.name == "sse_cmp_imm_predicates")
            .unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.regs[RCX] ^= 1; // cmpltps lane0 = ffffffff 最低位翻转
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "CMP 物化结果位篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Registers && d.field == "regs[1]"));
    }

    /// 0.51.0 / d33（flags 侧）：UCOMI 写 EFLAGS → SETcc 物化的结果位篡改，
    /// 证明比较结果确实经标志进入差分视野。
    #[test]
    fn d33_semantic_profile_detects_tampered_ucomi_flags() {
        let mut b = Interpreted::default();
        let c = CASES
            .iter()
            .find(|c| c.name == "sse_fp_compare_flags")
            .unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.regs[RSI] ^= 1; // sete sil（SNaN → 1）位翻转
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "UCOMI→SETcc 物化位篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Registers && d.field == "regs[6]"));
    }

    #[test]
    fn d5_write_init_does_not_pollute_write_then_exec_baseline() {
        let mut b = Interpreted::default();
        let c = CASES
            .iter()
            .find(|c| c.name == "memory_write_read")
            .unwrap();
        let t = run_case(&mut b, c, 256);
        assert!(t.records[0].before.mem.wx.is_empty());
        assert!(t.records.last().unwrap().after.mem.wx.is_empty());
        assert_ne!(
            t.records[0].before.mem.pages,
            t.records.last().unwrap().after.mem.pages
        );
    }

    #[test]
    fn d6_suite_json_is_stable_and_escaped() {
        let suite = run_pair(
            &mut Interpreted::default(),
            &mut FaultInjector::new(
                Interpreted::default(),
                1,
                FaultMode::Mem {
                    addr: DATA_ADDR,
                    value: 0x7f,
                },
            ),
            256,
        );
        let a = suite.to_json(true);
        let b = suite.to_json(true);
        assert_eq!(a, b);
        assert!(a.contains("\"schema_version\":1"));
        assert!(a.contains("fault-injected-x86_64"));
        assert!(!a.contains('\n'), "JSON 必须是单行稳定输出");
    }

    #[test]
    fn d7_semantic_profile_ignores_true_cpu_noise_but_keeps_semantic_diffs() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "mov_add_halt").unwrap();
        let base = run_case(&mut b, c, 256);
        let mut noisy = base.clone();
        for r in noisy.records.iter_mut() {
            r.before.flags ^= 0x8000_0000;
            r.after.flags ^= 0x8000_0000;
            r.before.rdtsc += 1;
            r.after.rdtsc += 1;
            r.before.cpuid[0] = 0xdead_beef;
            r.after.cpuid[0] = 0xdead_beef;
            for i in 8..16 {
                r.before.regs[i] += 1;
                r.after.regs[i] += 1;
            }
            for p in r.before.mem.pages.iter_mut() {
                p.written = !p.written;
            }
            for p in r.after.mem.pages.iter_mut() {
                p.written = !p.written;
            }
        }
        assert!(!compare_traces(&base, &noisy).equal());
        assert!(compare_traces_with(&base, &noisy, ComparisonProfile::Semantic).equal());

        // 真正改变 RAX 时，语义档仍必须抓到。
        let mut broken = noisy.clone();
        broken.records[1].after.regs[RAX] ^= 0xff;
        let report = compare_traces_with(&base, &broken, ComparisonProfile::Semantic);
        assert!(!report.equal());
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Registers && d.field == "regs[0]"));
    }

    #[test]
    fn d9_semantic_profile_normalizes_rdtsc_cpuid_and_fault_text() {
        let mut b = Interpreted::default();

        // RDTSC/CPUID：宿主相关的输出寄存器在语义档忽略，但严格档必须抓到。
        let c = CASES.iter().find(|c| c.name == "rdtsc_cpuid").unwrap();
        let base = run_case(&mut b, c, 256);
        let mut host_noise = base.clone();
        for r in host_noise.records.iter_mut() {
            for &i in semantic_volatile_regs("rdtsc_cpuid") {
                r.before.regs[i] = 0xdead_beef_0000_0000 + i as u64;
                r.after.regs[i] = 0xdead_beef_0000_0000 + i as u64;
            }
        }
        assert!(!compare_traces(&base, &host_noise).equal());
        assert!(compare_traces_with(&base, &host_noise, ComparisonProfile::Semantic).equal());

        // 非易失寄存器（RSP）被篡改，语义档仍必须抓到。
        let mut broken = host_noise.clone();
        broken.records[1].after.regs[RSP] ^= 0xff;
        assert!(!compare_traces_with(&base, &broken, ComparisonProfile::Semantic).equal());

        // UD2：裸故障码相同、诊断文本不同 —— 语义档相等，严格档不等。
        let c = CASES.iter().find(|c| c.name == "ud2_fault").unwrap();
        let ud2 = run_case(&mut b, c, 256);
        assert!(matches!(&ud2.end, EndReason::Fault(s) if s.starts_with("UD2")));
        let mut bare_fault = ud2.clone();
        bare_fault.end = EndReason::Fault("UD2".into());
        assert!(!compare_traces(&ud2, &bare_fault).equal());
        assert!(compare_traces_with(&ud2, &bare_fault, ComparisonProfile::Semantic).equal());

        // 故障码本身不同，语义档仍必须抓到。
        let mut different_code = ud2.clone();
        different_code.end = EndReason::Fault("UD0".into());
        assert!(!compare_traces_with(&ud2, &different_code, ComparisonProfile::Semantic).equal());
    }

    #[test]
    fn d10_extended_cases_have_expected_interpreter_results() {
        let mut b = Interpreted::default();
        let mut run = |name: &str| -> BackendTrace {
            let c = CASES.iter().find(|c| c.name == name).unwrap();
            run_case(&mut b, c, 256)
        };
        let mut final_rax = |name: &str| run(name).records.last().unwrap().after.regs[RAX];

        // xor eax,eax; mov ecx,5; sub eax,ecx -> RAX = -5（32 位截断）
        assert_eq!(final_rax("xor_sub_cmp"), 0xffff_fffb);
        // jnz 不跳，mov eax,1 执行
        assert_eq!(final_rax("test_jnz_not_taken"), 1);
        assert_eq!(final_rax("push_imm8_pop"), 0x2a);
        // movzx ecx, al 后 RAX 低字节仍是 0x7f
        assert_eq!(final_rax("movzx_al") & 0xff, 0x7f);
        assert_eq!(final_rax("shl_eax"), 0x10);
        assert_eq!(final_rax("imul_eax_ecx"), 6 * 7);
        // lea rax,[rip+0x10]：code_addr + 指令长度(7) + 0x10
        assert_eq!(final_rax("lea_rip_relative"), CODE_ADDR + 7 + 0x10);
        assert_eq!(final_rax("sub64_regs"), 100 - 37);
        // je 跳转，mov eax,0 被跳过，RAX 保持 1
        assert_eq!(final_rax("je_near_taken"), 1);
        // 0x0f & 3 | 4 ^ 1 = 6
        assert_eq!(final_rax("and_or_xor"), 6);
        // REG-010：mov al,0x11 ; mov bh,0x22 -> BH 是 RBX bits 8..15
        let movbh = run("mov_al_bh");
        assert_eq!(movbh.records.last().unwrap().after.regs[RAX] & 0xff, 0x11);
        assert_eq!(
            (movbh.records.last().unwrap().after.regs[3] >> 8) & 0xff,
            0x22
        );
        // push 0x11; push 0x22; pop rax; pop rcx -> RAX=0x22, RCX=0x11
        let pp = run("multi_push_pop");
        assert_eq!(pp.records.last().unwrap().after.regs[RAX], 0x22);
        assert_eq!(pp.records.last().unwrap().after.regs[1], 0x11);
    }

    /// 0.57.0 / d38：篡改 vex_fma3_scalar 的 EAX（132 SS 单舍入结果 0x28800000）一个位，
    /// 语义档必须抓到——证明 FMA3 的 GPR 物化结果进入逐位差分视野。
    #[test]
    fn d38_semantic_profile_detects_tampered_fma_scalar_result() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "vex_fma3_scalar").unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.regs[RAX] ^= 1; // 132 SS 结果 bit0 翻转
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "FMA3 标量结果位篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Registers && d.field == "regs[0]"));
    }

    /// 0.57.0 / d38（打包侧）：篡改 vex_fma3_packed 的结果（ECX = 132 PS lane1 4.5f），
    /// 语义档必抓——证明打包 FMA3 lane 结果进入逐位差分视野。
    #[test]
    fn d38_semantic_profile_detects_tampered_fma_packed_lane() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "vex_fma3_packed").unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.regs[RCX] ^= 1; // 132 PS lane1 (4.5) bit0 翻转
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "FMA3 打包 lane 结果篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Registers && d.field == "regs[1]"));
    }

    /// 0.57.0：FMA3 两个差分 case 的解释器结果核对（与手算/SDM 期望一致）。
    #[test]
    fn d38_fma3_cases_have_expected_interpreter_results() {
        let mut b = Interpreted::default();
        let mut last = |name: &str| -> BackendTrace {
            let c = CASES.iter().find(|c| c.name == name).unwrap();
            run_case(&mut b, c, 256)
        };
        let s = last("vex_fma3_scalar");
        assert!(matches!(s.end, EndReason::Halt));
        let r = &s.records.last().unwrap().after.regs;
        assert_eq!(r[RAX] as u32, 0x2880_0000, "132 SS 单舍入 2^-46");
        assert_eq!(r[RCX] as u32, 0xB480_0001, "213 SS");
        assert_eq!(r[RSI] as u32, 0xB480_0001, "231 SS");
        assert_eq!(r[RDI] as u32, 0x0, "132 SD 低 32 位 = 0");
        assert_eq!(
            r[RBX] as u32, 0x3970_0000,
            "132 SD 高 32 位 = 0x39700000（2^-104）"
        );
        assert_eq!(
            r[RBP] as u32, 0x7FC0_0001,
            "NaN 传播（vvvv=qNaN 原样 quiet payload）"
        );

        let p = last("vex_fma3_packed");
        assert!(matches!(p.end, EndReason::Halt));
        let r = &p.records.last().unwrap().after.regs;
        assert_eq!(r[RAX] as u32, 0x4080_0000, "132 PS lane0 = 4.0");
        assert_eq!(r[RCX] as u32, 0x4090_0000, "132 PS lane1 = 4.5");
        assert_eq!(r[RSI] as u32, 0x4080_0000, "132 PS lane2 = 4.0");
        assert_eq!(r[RDI] as u32, 0x4130_0000, "132 PS lane3 = 11.0");
        assert_eq!(r[RBX] as u32, 0x4080_0000, "213 PS lane0 = 4.0");
        assert_eq!(r[RBP] as u32, 0x40A0_0000, "231 PS lane0 = 5.0");
    }

    /// 0.58.0 / d39：篡改 vex_fma3_addsub 的 EAX（132 PS 偶 lane 90.0）一个位，语义档必抓。
    #[test]
    fn d39_semantic_profile_detects_tampered_fma_addsub_lane() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "vex_fma3_addsub").unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.regs[RAX] ^= 1;
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "FMA3 addsub 结果位篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Registers && d.field == "regs[0]"));
    }

    /// 0.58.0 / d39：篡改 vex_fma3_addsub 的 RDX（213 PS 偶 lane -90.0 经 mov edx,r8d
    /// 落入语义档比较的前 8 个寄存器）一个位，语义档必抓。
    #[test]
    fn d39_semantic_profile_detects_tampered_fma_addsub_213() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "vex_fma3_addsub").unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.regs[RDX] ^= 1;
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "FMA3 addsub 213 结果位篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Registers && d.field == "regs[2]"));
    }

    /// 0.58.0 / d39：vex_fma3_addsub 解释器期望值核对（真机探针 / 独立复算口径）。
    #[test]
    fn d39_fma3_addsub_case_has_expected_interpreter_results() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "vex_fma3_addsub").unwrap();
        let t = run_case(&mut b, c, 256);
        assert!(matches!(t.end, EndReason::Halt));
        let r = &t.records.last().unwrap().after.regs;
        assert_eq!(r[RAX] as u32, 0x42b4_0000, "132 addsub lane0 = 90.0");
        assert_eq!(r[RCX] as u32, 0x43d2_0000, "132 addsub lane1 = 420.0");
        assert_eq!(r[RSI] as u32, 0x4459_8000, "132 addsub lane2 = 870.0");
        assert_eq!(r[RDI] as u32, 0x44cd_0000, "132 addsub lane3 = 1640.0");
        assert_eq!(r[RBX] as u32, 0x42dc_0000, "132 subadd lane0 = 110.0");
        assert_eq!(r[RBP] as u32, 0x43be_0000, "132 subadd lane1 = 380.0");
        assert_eq!(r[8] as u32, 0xc2b4_0000, "213 addsub lane0 = -90.0");
        assert_eq!(
            r[RDX] as u32, 0xc2b4_0000,
            "213 addsub lane0 经 mov edx,r8d 落入 RDX"
        );
        assert_eq!(r[9] as u32, 0x4479_c000, "231 addsub lane0 = 999.0");
        assert_eq!(r[10] as u32, 0x447a_4000, "231 subadd lane0 = 1001.0");
    }

    /// 0.59.0 / d40：篡改 x87_fpu_subset 的状态字（ECX=0x3220）一个位，语义档必抓。
    #[test]
    fn d40_semantic_profile_detects_tampered_x87_status_word() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "x87_fpu_subset").unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.regs[RCX] ^= 1;
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "x87 状态字篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Registers && d.field == "regs[1]"));
    }

    /// 0.59.0 / d40：篡改 x87_fpu_subset 的结果尾数（RDI=0xAAAAAAAAAAAAB000）一个位，
    /// 语义档必抓。
    #[test]
    fn d40_semantic_profile_detects_tampered_x87_mantissa() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "x87_fpu_subset").unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.regs[RDI] ^= 1;
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "x87 结果尾数篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Registers && d.field == "regs[7]"));
    }

    /// 0.59.0 / d40：x87_fpu_subset 解释器期望值核对（真机探针 / FVECT5 口径）。
    #[test]
    fn d40_x87_fpu_subset_case_has_expected_interpreter_results() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "x87_fpu_subset").unwrap();
        let t = run_case(&mut b, c, 256);
        assert!(matches!(t.end, EndReason::Halt));
        let r = &t.records.last().unwrap().after.regs;
        assert_eq!(r[RDX], DATA_ADDR, "数据基址");
        assert_eq!(r[RCX] & 0xFFFF, 0x3220, "状态字：TOP=6、PE|C1");
        assert_eq!(r[RDI], 0xAAAA_AAAA_AAAA_B000, "2/3 @PC53+inf 尾数");
        assert_eq!(r[RSI], 0x3FFE, "2/3 @PC53+inf 指数+符号");
        assert_eq!(r[RAX], 0x9000_0000_0000_0000, "2.25 尾数");
        assert_eq!(r[RBX], 0x4000, "2.25 指数+符号");
    }

    /// 0.60.0 / d41：篡改 x87_fpu_cmp 的 FCOM 比较标志（ECX=0x3900）一个位，语义档必抓。
    #[test]
    fn d41_semantic_profile_detects_tampered_x87_compare_flags() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "x87_fpu_cmp").unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.regs[RCX] ^= 0x100;
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "x87 比较标志篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Registers && d.field == "regs[1]"));
    }

    /// 0.60.0 / d41：篡改 x87_fpu_cmp 的 FISTP 结果（EAX=0xFFFFCFC7）一个位，语义档必抓。
    #[test]
    fn d41_semantic_profile_detects_tampered_x87_fist_result() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "x87_fpu_cmp").unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.regs[RAX] ^= 1;
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "x87 FIST 结果篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Registers && d.field == "regs[0]"));
    }

    /// 0.60.0 / d41：x87_fpu_cmp 解释器期望值核对（真机探针 / FVECT6 口径）。
    #[test]
    fn d41_x87_fpu_cmp_case_has_expected_interpreter_results() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "x87_fpu_cmp").unwrap();
        let t = run_case(&mut b, c, 256);
        assert!(matches!(t.end, EndReason::Halt));
        let r = &t.records.last().unwrap().after.regs;
        assert_eq!(r[RDX], DATA_ADDR, "数据基址");
        assert_eq!(r[RCX], 0x3900, "FCOM m32 1.5<2.5：C0 + TOP=7");
        assert_eq!(r[RAX], 0xFFFF_CFC7, "FILD -12345 → FISTP m32 往返");
        assert_eq!(r[RSI], 0x02, "FCOMI 大于 → LAHF.AH=0x02（CF=PF=ZF=0）");
        assert_eq!(r[RDI], 0x3C00, "FXAM 正规（正）→ C2 + TOP=7");
        assert_eq!(r[RBX], 0x3800, "FTST 1.5>0 → 全 0 + TOP=7");
        assert_eq!(r[8], 1, "FISTTP 1.5 向零 → 1");
        assert_eq!(r[9], 0x0100, "FCOMPP 1.0<1.5 → C0，弹两次后 TOP=0");
        assert_eq!(r[10], 0xC000_0000_0000_0000, "FCMOVNB 取 1.5 的尾数");
        assert_eq!(r[11], 0x3FFF, "FCMOVNB 取 1.5 的指数+符号");
    }

    /// 0.61.0 / d42：篡改 avx_vex128_fp 的 vsqrtps 结果（xmm0）一位，语义档必抓。
    #[test]
    fn d42_semantic_profile_detects_tampered_avx_xmm_result() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "avx_vex128_fp").unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.xmm[0] ^= 1; // vsqrtps 结果 bit0
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "AVX xmm 结果位篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Xmm && d.field == "xmm[0]"));
    }

    /// 0.61.0 / d42：篡改 avx_vex128_int 的整数结果（xmm1 的 vpsllw 结果）一位，语义档必抓。
    #[test]
    fn d42_semantic_profile_detects_tampered_avx_int_result() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "avx_vex128_int").unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.xmm[1] ^= 1 << 4;
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "AVX 整数 vpsllw 结果篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Xmm && d.field == "xmm[1]"));
    }

    /// 0.61.0 / d42：篡改 avx_vex128_convert 的 GPR 物化结果（EAX=2）一位，语义档必抓。
    #[test]
    fn d42_semantic_profile_detects_tampered_avx_convert_gpr() {
        let mut b = Interpreted::default();
        let c = CASES
            .iter()
            .find(|c| c.name == "avx_vex128_convert")
            .unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            r.after.regs[RAX] ^= 1;
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "AVX vmovd 物化结果篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Registers && d.field == "regs[0]"));
    }

    /// 0.61.0 / d42：AVX 三条 case 的解释器期望值核对（与独立 Python 复算 / FVECT7 口径）。
    #[test]
    fn d42_avx_cases_have_expected_interpreter_results() {
        let mut b = Interpreted::default();
        let mut run = |name: &str| -> BackendTrace {
            let c = CASES.iter().find(|c| c.name == name).unwrap();
            run_case(&mut b, c, 256)
        };
        // --- fp ---
        let t = run("avx_vex128_fp");
        assert!(matches!(t.end, EndReason::Halt), "avx_vex128_fp 必须 Halt");
        let last = t.records.last().unwrap();
        // xmm0 = vsqrtps(xmm1) = √1,√2,√3,√4 = 3f800000,3fb504f3,3fddb3d7,40000000（高位在前）
        assert_eq!(
            last.after.xmm[0], 0x4000_0000_3fdd_b3d7_3fb5_04f3_3f80_0000,
            "vsqrtps 结果"
        );
        // 内存侧的 vaddps 结果 [DATA_ADDR+0x50]：页摘要已进入 BackendState（diff/fp check）。
        // 多步 case 的最后一步是 vsqrtps 的 store，页摘要随每条记录逐位比较。
        // --- int ---
        let t = run("avx_vex128_int");
        assert!(matches!(t.end, EndReason::Halt));
        let last = t.records.last().unwrap();
        assert_eq!(
            last.after.xmm[1], 0x0000_0020_0000_0018_0000_0010_0000_0008,
            "vpsllw [8,16,24,32]"
        );
        assert_eq!(
            last.after.xmm[2], 0x0000_0008_0000_0007_0000_0006_0000_0005,
            "xmm2 未变"
        );
        // --- convert ---
        let t = run("avx_vex128_convert");
        assert!(matches!(t.end, EndReason::Halt));
        let last = t.records.last().unwrap();
        assert_eq!(
            last.after.regs[RAX], 2,
            "vmovd 物化 vcvtps2dq 的结果 [2,3,-4,-4] → eax=2"
        );
        assert_eq!(last.after.xmm[0], 2, "vmovd xmm0 只写低 32，高 96 清零");
        assert_eq!(
            last.after.xmm[1], 0x4004_0000_0000_0000_3ff8_0000_0000_0000,
            "xmm1 = f64 1.5,2.5"
        );
    }

    /// 0.62.0 / d43：篡改 `avx_vex256_fp` 的 YMM 高半结果（ymm_hi[2] 一位），
    /// 语义档必抓（感知 ymm_hi 是 0.61.0 才纳入的状态）。
    #[test]
    fn d43_semantic_profile_detects_tampered_avx256_high_result() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "avx_vex256_fp").unwrap();
        let local = run_case(&mut b, c, 256);
        // 必须真的产生过非零 ymm_hi（否则「高半参与运算」是空话）。
        assert!(
            local.records.iter().any(|r| r.after.ymm_hi[2] != 0),
            "avx_vex256_fp 从未产生非零 ymm_hi[2]"
        );
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            if r.after.ymm_hi[2] != 0 {
                r.after.ymm_hi[2] ^= 1;
            }
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "AVX.256 ymm_hi 结果位篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Xmm && d.field == "ymm_hi[2]"));
    }

    /// 0.62.0 / d43：篡改 `avx_vex256_fp` 的低半结果（xmm[0] 一位），语义档必抓。
    #[test]
    fn d43_semantic_profile_detects_tampered_avx256_low_result() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "avx_vex256_fp").unwrap();
        let local = run_case(&mut b, c, 256);
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            if r.after.xmm[0] != 0 {
                r.after.xmm[0] ^= 1;
            }
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "AVX.256 xmm 低半结果位篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Xmm && d.field == "xmm[0]"));
    }

    /// 0.62.0 / d43：`avx_vex256_fp` 期望值核对——六个输出块与真机 intrinsics
    /// （gcc -mavx2 编译执行）逐字节一致；同时验证 `vzeroall` 清空全部 YMM。
    #[test]
    fn d43_avx256_case_has_expected_interpreter_results() {
        let c = CASES.iter().find(|c| c.name == "avx_vex256_fp").unwrap();
        let (mut cpu, mut mem) = setup_case(c);
        let mut b = Interpreted::default();
        let mut end = EndReason::StepLimit;
        for _ in 0..256 {
            match b.step(&mut cpu, &mut mem) {
                Step::Ok => {}
                Step::Halt => {
                    end = EndReason::Halt;
                    break;
                }
                other => {
                    end = match other {
                        Step::Fault(s) => EndReason::Fault(s),
                        Step::ApiCall { api_id, .. } => EndReason::ApiCall { api_id },
                        Step::Syscall { number } => EndReason::Syscall { number },
                        Step::Halt | Step::Ok => unreachable!(),
                    };
                    break;
                }
            }
        }
        assert!(
            matches!(end, EndReason::Halt),
            "avx_vex256_fp 必须 Halt：{end:?}"
        );
        // 最终状态：vzeroall 把全部 YMM（低 + 高）清零。
        assert!(cpu.xmm.iter().all(|&v| v == 0), "vzeroall 后 xmm 应全 0");
        assert!(
            cpu.ymm_hi.iter().all(|&v| v == 0),
            "vzeroall 后 ymm_hi 应全 0"
        );

        let rd128 = |off: u64| -> (u128, u128) {
            let mut buf = [0u8; 32];
            mem.read(c.data_addr + off, &mut buf).unwrap();
            (
                u128::from_le_bytes(buf[..16].try_into().unwrap()),
                u128::from_le_bytes(buf[16..].try_into().unwrap()),
            )
        };
        // 每个块的低/高 128 位 = 真机 intrinsics 的逐字节结果（小端）。
        let blocks: [(u64, &str, u128, u128); 6] = [
            (
                0x80,
                "vaddps",
                0x4230_0000_4204_0000_41b0_0000_4130_0000,
                0x42b0_0000_429a_0000_4284_0000_425c_0000,
            ),
            (
                0xa0,
                "vsubps",
                0xc210_0000_c1d8_0000_c190_0000_c110_0000,
                0xc290_0000_c27c_0000_c258_0000_c234_0000,
            ),
            (
                0xc0,
                "vminps",
                0x4080_0000_4040_0000_4000_0000_3f80_0000,
                0x4100_0000_40e0_0000_40c0_0000_40a0_0000,
            ),
            (
                0xe0,
                "vmaxps",
                0x4220_0000_41f0_0000_41a0_0000_4120_0000,
                0x42a0_0000_428c_0000_4270_0000_4248_0000,
            ),
            (
                0x100,
                "vpsllw",
                0xf000_f000_f000_f000_f000_f000_f000_f000,
                0xf000_f000_f000_f000_f000_f000_f000_f000,
            ),
            (
                0x120,
                "vandnps",
                0x0f70_0ff0_0fb0_0ff0_0ff0_0ff0_0070_0ff0,
                0x0ef0_0ff0_0f10_0ff0_0f30_0ff0_0f50_0ff0,
            ),
        ];
        for (off, name, lo, hi) in blocks {
            let (got_lo, got_hi) = rd128(off);
            assert_eq!(got_lo, lo, "{name} 低 128 @+{off:#x}");
            assert_eq!(got_hi, hi, "{name} 高 128 @+{off:#x}");
        }
    }

    /// 0.63.0 / d44：篡改 `fma3_ymm_packed` 的 YMM 高半结果（ymm_hi[0] 一位），语义档必抓。
    #[test]
    fn d44_semantic_profile_detects_tampered_fma3_ymm_high_result() {
        let mut b = Interpreted::default();
        let c = CASES.iter().find(|c| c.name == "fma3_ymm_packed").unwrap();
        let local = run_case(&mut b, c, 256);
        assert!(
            local.records.iter().any(|r| r.after.ymm_hi[0] != 0),
            "fma3_ymm_packed 从未产生非零 ymm_hi[0]"
        );
        let mut tampered = local.clone();
        for r in tampered.records.iter_mut() {
            if r.after.ymm_hi[0] != 0 {
                r.after.ymm_hi[0] ^= 1;
            }
        }
        let report = compare_traces_with(&local, &tampered, ComparisonProfile::Semantic);
        assert!(!report.equal(), "FMA3 YMM 高半结果位篡改却恒绿");
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Xmm && d.field == "ymm_hi[0]"));
    }

    /// 0.63.0 / d44：`fma3_ymm_packed` 期望值核对——三个输出块与真机同编码汇编
    /// （`hw_ps_fmadd132` 等，见 ADR 0063）逐字节一致；`vzeroall` 清空全部 YMM。
    #[test]
    fn d44_fma3_ymm_case_has_expected_interpreter_results() {
        let c = CASES.iter().find(|c| c.name == "fma3_ymm_packed").unwrap();
        let (mut cpu, mut mem) = setup_case(c);
        let mut b = Interpreted::default();
        let mut end = EndReason::StepLimit;
        for _ in 0..256 {
            match b.step(&mut cpu, &mut mem) {
                Step::Ok => {}
                Step::Halt => {
                    end = EndReason::Halt;
                    break;
                }
                Step::Fault(s) => {
                    end = EndReason::Fault(s);
                    break;
                }
                other => {
                    end = match other {
                        Step::ApiCall { api_id, .. } => EndReason::ApiCall { api_id },
                        Step::Syscall { number } => EndReason::Syscall { number },
                        Step::Fault(_) | Step::Halt | Step::Ok => unreachable!(),
                    };
                    break;
                }
            }
        }
        assert!(
            matches!(end, EndReason::Halt),
            "fma3_ymm_packed 必须 Halt：{end:?}"
        );
        assert!(cpu.xmm.iter().all(|&v| v == 0), "vzeroall 后 xmm 应全 0");
        assert!(
            cpu.ymm_hi.iter().all(|&v| v == 0),
            "vzeroall 后 ymm_hi 应全 0"
        );
        let rd128 = |off: u64| -> (u128, u128) {
            let mut buf = [0u8; 32];
            mem.read(c.data_addr + off, &mut buf).unwrap();
            (
                u128::from_le_bytes(buf[..16].try_into().unwrap()),
                u128::from_le_bytes(buf[16..].try_into().unwrap()),
            )
        };
        let blocks: [(u64, &str, u128, u128); 3] = [
            (
                0xc0,
                "vfmadd132ps A*B+C",
                0x41a4_0000_4194_0000_4168_0000_4108_0000,
                0x4108_0000_4168_0000_4194_0000_41a4_0000,
            ),
            (
                0xe0,
                "vfmaddsub213pd E*D±E",
                0x4012_0000_0000_0000_0000_0000_0000_0000,
                0x4031_8000_0000_0000_4014_0000_0000_0000,
            ),
            (
                0x100,
                "vfmadd132ps SNaN → quiet",
                0x7fc0_0001_7fc0_0001_7fc0_0001_7fc0_0001,
                0x7fc0_0001_7fc0_0001_7fc0_0001_7fc0_0001,
            ),
        ];
        for (off, name, lo, hi) in blocks {
            let (got_lo, got_hi) = rd128(off);
            assert_eq!(got_lo, lo, "{name} 低 128 @+{off:#x}");
            assert_eq!(got_hi, hi, "{name} 高 128 @+{off:#x}");
        }
    }

    #[test]
    fn d8_emit_cases_json_is_stable_and_covers_all_cases() {
        let a = emit_cases_json();
        assert_eq!(a, emit_cases_json());
        assert!(a.starts_with('[') && a.ends_with(']'));
        for c in CASES {
            assert!(a.contains(&format!("\"name\":\"{}\"", c.name)));
        }
        assert!(a.contains("9090f4"), "nop_halt 字节必须原样导出");
    }
}
