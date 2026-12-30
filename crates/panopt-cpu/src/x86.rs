//! x86-64 子集解释器（P3 · S3.1）。
//!
//! 定位说明（避免夸大）：这是**研究用解释器**，覆盖合成 PoC、脱壳 stub 与行为轨迹
//! 生成所需的常见指令子集，不是完整 x86-64 实现。真实样本可通过 `CpuBackend` trait
//! 换接 icicle-emu / Unicorn / WHP；未实现的 opcode 一律返回 `Step::Fault` 并留痕，
//! 由上层降级为「分析不完整」，绝不静默跳过。
//!
//! ABI 约定：客户机调用 Windows API / Linux syscall 时，执行到 PANOPT ABI 桩
//! `CC <u32 api_id>`（INT3 + 4 字节小端 id），CPU 自动完成 `ret` 语义并返回
//! `Step::ApiCall`，由 `panopt-os` 分发、写回 `rax`。

use crate::memory::{GuestMemory, MemError};
use panopt_core::budget::BudgetMeter;

const ZF: u64 = 1 << 6;
const SF: u64 = 1 << 7;
const CF: u64 = 1 << 0;
const OF: u64 = 1 << 11;
/// 0.29.0：奇偶标志（bit2）—— 结果低 8 位中 1 的个数为偶数时置位；`JP`/`JNP` 消费。
const PF: u64 = 1 << 2;
/// 0.29.0：辅助进位标志（bit4）—— 低 4 位向高 4 位进位/借位时置位。
const AF: u64 = 1 << 4;
/// 0.27.0 / WP3.7：方向标志（字符串指令的 RSI/RDI 递增/递减）。
const DF: u64 = 1 << 10;
/// ALU 修改后的全部状态位（0.29.0 纳入 PF/AF）。
const ALU_FLAGS: u64 = CF | PF | AF | ZF | SF | OF;
/// `PUSHF`/`POPF` 建模的 RFLAGS 子集（0.29.0 纳入 PF/AF）。
const MODELED_FLAGS: u64 = ALU_FLAGS | DF;

pub const RAX: usize = 0;
pub const RCX: usize = 1;
pub const RDX: usize = 2;
pub const RBX: usize = 3;
pub const RSP: usize = 4;
pub const RBP: usize = 5;
pub const RSI: usize = 6;
pub const RDI: usize = 7;
/// 0.26.0 / WP3.5：补齐 R8–R15 命名常量。
///
/// 之前只有 RAX–RDI，x64 调用约定的第 3–6 个整型参数（R8/R9/R10/R11）只能写魔法数字
/// `regs[8]`。入口点参数语义建模需要按名字写清楚「第三个参数是 R8」。
pub const R8: usize = 8;
pub const R9: usize = 9;
pub const R10: usize = 10;
pub const R11: usize = 11;
pub const R12: usize = 12;
pub const R13: usize = 13;
pub const R14: usize = 14;
pub const R15: usize = 15;

/// 0.61.0 / WP3.7：解析后的 VEX 前缀（`C4` 3 字节 / `C5` 2 字节）。
///
/// 字段按 Intel SDM §2.3.5：R/X/B 是**反转**位（0 = 扩展 +8）；`vvvv` 已反转成
/// 常规寄存器号 0..15；`map`：1=0F、2=0F38、3=0F3A；`pp`：0=无前缀、1=66、
/// 2=F3、3=F2（与 legacy 的 F2/F3 对调：pp=2 是 F3，pp=3 是 F2）；
/// `l`：0=128 位（LZ=0）、1=256 位（LZ=1，本版未实现）；`w`：VEX.W。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VexPrefix {
    pub r: u8,
    pub x: u8,
    pub b: u8,
    pub vvvv: u8,
    pub w: bool,
    pub l: bool,
    pub map: u8,
    pub pp: u8,
}

impl VexPrefix {
    /// 把 VEX 的 R/X/B 转成 legacy 的 REX 形式（bit2=R、bit1=X、bit0=B），
    /// 供 `modrm()`/`ea_operand` 复用（REX 高位的 0x40 底座不置位）。
    pub(crate) fn rex(self) -> u8 {
        (self.r << 2) | (self.x << 1) | self.b
    }

    /// `pp` → 等价 legacy 的前缀模式常量。
    pub(crate) fn pp_name(self) -> &'static str {
        match self.pp {
            1 => "66",
            2 => "F3",
            3 => "F2",
            _ => "none",
        }
    }
}

/// 0.72.0 / WP3.7：解析后的 EVEX 前缀（`62 P0 P1 P2`）。
///
/// 字段按 Intel SDM §2.3.5：P0 = `[R X B R' mmmmm]`（R/X/B/R' 为反转位，
/// 0 = 寄存器/寻址扩展；mmmmm=1 表示 0F map）；P1 = `[W vvvv 1 pp]`（vvvv
/// 已反转成常规寄存器号 0..15）；P2 = `[z L'L b V' aaa]`。
/// 0.80.0 起接受完整 32 寄存器扩展（P0 任意 R/X/B/R'、P2 V'=0/1）；
/// 其余形态由 `exec_evex` 按真机 #UD 或合法超子集 fail-closed 收口。
/// 真机（AMD EPYC 9K65 / objdump 2.42）核准寄存器扩展位映射：
/// `ModRM.reg = R̄' R̄ reg3`、`ModRM.rm(mod=3) = X̄ B̄ rm3`、`vvvv = V̄' vvvv4`；
/// 内存寻址仍按 GPR 0..15 解析（`B̄` 扩 base、`X̄` 扩 SIB index）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EvexPrefix {
    pub p0: u8,
    pub r: u8,
    pub x: u8,
    pub b: u8,
    pub r_prime: u8,
    pub map: u8,
    pub p1_bit2: bool,
    pub vvvv: u8,
    pub w: bool,
    pub pp: u8,
    pub z: bool,
    pub ll: u8,
    pub bcast: bool,
    pub vp: bool,
    pub aaa: u8,
}

impl EvexPrefix {
    /// 与 `VexPrefix::rex()` 相同，把反转的 R/X/B 转成 legacy REX 低三位，
    /// 供内存寻址 `ea_operand` 复用（GPR 仍为 16 个）。
    pub(crate) fn rex(self) -> u8 {
        ((self.r ^ 1) << 2) | ((self.x ^ 1) << 1) | (self.b ^ 1)
    }

    /// 0.80.0：EVEX 第一源寄存器号 0..31（`V'` 为 bit4 反转位）。
    pub(crate) fn vvvv_full(self) -> u8 {
        (((self.vp as u8 ^ 1) & 1) << 4) | self.vvvv
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Ok,
    Halt,
    /// 命中 PANOPT ABI 桩；CPU 已完成 ret，调用方只需写回 rax。
    ApiCall {
        api_id: u32,
        ret_addr: u64,
    },
    Syscall {
        number: u64,
    },
    Fault(String),
}

#[derive(Debug, Clone)]
pub struct Cpu {
    pub regs: [u64; 16],
    /// 0.32.0 / 0.80.0 / WP3.7：32 个 128 位 SIMD 寄存器（xmm0..31，0..15 供
    /// legacy/SSE2/VEX、0..31 供 EVEX 扩展寄存器）。
    /// 每个 lane 用 `u128` 表示，小端序与内存布局一致，便于逐位差分。
    pub xmm: [u128; 32],
    pub rip: u64,
    pub flags: u64,
    pub halted: bool,
    /// 固定 rdtsc，保证连续回放轨迹完全一致（L3 golden）。
    pub rdtsc: u64,
    /// CPUID 固定返回值，对抗反模拟探测。
    pub cpuid_eax: u32,
    pub cpuid_ebx: u32,
    pub cpuid_ecx: u32,
    pub cpuid_edx: u32,
    /// 0.27.0 / WP3.7：本次执行**命中但未实现**的 opcode 集合。
    ///
    /// 编码：单字节 = `opcode`；0F 双字节 = `0x0f00 | op2`；
    /// x87（0.59.0 起）未实现形态 = `((op as u16) << 8) | ModRM`（如 `0xd9c0`）。
    /// 已实现的 opcode 绝不进这个集合 —— 报表回答的是「样本用到了哪些我们跑不了」，
    /// 不是「样本用到了哪些指令」。
    pub unsupported_opcodes: std::collections::BTreeSet<u16>,
    /// 0.55.0 / WP3.7：上一条指令触发的**与内存对齐相关的异常**（真机 #GP(0)）。
    ///
    /// F3 0F 12 / F3 0F 16 的 mem 形式（MOVSLDUP / MOVSHDUP）要求 16 字节对齐：
    /// 真机探针（2026-12-20）对非对齐地址直接 SIGSEGV。研究子集不模拟 IDT / 异常
    /// 向量，约定：设 `pending_exception = Some("#GP")` 并返回 `Step::Fault`，
    /// 调用方（OS 层 / 差分）看到该标志后知道是**异常而非未实现**。
    /// 其余指令（含 MOVLPS/HPS/LPD/HPD、MOVUPS 家族）**不做对齐检查**。
    pub pending_exception: Option<String>,
    /// 0.59.0 / WP3.7：x87 80 位数据寄存器（物理栈槽，低 80 位有效；ST(i) = x87_st[(top+i)&7]）。
    pub x87_st: [u128; 8],
    /// x87 栈顶 TOP（0..=7；镜像在状态字 bits 13..11）。
    pub x87_top: u8,
    /// x87 控制字（FLDCW 按真机掩码写入；FINIT 复位 0x037F）。
    pub x87_cw: u16,
    /// x87 状态字（完整 16 位，含 TOP 位；bit15=0）。
    pub x87_sw: u16,
    /// x87 tag word（2 位/物理槽：0=valid 1=zero 2=special 3=empty；FINIT=0xFFFF）。
    pub x87_tag: u16,
    /// 0.61.0 / 0.80.0 / WP3.7：AVX（VEX 编码）YMM0..15 与 EVEX YMM16..31 的高 128 位。
    ///
    /// 0..15 供 legacy/SSE2/VEX 与 EVEX 低半寄存器使用；16..31 仅 EVEX 扩展寄存器
    /// 可达。`VZEROUPPER`/`VZEROALL` 清全部 32 项。逐位进入差分/见证
    /// （`BackendState.ymm_hi` 与 `BackendState.ymm_hi_ext`）。
    pub ymm_hi: [u128; 32],
    /// 0.61.0：当前 VEX 指令的 vvvv（0..15）。
    ///
    /// 解释器是单线程顺序执行，所以把 vvvv 存进 `Cpu` 而不是改 60 个 XMM 辅助
    /// 函数签名：`exec_vex` 解析后写入、VEX 子集读它当第三操作数，legacy（非 VEX）
    /// 路径恒为 0 且不被读取（legacy 的 XMM 指令 vvvv 位不用）。这也是一个显式
    /// 的「VEX 第三源」状态字段，计入 `BackendState.vex_vvvv` 便于差分。
    pub vex_vvvv: u8,
    /// 0.74.0 / WP3.7：AVX-512 写掩码寄存器 k0..k7（每个 64 位，本阶段使用低 16 位）。
    ///
    /// `k0` 在 EVEX 编码中 `aaa=0` 表示「无掩码」，但仍是可由 `KMOV*` 读写的普通
    /// 64 位寄存器；`k1..k7` 由 `EVEX.aaa` 选中，按 lane 位控制合并/归零。
    /// 逐位纳入 `BackendState.kregs` 供差分/见证比较。
    pub kregs: [u64; 8],
    /// 0.78.0 / 0.80.0 / WP3.7：AVX-512 ZMM0..31 的 ZMM[255:128] 高 256 位（两个 128 位 lane）。
    ///
    /// ZMM[i] = `xmm[i] || ymm_hi[i] || zmm_hi256[i][0] || zmm_hi256[i][1]`（小端）：
    /// 低 128 位沿用 `xmm`，128..255 沿用 `ymm_hi`，本字段补齐全 512 位。真机核准
    /// （AMD EPYC 9K65）：`VZEROUPPER` 清 YMM 高 128 位及 ZMM[511:128]；EVEX.128/256
    /// 写目的时同步清零 ZMM[511:256]。逐位纳入 `BackendState.zmm_hi256` 与 `zmm_hi256_ext`。
    pub zmm_hi256: [[u128; 2]; 32],
}

impl Default for Cpu {
    fn default() -> Self {
        Self::new()
    }
}

impl Cpu {
    pub fn new() -> Self {
        Self {
            regs: [0; 16],
            xmm: [0; 32],
            rip: 0,
            flags: 0,
            halted: false,
            rdtsc: 0x0000_1234_5678_9abc,
            cpuid_eax: 0x0000_06b1,
            cpuid_ebx: 0x756e_6547, // "Genu"
            cpuid_ecx: 0x6c65_746e, // "ntel"
            cpuid_edx: 0x4965_6e69, // "ineI"
            unsupported_opcodes: std::collections::BTreeSet::new(),
            pending_exception: None,
            x87_st: [0; 8],
            x87_top: 0,
            x87_cw: crate::x87::DEFAULT_CW,
            x87_sw: 0,
            x87_tag: 0xFFFF,
            ymm_hi: [0; 32],
            vex_vvvv: 0,
            kregs: [0; 8],
            zmm_hi256: [[0; 2]; 32],
        }
    }

    pub fn flag(&self, f: u64) -> bool {
        self.flags & f != 0
    }

    fn get_reg(&self, i: impl Into<usize>, width: u8) -> u64 {
        let i = i.into();
        match width {
            64 => self.regs[i],
            32 => self.regs[i] & 0xffff_ffff,
            // REG-010：无 REX 时编码 4..=7 是 AH/CH/DH/BH，读 bits 8..15；
            // 有 REX 时 ModRM 已把 4..=7 重映射到 12..=15（SPL/BPL/SIL/DIL），仍是低字节。
            8 if (4..=7).contains(&i) => (self.regs[i - 4] >> 8) & 0xff,
            8 => self.regs[i] & 0xff,
            _ => self.regs[i],
        }
    }

    fn set_reg(&mut self, i: impl Into<usize>, width: u8, v: u64) {
        let i = i.into();
        match width {
            64 => self.regs[i] = v,
            32 => self.regs[i] = v & 0xffff_ffff,
            // REG-010：无 REX 时编码 4..=7 写 AH/CH/DH/BH 的 bits 8..15。
            8 if (4..=7).contains(&i) => {
                self.regs[i - 4] = (self.regs[i - 4] & !0xff00) | ((v & 0xff) << 8);
            }
            8 => self.regs[i] = (self.regs[i] & !0xff) | (v & 0xff),
            _ => self.regs[i] = v,
        }
    }

    fn push(&mut self, mem: &mut GuestMemory, v: u64) -> Result<(), MemError> {
        let sp = self.regs[RSP].wrapping_sub(8);
        mem.write_u64(sp, v)?;
        self.regs[RSP] = sp;
        Ok(())
    }
    fn pop(&mut self, mem: &GuestMemory) -> Result<u64, MemError> {
        let sp = self.regs[RSP];
        let v = mem.read_u64(sp)?;
        self.regs[RSP] = sp.wrapping_add(8);
        Ok(v)
    }

    /// 0.32.0：把 ModRM 的 r/m 操作数解释为 128 位 XMM 源。
    /// `mod=3` 时编号直接是 XMM 寄存器（含 REX.R/B 扩展）；内存操作数按小端读 16 字节。
    /// 0.62.0：把 ModRM 的 r/m 操作数解释为 256 位 YMM 源（低 128 位 = `xmm`，
    /// 高 128 位 = `ymm_hi`）。`mod=3` 时编号含 REX.B 扩展；内存操作数按小端读
    /// 32 字节（不要求对齐，与 VMOVDQU 一致）。
    fn read_ymm(
        &self,
        mem: &GuestMemory,
        op: &Operand,
        rip_next: u64,
    ) -> Result<(u128, u128), String> {
        match op {
            Operand::Reg(i) => {
                let i = *i as usize;
                Ok((self.xmm[i], self.ymm_hi[i]))
            }
            Operand::Mem(a) => {
                let mut buf = [0u8; 32];
                mem.read(*a, &mut buf)
                    .map_err(|e| format!("ymm 内存读取失败: {e}"))?;
                let lo = u128::from_le_bytes(buf[..16].try_into().unwrap());
                let hi = u128::from_le_bytes(buf[16..].try_into().unwrap());
                Ok((lo, hi))
            }
            Operand::RipRel(d) => {
                let addr = rip_next.wrapping_add(*d as u64);
                let mut buf = [0u8; 32];
                mem.read(addr, &mut buf)
                    .map_err(|e| format!("ymm rip 相对读取失败: {e}"))?;
                let lo = u128::from_le_bytes(buf[..16].try_into().unwrap());
                let hi = u128::from_le_bytes(buf[16..].try_into().unwrap());
                Ok((lo, hi))
            }
        }
    }

    /// 0.62.0：把 256 位值（低/高 128）写到 ModRM 的 r/m（寄存器或 32 字节内存）。
    fn write_ymm(
        &mut self,
        mem: &mut GuestMemory,
        op: &Operand,
        rip_next: u64,
        v: (u128, u128),
    ) -> Result<(), String> {
        match op {
            Operand::Reg(i) => {
                let i = *i as usize;
                self.xmm[i] = v.0;
                self.ymm_hi[i] = v.1;
                Ok(())
            }
            Operand::Mem(a) => {
                let mut buf = [0u8; 32];
                buf[..16].copy_from_slice(&v.0.to_le_bytes());
                buf[16..].copy_from_slice(&v.1.to_le_bytes());
                mem.write(*a, &buf)
                    .map_err(|e| format!("ymm 内存写入失败: {e}"))
            }
            Operand::RipRel(d) => {
                let addr = rip_next.wrapping_add(*d as u64);
                let mut buf = [0u8; 32];
                buf[..16].copy_from_slice(&v.0.to_le_bytes());
                buf[16..].copy_from_slice(&v.1.to_le_bytes());
                mem.write(addr, &buf)
                    .map_err(|e| format!("ymm rip 相对写入失败: {e}"))
            }
        }
    }

    /// 0.78.0：把 ModRM 的 r/m 操作数解释为 512 位 ZMM 源（四个 128 位 lane）。
    /// `mod=3` 时编号含 REX.B 扩展；内存操作数按小端读 64 字节（不要求对齐）。
    fn read_zmm(
        &self,
        mem: &GuestMemory,
        op: &Operand,
        rip_next: u64,
    ) -> Result<[u128; 4], String> {
        match op {
            Operand::Reg(i) => {
                let i = *i as usize;
                Ok([
                    self.xmm[i],
                    self.ymm_hi[i],
                    self.zmm_hi256[i][0],
                    self.zmm_hi256[i][1],
                ])
            }
            Operand::Mem(a) => {
                let mut buf = [0u8; 64];
                mem.read(*a, &mut buf)
                    .map_err(|e| format!("zmm 内存读取失败: {e}"))?;
                Ok(Self::zmm_from_le_bytes(&buf))
            }
            Operand::RipRel(d) => {
                let addr = rip_next.wrapping_add(*d as u64);
                let mut buf = [0u8; 64];
                mem.read(addr, &mut buf)
                    .map_err(|e| format!("zmm rip 相对读取失败: {e}"))?;
                Ok(Self::zmm_from_le_bytes(&buf))
            }
        }
    }

    fn zmm_from_le_bytes(buf: &[u8; 64]) -> [u128; 4] {
        let mut out = [0u128; 4];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = u128::from_le_bytes(buf[i * 16..(i + 1) * 16].try_into().unwrap());
        }
        out
    }

    fn read_xmm(&self, mem: &GuestMemory, op: &Operand, rip_next: u64) -> Result<u128, String> {
        match op {
            Operand::Reg(i) => Ok(self.xmm[*i as usize]),
            Operand::Mem(a) => {
                let mut buf = [0u8; 16];
                mem.read(*a, &mut buf)
                    .map_err(|e| format!("xmm 内存读取失败: {e}"))?;
                Ok(u128::from_le_bytes(buf))
            }
            Operand::RipRel(d) => {
                let addr = rip_next.wrapping_add(*d as u64);
                let mut buf = [0u8; 16];
                mem.read(addr, &mut buf)
                    .map_err(|e| format!("xmm rip 相对读取失败: {e}"))?;
                Ok(u128::from_le_bytes(buf))
            }
        }
    }

    /// 0.32.0：把 128 位值写到 ModRM 指定的 XMM 寄存器或内存。
    fn write_xmm(
        &mut self,
        mem: &mut GuestMemory,
        op: &Operand,
        rip_next: u64,
        v: u128,
    ) -> Result<(), String> {
        match op {
            Operand::Reg(i) => {
                self.xmm[*i as usize] = v;
                Ok(())
            }
            Operand::Mem(a) => mem
                .write(*a, &v.to_le_bytes())
                .map_err(|e| format!("xmm 内存写入失败: {e}")),
            Operand::RipRel(d) => {
                let addr = rip_next.wrapping_add(*d as u64);
                mem.write(addr, &v.to_le_bytes())
                    .map_err(|e| format!("xmm rip 相对写入失败: {e}"))
            }
        }
    }

    /// 0.34.0：按 lane 宽度生成 mask。回调必须自行把结果约束在 lane 内，
    /// 否则 `out |= v << shift` 会把高位带进相邻 lane。
    fn xmm_lane_mask(bits: u32) -> u128 {
        if bits >= 128 {
            u128::MAX
        } else {
            (1u128 << bits) - 1
        }
    }

    /// 0.34.0：64/32/16 位 lane 的 wrapping 加，进位不得跨 lane。
    fn xmm_lane_add(a: u128, b: u128, bits: u32) -> u128 {
        a.wrapping_add(b) & Self::xmm_lane_mask(bits)
    }

    /// 0.34.0：64/32/16 位 lane 的 wrapping 减，借位不得跨 lane。
    fn xmm_lane_sub(a: u128, b: u128, bits: u32) -> u128 {
        a.wrapping_sub(b) & Self::xmm_lane_mask(bits)
    }

    /// 0.34.0：逻辑左移。count 达到或超过 lane 宽度时整条 lane 归零。
    fn xmm_lane_shl(a: u128, b: u128, bits: u32) -> u128 {
        if b >= bits as u128 {
            0
        } else {
            (a << (b as u32)) & Self::xmm_lane_mask(bits)
        }
    }

    /// 0.34.0：逻辑右移。count 达到或超过 lane 宽度时整条 lane 归零。
    fn xmm_lane_shr(a: u128, b: u128, bits: u32) -> u128 {
        if b >= bits as u128 {
            0
        } else {
            (a >> (b as u32)) & Self::xmm_lane_mask(bits)
        }
    }

    /// 0.34.0：算术右移。count 超过 lane 宽度时按符号位饱和到全 0 / 全 1。
    fn xmm_lane_sar(a: u128, b: u128, bits: u32) -> u128 {
        let mask = Self::xmm_lane_mask(bits);
        let sign = 1u128 << (bits - 1);
        if b >= bits as u128 {
            return if a & sign != 0 { mask } else { 0 };
        }
        let sh = b as u32;
        let r = a >> sh;
        if a & sign != 0 {
            (r | (mask << (bits - sh))) & mask
        } else {
            r & mask
        }
    }

    /// 0.34.0：立即数形式的 SSE2 移位（66 0F 71/72/73 /sub ib）。
    ///
    /// Unicorn 2.1.4 对寄存器计数形式 `66 0F F1..F3 /r` 存在 quirk：高 lane
    /// 会复用 lane0 的 count，16/32 位形式甚至不提交结果。立即数形式在真后端
    /// 上语义正确，也是更常见的编码，因此差分 case 改用本路径；研究子集仍
    /// 同时保留寄存器计数形式，以免把后端缺陷误当成 x86 语义。
    fn exec_xmm_imm_shift(&mut self, c: &mut Code<'_>, rex: u8, bits: u32) -> Exec {
        let (sub, dst) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("SSE2 立即数移位 ModRM 截断".into()),
        };
        let imm = match c.u8() {
            Some(v) => v as u128,
            None => return Exec::Fault("SSE2 立即数移位 imm8 截断".into()),
        };
        self.exec_xmm_imm_shift_body(dst, sub, imm, bits)
    }

    /// 0.61.0：VEX 立即数移位（VEX.128.66.0F 71/72/73 /sub ib）。语义与 legacy 相同：
    /// 目的 = r/m 的 XMM，第一源 = **目的旧值**（VEX 形式下 vvvv 保留，不参与）。
    fn exec_vex_imm_shift(&mut self, c: &mut Code<'_>, rex: u8, bits: u32, op: u8) -> Exec {
        let (sub, dst) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX 立即数移位 ModRM 截断".into()),
        };
        let dst = match dst {
            Operand::Reg(i) => i,
            _ => return Exec::Fault("VEX 立即数移位目的必须是 XMM 寄存器".into()),
        };
        if !matches!(
            (op, sub),
            (0x71, 2 | 4 | 6) | (0x72, 2 | 4 | 6) | (0x73, 2 | 6 | 3 | 7)
        ) {
            return Exec::Fault(format!("VEX 立即数移位非法 /sub {sub}（op {op:02X}）"));
        }
        let imm = match c.u8() {
            Some(v) => v as u128,
            None => return Exec::Fault("VEX 立即数移位 imm8 截断".into()),
        };
        self.exec_xmm_imm_shift_body(Operand::Reg(dst), sub, imm, bits)
    }

    fn exec_xmm_imm_shift_body(&mut self, dst: Operand, sub: u8, imm: u128, bits: u32) -> Exec {
        enum Kind {
            Shl,
            Shr,
            Sar,
        }
        // 0.44.0：66 0F 73 /3 /7 是整寄存器按**字节**移位 PSRLDQ/PSLLDQ，
        // 与按 lane 的 PSRLQ/PSLLQ 同 opcode 不同 /sub。ModRM/imm 已读入，
        // 这里直接内联处理，避免二次读字节流。
        if bits == 64 && (sub == 3 || sub == 7) {
            let dst = match dst {
                Operand::Reg(i) => i as usize,
                _ => return Exec::Fault("PSLLDQ/PSRLDQ 目的必须是 XMM 寄存器".into()),
            };
            let n = imm as u32 * 8;
            let lhs = self.xmm[dst];
            // imm>=16 → n>=128，左移会 panic，直接归零（右移则自然为 0）。
            self.xmm[dst] = if n >= 128 {
                0
            } else if sub == 7 {
                lhs << n
            } else {
                lhs >> n
            };
            return Exec::Normal;
        }
        let (label, kind) = match (bits, sub) {
            (16, 2) => ("PSRLW", Kind::Shr),
            (16, 4) => ("PSRAW", Kind::Sar),
            (16, 6) => ("PSLLW", Kind::Shl),
            (32, 2) => ("PSRLD", Kind::Shr),
            (32, 4) => ("PSRAD", Kind::Sar),
            (32, 6) => ("PSLLD", Kind::Shl),
            (64, 2) => ("PSRLQ", Kind::Shr),
            (64, 6) => ("PSLLQ", Kind::Shl),
            _ => return Exec::Fault(format!("SSE2 立即数移位非法 /sub: {sub} / {bits} 位")),
        };
        let dst = match dst {
            Operand::Reg(i) => i as usize,
            _ => return Exec::Fault(format!("{label} 立即数形式目的必须是 XMM 寄存器")),
        };
        let lhs = self.xmm[dst];
        let mask = Self::xmm_lane_mask(bits);
        let mut out = 0u128;
        for lane in 0..(128 / bits) {
            let shift = lane * bits;
            let a = (lhs >> shift) & mask;
            let v = match kind {
                Kind::Shl => Self::xmm_lane_shl(a, imm, bits),
                Kind::Shr => Self::xmm_lane_shr(a, imm, bits),
                Kind::Sar => Self::xmm_lane_sar(a, imm, bits),
            };
            out |= v << shift;
        }
        self.xmm[dst] = out;
        Exec::Normal
    }

    // ---- 0.48.0 / WP3.7：SSE 标量浮点辅助（F3=单精度 / F2=双精度）----
    // 语义按 Intel SDM 与 IEEE-754，期望值来自 Berkeley TestFloat（见 ADR 0047），
    // 不读 Unicorn/QEMU 源码（GPL-2.0 衍生作品风险）。

    /// 读标量浮点源：reg 形式取 XMM 低 32/64 位；mem 形式读 4/8 字节。
    fn read_scalar_fp(
        &self,
        mem: &GuestMemory,
        op: &Operand,
        rip_next: u64,
        bits: u8,
    ) -> Result<u64, String> {
        match op {
            Operand::Reg(i) => {
                let v = self.xmm[*i as usize];
                Ok(if bits == 32 {
                    v as u32 as u64
                } else {
                    v as u64
                })
            }
            _ => {
                let a = self
                    .op_addr(op, rip_next)
                    .ok_or_else(|| "标量浮点源地址无效".to_string())?;
                if bits == 32 {
                    mem.read_u32(a)
                        .map(|v| v as u64)
                        .map_err(|e| format!("标量浮点内存读取失败: {e}"))
                } else {
                    mem.read_u64(a)
                        .map_err(|e| format!("标量浮点内存读取失败: {e}"))
                }
            }
        }
    }

    /// 写标量浮点结果到目的 XMM 的低 lane，**保留高 96/64 位**（Intel SDM：
    /// 标量运算只改低 32/64 位，其余位不变）。
    fn write_scalar_fp_low(&mut self, reg: u8, bits: u8, value: u64) {
        let i = reg as usize;
        if bits == 32 {
            self.xmm[i] = (self.xmm[i] & !0xffff_ffffu128) | value as u32 as u128;
        } else {
            self.xmm[i] = (self.xmm[i] & !0xffff_ffff_ffff_ffffu128) | value as u128;
        }
    }

    /// MOVSS/MOVSD reg←reg：低 32/64 位取源，高位保留。
    /// MOVSS/MOVSD reg←mem：低位取内存值，**高位清零**（SDM 明确规定）。
    fn exec_xmm_movscalar(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        bits: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("MOVSS/MOVSD ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let v = match self.read_scalar_fp(mem, &rm, rip_next, bits) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let i = reg as usize;
        if bits == 32 {
            self.xmm[i] = match rm {
                Operand::Reg(_) => (self.xmm[i] & !0xffff_ffffu128) | v as u32 as u128,
                _ => v as u32 as u128, // mem→reg 清零高位
            };
        } else {
            self.xmm[i] = match rm {
                Operand::Reg(_) => (self.xmm[i] & !0xffff_ffff_ffff_ffffu128) | v as u128,
                _ => v as u128,
            };
        }
        Exec::Normal
    }

    /// 0.54.0：16 字节 MOVUPS/MOVUPD/MOVAPS/MOVAPD 的 load/store（reg-reg 为整寄存器拷贝）。
    /// 研究子集**不做对齐检查**（与 MOVDQA 一致），按线性内存读写。
    /// `store = false` → 0F 10 / 0F 28（XMM ← XMM/m128）；`store = true` → 0F 11 / 0F 29（XMM/m128 ← XMM）。
    fn exec_xmm_mov_full(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        store: bool,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("MOVUPS/MOVAPx ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        if store {
            let v = self.xmm[reg as usize];
            match self.write_xmm(mem, &rm, rip_next, v) {
                Ok(()) => Exec::Normal,
                Err(e) => Exec::Fault(e),
            }
        } else {
            match self.read_xmm(mem, &rm, rip_next) {
                Ok(v) => {
                    self.xmm[reg as usize] = v;
                    Exec::Normal
                }
                Err(e) => Exec::Fault(e),
            }
        }
    }

    /// 0.54.0：F3/F2 0F 11 的标量 store（MOVSS/MOVSD XMM/m32(64) ← XMM）。
    /// 真机探针（2026-12-20）：mem 形式只写 4/8 字节、不碰相邻内存；reg-reg 形式
    /// 只改目的 XMM 的低 32/64 位、高 96/64 **保留**。
    fn exec_xmm_movscalar_store(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        bits: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("MOVSS/MOVSD store ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let v = self.xmm[reg as usize];
        match &rm {
            Operand::Reg(i) => {
                let d = *i as usize;
                if bits == 32 {
                    self.xmm[d] = (self.xmm[d] & !0xffff_ffffu128) | (v as u32 as u128);
                } else {
                    self.xmm[d] = (self.xmm[d] & !0xffff_ffff_ffff_ffffu128) | (v as u64 as u128);
                }
                Exec::Normal
            }
            _ => {
                let a = match self.op_addr(&rm, rip_next) {
                    Some(a) => a,
                    None => return Exec::Fault("MOVSS/MOVSD store 地址无效".into()),
                };
                let r = if bits == 32 {
                    mem.write_u32(a, v as u32)
                } else {
                    mem.write_u64(a, v as u64)
                };
                match r {
                    Ok(()) => Exec::Normal,
                    Err(e) => Exec::Fault(format!("MOVSS/MOVSD store 失败: {e}")),
                }
            }
        }
    }

    /// 0.55.0：8 字节半宽读写辅助（MOVLPS/HPS/LPD/HPD 的 mem 形式只碰 8 字节）。
    fn read_u64_mem(&self, mem: &GuestMemory, op: &Operand, rip_next: u64) -> Result<u64, String> {
        let a = self
            .op_addr(op, rip_next)
            .ok_or_else(|| "8 字节内存源地址无效".to_string())?;
        mem.read_u64(a)
            .map_err(|e| format!("8 字节内存读取失败: {e}"))
    }

    fn write_u64_mem(
        &mut self,
        mem: &mut GuestMemory,
        op: &Operand,
        rip_next: u64,
        v: u64,
    ) -> Result<(), String> {
        let a = self
            .op_addr(op, rip_next)
            .ok_or_else(|| "8 字节内存目的地址无效".to_string())?;
        mem.write_u64(a, v)
            .map_err(|e| format!("8 字节内存写入失败: {e}"))
    }

    fn xmm_lo64(&self, i: usize) -> u64 {
        (self.xmm[i] & 0xffff_ffff_ffff_ffff) as u64
    }

    fn xmm_hi64(&self, i: usize) -> u64 {
        (self.xmm[i] >> 64) as u64
    }

    fn set_xmm_lo64(&mut self, i: usize, v: u64) {
        self.xmm[i] = (self.xmm[i] & !0xffff_ffff_ffff_ffffu128) | v as u128;
    }

    fn set_xmm_hi64(&mut self, i: usize, v: u64) {
        self.xmm[i] = (self.xmm[i] & 0xffff_ffff_ffff_ffffu128) | ((v as u128) << 64);
    }

    /// 0.55.0：F3/F2 优先于 66 的「实际模式」，供 0F 12/13/16/17 的分派。
    /// 返回 `(rep, opsize16)` 一并用；0F 12/14/16 的 66 与 F2/F3 可叠加（F2/F3 胜）。
    fn half_op_kind(rep: u8, opsize16: bool) -> &'static str {
        match (rep, opsize16) {
            (0xf3, _) => "F3",
            (0xf2, _) => "F2",
            (_, true) => "66",
            _ => "PS",
        }
    }

    /// 0.55.0：0F 12（MOVLPS/MOVLPD load，reg-reg 为 MOVHLPS，F2=MOVDDUP，F3=MOVSLDUP）。
    ///
    /// 真机探针（2026-12-20）前缀矩阵：
    ///   mem: 无前缀/66 → MOVLPS/MOVLPD（低 64 ← m64，高保留）；F2 → MOVDDUP（m64 两份复制）；
    ///        F3 → MOVSLDUP（m128 的 4 个 f32 lane：dst[0,1]=源 lane0、dst[2,3]=源 lane2；
    ///        **需 16 字节对齐**）；
    ///   reg: 无前缀 → MOVHLPS（低 64 ← 源高 64，高保留）；F2 → MOVDDUP（低 64 两份）；
    ///        F3 → MOVSLDUP（源 lane 0,0,2,2）；66+reg → #UD（MOVLPD 只有 mem 形式）；
    ///   F2/F3 优先于 66 且与顺序无关；F2/F3 同现时最后一个生效。
    fn exec_xmm_mov12(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        rep: u8,
        opsize16: bool,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("0F 12 ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let d = reg as usize;
        let kind = Self::half_op_kind(rep, opsize16);
        match &rm {
            Operand::Reg(src) => {
                let s = *src as usize;
                match kind {
                    "66" => return Exec::Fault("66 0F 12 reg-reg 非法（真机 #UD）".into()),
                    "F3" => {
                        let sv = self.xmm[s];
                        let l0 = sv & 0xffff_ffff;
                        let l2 = (sv >> 64) & 0xffff_ffff;
                        self.xmm[d] = l0 | (l0 << 32) | (l2 << 64) | (l2 << 96);
                    }
                    "F2" => {
                        let v = self.xmm_lo64(s);
                        self.xmm[d] = (v as u128) | ((v as u128) << 64);
                    }
                    _ => {
                        // MOVHLPS：低 64 ← 源高 64；高保留。
                        let v = self.xmm_hi64(s);
                        self.set_xmm_lo64(d, v);
                    }
                }
                Exec::Normal
            }
            _ => {
                match kind {
                    "F3" => {
                        let a = match self.op_addr(&rm, rip_next) {
                            Some(a) => a,
                            None => return Exec::Fault("MOVSLDUP 地址无效".into()),
                        };
                        if a & 0xf != 0 {
                            return self.gp_fault(format!(
                                "F3 0F 12 (MOVSLDUP) 地址未 16 字节对齐 @{a:#x}（真机 #GP）"
                            ));
                        }
                        let src = match self.read_xmm(mem, &rm, rip_next) {
                            Ok(v) => v,
                            Err(e) => return Exec::Fault(e),
                        };
                        let l0 = src & 0xffff_ffff;
                        let l2 = (src >> 64) & 0xffff_ffff;
                        self.xmm[d] = l0 | (l0 << 32) | (l2 << 64) | (l2 << 96);
                    }
                    "F2" => {
                        // MOVDDUP mem：读 m64，低 64 与高 64 都是该 64 位值。
                        let v = match self.read_u64_mem(mem, &rm, rip_next) {
                            Ok(v) => v,
                            Err(e) => return Exec::Fault(e),
                        };
                        self.xmm[d] = (v as u128) | ((v as u128) << 64);
                    }
                    _ => {
                        // MOVLPS / MOVLPD：低 64 ← m64，高保留。
                        let v = match self.read_u64_mem(mem, &rm, rip_next) {
                            Ok(v) => v,
                            Err(e) => return Exec::Fault(e),
                        };
                        self.set_xmm_lo64(d, v);
                    }
                }
                Exec::Normal
            }
        }
    }

    /// 0.55.0：0F 16（MOVHPS/MOVHPD load，reg-reg 为 MOVLHPS，F3=MOVSHDUP）。
    ///
    /// 真机探针：mem 无前缀/66 → MOVHPS/MOVHPD（高 64 ← m64）；F3 → MOVSHDUP
    /// （m128 的 f32 lane 1,1,3,3，需 16 字节对齐）；reg：无前缀 → MOVLHPS（高 64 ← 源低 64）；
    /// F3 → MOVSHDUP（源 lane 1,1,3,3）；F2 → #UD；66+F3 reg → MOVSHDUP 合法（F3 优先于 66）；
    /// 66 单独 + reg → #UD。
    fn exec_xmm_mov16(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        rep: u8,
        opsize16: bool,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("0F 16 ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let d = reg as usize;
        let kind = Self::half_op_kind(rep, opsize16);
        match &rm {
            Operand::Reg(src) => {
                let s = *src as usize;
                match kind {
                    "66" | "F2" => {
                        return Exec::Fault(format!("{kind} 0F 16 reg-reg 非法（真机 #UD）"))
                    }
                    "F3" => {
                        let sv = self.xmm[s];
                        let l1 = (sv >> 32) & 0xffff_ffff;
                        let l3 = (sv >> 96) & 0xffff_ffff;
                        self.xmm[d] = l1 | (l1 << 32) | (l3 << 64) | (l3 << 96);
                    }
                    _ => {
                        // MOVLHPS：高 64 ← 源低 64；低保留。
                        let v = self.xmm_lo64(s);
                        self.set_xmm_hi64(d, v);
                    }
                }
                Exec::Normal
            }
            _ => {
                match kind {
                    "F2" => return Exec::Fault("F2 0F 16 mem 非法（真机 #UD）".into()),
                    "F3" => {
                        let a = match self.op_addr(&rm, rip_next) {
                            Some(a) => a,
                            None => return Exec::Fault("MOVSHDUP 地址无效".into()),
                        };
                        if a & 0xf != 0 {
                            return self.gp_fault(format!(
                                "F3 0F 16 (MOVSHDUP) 地址未 16 字节对齐 @{a:#x}（真机 #GP）"
                            ));
                        }
                        let src = match self.read_xmm(mem, &rm, rip_next) {
                            Ok(v) => v,
                            Err(e) => return Exec::Fault(e),
                        };
                        let l1 = (src >> 32) & 0xffff_ffff;
                        let l3 = (src >> 96) & 0xffff_ffff;
                        self.xmm[d] = l1 | (l1 << 32) | (l3 << 64) | (l3 << 96);
                    }
                    _ => {
                        // MOVHPS / MOVHPD：高 64 ← m64，低保留。
                        let v = match self.read_u64_mem(mem, &rm, rip_next) {
                            Ok(v) => v,
                            Err(e) => return Exec::Fault(e),
                        };
                        self.set_xmm_hi64(d, v);
                    }
                }
                Exec::Normal
            }
        }
    }

    /// 0.55.0：0F 13 / 0F 17 的 mem 形式存储（MOVLPS / MOVLPD / MOVHPS / MOVHPD）。
    /// 真机探针：只有无前缀与 66 合法（均只写 8 字节），F2/F3 与任何 reg-reg（mod=3）→ #UD。
    #[allow(clippy::too_many_arguments)]
    fn exec_xmm_mov13_17(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        op2: u8,
        rep: u8,
        opsize16: bool,
    ) -> Exec {
        if rep != 0 {
            return Exec::Fault(format!("0F {op2:02X} 带 F2/F3 前缀非法（真机 #UD）"));
        }
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("0F 13/17 ModRM 截断".into()),
        };
        if matches!(rm, Operand::Reg(_)) {
            return Exec::Fault(format!("0F {op2:02X} reg-reg 形式非法（真机 #UD）"));
        }
        let _ = opsize16; // MOVLPD/MOVHPD 与 MOVLPS/MOVHPS 仅 8 字节存储行为一致
        let v = if op2 == 0x13 {
            self.xmm_lo64(reg as usize)
        } else {
            self.xmm_hi64(reg as usize)
        };
        let rip_next = start.wrapping_add(c.p as u64);
        match self.write_u64_mem(mem, &rm, rip_next, v) {
            Ok(()) => Exec::Normal,
            Err(e) => Exec::Fault(e),
        }
    }

    /// 0.55.0：0F 14/15（UNPCKLPS/KHPS/KLPD/KHPD）。
    /// 无前缀 → PS（32 位 lane 交错）；66 → PD（64 位 lane）；F2/F3 → #UD。
    #[allow(clippy::too_many_arguments)]
    fn exec_xmm_unpck_fp(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        op2: u8,
        rep: u8,
        opsize16: bool,
    ) -> Exec {
        if rep != 0 {
            return Exec::Fault(format!("0F {op2:02X} 带 F2/F3 前缀非法（真机 #UD）"));
        }
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("UNPCK*PS/PD ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let rhs = match self.read_xmm(mem, &rm, rip_next) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let lhs = self.xmm[reg as usize];
        let out: u128 = if opsize16 {
            // UNPCKLPD / UNPCKHPD：64 位 lane
            if op2 == 0x14 {
                (lhs & 0xffff_ffff_ffff_ffff) | ((rhs & 0xffff_ffff_ffff_ffff) << 64)
            } else {
                ((lhs >> 64) & 0xffff_ffff_ffff_ffff)
                    | (((rhs >> 64) & 0xffff_ffff_ffff_ffff) << 64)
            }
        } else {
            // UNPCKLPS / UNPCKHPS：32 位 lane，取 lhs 的 lane0/1 与 rhs 的 lane0/1（或 2/3）
            let a0 = (lhs & 0xffff_ffff) as u32;
            let a1 = ((lhs >> 32) & 0xffff_ffff) as u32;
            let b0 = (rhs & 0xffff_ffff) as u32;
            let b1 = ((rhs >> 32) & 0xffff_ffff) as u32;
            if op2 == 0x14 {
                (a0 as u128) | ((b0 as u128) << 32) | ((a1 as u128) << 64) | ((b1 as u128) << 96)
            } else {
                let c0 = ((lhs >> 64) & 0xffff_ffff) as u32;
                let c1 = ((lhs >> 96) & 0xffff_ffff) as u32;
                let d0 = ((rhs >> 64) & 0xffff_ffff) as u32;
                let d1 = ((rhs >> 96) & 0xffff_ffff) as u32;
                (c0 as u128) | ((d0 as u128) << 32) | ((c1 as u128) << 64) | ((d1 as u128) << 96)
            }
        };
        self.xmm[reg as usize] = out;
        Exec::Normal
    }

    /// 0.55.0：设置 #GP 类异常并返回 Fault（对齐违例）。
    fn gp_fault(&mut self, msg: String) -> Exec {
        self.pending_exception = Some("#GP".into());
        Exec::Fault(msg)
    }

    /// 0.49.0：SSE 浮点 NaN 传播与结果收口（f32）。
    /// 真机 SSE 探针（0.49.0）：若源1是 NaN（无论 S/Q）返回 quiet(src1)；
    /// 否则若源2是 NaN 返回 quiet(src2)；两者都是 NaN 时源1胜。
    /// 源都非 NaN 而结果才是 NaN（无效运算）→ x86 indefinite 0xFFC0_0000。
    /// 显式收口保证不依赖宿主浮点 NaN payload 平台差异。单源运算（SQRT）忽略 a。
    fn fp32_result(a: u32, b: u32, unary: bool, r: f32) -> u32 {
        let is_nan = |x: u32| (x & 0x7fff_ffff) > 0x7f80_0000;
        if !unary && is_nan(a) {
            return a | 0x0040_0000;
        }
        if is_nan(b) {
            return b | 0x0040_0000;
        }
        let bits = r.to_bits();
        if is_nan(bits) {
            0xffc0_0000
        } else {
            bits
        }
    }

    /// 0.49.0：f64 版 NaN 传播与结果收口；indefinite = 0xFFF8_0000_0000_0000。
    fn fp64_result(a: u64, b: u64, unary: bool, r: f64) -> u64 {
        let is_nan = |x: u64| (x & 0x7fff_ffff_ffff_ffff) > 0x7ff0_0000_0000_0000;
        if !unary && is_nan(a) {
            return a | 0x0008_0000_0000_0000;
        }
        if is_nan(b) {
            return b | 0x0008_0000_0000_0000;
        }
        let bits = r.to_bits();
        if is_nan(bits) {
            0xfff8_0000_0000_0000
        } else {
            bits
        }
    }

    /// 0.49.0：单 lane 浮点运算核心（标量与打包共用）。
    /// kind: 0=ADD 1=SUB 2=MUL 3=DIV 4=SQRT。SQRT 是单源运算，只依赖 b
    /// （Intel SDM：SQRTSS xmm1, xmm2/m32 → xmm1[31:0] = sqrt(xmm2/m32)）。
    fn fp_lane(bits: u8, kind: u8, a: u64, b: u64) -> Result<u64, String> {
        let unary = kind == 4;
        if bits == 32 {
            let x = f32::from_bits(a as u32);
            let y = f32::from_bits(b as u32);
            let r = match kind {
                0 => x + y,
                1 => x - y,
                2 => x * y,
                3 => x / y,
                4 => y.sqrt(),
                _ => return Err("未知浮点运算".into()),
            };
            Ok(Self::fp32_result(a as u32, b as u32, unary, r) as u64)
        } else {
            let x = f64::from_bits(a);
            let y = f64::from_bits(b);
            let r = match kind {
                0 => x + y,
                1 => x - y,
                2 => x * y,
                3 => x / y,
                4 => y.sqrt(),
                _ => return Err("未知浮点运算".into()),
            };
            Ok(Self::fp64_result(a, b, unary, r))
        }
    }

    /// 0.81.0：精确整数平方根 + 4 种静态舍入模式（RNE/RD/RU/RZ），用于 EVEX
    /// `VSQRT*` 与 `{er}/{sae}`。不依赖宿主浮点舍入模式（无 MXCSR 建模）。
    fn bit_length_u128(v: u128) -> i32 {
        (128 - v.leading_zeros()) as i32
    }

    fn isqrt_u128(n: u128) -> u128 {
        if n == 0 {
            return 0;
        }
        let mut x = 1u128 << (128 - n.leading_zeros()).div_ceil(2);
        loop {
            let next = (x + n / x) >> 1;
            if next >= x {
                break;
            }
            x = next;
        }
        while x.checked_mul(x).map_or(true, |sq| sq > n) {
            x -= 1;
        }
        x
    }

    fn fp_sqrt_rounded(bits: u8, src: u64, rc: u8) -> u64 {
        let (exp_bits, frac_bits, bias, ind, inf_bits, max_bits) = if bits == 32 {
            (
                8u8,
                23u8,
                127i32,
                0xffc0_0000u64,
                0x7f80_0000u64,
                0x7f7f_ffffu64,
            )
        } else {
            (
                11u8,
                52u8,
                1023i32,
                0xfff8_0000_0000_0000u64,
                0x7ff0_0000_0000_0000u64,
                0x7fef_ffff_ffff_ffffu64,
            )
        };
        let exp_max = ((1u32 << exp_bits) - 1) as u64;
        let frac_mask = (1u64 << frac_bits) - 1;
        let exp = (src >> frac_bits) & exp_max;
        let frac = src & frac_mask;
        if exp == exp_max && frac != 0 {
            return src | (1u64 << (frac_bits - 1));
        }
        if exp == 0 && frac == 0 {
            return src;
        }
        if (src >> (bits - 1)) != 0 {
            return ind;
        }
        if exp == exp_max {
            return src;
        }
        let (sig, e2) = if exp == 0 {
            (frac as u128, 1 - bias - frac_bits as i32)
        } else {
            (
                ((1u64 << frac_bits) | frac) as u128,
                exp as i32 - bias - frac_bits as i32,
            )
        };
        let k = e2 - (e2 & 1);
        let m = sig << (e2 - k);
        let p = frac_bits as i32 + 1;
        let mut s = (2 * p + 1 - Self::bit_length_u128(m) + 1) / 2;
        let (t, q) = loop {
            let t = m << (2 * s);
            let q = Self::isqrt_u128(t);
            let bl = Self::bit_length_u128(q);
            if bl == p + 1 {
                break (t, q);
            }
            s += if bl < p + 1 { 1 } else { -1 };
        };
        let qs = q >> 1;
        let exact = (q & 1) == 0 && (t - q * q) == 0;
        let mid_sq = (2 * qs + 1) * (2 * qs + 1);
        let mut qs = qs;
        if !exact {
            match rc {
                1 | 3 => {}
                2 => qs += 1,
                _ => {
                    if t > mid_sq || (t == mid_sq && (qs & 1) == 1) {
                        qs += 1;
                    }
                }
            }
        }
        let mut e = (k / 2 - s + 1) + frac_bits as i32;
        if Self::bit_length_u128(qs) > p {
            qs >>= 1;
            e += 1;
        }
        let biased_e = e + bias;
        if biased_e >= (1i32 << exp_bits) {
            return if rc == 1 || rc == 3 {
                max_bits
            } else {
                inf_bits
            };
        }
        if biased_e >= 1 {
            return ((biased_e as u64) << frac_bits) | (qs as u64 & frac_mask);
        }
        let shift = (bias + frac_bits as i32 - biased_e) as u32;
        let div = 1u128 << shift;
        let mut v = (qs / div) as u64;
        let rem = qs % div;
        if rem != 0 {
            let half = div >> 1;
            if rc == 2 || (rc == 0 && (rem > half || (rem == half && (v & 1) == 1))) {
                v += 1;
            }
        }
        v
    }

    /// 0.82.0：解码 IEEE-754 为 `(kind, sign, m, k, frac)`，其中 `|value| = m * 2^k`；
    /// kind = 0 有限、1 零、2 无穷、3 NaN。纯整数，不做宿主浮点运算。
    fn decode_fp(bits: u8, v: u64) -> (u8, u8, u64, i64, u64) {
        let (p, eb) = if bits == 32 {
            (24i32, 8i32)
        } else {
            (53i32, 11i32)
        };
        let bias = (1i32 << (eb - 1)) - 1;
        let frac_bits = p - 1;
        let frac_mask = (1u64 << frac_bits) - 1;
        let sign = ((v >> (bits - 1)) & 1) as u8;
        let exp = ((v >> frac_bits) & ((1u64 << eb) - 1)) as i32;
        let frac = v & frac_mask;
        if exp == (1i32 << eb) - 1 {
            return (if frac == 0 { 2 } else { 3 }, sign, 0, 0, frac);
        }
        if exp == 0 {
            return (
                if frac == 0 { 1 } else { 0 },
                sign,
                frac,
                (1 - bias - frac_bits) as i64,
                frac,
            );
        }
        (
            0,
            sign,
            (1u64 << frac_bits) | frac,
            (exp - bias - frac_bits) as i64,
            frac,
        )
    }

    /// 0.82.0：指数源按 floor（向 -∞ 取整）转为整数，饱和到 ±1_000_000；
    /// NaN 返回 `None`，±Inf 已由 `scale_rounded` 特殊值分支先行处理。
    fn floor_fp_exp(bits: u8, v: u64) -> Option<i64> {
        let (kind, sign, m, k, _) = Self::decode_fp(bits, v);
        match kind {
            3 => None,
            1 => Some(0),
            2 => Some(if sign == 1 { -1_000_000 } else { 1_000_000 }),
            _ => {
                let n = if k >= 0 {
                    if k > 20 {
                        return Some(if sign == 1 { -1_000_000 } else { 1_000_000 });
                    }
                    (m as i128) << k
                } else {
                    let sh = (-k) as u32;
                    let (q, rem) = if sh >= 64 {
                        (0i128, m as u128)
                    } else {
                        ((m >> sh) as i128, (m & ((1u64 << sh) - 1)) as u128)
                    };
                    let mut q = q;
                    if sign == 1 && rem != 0 {
                        q += 1;
                    }
                    q
                };
                let n = n.clamp(-1_000_000, 1_000_000) as i64;
                Some(if sign == 1 { -n } else { n })
            }
        }
    }

    /// 0.82.0：精确有理数舍入 `|value| = m * 2^k` 到 IEEE-754 `bits` 位格式，
    /// rc = 0(RNE) / 1(RD) / 2(RU) / 3(RZ)，不依赖宿主浮点舍入模式。
    fn pack_scaled(bits: u8, sign: u8, m: u128, mut q: i64, rc: u8) -> u64 {
        let (p, eb) = if bits == 32 {
            (24i32, 8i32)
        } else {
            (53i32, 11i32)
        };
        let bias = (1i32 << (eb - 1)) - 1;
        let emin = 1 - bias;
        let emax = bias;
        let minq = (emin - (p - 1)) as i64;
        let sign_bit = (sign as u64) << (bits - 1);
        let inf_mask = sign_bit | ((((1i32 << eb) - 1) as u64) << (p - 1) as u32);
        let max_mask = inf_mask - 1;
        let h = Self::bit_length_u128(m) as i64 - 1 + q;
        if h > emax as i64 {
            let to_inf = rc == 0 || (rc == 1 && sign == 1) || (rc == 2 && sign == 0);
            return if to_inf { inf_mask } else { max_mask };
        }
        if h < minq - 1 {
            let to_zero = rc == 0 || (rc == 1 && sign == 0) || (rc == 2 && sign == 1) || rc == 3;
            return if to_zero { sign_bit } else { sign_bit | 1 };
        }
        let target_q = (h - (p - 1) as i64).max(minq);
        let (mut mant, rem, half) = if q >= target_q {
            (m << (q - target_q) as u32, 0u128, 0u128)
        } else {
            let sh = (target_q - q) as u32;
            let mm = m >> sh;
            let r = m & ((1u128 << sh) - 1);
            (mm, r, 1u128 << (sh - 1))
        };
        let up = match rc {
            0 => rem > half || (rem == half && half != 0 && (mant & 1) != 0),
            1 => sign == 1 && rem != 0,
            2 => sign == 0 && rem != 0,
            _ => false,
        };
        if up {
            mant += 1;
        }
        if mant >= (1u128 << p) {
            mant >>= 1;
            q = target_q + 1;
        } else {
            q = target_q;
        }
        if q + (p - 1) as i64 > emax as i64 {
            return inf_mask;
        }
        if q == minq && mant < (1u128 << (p - 1)) {
            return sign_bit | (mant as u64);
        }
        let biased_e = (q + (p - 1) as i64 + bias as i64) as u64;
        sign_bit | (biased_e << (p - 1) as u32) | ((mant as u64) & ((1u64 << (p - 1)) - 1))
    }

    /// 0.82.0：EVEX `VSCALEF*` 单 lane 精确缩放 `a * 2^floor(b)`，
    /// 特殊值按 AMD EPYC 9K65 10×10 真机矩阵核准（见 ADR 0082 / FVECT27）。
    fn scale_rounded(bits: u8, a: u64, b: u64, rc: u8) -> u64 {
        let (p, eb) = if bits == 32 {
            (24i32, 8i32)
        } else {
            (53i32, 11i32)
        };
        let frac_bits = (p - 1) as u32;
        let qbit = 1u64 << (p - 2) as u32;
        let inf_bits = (((1i32 << eb) - 1) as u64) << frac_bits;
        let qnan_indef = (1u64 << (bits - 1)) | inf_bits | qbit;
        let quiet = |v: u64| v | qbit;
        let (ka, sa, ma, ka2, fa) = Self::decode_fp(bits, a);
        let (kb, sb, _mb, _kb2, fb) = Self::decode_fp(bits, b);
        if ka == 3 && (fa & qbit) == 0 {
            return quiet(a);
        }
        if kb == 2 {
            if sb == 1 {
                return if ka == 2 {
                    qnan_indef
                } else if ka == 3 {
                    0
                } else {
                    (sa as u64) << (bits - 1)
                };
            }
            return match ka {
                3 => inf_bits,
                1 => qnan_indef,
                2 => a,
                _ => ((sa as u64) << (bits - 1)) | inf_bits,
            };
        }
        if ka == 3 {
            return quiet(a);
        }
        if kb == 3 && (fb & qbit) == 0 {
            return quiet(b);
        }
        if kb == 3 {
            return b;
        }
        let e = match Self::floor_fp_exp(bits, b) {
            Some(v) => v,
            None => return if (fb & qbit) == 0 { quiet(b) } else { b },
        };
        if ka == 1 || ka == 2 {
            return a;
        }
        Self::pack_scaled(bits, sa, ma as u128, ka2 + e, rc)
    }

    /// ADDSS/ADDSD/SUBSS/SUBSD/MULSS/MULSD/DIVSS/DIVSD/SQRTSS/SQRTSD。
    /// 用 f32/f64 的 IEEE-754 语义（RNE）运算，结果位模式写回低 lane，高位保留。
    fn exec_xmm_scalar_arith(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        bits: u8,
        kind: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("标量浮点算术 ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        // SQRT 为单源运算，不读目的寄存器旧值（0.49.0 修正：0.48.0 误用了旧值）。
        let lhs = if kind == 4 {
            0
        } else {
            match self.read_scalar_fp(mem, &Operand::Reg(reg), rip_next, bits) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            }
        };
        let rhs = match self.read_scalar_fp(mem, &rm, rip_next, bits) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let result = match Self::fp_lane(bits, kind, lhs, rhs) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        self.write_scalar_fp_low(reg, bits, result);
        Exec::Normal
    }

    /// 0.49.0 / WP3.7：SSE 打包浮点 ADD/SUB/MUL/DIV/SQRT。
    /// bits=32 → PS（4×f32，无前缀）；bits=64 → PD（2×f64，66 前缀）。
    /// 每个 lane 独立运算；SQRT 是单源（取 rm，忽略目的旧值）；结果写满 128 位。
    fn exec_xmm_packed_float(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        bits: u8,
        kind: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("打包浮点 ModRM 截断".into()),
        };
        let rhs = match self.read_xmm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let lhs = if kind == 4 { 0 } else { self.xmm[reg as usize] };
        let lanes = if bits == 32 { 4 } else { 2 };
        let mut out = 0u128;
        for lane in 0..lanes {
            let shift = lane * bits as usize;
            let a = ((lhs >> shift) & Self::xmm_lane_mask(bits as u32)) as u64;
            let b = ((rhs >> shift) & Self::xmm_lane_mask(bits as u32)) as u64;
            let r = match Self::fp_lane(bits, kind, a, b) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            };
            out |= (r as u128) << shift;
        }
        self.xmm[reg as usize] = out;
        Exec::Normal
    }

    // ---- 0.52.0 / WP3.7：SSE 打包/格式转换（CVT* 无整数源组）----
    // 真机探针（2026-12-20）确认：
    //   - 0F 5A 四路：无前缀 CVTPS2PD（m64→2×f64）、66 CVTPD2PS（m128→低 64 两位 f32，
    //     高 64 清零）、F3 CVTSS2SD（标量，高 64 保留）、F2 CVTSD2SS（标量，高 96 保留）；
    //   - 0F 5B 三路：无前缀 CVTDQ2PS（4×i32→4×f32）、66 CVTPS2DQ（RNE）、F3 CVTTPS2DQ（截断）；
    //   - 0F E6 三路：F3 CVTDQ2PD（低 2×i32→2×f64）、F2 CVTPD2DQ（RNE）、66 CVTTPD2DQ（截断）；
    //   - 非法前缀：F2 0F 5B 与无前缀 0F E6 真机 #UD → 显式 Fault（含 66 叠加的 F2 版本同样 #UD）；
    //   - NaN 传播：源 NaN → quiet(src)（quiet 位按目标格式；payload 左移/右移 29 位）；
    //   - 越界 / 无效 → 32 位整数 indefinite 0x8000_0000（RNE 与截断相同）；
    //   - CVTPS2PD 高 64 来自转换结果（不是保留目的旧值）；CVTPD2PS/CVTPD2DQ 高 64 清零；
    //   - 标量 CVTSS2SD/CVTSD2SS 只写低 lane，高 96/64 位保留；
    //   - CVTDQ2PS/CVTDQ2PD 写满 128 位（高 64 不含目的旧值）。

    /// 0.52.0：f32 → f64（精确；NaN quiet 后 payload 左移 29）。
    fn cvt_f32_to_f64(a: u32) -> u64 {
        let sign = ((a >> 31) as u64) << 63;
        let exp = (a >> 23) & 0xFF;
        let frac = a & 0x7F_FFFF;
        if exp == 0xFF {
            if frac == 0 {
                return sign | (0x7FFu64 << 52);
            }
            let q = (frac | 0x40_0000) as u64;
            return sign | (0x7FFu64 << 52) | (q << 29);
        }
        if exp == 0 {
            if frac == 0 {
                return sign;
            }
            let mut m = frac;
            let mut e: i32 = 1023 - 126;
            while m & 0x80_0000 == 0 {
                m <<= 1;
                e -= 1;
            }
            return sign | ((e as u64) << 52) | (((m & 0x7F_FFFF) as u64) << 29);
        }
        sign | (((exp as u64) + 896) << 52) | ((frac as u64) << 29)
    }

    /// 0.52.0：f64 → f32（RNE；次正规/溢出→inf；NaN quiet 后 payload 右移 29）。
    fn cvt_f64_to_f32(a: u64) -> u32 {
        let sign = ((a >> 63) as u32) << 31;
        let exp = ((a >> 52) & 0x7FF) as u32;
        let frac = a & 0xF_FFFF_FFFF_FFFF;
        if exp == 0x7FF {
            if frac == 0 {
                return sign | 0x7F80_0000;
            }
            let q = (frac | (1u64 << 51)) >> 29;
            let mut q32 = q as u32;
            if q32 & 0x7F_FFFF == 0 {
                q32 |= 0x40_0000;
            }
            return sign | 0x7F80_0000 | (q32 & 0x7F_FFFF);
        }
        let (mut e, m): (i32, u64) = if exp == 0 {
            if frac == 0 {
                return sign;
            }
            (-1022, frac)
        } else {
            (exp as i32 - 1023, frac | (1u64 << 52))
        };
        if e > 127 {
            return sign | 0x7F80_0000;
        }
        if e >= -126 {
            let low = m & ((1u64 << 29) - 1);
            let mut keep = m >> 29; // 24 位：bit23 是隐含 1
            let half = 1u64 << 28;
            if low > half || (low == half && (keep & 1) != 0) {
                keep += 1;
            }
            if keep == (1u64 << 24) {
                keep >>= 1;
                e += 1;
                if e > 127 {
                    return sign | 0x7F80_0000;
                }
            }
            return sign | (((e + 127) as u32) << 23) | ((keep as u32) & 0x7F_FFFF);
        }
        let shift = -149 - (e - 52);
        if shift >= 64 {
            return sign;
        }
        let mut k = m >> shift;
        let rem = m & ((1u64 << shift) - 1);
        let half = 1u64 << (shift - 1);
        if rem > half || (rem == half && (k & 1) != 0) {
            k += 1;
        }
        if k == (1u64 << 23) {
            return sign | (1u32 << 23);
        }
        sign | ((k as u32) & 0x7F_FFFF)
    }

    /// 0.52.0：f32 → i32（RNE 或向零截断）；越界/NaN → 0x8000_0000。
    fn cvt_f32_to_i32(a: u32, trunc: bool) -> u32 {
        let sign = (a >> 31) & 1;
        let exp = (a >> 23) & 0xFF;
        let frac = a & 0x7F_FFFF;
        if exp == 0xFF {
            return 0x8000_0000;
        }
        if exp == 0 {
            return 0;
        }
        let e = exp as i32 - 127;
        if e >= 31 {
            return 0x8000_0000;
        }
        if e < -1 {
            return 0;
        }
        if e == -1 {
            // 0.53.0 / REG-014：|x| ∈ [0.5,1.0) 时只有恰为 0.5（frac==0）才 ties-to-even 到 0；
            // 任何 >0.5 的值（frac!=0）RNE 都到 ±1。0.52.0 误以 frac<0x40_0000 判 0。
            if trunc || frac == 0 {
                return 0;
            }
            return if sign == 1 { u32::MAX } else { 1 };
        }
        let m = (frac | 0x80_0000) as u64;
        let shift = 23 - e;
        let (mut v, rem, half): (u64, u64, u64) = if shift > 0 {
            let s = shift as u32;
            (m >> s, m & ((1u64 << s) - 1), 1u64 << (s - 1))
        } else {
            (m << ((-shift) as u32), 0, 0)
        };
        if !trunc && shift > 0 && (rem > half || (rem == half && (v & 1) != 0)) {
            v += 1;
        }
        if sign == 1 {
            if v > 0x8000_0000 {
                return 0x8000_0000;
            }
            return (-(v as i64)) as u32;
        }
        if v > 0x7FFF_FFFF {
            return 0x8000_0000;
        }
        v as u32
    }

    /// 0.52.0：f64 → i32（RNE 或向零截断）；越界/NaN → 0x8000_0000。
    fn cvt_f64_to_i32(a: u64, trunc: bool) -> u32 {
        let sign = (a >> 63) as u32;
        let exp = ((a >> 52) & 0x7FF) as i32;
        let frac = a & 0xF_FFFF_FFFF_FFFF;
        if exp == 0x7FF {
            return 0x8000_0000;
        }
        if exp == 0 {
            return 0;
        }
        let e = exp - 1023;
        if e >= 31 {
            return 0x8000_0000;
        }
        if e < -1 {
            return 0;
        }
        if e == -1 {
            // 0.53.0 / REG-014：同 f32 修正：只有恰为 ±0.5（frac==0）ties-to-even 到 0。
            if trunc || frac == 0 {
                return 0;
            }
            return if sign == 1 { u32::MAX } else { 1 };
        }
        let m = frac | (1u64 << 52);
        let shift = 52 - e;
        let (mut v, rem, half): (u64, u64, u64) = if shift > 0 {
            let s = shift as u32;
            (m >> s, m & ((1u64 << s) - 1), 1u64 << (s - 1))
        } else {
            (m << ((-shift) as u32), 0, 0)
        };
        if !trunc && shift > 0 && (rem > half || (rem == half && (v & 1) != 0)) {
            v += 1;
        }
        if sign == 1 {
            if v > 0x8000_0000 {
                return 0x8000_0000;
            }
            return (-(v as i64)) as u32;
        }
        if v > 0x7FFF_FFFF {
            return 0x8000_0000;
        }
        v as u32
    }

    /// 0.52.0：i32（按有符号 32 位）→ f32 RNE。
    fn cvt_i32_to_f32(a: u32) -> u32 {
        if a == 0 {
            return 0;
        }
        let sign = (a >> 31) & 1;
        let mag: u64 = if sign == 1 {
            (a as i32).wrapping_neg() as u32 as u64
        } else {
            a as u64
        };
        let mut bl = 63 - mag.leading_zeros() as i32; // 0..31（mag < 2^32，高位 0）
        let mut mant: u64;
        if bl <= 23 {
            mant = mag << (23 - bl);
        } else {
            let shift = (bl - 23) as u32;
            mant = mag >> shift;
            let rem = mag & ((1u64 << shift) - 1);
            let half = 1u64 << (shift - 1);
            if rem > half || (rem == half && (mant & 1) != 0) {
                mant += 1;
                if mant == (1u64 << 24) {
                    mant >>= 1;
                    bl += 1;
                }
            }
        }
        (sign << 31) | (((bl + 127) as u32) << 23) | ((mant as u32) & 0x7F_FFFF)
    }

    /// 0.52.0：i32（按有符号 32 位）→ f64 精确。
    fn cvt_i32_to_f64(a: u32) -> u64 {
        if a == 0 {
            return 0;
        }
        let sign = ((a >> 31) as u64) << 63;
        let mag: u64 = if a >> 31 == 1 {
            (a as i32).wrapping_neg() as u32 as u64
        } else {
            a as u64
        };
        let bl = 63 - mag.leading_zeros() as u64;
        let mant = (mag << (52 - bl)) & 0xF_FFFF_FFFF_FFFF;
        sign | ((bl + 1023) << 52) | mant
    }

    /// 0.53.0：f32 → i64（RNE 或向零截断）；越界/NaN → 0x8000_0000_0000_0000。
    fn cvt_f32_to_i64(a: u32, trunc: bool) -> u64 {
        let sign = (a >> 31) & 1;
        let exp = (a >> 23) & 0xFF;
        let frac = a & 0x7F_FFFF;
        if exp == 0xFF {
            return 0x8000_0000_0000_0000;
        }
        if exp == 0 {
            return 0;
        }
        let e = exp as i32 - 127;
        if e >= 63 {
            // -2^63 的位模式与 indefinite 相同（0x8000...），一并由这里返回。
            return 0x8000_0000_0000_0000;
        }
        if e < -1 {
            return 0;
        }
        if e == -1 {
            if trunc || frac == 0 {
                return 0;
            }
            return if sign == 1 { (-1i64) as u64 } else { 1 };
        }
        let m = (frac | 0x80_0000) as u64;
        let shift = 23 - e;
        let (mut v, rem, half): (u64, u64, u64) = if shift > 0 {
            let s = shift as u32;
            (m >> s, m & ((1u64 << s) - 1), 1u64 << (s - 1))
        } else {
            (m << ((-shift) as u32), 0, 0)
        };
        if !trunc && shift > 0 && (rem > half || (rem == half && (v & 1) != 0)) {
            v += 1;
        }
        if sign == 1 {
            v.wrapping_neg()
        } else if v > 0x7FFF_FFFF_FFFF_FFFF {
            0x8000_0000_0000_0000
        } else {
            v
        }
    }

    /// 0.53.0：f64 → i64（RNE 或向零截断）；越界/NaN → 0x8000_0000_0000_0000。
    fn cvt_f64_to_i64(a: u64, trunc: bool) -> u64 {
        let sign = (a >> 63) as u32;
        let exp = ((a >> 52) & 0x7FF) as i32;
        let frac = a & 0xF_FFFF_FFFF_FFFF;
        if exp == 0x7FF {
            return 0x8000_0000_0000_0000;
        }
        if exp == 0 {
            return 0;
        }
        let e = exp - 1023;
        if e >= 63 {
            return 0x8000_0000_0000_0000;
        }
        if e < -1 {
            return 0;
        }
        if e == -1 {
            if trunc || frac == 0 {
                return 0;
            }
            return if sign == 1 { (-1i64) as u64 } else { 1 };
        }
        let m = frac | (1u64 << 52);
        let shift = 52 - e;
        let (mut v, rem, half): (u64, u64, u64) = if shift > 0 {
            let s = shift as u32;
            (m >> s, m & ((1u64 << s) - 1), 1u64 << (s - 1))
        } else {
            (m << ((-shift) as u32), 0, 0)
        };
        if !trunc && shift > 0 && (rem > half || (rem == half && (v & 1) != 0)) {
            v += 1;
        }
        if sign == 1 {
            v.wrapping_neg()
        } else if v > 0x7FFF_FFFF_FFFF_FFFF {
            0x8000_0000_0000_0000
        } else {
            v
        }
    }

    /// 0.53.0：i64（按有符号 64 位）→ f32 RNE。
    fn cvt_i64_to_f32(a: u64) -> u32 {
        if a == 0 {
            return 0;
        }
        let sign = (a >> 63) & 1;
        let mag: u64 = if sign == 1 { a.wrapping_neg() } else { a };
        let mut bl = 63 - mag.leading_zeros() as i32;
        let mut mant: u64;
        if bl <= 23 {
            mant = mag << (23 - bl);
        } else {
            let shift = (bl - 23) as u32;
            mant = mag >> shift;
            let rem = mag & ((1u64 << shift) - 1);
            let half = 1u64 << (shift - 1);
            if rem > half || (rem == half && (mant & 1) != 0) {
                mant += 1;
                if mant == (1u64 << 24) {
                    mant >>= 1;
                    bl += 1;
                }
            }
        }
        ((sign as u32) << 31) | (((bl + 127) as u32) << 23) | ((mant as u32) & 0x7F_FFFF)
    }

    /// 0.53.0：i64（按有符号 64 位）→ f64 RNE。
    fn cvt_i64_to_f64(a: u64) -> u64 {
        if a == 0 {
            return 0;
        }
        let sign = a >> 63;
        let mag: u64 = if sign == 1 { a.wrapping_neg() } else { a };
        let mut bl = 63 - mag.leading_zeros() as u64;
        let mut m: u64;
        if bl <= 52 {
            m = mag << (52 - bl);
        } else {
            let shift = (bl - 52) as u32;
            m = mag >> shift;
            let rem = mag & ((1u64 << shift) - 1);
            let half = 1u64 << (shift - 1);
            if rem > half || (rem == half && (m & 1) != 0) {
                m += 1;
                if m == (1u64 << 53) {
                    m >>= 1;
                    bl += 1;
                }
            }
        }
        (sign << 63) | ((bl + 1023) << 52) | (m & 0xF_FFFF_FFFF_FFFF)
    }

    /// 0.52.0：0F 5A 四路分派：PS→PD 打包 / PD→PS 打包 / SS→SD 标量 / SD→SS 标量。
    /// kind: 0=cvtps2pd, 1=cvtpd2ps, 2=cvtss2sd, 3=cvtsd2ss（按 rep/opsize16 决定）。
    fn exec_xmm_cvt_pd(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        kind: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("CVT 5A ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        match kind {
            0 => {
                // CVTPS2PD xmm1, xmm2/m64：源低 64 位两位 f32 → 目的两位 f64（写满 128 位）
                let s64 = match self.read_scalar_fp(mem, &rm, rip_next, 64) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                let lo = Self::cvt_f32_to_f64(s64 as u32);
                let hi = Self::cvt_f32_to_f64((s64 >> 32) as u32);
                self.xmm[reg as usize] = (lo as u128) | ((hi as u128) << 64);
            }
            1 => {
                // CVTPD2PS xmm1, xmm2/m128：2×f64 → 2×f32 写低 64 位，高 64 清零
                let src = match self.read_xmm(mem, &rm, rip_next) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                let lo = Self::cvt_f64_to_f32(src as u64) as u64;
                let hi = Self::cvt_f64_to_f32((src >> 64) as u64) as u64;
                self.xmm[reg as usize] = (lo | (hi << 32)) as u128;
            }
            2 => {
                // CVTSS2SD xmm1, xmm2/m32：低 f32 → f64，写低 64 位，高 64 保留
                let s = match self.read_scalar_fp(mem, &rm, rip_next, 32) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                let r = Self::cvt_f32_to_f64(s as u32);
                self.xmm[reg as usize] =
                    (self.xmm[reg as usize] & !0xffff_ffff_ffff_ffffu128) | (r as u128);
            }
            _ => {
                // CVTSD2SS xmm1, xmm2/m64：低 f64 → f32，写低 32 位，高 96 保留
                let s = match self.read_scalar_fp(mem, &rm, rip_next, 64) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                let r = Self::cvt_f64_to_f32(s);
                self.write_scalar_fp_low(reg, 32, r as u64);
            }
        }
        Exec::Normal
    }

    /// 0.52.0：0F 5B 三路：无前缀 CVTDQ2PS（i32×4→f32×4）/ 66 CVTPS2DQ（RNE）/
    /// F3 CVTTPS2DQ（截断）。每 lane 独立；写满 128 位（高 64 来自转换结果，无保留）。
    fn exec_xmm_cvt_dq(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        kind: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("CVT 5B ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let src = match self.read_xmm(mem, &rm, rip_next) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let mut out = 0u128;
        for lane in 0..4 {
            let shift = lane * 32;
            let w = ((src >> shift) & 0xffff_ffff) as u32;
            let r: u32 = match kind {
                0 => Self::cvt_i32_to_f32(w),        // CVTDQ2PS
                1 => Self::cvt_f32_to_i32(w, false), // CVTPS2DQ（RNE）
                _ => Self::cvt_f32_to_i32(w, true),  // CVTTPS2DQ（截断）
            };
            out |= (r as u128) << shift;
        }
        self.xmm[reg as usize] = out;
        Exec::Normal
    }

    /// 0.52.0：0F E6 三路：F3 CVTDQ2PD（低 2×i32 → 2×f64，写满 128 位）/
    /// F2 CVTPD2DQ（RNE，写低 64 位、高 64 清零）/ 66 CVTTPD2DQ（截断，同写宽）。
    fn exec_xmm_cvt_e6(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        kind: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("CVT E6 ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        if kind == 0 {
            // CVTDQ2PD xmm1, xmm2/m64：只读低 64 位（2×i32）
            let s64 = match self.read_scalar_fp(mem, &rm, rip_next, 64) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            };
            let lo = Self::cvt_i32_to_f64(s64 as u32);
            let hi = Self::cvt_i32_to_f64((s64 >> 32) as u32);
            self.xmm[reg as usize] = (lo as u128) | ((hi as u128) << 64);
            return Exec::Normal;
        }
        // F2/F3：源 xmm2/m128 是 2×f64
        let src = match self.read_xmm(mem, &rm, rip_next) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let a = src as u64;
        let b = (src >> 64) as u64;
        let r0 = Self::cvt_f64_to_i32(a, kind == 2);
        let r1 = Self::cvt_f64_to_i32(b, kind == 2);
        // 低 64 位两位 i32，高 64 清零
        self.xmm[reg as usize] = ((r0 as u64) | ((r1 as u64) << 32)) as u128;
        Exec::Normal
    }

    /// 0.53.0：F3/F2 0F 2A —— CVTSI2SS/CVTSI2SD xmm, r/m32|r/m64（REX.W 选 64 位源）。
    /// 关键：ModRM 的 rm（mod=3）是 **GPR** 而非 XMM；reg 才是目的 XMM。
    /// 只写目的 XMM 低 32/64 位，高 96/64 位保留；整数按有符号解释，RNE 舍入。
    fn exec_xmm_cvt_int_to_fp(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        bits: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("CVTSI2S* ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let src_w: u8 = if rex & 8 != 0 { 64 } else { 32 };
        // read_op 对 Operand::Reg 走 GPR 读取（不是 XMM）；内存按 src_w 字节读。
        let raw = match self.read_op(mem, &rm, rip_next, src_w) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(format!("CVTSI2S* 源读取失败: {e}")),
        };
        if bits == 32 {
            let r = if src_w == 64 {
                Self::cvt_i64_to_f32(raw)
            } else {
                Self::cvt_i32_to_f32(raw as u32)
            };
            self.write_scalar_fp_low(reg, 32, r as u64);
        } else {
            let r = if src_w == 64 {
                Self::cvt_i64_to_f64(raw)
            } else {
                Self::cvt_i32_to_f64(raw as u32)
            };
            self.write_scalar_fp_low(reg, 64, r);
        }
        Exec::Normal
    }

    /// 0.53.0：F3/F2 0F 2C/2D —— CVT(T)SS2SI/CVT(T)SD2SI r32|r64, xmm/m32|m64。
    /// 关键：ModRM 的 reg 是 **GPR** 目的（r32 写清零高 32），rm（mod=3）是 XMM 源。
    /// trunc=true 为 CVTT（向零截断），false 为 CVT（RNE）。
    fn exec_xmm_cvt_fp_to_int(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        src_bits: u8,
        trunc: bool,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("CVT*2SI ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let raw = match self.read_scalar_fp(mem, &rm, rip_next, src_bits) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(format!("CVT*2SI 源读取失败: {e}")),
        };
        let dst_w: u8 = if rex & 8 != 0 { 64 } else { 32 };
        let r: u64 = match (src_bits, dst_w) {
            (32, 32) => Self::cvt_f32_to_i32(raw as u32, trunc) as u64,
            (32, _) => Self::cvt_f32_to_i64(raw as u32, trunc),
            (_, 32) => Self::cvt_f64_to_i32(raw, trunc) as u64,
            _ => Self::cvt_f64_to_i64(raw, trunc),
        };
        self.set_reg(reg as usize, dst_w, r);
        Exec::Normal
    }

    // ---- 0.50.0 / WP3.7：SSE 浮点位逻辑与极值（MIN/MAX）----
    // 真机探针（2026-12-19）确认：
    //   - 0F 54/55/56/57 只有无前缀（PS）与 66（PD）合法；F2/F3 前缀在真机 #UD；
    //   - 逻辑运算按 128 位逐位执行，NaN（含 SNaN）按位传递、不 quiet；
    //   - MIN/MAX：任一源为 NaN（含 SNaN）或两源均为 ±0 → 返回**源2（rm）原样位
    //     模式，不 quiet**；否则取较小/较大值，等值也返回源2；
    //   - 标量 MINSS/MINSD/MAXSS/MAXSD 只写低 32/64 位，高位保留；
    //   - 66+F3 同时出现时 F3 胜出（与 0F 58 既有分派一致，真机行为已探针确认）。

    /// 0.50.0：SSE 浮点按位逻辑（ANDPS/PD、ANDNPS/PD、ORPS/PD、XORPS/PD）。
    /// `op` 是 0F 后的第二 opcode 字节：54=AND、55=ANDN(~dest & src)、
    /// 56=OR、57=XOR。整 128 位按位，不区分数值/NaN。
    fn exec_xmm_fp_logic(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        op: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("浮点逻辑 ModRM 截断".into()),
        };
        let rhs = match self.read_xmm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let lhs = self.xmm[reg as usize];
        let out = match op {
            0x54 => lhs & rhs,  // ANDPS/ANDPD
            0x55 => !lhs & rhs, // ANDNPS/ANDNPD：~dest & src（源是 rm）
            0x56 => lhs | rhs,  // ORPS/ORPD
            _ => lhs ^ rhs,     // XORPS/XORPD（op 已限定在 54..=57）
        };
        self.xmm[reg as usize] = out;
        Exec::Normal
    }

    /// 0.50.0：MIN/MAX 单 lane。条件优先于比较：任一源 NaN 或两源同为 ±0
    /// → 返回源2（b）原样位模式（真机探针：SNaN 作为源2 也原样返回，不 quiet）。
    fn fp_minmax_lane(bits: u8, a: u64, b: u64, is_max: bool) -> u64 {
        if bits == 32 {
            let x = a as u32;
            let y = b as u32;
            let is_nan = |v: u32| (v & 0x7fff_ffff) > 0x7f80_0000;
            let is_zero = |v: u32| v & 0x7fff_ffff == 0;
            if is_nan(x) || is_nan(y) || (is_zero(x) && is_zero(y)) {
                return y as u64;
            }
            let fx = f32::from_bits(x);
            let fy = f32::from_bits(y);
            let pick_a = if is_max { fx > fy } else { fx < fy };
            if pick_a {
                x as u64
            } else {
                y as u64
            }
        } else {
            let x = a;
            let y = b;
            let is_nan = |v: u64| (v & 0x7fff_ffff_ffff_ffff) > 0x7ff0_0000_0000_0000;
            let is_zero = |v: u64| v & 0x7fff_ffff_ffff_ffff == 0;
            if is_nan(x) || is_nan(y) || (is_zero(x) && is_zero(y)) {
                return y;
            }
            let fx = f64::from_bits(x);
            let fy = f64::from_bits(y);
            let pick_a = if is_max { fx > fy } else { fx < fy };
            if pick_a {
                x
            } else {
                y
            }
        }
    }

    /// 0.50.0：MIN/MAX 四路形态。`bits`=32/64；`scalar` 决定标量（写低 lane、
    /// 保留高位）还是打包（4×f32 / 2×f64 写满 128 位）。
    fn exec_xmm_minmax(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        spec: (u8, bool, bool), // (bits, is_max, scalar)
    ) -> Exec {
        let (bits, is_max, scalar) = spec;
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("浮点极值 ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        if scalar {
            let lhs = match self.read_scalar_fp(mem, &Operand::Reg(reg), rip_next, bits) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            };
            let rhs = match self.read_scalar_fp(mem, &rm, rip_next, bits) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            };
            let r = Self::fp_minmax_lane(bits, lhs, rhs, is_max);
            self.write_scalar_fp_low(reg, bits, r);
        } else {
            let rhs = match self.read_xmm(mem, &rm, rip_next) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            };
            let lhs = self.xmm[reg as usize];
            let mask = Self::xmm_lane_mask(bits as u32);
            let lanes = if bits == 32 { 4 } else { 2 };
            let mut out = 0u128;
            for lane in 0..lanes {
                let shift = lane * bits as usize;
                let a = ((lhs >> shift) & mask) as u64;
                let b = ((rhs >> shift) & mask) as u64;
                let r = Self::fp_minmax_lane(bits, a, b, is_max);
                out |= (r as u128) << shift;
            }
            self.xmm[reg as usize] = out;
        }
        Exec::Normal
    }

    // ---- 0.51.0 / WP3.7：SSE 浮点比较（CMPPS/PD/SS/SD、UCOMI/COMI）----
    // 真机探针（2026-12-20）确认：
    //   - 0F C2 四路 mandatory-prefix：无前缀 PS / 66 PD / F3 SS / F2 SD；
    //     imm8 只有低 3 位生效，bit3..7 真机忽略（0xf8–0xff 不 SIGILL）；
    //   - 0F 2E/2F 只有无前缀（UCOMISS/COMISS）与 66（UCOMISD/COMISD）合法，
    //     F2/F3（含 66+F2/F3）真机 #UD → 显式 Fault；
    //   - CMP 写所有/e 全 1、假全 0（整 lane）；标量只写低 32/64 位、高 96/64 保留；
    //   - UCOMI/COMI 写 ZF/PF/CF（OF=SF=AF=0）：无序 ZF=PF=CF=1、大于全 0、
    //     小于 CF=1、等于 ZF=1；本解释器无异常模型，COMI 与 UCOMI 同行为（文档明示）。

    /// 0.51.0：CMP 谓词求值（Intel SDM 表 3-1 的低 3 位）。
    /// `is_nan(x)`/`is_nan(y)` 为 NaN 判定；小于/等于由调用方按位宽给出。
    /// 谓词 1/2（LT/LE）在任一源 NaN 时为假；4/5/6 是 0/1/2 的逻辑非；3=UNORD、7=ORD。
    fn fp_cmp_pred(pred: u8, is_nan_x: bool, is_nan_y: bool, lt: bool, eq: bool) -> bool {
        match pred & 7 {
            0 => eq && !is_nan_x && !is_nan_y,
            1 => lt && !is_nan_x && !is_nan_y,
            2 => (lt || eq) && !is_nan_x && !is_nan_y,
            3 => is_nan_x || is_nan_y,
            4 => !(eq && !is_nan_x && !is_nan_y),
            5 => !(lt && !is_nan_x && !is_nan_y),
            6 => is_nan_x || is_nan_y || (!lt && !eq),
            _ => !(is_nan_x || is_nan_y),
        }
    }

    /// 0.51.0：CMPPS/CMPPD（打包）与 CMPSS/CMPSD（标量）共用。
    /// `bits`=32/64，`scalar`=true 时只写低 lane、高位保留。`imm` 低 3 位是谓词；
    /// 真机忽略高位（探针 0xf8–0xff 不 #UD），这里同样 `& 7`。
    fn exec_xmm_cmp(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        spec: (u8, bool), // (bits, scalar)
    ) -> Exec {
        let (bits, scalar) = spec;
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("浮点比较 ModRM 截断".into()),
        };
        let imm = match c.u8() {
            Some(v) => v,
            None => return Exec::Fault("浮点比较 imm8 截断".into()),
        };
        let pred = imm & 7;
        let rip_next = start.wrapping_add(c.p as u64);
        let mask = Self::xmm_lane_mask(bits as u32);
        if scalar {
            let lhs = match self.read_scalar_fp(mem, &Operand::Reg(reg), rip_next, bits) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            };
            let rhs = match self.read_scalar_fp(mem, &rm, rip_next, bits) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            };
            let r = if bits == 32 {
                Self::fp_cmp_lane32(pred, lhs as u32, rhs as u32) as u64
            } else {
                Self::fp_cmp_lane64(pred, lhs, rhs)
            };
            self.write_scalar_fp_low(reg, bits, r & mask as u64);
        } else {
            let rhs = match self.read_xmm(mem, &rm, rip_next) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            };
            let lhs = self.xmm[reg as usize];
            let lanes = if bits == 32 { 4 } else { 2 };
            let mut out = 0u128;
            for lane in 0..lanes {
                let shift = lane * bits as usize;
                let a = ((lhs >> shift) & mask) as u64;
                let b = ((rhs >> shift) & mask) as u64;
                let r = if bits == 32 {
                    Self::fp_cmp_lane32(pred, a as u32, b as u32) as u64
                } else {
                    Self::fp_cmp_lane64(pred, a, b)
                };
                out |= (r as u128) << shift;
            }
            self.xmm[reg as usize] = out;
        }
        Exec::Normal
    }

    fn fp_cmp_lane32(pred: u8, a: u32, b: u32) -> u32 {
        let is_nan = |v: u32| (v & 0x7fff_ffff) > 0x7f80_0000;
        let (nx, ny) = (is_nan(a), is_nan(b));
        let (x, y) = (f32::from_bits(a), f32::from_bits(b));
        let ok = Self::fp_cmp_pred(pred, nx, ny, x < y, x == y);
        if ok {
            0xffff_ffff
        } else {
            0
        }
    }

    fn fp_cmp_lane64(pred: u8, a: u64, b: u64) -> u64 {
        let is_nan = |v: u64| (v & 0x7fff_ffff_ffff_ffff) > 0x7ff0_0000_0000_0000;
        let (nx, ny) = (is_nan(a), is_nan(b));
        let (x, y) = (f64::from_bits(a), f64::from_bits(b));
        let ok = Self::fp_cmp_pred(pred, nx, ny, x < y, x == y);
        if ok {
            u64::MAX
        } else {
            0
        }
    }

    /// 0.51.0：UCOMISS/UCOMISD/COMISS/COMISD。`bits`=32/64。
    /// 写 ZF/PF/CF（OF=SF=AF=0，与真机探针一致），不写任何 XMM/GPR。
    fn exec_xmm_ucomi(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        bits: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("UCOMI/COMI ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let lhs = match self.read_scalar_fp(mem, &Operand::Reg(reg), rip_next, bits) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let rhs = match self.read_scalar_fp(mem, &rm, rip_next, bits) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        self.ucomi_flags(lhs, rhs, bits);
        Exec::Normal
    }

    /// UCOMI 公共：按 bits=32/64 比较两标量值并写 ZF/PF/CF（OF/SF/AF=0，保留其他位）。
    fn ucomi_flags(&mut self, lhs: u64, rhs: u64, bits: u8) {
        let is_nan = if bits == 32 {
            |v: u64| (v as u32 & 0x7fff_ffff) > 0x7f80_0000
        } else {
            |v: u64| (v & 0x7fff_ffff_ffff_ffff) > 0x7ff0_0000_0000_0000
        };
        let (x, y) = if bits == 32 {
            (
                f32::from_bits(lhs as u32) as f64,
                f32::from_bits(rhs as u32) as f64,
            )
        } else {
            (f64::from_bits(lhs), f64::from_bits(rhs))
        };
        let mut f = 0u64;
        if is_nan(lhs) || is_nan(rhs) {
            f |= ZF | PF | CF;
        } else if x == y {
            f |= ZF;
        } else if x < y {
            f |= CF;
        }
        self.flags = (self.flags & !(ZF | PF | CF | OF | SF | AF)) | f;
    }

    /// 0.61.0 / WP3.7：解析 VEX 前缀（`C4` 3 字节 / `C5` 2 字节）并读 VEX 后 opcode。
    ///
    /// 返回 `(prefix, opcode)`；截断或非法 map（mmmmm=0/4..31）→ Fault。
    /// 2 字节 `C5` 隐含 map=0F（1）、W=0、X=B 反转位=1（即不扩展）。
    fn parse_vex(&mut self, op: u8, c: &mut Code<'_>) -> Result<(VexPrefix, u8), Exec> {
        let (r, x, b, map, w, vvvv, l, pp) = if op == 0xc5 {
            let byte = match c.u8() {
                Some(v) => v,
                None => return Err(Exec::Fault("VEX2 截断".into())),
            };
            // C5 无 X/B 位：对应「不扩展」→ 反转位为 1（与 0.57.0 原实现 x=true, b=true 一致）。
            (
                (byte >> 7) & 1,
                1u8,
                1u8,
                1u8,
                false,
                (!byte >> 3) & 0xf,
                byte & 0x4 != 0,
                byte & 0x3,
            )
        } else {
            let byte1 = match c.u8() {
                Some(v) => v,
                None => return Err(Exec::Fault("VEX3 byte1 截断".into())),
            };
            let byte2 = match c.u8() {
                Some(v) => v,
                None => return Err(Exec::Fault("VEX3 byte2 截断".into())),
            };
            (
                (byte1 >> 7) & 1,
                (byte1 >> 6) & 1,
                (byte1 >> 5) & 1,
                byte1 & 0x1f,
                byte2 & 0x80 != 0,
                (!byte2 >> 3) & 0xf,
                byte2 & 0x4 != 0,
                byte2 & 0x3,
            )
        };
        if !(1..=3).contains(&map) {
            return Err(Exec::Fault(format!("VEX map={map} 非法（#UD）")));
        }
        let op2 = match c.u8() {
            Some(v) => v,
            None => return Err(Exec::Fault("VEX 后缺 opcode".into())),
        };
        // R/X/B 是反转位：0 = 扩展 +8。先取 REX 位（bit2=R/bit1=X/bit0=B，0=无扩展），
        // 再存成「0/1 是否扩展」三字段，`VexPrefix::rex()` 负责重新组装成 REX 形状。
        let rex = ((r ^ 1) << 2) | ((x ^ 1) << 1) | (b ^ 1);
        Ok((
            VexPrefix {
                r: (rex >> 2) & 1,
                x: (rex >> 1) & 1,
                b: rex & 1,
                vvvv,
                w,
                l,
                map,
                pp,
            },
            op2,
        ))
    }

    /// 0.72.0 / WP3.7：解析 EVEX 4 字节前缀（`62 P0 P1 P2` + opcode）。
    /// 截断 → Fault；其余合法性由 `exec_evex` 统一判定并留痕 `unsupported_opcodes`。
    fn parse_evex(c: &mut Code<'_>) -> Result<(EvexPrefix, u8), Exec> {
        let p0 = match c.u8() {
            Some(v) => v,
            None => return Err(Exec::Fault("EVEX P0 截断".into())),
        };
        let p1 = match c.u8() {
            Some(v) => v,
            None => return Err(Exec::Fault("EVEX P1 截断".into())),
        };
        let p2 = match c.u8() {
            Some(v) => v,
            None => return Err(Exec::Fault("EVEX P2 截断".into())),
        };
        let op2 = match c.u8() {
            Some(v) => v,
            None => return Err(Exec::Fault("EVEX 后缺 opcode".into())),
        };
        Ok((
            EvexPrefix {
                p0,
                r: (p0 >> 7) & 1,
                x: (p0 >> 6) & 1,
                b: (p0 >> 5) & 1,
                r_prime: (p0 >> 4) & 1,
                map: p0 & 0x0f,
                p1_bit2: p1 & 0x04 != 0,
                vvvv: (!p1 >> 3) & 0xf,
                w: p1 & 0x80 != 0,
                pp: p1 & 0x3,
                z: p2 & 0x80 != 0,
                ll: (p2 >> 5) & 0x3,
                bcast: p2 & 0x10 != 0,
                vp: p2 & 0x08 != 0,
                aaa: p2 & 0x7,
            },
            op2,
        ))
    }

    /// 0.72.0 / 0.73.0 / 0.74.0 / 0.78.0 / 0.79.0 / 0.80.0 / WP3.7：EVEX 前缀 + AVX-512 128/256/512 位浮点算术子集。
    ///
    /// 真机标定（AMD EPYC 9K65，详见 ADR 0072 / 0073）：
    /// - 0.72.0 打包：`58/5C/59/5E/5D/5F` × `pp=0,W=0`（PS，32 位 lane）/
    ///   `pp=1,W=1`（PD，64 位 lane）× `L'L=00/01`；无广播、无写掩码；
    /// - 0.73.0 标量：`pp=2,W=0`（SS，32 位）/`pp=3,W=1`（SD，64 位），仅 `L'L=00`、
    ///   仅寄存器或 m32/m64 内存源；仅写低 32/64 位，XMM[127:bits] 取自第一源，
    ///   YMM 高半清零；
    /// - 0.73.0 广播：`b=1` 且内存源，从 `[rsi]` 读 4/8 字节并广播至全部 lane；
    ///   `b=1` 且 `mod=3` 时真机忽略 b 位，按普通寄存器源打包执行；
    /// - 真机 #UD：`pp/W` 错配（含标量 pp=2/3 且 b=1）、`P1 bit2=0`、`L'L=11`、
    ///   `z=1 且 aaa=0`、`map≠0F`、EVEX 前叠加 REX/66/F2/F3；
    /// - 0.78.0：`L'L=10`（512 位 ZMM）打包 PS/PD 已实现（含写掩码/归零/广播
    ///   `{1to16}`/`{1to8}`，见 ADR 0078 / FVECT23）；
    /// - 0.79.0：标量 SS/SD（`pp=2/3`）扩展到 `L'L=01/10`（256/512 位向量长度），
    ///   真机核准：低 32/64 位按 `k[aaa]` bit0 合并/归零，XMM[127:bits] 取自第一源，
    ///   ZMM[511:128] 清零、EFLAGS 保持（见 ADR 0079 / FVECT24）；
    /// - 0.80.0：32 寄存器扩展（`P0` 任意 R/X/B/R'、`V'=0` 对应 vvvv16..31）已实现，
    ///   此前「`P0≠0xF1` / `V'=0` 合法超子集」负例相应收口（见 ADR 0080 / FVECT25）；
    /// - 真机合法但超出本子集（同样显式 Fault + `unsupported_opcodes` 留痕，不宣称
    ///   #UD）：标量 `b=1` 寄存器源（真机忽略 b 位）、EVEX 整数/洗牌/转换/map≠0F；
    /// - 语义复用 `fp_lane` / `fp_minmax_lane`；双源不改写，不写 EFLAGS。
    fn exec_evex(&mut self, c: &mut Code<'_>, mem: &mut GuestMemory, start: u64) -> Exec {
        let (evex, op2) = match Self::parse_evex(c) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let reject = |cpu: &mut Self, msg: String| -> Exec {
            cpu.unsupported_opcodes.insert(0x0f00 | op2 as u16);
            Exec::Fault(msg)
        };
        if !evex.p1_bit2 {
            return reject(self, "EVEX P1 bit2=0 非法（#UD）".into());
        }
        if evex.map != 1 && !(evex.map == 2 && matches!(op2, 0x2c | 0x2d)) {
            return reject(
                self,
                format!(
                    "EVEX map={} 非 0F / 0F38 受支持形态（#UD / 未实现）",
                    evex.map
                ),
            );
        }
        if evex.z && evex.aaa == 0 {
            return reject(self, "EVEX z=1 且 aaa=0 非法（#UD）".into());
        }
        if evex.map == 2 {
            return self.exec_evex_scalef(evex, op2, c, mem, start);
        }
        if op2 == 0x51 {
            return self.exec_evex_sqrt(evex, op2, c, mem, start);
        }
        if matches!(op2, 0x6f | 0x7f) {
            return self.exec_evex_mov(evex, op2, c, mem, start);
        }
        let (kind, is_max) = match op2 {
            0x58 => (0u8, false),
            0x5c => (1, false),
            0x59 => (2, false),
            0x5e => (3, false),
            0x5d => (0, false),
            0x5f => (0, true),
            _ => return reject(self, format!("EVEX 0F {op2:02X} 未实现")),
        };
        let (bits, scalar) = match (evex.pp, evex.w) {
            (0, false) => (32u8, false),
            (1, true) => (64u8, false),
            (2, false) => (32u8, true),
            (3, true) => (64u8, true),
            _ => {
                return reject(
                    self,
                    format!(
                        "EVEX 0F {op2:02X} pp={} W={} 非 PS/PD/SS/SD 组合（#UD）",
                        evex.pp, evex.w as u8
                    ),
                )
            }
        };
        self.exec_evex_fp_arith(evex, op2, c, mem, start, bits, kind, is_max, scalar)
    }

    /// 0.81.0：EVEX `VSQRTPS/PD/SS/SD`（`0x51`）+ `{er}/{sae}` 静态舍入模式。
    ///
    /// 真机 AMD EPYC 9K65 / objdump 2.42 / FVECT26 600 行核准：
    /// - `pp/W` = PS(0,0)/PD(1,1)/SS(2,0)/SD(3,1)；打包单源要求 `vvvv_full()==31`。
    /// - `b=1` 且寄存器源 → `{er}/{sae}`：L'L 重解释为舍入模式（0=RNE/sae、
    ///   1=RD、2=RU、3=RZ），打包形态强制 512 位 ZMM；`aaa` 仍为写掩码。
    /// - `b=0` 普通形态（L'L=0/1/2 为长度，RNE）；`b=1` 内存源为打包广播或
    ///   标量 #UD；`L'L=3` 非 `{er}` 形态 #UD；`z=1 且 aaa=0` #UD。
    /// - 标量仅低 32/64 位受 `k[aaa]` bit0 合并/归零控制，XMM[127:bits] 恒取自
    ///   第一源（EVEX.vvvv），ZMM[511:128] 清零、EFLAGS 保持。
    fn exec_evex_sqrt(
        &mut self,
        evex: EvexPrefix,
        op2: u8,
        c: &mut Code<'_>,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let reject = |cpu: &mut Self, msg: String| -> Exec {
            cpu.unsupported_opcodes.insert(0x0f00 | op2 as u16);
            Exec::Fault(msg)
        };
        let (bits, scalar) = match (evex.pp, evex.w) {
            (0, false) => (32u8, false),
            (1, true) => (64u8, false),
            (2, false) => (32u8, true),
            (3, true) => (64u8, true),
            _ => {
                return reject(
                    self,
                    format!(
                        "EVEX 0F {op2:02X} pp={} W={} 非 PS/PD/SS/SD 组合（#UD）",
                        evex.pp, evex.w as u8
                    ),
                )
            }
        };
        let (reg, rm) = match self.modrm_evex(c, evex) {
            Some(v) => v,
            None => return Exec::Fault("EVEX VSQRT ModRM 截断".into()),
        };
        let reg_src = matches!(rm, Operand::Reg(_));
        if scalar && evex.bcast && !reg_src {
            return reject(self, "EVEX VSQRT 标量 b=1 内存源非法（#UD）".into());
        }
        let er = evex.bcast && reg_src;
        let eff_ll = if er {
            2u8
        } else if evex.ll == 3 {
            return reject(self, "EVEX VSQRT L'L=11 非 {er} 形态（#UD）".into());
        } else {
            evex.ll
        };
        if !scalar && (!evex.vp || evex.vvvv_full() != 0) {
            return reject(
                self,
                "EVEX VSQRT 打包形态 V'≠1 或 vvvv≠1111b 非法（#UD）".into(),
            );
        }
        let rc = if er { evex.ll } else { 0u8 };
        let kbits = if evex.aaa == 0 {
            u64::MAX
        } else {
            self.kregs[evex.aaa as usize]
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let mask = Self::xmm_lane_mask(bits as u32);
        if scalar {
            let b = match self.read_evex_narrow(mem, &rm, rip_next, bits as usize / 8) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            };
            let lo = if kbits & 1 != 0 {
                Self::fp_sqrt_rounded(bits, b & (mask as u64), rc)
            } else if evex.z {
                0
            } else {
                (self.xmm[reg as usize] & mask) as u64
            };
            let vv = evex.vvvv_full() as usize;
            self.xmm[reg as usize] = (self.xmm[vv] & (u128::MAX ^ mask)) | (lo as u128);
            self.ymm_hi[reg as usize] = 0;
            self.zmm_hi256[reg as usize] = [0; 2];
            return Exec::Normal;
        }
        let rhs: [u128; 4] = if evex.bcast && !reg_src {
            let b = match self.read_evex_narrow(mem, &rm, rip_next, bits as usize / 8) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            };
            let mut v = 0u128;
            for i in 0..(128 / bits as usize) {
                v |= (b as u128) << (i * bits as usize);
            }
            [v; 4]
        } else if eff_ll == 0 {
            match self.read_xmm(mem, &rm, rip_next) {
                Ok(v) => [v, 0, 0, 0],
                Err(e) => return Exec::Fault(e),
            }
        } else if eff_ll == 1 {
            match self.read_ymm(mem, &rm, rip_next) {
                Ok(v) => [v.0, v.1, 0, 0],
                Err(e) => return Exec::Fault(e),
            }
        } else {
            match self.read_zmm(mem, &rm, rip_next) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            }
        };
        let lanes = if bits == 32 { 4 } else { 2 };
        let mut halves = [0u128; 4];
        for (h, hslot) in halves.iter_mut().enumerate().take(1usize << eff_ll) {
            let src = rhs[h];
            let old = self.zmm_halves(reg as usize)[h];
            let mut out = 0u128;
            for i in 0..lanes {
                let shift = i * bits as usize;
                let enabled = (kbits >> (h * lanes + i)) & 1 != 0;
                let r = if enabled {
                    Self::fp_sqrt_rounded(bits, ((src >> shift) & mask) as u64, rc)
                } else if evex.z {
                    0
                } else {
                    ((old >> shift) & mask) as u64
                };
                out |= (r as u128) << shift;
            }
            *hslot = out;
        }
        self.xmm[reg as usize] = halves[0];
        self.ymm_hi[reg as usize] = if eff_ll == 0 { 0 } else { halves[1] };
        self.zmm_hi256[reg as usize] = if eff_ll == 2 {
            [halves[2], halves[3]]
        } else {
            [0; 2]
        };
        Exec::Normal
    }

    /// 0.82.0：EVEX map=0F38 `VSCALEFPS/PD/SS/SD`（`0x2C`/`0x2D`）+ `{er}/{sae}` 静态舍入。
    ///
    /// 真机 AMD EPYC 9K65 / GAS·objdump 2.42 / FVECT27 600 行核准：
    /// - `map=0F38`、`pp=1 (66)`；打包 `0x2C`（W=0=PS / W=1=PD），标量 `0x2D`（W=0=SS / W=1=SD）；
    ///   三源：第一源 = EVEX.vvvv（被缩放值），第二源 = ModRM.rm（指数源），目的 = ModRM.reg。
    /// - `b=1` 且寄存器源 → `{er}/{sae}`：L'L 重解释为舍入模式（0=RNE/sae、
    ///   1=RD、2=RU、3=RZ），打包强制 512 位 ZMM，标量 L'L 忽略（LLIG）。
    /// - `b=0`：L'L=0/1/2 为向量长度 128/256/512，RNE；`b=1` 内存源：打包广播、
    ///   标量 #UD；`L'L=3` 非 `{er}` 与 `z=1 且 aaa=0` #UD。
    /// - 指数按 floor（向 -∞）取整，结果 `src1 * 2^e` 用纯整数精确有理数单次舍入；
    ///   标量高位 [127:bits] 恒取自第一源（EVEX.vvvv），ZMM[511:128] 清零，EFLAGS 保持。
    fn exec_evex_scalef(
        &mut self,
        evex: EvexPrefix,
        op2: u8,
        c: &mut Code<'_>,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let reject = |cpu: &mut Self, msg: String| -> Exec {
            cpu.unsupported_opcodes.insert(0x0f00 | op2 as u16);
            Exec::Fault(msg)
        };
        if evex.pp != 1 {
            return reject(self, "EVEX VSCALEF pp≠66 非法（#UD）".into());
        }
        let (bits, scalar) = match (op2, evex.w) {
            (0x2c, false) => (32u8, false),
            (0x2c, true) => (64u8, false),
            (0x2d, false) => (32u8, true),
            (0x2d, true) => (64u8, true),
            _ => return reject(self, format!("EVEX VSCALEF op={op2:02X} 非法")),
        };
        let (reg, rm) = match self.modrm_evex(c, evex) {
            Some(v) => v,
            None => return Exec::Fault("EVEX VSCALEF ModRM 截断".into()),
        };
        let reg_src = matches!(rm, Operand::Reg(_));
        if scalar && evex.bcast && !reg_src {
            return reject(self, "EVEX VSCALEF 标量 b=1 内存源非法（#UD）".into());
        }
        let er = evex.bcast && reg_src;
        let eff_ll = if er {
            2u8
        } else if evex.ll == 3 {
            return reject(self, "EVEX VSCALEF L'L=11 非 {er} 形态（#UD）".into());
        } else {
            evex.ll
        };
        let rc = if er { evex.ll } else { 0u8 };
        let kbits = if evex.aaa == 0 {
            u64::MAX
        } else {
            self.kregs[evex.aaa as usize]
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let mask = Self::xmm_lane_mask(bits as u32);
        let vv = evex.vvvv_full() as usize;
        let a0 = self.xmm[vv];
        if scalar {
            let b = match self.read_evex_narrow(mem, &rm, rip_next, bits as usize / 8) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            };
            let enabled = kbits & 1 != 0;
            let lo = if enabled {
                Self::scale_rounded(bits, (a0 & mask) as u64, b & (mask as u64), rc)
            } else if evex.z {
                0
            } else {
                (self.xmm[reg as usize] & mask) as u64
            };
            self.xmm[reg as usize] = (a0 & (u128::MAX ^ mask)) | (lo as u128);
            self.ymm_hi[reg as usize] = 0;
            self.zmm_hi256[reg as usize] = [0; 2];
            return Exec::Normal;
        }
        let lhs = [
            a0,
            if eff_ll == 0 { 0 } else { self.ymm_hi[vv] },
            if eff_ll == 2 {
                self.zmm_hi256[vv][0]
            } else {
                0
            },
            if eff_ll == 2 {
                self.zmm_hi256[vv][1]
            } else {
                0
            },
        ];
        let dst0 = self.xmm[reg as usize];
        let dst = [
            dst0,
            if eff_ll == 0 {
                0
            } else {
                self.ymm_hi[reg as usize]
            },
            if eff_ll == 2 {
                self.zmm_hi256[reg as usize][0]
            } else {
                0
            },
            if eff_ll == 2 {
                self.zmm_hi256[reg as usize][1]
            } else {
                0
            },
        ];
        let bcast_mem = evex.bcast && !reg_src;
        let rhs: [u128; 4] = if bcast_mem {
            let b = match self.read_evex_narrow(mem, &rm, rip_next, bits as usize / 8) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            };
            let mut v = 0u128;
            for i in 0..(128 / bits as usize) {
                v |= (b as u128) << (i * bits as usize);
            }
            [v; 4]
        } else if eff_ll == 0 {
            match self.read_xmm(mem, &rm, rip_next) {
                Ok(v) => [v, 0, 0, 0],
                Err(e) => return Exec::Fault(e),
            }
        } else if eff_ll == 1 {
            match self.read_ymm(mem, &rm, rip_next) {
                Ok(v) => [v.0, v.1, 0, 0],
                Err(e) => return Exec::Fault(e),
            }
        } else {
            match self.read_zmm(mem, &rm, rip_next) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            }
        };
        let lanes = if bits == 32 { 4 } else { 2 };
        let mut halves = [0u128; 4];
        for (h, hslot) in halves.iter_mut().enumerate().take(1usize << eff_ll) {
            let la = lhs[h];
            let rb = rhs[h];
            let old = dst[h];
            let mut out = 0u128;
            for i in 0..lanes {
                let shift = i * bits as usize;
                let enabled = (kbits >> (h * lanes + i)) & 1 != 0;
                let r = if enabled {
                    let a = ((la >> shift) & mask) as u64;
                    let b = ((rb >> shift) & mask) as u64;
                    Self::scale_rounded(bits, a, b, rc)
                } else if evex.z {
                    0
                } else {
                    ((old >> shift) & mask) as u64
                };
                out |= (r as u128) << shift;
            }
            *hslot = out;
        }
        self.xmm[reg as usize] = halves[0];
        self.ymm_hi[reg as usize] = if eff_ll == 0 { 0 } else { halves[1] };
        self.zmm_hi256[reg as usize] = if eff_ll == 2 {
            [halves[2], halves[3]]
        } else {
            [0; 2]
        };
        Exec::Normal
    }

    /// 0.78.0：EVEX.512 `VMOVDQU64` 加载/存储（`0x6F`/`0x7F`，仅 `pp=2,W=1`）。
    ///
    /// 真机标定（AMD EPYC 9K65 / GNU as 2.42）：`P1=0xFE`、
    /// `P2=(z<<7)|(L'L<<5)|(1<<3)|aaa`；`pp/W` 错配、`b=1`（不支持广播）、
    /// `存储 z=1 且 aaa≠0` 在真机 #UD；加载按 64 位 lane 的 k 位合并/归零并清更高位，
    /// 存储仅写 enabled lane 的 8 字节（读改写，禁用 lane 内存保持不变）。
    /// `0x6F` 的 ModRM.reg 为目的 zmm、rm 为源（寄存器或内存）；
    /// `0x7F` 的 ModRM.reg 为源 zmm、rm 为目的内存。
    fn exec_evex_mov(
        &mut self,
        evex: EvexPrefix,
        op2: u8,
        c: &mut Code<'_>,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let reject = |cpu: &mut Self, msg: String| -> Exec {
            cpu.unsupported_opcodes.insert(0x0f00 | op2 as u16);
            Exec::Fault(msg)
        };
        if evex.ll == 3 {
            return reject(self, "EVEX L'L=11 保留形态（#UD）".into());
        }
        if evex.pp != 2 || !evex.w {
            return reject(self, format!("EVEX 0F {op2:02X} 仅 pp=2 W=1 合法（#UD）"));
        }
        if evex.bcast {
            return reject(self, format!("EVEX 0F {op2:02X} 不支持广播（#UD）"));
        }
        if op2 == 0x7F && evex.z && evex.aaa != 0 {
            return reject(self, "EVEX 存储 z=1 且 aaa≠0 非法（#UD）".into());
        }
        let (reg, rm) = match self.modrm_evex(c, evex) {
            Some(v) => v,
            None => return Exec::Fault("EVEX 搬移 ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let nbytes = 16usize << evex.ll;
        let lanes = 2usize << evex.ll;
        let kbits = if evex.aaa == 0 {
            0xFFu8
        } else {
            (self.kregs[evex.aaa as usize] & 0xFF) as u8
        };
        let load = op2 == 0x6F;
        if !load && matches!(rm, Operand::Reg(_)) {
            return reject(self, "EVEX 0x7F 存储目的必须为内存（#UD）".into());
        }
        let mut src_lanes = [0u64; 8];
        let mut old_lanes = [0u64; 8];
        if load {
            match &rm {
                Operand::Reg(i) => src_lanes = Self::zmm_u64_lanes(&self.zmm_halves(*i as usize)),
                Operand::Mem(a) => {
                    let mut buf = [0u8; 64];
                    if let Err(e) = mem.read(*a, &mut buf[..nbytes]) {
                        return Exec::Fault(format!("EVEX VMOVDQU64 内存读取失败: {e}"));
                    }
                    for (i, slot) in src_lanes.iter_mut().enumerate().take(lanes) {
                        *slot = u64::from_le_bytes(buf[i * 8..(i + 1) * 8].try_into().unwrap());
                    }
                }
                Operand::RipRel(d) => {
                    let mut buf = [0u8; 64];
                    if let Err(e) = mem.read(rip_next.wrapping_add(*d as u64), &mut buf[..nbytes]) {
                        return Exec::Fault(format!("EVEX VMOVDQU64 rip 相对读取失败: {e}"));
                    }
                    for (i, slot) in src_lanes.iter_mut().enumerate().take(lanes) {
                        *slot = u64::from_le_bytes(buf[i * 8..(i + 1) * 8].try_into().unwrap());
                    }
                }
            }
            old_lanes = Self::zmm_u64_lanes(&self.zmm_halves(reg as usize));
            for i in lanes..8 {
                old_lanes[i] = 0;
                src_lanes[i] = 0;
            }
            for i in 0..lanes {
                if (kbits >> i) & 1 == 0 {
                    src_lanes[i] = if evex.z { 0 } else { old_lanes[i] };
                }
            }
            self.write_zmm_u64_lanes(reg as usize, src_lanes, evex.ll);
            return Exec::Normal;
        }
        src_lanes = Self::zmm_u64_lanes(&self.zmm_halves(reg as usize));
        let addr = match &rm {
            Operand::Mem(a) => *a,
            Operand::RipRel(d) => rip_next.wrapping_add(*d as u64),
            Operand::Reg(_) => unreachable!(),
        };
        let mut buf = [0u8; 64];
        if let Err(e) = mem.read(addr, &mut buf[..nbytes]) {
            return Exec::Fault(format!("EVEX VMOVDQU64 读改写失败: {e}"));
        }
        for (i, slot) in old_lanes.iter_mut().enumerate().take(lanes) {
            *slot = u64::from_le_bytes(buf[i * 8..(i + 1) * 8].try_into().unwrap());
        }
        for i in 0..lanes {
            if (kbits >> i) & 1 != 0 {
                buf[i * 8..(i + 1) * 8].copy_from_slice(&src_lanes[i].to_le_bytes());
            }
        }
        if let Err(e) = mem.write(addr, &buf[..nbytes]) {
            return Exec::Fault(format!("EVEX VMOVDQU64 内存写入失败: {e}"));
        }
        Exec::Normal
    }

    fn zmm_halves(&self, i: usize) -> [u128; 4] {
        [
            self.xmm[i],
            self.ymm_hi[i],
            self.zmm_hi256[i][0],
            self.zmm_hi256[i][1],
        ]
    }

    fn zmm_u64_lanes(v: &[u128; 4]) -> [u64; 8] {
        let mut out = [0u64; 8];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = (v[i / 2] >> ((i % 2) * 64)) as u64;
        }
        out
    }

    fn write_zmm_u64_lanes(&mut self, i: usize, lanes: [u64; 8], ll: u8) {
        let mut v = [0u128; 4];
        for (j, slot) in v.iter_mut().enumerate() {
            *slot = (lanes[2 * j] as u128) | ((lanes[2 * j + 1] as u128) << 64);
        }
        self.xmm[i] = v[0];
        self.ymm_hi[i] = if ll == 0 { 0 } else { v[1] };
        self.zmm_hi256[i] = if ll == 2 { [v[2], v[3]] } else { [0; 2] };
    }

    /// 0.78.0：读取 EVEX 标量/广播源（4 或 8 字节，不越界多读）。
    fn read_evex_narrow(
        &self,
        mem: &GuestMemory,
        op: &Operand,
        rip_next: u64,
        nbytes: usize,
    ) -> Result<u64, String> {
        let mut buf = [0u8; 8];
        match op {
            Operand::Reg(i) => Ok(self.xmm[*i as usize] as u64),
            Operand::Mem(a) => {
                mem.read(*a, &mut buf[..nbytes])
                    .map_err(|e| format!("EVEX 窄源内存读取失败: {e}"))?;
                Ok(u64::from_le_bytes(buf))
            }
            Operand::RipRel(d) => {
                let addr = rip_next.wrapping_add(*d as u64);
                mem.read(addr, &mut buf[..nbytes])
                    .map_err(|e| format!("EVEX 窄源 rip 相对读取失败: {e}"))?;
                Ok(u64::from_le_bytes(buf))
            }
        }
    }

    /// 0.72.0 / 0.73.0：EVEX.128/256 浮点算术核心（打包/广播/标量 × ADD/SUB/MUL/DIV/MIN/MAX）。
    #[allow(clippy::too_many_arguments)]
    fn exec_evex_fp_arith(
        &mut self,
        evex: EvexPrefix,
        op2: u8,
        c: &mut Code<'_>,
        mem: &mut GuestMemory,
        start: u64,
        bits: u8,
        kind: u8,
        is_max: bool,
        scalar: bool,
    ) -> Exec {
        if evex.ll == 3 {
            self.unsupported_opcodes.insert(0x0f00 | op2 as u16);
            return Exec::Fault("EVEX L'L=11 保留形态（#UD）".into());
        }
        let (reg, rm) = match self.modrm_evex(c, evex) {
            Some(v) => v,
            None => return Exec::Fault("EVEX 浮点 ModRM 截断".into()),
        };
        // 0.74.0 真机标定细化：标量 pp=2/3 且 b=1 时，内存源 #UD，寄存器源
        // 则忽略 b 位按普通标量执行（合法但超出本阶段子集 → Fault + 报表留痕，
        // 不宣称 #UD；见 ADR 0074）。
        if scalar && evex.bcast {
            self.unsupported_opcodes.insert(0x0f00 | op2 as u16);
            return if matches!(rm, Operand::Reg(_)) {
                Exec::Fault("EVEX 标量 b=1 寄存器源超出本子集（真机忽略 b 位）".into())
            } else {
                Exec::Fault("EVEX 标量 pp=2/3 与 b=1 内存源非法（#UD）".into())
            };
        }
        let rip_next = start.wrapping_add(c.p as u64);
        let mask = Self::xmm_lane_mask(bits as u32);
        let kbits = if evex.aaa == 0 {
            u64::MAX
        } else {
            self.kregs[evex.aaa as usize]
        };
        let vv = evex.vvvv_full() as usize;
        let a0 = self.xmm[vv];
        let lhs = [
            a0,
            if evex.ll == 0 { 0 } else { self.ymm_hi[vv] },
            if evex.ll == 2 {
                self.zmm_hi256[vv][0]
            } else {
                0
            },
            if evex.ll == 2 {
                self.zmm_hi256[vv][1]
            } else {
                0
            },
        ];
        let lane = |bits: u8, a: u64, b: u64| -> Result<u64, String> {
            if op2 == 0x5d || op2 == 0x5f {
                Ok(Self::fp_minmax_lane(bits, a, b, is_max))
            } else {
                Self::fp_lane(bits, kind, a, b)
            }
        };
        let dst0 = self.xmm[reg as usize];
        let dst = [
            dst0,
            if evex.ll == 0 {
                0
            } else {
                self.ymm_hi[reg as usize]
            },
            if evex.ll == 2 {
                self.zmm_hi256[reg as usize][0]
            } else {
                0
            },
            if evex.ll == 2 {
                self.zmm_hi256[reg as usize][1]
            } else {
                0
            },
        ];
        if scalar {
            let b = match self.read_evex_narrow(mem, &rm, rip_next, bits as usize / 8) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            };
            let enabled = kbits & 1 != 0;
            let lo = if enabled {
                match lane(bits, (a0 & mask) as u64, b) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                }
            } else if evex.z {
                0
            } else {
                (dst0 & mask) as u64
            };
            // 标量高位 [127:bits] 恒取自第一源（真机标定，z=0/1 与 k 位均不影响），
            // L=0 清 YMM 高半与 ZMM[511:256]。
            self.xmm[reg as usize] = (a0 & (u128::MAX ^ mask)) | (lo as u128);
            self.ymm_hi[reg as usize] = 0;
            self.zmm_hi256[reg as usize] = [0; 2];
            return Exec::Normal;
        }
        let bcast_mem = evex.bcast && !matches!(rm, Operand::Reg(_));
        let rhs: [u128; 4] = if bcast_mem {
            let b = match self.read_evex_narrow(mem, &rm, rip_next, bits as usize / 8) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            };
            let mut v = 0u128;
            for i in 0..(128 / bits as usize) {
                v |= (b as u128) << (i * bits as usize);
            }
            [v; 4]
        } else if evex.ll == 0 {
            match self.read_xmm(mem, &rm, rip_next) {
                Ok(v) => [v, 0, 0, 0],
                Err(e) => return Exec::Fault(e),
            }
        } else if evex.ll == 1 {
            match self.read_ymm(mem, &rm, rip_next) {
                Ok(v) => [v.0, v.1, 0, 0],
                Err(e) => return Exec::Fault(e),
            }
        } else {
            match self.read_zmm(mem, &rm, rip_next) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            }
        };
        let lanes = if bits == 32 { 4 } else { 2 };
        let mut halves = [0u128; 4];
        for (h, hslot) in halves.iter_mut().enumerate().take(1usize << evex.ll) {
            let la = lhs[h];
            let rb = rhs[h];
            let old = dst[h];
            let mut out = 0u128;
            for i in 0..lanes {
                let shift = i * bits as usize;
                let enabled = (kbits >> (h * lanes + i)) & 1 != 0;
                let r = if enabled {
                    let a = ((la >> shift) & mask) as u64;
                    let b = ((rb >> shift) & mask) as u64;
                    match lane(bits, a, b) {
                        Ok(v) => v,
                        Err(e) => return Exec::Fault(e),
                    }
                } else if evex.z {
                    0
                } else {
                    ((old >> shift) & mask) as u64
                };
                out |= (r as u128) << shift;
            }
            *hslot = out;
        }
        self.xmm[reg as usize] = halves[0];
        self.ymm_hi[reg as usize] = if evex.ll == 0 { 0 } else { halves[1] };
        // 0.78.0 真机核准：EVEX.128/256 写目的同步清 ZMM[511:256]；L'L=10 写满四半。
        self.zmm_hi256[reg as usize] = if evex.ll == 2 {
            [halves[2], halves[3]]
        } else {
            [0; 2]
        };
        Exec::Normal
    }

    /// 0.61.0 / 0.62.0 / 0.63.0 / WP3.7：VEX 前缀统一入口（`C5`/`C4`）。
    ///
    /// 语义要点：
    /// - legacy 前缀（REX/66/F2/F3）与 VEX 同现 → #UD（Fault，不进报表）；
    /// - `L=0`（128 位 XMM）与 `L=1`（256 位 YMM）都进入 `exec_vex_avx`（0.62.0 起
    ///   `ymm_hi` 被真实读写；`L=1` 不再一律 Fault）；
    /// - map=0F38（2）且 opcode 落在 FMA3 区间（0x96..0xBF，pp=66）→
    ///   `exec_vex_fma3_parsed`（0.57.0/0.58.0 行为不变，改为复用已解析前缀；
    ///   0.63.0 起打包形态的 `L=1`（YMM）也支持，标量形态 `L=1` 仍 Fault）；
    /// - 其余 0F / 0F38 形态 → `exec_vex_avx`（0.61.0 128 位子集 + 0.62.0 256 位扩展）。
    fn exec_vex(&mut self, op: u8, c: &mut Code<'_>, mem: &mut GuestMemory, start: u64) -> Exec {
        let (vex, op2) = match self.parse_vex(op, c) {
            Ok(v) => v,
            Err(e) => return e,
        };
        // 0.61.0：把 vvvv 写进 Cpu 的显式状态，供 VEX 子集灰色的第三操作数使用；
        // legacy 路径不读它（legacy 没有第三源），所以不污染既有 SSE 语义。
        self.vex_vvvv = vex.vvvv;
        if vex.map == 2 && vex.pp == 1 && (0x96..=0xbf).contains(&op2) {
            return self.exec_vex_fma3_parsed(vex, op2, c, mem, start);
        }
        // 0.75.0：VEX map=0F 的 KAND/KANDN/KOR/KXOR/KNOT/KTEST/KORTEST
        // 在 256 位分派之前截获（三源逻辑要求 L=1，单源/测试要求 L=0）。
        if vex.map == 1 && matches!(op2, 0x41 | 0x42 | 0x44 | 0x45 | 0x47 | 0x98 | 0x99) {
            return self.exec_vex_kl(vex, op2, c, start);
        }
        // 0.76.0：VEX map=0F 的 KADD/KUNPCK 与 map=0F3A 的 KSHIFTL/KSHIFTR。
        if (vex.map == 1 && matches!(op2, 0x4a | 0x4b))
            || (vex.map == 3 && matches!(op2, 0x30..=0x33))
        {
            return self.exec_vex_ka(vex, op2, c, start);
        }
        self.exec_vex_avx(vex, op2, c, mem, start)
    }

    /// 0.57.0 / 0.58.0 / 0.63.0 / WP3.7：VEX 前缀 + FMA3（XMM 与 YMM 形态）。
    ///
    /// 编码（Intel SDM §2.3.5）：
    /// - `C5 [R vvvv L pp]`：2 字节；隐含 0F map，W=0，X/B=1（=0 反转后）。
    /// - `C4 [R X B mmmmm] [W vvvv L pp]`：3 字节；byte1 的 mmmmm 选 map。
    ///
    /// 本子集接受的唯一形态：map=0F38（mmmmm=2）、pp=66（pp=1）、W ∈ {0,1}，
    /// 且 opcode ∈ {0x96..0x9F}（高 nibble 9/A/B = 132/213/231）：
    /// - 低 nibble 6 = `VFMADDSUB`、7 = `VFMSUBADD`（仅打包 PS/PD，0.58.0）；
    /// - 低 nibble 8..F = `VFMADD/VFMSUB/VFNMADD/VFNMSUB` 的打包（偶）/标量（奇）形态。
    ///
    /// 0.62.0 之前 `L=1` 一律拒绝；0.63.0 起打包形态的 `L=1`（256 位 YMM）可用：
    /// 读 dst / vvvv 的 `(xmm, ymm_hi)`、rm 按 32 字节 `read_ymm`，两半各自调用纯函数
    /// `fma_packed_128`。**标量形态 + L=1 是 #UD**（SDM：标量 VEX 指令要求 L=0）→
    /// 显式 Fault + `unsupported_opcodes`。
    ///
    /// 任何别的 VEX 指令（如 AVX 的 VPADDD、VADDPS 等）→ Fault，
    /// 写 `unsupported_opcodes` 里用 `0x0f38xx` 编码（沿用 0F38 的报表编号，避免新编号体系）。
    fn exec_vex_fma3_parsed(
        &mut self,
        vex: VexPrefix,
        op2: u8,
        c: &mut Code<'_>,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let rex = vex.rex();
        let vvvv = vex.vvvv;
        let w = vex.w;
        // 0.58.0：低 nibble 6/7 = VFMADDSUB / VFMSUBADD（交替加减，始终打包、无标量）；
        // 8..F 才是「偶打包 / 奇标量」的 VFMADD 等四运算组。
        let low = op2 & 0x0f;
        let is_addsub = matches!(low, 0x6 | 0x7);
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX FMA ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let dst = reg as usize;
        let src1 = (vvvv & 0xf) as usize;
        let is_sd = w; // W=1 → 双精度
                       // 打包/标量：addsub 组（6/7）恒打包；其余组偶数 opcode 打包、奇数标量。
        let is_scalar = !is_addsub && (op2 & 1) == 1;
        // 0.63.0：标量 FMA3 只允许 L=0（SDM：标量 VEX 指令 L=1 → #UD）；
        // 在触碰任何内存/寄存器之前显式 Fault + 报表留痕。
        if is_scalar && vex.l {
            self.unsupported_opcodes.insert(0x0f00 | op2 as u16);
            return Exec::Fault(format!(
                "VEX FMA3 标量形态 L=1 非法（SDM #UD，op={op2:02X}）"
            ));
        }
        // 第二源（rm）：标量读低 32/64（可来自内存），打包读完整 128/256 位
        let src2: u128 = if is_scalar {
            match self.read_scalar_fp(mem, &rm, rip_next, if is_sd { 64 } else { 32 }) {
                Ok(v) => v as u128,
                Err(e) => return Exec::Fault(e),
            }
        } else if vex.l {
            // 0.63.0：256 位打包形态——两半各自独立算（每半复用 `fma_packed_128`），
            // 读 dst / vvvv 的 (xmm, ymm_hi)，rm 按 32 字节 `read_ymm`（可内存，不要求对齐）。
            let s2 = match self.read_ymm(mem, &rm, rip_next) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            };
            let order = match op2 >> 4 {
                0x9 => 0u8,
                0xa => 1u8,
                0xb => 2u8,
                _ => return Exec::Fault(format!("VEX FMA order {op2:02X} 非法")),
            };
            let d = (self.xmm[dst], self.ymm_hi[dst]);
            let s1 = (self.xmm[src1], self.ymm_hi[src1]);
            let (alo, blo, clo, ahi, bhi, chi) = match order {
                0 => (d.0, s2.0, s1.0, d.1, s2.1, s1.1),
                1 => (s1.0, d.0, s2.0, s1.1, d.1, s2.1),
                _ => (s1.0, s2.0, d.0, s1.1, s2.1, d.1),
            };
            self.xmm[dst] = fma_packed_128(op2, alo, blo, clo, is_sd);
            self.ymm_hi[dst] = fma_packed_128(op2, ahi, bhi, chi, is_sd);
            return Exec::Normal;
        } else {
            match self.read_xmm(mem, &rm, rip_next) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            }
        };
        let dst_val: u128 = self.xmm[dst];
        let src1_val: u128 = self.xmm[src1];
        // order：op2 高 nibble 0x9/A/B → 132/213/231
        let order = match op2 >> 4 {
            0x9 => 0u8,
            0xa => 1u8,
            0xb => 2u8,
            _ => return Exec::Fault(format!("VEX FMA order {op2:02X} 非法")),
        };
        // 操作数排列（132/213/231 把 (a,b,c) 换位置，但 OPR 顺序（dst→vvvv→rm）不换）：
        //   132: a=dst, b=src2, c=src1
        //   213: a=src1, b=dst, c=src2
        //   231: a=src1, b=src2, c=dst
        let (a, b, cval): (u128, u128, u128) = match order {
            0 => (dst_val, src2, src1_val),
            1 => (src1_val, dst_val, src2),
            _ => (src1_val, src2, dst_val),
        };
        if is_scalar {
            // kind：op2 的 bit2..1（9→ADD, B→SUB, D→NMADD, F→NMSUB）
            let kind = match (op2 >> 1) & 3 {
                0 => FmaKind::Add,
                1 => FmaKind::Sub,
                2 => FmaKind::NmAdd,
                _ => FmaKind::NmSub,
            };
            let bits: u32 = if is_sd { 64 } else { 32 };
            let av = a as u64;
            let bv = b as u64;
            let cv = cval as u64;
            // NaN 传播顺序（0.58.0 真机复测，REG-015）：按 FMA 语义操作数 (a→b→c)
            // 取第一个 NaN 并 quiet —— 132 = dst→rm→vvvv、213 = vvvv→dst→rm、
            // 231 = vvvv→rm→dst。0.57.0 固定扫 dst→vvvv→rm，双 NaN 冲突时选错。
            let mut picked: Option<u64> = None;
            for v in [av, bv, cv] {
                let nan = if is_sd {
                    (v & 0x7fff_ffff_ffff_ffff) > 0x7ff0_0000_0000_0000
                } else {
                    ((v as u32) & 0x7fff_ffff) > 0x7f80_0000
                };
                if nan {
                    picked = Some(if is_sd {
                        v | 0x0008_0000_0000_0000
                    } else {
                        ((v as u32) | 0x0040_0000) as u64
                    });
                    break;
                }
            }
            let res: u64 = if let Some(q) = picked {
                q
            } else if is_sd {
                fma_apply64(kind, av, bv, cv)
            } else {
                fma_apply32(kind, av as u32, bv as u32, cv as u32) as u64
            };
            self.xmm[dst] = if bits == 64 {
                (self.xmm[dst] & !0xffff_ffff_ffff_ffffu128) | res as u128
            } else {
                (self.xmm[dst] & !0xffff_ffffu128) | res as u128
            };
            return Exec::Normal;
        }
        // 打包（PS/PD）128 位：交给纯函数 `fma_packed_128`（与 256 位两半共用同一实现）。
        self.xmm[dst] = fma_packed_128(op2, a, b, cval, is_sd);
        Exec::Normal
    }

    /// 0.61.0 / WP3.7：AVX 128 位（VEX.L=0）子集分派。
    ///
    /// 覆盖：
    /// - 0F map：VZEROUPPER/VZEROALL（C5 F8/FC 77）、VMOVAPS/UPD/SS/SD（10/11/28/29）、
    ///   VMOVDQU/DQA（6F/7F，F3/66）、VADD/SUB/MUL/DIV/SQRT PS/PD/SS/SD（58/5C/59/5E/51）、
    ///   VAND/ANDN/OR/XOR PS/PD（54..57）、VMIN/MAX PS/PD/SS/SD（5D/5F）、
    ///   VCMP PS/PD/SS/SD（C2 + imm8）、VUCOMIS/COMIS（2E/2F）、
    ///   VCVT*（5A/5B/E6/2A/2C/2D）、VPSHUFD/PSHUFLW/PSHUFHW（70）、VSHUFPS/PD（C6）、
    ///   VMOVD/VMOVQ（6E/7E）、VPEXTRW/PINSRW（0F C5/C4）、VMOVMSKPS/PD（50）、
    ///   整数 XMM 二进制运算：VPADDD/PADDW/PADDQ/PADDB、VPSUBD/PSUBW/PSUBQ/PSUBB、
    ///   VPAND/PANDN/POR/PXOR、VPADDS*/PSUBS*、VPMULLW/PMULHW/PMULUDQ、VPACK*/VPUNPCK*、
    ///   VPMADDWD/PSADBW/PAVGB/W、VPCMEQ*/PCMPGT*、VPMIN/MAX U/S、VPSLL/SRL/SRA (imm/reg)、
    ///   VPSLLDQ/PSRLDQ（73）、VPSHUFB（0F38 00）。
    ///
    /// 语义：reg = 目的，vvvv = 第一源（VEX.vvvv），rm = 第二源；标量运算的高位取自 vvvv。
    /// 未落到已知 opcode 的形态 → Fault + `unsupported_opcodes`（编码 `0x0f00|op`，与 legacy 一致）。
    fn exec_vex_avx(
        &mut self,
        vex: VexPrefix,
        op: u8,
        c: &mut Code<'_>,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let rex = vex.rex();
        match vex.map {
            1 => self.exec_vex_0f(vex, rex, op, c, mem, start),
            2 => self.exec_vex_0f38(vex, rex, op, c, mem, start),
            3 => self.exec_vex_0f3a(vex, rex, op, c, mem, start),
            _ => {
                self.unsupported_opcodes.insert(0x0f00 | op as u16);
                Exec::Fault(format!("VEX map={} op={op:02X} 未实现", vex.map))
            }
        }
    }

    /// 0.74.0 / WP3.7：KMOVW/KMOVD/KMOVQ（VEX.L=0，map=0F，op=90..93）。
    ///
    /// 真机精确编码标定（GNU as / objdump 逐条核准，见 ADR 0074）：
    /// - `0x90`：`k_dst ← k_src`（mod=3）或 `k_dst ← mem`（mod≠3）；
    /// - `0x91`：`mem ← k_src`（mod=3 真机 #UD）；
    /// - `0x92`：`k_dst ← GPR`（仅 mod=3，reg=k、rm=GPR）；
    /// - `0x93`：`GPR ← k_src`（仅 mod=3，reg=GPR、rm=k）。
    ///   宽度矩阵（pp/W）：`0x90/0x91` 为 `(1,0)→B(1B)`、`(0,0)→W(2B)`、
    ///   `(1,1)→D(4B)`、`(0,1)→Q(8B)`；`0x92/0x93` 为 `(1,0)→B(1B)`、
    ///   `(0,0)→W(2B)`、`(3,0)→D(4B)`、`(3,1)→Q(8B)`（0.77.0 补入 AVX-512BW 字节形态
    ///   `KMOVB`，取/写 GPR 低 8 位与内存单字节，零扩展到 64 位）。
    ///   `VEX.vvvv` 编码必须为 1111b（内部 `vvvv=0`）、`L=0`；k 寄存器仅 k0..k7；
    ///   写入 k 或 8/16/32 位 GPR 均零扩展到 64 位；不写 EFLAGS。
    fn exec_vex_kmov(
        &mut self,
        vex: VexPrefix,
        op: u8,
        c: &mut Code<'_>,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let reject = |cpu: &mut Self, msg: String| -> Exec {
            cpu.unsupported_opcodes.insert(0x0f00 | op as u16);
            Exec::Fault(format!("VEX KMOV {msg}"))
        };
        if vex.vvvv != 0 || vex.l {
            return reject(self, "需 vvvv=1111b 且 L=0（#UD）".into());
        }
        let nbytes = match (op, vex.pp, vex.w) {
            (0x90..=0x93, 1, false) => 1usize, // 0.77.0：KMOVB 字节形态
            (0x90 | 0x91, 0, false) => 2usize,
            (0x90 | 0x91, 1, true) => 4,
            (0x90 | 0x91, 0, true) => 8,
            (0x92 | 0x93, 0, false) => 2,
            (0x92 | 0x93, 3, false) => 4,
            (0x92 | 0x93, 3, true) => 8,
            _ => {
                return reject(
                    self,
                    format!(
                        "op={op:02X} pp={} W={} 非法组合（#UD）",
                        vex.pp, vex.w as u8
                    ),
                )
            }
        };
        let (reg, rm) = match self.modrm(c, vex.rex()) {
            Some(v) => v,
            None => return Exec::Fault("VEX KMOV ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let kmask = if nbytes == 8 {
            u64::MAX
        } else {
            (1u64 << (nbytes * 8)) - 1
        };
        match op {
            0x90 => {
                if reg >= 8 {
                    return reject(self, "目的 k 寄存器越界（#UD）".into());
                }
                let v = match rm {
                    Operand::Reg(src) => {
                        if src >= 8 {
                            return reject(self, "源 k 寄存器越界（#UD）".into());
                        }
                        self.kregs[src as usize]
                    }
                    Operand::Mem(a) => {
                        let mut buf = [0u8; 8];
                        if let Err(e) = mem.read(a, &mut buf[..nbytes]) {
                            return Exec::Fault(format!("KMOV 源内存读取失败: {e}"));
                        }
                        u64::from_le_bytes(buf)
                    }
                    Operand::RipRel(d) => {
                        let mut buf = [0u8; 8];
                        if let Err(e) =
                            mem.read(rip_next.wrapping_add(d as u64), &mut buf[..nbytes])
                        {
                            return Exec::Fault(format!("KMOV 源 rip 相对读取失败: {e}"));
                        }
                        u64::from_le_bytes(buf)
                    }
                };
                self.kregs[reg as usize] = v & kmask;
                Exec::Normal
            }
            0x91 => {
                if reg >= 8 {
                    return reject(self, "源 k 寄存器越界（#UD）".into());
                }
                let addr = match rm {
                    Operand::Mem(a) => a,
                    Operand::RipRel(d) => rip_next.wrapping_add(d as u64),
                    Operand::Reg(_) => return reject(self, "mod=3 非法（#UD）".into()),
                };
                let bytes = (self.kregs[reg as usize] & kmask).to_le_bytes();
                if let Err(e) = mem.write(addr, &bytes[..nbytes]) {
                    return Exec::Fault(format!("KMOV 目的内存写入失败: {e}"));
                }
                Exec::Normal
            }
            0x92 => {
                if reg >= 8 {
                    return reject(self, "目的 k 寄存器越界（#UD）".into());
                }
                let src = match rm {
                    Operand::Reg(i) => self.regs[i as usize],
                    _ => return reject(self, "仅允许 mod=3 寄存器源（#UD）".into()),
                };
                self.kregs[reg as usize] = src & kmask;
                Exec::Normal
            }
            _ => {
                let src = match rm {
                    Operand::Reg(i) if i < 8 => self.kregs[i as usize],
                    _ => return reject(self, "仅允许 mod=3 且 k 源寄存器（#UD）".into()),
                };
                self.regs[reg as usize] = src & kmask;
                Exec::Normal
            }
        }
    }

    /// 0.75.0 / WP3.7：AVX-512 opmask 逻辑/测试指令族
    /// `KAND/KANDN/KOR/KXOR/KNOT/KTEST/KORTEST`（W/D/Q 16/32/64 位）。
    ///
    /// 真机精确编码标定（GNU as / objdump 与独立 mmap 探针，见 ADR 0075）：
    /// - 三源逻辑 `0x41` KAND、`0x42` KANDN、`0x45` KOR、`0x47` KXOR：
    ///   `VEX.vvvv` = 第一源 k3、`ModRM.reg` = 目的 k1、`ModRM.rm` = 第二源 k2；
    ///   要求 `VEX.L=1`、`vvvv≤7`，`k1 = f(k3, k2)`，不写 EFLAGS。
    /// - 单源/测试 `0x44` KNOT、`0x98` KORTEST、`0x99` KTEST：
    ///   要求 `VEX.L=0`、`vvvv=1111b`（内部 0），`ModRM.reg` = k1、`ModRM.rm` = k2；
    ///   `KNOT` 写 `k1 = ~k2`；`KTEST`/`KORTEST` 不写 k，清空全部 ALU 状态位后写 ZF/CF：
    ///   `KTEST` 为 `ZF=(k1&k2)==0`、`CF=((~k1)&k2)==0`；
    ///   `KORTEST` 为 `ZF=(k1|k2)==0`、`CF=(k1|k2)==mask`。
    /// - 宽度矩阵 `(pp, W)`：`(1,false)→8(B)`（0.77.0 补入 AVX-512BW 字节形态）、
    ///   `(0,false)→16(W)`、`(1,true)→32(D)`、`(0,true)→64(Q)`；
    ///   写回 k 截断到宽度并零扩展，`k0` 为可读写的普通 opmask 寄存器（0.75.0 真机核准）；
    ///   源 k 与 GPR 不变。
    /// - `R/X/B` 扩展（k8..15）、`mod≠3`、`L/pp/W` 错配、`map≠0F` 均真机 #UD → 显式 Fault
    ///   + `unsupported_opcodes` 留痕。
    fn exec_vex_kl(&mut self, vex: VexPrefix, op: u8, c: &mut Code<'_>, start: u64) -> Exec {
        let _ = start;
        let reject = |cpu: &mut Self, msg: String| -> Exec {
            cpu.unsupported_opcodes.insert(0x0f00 | op as u16);
            Exec::Fault(format!("VEX K 逻辑/测试 {msg}"))
        };
        let ternary = matches!(op, 0x41 | 0x42 | 0x45 | 0x47);
        if vex.l != ternary {
            return reject(
                self,
                format!("op={op:02X} 需 L={}（#UD）", u8::from(ternary)),
            );
        }
        if vex.r != 0 || vex.x != 0 || vex.b != 0 {
            return reject(self, "VEX.R/X/B 扩展（k8..15）非法（#UD）".into());
        }
        let bits = match (vex.pp, vex.w) {
            (1, false) => 8usize, // 0.77.0：AVX-512BW 字节 opmask 形态
            (0, false) => 16usize,
            (1, true) => 32,
            (0, true) => 64,
            _ => {
                return reject(
                    self,
                    format!("pp={} W={} 非法组合（#UD）", vex.pp, vex.w as u8),
                )
            }
        };
        let mask = if bits == 64 {
            u64::MAX
        } else {
            (1u64 << bits) - 1
        };
        if ternary {
            if vex.vvvv >= 8 {
                return reject(self, "VEX.vvvv 第一源 k 寄存器越界（#UD）".into());
            }
        } else if vex.vvvv != 0 {
            return reject(self, "需 VEX.vvvv=1111b（#UD）".into());
        }
        // Intel SDM 2.5.1.1 / 真机核准：k0 是可读写的普通 opmask 寄存器，仅在 EVEX
        // 谓词位 aaa=0 时表示“不掩码”；KMOV/KAND/KNOT 等显式操作数可正常写 k0。
        let modrm = match c.u8() {
            Some(v) => v,
            None => return Exec::Fault("VEX K 逻辑/测试 ModRM 截断".into()),
        };
        if modrm & 0xc0 != 0xc0 {
            return reject(self, "仅允许 mod=3 寄存器源（#UD）".into());
        }
        let dst = ((modrm >> 3) & 7) as usize;
        let src = (modrm & 7) as usize;
        let k1 = self.kregs[dst] & mask;
        let k2 = self.kregs[src] & mask;
        match op {
            0x41 | 0x42 | 0x45 | 0x47 => {
                let k3 = self.kregs[vex.vvvv as usize] & mask;
                let out = match op {
                    0x41 => k3 & k2,
                    0x42 => (!k3) & k2 & mask,
                    0x45 => k3 | k2,
                    _ => k3 ^ k2,
                };
                self.kregs[dst] = out & mask;
            }
            0x44 => {
                self.kregs[dst] = (!k2) & mask;
            }
            0x98 => {
                // 真机：KORTEST 清空全部 ALU 状态位（OF/SF/PF/AF/ZF/CF）后按结果写 ZF/CF。
                let u = k1 | k2;
                self.flags &= !ALU_FLAGS;
                if u == 0 {
                    self.flags |= ZF;
                }
                if u == mask {
                    self.flags |= CF;
                }
            }
            _ => {
                // 真机：KTEST 清空全部 ALU 状态位（OF/SF/PF/AF/ZF/CF）后按结果写 ZF/CF。
                self.flags &= !ALU_FLAGS;
                if (k1 & k2) == 0 {
                    self.flags |= ZF;
                }
                if ((!k1) & k2 & mask) == 0 {
                    self.flags |= CF;
                }
            }
        }
        Exec::Normal
    }

    /// 0.76.0 / WP3.7：VEX K 加/交错/移位指令族（KADD / KUNPCK / KSHIFTL / KSHIFTR）。
    ///
    /// 编码（GNU as / AMD EPYC 9K65 真机核准，见 ADR 0076）：
    /// - `KADD(0x4A)` / `KUNPCK(0x4B)`：map=0F、`L=1`、`VEX.vvvv=k2`（第一源，内部取反编码）、
    ///   `ModRM.reg=k1(dst)`、`ModRM.rm=k3`；宽度矩阵 `(pp, W)`：
    ///   - KADD: `(1,0)→8(B)`（0.77.0 补入 AVX-512BW 字节形态）、`(0,0)→16(W)`、
    ///     `(1,1)→32(D)`、`(0,1)→64(Q)`；
    ///   - KUNPCK: `(1,0)→8→16(BW)`、`(0,0)→16→32(WD)`、`(0,1)→32→64(DQ)`；`(1,1)` 真机 #UD。
    ///
    ///     KADD 为 `(k2+k3) & mask` 无进位；KUNPCK 为 `(k2 & hm) << half | (k3 & hm)`（k2 在高半）。
    /// - `KSHIFTR(0x30/0x31)` / `KSHIFTL(0x32/0x33)`：map=0F3A、`pp=1(0F)`、`L=0`、
    ///   `VEX.vvvv` 编码 1111b（内部 0）、`ModRM.reg=k1(dst)`、`ModRM.rm=k2` + imm8；
    ///   - B: `0x30/0x32` 且 `W=0`（8 位，0.77.0 补入）；W: `0x30/0x32` 且 `W=1`（16 位）；
    ///     D: `0x31/0x33` 且 `W=0`（32 位）；Q: `0x31/0x33` 且 `W=1`（64 位）；
    ///   - imm8 ≥ 位宽 → 0；结果截断到宽度并零扩展。
    /// - 全族不写 EFLAGS，`k0` 可读写的普通 opmask 寄存器；非法/超子集形态显式 Fault +
    ///   `unsupported_opcodes` 留痕（超子集不宣称 #UD）。
    fn exec_vex_ka(&mut self, vex: VexPrefix, op: u8, c: &mut Code<'_>, start: u64) -> Exec {
        let _ = start;
        let reject = |cpu: &mut Self, msg: String| -> Exec {
            cpu.unsupported_opcodes.insert(0x0f00 | op as u16);
            Exec::Fault(format!("VEX K 加/交错/移位 {msg}"))
        };
        if vex.r != 0 || vex.x != 0 || vex.b != 0 {
            return reject(self, "VEX.R/X/B 扩展（k8..15）非法（#UD）".into());
        }
        let modrm = match c.u8() {
            Some(v) => v,
            None => return Exec::Fault("VEX K 加/交错/移位 ModRM 截断".into()),
        };
        if modrm & 0xc0 != 0xc0 {
            return reject(self, "仅允许 mod=3 寄存器源（#UD）".into());
        }
        let dst = ((modrm >> 3) & 7) as usize;
        let src = (modrm & 7) as usize;
        if vex.map == 1 {
            if !vex.l {
                return reject(self, format!("op={op:02X} 需 L=1（#UD）"));
            }
            if vex.vvvv >= 8 {
                return reject(self, "VEX.vvvv 第一源 k 寄存器越界（#UD）".into());
            }
            let (bits, interleave) = match (op, vex.pp, vex.w) {
                (0x4a, 1, false) => (8usize, false), // 0.77.0：KADDB 字节形态
                (0x4a, 0, false) => (16usize, false),
                (0x4a, 1, true) => (32, false),
                (0x4a, 0, true) => (64, false),
                (0x4b, 1, false) => (16, true),
                (0x4b, 0, false) => (32, true),
                (0x4b, 0, true) => (64, true),
                _ => {
                    return reject(
                        self,
                        format!(
                            "op={op:02X} pp={} W={} 非法/超子集形态",
                            vex.pp, vex.w as u8
                        ),
                    )
                }
            };
            let mask = if bits == 64 {
                u64::MAX
            } else {
                (1u64 << bits) - 1
            };
            let a = self.kregs[vex.vvvv as usize] & mask;
            let b = self.kregs[src] & mask;
            self.kregs[dst] = if interleave {
                let half = bits / 2;
                let hm = (1u64 << half) - 1;
                ((a & hm) << half) | (b & hm)
            } else {
                a.wrapping_add(b) & mask
            };
        } else {
            if vex.l || vex.pp != 1 || vex.vvvv != 0 {
                return reject(self, format!("op={op:02X} 需 L=0 pp=1 vvvv=1111b（#UD）"));
            }
            let bits = match (op, vex.w) {
                (0x30 | 0x32, false) => 8usize, // 0.77.0：KSHIFTRB/KSHIFTLB 字节形态
                (0x30 | 0x32, true) => 16,
                (0x31 | 0x33, false) => 32,
                (0x31 | 0x33, true) => 64,
                _ => return reject(self, format!("op={op:02X} W={} 非法形态", vex.w as u8)),
            };
            let imm = match c.u8() {
                Some(v) => v,
                None => return Exec::Fault("VEX K 移位 imm8 截断".into()),
            };
            let mask = if bits == 64 {
                u64::MAX
            } else {
                (1u64 << bits) - 1
            };
            let a = self.kregs[src] & mask;
            self.kregs[dst] = if imm as usize >= bits {
                0
            } else if matches!(op, 0x32 | 0x33) {
                (a << imm) & mask
            } else {
                a >> imm
            };
        }
        Exec::Normal
    }

    /// 0.61.0：VEX 0F map 128 位子集。
    #[allow(clippy::too_many_arguments)]
    fn exec_vex_0f(
        &mut self,
        vex: VexPrefix,
        rex: u8,
        op: u8,
        c: &mut Code<'_>,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        if vex.l {
            return self.exec_vex_0f_256(vex, rex, op, c, mem, start);
        }
        let pp = vex.pp;
        let w = vex.w;
        match op {
            // 0.74.0：KMOVW/KMOVD/KMOVQ（仅 L=0；L=1 在 256 位分派中 #UD）。
            0x90..=0x93 => self.exec_vex_kmov(vex, op, c, mem, start),
            // VZEROUPPER（C5 F8 77 / L=0）：清零全部 YMM 高 128 位。
            // VZEROALL（C5 FC 77 / L=1）：清零全部 YMM（低 XMM 与高 128 位都清）。
            0x77 => {
                if pp != 0 {
                    return Exec::Fault("VEX 77 需 pp=0（VZEROUPPER/VZEROALL）".into());
                }
                self.ymm_hi = [0; 32];
                // 0.78.0 / 0.80.0 真机核准：VZEROUPPER 清全部 32 个 ZMM 的 ZMM[511:128]
                // 并保留全部 XMM[127:0]；VZEROALL 额外清 xmm0..15（全 512 位），
                // 但**保留 xmm16..31 的低 128 位**（AMD EPYC 9K65 实测）。
                self.zmm_hi256 = [[0; 2]; 32];
                if vex.l {
                    self.xmm[..16].fill(0);
                }
                Exec::Normal
            }
            // VMOVD / VMOVQ / VMOVDQU / VMOVDQA
            0x6f => {
                // 66 0F 6F = VMOVDQA xmm, xmm/m128；F3 0F 6F = VMOVDQU
                if pp != 1 && pp != 2 {
                    return Exec::Fault("VEX 0F 6F 需 pp=66/F3（VMOVDQA/DQU）".into());
                }
                self.exec_xmm_mov_full(c, rex, mem, start, false)
            }
            0x7f => {
                if pp != 1 && pp != 2 {
                    return Exec::Fault("VEX 0F 7F 需 pp=66/F3（VMOVDQA/DQU）".into());
                }
                self.exec_xmm_mov_full(c, rex, mem, start, true)
            }
            // VMOVSD/MOVSS: 10 (load), 11 (store)
            0x10 => match pp {
                2 => self.exec_vex_movscalar(c, rex, mem, start, 32),
                3 => self.exec_vex_movscalar(c, rex, mem, start, 64),
                1 => self.exec_xmm_mov_full(c, rex, mem, start, false),
                0 => self.exec_xmm_mov_full(c, rex, mem, start, false),
                _ => Exec::Fault("VEX 10 pp 非法".into()),
            },
            0x11 => match pp {
                2 => self.exec_vex_movscalar_store(c, rex, mem, start, 32),
                3 => self.exec_vex_movscalar_store(c, rex, mem, start, 64),
                1 => self.exec_xmm_mov_full(c, rex, mem, start, true),
                0 => self.exec_xmm_mov_full(c, rex, mem, start, true),
                _ => Exec::Fault("VEX 11 pp 非法".into()),
            },
            0x28 => self.exec_xmm_mov_full(c, rex, mem, start, false),
            0x29 => self.exec_xmm_mov_full(c, rex, mem, start, true),
            // 浮点算术 58/5C/59/5E/51：pp 0=PS 1=PD 2=SS 3=SD
            0x58 | 0x5c | 0x59 | 0x5e | 0x51 => {
                let kind = match op {
                    0x58 => 0u8,
                    0x5c => 1,
                    0x59 => 2,
                    0x5e => 3,
                    _ => 4,
                };
                match pp {
                    0 => self.exec_vex_packed_arith(c, rex, mem, start, 32, kind),
                    1 => self.exec_vex_packed_arith(c, rex, mem, start, 64, kind),
                    2 => self.exec_vex_scalar_arith(c, rex, mem, start, 32, kind),
                    _ => self.exec_vex_scalar_arith(c, rex, mem, start, 64, kind),
                }
            }
            // VAND/VANDN/VOR/VXOR（0F 54..57）：pp=0=PS、1=PD
            0x54..=0x57 => {
                if pp > 1 {
                    return Exec::Fault("VEX 逻辑位运算需 pp=0/1".into());
                }
                self.exec_vex_fp_logic(c, rex, mem, start, op)
            }
            // MIN/MAX 5D/5F：pp 0=PS 1=PD 2=SS 3=SD
            0x5d | 0x5f => {
                let is_max = op == 0x5f;
                match pp {
                    0 => self.exec_vex_minmax(c, rex, mem, start, 32, is_max, false),
                    1 => self.exec_vex_minmax(c, rex, mem, start, 64, is_max, false),
                    2 => self.exec_vex_minmax(c, rex, mem, start, 32, is_max, true),
                    _ => self.exec_vex_minmax(c, rex, mem, start, 64, is_max, true),
                }
            }
            // VCMP 0F C2 + imm8：pp 0=PS 1=PD 2=SS 3=SD
            0xc2 => match pp {
                0 => self.exec_vex_cmp(c, rex, mem, start, 32, false),
                1 => self.exec_vex_cmp(c, rex, mem, start, 64, false),
                2 => self.exec_vex_cmp(c, rex, mem, start, 32, true),
                _ => self.exec_vex_cmp(c, rex, mem, start, 64, true),
            },
            // VUCOMI/VCOMI 0F 2E/2F：pp 0=SS 1=SD
            0x2e | 0x2f => {
                if pp > 1 {
                    return Exec::Fault("VEX UCOMI 需 pp=0/1".into());
                }
                let bits = if pp == 1 { 64 } else { 32 };
                self.exec_vex_ucomi(c, rex, mem, start, bits)
            }
            // VCVT*：5A（0=CVTPS2PD、1=CVTPD2PS、2=CVTSS2SD、3=CVTSD2SS）
            0x5a => match pp {
                0 => self.exec_vex_cvt_pd(c, rex, mem, start, 0),
                1 => self.exec_vex_cvt_pd(c, rex, mem, start, 1),
                2 => self.exec_vex_cvt_pd(c, rex, mem, start, 2),
                _ => self.exec_vex_cvt_pd(c, rex, mem, start, 3),
            },
            // 0F 5B：0（无前缀）=VCVTDQ2PS、1（66）=VCVTPS2DQ、2（F3）=VCVTTPS2DQ；pp=3（F2）非法
            0x5b => match pp {
                0 => self.exec_vex_cvt_dq(c, rex, mem, start, 0),
                1 => self.exec_vex_cvt_dq(c, rex, mem, start, 1),
                2 => self.exec_vex_cvt_dq(c, rex, mem, start, 2),
                _ => Exec::Fault("VEX 0F 5B pp=3 非法".into()),
            },
            // 0F E6：2（F3）=VCVTDQ2PD、3（F2）=VCVTPD2DQ、1（66）=VCVTTPD2DQ；pp=0 非法
            0xe6 => match pp {
                2 => self.exec_vex_cvt_e6(c, rex, mem, start, 0),
                3 => self.exec_vex_cvt_e6(c, rex, mem, start, 1),
                1 => self.exec_vex_cvt_e6(c, rex, mem, start, 2),
                _ => Exec::Fault("VEX 0F E6 pp=0 非法".into()),
            },
            0x2a => match pp {
                2 => self.exec_vex_cvt_int_to_fp(c, rex, mem, start, 32),
                3 => self.exec_vex_cvt_int_to_fp(c, rex, mem, start, 64),
                _ => Exec::Fault("VEX 0F 2A pp 非法".into()),
            },
            0x2c => match pp {
                2 => self.exec_vex_cvt_fp_to_int(c, rex, mem, start, 32, true),
                3 => self.exec_vex_cvt_fp_to_int(c, rex, mem, start, 64, true),
                _ => Exec::Fault("VEX 0F 2C pp 非法".into()),
            },
            0x2d => match pp {
                2 => self.exec_vex_cvt_fp_to_int(c, rex, mem, start, 32, false),
                3 => self.exec_vex_cvt_fp_to_int(c, rex, mem, start, 64, false),
                _ => Exec::Fault("VEX 0F 2D pp 非法".into()),
            },
            // VPSHUFD（pp=1）无 vvvv；VPSHUFLW/VPSHUFHW（pp=2/3）低/高半取 rm、另一半取 vvvv
            0x70 => match pp {
                0 => Exec::Fault("VEX 0F 70 pp=0 非法".into()),
                1 => self.exec_vex_pshufd(c, rex, mem, start),
                2 => self.exec_vex_pshufhw(c, rex, mem, start),
                _ => self.exec_vex_pshuflw(c, rex, mem, start),
            },
            // VSHUFPS/PD（C6）
            0xc6 => match pp {
                0 => self.exec_vex_shufps(c, rex, mem, start),
                1 => self.exec_vex_shufpd(c, rex, mem, start),
                _ => Exec::Fault("VEX 0F C6 pp 非法".into()),
            },
            // VMOVD/VMOVQ xmm↔GPR（6E/7E）：66=VMOVD（w=0）/VMOVQ（W=1），F3=VMOVQ
            0x6e => {
                if pp != 1 {
                    return Exec::Fault("VEX 0F 6E 需 pp=66".into());
                }
                let width = if w { 64 } else { 32 };
                self.exec_vex_movd_to_xmm(c, rex, mem, start, width)
            }
            0x7e => {
                if pp == 1 {
                    let width = if w { 64 } else { 32 };
                    self.exec_vex_movd_from_xmm(c, rex, mem, start, width)
                } else if pp == 2 {
                    // VMOVQ xmm ← xmm/m64（VEX.128.F3.0F 7E）：写低 64、高 64 清零
                    self.exec_vex_movq_to_xmm(c, rex, mem, start)
                } else {
                    Exec::Fault("VEX 0F 7E 需 pp=66/F3".into())
                }
            }
            // VMOVMSKPS/PD（50）pp 0=PS 1=PD
            0x50 => match pp {
                0 => self.exec_xmm_msk(c, rex, ("VMOVMSKPS", 32)),
                1 => self.exec_xmm_msk(c, rex, ("VMOVMSKPD", 64)),
                _ => Exec::Fault("VEX 0F 50 pp 非法".into()),
            },
            // VPEXTRW/PINSRW（C5/C4）
            0xc5 => {
                if pp != 1 {
                    return Exec::Fault("VEX 0F C5 需 pp=66".into());
                }
                self.exec_vex_pextrw(c, rex)
            }
            0xc4 => {
                if pp != 1 {
                    return Exec::Fault("VEX 0F C4 需 pp=66".into());
                }
                self.exec_vex_pinsrw(c, rex, if w { 64 } else { 32 })
            }
            // 整数 XMM 二元运算（全部 66 前缀）：lane 骨架与 legacy 相同，但左源是 vvvv。
            // 这份 opcode 集合与 legacy 的 66 0F 整数子集一致（由 exec_vex_int_op 再确认
            // 各自的 lane 宽度/比较/饱和语义）。
            0xfe | 0xfd | 0xd4 | 0xfc | 0xfa | 0xf9 | 0xfb | 0xf8 | 0xdb | 0xdf | 0xeb | 0xef
            | 0xec | 0xed | 0xe8 | 0xe9 | 0xdc | 0xdd | 0xd8 | 0xd9 | 0xd5 | 0xe5 | 0xf4 | 0xd6
            | 0xde | 0xda | 0xea | 0xe2 | 0xd7 | 0xf5 | 0xf6 | 0xe0 | 0xe1 | 0xe3 | 0xe4 | 0x68
            | 0x69 | 0x6a | 0x60 | 0x61 | 0x62 | 0x6c | 0x6d | 0x63 | 0x67 | 0x6b | 0x74 | 0x75
            | 0x76 | 0x64 | 0x65 | 0x66 | 0xd1 | 0xd2 | 0xd3 | 0xf1 | 0xf2 | 0xf3 | 0x72 | 0x73
            | 0x71 => {
                if pp != 1 {
                    return Exec::Fault(format!("VEX 0F {op:02X} 整数形态需 pp=66"));
                }
                self.exec_vex_int_op(op, c, rex, mem, start)
            }
            _ => {
                self.unsupported_opcodes.insert(0x0f00 | op as u16);
                Exec::Fault(format!("VEX 0F {op:02X} 未实现"))
            }
        }
    }

    /// 0.61.0 / 0.62.0 / 0.64.0 / 0.65.0 / 0.66.0 / 0.67.0 / 0.68.0：VEX 0F38 map：VPSHUFB（00）、
    /// VPERMILPS/PD 寄存器形式（0C/0D）、VTESTPS/PD（0E/0F）、
    /// VBROADCASTSS/SD/F128（18/19/1A）、AVX2 VPERMD（36）、
    /// VPBROADCASTD/Q（58/59）、VBROADCASTI128（5A）、VPBROADCASTB/W（78/79）、
    /// AVX2 变量移位 VPSRLVD/Q（45）、VPSRAVD（46）、VPSLLVD/Q（47）、
    /// AVX2 整数乘加/水平减法/符号/绝对值/舍入乘法 VPMADDUBSW/VPHSUB*/VPSIGN*/VPABS*/VPMULHRSW/VPMULDQ/VPMULLD
    /// （04..0B/1C..1E/28/40）、窄到宽符号/零扩展搬移 VPMOVSX/VPMOVZX（20..25/30..35）、
    /// 掩码加载/存储 VPMASKMOVD/Q（8C）、VMASKMOVPS/PD load/store（2C/2D/2E/2F）、
    /// AVX2 gather VPGATHER*/VGATHER*（90/92）；其余未实现。
    fn exec_vex_0f38(
        &mut self,
        vex: VexPrefix,
        rex: u8,
        op: u8,
        c: &mut Code<'_>,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        match (vex.pp, op) {
            (1, 0x04..=0x0b | 0x1c..=0x1e | 0x28 | 0x40) => {
                self.exec_vex_avx2_intmul(vex, op, c, rex, mem, start)
            }
            (1, 0x38..=0x3f) => self.exec_vex_avx2_minmax(vex, op, c, rex, mem, start),
            (1, 0x20..=0x25 | 0x30..=0x35) => {
                self.exec_vex_avx2_extend(vex, op, c, rex, mem, start)
            }
            (1, 0x00) if vex.l => self.exec_vex_pshufb_256(c, rex, mem, start),
            (1, 0x00) => self.exec_vex_pshufb(c, rex, mem, start),
            (1, 0x0c | 0x0d | 0x0e | 0x0f | 0x18 | 0x19 | 0x1a) => {
                self.exec_vex_perm_ext(vex, 2, op, c, rex, mem, start)
            }
            (1, 0x36 | 0x58 | 0x59 | 0x5a | 0x78 | 0x79) => {
                self.exec_vex_avx2_perm(vex, 2, op, c, rex, mem, start)
            }
            (1, 0x45..=0x47) => self.exec_vex_avx2_varshift(vex, op, c, rex, mem, start),
            (1, 0x2c | 0x2d | 0x2e | 0x2f | 0x8c) => {
                self.exec_vex_avx2_maskmov(vex, op, c, rex, mem, start)
            }
            (1, 0x90 | 0x92) => self.exec_vex_avx2_gather(vex, op, c, rex, mem),
            _ => {
                self.unsupported_opcodes.insert(0x0f00 | op as u16);
                Exec::Fault(format!("VEX 0F38 pp={} op={op:02X} 未实现", vex.pp_name()))
            }
        }
    }

    /// 0.64.0 / 0.65.0：VEX 0F3A map：VPERMILPS/PD imm8（04/05）、VPERM2F128（06）、
    /// VBLENDPS/PD（0C/0D）、VINSERTF128/VEXTRACTF128（18/19）、AVX2 VPERMQ（00）、
    /// VPBLENDD（02）、VPERM2I128（46）；其余未实现。
    fn exec_vex_0f3a(
        &mut self,
        vex: VexPrefix,
        rex: u8,
        op: u8,
        c: &mut Code<'_>,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        match (vex.pp, op) {
            (1, 0x04 | 0x05 | 0x06 | 0x0c | 0x0d | 0x18 | 0x19) => {
                self.exec_vex_perm_ext(vex, 3, op, c, rex, mem, start)
            }
            (1, 0x00 | 0x02 | 0x46) => self.exec_vex_avx2_perm(vex, 3, op, c, rex, mem, start),
            _ => {
                self.unsupported_opcodes.insert(0x0f00 | op as u16);
                Exec::Fault(format!("VEX 0F3A pp={} op={op:02X} 未实现", vex.pp_name()))
            }
        }
    }

    /// 0.64.0 / WP3.7：VEX 0F38/0F3A 浮点洗牌/广播/混合/测试统一骨架。
    ///
    /// 语义角色按 GNU as 精确编码 + 真机黑盒逐族标定（FVECT9 / ADR 0064）：
    /// - VPERMILPS/PD 寄存器形式（0F38 0C/0D）：data=vvvv、idx=rm；
    ///   PS 逐 lane 取 idx&3，PD 逐 lane 取 (idx>>1)&1（每 128 位半独立）。
    /// - VPERMILPS/PD imm8 形式（0F3A 04/05）：源=rm；PS 每 lane 取 imm8[2i+1:2i]，
    ///   PD 每 lane 取 imm8[i]（每半独立）。
    /// - VTESTPS/PD（0F38 0E/0F）：vvvv 必须为 0；第一源=vvvv、第二源=rm；
    ///   ZF=(a&b) 无符号位，CF=((~a)&b) 无符号位，其余算术标志清零，不写目的。
    /// - VBROADCAST*（0F38 18/19/1A）：内存源；18 允许 L=0/1（L=0 亦允许寄存器），
    ///   19/1A 仅 L=1 且仅内存。
    /// - VPERM2F128（0F3A 06）：lo=imm8[3]?0:[vvvv0,vvvv1,rm0,rm1][imm8[1:0]]，
    ///   hi=imm8[7]?0:[...][imm8[5:4]]；imm8[2]/[6] 忽略。
    /// - VBLENDPS/PD（0F3A 0C/0D）：lane i 取 rm 当 imm8[i]=1，否则取 vvvv。
    /// - VINSERTF128/VEXTRACTF128（0F3A 18/19）：imm8[0] 选半；VEXTRACTF128
    ///   的源是 ModRM.reg、目的是 ModRM.rm（vvvv 必须为 0）。
    #[allow(clippy::too_many_arguments)]
    fn exec_vex_perm_ext(
        &mut self,
        vex: VexPrefix,
        map: u8,
        op: u8,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let reject = |cpu: &mut Self| -> Exec {
            cpu.unsupported_opcodes.insert(0x0f00 | op as u16);
            Exec::Fault(format!(
                "VEX 0F{:02X} pp={} W={} L={} op={op:02X} 未实现",
                map,
                vex.pp_name(),
                vex.w as u8,
                vex.l as u8
            ))
        };
        if vex.pp != 1 || vex.w {
            return reject(self);
        }
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX 0F38/0F3A ModRM 截断".into()),
        };
        let imm = if map == 3 {
            match c.u8() {
                Some(v) => v,
                None => return Exec::Fault("VEX 0F3A 缺 imm8".into()),
            }
        } else {
            0
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let vv = self.vex_vvvv as usize;
        let l = vex.l;
        let dst_reg = reg as usize;

        match (map, op) {
            // ---- 0F38：VPERMILPS/PD 寄存器形式 ----
            (2, 0x0c | 0x0d) => {
                let (src_lo, src_hi) = match self.read_src_vex(mem, &rm, rip_next, l) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                let is_pd = op == 0x0d;
                let (dlo, dhi) = (self.xmm[vv], self.ymm_hi[vv]);
                self.xmm[dst_reg] = if is_pd {
                    vpermilpd_reg_128(dlo, src_lo)
                } else {
                    vpermilps_reg_128(dlo, src_lo)
                };
                self.ymm_hi[dst_reg] = if l {
                    if is_pd {
                        vpermilpd_reg_128(dhi, src_hi)
                    } else {
                        vpermilps_reg_128(dhi, src_hi)
                    }
                } else {
                    0
                };
                Exec::Normal
            }
            // ---- 0F38：VTESTPS/PD（vvvv 必须为 0）----
            (2, 0x0e | 0x0f) => {
                if vex.vvvv != 0 {
                    return reject(self);
                }
                let (src_lo, src_hi) = match self.read_src_vex(mem, &rm, rip_next, l) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                let bits = if op == 0x0f { 64 } else { 32 };
                let (cf0, zf0) = vtest_flags_128(self.xmm[0], src_lo, bits);
                let (cf, zf) = if l {
                    let (cf1, zf1) = vtest_flags_128(self.ymm_hi[0], src_hi, bits);
                    (cf0 && cf1, zf0 && zf1)
                } else {
                    (cf0, zf0)
                };
                let mut f = 0u64;
                if cf {
                    f |= CF;
                }
                if zf {
                    f |= ZF;
                }
                self.flags = (self.flags & !(ZF | PF | CF | OF | SF | AF)) | f;
                Exec::Normal
            }
            // ---- 0F38：VBROADCASTSS / SD / F128（内存源）----
            (2, 0x18..=0x1a) => {
                let nbytes = match op {
                    0x18 if !l => 4,
                    0x18 => 4,
                    0x19 if l => 8,
                    0x1a if l => 16,
                    _ => return reject(self),
                };
                if matches!(rm, Operand::Reg(_)) && !(op == 0x18 && !l) {
                    // SDM：VEX.256 的 VBROADCAST 仅允许内存源
                    return reject(self);
                }
                let word = match self.read_vex_bytes(mem, &rm, rip_next, nbytes) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                match op {
                    0x18 => {
                        // VBROADCASTSS：32 位字复制到全部 4/8 个 lane
                        let w = word & 0xffff_ffff;
                        let v = w | (w << 32) | (w << 64) | (w << 96);
                        self.xmm[dst_reg] = v;
                        self.ymm_hi[dst_reg] = if l { v } else { 0 };
                    }
                    0x19 => {
                        // VBROADCASTSD：64 位字复制到全部 4 个 lane
                        let w = word & 0xffff_ffff_ffff_ffff;
                        let v = w | (w << 64);
                        self.xmm[dst_reg] = v;
                        self.ymm_hi[dst_reg] = v;
                    }
                    _ => {
                        // VBROADCASTF128：128 位复制到两个 128 位半
                        self.xmm[dst_reg] = word;
                        self.ymm_hi[dst_reg] = word;
                    }
                }
                Exec::Normal
            }
            // ---- 0F3A：VPERMILPS/PD imm8（源=rm）----
            (3, 0x04 | 0x05) => {
                let (src_lo, src_hi) = match self.read_src_vex(mem, &rm, rip_next, l) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                let is_pd = op == 0x05;
                self.xmm[dst_reg] = if is_pd {
                    vpermilpd_imm_128(src_lo, imm)
                } else {
                    vpermilps_imm_128(src_lo, imm)
                };
                self.ymm_hi[dst_reg] = if l {
                    // VPERMILPD ymm：4 个 64 位 lane 的选择子是 imm8[3:0]，
                    // 高半 lane2/3 对应 imm8[2]/imm8[3] → 传 imm>>2；
                    // VPERMILPS ymm：两半各用 imm8 的 4 个 2-bit 选择子（imm8[7:0]）。
                    if is_pd {
                        vpermilpd_imm_128(src_hi, imm >> 2)
                    } else {
                        vpermilps_imm_128(src_hi, imm)
                    }
                } else {
                    0
                };
                Exec::Normal
            }
            // ---- 0F3A：VPERM2F128（L=1）----
            (3, 0x06) if l => {
                let (src_lo, src_hi) = match self.read_src_vex(mem, &rm, rip_next, l) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                let (vlo, vhi) = (self.xmm[vv], self.ymm_hi[vv]);
                let pick = |k: u8| -> u128 {
                    match k {
                        0 => vlo,
                        1 => vhi,
                        2 => src_lo,
                        _ => src_hi,
                    }
                };
                let lo = if imm & 0x08 != 0 { 0 } else { pick(imm & 3) };
                let hi = if imm & 0x80 != 0 {
                    0
                } else {
                    pick((imm >> 4) & 3)
                };
                self.xmm[dst_reg] = lo;
                self.ymm_hi[dst_reg] = hi;
                Exec::Normal
            }
            // ---- 0F3A：VBLENDPS/PD ----
            (3, 0x0c | 0x0d) => {
                let (src_lo, src_hi) = match self.read_src_vex(mem, &rm, rip_next, l) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                let bits = if op == 0x0d { 64 } else { 32 };
                let (vlo, vhi) = (self.xmm[vv], self.ymm_hi[vv]);
                // VBLENDPS/PD ymm：lane 0..7 / 0..3 依次取 imm8[0..7] / imm8[0..3]，
                // 即低半用 imm 低 `128/bits` 位，高半用紧接的 `128/bits` 位。
                let half_shift = 128 / bits;
                self.xmm[dst_reg] = vblend_imm_128(vlo, src_lo, imm, bits);
                self.ymm_hi[dst_reg] = if l {
                    vblend_imm_128(vhi, src_hi, imm >> half_shift, bits)
                } else {
                    0
                };
                Exec::Normal
            }
            // ---- 0F3A：VINSERTF128（L=1，只用 rm 的低 128 位）----
            (3, 0x18) if l => {
                let (src_lo, _) = match self.read_src_vex(mem, &rm, rip_next, l) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                let (vlo, vhi) = (self.xmm[vv], self.ymm_hi[vv]);
                let (lo, hi) = if imm & 1 == 0 {
                    (src_lo, vhi)
                } else {
                    (vlo, src_lo)
                };
                self.xmm[dst_reg] = lo;
                self.ymm_hi[dst_reg] = hi;
                Exec::Normal
            }
            // ---- 0F3A：VEXTRACTF128（L=1；源=ModRM.reg、目的=ModRM.rm）----
            (3, 0x19) if l => {
                if vex.vvvv != 0 {
                    return reject(self);
                }
                let val = if imm & 1 == 0 {
                    self.xmm[dst_reg]
                } else {
                    self.ymm_hi[dst_reg]
                };
                match self.write_xmm(mem, &rm, rip_next, val) {
                    Ok(()) => {
                        if let Operand::Reg(i) = rm {
                            self.ymm_hi[i as usize] = 0;
                        }
                        Exec::Normal
                    }
                    Err(e) => Exec::Fault(e),
                }
            }
            _ => reject(self),
        }
    }

    /// 0.65.0 / WP3.7：AVX2 256 位整数洗牌/广播/混合统一骨架（FVECT10 / ADR 0065）。
    ///
    /// 语义角色按 GNU as 精确编码 + 真机黑盒逐族标定：
    /// - VPERMD（0F38 36，L=1、W=0）：data=rm（256 位全局 8 选 1）、idx=vvvv，sel=idx&7。
    /// - VPERMQ（0F3A 00，L=1、vvvv=0、W 任意）：源=rm 全 256 位 4 个 qword；
    ///   低半用 imm[3:0]、高半用 imm[7:4]，半内 qword0=sel(imm[1:0])、qword1=sel(imm[3:2])。
    /// - VPERM2I128（0F3A 46，L=1、W=0）：[vvvv.lo,vvvv.hi,rm.lo,rm.hi]，
    ///   lo=imm[3]?0:表[imm[1:0]]，hi=imm[7]?0:表[imm[5:4]]，imm[2]/[6] 忽略。
    /// - VPBLENDD（0F3A 02，L=0/1、W=0）：lane i 取 rm 当 imm8[i]=1，否则 vvvv；
    ///   高半传 imm>>4。
    /// - VPBROADCASTB/W/D/Q（0F38 78/79/58/59，L=0/1、W=0、vvvv=0）：
    ///   取 rm 低 1/2/4/8 字节或等宽内存源广播；L=0 清 YMM 高半。
    /// - VBROADCASTI128（0F38 5A，L=1、W=0、vvvv=0、仅内存源）：低 128 复制到高 128。
    #[allow(clippy::too_many_arguments)]
    fn exec_vex_avx2_perm(
        &mut self,
        vex: VexPrefix,
        map: u8,
        op: u8,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let reject = |cpu: &mut Self| -> Exec {
            cpu.unsupported_opcodes.insert(0x0f00 | op as u16);
            Exec::Fault(format!(
                "VEX 0F{:02X} pp={} W={} L={} vvvv={} op={op:02X} 未实现",
                map,
                vex.pp_name(),
                vex.w as u8,
                vex.l as u8,
                vex.vvvv
            ))
        };
        if vex.pp != 1 {
            return reject(self);
        }
        let l = vex.l;
        let vv = self.vex_vvvv as usize;
        let valid = match (map, op) {
            (2, 0x36) => l && !vex.w,
            (2, 0x58 | 0x59 | 0x78 | 0x79) => !vex.w && vv == 0,
            (2, 0x5a) => l && !vex.w && vv == 0,
            (3, 0x00) => l && vv == 0,
            (3, 0x02) => !vex.w,
            (3, 0x46) => l && !vex.w,
            _ => false,
        };
        if !valid {
            return reject(self);
        }
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX AVX2 整数扩展 ModRM 截断".into()),
        };
        let imm = if map == 3 {
            match c.u8() {
                Some(v) => v,
                None => return Exec::Fault("VEX 0F3A 缺 imm8".into()),
            }
        } else {
            0
        };
        if (map, op) == (2, 0x5a) && !matches!(rm, Operand::Mem(_)) {
            return reject(self);
        }
        let rip_next = start.wrapping_add(c.p as u64);
        let dst = reg as usize;
        match (map, op) {
            (2, 0x36) => {
                // VPERMD：data=rm（全 256 位 8 选 1），idx=vvvv。
                let (b_lo, b_hi) = match self.read_ymm(mem, &rm, rip_next) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                let (lo, hi) = avx2_vpermd(self.xmm[vv], self.ymm_hi[vv], b_lo, b_hi);
                self.xmm[dst] = lo;
                self.ymm_hi[dst] = hi;
                Exec::Normal
            }
            (3, 0x00) => {
                // VPERMQ：源=rm 全 256 位 4 个 qword，低半用 imm[3:0]、高半用 imm[7:4]。
                let (s_lo, s_hi) = match self.read_ymm(mem, &rm, rip_next) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                let (lo, hi) = avx2_vpermq(s_lo, s_hi, imm);
                self.xmm[dst] = lo;
                self.ymm_hi[dst] = hi;
                Exec::Normal
            }
            (3, 0x46) => {
                // VPERM2I128：两半从 [vvvv.lo,vvvv.hi,rm.lo,rm.hi] 选择或清零。
                let (b_lo, b_hi) = match self.read_ymm(mem, &rm, rip_next) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                let (lo, hi) = avx2_vperm2i128(self.xmm[vv], self.ymm_hi[vv], b_lo, b_hi, imm);
                self.xmm[dst] = lo;
                self.ymm_hi[dst] = hi;
                Exec::Normal
            }
            (3, 0x02) => {
                // VPBLENDD：逐 dword 按 imm8 选 rm/vvvv，高半用 imm>>4。
                let (b_lo, b_hi) = match self.read_src_vex(mem, &rm, rip_next, l) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                self.xmm[dst] = avx2_vpblendd_128(self.xmm[vv], b_lo, imm);
                self.ymm_hi[dst] = if l {
                    avx2_vpblendd_128(self.ymm_hi[vv], b_hi, imm >> 4)
                } else {
                    0
                };
                Exec::Normal
            }
            (2, 0x78 | 0x79 | 0x58 | 0x59 | 0x5a) => {
                let nbytes = match op {
                    0x78 => 1,
                    0x79 => 2,
                    0x58 => 4,
                    0x59 => 8,
                    _ => 16,
                };
                let word = match self.read_vex_bytes(mem, &rm, rip_next, nbytes) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                let (lo, hi) = avx2_broadcast(word, (8 * nbytes) as u32, l);
                self.xmm[dst] = lo;
                self.ymm_hi[dst] = hi;
                Exec::Normal
            }
            _ => reject(self),
        }
    }

    /// 0.66.0 / WP3.7：AVX2 256 位变量移位统一骨架（FVECT11 / ADR 0066）。
    ///
    /// 语义角色按 GNU as 精确编码 + 真机黑盒逐族标定：
    /// - VEX.256/128，map=2（0F38）、pp=66、L=0/1、无 imm8；
    ///   vvvv=data，rm=count（寄存器或内存源），dst=ModRM.reg。
    /// - VPSLLVD（0F38 47 W=0）、VPSLLVQ（0F38 47 W=1）；
    ///   VPSRLVD（0F38 45 W=0）、VPSRLVQ（0F38 45 W=1）；
    ///   VPSRAVD（0F38 46 W=0；W=1 为非法形态，真机 #UD）。
    /// - 左移/逻辑右移：count >= lane bits 时结果为 0（不做硬件 count 截断）。
    /// - 算术右移：等效 count = min(count, lane bits - 1)；正数右移为 0、
    ///   负数右移符号位填满。
    /// - L=0 写 XMM 并清零 YMM 高半；所有形态均不写 EFLAGS。
    #[allow(clippy::too_many_arguments)]
    fn exec_vex_avx2_varshift(
        &mut self,
        vex: VexPrefix,
        op: u8,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let reject = |cpu: &mut Self| -> Exec {
            cpu.unsupported_opcodes.insert(0x0f00 | op as u16);
            Exec::Fault(format!(
                "VEX 0F38 pp={} W={} L={} op={op:02X} 未实现",
                vex.pp_name(),
                vex.w as u8,
                vex.l as u8
            ))
        };
        if vex.pp != 1 || (op == 0x46 && vex.w) {
            return reject(self);
        }
        let bits = if vex.w { 64 } else { 32 };
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX AVX2 变量移位 ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let dst = reg as usize;
        let vv = self.vex_vvvv as usize;
        let (cnt_lo, cnt_hi) = match self.read_src_vex(mem, &rm, rip_next, vex.l) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        self.xmm[dst] = avx2_varshift_128(self.xmm[vv], cnt_lo, op, bits);
        self.ymm_hi[dst] = if vex.l {
            avx2_varshift_128(self.ymm_hi[vv], cnt_hi, op, bits)
        } else {
            0
        };
        Exec::Normal
    }

    /// 0.67.0 / WP3.7：AVX2 256 位 gather（VEX.256/128，map=2，pp=66，op=0x90/0x92）。
    ///
    /// 真机黑盒标定（AMD EPYC 9K65，GNU as 精确编码 + mmap 执行器，ADR 0067 / FVECT12）：
    /// - ModRM.reg = dst/mask-dest，VEX.vvvv = mask 源，VSIB.index = 索引向量，base = GPR；
    /// - op=0x90（VPGATHERDD/QD/DQ/QQ）与 op=0x92（VGATHERDPS/QPS/DPD/QDPD）纯搬移等价；
    /// - W=0 → 32 位数据 lane（mask 位 bit31），W=1 → 64 位数据 lane（mask 位 bit63）；
    /// - 索引 lane 恒 32 位零扩展，第 i 个数据 lane 用第 i 个 32 位索引 lane；
    ///   地址 = base + disp + scale * index_lane（SIB.scale=4/8 仅决定地址缩放）；
    /// - 仅 mask 符号位为 1 的 lane 读内存，禁用 lane 保留 dst 原值且越界索引不触发故障；
    /// - 执行后 VEX.vvvv 指定的 mask 向量清零；L=0 写 XMM 并清 YMM 高半；不写 EFLAGS；
    /// - op=0x91/0x93、非 VSIB 形态、scale∉{4,8} 真机 #UD → 显式 Fault + `unsupported_opcodes`。
    fn exec_vex_avx2_gather(
        &mut self,
        vex: VexPrefix,
        op: u8,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
    ) -> Exec {
        let reject = |cpu: &mut Self| -> Exec {
            cpu.unsupported_opcodes.insert(0x0f00 | op as u16);
            Exec::Fault(format!(
                "VEX 0F38 pp={} W={} L={} op={op:02X} gather 形态未实现",
                vex.pp_name(),
                vex.w as u8,
                vex.l as u8
            ))
        };
        if vex.pp != 1 || !matches!(op, 0x90 | 0x92) {
            return reject(self);
        }
        let modrm = match c.u8() {
            Some(v) => v,
            None => return Exec::Fault("VEX AVX2 gather ModRM 截断".into()),
        };
        let mod_ = modrm >> 6;
        let reg = ((modrm >> 3) & 7) | if rex & 4 != 0 { 8 } else { 0 };
        let rm = modrm & 7;
        if mod_ == 3 || rm != 4 {
            return reject(self);
        }
        let sib = match c.u8() {
            Some(v) => v,
            None => return Exec::Fault("VEX AVX2 gather SIB 截断".into()),
        };
        let scale = 1u64 << (sib >> 6);
        if scale != 4 && scale != 8 {
            return reject(self);
        }
        let idx = (((sib >> 3) & 7) | if rex & 2 != 0 { 8 } else { 0 }) as usize;
        let bnum = (sib & 7) | if rex & 1 != 0 { 8 } else { 0 };
        let has_base = !((sib & 7) == 5 && mod_ == 0);
        let base = if has_base {
            self.regs[bnum as usize]
        } else {
            0
        };
        let disp: i64 = match mod_ {
            1 => match c.i8() {
                Some(v) => v as i64,
                None => return Exec::Fault("VEX AVX2 gather disp8 截断".into()),
            },
            2 => match c.i32() {
                Some(v) => v as i64,
                None => return Exec::Fault("VEX AVX2 gather disp32 截断".into()),
            },
            _ => 0,
        };
        let base_addr = base.wrapping_add(disp as u64);
        let dst = reg as usize;
        let vv = self.vex_vvvv as usize;
        let data_bits = if vex.w { 64 } else { 32 };
        let lane_bytes = data_bits / 8;
        let idx_lo = self.xmm[idx];
        let idx_hi = if vex.l { self.ymm_hi[idx] } else { 0 };
        let mask_lo = self.xmm[vv];
        let mask_hi = if vex.l { self.ymm_hi[vv] } else { 0 };
        let mut out_lo = self.xmm[dst];
        let mut out_hi = if vex.l { self.ymm_hi[dst] } else { 0 };
        let lanes = (if vex.l { 256 } else { 128 }) / data_bits;
        for i in 0..lanes {
            let bit = data_bits * i + (data_bits - 1);
            let enabled = if bit < 128 {
                (mask_lo >> bit) & 1
            } else {
                (mask_hi >> (bit - 128)) & 1
            };
            if enabled == 0 {
                continue;
            }
            // 索引 lane 恒 32 位零扩展且连续编号：第 i 个数据 lane 取第 i 个 32 位索引 lane，
            // 与数据 lane 宽度（32/64）无关，故必须按 32*i 定位而非 data_bits*i。
            let ib = 32 * i;
            let ix = if ib + 32 <= 128 {
                ((idx_lo >> ib) & 0xFFFF_FFFF) as u64
            } else {
                ((idx_hi >> (ib - 128)) & 0xFFFF_FFFF) as u64
            };
            let addr = base_addr.wrapping_add(scale.wrapping_mul(ix));
            let mut buf = [0u8; 8];
            if let Err(e) = mem.read(addr, &mut buf[..lane_bytes]) {
                return Exec::Fault(format!("VEX AVX2 gather 内存读取失败: {e}"));
            }
            let word = u64::from_le_bytes(buf) as u128;
            let shift = data_bits * i;
            if shift + data_bits <= 128 {
                let lane_mask = ((1u128 << data_bits) - 1) << shift;
                out_lo = (out_lo & !lane_mask) | ((word << shift) & lane_mask);
            } else {
                let sh = shift - 128;
                let lane_mask = ((1u128 << data_bits) - 1) << sh;
                out_hi = (out_hi & !lane_mask) | ((word << sh) & lane_mask);
            }
        }
        self.xmm[dst] = out_lo;
        self.ymm_hi[dst] = out_hi;
        self.xmm[vv] = 0;
        self.ymm_hi[vv] = 0;
        Exec::Normal
    }

    /// 0.69.0：AVX2 窄到宽符号/零扩展搬移 VPMOVSX/VPMOVZX（0F38 20..25 / 30..35）。
    ///
    /// 真机黑盒标定（AMD EPYC 9K65，GNU as 精确编码，见 ADR 0069 / FVECT14）：
    /// - VEX.128/256，map=2、pp=66、W 忽略、VEX.vvvv 必须为 0；无 imm8；
    ///   ModRM.reg=目的向量，ModRM.rm=源（mod=3 寄存器 xmm，或内存 m{src_bytes}）。
    /// - 输入 lane 宽 in_bits∈{8,16,32}，输出 lane 宽 = 目的宽度 / lane 数；
    ///   源字节数由 opcode 与 L 决定（L=1 恰为 L=0 的两倍）。
    /// - VPMOVSX 按符号扩展，VPMOVZX 零扩展；L=0 写 XMM 并清零 YMM 高半；
    ///   源向量与内存源均不被修改，不写 EFLAGS。
    /// - pp≠66 或 vvvv≠0 在宿主真机 #UD → 显式 Fault + `unsupported_opcodes`。
    fn exec_vex_avx2_extend(
        &mut self,
        vex: VexPrefix,
        op: u8,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let reject = |cpu: &mut Self| -> Exec {
            cpu.unsupported_opcodes.insert(0x0f00 | op as u16);
            Exec::Fault(format!(
                "VEX 0F38 pp={} W={} L={} op={op:02X} 窄到宽扩展搬移形态未实现",
                vex.pp_name(),
                vex.w as u8,
                vex.l as u8
            ))
        };
        if vex.pp != 1 || self.vex_vvvv != 0 {
            return reject(self);
        }
        // (in_bits, src_bytes_L0, src_bytes_L1)
        let (in_bits, sb0, sb1) = match op {
            0x20 | 0x30 => (8u32, 8usize, 16usize),
            0x21 | 0x31 => (8, 4, 8),
            0x22 | 0x32 => (8, 2, 4),
            0x23 | 0x33 => (16, 8, 16),
            0x24 | 0x34 => (16, 4, 8),
            0x25 | 0x35 => (32, 8, 16),
            _ => return reject(self),
        };
        let signed = op < 0x30;
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX AVX2 扩展搬移 ModRM 截断".into()),
        };
        let src_bytes = if vex.l { sb1 } else { sb0 };
        let dst_bits = if vex.l { 256u32 } else { 128u32 };
        let lanes = (src_bytes * 8 / in_bits as usize) as u32;
        let out_bits = dst_bits / lanes;
        let mut raw = [0u8; 16];
        match rm {
            Operand::Reg(i) => {
                let v = self.xmm[i as usize].to_le_bytes();
                raw[..src_bytes].copy_from_slice(&v[..src_bytes]);
            }
            _ => match self.op_addr(&rm, start.wrapping_add(c.p as u64)) {
                Some(addr) => {
                    if let Err(e) = mem.read(addr, &mut raw[..src_bytes]) {
                        return Exec::Fault(format!("VEX AVX2 扩展搬移内存读取失败: {e}"));
                    }
                }
                None => return reject(self),
            },
        }
        let in_mask = (1u128 << in_bits) - 1;
        let out_mask = (1u128 << out_bits) - 1;
        let mut out_lo = 0u128;
        let mut out_hi = 0u128;
        for i in 0..lanes as usize {
            let off = i * (in_bits as usize / 8);
            let mut word = 0u128;
            for b in 0..(in_bits as usize / 8) {
                word |= (raw[off + b] as u128) << (8 * b);
            }
            if signed && word & (1u128 << (in_bits - 1)) != 0 {
                word |= !in_mask;
            }
            let word = word & out_mask;
            let shift = out_bits as usize * i;
            if shift < 128 {
                out_lo |= word << shift;
            } else {
                out_hi |= word << (shift - 128);
            }
        }
        self.xmm[reg as usize] = out_lo;
        self.ymm_hi[reg as usize] = out_hi;
        Exec::Normal
    }

    /// 0.70.0：AVX2 整数乘加 / 水平减法 / 符号 / 绝对值 / 舍入乘法与长乘法。
    ///
    /// 真机精确编码标定（见 ADR 0070 / PANOPT-FVECT15）：
    /// - VEX.128/256，map=2（0F38）、pp=66、W 忽略、无 imm8；
    /// - 双源 10 个：04 VPMADDUBSW、05 VPHSUBW、06 VPHSUBD、07 VPHSUBSW、
    ///   08 VPSIGNB、09 VPSIGNW、0A VPSIGND、0B VPMULHRSW、28 VPMULDQ、40 VPMULLD；
    ///   第一源取 `VEX.vvvv`，第二源取 ModRM.rm（寄存器或内存）；
    /// - 单源 3 个：1C VPABSB、1D VPABSW、1E VPABSD；源取 ModRM.rm，
    ///   `VEX.vvvv≠0` 在真机 #UD → 显式 Fault + `unsupported_opcodes`；
    /// - pp≠66 在真机 #UD；W=0/1 语义等价；L=0 写 XMM 并清零 YMM 高半；
    ///   源向量与内存源均不被修改，不写 EFLAGS。
    fn exec_vex_avx2_intmul(
        &mut self,
        vex: VexPrefix,
        op: u8,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let reject = |cpu: &mut Self| -> Exec {
            cpu.unsupported_opcodes.insert(0x0f00 | op as u16);
            Exec::Fault(format!(
                "VEX 0F38 pp={} W={} L={} op={op:02X} 整数乘加/符号/绝对值形态未实现",
                vex.pp_name(),
                vex.w as u8,
                vex.l as u8
            ))
        };
        let unary = matches!(op, 0x1c..=0x1e);
        if vex.pp != 1 || (unary && self.vex_vvvv != 0) {
            return reject(self);
        }
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX AVX2 整数乘加 ModRM 截断".into()),
        };
        let dst_bits = if vex.l { 256usize } else { 128usize };
        let src_bytes = dst_bits / 8;
        let mask = |bits: u32| -> u128 { (1u128 << bits) - 1 };
        let sext = |v: u128, bits: u32| -> i128 {
            let x = (v & mask(bits)) as i128;
            if x & (1i128 << (bits - 1)) != 0 {
                x - (1i128 << bits)
            } else {
                x
            }
        };
        let sat_s = |v: i128, bits: u32| -> i128 {
            let lo = -(1i128 << (bits - 1));
            let hi = (1i128 << (bits - 1)) - 1;
            v.max(lo).min(hi)
        };
        let get_lane = |v: &[u8; 32], idx: usize, bits: usize| -> u128 {
            let off = idx * (bits / 8);
            let mut w = 0u128;
            for b in 0..(bits / 8) {
                w |= (v[off + b] as u128) << (8 * b);
            }
            w
        };
        let put_lane = |out: &mut [u8; 32], idx: usize, bits: usize, val: u128| {
            let off = idx * (bits / 8);
            for b in 0..(bits / 8) {
                out[off + b] = (val >> (8 * b)) as u8;
            }
        };
        let mut a = [0u8; 32];
        if !unary {
            let vv = self.vex_vvvv as usize;
            a[..16].copy_from_slice(&self.xmm[vv].to_le_bytes());
            if vex.l {
                a[16..].copy_from_slice(&self.ymm_hi[vv].to_le_bytes());
            }
        }
        let mut b = [0u8; 32];
        match rm {
            Operand::Reg(i) => {
                b[..16].copy_from_slice(&self.xmm[i as usize].to_le_bytes());
                if vex.l {
                    b[16..].copy_from_slice(&self.ymm_hi[i as usize].to_le_bytes());
                }
            }
            _ => match self.op_addr(&rm, start.wrapping_add(c.p as u64)) {
                Some(addr) => {
                    if let Err(e) = mem.read(addr, &mut b[..src_bytes]) {
                        return Exec::Fault(format!("VEX AVX2 整数乘加内存读取失败: {e}"));
                    }
                }
                None => return reject(self),
            },
        }
        let mut out = [0u8; 32];
        match op {
            0x04 => {
                // VPMADDUBSW：第一源无符号字节 × 第二源有符号字节，两两相加后饱和有符号 16 位
                let n = dst_bits / 16;
                for i in 0..n {
                    let mut p = 0i128;
                    for j in 0..2 {
                        let av = get_lane(&a, 2 * i + j, 8) as i128;
                        let bv = sext(get_lane(&b, 2 * i + j, 8), 8);
                        p += av * bv;
                    }
                    put_lane(&mut out, i, 16, (sat_s(p, 16) as u128) & mask(16));
                }
            }
            0x05..=0x07 => {
                // VPHSUBW/VPHSUBD 回绕；VPHSUBSW 饱和有符号 16 位；
                // 每 128 位半：SRC1 的相邻水平差放低半，SRC2 的放高半
                let in_bits = if op == 0x06 { 32usize } else { 16usize };
                let out_bits = in_bits;
                let halves = if vex.l { 2usize } else { 1usize };
                let per_half = (128 / in_bits) / 2;
                let total_out = 128 / out_bits;
                for h in 0..halves {
                    let in_base = h * (128 / in_bits);
                    let out_base = h * total_out;
                    for i in 0..per_half {
                        let pa = sext(get_lane(&a, in_base + 2 * i, in_bits), in_bits as u32)
                            - sext(get_lane(&a, in_base + 2 * i + 1, in_bits), in_bits as u32);
                        let pb = sext(get_lane(&b, in_base + 2 * i, in_bits), in_bits as u32)
                            - sext(get_lane(&b, in_base + 2 * i + 1, in_bits), in_bits as u32);
                        let conv = |p: i128| -> u128 {
                            if op == 0x07 {
                                (sat_s(p, out_bits as u32) as u128) & mask(out_bits as u32)
                            } else {
                                (p as u128) & mask(out_bits as u32)
                            }
                        };
                        put_lane(&mut out, out_base + i, out_bits, conv(pa));
                        put_lane(&mut out, out_base + per_half + i, out_bits, conv(pb));
                    }
                }
            }
            0x08..=0x0a => {
                // VPSIGNB/W/D：第二源符号决定第一源取原值 / 取负 / 清零
                let bits = match op {
                    0x08 => 8usize,
                    0x09 => 16,
                    _ => 32,
                };
                let n = dst_bits / bits;
                for i in 0..n {
                    let av = get_lane(&a, i, bits);
                    let bv = sext(get_lane(&b, i, bits), bits as u32);
                    let r = if bv < 0 {
                        (0i128 - av as i128) as u128 & mask(bits as u32)
                    } else if bv > 0 {
                        av
                    } else {
                        0
                    };
                    put_lane(&mut out, i, bits, r);
                }
            }
            0x0b => {
                // VPMULHRSW：有符号 16 位相乘，加 0x4000 后算术右移 15 位，取低 16 位（不饱和）
                let n = dst_bits / 16;
                for i in 0..n {
                    let av = sext(get_lane(&a, i, 16), 16);
                    let bv = sext(get_lane(&b, i, 16), 16);
                    let r = (((av * bv + 0x4000) >> 15) as u128) & mask(16);
                    put_lane(&mut out, i, 16, r);
                }
            }
            0x1c..=0x1e => {
                // VPABSB/W/D：唯一源取有符号绝对值，最低值 0x80/0x8000/0x80000000 回绕为自身
                let bits = match op {
                    0x1c => 8usize,
                    0x1d => 16,
                    _ => 32,
                };
                let n = dst_bits / bits;
                for i in 0..n {
                    let av = sext(get_lane(&b, i, bits), bits as u32);
                    put_lane(&mut out, i, bits, av.unsigned_abs() & mask(bits as u32));
                }
            }
            0x28 => {
                // VPMULDQ：偶数 32 位 lane 有符号相乘 → 64 位结果
                let n = dst_bits / 64;
                for i in 0..n {
                    let av = sext(get_lane(&a, 2 * i, 32), 32);
                    let bv = sext(get_lane(&b, 2 * i, 32), 32);
                    put_lane(&mut out, i, 64, ((av * bv) as u128) & mask(64));
                }
            }
            0x40 => {
                // VPMULLD：32 位无符号相乘取低 32 位
                let n = dst_bits / 32;
                for i in 0..n {
                    let av = get_lane(&a, i, 32);
                    let bv = get_lane(&b, i, 32);
                    put_lane(&mut out, i, 32, (av * bv) & mask(32));
                }
            }
            _ => return reject(self),
        }
        let mut lo = 0u128;
        let mut hi = 0u128;
        for i in 0..16 {
            lo |= (out[i] as u128) << (8 * i);
            hi |= (out[16 + i] as u128) << (8 * i);
        }
        self.xmm[reg as usize] = lo;
        self.ymm_hi[reg as usize] = hi;
        Exec::Normal
    }

    /// 0.71.0：AVX2/SSE4.1 有符号/无符号整数极值（VPMIN/VPMAX，8/16/32 位 lane）。
    ///
    /// 真机黑盒标定（见 ADR 0071 / PANOPT-FVECT16）：
    /// - 8 个 opcode × L=0/1 = 16 个形态；`VEX.W` 忽略、`pp≠66` 真机 #UD；
    /// - 双源第一源取 `VEX.vvvv`，第二源取 ModRM.rm（寄存器或 `dst_bits/8` 字节内存源）；
    /// - 逐 lane 有符号/无符号取最小/最大，L=0 清 YMM 高半；
    /// - 源向量与内存源不变、不写 EFLAGS。
    fn exec_vex_avx2_minmax(
        &mut self,
        vex: VexPrefix,
        op: u8,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let reject = |cpu: &mut Self| -> Exec {
            cpu.unsupported_opcodes.insert(0x0f00 | op as u16);
            Exec::Fault(format!(
                "VEX 0F38 pp={} W={} L={} op={op:02X} 整数极值形态未实现",
                vex.pp_name(),
                vex.w as u8,
                vex.l as u8
            ))
        };
        if vex.pp != 1 {
            return reject(self);
        }
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX AVX2 整数极值 ModRM 截断".into()),
        };
        let dst_bits = if vex.l { 256usize } else { 128usize };
        let src_bytes = dst_bits / 8;
        let mask = |bits: u32| -> u128 { (1u128 << bits) - 1 };
        let sext = |v: u128, bits: u32| -> i128 {
            let x = (v & mask(bits)) as i128;
            if x & (1i128 << (bits - 1)) != 0 {
                x - (1i128 << bits)
            } else {
                x
            }
        };
        let get_lane = |v: &[u8; 32], idx: usize, bits: usize| -> u128 {
            let off = idx * (bits / 8);
            let mut w = 0u128;
            for b in 0..(bits / 8) {
                w |= (v[off + b] as u128) << (8 * b);
            }
            w
        };
        let put_lane = |out: &mut [u8; 32], idx: usize, bits: usize, val: u128| {
            let off = idx * (bits / 8);
            for b in 0..(bits / 8) {
                out[off + b] = (val >> (8 * b)) as u8;
            }
        };
        let mut a = [0u8; 32];
        let vv = self.vex_vvvv as usize;
        a[..16].copy_from_slice(&self.xmm[vv].to_le_bytes());
        if vex.l {
            a[16..].copy_from_slice(&self.ymm_hi[vv].to_le_bytes());
        }
        let mut b = [0u8; 32];
        match rm {
            Operand::Reg(i) => {
                b[..16].copy_from_slice(&self.xmm[i as usize].to_le_bytes());
                if vex.l {
                    b[16..].copy_from_slice(&self.ymm_hi[i as usize].to_le_bytes());
                }
            }
            _ => match self.op_addr(&rm, start.wrapping_add(c.p as u64)) {
                Some(addr) => {
                    if let Err(e) = mem.read(addr, &mut b[..src_bytes]) {
                        return Exec::Fault(format!("VEX AVX2 整数极值内存读取失败: {e}"));
                    }
                }
                None => return reject(self),
            },
        }
        let (bits, sgn, is_min) = match op {
            0x38 => (8usize, true, true), // VPMINSB
            0x39 => (32, true, true),     // VPMINSD
            0x3a => (16, false, true),    // VPMINUW
            0x3b => (32, false, true),    // VPMINUD
            0x3c => (8, true, false),     // VPMAXSB
            0x3d => (32, true, false),    // VPMAXSD
            0x3e => (16, false, false),   // VPMAXUW
            0x3f => (32, false, false),   // VPMAXUD
            _ => return reject(self),
        };
        let n = dst_bits / bits;
        let mut out = [0u8; 32];
        for i in 0..n {
            let av = get_lane(&a, i, bits);
            let bv = get_lane(&b, i, bits);
            let r = if sgn {
                let x = sext(av, bits as u32);
                let y = sext(bv, bits as u32);
                (if is_min { x.min(y) } else { x.max(y) }) as u128
            } else if is_min {
                av.min(bv)
            } else {
                av.max(bv)
            };
            put_lane(&mut out, i, bits, r & mask(bits as u32));
        }
        let mut lo = 0u128;
        let mut hi = 0u128;
        for i in 0..16 {
            lo |= (out[i] as u128) << (8 * i);
            hi |= (out[16 + i] as u128) << (8 * i);
        }
        self.xmm[reg as usize] = lo;
        self.ymm_hi[reg as usize] = hi;
        Exec::Normal
    }

    /// 0.68.0：AVX2 256/128 位掩码加载/存储（VPMASKMOVD/Q、VMASKMOVPS/PD）。
    ///
    /// 真机黑盒标定（见 ADR 0068 / PANOPT-FVECT13）：
    /// - op=0x8C（W=0/1）与 0x2C/0x2D（load，W=0）、0x2E/0x2F（store，W=0）共 12 形态；
    ///   浮点形态 W=1 与 pp≠1 在宿主真机 #UD → 显式 Fault + `unsupported_opcodes`；
    /// - 32 位 lane 掩码位 bit31（0x8C W=0 / 0x2C / 0x2E），
    ///   64 位 lane 掩码位 bit63（0x8C W=1 / 0x2D / 0x2F）；
    /// - load 禁用 lane 清零目的对应 lane（与 gather 保留 dst 不同）且不访存；
    ///   store 禁用 lane 保留内存且不访存；源/掩码向量均不修改；不写 EFLAGS；
    /// - L=0 写 XMM 并清 YMM 高半；寄存器形式（mod=3）非法。
    fn exec_vex_avx2_maskmov(
        &mut self,
        vex: VexPrefix,
        op: u8,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let reject = |cpu: &mut Self| -> Exec {
            cpu.unsupported_opcodes.insert(0x0f00 | op as u16);
            Exec::Fault(format!(
                "VEX 0F38 pp={} W={} L={} op={op:02X} 掩码加载/存储形态未实现",
                vex.pp_name(),
                vex.w as u8,
                vex.l as u8
            ))
        };
        if vex.pp != 1 || (op != 0x8c && vex.w) {
            return reject(self);
        }
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX AVX2 maskmov ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let addr = match self.op_addr(&rm, rip_next) {
            Some(a) => a,
            None => return reject(self),
        };
        let is_store = matches!(op, 0x2e | 0x2f);
        let lane_bits = if op == 0x2d || op == 0x2f || (op == 0x8c && vex.w) {
            64
        } else {
            32
        };
        let lane_bytes = lane_bits / 8;
        let lanes = (if vex.l { 256 } else { 128 }) / lane_bits;
        let dst = reg as usize;
        let vv = self.vex_vvvv as usize;
        let mask_lo = self.xmm[vv];
        let mask_hi = if vex.l { self.ymm_hi[vv] } else { 0 };
        let src_lo = self.xmm[dst];
        let src_hi = if vex.l { self.ymm_hi[dst] } else { 0 };
        let mut out_lo = 0u128;
        let mut out_hi = 0u128;
        for i in 0..lanes {
            let bit = lane_bits * i + (lane_bits - 1);
            let enabled = if bit < 128 {
                (mask_lo >> bit) & 1
            } else {
                (mask_hi >> (bit - 128)) & 1
            };
            if enabled == 0 {
                continue;
            }
            let shift = lane_bits * i;
            let lane = if shift < 128 {
                (src_lo >> shift) & ((1u128 << lane_bits) - 1)
            } else {
                (src_hi >> (shift - 128)) & ((1u128 << lane_bits) - 1)
            };
            let ea = addr.wrapping_add((i * lane_bytes) as u64);
            let mut buf = [0u8; 8];
            if is_store {
                buf[..lane_bytes].copy_from_slice(&lane.to_le_bytes()[..lane_bytes]);
                if let Err(e) = mem.write(ea, &buf[..lane_bytes]) {
                    return Exec::Fault(format!("VEX AVX2 maskmov 内存写入失败: {e}"));
                }
            } else {
                if let Err(e) = mem.read(ea, &mut buf[..lane_bytes]) {
                    return Exec::Fault(format!("VEX AVX2 maskmov 内存读取失败: {e}"));
                }
                let word = u64::from_le_bytes(buf) as u128;
                if shift + lane_bits <= 128 {
                    let lane_mask = ((1u128 << lane_bits) - 1) << shift;
                    out_lo = (out_lo & !lane_mask) | ((word << shift) & lane_mask);
                } else {
                    let sh = shift - 128;
                    let lane_mask = ((1u128 << lane_bits) - 1) << sh;
                    out_hi = (out_hi & !lane_mask) | ((word << sh) & lane_mask);
                }
            }
        }
        if !is_store {
            self.xmm[dst] = out_lo;
            self.ymm_hi[dst] = out_hi;
        }
        Exec::Normal
    }

    /// 0.64.0：VEX 0F38/0F3A 的第二源（ModRM.r/m）：按 L 读 128/256 位。
    /// L=0 时高半恒 0（调用方写目的时清 YMM 高半）。
    fn read_src_vex(
        &self,
        mem: &GuestMemory,
        op: &Operand,
        rip_next: u64,
        l: bool,
    ) -> Result<(u128, u128), String> {
        if l {
            self.read_ymm(mem, op, rip_next)
        } else {
            Ok((self.read_xmm(mem, op, rip_next)?, 0))
        }
    }

    /// 0.64.0：从 VEX 广播源读 `nbytes`（4/8/16）字节并按小端组装。
    /// 寄存器源取 `xmm` 低 `nbytes`，内存源不要求对齐（与 VMOVDQU 一致）。
    fn read_vex_bytes(
        &self,
        mem: &GuestMemory,
        op: &Operand,
        rip_next: u64,
        nbytes: usize,
    ) -> Result<u128, String> {
        match op {
            Operand::Reg(i) => {
                let v = self.xmm[*i as usize];
                Ok(match nbytes {
                    1 => v & 0xff,
                    2 => v & 0xffff,
                    4 => v & 0xffff_ffff,
                    8 => v & 0xffff_ffff_ffff_ffff,
                    16 => v,
                    _ => return Err(format!("VEX 广播寄存器源宽度非法: {nbytes}")),
                })
            }
            _ => {
                let a = self
                    .op_addr(op, rip_next)
                    .ok_or_else(|| "VEX 广播源地址无效".to_string())?;
                let mut buf = [0u8; 16];
                mem.read(a, &mut buf[..nbytes])
                    .map_err(|e| format!("VEX 广播内存读取失败: {e}"))?;
                Ok(u128::from_le_bytes(buf))
            }
        }
    }

    // ---- 0.62.0 / WP3.7：VEX.256（L=1）YMM 形态 ----
    //
    // 语义：dest(ModRM.reg) = vvvv(op1) op rm(op2)，对全部 256 位（低 128 = xmm，
    // 高 128 = ymm_hi）逐 lane 运算。只是 128 位骨架的「两份拼接」：对低半与高半
    // 各做一次同样的 128 位运算——使 128 位内核逻辑不变、避免重复实现。
    //
    // 不支持的 L=1 形态（标量 SS/SD 形态在 L=1 时是 EVEX 才有的形式；VEX.256 的
    // 标量指令不存在 → #UD；0F 2A/2C/2D/2E/2F/50/C4/C5 同样）→ Fault +
    // `unsupported_opcodes`（`0x0f00|op`）。

    /// 0.62.0：VEX.256 的 0F map。
    #[allow(clippy::too_many_arguments)]
    fn exec_vex_0f_256(
        &mut self,
        vex: VexPrefix,
        rex: u8,
        op: u8,
        c: &mut Code<'_>,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let pp = vex.pp;
        match op {
            // 0.74.0：KMOV 要求 L=0，VEX.256 形态真机 #UD。
            0x90..=0x93 => {
                self.unsupported_opcodes.insert(0x0f00 | op as u16);
                Exec::Fault("VEX.256 KMOV 非法（#UD）".into())
            }
            // VZEROALL（C5 FC 77，L=1）：清零全部 YMM（低 128 + 高 128）。
            // VZEROUPPER（C5 F8 77，L=0）在 128 位路径处理。
            0x77 => {
                if pp != 0 {
                    return Exec::Fault("VEX.256 77 需 pp=0（VZEROALL）".into());
                }
                self.ymm_hi = [0; 32];
                // 0.80.0 真机核准：VZEROALL 清全部 32 个 ZMM[511:128] 与 xmm0..15，
                // 保留 xmm16..31 低 128 位。
                self.xmm[..16].fill(0);
                self.zmm_hi256 = [[0; 2]; 32];
                Exec::Normal
            }
            // VMOVDQA/U（6F/7F，pp=66/F3）：整 256 位搬移。
            0x6f | 0x7f => {
                if pp != 1 && pp != 2 {
                    return Exec::Fault("VEX.256 6F/7F 需 pp=66/F3（VMOVDQA/DQU）".into());
                }
                self.exec_vex_mov_full_256(c, rex, mem, start, op == 0x7f)
            }
            // 21=VMOVAPS/UPS 的全宽 load/store。
            0x28 => self.exec_vex_mov_full_256(c, rex, mem, start, false),
            0x29 => self.exec_vex_mov_full_256(c, rex, mem, start, true),
            // 打包浮点算术：58/5C/59/5E/51（pp 0=PS 1=PD；pp 2/3 = 标量 → L=1 非法）。
            0x58 | 0x5c | 0x59 | 0x5e | 0x51 => {
                let kind = match op {
                    0x58 => 0u8,
                    0x5c => 1,
                    0x59 => 2,
                    0x5e => 3,
                    _ => 4,
                };
                match pp {
                    0 => self.exec_vex_packed_arith_256(c, rex, mem, start, 32, kind),
                    1 => self.exec_vex_packed_arith_256(c, rex, mem, start, 64, kind),
                    _ => {
                        Exec::Fault("VEX.256 浮点算术需 pp=0/1（标量 SS/SD 无 256 位形式）".into())
                    }
                }
            }
            // 位逻辑 54..57（PS/PD = 0/1；按位与类型无关，256 位整做）。
            0x54..=0x57 => {
                if pp > 1 {
                    return Exec::Fault("VEX.256 位逻辑需 pp=0/1".into());
                }
                self.exec_vex_fp_logic_256(c, rex, mem, start, op)
            }
            // MIN/MAX 5D/5F（PS/PD）。
            0x5d | 0x5f => {
                let is_max = op == 0x5f;
                match pp {
                    0 => self.exec_vex_minmax_256(c, rex, mem, start, 32, is_max),
                    1 => self.exec_vex_minmax_256(c, rex, mem, start, 64, is_max),
                    _ => Exec::Fault("VEX.256 MIN/MAX 需 pp=0/1".into()),
                }
            }
            // VCMP C2（PS/PD）。
            0xc2 => match pp {
                0 => self.exec_vex_cmp_256(c, rex, mem, start, 32),
                1 => self.exec_vex_cmp_256(c, rex, mem, start, 64),
                _ => Exec::Fault("VEX.256 VCMP 需 pp=0/1".into()),
            },
            // 打包/格式转换（5A/5B/E6）：VCVTPS2PD、VCVTPD2PS、VCVTDQ2PS、VCVTPS2DQ、
            // VCVTTPS2DQ（5B）；VCVTDQ2PD、VCVTPD2DQ、VCVTTPD2DQ（E6）。
            0x5a => match pp {
                0 => self.exec_vex_cvt_pd_256(c, rex, mem, start, 0),
                1 => self.exec_vex_cvt_pd_256(c, rex, mem, start, 1),
                _ => Exec::Fault("VEX.256 0F 5A 需 pp=0/1".into()),
            },
            0x5b => match pp {
                0 => self.exec_vex_cvt_dq_256(c, rex, mem, start, 0),
                1 => self.exec_vex_cvt_dq_256(c, rex, mem, start, 1),
                2 => self.exec_vex_cvt_dq_256(c, rex, mem, start, 2),
                _ => Exec::Fault("VEX.256 0F 5B 需 pp=0/1/2".into()),
            },
            0xe6 => match pp {
                2 => self.exec_vex_cvt_e6_256(c, rex, mem, start, 0),
                3 => self.exec_vex_cvt_e6_256(c, rex, mem, start, 1),
                1 => self.exec_vex_cvt_e6_256(c, rex, mem, start, 2),
                _ => Exec::Fault("VEX.256 0F E6 需 pp=1/2/3".into()),
            },
            // 洗牌 70（VPSHUFD 66、VPSHUFHW F3、VPSHUFLW F2）。
            0x70 => match pp {
                1 => self.exec_vex_pshufd_256(c, rex, mem, start),
                2 => self.exec_vex_pshufhw_256(c, rex, mem, start),
                3 => self.exec_vex_pshuflw_256(c, rex, mem, start),
                _ => Exec::Fault("VEX.256 0F 70 pp=0 非法".into()),
            },
            // VSHUFPS/PD（C6）。
            0xc6 => match pp {
                0 => self.exec_vex_shufps_256(c, rex, mem, start),
                1 => self.exec_vex_shufpd_256(c, rex, mem, start),
                _ => Exec::Fault("VEX.256 0F C6 需 pp=0/1".into()),
            },
            // 整数 XMM（66 前缀）→ 256 位 lane 骨架。
            _ => self.exec_vex_int_op_256(op, c, rex, mem, start),
        }
    }

    // ---- 0.61.0 / WP3.7：VEX 128 位执行辅助（左源 = vvvv，右源 = rm）----

    /// VEX 版标量浮点算术：dest = vvvv op rm（低 lane），其余位取 vvvv（VEX 无
    /// 目的旧值依赖）。SQRT 是单源（只读 rm），但其余位同样来自 vvvv。
    fn exec_vex_scalar_arith(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        bits: u8,
        kind: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX 标量浮点算术 ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let vv = self.vex_vvvv as usize;
        let lhs = if kind == 4 {
            0
        } else {
            match self.read_scalar_fp(mem, &Operand::Reg(vv as u8), rip_next, bits) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            }
        };
        let rhs = match self.read_scalar_fp(mem, &rm, rip_next, bits) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let result = match Self::fp_lane(bits, kind, lhs, rhs) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        // 高 128/bits 位来自 vvvv（VEX 标量规则）；低 bits 位是新结果。
        let hi = self.xmm[vv];
        let d = reg as usize;
        self.xmm[d] = if bits == 32 {
            (hi & !0xffff_ffffu128) | result as u32 as u128
        } else {
            (hi & !0xffff_ffff_ffff_ffffu128) | result as u128
        };
        Exec::Normal
    }

    /// VEX 版打包浮点算术：dest = vvvv op rm，每 lane 独立；写满 128 位。
    fn exec_vex_packed_arith(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        bits: u8,
        kind: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX 打包浮点 ModRM 截断".into()),
        };
        let rhs = match self.read_xmm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let vv = self.vex_vvvv as usize;
        let lhs = if kind == 4 { 0 } else { self.xmm[vv] };
        let lanes = if bits == 32 { 4 } else { 2 };
        let mut out = 0u128;
        for lane in 0..lanes {
            let shift = lane * bits as usize;
            let a = ((lhs >> shift) & Self::xmm_lane_mask(bits as u32)) as u64;
            let b = ((rhs >> shift) & Self::xmm_lane_mask(bits as u32)) as u64;
            let r = match Self::fp_lane(bits, kind, a, b) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            };
            out |= (r as u128) << shift;
        }
        self.xmm[reg as usize] = out;
        Exec::Normal
    }

    /// VEX 版浮点位逻辑：dest = vvvv op rm（AND/ANDN/OR/XOR；ANDN 为 ~vvvv & rm）。
    fn exec_vex_fp_logic(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        op: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX 浮点逻辑 ModRM 截断".into()),
        };
        let rhs = match self.read_xmm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let lhs = self.xmm[self.vex_vvvv as usize];
        let out = match op {
            0x54 => lhs & rhs,
            0x55 => !lhs & rhs,
            0x56 => lhs | rhs,
            _ => lhs ^ rhs,
        };
        self.xmm[reg as usize] = out;
        Exec::Normal
    }

    /// VEX 版 MIN/MAX：dest = vvvv op rm；标量时高半来自 vvvv。
    #[allow(clippy::too_many_arguments)]
    fn exec_vex_minmax(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        bits: u8,
        is_max: bool,
        scalar: bool,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX 浮点极值 ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let vv = self.vex_vvvv as usize;
        if scalar {
            let lhs = match self.read_scalar_fp(mem, &Operand::Reg(vv as u8), rip_next, bits) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            };
            let rhs = match self.read_scalar_fp(mem, &rm, rip_next, bits) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            };
            let r = Self::fp_minmax_lane(bits, lhs, rhs, is_max);
            let hi = self.xmm[vv];
            let d = reg as usize;
            self.xmm[d] = if bits == 32 {
                (hi & !0xffff_ffffu128) | (r as u32 as u128)
            } else {
                (hi & !0xffff_ffff_ffff_ffffu128) | r as u128
            };
        } else {
            let rhs = match self.read_xmm(mem, &rm, rip_next) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            };
            let lhs = self.xmm[vv];
            let mask = Self::xmm_lane_mask(bits as u32);
            let lanes = if bits == 32 { 4 } else { 2 };
            let mut out = 0u128;
            for lane in 0..lanes {
                let shift = lane * bits as usize;
                let a = ((lhs >> shift) & mask) as u64;
                let b = ((rhs >> shift) & mask) as u64;
                let r = Self::fp_minmax_lane(bits, a, b, is_max);
                out |= (r as u128) << shift;
            }
            self.xmm[reg as usize] = out;
        }
        Exec::Normal
    }

    /// VEX 版 CMP：dest = (vvvv op rm) per lane；imm8 低 3 位谓词；标量高位来自 vvvv。
    fn exec_vex_cmp(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        bits: u8,
        scalar: bool,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX 浮点比较 ModRM 截断".into()),
        };
        let imm = match c.u8() {
            Some(v) => v,
            None => return Exec::Fault("VEX 浮点比较 imm8 截断".into()),
        };
        let pred = imm & 7;
        let rip_next = start.wrapping_add(c.p as u64);
        let mask = Self::xmm_lane_mask(bits as u32);
        let vv = self.vex_vvvv as usize;
        if scalar {
            let lhs = match self.read_scalar_fp(mem, &Operand::Reg(vv as u8), rip_next, bits) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            };
            let rhs = match self.read_scalar_fp(mem, &rm, rip_next, bits) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            };
            let r = if bits == 32 {
                Self::fp_cmp_lane32(pred, lhs as u32, rhs as u32) as u64
            } else {
                Self::fp_cmp_lane64(pred, lhs, rhs)
            };
            let low = r & mask as u64;
            let hi = self.xmm[vv];
            let d = reg as usize;
            self.xmm[d] = if bits == 32 {
                (hi & !0xffff_ffffu128) | (low as u32 as u128)
            } else {
                (hi & !0xffff_ffff_ffff_ffffu128) | low as u128
            };
        } else {
            let rhs = match self.read_xmm(mem, &rm, rip_next) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            };
            let lhs = self.xmm[vv];
            let lanes = if bits == 32 { 4 } else { 2 };
            let mut out = 0u128;
            for lane in 0..lanes {
                let shift = lane * bits as usize;
                let a = ((lhs >> shift) & mask) as u64;
                let b = ((rhs >> shift) & mask) as u64;
                let r = if bits == 32 {
                    Self::fp_cmp_lane32(pred, a as u32, b as u32) as u64
                } else {
                    Self::fp_cmp_lane64(pred, a, b)
                };
                out |= (r as u128) << shift;
            }
            self.xmm[reg as usize] = out;
        }
        Exec::Normal
    }

    /// VEX 版 UCOMI/COMI（VCOMISS/VCOMISD/VUCOMISS/VUCOMISD /r）：
    /// 源1 = vvvv（VEX 第一源），源2 = rm；flags 写 ZF/PF/CF/OF/SF/AF 同 legacy。
    /// 注意 reg 字段（ModRM.reg）在 VEX 形式里仍占位为 0..7 编码，不参与运算。
    fn exec_vex_ucomi(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        bits: u8,
    ) -> Exec {
        let (_reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX UCOMI 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let vv = self.vex_vvvv as usize;
        let lhs = match self.read_scalar_fp(mem, &Operand::Reg(vv as u8), rip_next, bits) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let rhs = match self.read_scalar_fp(mem, &rm, rip_next, bits) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        self.ucomi_flags(lhs, rhs, bits);
        Exec::Normal
    }

    /// VEX 版 CVT 5A：CVTPS2PD/CVTPD2PS/CVTSS2SD/CVTSD2SS（标量高半来自 vvvv）。
    fn exec_vex_cvt_pd(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        kind: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX CVT 5A ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let vv = self.vex_vvvv as usize;
        match kind {
            0 => {
                let s64 = match self.read_scalar_fp(mem, &rm, rip_next, 64) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                let lo = Self::cvt_f32_to_f64(s64 as u32);
                let hi = Self::cvt_f32_to_f64((s64 >> 32) as u32);
                self.xmm[reg as usize] = (lo as u128) | ((hi as u128) << 64);
            }
            1 => {
                let src = match self.read_xmm(mem, &rm, rip_next) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                let lo = Self::cvt_f64_to_f32(src as u64) as u64;
                let hi = Self::cvt_f64_to_f32((src >> 64) as u64) as u64;
                self.xmm[reg as usize] = (lo | (hi << 32)) as u128;
            }
            2 => {
                let s = match self.read_scalar_fp(mem, &rm, rip_next, 32) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                let r = Self::cvt_f32_to_f64(s as u32);
                let hi = self.xmm[vv];
                self.xmm[reg as usize] = (hi & !0xffff_ffff_ffff_ffffu128) | (r as u128);
            }
            _ => {
                let s = match self.read_scalar_fp(mem, &rm, rip_next, 64) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                let r = Self::cvt_f64_to_f32(s);
                let hi = self.xmm[vv];
                let d = reg as usize;
                self.xmm[d] = (hi & !0xffff_ffffu128) | (r as u128);
            }
        }
        Exec::Normal
    }

    /// VEX 版 CVT 5B：CVTDQ2PS / CVTPS2DQ / CVTTPS2DQ。
    fn exec_vex_cvt_dq(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        kind: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX CVT 5B ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let src = match self.read_xmm(mem, &rm, rip_next) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let mut out = 0u128;
        for lane in 0..4 {
            let shift = lane * 32;
            let w = ((src >> shift) & 0xffff_ffff) as u32;
            let r: u32 = match kind {
                0 => Self::cvt_i32_to_f32(w),
                1 => Self::cvt_f32_to_i32(w, false),
                _ => Self::cvt_f32_to_i32(w, true),
            };
            out |= (r as u128) << shift;
        }
        self.xmm[reg as usize] = out;
        Exec::Normal
    }

    /// VEX 版 CVT E6：CVTDQ2PD / CVTPD2DQ / CVTTPD2DQ。
    fn exec_vex_cvt_e6(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        kind: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX CVT E6 ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        if kind == 0 {
            let s64 = match self.read_scalar_fp(mem, &rm, rip_next, 64) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(e),
            };
            let lo = Self::cvt_i32_to_f64(s64 as u32);
            let hi = Self::cvt_i32_to_f64((s64 >> 32) as u32);
            self.xmm[reg as usize] = (lo as u128) | ((hi as u128) << 64);
            return Exec::Normal;
        }
        let src = match self.read_xmm(mem, &rm, rip_next) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let a = src as u64;
        let b = (src >> 64) as u64;
        let r0 = Self::cvt_f64_to_i32(a, kind == 2);
        let r1 = Self::cvt_f64_to_i32(b, kind == 2);
        self.xmm[reg as usize] = ((r0 as u64) | ((r1 as u64) << 32)) as u128;
        Exec::Normal
    }

    /// VEX 版 CVTSI2SS/SD：dest = vvvv 作为高位保留源；低 lane = 转换结果。
    fn exec_vex_cvt_int_to_fp(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        bits: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX CVTSI2S* ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let src_w: u8 = if rex & 8 != 0 { 64 } else { 32 };
        let raw = match self.read_op(mem, &rm, rip_next, src_w) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(format!("VEX CVTSI2S* 源读取失败: {e}")),
        };
        let vv = self.vex_vvvv as usize;
        let hi = self.xmm[vv];
        let d = reg as usize;
        if bits == 32 {
            let r = if src_w == 64 {
                Self::cvt_i64_to_f32(raw)
            } else {
                Self::cvt_i32_to_f32(raw as u32)
            };
            self.xmm[d] = (hi & !0xffff_ffffu128) | (r as u128);
        } else {
            let r = if src_w == 64 {
                Self::cvt_i64_to_f64(raw)
            } else {
                Self::cvt_i32_to_f64(raw as u32)
            };
            self.xmm[d] = (hi & !0xffff_ffff_ffff_ffffu128) | (r as u128);
        }
        Exec::Normal
    }

    /// VEX 版 CVT*2SI：reg 是 GPR 目的，rm 是 XMM/m 源。
    fn exec_vex_cvt_fp_to_int(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        src_bits: u8,
        trunc: bool,
    ) -> Exec {
        self.exec_xmm_cvt_fp_to_int(c, rex, mem, start, src_bits, trunc)
    }

    /// VEX 版 VMOVSS/VMOVSD（reg,m 形式：10）。语义与 legacy 不同：
    /// reg←reg：低 32/64 位取 **rm**，高位取 **vvvv**；
    /// reg←mem：低 32/64 位取 mem，高位清零（AVX：VMOVSS/VMOVSD reg, m32/m64 清零高 128 位）。
    fn exec_vex_movscalar(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        bits: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX VMOVSS/SD ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let v = match self.read_scalar_fp(mem, &rm, rip_next, bits) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let vv = self.vex_vvvv as usize;
        let d = reg as usize;
        if bits == 32 {
            self.xmm[d] = match rm {
                Operand::Reg(_) => (self.xmm[vv] & !0xffff_ffffu128) | (v as u32 as u128),
                _ => v as u32 as u128,
            };
        } else {
            self.xmm[d] = match rm {
                Operand::Reg(_) => (self.xmm[vv] & !0xffff_ffff_ffff_ffffu128) | (v as u128),
                _ => v as u128,
            };
        }
        Exec::Normal
    }

    /// VEX 版 VMOVSS/VMOVSD store（11）：reg←reg 时低 lane 取 **reg**（源），
    /// 高半取 **vvvv**（VEX 规则：三操作数合并）；mem 只写 4/8 字节。
    fn exec_vex_movscalar_store(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        bits: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX VMOVSS/SD store ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let v = self.xmm[reg as usize];
        let vv = self.vex_vvvv as usize;
        match &rm {
            Operand::Reg(i) => {
                let d = *i as usize;
                if bits == 32 {
                    self.xmm[d] = (self.xmm[vv] & !0xffff_ffffu128) | (v as u32 as u128);
                } else {
                    self.xmm[d] = (self.xmm[vv] & !0xffff_ffff_ffff_ffffu128) | (v as u64 as u128);
                }
                Exec::Normal
            }
            _ => {
                let a = match self.op_addr(&rm, rip_next) {
                    Some(a) => a,
                    None => return Exec::Fault("VEX VMOVSS/SD store 地址无效".into()),
                };
                let r = if bits == 32 {
                    mem.write_u32(a, v as u32)
                } else {
                    mem.write_u64(a, v as u64)
                };
                match r {
                    Ok(()) => Exec::Normal,
                    Err(e) => Exec::Fault(format!("VEX VMOVSS/SD store 失败: {e}")),
                }
            }
        }
    }

    /// VEX VMOVQ xmm ← xmm/m64（VEX.128.F3.0F 7E）：低 64 位取源，高 64 清零。
    fn exec_vex_movq_to_xmm(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX VMOVQ(7E) ModRM 截断".into()),
        };
        let v = match self.read_scalar_fp(mem, &rm, start.wrapping_add(c.p as u64), 64) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        self.xmm[reg as usize] = v as u128;
        Exec::Normal
    }

    /// VEX VMOVD/VMOVQ xmm ← GPR/m（0F 6E，66 前缀；width=32/64）。
    /// 写低 32/64 位，**清零其余位**（AVX 规则：VMOVD/VMOVQ 清高，与 legacy 保留不同）。
    fn exec_vex_movd_to_xmm(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        width: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX VMOVD/VMOVQ ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        let v = match self.read_op(mem, &rm, rip_next, width) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(format!("VEX VMOVD/VMOVQ 源读取失败: {e}")),
        };
        self.xmm[reg as usize] = if width == 64 {
            v as u128
        } else {
            v as u32 as u128
        };
        Exec::Normal
    }

    /// VEX VMOVD/VMOVQ GPR ← XMM（0F 7E，66=VMOVD（W=0）/VMOVQ（W=1），F3=VMOVQ）：
    /// rm 必须是 XMM 寄存器，reg 是 GPR 目的。写 32/64 位（32 位清高 32）。
    fn exec_vex_movd_from_xmm(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        width: u8,
    ) -> Exec {
        let _ = (mem, start);
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX VMOVD/VMOVQ 7E ModRM 截断".into()),
        };
        let src = match rm {
            Operand::Reg(i) => self.xmm[i as usize],
            _ => return Exec::Fault("VEX VMOVD/VMOVQ 7E 源必须是 XMM 寄存器".into()),
        };
        if width == 64 {
            self.set_reg(reg as usize, 64, src as u64);
        } else {
            self.set_reg(reg as usize, 32, src as u32 as u64);
        }
        Exec::Normal
    }

    /// VEX VPEXTRW（VEX.128.66.0F 3A 15 /r ib 与 VEX.128.66.0F C5 /r ib 等价）：
    /// 这里处理 0F map 的 C5 形式（rm 是 XMM 源，reg 是 GPR 目的）。
    fn exec_vex_pextrw(&mut self, c: &mut Code<'_>, rex: u8) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX VPEXTRW ModRM 截断".into()),
        };
        let Some(imm) = c.u8() else {
            return Exec::Fault("VEX VPEXTRW 缺 imm8".into());
        };
        let src = match rm {
            Operand::Reg(i) => self.xmm[i as usize],
            _ => return Exec::Fault("VEX VPEXTRW 源必须是 XMM 寄存器".into()),
        };
        let v = (src >> (16 * (imm & 7) as u32)) & 0xffff;
        self.set_reg(reg, 32, v as u64);
        Exec::Normal
    }

    /// VEX VPINSRW（VEX.128.66.0F C4 /r ib）：rm 是 GPR/m16 源（由 width 决定读法），
    /// 目的 xmm 的高位取 vvvv（VEX 合并语义：dest = vvvv 除插入 word 外全部）。
    fn exec_vex_pinsrw(&mut self, c: &mut Code<'_>, rex: u8, width: u8) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX VPINSRW ModRM 截断".into()),
        };
        let Some(imm) = c.u8() else {
            return Exec::Fault("VEX VPINSRW 缺 imm8".into());
        };
        let src_idx = match rm {
            Operand::Reg(i) => i,
            _ => return Exec::Fault("VEX VPINSRW 源必须是 GPR 寄存器".into()),
        };
        let v = self.get_reg(src_idx, width) & 0xffff;
        let slot = (imm & 7) as u32;
        let shift = 16 * slot;
        let vv = self.vex_vvvv as usize;
        let cur = self.xmm[vv];
        self.xmm[reg as usize] = (cur & !(0xffffu128 << shift)) | ((v as u128) << shift);
        Exec::Normal
    }

    /// VEX VPSHUFLW（VEX.128.F2.0F 70 /r ib）：低 4 word 由 imm8 选 rm word0..3（不洗的高 4
    /// word = 低 word 4..7？语义：低 4 word 洗牌（源 = rm 的低 4 word），高 4 word = vvvv 高 4 word）。
    fn exec_vex_pshuflw(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX VPSHUFLW ModRM 截断".into()),
        };
        let Some(imm) = c.u8() else {
            return Exec::Fault("VEX VPSHUFLW 缺 imm8".into());
        };
        let src = match self.read_xmm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let hi = self.xmm[self.vex_vvvv as usize];
        let mut out = 0u128;
        for i in 0..4u32 {
            let sel = ((imm >> (2 * i)) & 3) as u32;
            out |= ((src >> (16 * sel)) & 0xffff) << (16 * i);
        }
        out |= hi & 0xffff_ffff_ffff_ffff_0000_0000_0000_0000;
        self.xmm[reg as usize] = out;
        Exec::Normal
    }

    /// VEX VPSHUFHW（VEX.128.F3.0F 70 /r ib）：高 4 word 洗 rm 的高 4 word，低 4 word 取 vvvv 低 4 word。
    fn exec_vex_pshufhw(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX VPSHUFHW ModRM 截断".into()),
        };
        let Some(imm) = c.u8() else {
            return Exec::Fault("VEX VPSHUFHW 缺 imm8".into());
        };
        let src = match self.read_xmm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let lo = self.xmm[self.vex_vvvv as usize];
        let mut out = lo & 0x0000_0000_0000_0000_ffff_ffff_ffff_ffff;
        for i in 0..4u32 {
            let sel = ((imm >> (2 * i)) & 3) as u32 + 4;
            out |= ((src >> (16 * sel)) & 0xffff) << (16 * (i + 4));
        }
        self.xmm[reg as usize] = out;
        Exec::Normal
    }

    /// VEX VPSHUFD（VEX.128.66.0F 70 /r ib）：源是 rm（与 legacy 相同语义）。
    fn exec_vex_pshufd(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX VPSHUFD ModRM 截断".into()),
        };
        let Some(imm) = c.u8() else {
            return Exec::Fault("VEX VPSHUFD 缺 imm8".into());
        };
        let src = match self.read_xmm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let mut out = 0u128;
        for i in 0..4u32 {
            let sel = (imm >> (2 * i)) & 3;
            out |= ((src >> (32 * sel as u32)) & 0xffff_ffff) << (32 * i);
        }
        self.xmm[reg as usize] = out;
        Exec::Normal
    }

    /// VEX VSHUFPS：低 2 dword 取 vvvv，高 2 dword 取 rm（legacy 低 2 取目的 reg）。
    fn exec_vex_shufps(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX VSHUFPS ModRM 截断".into()),
        };
        let Some(imm) = c.u8() else {
            return Exec::Fault("VEX VSHUFPS 缺 imm8".into());
        };
        let rhs = match self.read_xmm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let lhs = self.xmm[self.vex_vvvv as usize];
        let mut out = 0u128;
        for i in 0..2u32 {
            let sel = (imm >> (2 * i)) & 3;
            out |= ((lhs >> (32 * sel as u32)) & 0xffff_ffff) << (32 * i);
        }
        for i in 0..2u32 {
            let sel = (imm >> (2 * (i + 2))) & 3;
            out |= ((rhs >> (32 * sel as u32)) & 0xffff_ffff) << (32 * (i + 2));
        }
        self.xmm[reg as usize] = out;
        Exec::Normal
    }

    /// VEX VSHUFPD：低 64 取 vvvv 的 q[imm0]，高 64 取 rm 的 q[imm1]。
    fn exec_vex_shufpd(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX VSHUFPD ModRM 截断".into()),
        };
        let Some(imm) = c.u8() else {
            return Exec::Fault("VEX VSHUFPD 缺 imm8".into());
        };
        let rhs = match self.read_xmm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let lhs = self.xmm[self.vex_vvvv as usize];
        let q = |v: u128, i: u8| -> u128 { (v >> (64 * (i & 1) as u32)) & 0xffff_ffff_ffff_ffff };
        let out = q(lhs, imm & 1) | (q(rhs, (imm >> 1) & 1) << 64);
        self.xmm[reg as usize] = out;
        Exec::Normal
    }

    /// VEX VPSHUFB（VEX.128.66.0F38 00 /r）：mask 在 rm，表源在 vvvv。
    fn exec_vex_pshufb(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX VPSHUFB ModRM 截断".into()),
        };
        let mask = match self.read_xmm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let src = self.xmm[self.vex_vvvv as usize];
        let mut out = 0u128;
        for i in 0..16u32 {
            let m = ((mask >> (8 * i)) & 0xff) as u8;
            if m & 0x80 == 0 {
                let idx = (m & 0x0f) as u32;
                out |= ((src >> (8 * idx)) & 0xff) << (8 * i);
            }
        }
        self.xmm[reg as usize] = out;
        Exec::Normal
    }

    /// 0.61.0 / WP3.7：VEX 整数 XMM 操作（0F map，VEX.128.66.0F /r，128 位）。
    ///
    /// 操作数（Intel SDM §14.9）：`reg` = 目的 XMM，`vvvv` = 第一源 XMM，`rm` = 第二源
    /// XMM/m128。逐操作码复用 legacy 专用骨架（`_with_lhs` 版本），只是第一源从 legacy
    /// 的「目的旧值」换成 vvvv；`reg == vvvv` 时结果同 legacy 别名语义。
    /// 立即数移位 71/72/73 用 `exec_vex_imm_shift`（第一源是目的自身，vvvv 保留为 0000）。
    /// 未入表的 opcode → Fault + `unsupported_opcodes`（`0x0f00|op`）。
    fn exec_vex_int_op(
        &mut self,
        op: u8,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let vv = self.vex_vvvv as usize;
        let lhs = self.xmm[vv];
        match op {
            // 立即数移位
            0x71 => self.exec_vex_imm_shift(c, rex, 16, op),
            0x72 => self.exec_vex_imm_shift(c, rex, 32, op),
            0x73 => self.exec_vex_imm_shift(c, rex, 64, op),
            // 饱和字节/字加减
            0xec => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPADDSB", 16, 8),
                lhs,
                |a, b| (a as i8).saturating_add(b as i8) as u8 as u128,
            ),
            0xed => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPADDSW", 8, 16),
                lhs,
                |a, b| (a as i16).saturating_add(b as i16) as u16 as u128,
            ),
            0xdc => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPADDUSB", 16, 8),
                lhs,
                |a, b| (a as u8).saturating_add(b as u8) as u128,
            ),
            0xdd => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPADDUSW", 8, 16),
                lhs,
                |a, b| (a as u16).saturating_add(b as u16) as u128,
            ),
            0xe8 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPSUBSB", 16, 8),
                lhs,
                |a, b| (a as i8).saturating_sub(b as i8) as u8 as u128,
            ),
            0xe9 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPSUBSW", 8, 16),
                lhs,
                |a, b| (a as i16).saturating_sub(b as i16) as u16 as u128,
            ),
            0xd8 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPSUBUSB", 16, 8),
                lhs,
                |a, b| (a as u8).saturating_sub(b as u8) as u128,
            ),
            0xd9 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPSUBUSW", 8, 16),
                lhs,
                |a, b| (a as u16).saturating_sub(b as u16) as u128,
            ),
            // 打包/去打包/归约/乘/平均/比较
            0xfe => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPADDD", 4, 32),
                lhs,
                |a, b| a + b,
            ),
            0xfd => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPADDW", 8, 16),
                lhs,
                |a, b| a + b,
            ),
            0xfc => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPADDB", 16, 8),
                lhs,
                |a, b| a + b,
            ),
            0xd4 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPADDQ", 2, 64),
                lhs,
                |a, b| Self::xmm_lane_add(a, b, 64),
            ),
            0xfa => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPSUBD", 4, 32),
                lhs,
                |a, b| a.wrapping_sub(b) & 0xffff_ffff,
            ),
            0xf9 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPSUBW", 8, 16),
                lhs,
                |a, b| a.wrapping_sub(b) & 0xffff,
            ),
            0xf8 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPSUBB", 16, 8),
                lhs,
                |a, b| a.wrapping_sub(b),
            ),
            0xfb => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPSUBQ", 2, 64),
                lhs,
                |a, b| Self::xmm_lane_sub(a, b, 64),
            ),
            0xdb => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPAND", 1, 128),
                lhs,
                |a, b| a & b,
            ),
            0xdf => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPANDN", 1, 128),
                lhs,
                |a, b| (!a) & b,
            ),
            0xeb => {
                self.exec_xmm_lane_op_with_lhs(c, rex, mem, start, ("VPOR", 1, 128), lhs, |a, b| {
                    a | b
                })
            }
            0xef => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPXOR", 1, 128),
                lhs,
                |a, b| a ^ b,
            ),
            0xd5 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPMULLW", 8, 16),
                lhs,
                |a, b| a.wrapping_mul(b),
            ),
            0xe5 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPMULHW", 8, 16),
                lhs,
                |a, b| {
                    let p = ((a as u16 as i16) as i32).wrapping_mul((b as u16 as i16) as i32);
                    (p >> 16) as u16 as u128
                },
            ),
            0xe4 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPMULHUW", 8, 16),
                lhs,
                |a, b| (a * b) >> 16,
            ),
            0xf4 => self.exec_xmm_pmuludq_with_lhs(c, rex, mem, start, lhs),
            0xe0 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPAVGB", 16, 8),
                lhs,
                |a, b| (a + b + 1) >> 1,
            ),
            0xe3 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPAVGW", 8, 16),
                lhs,
                |a, b| (a + b + 1) >> 1,
            ),
            0xf5 => self.exec_xmm_reduce_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPMADDWD", 16, 32),
                lhs,
                |a, b| {
                    let p = ((a as u16 as i16) as i32).wrapping_mul((b as u16 as i16) as i32);
                    p as u32 as u128
                },
            ),
            0xf6 => self.exec_xmm_reduce_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPSADBW", 8, 64),
                lhs,
                |a, b| a.abs_diff(b),
            ),
            0xda => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPMINUB", 16, 8),
                lhs,
                |a, b| a.min(b),
            ),
            0xde => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPMAXUB", 16, 8),
                lhs,
                |a, b| a.max(b),
            ),
            0xea => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPMINSW", 8, 16),
                lhs,
                |a, b| (a as u16 as i16).min(b as u16 as i16) as u16 as u128,
            ),
            0xee => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPMAXSW", 8, 16),
                lhs,
                |a, b| (a as u16 as i16).max(b as u16 as i16) as u16 as u128,
            ),
            0x74 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPCMPEQB", 16, 8),
                lhs,
                |a, b| {
                    if a == b {
                        0xff
                    } else {
                        0
                    }
                },
            ),
            0x75 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPCMPEQW", 8, 16),
                lhs,
                |a, b| {
                    if a == b {
                        0xffff
                    } else {
                        0
                    }
                },
            ),
            0x76 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPCMPEQD", 4, 32),
                lhs,
                |a, b| {
                    if a == b {
                        0xffff_ffff
                    } else {
                        0
                    }
                },
            ),
            0x64 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPCMPGTB", 16, 8),
                lhs,
                |a, b| {
                    if (a as u8 as i8) > (b as u8 as i8) {
                        0xff
                    } else {
                        0
                    }
                },
            ),
            0x65 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPCMPGTW", 8, 16),
                lhs,
                |a, b| {
                    if (a as u16 as i16) > (b as u16 as i16) {
                        0xffff
                    } else {
                        0
                    }
                },
            ),
            0x66 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPCMPGTD", 4, 32),
                lhs,
                |a, b| {
                    if (a as u32 as i32) > (b as u32 as i32) {
                        0xffff_ffff
                    } else {
                        0
                    }
                },
            ),
            0xd1 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPSRLW", 8, 16),
                lhs,
                |a, b| Self::xmm_lane_shr(a, b, 16),
            ),
            0xd2 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPSRLD", 4, 32),
                lhs,
                |a, b| Self::xmm_lane_shr(a, b, 32),
            ),
            0xd3 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPSRLQ", 2, 64),
                lhs,
                |a, b| Self::xmm_lane_shr(a, b, 64),
            ),
            0xf1 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPSLLW", 8, 16),
                lhs,
                |a, b| Self::xmm_lane_shl(a, b, 16),
            ),
            0xf2 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPSLLD", 4, 32),
                lhs,
                |a, b| Self::xmm_lane_shl(a, b, 32),
            ),
            0xf3 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPSLLQ", 2, 64),
                lhs,
                |a, b| Self::xmm_lane_shl(a, b, 64),
            ),
            0xe1 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPSRAW", 8, 16),
                lhs,
                |a, b| Self::xmm_lane_sar(a, b, 16),
            ),
            0xe2 => self.exec_xmm_lane_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPSRAD", 4, 32),
                lhs,
                |a, b| Self::xmm_lane_sar(a, b, 32),
            ),
            // 0x7e 是 VMOVD/Q（由 exec_vex_0f 的 0x6e/0x7e 分支处理，不在此表）
            0x63 => {
                self.exec_xmm_pack_op_with_lhs(c, rex, mem, start, ("VPACKSSWB", 16, 8), lhs, |a| {
                    (a as u16 as i16).clamp(i8::MIN as i16, i8::MAX as i16) as u8 as u128
                })
            }
            0x67 => {
                self.exec_xmm_pack_op_with_lhs(c, rex, mem, start, ("VPACKUSWB", 16, 8), lhs, |a| {
                    (a as u16 as i16).clamp(0, u8::MAX as i16) as u8 as u128
                })
            }
            0x6b => self.exec_xmm_pack_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPACKSSDW", 32, 16),
                lhs,
                |a| (a as u32 as i32).clamp(i16::MIN as i32, i16::MAX as i32) as u16 as u128,
            ),
            0x60 => {
                self.exec_xmm_unpack_op_with_lhs(c, rex, mem, start, ("VPUNPCKLBW", 8, false), lhs)
            }
            0x61 => {
                self.exec_xmm_unpack_op_with_lhs(c, rex, mem, start, ("VPUNPCKLWD", 16, false), lhs)
            }
            0x62 => {
                self.exec_xmm_unpack_op_with_lhs(c, rex, mem, start, ("VPUNPCKLDQ", 32, false), lhs)
            }
            0x6c => self.exec_xmm_unpack_op_with_lhs(
                c,
                rex,
                mem,
                start,
                ("VPUNPCKLQDQ", 64, false),
                lhs,
            ),
            0x68 => {
                self.exec_xmm_unpack_op_with_lhs(c, rex, mem, start, ("VPUNPCKHBW", 8, true), lhs)
            }
            0x69 => {
                self.exec_xmm_unpack_op_with_lhs(c, rex, mem, start, ("VPUNPCKHWD", 16, true), lhs)
            }
            0x6a => {
                self.exec_xmm_unpack_op_with_lhs(c, rex, mem, start, ("VPUNPCKHDQ", 32, true), lhs)
            }
            0x6d => {
                self.exec_xmm_unpack_op_with_lhs(c, rex, mem, start, ("VPUNPCKHQDQ", 64, true), lhs)
            }
            _ => {
                self.unsupported_opcodes.insert(0x0f00 | op as u16);
                Exec::Fault(format!("VEX 0F {op:02X} 整数形态未实现"))
            }
        }
    }

    /// 0.62.0：VEX.256 整数 XMM 操作（0F map，VEX.256.66.0F）。语义 = 对低 128 位
    /// 与高 128 位各执行一次同 opcode 的 128 位整数运算。
    ///
    /// 实现：把两半拆出来，各调一次 128 位的 `exec_vex_int_op` 同类骨架（用临时
    /// 寄存器 0 落值再读回）。跨 128 位半的 PACK/UNPACK 在 256 位下是「两半各做
    /// 各的」（每半把 lhs 半的低位和 rhs 半的低位拼起来），所以逐半调用正好正确。
    /// 立即数移位（71/72/73）的 256 位形式见 `exec_vex_imm_shift_256`。
    fn exec_vex_int_op_256(
        &mut self,
        op: u8,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        match op {
            0x71 => return self.exec_vex_imm_shift_256(c, rex, 16, op),
            0x72 => return self.exec_vex_imm_shift_256(c, rex, 32, op),
            0x73 => return self.exec_vex_imm_shift_256(c, rex, 64, op),
            _ => {}
        }
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX.256 整数 ModRM 截断".into()),
        };
        let rip = start.wrapping_add(c.p as u64);
        let (rlo, rhi) = match self.read_ymm(mem, &rm, rip) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let vv = self.vex_vvvv as usize;
        let (llo, lhi) = (self.xmm[vv], self.ymm_hi[vv]);
        let mut halves = [0u128; 2];
        for (h, hslot) in halves.iter_mut().enumerate() {
            let (lhs, rhs) = if h == 0 { (llo, rlo) } else { (lhi, rhi) };
            let out = match self.vex_int_eval_128(op, lhs, rhs) {
                Ok(v) => v,
                Err(e) => {
                    self.unsupported_opcodes.insert(0x0f00 | op as u16);
                    return e;
                }
            };
            *hslot = out;
        }
        self.xmm[reg as usize] = halves[0];
        self.ymm_hi[reg as usize] = halves[1];
        Exec::Normal
    }

    /// 0.62.0：把「128 位整数 opcode 的纯计算」抽出来：给定 lhs/rhs，返回结果 128 位。
    ///
    /// 与 `exec_vex_int_op` 的逐 opcode 分支同语义（复用同一套闭包，避免两处
    /// 各写一份导致分叉）；`exec_vex_int_op_256` 每半调用一次。
    fn vex_int_eval_128(&self, op: u8, lhs: u128, rhs: u128) -> Result<u128, Exec> {
        // 用 128 位骨架的闭包逻辑，但只做「纯值计算」，不碰 ModRM / 内存。
        let lane = |lane_count: usize, lane_bits: u32, f: fn(u128, u128) -> u128| -> u128 {
            let mask = Self::xmm_lane_mask(lane_bits);
            let mut out = 0u128;
            for i in 0..lane_count as u32 {
                let sh = i * lane_bits;
                out |= (f((lhs >> sh) & mask, (rhs >> sh) & mask) & mask) << sh;
            }
            out
        };
        let pack = |in_bits: u32, out_bits: u32, f: fn(u128) -> u128| -> u128 {
            let in_mask = Self::xmm_lane_mask(in_bits);
            let out_mask = Self::xmm_lane_mask(out_bits);
            let lanes = 128 / in_bits;
            let mut out = 0u128;
            for i in 0..lanes {
                let a = f((lhs >> (i * in_bits)) & in_mask) & out_mask;
                let b = f((rhs >> (i * in_bits)) & in_mask) & out_mask;
                out |= a << (i * out_bits);
                out |= b << (64 + i * out_bits);
            }
            out
        };
        let reduce = |in_bits: u32, out_bits: u32, f: fn(u128, u128) -> u128| -> u128 {
            let in_mask = Self::xmm_lane_mask(in_bits);
            let out_mask = Self::xmm_lane_mask(out_bits);
            let group = (out_bits / in_bits) as usize;
            let out_lanes = 128 / out_bits;
            let mut out = 0u128;
            for o in 0..out_lanes {
                let mut acc = 0u128;
                for g in 0..group {
                    let idx = (o * group as u32) + g as u32;
                    let a = (lhs >> (idx * in_bits)) & in_mask;
                    let b = (rhs >> (idx * in_bits)) & in_mask;
                    acc = acc.wrapping_add(f(a, b));
                }
                out |= (acc & out_mask) << (o * out_bits);
            }
            out
        };
        let unpack = |bits: u32, high: bool| -> u128 {
            // 每 128 位半：取 lhs/rhs 各 bits 宽 lane 的 低半/高半，交错拼成 128 位。
            let mask = Self::xmm_lane_mask(bits);
            let n = 128 / bits;
            let half = n / 2;
            let base = if high { half } else { 0 };
            let mut out = 0u128;
            for i in 0..half {
                let a = (lhs >> ((base + i) * bits)) & mask;
                let b = (rhs >> ((base + i) * bits)) & mask;
                out |= a << (2 * i * bits);
                out |= b << ((2 * i + 1) * bits);
            }
            out
        };
        let r = match op {
            // 饱和加减
            0xec => lane(16, 8, |a, b| {
                (a as i8).saturating_add(b as i8) as u8 as u128
            }),
            0xed => lane(8, 16, |a, b| {
                (a as i16).saturating_add(b as i16) as u16 as u128
            }),
            0xdc => lane(16, 8, |a, b| (a as u8).saturating_add(b as u8) as u128),
            0xdd => lane(8, 16, |a, b| (a as u16).saturating_add(b as u16) as u128),
            0xe8 => lane(16, 8, |a, b| {
                (a as i8).saturating_sub(b as i8) as u8 as u128
            }),
            0xe9 => lane(8, 16, |a, b| {
                (a as i16).saturating_sub(b as i16) as u16 as u128
            }),
            0xd8 => lane(16, 8, |a, b| (a as u8).saturating_sub(b as u8) as u128),
            0xd9 => lane(8, 16, |a, b| (a as u16).saturating_sub(b as u16) as u128),
            // 加减
            0xfe => lane(4, 32, |a, b| a + b),
            0xfd => lane(8, 16, |a, b| a + b),
            0xfc => lane(16, 8, |a, b| a + b),
            0xd4 => lane(2, 64, |a, b| Self::xmm_lane_add(a, b, 64)),
            0xfa => lane(4, 32, |a, b| a.wrapping_sub(b) & 0xffff_ffff),
            0xf9 => lane(8, 16, |a, b| a.wrapping_sub(b) & 0xffff),
            0xf8 => lane(16, 8, |a, b| a.wrapping_sub(b)),
            0xfb => lane(2, 64, |a, b| Self::xmm_lane_sub(a, b, 64)),
            // 位逻辑
            0xdb => lhs & rhs,
            0xdf => (!lhs) & rhs,
            0xeb => lhs | rhs,
            0xef => lhs ^ rhs,
            // 乘 / 平均
            0xd5 => lane(8, 16, |a, b| a.wrapping_mul(b)),
            0xe5 => lane(8, 16, |a, b| {
                let p = ((a as u16 as i16) as i32).wrapping_mul((b as u16 as i16) as i32);
                (p >> 16) as u16 as u128
            }),
            0xe4 => lane(8, 16, |a, b| (a * b) >> 16),
            0xf4 => lane(2, 64, |a, b| {
                ((a as u32 as u64).wrapping_mul(b as u32 as u64)) as u128
            }),
            0xe0 => lane(16, 8, |a, b| (a + b + 1) >> 1),
            0xe3 => lane(8, 16, |a, b| (a + b + 1) >> 1),
            // 归约
            0xf5 => reduce(16, 32, |a, b| {
                let p = ((a as u16 as i16) as i32).wrapping_mul((b as u16 as i16) as i32);
                p as u32 as u128
            }),
            0xf6 => reduce(8, 64, |a, b| a.abs_diff(b)),
            // 极值 / 比较
            0xda => lane(16, 8, |a, b| a.min(b)),
            0xde => lane(16, 8, |a, b| a.max(b)),
            0xea => lane(8, 16, |a, b| {
                (a as u16 as i16).min(b as u16 as i16) as u16 as u128
            }),
            0xee => lane(8, 16, |a, b| {
                (a as u16 as i16).max(b as u16 as i16) as u16 as u128
            }),
            0x74 => lane(16, 8, |a, b| if a == b { 0xff } else { 0 }),
            0x75 => lane(8, 16, |a, b| if a == b { 0xffff } else { 0 }),
            0x76 => lane(4, 32, |a, b| if a == b { 0xffff_ffff } else { 0 }),
            0x64 => lane(16, 8, |a, b| {
                if (a as u8 as i8) > (b as u8 as i8) {
                    0xff
                } else {
                    0
                }
            }),
            0x65 => lane(8, 16, |a, b| {
                if (a as u16 as i16) > (b as u16 as i16) {
                    0xffff
                } else {
                    0
                }
            }),
            0x66 => lane(4, 32, |a, b| {
                if (a as u32 as i32) > (b as u32 as i32) {
                    0xffff_ffff
                } else {
                    0
                }
            }),
            // 移位（寄存器计数形式）
            0xd1 => lane(8, 16, |a, b| Self::xmm_lane_shr(a, b, 16)),
            0xd2 => lane(4, 32, |a, b| Self::xmm_lane_shr(a, b, 32)),
            0xd3 => lane(2, 64, |a, b| Self::xmm_lane_shr(a, b, 64)),
            0xf1 => lane(8, 16, |a, b| Self::xmm_lane_shl(a, b, 16)),
            0xf2 => lane(4, 32, |a, b| Self::xmm_lane_shl(a, b, 32)),
            0xf3 => lane(2, 64, |a, b| Self::xmm_lane_shl(a, b, 64)),
            0xe1 => lane(8, 16, |a, b| Self::xmm_lane_sar(a, b, 16)),
            0xe2 => lane(4, 32, |a, b| Self::xmm_lane_sar(a, b, 32)),
            // 打包
            0x63 => pack(16, 8, |a| {
                (a as u16 as i16).clamp(i8::MIN as i16, i8::MAX as i16) as u8 as u128
            }),
            0x67 => pack(16, 8, |a| {
                (a as u16 as i16).clamp(0, u8::MAX as i16) as u128
            }),
            0x6b => pack(32, 16, |a| {
                (a as u32 as i32).clamp(i16::MIN as i32, i16::MAX as i32) as u16 as u128
            }),
            // 去打包
            0x60 => unpack(8, false),
            0x61 => unpack(16, false),
            0x62 => unpack(32, false),
            0x6c => unpack(64, false),
            0x68 => unpack(8, true),
            0x69 => unpack(16, true),
            0x6a => unpack(32, true),
            0x6d => unpack(64, true),
            _ => {
                return Err(Exec::Fault(format!(
                    "VEX.256 0F {op:02X} 形态未实现（或仅 128 位合法）"
                )));
            }
        };
        Ok(r)
    }

    /// 0.62.0：VEX.256 立即数移位（71/72/73）：每半独立做（VEX.256 的 imm 形式）。
    fn exec_vex_imm_shift_256(&mut self, c: &mut Code<'_>, rex: u8, bits: u32, op: u8) -> Exec {
        let (sub, dst) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX.256 立即数移位 ModRM 截断".into()),
        };
        let dst = match dst {
            Operand::Reg(i) => i,
            _ => return Exec::Fault("VEX.256 立即数移位目的必须是 YMM 寄存器".into()),
        };
        if !matches!(
            (op, sub),
            (0x71, 2 | 4 | 6) | (0x72, 2 | 4 | 6) | (0x73, 2 | 6 | 3 | 7)
        ) {
            return Exec::Fault(format!("VEX.256 立即数移位非法 /sub {sub}（op {op:02X}）"));
        }
        let imm = match c.u8() {
            Some(v) => v,
            None => return Exec::Fault("VEX.256 立即数移位 imm8 截断".into()),
        };
        // 两半分别用 128 位 body 处理：临时把目标换成 0 号寄存器，做完再读回，
        // 结束时把 0 号寄存器恢复原值（否则 dst≠0 时会把 YMM0 的低半写坏）。
        let (lo, hi) = (self.xmm[dst as usize], self.ymm_hi[dst as usize]);
        let saved0 = self.xmm[0];
        self.xmm[0] = lo;
        let mut st = self.exec_xmm_imm_shift_body(Operand::Reg(0), sub, imm as u128, bits);
        if !matches!(st, Exec::Normal) {
            self.xmm[0] = saved0;
            return st;
        }
        let new_lo = self.xmm[0];
        self.xmm[0] = hi;
        st = self.exec_xmm_imm_shift_body(Operand::Reg(0), sub, imm as u128, bits);
        if !matches!(st, Exec::Normal) {
            self.xmm[0] = saved0;
            return st;
        }
        let new_hi = self.xmm[0];
        self.xmm[0] = saved0;
        self.xmm[dst as usize] = new_lo;
        self.ymm_hi[dst as usize] = new_hi;
        Exec::Normal
    }

    /// 0.33.0 / 0.34.0 / WP3.7：SSE2 XMM lane 二元运算公共骨架。
    ///
    /// `lane_bits=128` 用于 PAND/PANDN/POR 这类整寄存器按位逻辑；
    /// `lane_bits=16/32/64` 用于加减、相等比较与移位。每个 lane 先被 mask 成
    /// 独立无符号值，回调结果仍由调用方约束在 lane 内，避免 u128 整体运算
    /// 把进位/借位/移位溢出从一个 lane 传播到相邻 lane。
    fn exec_xmm_lane_op<F>(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        spec: (&'static str, usize, u32),
        op: F,
    ) -> Exec
    where
        F: Fn(u128, u128) -> u128,
    {
        let (label, lane_count, lane_bits) = spec;
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault(format!("{label} ModRM 截断")),
        };
        let rhs = match self.read_xmm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let lhs = self.xmm[reg as usize];
        self.exec_xmm_lane_op_body(c, mem, reg, lhs, rhs, label, lane_count, lane_bits, op)
    }

    /// 0.61.0：lane 骨架的「显式第一源」版本（供 VEX 三操作数复用；legacy 不走）。
    #[allow(clippy::too_many_arguments)]
    fn exec_xmm_lane_op_with_lhs<F>(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        spec: (&'static str, usize, u32),
        lhs: u128,
        op: F,
    ) -> Exec
    where
        F: Fn(u128, u128) -> u128,
    {
        let (label, lane_count, lane_bits) = spec;
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault(format!("{label} ModRM 截断")),
        };
        let rhs = match self.read_xmm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        self.exec_xmm_lane_op_body(c, mem, reg, lhs, rhs, label, lane_count, lane_bits, op)
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_xmm_lane_op_body<F>(
        &mut self,
        _c: &mut Code<'_>,
        _mem: &mut GuestMemory,
        reg: u8,
        lhs: u128,
        rhs: u128,
        _label: &'static str,
        lane_count: usize,
        lane_bits: u32,
        op: F,
    ) -> Exec
    where
        F: Fn(u128, u128) -> u128,
    {
        let mask = if lane_bits == 128 {
            u128::MAX
        } else {
            (1u128 << lane_bits) - 1
        };
        let mut out = 0u128;
        for lane in 0..lane_count {
            let shift = lane as u32 * lane_bits;
            let a = (lhs >> shift) & mask;
            let b = (rhs >> shift) & mask;
            // 结果必须在写回前收口到 lane 宽度：乘法会产生超出 lane_bits 的
            // 高位（如 16 位 lane 的 32 位乘积），若不 mask 就左移会溢出到
            // 相邻 lane，破坏 lane 隔离（0.36.0 PMULLW 差分反证发现）。
            out |= (op(a, b) & mask) << shift;
        }
        self.xmm[reg as usize] = out;
        Exec::Normal
    }

    /// 0.37.0 / WP3.7：SSE2 PACKSSWB / PACKUSWB / PACKSSDW 公共骨架。
    ///
    /// PACK 与等宽 lane 骨架不同：把两个 128 位源各自 `in_bits` 宽的 lane
    /// 分别经闭包饱和/收口成 `out_bits` 宽的窄 lane，再把**目的 reg 的结果
    /// 塞进低 64 位、源 rm 的结果塞进高 64 位**（Intel SDM 的 PACK 语义，
    /// 0.37.0 探针用 Unicorn 确认：上一版误以为两源都来自低半，实测反证）。
    /// 闭包只负责单个 lane 的窄化值（必须在 out_bits 范围内），骨架负责 mask
    /// 与移位隔离，防止窄化结果串到相邻 lane。
    fn exec_xmm_pack_op<F>(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        spec: (&'static str, u32, u32),
        pack: F,
    ) -> Exec
    where
        F: Fn(u128) -> u128,
    {
        let (label, in_bits, out_bits) = spec;
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault(format!("{label} ModRM 截断")),
        };
        let rhs = match self.read_xmm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let lhs = self.xmm[reg as usize];
        self.exec_xmm_pack_op_body(reg, lhs, rhs, in_bits, out_bits, pack)
    }

    /// 0.37.0 / WP3.7：PACK 骨架的显式第一源版本（0.61.0 VEX 复用）。
    #[allow(clippy::too_many_arguments)]
    fn exec_xmm_pack_op_with_lhs<F>(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        spec: (&'static str, u32, u32),
        lhs: u128,
        pack: F,
    ) -> Exec
    where
        F: Fn(u128) -> u128,
    {
        let (label, in_bits, out_bits) = spec;
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault(format!("{label} ModRM 截断")),
        };
        let rhs = match self.read_xmm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        self.exec_xmm_pack_op_body(reg, lhs, rhs, in_bits, out_bits, pack)
    }

    fn exec_xmm_pack_op_body<F>(
        &mut self,
        reg: u8,
        lhs: u128,
        rhs: u128,
        in_bits: u32,
        out_bits: u32,
        pack: F,
    ) -> Exec
    where
        F: Fn(u128) -> u128,
    {
        let in_mask = Self::xmm_lane_mask(in_bits);
        let out_mask = Self::xmm_lane_mask(out_bits);
        let lanes = 128 / in_bits;
        let mut out = 0u128;
        for lane in 0..lanes {
            let shift_in = lane * in_bits;
            let shift_out = lane * out_bits;
            let a = pack((lhs >> shift_in) & in_mask) & out_mask;
            let b = pack((rhs >> shift_in) & in_mask) & out_mask;
            out |= a << shift_out; // 低 64 位：目的 reg
            out |= b << (64 + shift_out); // 高 64 位：源 rm
        }
        self.xmm[reg as usize] = out;
        Exec::Normal
    }

    /// 0.43.0 / WP3.7：SSE2 跨 lane 归约骨架（PMADDWD / PSADBW）。
    ///
    /// 与等宽 lane 骨架不同：把 `in_bits` 宽的输入按 `out_bits/in_bits` 个一组
    /// 归约成**更宽**的输出 lane（8×16 → 4×32、16×8 → 2×64）。闭包只负责单个
    /// 输入的变换（乘积或字节绝对差），骨架负责分组累加、mask 与移位隔离。
    fn exec_xmm_reduce_op<F>(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        spec: (&'static str, u32, u32),
        reduce: F,
    ) -> Exec
    where
        F: Fn(u128, u128) -> u128,
    {
        let (label, in_bits, out_bits) = spec;
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault(format!("{label} ModRM 截断")),
        };
        let rhs = match self.read_xmm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let lhs = self.xmm[reg as usize];
        self.exec_xmm_reduce_op_body(reg, lhs, rhs, in_bits, out_bits, reduce)
    }

    /// 0.43.0 / 0.61.0：REDUCE 骨架的显式第一源版本（VEX 复用）。
    #[allow(clippy::too_many_arguments)]
    fn exec_xmm_reduce_op_with_lhs<F>(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        spec: (&'static str, u32, u32),
        lhs: u128,
        reduce: F,
    ) -> Exec
    where
        F: Fn(u128, u128) -> u128,
    {
        let (label, in_bits, out_bits) = spec;
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault(format!("{label} ModRM 截断")),
        };
        let rhs = match self.read_xmm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        self.exec_xmm_reduce_op_body(reg, lhs, rhs, in_bits, out_bits, reduce)
    }

    fn exec_xmm_reduce_op_body<F>(
        &mut self,
        reg: u8,
        lhs: u128,
        rhs: u128,
        in_bits: u32,
        out_bits: u32,
        reduce: F,
    ) -> Exec
    where
        F: Fn(u128, u128) -> u128,
    {
        let in_mask = Self::xmm_lane_mask(in_bits);
        let out_mask = Self::xmm_lane_mask(out_bits);
        let per = out_bits / in_bits;
        let mut out = 0u128;
        for lane in 0..(128 / out_bits) {
            let mut acc = 0u128;
            for k in 0..per {
                let shift = (lane * per + k) * in_bits;
                let a = (lhs >> shift) & in_mask;
                let b = (rhs >> shift) & in_mask;
                acc = acc.wrapping_add(reduce(a, b));
            }
            out |= (acc & out_mask) << (lane * out_bits);
        }
        self.xmm[reg as usize] = out;
        Exec::Normal
    }

    /// 0.38.0 / WP3.7：SSE2 PUNPCKL*/PUNPCKH* 交错公共骨架。
    ///
    /// 与 PACK 不同：PUNPCK 从两个源的**同一半边**（L=低 64 位 / H=高 64 位）
    /// 取 lane，按元素交错写入结果，且目的 reg 的元素在前、源 rm 的元素在后。
    /// 探针（0.38.0）确认了顺序与半边两个维度都影响结果。
    fn exec_xmm_unpack_op(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        spec: (&'static str, u32, bool),
    ) -> Exec {
        let (label, lane_bits, high) = spec;
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault(format!("{label} ModRM 截断")),
        };
        let rhs = match self.read_xmm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let lhs = self.xmm[reg as usize];
        self.exec_xmm_unpack_op_body(reg, lhs, rhs, lane_bits, high)
    }

    /// 0.38.0 / 0.61.0：UNPACK 骨架的显式第一源版本（VEX 复用）。
    fn exec_xmm_unpack_op_with_lhs(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        spec: (&'static str, u32, bool),
        lhs: u128,
    ) -> Exec {
        let (label, lane_bits, high) = spec;
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault(format!("{label} ModRM 截断")),
        };
        let rhs = match self.read_xmm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        self.exec_xmm_unpack_op_body(reg, lhs, rhs, lane_bits, high)
    }

    fn exec_xmm_unpack_op_body(
        &mut self,
        reg: u8,
        lhs: u128,
        rhs: u128,
        lane_bits: u32,
        high: bool,
    ) -> Exec {
        let mask = Self::xmm_lane_mask(lane_bits);
        let half = (128 / lane_bits) / 2;
        let base = if high { half } else { 0 };
        let mut out = 0u128;
        for i in 0..half {
            let shift_in = (base + i) * lane_bits;
            let a = (lhs >> shift_in) & mask;
            let b = (rhs >> shift_in) & mask;
            out |= a << (i * 2 * lane_bits);
            out |= b << ((i * 2 + 1) * lane_bits);
        }
        self.xmm[reg as usize] = out;
        Exec::Normal
    }

    /// 0.39.0 / WP3.7：SSE2 `PMULUDQ` 专用骨架（`66 0F F4 /r`）。
    ///
    /// 语义与 `exec_xmm_lane_op` 的等宽 lane 不同：它是 **2 × 64 位 lane**，
    /// 但每 lane 只取两源的**低 32 位**做无符号乘法，得到 64 位结果写回该 lane。
    /// 所以不能用 64 位 lane 的通用闭包（那样会把高 32 位也乘进去）。
    fn exec_xmm_pmuludq(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("PMULUDQ ModRM 截断".into()),
        };
        let rhs = match self.read_xmm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let lhs = self.xmm[reg as usize];
        self.exec_xmm_pmuludq_body(reg, lhs, rhs)
    }

    /// 0.39.0 / 0.61.0：PMULUDQ 的显式第一源版本（VEX 复用）。
    fn exec_xmm_pmuludq_with_lhs(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        lhs: u128,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("PMULUDQ ModRM 截断".into()),
        };
        let rhs = match self.read_xmm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        self.exec_xmm_pmuludq_body(reg, lhs, rhs)
    }

    fn exec_xmm_pmuludq_body(&mut self, reg: u8, lhs: u128, rhs: u128) -> Exec {
        let mut out = 0u128;
        for lane in 0..2u32 {
            let shift = lane * 64;
            let a = ((lhs >> shift) & 0xffff_ffff) as u32;
            let b = ((rhs >> shift) & 0xffff_ffff) as u32;
            out |= ((a as u64).wrapping_mul(b as u64) as u128) << shift;
        }
        self.xmm[reg as usize] = out;
        Exec::Normal
    }

    // ---- 0.62.0 / WP3.7：VEX.256（L=1）执行辅助 ----
    //
    // 所有 256 位运算 = 「对低 128 位与高 128 位各做一次与 128 位完全相同的运算」。
    // 低半用 `xmm`，高半用 `ymm_hi`。这样 128 位内核（`exec_xmm_*_body`、`fp_lane`、
    // `fp_cmp_lane*` 等）一行不改就能复用，避免语义分叉。

    /// 0.62.0：VEX.256 的整 256 位搬移（VMOVAPS/UPS/DQA/DQU，28/29/6F/7F）。
    fn exec_vex_mov_full_256(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        store: bool,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX.256 搬移 ModRM 截断".into()),
        };
        let rip_next = start.wrapping_add(c.p as u64);
        if store {
            let v = (self.xmm[reg as usize], self.ymm_hi[reg as usize]);
            match self.write_ymm(mem, &rm, rip_next, v) {
                Ok(()) => Exec::Normal,
                Err(e) => Exec::Fault(e),
            }
        } else {
            match self.read_ymm(mem, &rm, rip_next) {
                Ok(v) => {
                    self.xmm[reg as usize] = v.0;
                    self.ymm_hi[reg as usize] = v.1;
                    Exec::Normal
                }
                Err(e) => Exec::Fault(e),
            }
        }
    }

    /// 0.62.0：VEX.256 打包浮点算术（ADD/SUB/MUL/DIV/SQRT × PS/PD）。
    fn exec_vex_packed_arith_256(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        bits: u8,
        kind: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX.256 打包浮点 ModRM 截断".into()),
        };
        let rip = start.wrapping_add(c.p as u64);
        let rhs = match self.read_ymm(mem, &rm, rip) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let vv = self.vex_vvvv as usize;
        let lhs = (self.xmm[vv], self.ymm_hi[vv]);
        let mask = Self::xmm_lane_mask(bits as u32);
        let lanes = if bits == 32 { 4 } else { 2 };
        let mut halves = [0u128; 2];
        for (h, hslot) in halves.iter_mut().enumerate() {
            let la = if h == 0 { lhs.0 } else { lhs.1 };
            let rb = if h == 0 { rhs.0 } else { rhs.1 };
            let mut out = 0u128;
            for lane in 0..lanes {
                let shift = lane * bits as usize;
                let a = ((la >> shift) & mask) as u64;
                let b = ((rb >> shift) & mask) as u64;
                let r = match Self::fp_lane(bits, kind, a, b) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                out |= (r as u128) << shift;
            }
            *hslot = out;
        }
        self.xmm[reg as usize] = halves[0];
        self.ymm_hi[reg as usize] = halves[1];
        Exec::Normal
    }

    /// 0.62.0：VEX.256 位逻辑（AND/ANDN/OR/XOR；按 256 位整做）。
    fn exec_vex_fp_logic_256(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        op: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX.256 位逻辑 ModRM 截断".into()),
        };
        let rhs = match self.read_ymm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let vv = self.vex_vvvv as usize;
        let lhs = (self.xmm[vv], self.ymm_hi[vv]);
        let f = |a: u128, b: u128| -> u128 {
            match op {
                0x54 => a & b,
                0x55 => !a & b,
                0x56 => a | b,
                _ => a ^ b,
            }
        };
        self.xmm[reg as usize] = f(lhs.0, rhs.0);
        self.ymm_hi[reg as usize] = f(lhs.1, rhs.1);
        Exec::Normal
    }

    /// 0.62.0：VEX.256 MIN/MAX（PS/PD）。
    fn exec_vex_minmax_256(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        bits: u8,
        is_max: bool,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX.256 浮点极值 ModRM 截断".into()),
        };
        let rip = start.wrapping_add(c.p as u64);
        let rhs = match self.read_ymm(mem, &rm, rip) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let vv = self.vex_vvvv as usize;
        let lhs = (self.xmm[vv], self.ymm_hi[vv]);
        let mask = Self::xmm_lane_mask(bits as u32);
        let lanes = if bits == 32 { 4 } else { 2 };
        let mut halves = [0u128; 2];
        for (h, hslot) in halves.iter_mut().enumerate() {
            let la = if h == 0 { lhs.0 } else { lhs.1 };
            let rb = if h == 0 { rhs.0 } else { rhs.1 };
            let mut out = 0u128;
            for lane in 0..lanes {
                let shift = lane * bits as usize;
                let a = ((la >> shift) & mask) as u64;
                let b = ((rb >> shift) & mask) as u64;
                let r = Self::fp_minmax_lane(bits, a, b, is_max);
                out |= (r as u128) << shift;
            }
            *hslot = out;
        }
        self.xmm[reg as usize] = halves[0];
        self.ymm_hi[reg as usize] = halves[1];
        Exec::Normal
    }

    /// 0.62.0：VEX.256 VCMP（PS/PD，imm8 低 3 位谓词）。
    fn exec_vex_cmp_256(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        bits: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX.256 浮点比较 ModRM 截断".into()),
        };
        let imm = match c.u8() {
            Some(v) => v,
            None => return Exec::Fault("VEX.256 浮点比较 imm8 截断".into()),
        };
        let pred = imm & 7;
        let rip = start.wrapping_add(c.p as u64);
        let rhs = match self.read_ymm(mem, &rm, rip) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let vv = self.vex_vvvv as usize;
        let lhs = (self.xmm[vv], self.ymm_hi[vv]);
        let mask = Self::xmm_lane_mask(bits as u32);
        let lanes = if bits == 32 { 4 } else { 2 };
        let mut halves = [0u128; 2];
        for (h, hslot) in halves.iter_mut().enumerate() {
            let la = if h == 0 { lhs.0 } else { lhs.1 };
            let rb = if h == 0 { rhs.0 } else { rhs.1 };
            let mut out = 0u128;
            for lane in 0..lanes {
                let shift = lane * bits as usize;
                let a = ((la >> shift) & mask) as u64;
                let b = ((rb >> shift) & mask) as u64;
                let r = if bits == 32 {
                    Self::fp_cmp_lane32(pred, a as u32, b as u32) as u64
                } else {
                    Self::fp_cmp_lane64(pred, a, b)
                };
                out |= (r as u128) << shift;
            }
            *hslot = out;
        }
        self.xmm[reg as usize] = halves[0];
        self.ymm_hi[reg as usize] = halves[1];
        Exec::Normal
    }

    /// 0.62.0：VEX.256 打包/格式转换 5A：VCVTPS2PD（kind=0）与 VCVTPD2PS（kind=1）。
    fn exec_vex_cvt_pd_256(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        kind: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX.256 CVT(5A) ModRM 截断".into()),
        };
        let rip = start.wrapping_add(c.p as u64);
        match kind {
            // VCVTPS2PD ymm, xmm/m128：输入 4×f32（128 位）→ 输出 4×f64（256 位）。
            0 => {
                let s = match self.read_xmm(mem, &rm, rip) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                let lo = Self::cvt_f32_to_f64(s as u32);
                let hi = Self::cvt_f32_to_f64((s >> 32) as u32);
                let lo2 = Self::cvt_f32_to_f64((s >> 64) as u32);
                let hi2 = Self::cvt_f32_to_f64((s >> 96) as u32);
                self.xmm[reg as usize] = (lo as u128) | ((hi as u128) << 64);
                self.ymm_hi[reg as usize] = (lo2 as u128) | ((hi2 as u128) << 64);
                Exec::Normal
            }
            // VCVTPD2PS xmm/ymm, ymm/m256：输入 4×f64（256 位）→ 输出 4×f32（低 128 位）。
            1 => {
                let (slo, shi) = match self.read_ymm(mem, &rm, rip) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                let a = Self::cvt_f64_to_f32(slo as u64);
                let b = Self::cvt_f64_to_f32((slo >> 64) as u64);
                let c2 = Self::cvt_f64_to_f32(shi as u64);
                let e = Self::cvt_f64_to_f32((shi >> 64) as u64);
                self.xmm[reg as usize] =
                    (a as u128) | ((b as u128) << 32) | ((c2 as u128) << 64) | ((e as u128) << 96);
                self.ymm_hi[reg as usize] = 0;
                Exec::Normal
            }
            _ => Exec::Fault("VEX.256 0F 5A 仅 PS2PD/PD2PS".into()),
        }
    }

    /// 0.62.0：VEX.256 转换 5B：VCVTDQ2PS（0）/VCVTPS2DQ（1）/VCVTTPS2DQ（2）。
    fn exec_vex_cvt_dq_256(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        kind: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX.256 CVT(5B) ModRM 截断".into()),
        };
        let rip = start.wrapping_add(c.p as u64);
        let (slo, shi) = match self.read_ymm(mem, &rm, rip) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let mut halves = [0u128; 2];
        for (h, hslot) in halves.iter_mut().enumerate() {
            let src = if h == 0 { slo } else { shi };
            let mut out = 0u128;
            for lane in 0..4u32 {
                let sh = lane * 32;
                let w = ((src >> sh) & 0xffff_ffff) as u32;
                let r: u32 = match kind {
                    0 => Self::cvt_i32_to_f32(w),
                    1 => Self::cvt_f32_to_i32(w, false),
                    _ => Self::cvt_f32_to_i32(w, true),
                };
                out |= (r as u128) << sh;
            }
            *hslot = out;
        }
        self.xmm[reg as usize] = halves[0];
        self.ymm_hi[reg as usize] = halves[1];
        Exec::Normal
    }

    /// 0.62.0：VEX.256 转换 E6：VCVTDQ2PD（0）/VCVTPD2DQ（1）/VCVTTPD2DQ（2）。
    fn exec_vex_cvt_e6_256(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        kind: u8,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX.256 CVT(E6) ModRM 截断".into()),
        };
        let rip = start.wrapping_add(c.p as u64);
        match kind {
            // VCVTDQ2PD ymm, xmm/m128：输入 4×i32（128 位）→ 输出 4×f64（256 位）。
            0 => {
                let s = match self.read_xmm(mem, &rm, rip) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                let a = Self::cvt_i32_to_f64(s as u32);
                let b = Self::cvt_i32_to_f64((s >> 32) as u32);
                let c2 = Self::cvt_i32_to_f64((s >> 64) as u32);
                let e = Self::cvt_i32_to_f64((s >> 96) as u32);
                self.xmm[reg as usize] = (a as u128) | ((b as u128) << 64);
                self.ymm_hi[reg as usize] = (c2 as u128) | ((e as u128) << 64);
                Exec::Normal
            }
            // VCVTPD2DQ xmm, ymm/m256：4×f64 → 4×i32（低 128 位）。
            1 | 2 => {
                let (slo, shi) = match self.read_ymm(mem, &rm, rip) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                let trunc = kind == 2;
                let a = Self::cvt_f64_to_i32(slo as u64, trunc);
                let b = Self::cvt_f64_to_i32((slo >> 64) as u64, trunc);
                let c2 = Self::cvt_f64_to_i32(shi as u64, trunc);
                let e = Self::cvt_f64_to_i32((shi >> 64) as u64, trunc);
                self.xmm[reg as usize] =
                    (a as u128) | ((b as u128) << 32) | ((c2 as u128) << 64) | ((e as u128) << 96);
                self.ymm_hi[reg as usize] = 0;
                Exec::Normal
            }
            _ => Exec::Fault("VEX.256 E6 形态非法".into()),
        }
    }

    /// 0.62.0：VEX.256 VPSHUFD（70 pp=66）：每 128 位半各用同一个 imm8 洗 4 个 dword。
    fn exec_vex_pshufd_256(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX.256 VPSHUFD ModRM 截断".into()),
        };
        let Some(imm) = c.u8() else {
            return Exec::Fault("VEX.256 VPSHUFD 缺 imm8".into());
        };
        let (slo, shi) = match self.read_ymm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let shuf = |src: u128| -> u128 {
            let mut out = 0u128;
            for i in 0..4u32 {
                let sel = (imm >> (2 * i)) & 3;
                out |= ((src >> (32 * sel as u32)) & 0xffff_ffff) << (32 * i);
            }
            out
        };
        self.xmm[reg as usize] = shuf(slo);
        self.ymm_hi[reg as usize] = shuf(shi);
        Exec::Normal
    }

    /// 0.62.0：VEX.256 VPSHUFLW（F2）：每个 128 位半的低 4 word 洗，高 4 word 取 vvvv 对应半。
    fn exec_vex_pshuflw_256(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX.256 VPSHUFLW ModRM 截断".into()),
        };
        let Some(imm) = c.u8() else {
            return Exec::Fault("VEX.256 VPSHUFLW 缺 imm8".into());
        };
        let (slo, shi) = match self.read_ymm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let vv = self.vex_vvvv as usize;
        let vlo = self.xmm[vv];
        let vhi = self.ymm_hi[vv];
        let hi_mask = 0xffff_ffff_ffff_ffff_0000_0000_0000_0000u128;
        let f = |src: u128, other: u128| -> u128 {
            let mut out = 0u128;
            for i in 0..4u32 {
                let sel = ((imm >> (2 * i)) & 3) as u32;
                out |= ((src >> (16 * sel)) & 0xffff) << (16 * i);
            }
            out | (other & hi_mask)
        };
        self.xmm[reg as usize] = f(slo, vlo);
        self.ymm_hi[reg as usize] = f(shi, vhi);
        Exec::Normal
    }

    /// 0.62.0：VEX.256 VPSHUFHW（F3）：每个 128 位半的高 4 word 洗，低 4 word 取 vvvv 对应半。
    fn exec_vex_pshufhw_256(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX.256 VPSHUFHW ModRM 截断".into()),
        };
        let Some(imm) = c.u8() else {
            return Exec::Fault("VEX.256 VPSHUFHW 缺 imm8".into());
        };
        let (slo, shi) = match self.read_ymm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let vv = self.vex_vvvv as usize;
        let vlo = self.xmm[vv];
        let vhi = self.ymm_hi[vv];
        let lo_mask = 0x0000_0000_0000_0000_ffff_ffff_ffff_ffffu128;
        let f = |src: u128, other: u128| -> u128 {
            let mut out = other & lo_mask;
            for i in 0..4u32 {
                let sel = ((imm >> (2 * i)) & 3) as u32 + 4;
                out |= ((src >> (16 * sel)) & 0xffff) << (16 * (i + 4));
            }
            out
        };
        self.xmm[reg as usize] = f(slo, vlo);
        self.ymm_hi[reg as usize] = f(shi, vhi);
        Exec::Normal
    }

    /// 0.62.0：VEX.256 VSHUFPS（C6 pp=0）：每 128 位半内「低 2 dword 取 vvvv、高 2 取 rm」。
    fn exec_vex_shufps_256(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX.256 VSHUFPS ModRM 截断".into()),
        };
        let Some(imm) = c.u8() else {
            return Exec::Fault("VEX.256 VSHUFPS 缺 imm8".into());
        };
        let (rlo, rhi) = match self.read_ymm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let vv = self.vex_vvvv as usize;
        let vlo = self.xmm[vv];
        let vhi = self.ymm_hi[vv];
        let f = |lhs: u128, rhs: u128| -> u128 {
            let mut out = 0u128;
            for i in 0..2u32 {
                let sel = (imm >> (2 * i)) & 3;
                out |= ((lhs >> (32 * sel as u32)) & 0xffff_ffff) << (32 * i);
            }
            for i in 0..2u32 {
                let sel = (imm >> (2 * (i + 2))) & 3;
                out |= ((rhs >> (32 * sel as u32)) & 0xffff_ffff) << (32 * (i + 2));
            }
            out
        };
        self.xmm[reg as usize] = f(vlo, rlo);
        self.ymm_hi[reg as usize] = f(vhi, rhi);
        Exec::Normal
    }

    /// 0.62.0：VEX.256 VSHUFPD（C6 pp=66）：每 128 位半内「低 64 取 vvvv[q0]、高 64 取 rm[q1]」。
    fn exec_vex_shufpd_256(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX.256 VSHUFPD ModRM 截断".into()),
        };
        let Some(imm) = c.u8() else {
            return Exec::Fault("VEX.256 VSHUFPD 缺 imm8".into());
        };
        let (rlo, rhi) = match self.read_ymm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let vv = self.vex_vvvv as usize;
        let vlo = self.xmm[vv];
        let vhi = self.ymm_hi[vv];
        let q = |v: u128, i: u8| -> u128 { (v >> (64 * (i & 1) as u32)) & 0xffff_ffff_ffff_ffff };
        let f = |lhs: u128, rhs: u128| -> u128 { q(lhs, imm & 1) | (q(rhs, (imm >> 1) & 1) << 64) };
        self.xmm[reg as usize] = f(vlo, rlo);
        self.ymm_hi[reg as usize] = f(vhi, rhi);
        Exec::Normal
    }

    /// 0.62.0：VEX.256 VPSHUFB（0F38 00）：每 128 位半各自的 mask 查各自半的表。
    fn exec_vex_pshufb_256(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("VEX.256 VPSHUFB ModRM 截断".into()),
        };
        let (mlo, mhi) = match self.read_ymm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let vv = self.vex_vvvv as usize;
        let (slo, shi) = (self.xmm[vv], self.ymm_hi[vv]);
        let f = |src: u128, mask: u128| -> u128 {
            let mut out = 0u128;
            for i in 0..16u32 {
                let m = ((mask >> (8 * i)) & 0xff) as u8;
                if m & 0x80 == 0 {
                    let idx = (m & 0x0f) as u32;
                    out |= ((src >> (8 * idx)) & 0xff) << (8 * i);
                }
            }
            out
        };
        self.xmm[reg as usize] = f(slo, mlo);
        self.ymm_hi[reg as usize] = f(shi, mhi);
        Exec::Normal
    }

    /// 0.39.0 / WP3.7：SSE2 `PSHUFD` 专用骨架（`66 0F 70 /r ib`）。
    ///
    /// 单源洗牌：`imm8` 每 2 位选源（**源 rm**，不是目的 reg —— 0.39.0 探针
    /// 反证确认，初版误以为源是目的 reg，Unicorn 对照立刻暴露）的 1 个 dword，
    /// 依次写入结果的 4 个 dword lane。
    fn exec_xmm_pshufd(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("PSHUFD ModRM 截断".into()),
        };
        let Some(imm) = c.u8() else {
            return Exec::Fault("PSHUFD 缺 imm8".into());
        };
        let src = match self.read_xmm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let mut out = 0u128;
        for i in 0..4u32 {
            let sel = (imm >> (2 * i)) & 3;
            let d = (src >> (32 * sel as u32)) & 0xffff_ffff;
            out |= d << (32 * i);
        }
        self.xmm[reg as usize] = out;
        Exec::Normal
    }

    /// 0.41.0 / WP3.7：SSE2 `PSHUFLW`（`F2 0F 70 /r ib`）/ `PSHUFHW`（`F3 0F 70 /r ib`）。
    ///
    /// 与 `PSHUFD` 同族，只是粒度从 32 位 dword 降到 16 位 word，且只洗一半：
    /// - `high=false`（PSHUFLW）：低 4 个 word 用 `imm8` 每 2 位选源 word 0..3，
    ///   高 4 个 word **原样取源 rm 的 word 4..7**；
    /// - `high=true`（PSHUFHW）：低 4 个 word 原样取源 rm 的 word 0..3，
    ///   高 4 个 word 用 `imm8` 每 2 位选源 word 4..7。
    ///
    /// 「未洗的那一半」取的是**源 rm** 的原位（0.41.0 探针实测纠正：初版误以为
    /// 取目的 reg 原值，Unicorn 对照 12/12 组 imm 全部不符，随后锁定为源 rm）。
    fn exec_xmm_pshuf_w(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
        high: bool,
    ) -> Exec {
        let name = if high { "PSHUFHW" } else { "PSHUFLW" };
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault(format!("{name} ModRM 截断")),
        };
        let Some(imm) = c.u8() else {
            return Exec::Fault(format!("{name} 缺 imm8"));
        };
        let src = match self.read_xmm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let word = |v: u128, i: u32| -> u128 { (v >> (16 * i)) & 0xffff };
        let w = |v: u128, i: u8| -> u128 { word(v, i as u32) };
        let mut out = 0u128;
        if high {
            // 低 4 word：源原位
            for i in 0..4u32 {
                out |= word(src, i) << (16 * i);
            }
            // 高 4 word：imm8 每 2 位选源 word 4..7
            for i in 0..4u32 {
                let sel = ((imm >> (2 * i)) & 3) + 4;
                out |= w(src, sel) << (16 * (i + 4));
            }
        } else {
            // 低 4 word：imm8 每 2 位选源 word 0..3
            for i in 0..4u32 {
                let sel = (imm >> (2 * i)) & 3;
                out |= w(src, sel) << (16 * i);
            }
            // 高 4 word：源原位
            for i in 0..4u32 {
                out |= word(src, i + 4) << (16 * (i + 4));
            }
        }
        self.xmm[reg as usize] = out;
        Exec::Normal
    }

    /// 0.39.0 / WP3.7：`SHUFPS` 专用骨架（`0F C6 /r ib`，无 66 前缀）。
    ///
    /// 双源但不对称：结果低 2 个 dword 取自**目的 reg**（imm8 的低 4 位各 2 位选择），
    /// 高 2 个 dword 取自**源 rm**（imm8 的高 4 位各 2 位选择）。
    /// 与 PSHUFD 的「全取自源 rm」正好相反，是 0.39.0 探针逐条确认的。
    fn exec_xmm_shufps(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("SHUFPS ModRM 截断".into()),
        };
        let Some(imm) = c.u8() else {
            return Exec::Fault("SHUFPS 缺 imm8".into());
        };
        let rhs = match self.read_xmm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let lhs = self.xmm[reg as usize];
        let mut out = 0u128;
        for i in 0..2u32 {
            let sel = (imm >> (2 * i)) & 3;
            out |= ((lhs >> (32 * sel as u32)) & 0xffff_ffff) << (32 * i);
        }
        for i in 0..2u32 {
            let sel = (imm >> (2 * (i + 2))) & 3;
            out |= ((rhs >> (32 * sel as u32)) & 0xffff_ffff) << (32 * (i + 2));
        }
        self.xmm[reg as usize] = out;
        Exec::Normal
    }

    /// 0.44.0 / WP3.7：`SHUFPD` 专用骨架（`66 0F C6 /r ib`）。
    ///
    /// 2×64 位双源，imm 只低 2 位有效且两半**来源不同**：
    ///   低 64 = 目的 reg 的 q[imm[0]]；高 64 = 源 rm 的 q[imm[1]]。
    /// 与 SHUFPS（低 2 dword 恒取目的、高 2 dword 恒取源）是完全不同的规则，
    /// 由 Unicorn 2.1.4 对 imm=0..3 逐条探针确认（初版写反被探针抓出）。
    fn exec_xmm_shufpd(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("SHUFPD ModRM 截断".into()),
        };
        let Some(imm) = c.u8() else {
            return Exec::Fault("SHUFPD 缺 imm8".into());
        };
        let rhs = match self.read_xmm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let lhs = self.xmm[reg as usize];
        let q = |v: u128, i: u8| -> u128 { (v >> (64 * (i & 1) as u32)) & 0xffff_ffff_ffff_ffff };
        let out = q(lhs, imm & 1) | (q(rhs, (imm >> 1) & 1) << 64);
        self.xmm[reg as usize] = out;
        Exec::Normal
    }

    /// 0.44.0 / WP3.7：XMM→GPR 掩码提取（`PMOVMSKB`/`MOVMSKPS`/`MOVMSKPD`）。
    ///
    /// `lane_bits`：8 = PMOVMSKB 取每字节 bit7（16 位结果）；
    /// 32 = MOVMSKPS 取每 dword 符号位（4 位）；64 = MOVMSKPD 取每 qword 符号位（2 位）。
    /// 目的 GPR 由 ModRM.reg 指定，按 32 位写 → `set_reg(width=32)` 自动清高 32 位。
    fn exec_xmm_msk(&mut self, c: &mut Code<'_>, rex: u8, spec: (&'static str, u32)) -> Exec {
        let (label, lane_bits) = spec;
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault(format!("{label} ModRM 截断")),
        };
        // 掩码提取指令的 rm 必须是 XMM 寄存器（mod=3），由 modrm 产生 Operand::Reg。
        let src = match rm {
            Operand::Reg(i) => self.xmm[i as usize],
            _ => return Exec::Fault(format!("{label} 源必须是 XMM 寄存器")),
        };
        let mut out = 0u64;
        let n = 128 / lane_bits;
        for i in 0..n {
            let bit = ((src >> (i * lane_bits + lane_bits - 1)) & 1) as u64;
            out |= bit << i;
        }
        self.set_reg(reg, 32, out);
        Exec::Normal
    }

    /// 0.44.0 / WP3.7：`PEXTRW`（66 0F C5 /r ib）—— XMM word lane → GPR。
    /// imm[2:0] 选 8 个 word 之一；写 32 位清高 32 位。
    fn exec_xmm_pextrw(&mut self, c: &mut Code<'_>, rex: u8) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("PEXTRW ModRM 截断".into()),
        };
        let Some(imm) = c.u8() else {
            return Exec::Fault("PEXTRW 缺 imm8".into());
        };
        let src = match rm {
            Operand::Reg(i) => self.xmm[i as usize],
            _ => return Exec::Fault("PEXTRW 源必须是 XMM 寄存器".into()),
        };
        let v = (src >> (16 * (imm & 7) as u32)) & 0xffff;
        self.set_reg(reg, 32, v as u64);
        Exec::Normal
    }

    /// 0.44.0 / WP3.7：`PINSRW`（66 0F C4 /r ib）—— GPR 低 16 位 → XMM word lane。
    /// imm[2:0] 选 8 个 word 之一；只改选中的 word，其余 lane 不变。
    fn exec_xmm_pinsrw(&mut self, c: &mut Code<'_>, rex: u8, width: u8) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("PINSRW ModRM 截断".into()),
        };
        let Some(imm) = c.u8() else {
            return Exec::Fault("PINSRW 缺 imm8".into());
        };
        let src_idx = match rm {
            Operand::Reg(i) => i,
            _ => return Exec::Fault("PINSRW 源必须是 GPR 寄存器".into()),
        };
        let v = self.get_reg(src_idx, width) & 0xffff;
        let slot = (imm & 7) as u32;
        let shift = 16 * slot;
        let cur = self.xmm[reg as usize];
        self.xmm[reg as usize] = (cur & !(0xffffu128 << shift)) | ((v as u128) << shift);
        Exec::Normal
    }

    /// 0.39.0 / WP3.7：SSE2 `PSHUFB` 专用骨架（`66 0F 38 00 /r`）。
    ///
    /// 逐字节查表：**mask 在源 rm**，目的 reg 是被查表的源。
    /// mask 第 i 字节的 bit7 若为 1 → 结果第 i 字节清零；否则取目的 reg 的
    /// 第 `(mask[i] & 0x0F)` 字节。16 字节全用 8 位索引，索引超过 15 的高位
    /// 被 `& 0x0F` 收口（与 Intel SDM 一致，且不会越界）。
    fn exec_xmm_pshufb(
        &mut self,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let (reg, rm) = match self.modrm(c, rex) {
            Some(v) => v,
            None => return Exec::Fault("PSHUFB ModRM 截断".into()),
        };
        let mask = match self.read_xmm(mem, &rm, start.wrapping_add(c.p as u64)) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let src = self.xmm[reg as usize];
        let mut out = 0u128;
        for i in 0..16u32 {
            let m = ((mask >> (8 * i)) & 0xff) as u8;
            if m & 0x80 == 0 {
                let idx = (m & 0x0f) as u32;
                out |= ((src >> (8 * idx)) & 0xff) << (8 * i);
            }
        }
        self.xmm[reg as usize] = out;
        Exec::Normal
    }

    /// 0.27.0 / WP3.7：串操作单步（MOVS / CMPS / SCAS / LODS / STOS）。
    ///
    /// **每次只处理一个元素**，靠 `Exec::Repeat(start)` 把 RIP 拨回指令起点，
    /// 让上层 `run()` 的 fuel 逐元素扣减 —— 这是「REP 不得越过预算」的关键。
    /// 若在单条 `step()` 内 `while RCX--` 跑完，`RCX=0xFFFF_FFFF` 会直接吃掉
    /// 4 GiB 时间，绕过 WP1.2 的复杂度护栏（0.27.0 退回验证钉死这点）。
    fn exec_string(
        &mut self,
        op: u8,
        c: &Code<'_>,
        width: u8,
        rep: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        // x86 语义：REP 且 RCX==0 时一个元素都不执行，直接前进。
        if rep != 0 && self.regs[RCX] == 0 {
            return Exec::Normal;
        }
        let byte_op = matches!(op, 0xa4 | 0xa6 | 0xaa | 0xac | 0xae);
        let w = if byte_op { 8 } else { width };
        let elem = (w / 8) as u64;
        let delta = if self.flag(DF) {
            -(elem as i64) // DF=1 递减
        } else {
            elem as i64 // DF=0 递增
        };
        let rip_next = start.wrapping_add(c.p as u64);

        let result: Result<(), String> = (|| {
            match op {
                // MOVS：*(RDI) = *(RSI)
                0xa4 | 0xa5 => {
                    let v = self
                        .read_op(mem, &Operand::Mem(self.regs[RSI]), rip_next, w)
                        .map_err(|e| e.to_string())?;
                    self.write_op(mem, &Operand::Mem(self.regs[RDI]), rip_next, w, v)
                        .map_err(|e| e.to_string())?;
                }
                // CMPS：flags = *(RSI) - *(RDI)，不写回
                0xa6 | 0xa7 => {
                    let a = self
                        .read_op(mem, &Operand::Mem(self.regs[RSI]), rip_next, w)
                        .map_err(|e| e.to_string())?;
                    let b = self
                        .read_op(mem, &Operand::Mem(self.regs[RDI]), rip_next, w)
                        .map_err(|e| e.to_string())?;
                    alu_apply(7, a, b, w, &mut self.flags);
                }
                // STOS：*(RDI) = AL/AX/EAX/RAX
                0xaa | 0xab => {
                    let v = self.get_reg(RAX, w);
                    self.write_op(mem, &Operand::Mem(self.regs[RDI]), rip_next, w, v)
                        .map_err(|e| e.to_string())?;
                }
                // LODS：AL/AX/EAX/RAX = *(RSI)
                0xac | 0xad => {
                    let v = self
                        .read_op(mem, &Operand::Mem(self.regs[RSI]), rip_next, w)
                        .map_err(|e| e.to_string())?;
                    self.set_reg(RAX, w, v);
                }
                // SCAS：flags = AL/AX/EAX/RAX - *(RDI)
                0xae | 0xaf => {
                    let a = self.get_reg(RAX, w);
                    let b = self
                        .read_op(mem, &Operand::Mem(self.regs[RDI]), rip_next, w)
                        .map_err(|e| e.to_string())?;
                    alu_apply(7, a, b, w, &mut self.flags);
                }
                _ => return Err(format!("非串操作 opcode 0x{op:02x}")),
            }
            self.regs[RSI] = self.regs[RSI].wrapping_add(delta as u64);
            self.regs[RDI] = self.regs[RDI].wrapping_add(delta as u64);
            Ok(())
        })();
        if let Err(e) = result {
            return Exec::Fault(format!("串操作失败: {e}"));
        }

        if rep == 0 {
            return Exec::Normal;
        }
        self.regs[RCX] = self.regs[RCX].wrapping_sub(1);
        if self.regs[RCX] == 0 {
            return Exec::Normal;
        }
        // REPE/REPNE 只对 CMPS / SCAS 生效：比较已执行，ZF 已更新，不相等则提前退出。
        if matches!(op, 0xa6 | 0xa7 | 0xae | 0xaf) {
            if rep == 0xf3 && !self.flag(ZF) {
                return Exec::Normal;
            }
            if rep == 0xf2 && self.flag(ZF) {
                return Exec::Normal;
            }
        }
        Exec::Repeat(start)
    }

    fn set_zs(&mut self, res: u64, width: u8) {
        self.flags &= !(ZF | SF);
        if res == 0 {
            self.flags |= ZF;
        }
        let sign = match width {
            64 => 1u64 << 63,
            32 => 1u64 << 31,
            8 => 1u64 << 7,
            _ => 1u64 << 31,
        };
        if res & sign != 0 {
            self.flags |= SF;
        }
    }

    fn condition(&self, cc: u8) -> bool {
        let (cf, zf, sf, of, pf) = (
            self.flag(CF),
            self.flag(ZF),
            self.flag(SF),
            self.flag(OF),
            self.flag(PF),
        );
        match cc & 0xf {
            0 => of,
            1 => !of,
            2 => cf,
            3 => !cf,
            4 => zf,
            5 => !zf,
            6 => cf || zf,
            7 => !cf && !zf,
            8 => sf,
            9 => !sf,
            0xa => pf,  // JP/JPE：PF=1
            0xb => !pf, // JNP/JPO：PF=0（0.29.0 补齐 PF 后不再是恒真）
            0xc => sf != of,
            0xd => sf == of,
            0xe => zf || (sf != of),
            0xf => !zf && (sf == of),
            _ => false,
        }
    }

    /// 单步执行一条指令。`mem.fetch` 同时承担写后执行检测。
    pub fn step(&mut self, mem: &mut GuestMemory) -> Step {
        if self.halted {
            return Step::Halt;
        }
        let start = self.rip;
        let mut code = Vec::with_capacity(16);
        for i in 0..16u64 {
            let mut b = [0u8; 1];
            match mem.fetch(start.wrapping_add(i), &mut b) {
                Ok(()) => code.push(b[0]),
                Err(_) => break,
            }
        }
        if code.is_empty() {
            return Step::Fault(format!("取指失败 @{start:#x}"));
        }
        let mut c = Code::new(&code);

        // ---- 前缀 ----
        let mut rex = 0u8;
        let mut opsize16 = false;
        // 0.27.0 / WP3.7：REP/REPE/REPNE 前缀不再静默吞掉。
        // 0xf3 = REP（MOVS/STOS/LODS）/ REPE（CMPS/SCAS）；0xf2 = REPNE。
        let mut rep = 0u8;
        loop {
            let Some(&p) = c.peek() else {
                return Step::Fault("前缀后无 opcode".into());
            };
            match p {
                0x66 => {
                    opsize16 = true;
                    c.p += 1;
                }
                0xf2 | 0xf3 => {
                    // 两个同时出现时以后一个为准（x86 的未定义行为，取最后一个）。
                    rep = p;
                    c.p += 1;
                }
                0x67 | 0xf0 | 0x2e | 0x36 | 0x3e | 0x26 | 0x64 | 0x65 => {
                    c.p += 1;
                }
                0x40..=0x4f => {
                    rex = p;
                    c.p += 1;
                }
                _ => break,
            }
        }
        let Some(op) = c.u8() else {
            return Step::Fault("缺 opcode".into());
        };
        let rex_w = rex & 8 != 0;
        let width: u8 = if rex_w {
            64
        } else if opsize16 {
            16
        } else {
            32
        };

        // 0.55.0：异常标记只描述“本条指令”，每次执行前清空。
        self.pending_exception = None;
        let res = self.exec_opcode(op, &mut c, rex, width, opsize16, rep, mem, start);
        match res {
            Exec::Normal => {
                self.rip = start.wrapping_add(c.p as u64);
                Step::Ok
            }
            Exec::Jump(target) => {
                self.rip = target;
                Step::Ok
            }
            Exec::Call(target) => {
                if let Err(e) = self.push(mem, start.wrapping_add(c.p as u64)) {
                    return Step::Fault(format!("call 压栈失败: {e}"));
                }
                self.rip = target;
                Step::Ok
            }
            // 0.27.0 / WP3.7：REP 串操作的下一次迭代由 run() 逐元素扣 fuel。
            Exec::Repeat(target) => {
                self.rip = target;
                Step::Ok
            }
            Exec::Ret(imm) => match self.pop(mem) {
                Ok(v) => {
                    self.regs[RSP] = self.regs[RSP].wrapping_add(imm);
                    self.rip = v;
                    Step::Ok
                }
                Err(e) => Step::Fault(format!("ret 弹栈失败: {e}")),
            },
            Exec::Halt => {
                self.halted = true;
                self.rip = start.wrapping_add(c.p as u64);
                Step::Halt
            }
            Exec::Api(id, ret) => {
                self.rip = ret;
                Step::ApiCall {
                    api_id: id,
                    ret_addr: ret,
                }
            }
            Exec::Syscall(n) => {
                self.rip = start.wrapping_add(c.p as u64);
                Step::Syscall { number: n }
            }
            Exec::Fault(s) => Step::Fault(s),
        }
    }

    // ---- 0.59.0 / WP3.7：x87 FPU 最小子集辅助（物理栈槽 + TOP + 状态/控制字）----

    fn x87_read_st(&mut self, i: u8) -> Result<u128, String> {
        let phys = ((self.x87_top + i) & 7) as usize;
        if (self.x87_tag >> (phys * 2)) & 3 == 3 {
            self.x87_sw |= crate::x87::IE | crate::x87::SF;
            return Err(format!(
                "x87 读空栈寄存器 ST({i})（#IS 未建模，fail-closed）"
            ));
        }
        Ok(self.x87_st[phys])
    }

    fn x87_tag_of(v: u128) -> u16 {
        match crate::x87::classify(v) {
            crate::x87::Class::Zero => 1,
            crate::x87::Class::Normal | crate::x87::Class::Denorm => 0,
            _ => 2,
        }
    }

    fn x87_put_slot(&mut self, phys: u8, v: u128) {
        let p = (phys & 7) as usize;
        self.x87_st[p] = v & crate::x87::MASK80;
        let tag = Self::x87_tag_of(v);
        let sh = (phys & 7) as u32 * 2;
        self.x87_tag = (self.x87_tag & !(3u16 << sh)) | (tag << sh);
    }

    fn x87_set_st(&mut self, i: u8, v: u128) {
        let phys = (self.x87_top + i) & 7;
        self.x87_put_slot(phys, v);
    }

    fn x87_set_top(&mut self, top: u8) {
        self.x87_top = top & 7;
        self.x87_sw = (self.x87_sw & !0x3800) | ((self.x87_top as u16) << 11);
    }

    /// 应用一次模型运算返回的标志：旧粘滞位（低 6 位）与 TOP 保留，C0..C3 重写
    /// （模型只产生 C1；真机探针：算术/舍入类会重写 C1，FLD/FXCH 等清零 C1）。
    fn x87_apply_flags(&mut self, fl: u16) {
        let keep = self.x87_sw & (0x003F | 0x3800);
        self.x87_sw = keep | (fl & !0x3800);
    }

    fn x87_clear_c1(&mut self) {
        self.x87_sw &= !crate::x87::C1;
    }

    /// 0.60.0：FIST/FISTP/FISTTP —— 只重写 C1（其它 C 位保留，真机探针），
    /// 并把 fl 里的粘滞标志（PE/IE）并入状态字。
    fn x87_set_c1(&mut self, fl: u16) {
        self.x87_sw |= fl & 0x003F;
        self.x87_sw = (self.x87_sw & !crate::x87::C1) | (fl & crate::x87::C1);
    }

    /// 0.60.0：FILD m16/m32/m64 → 压栈（只清 C1）。
    fn x87_fild_mem(&mut self, mem: &mut GuestMemory, addr: u64, bits: u32) -> Exec {
        let v: i64 = match bits {
            16 => {
                let mut b = [0u8; 2];
                match mem.read(addr, &mut b) {
                    Ok(()) => i16::from_le_bytes(b) as i64,
                    Err(e) => return Exec::Fault(format!("x87 FILD m16 读取失败: {e}")),
                }
            }
            32 => match mem.read_u32(addr) {
                Ok(w) => w as i32 as i64,
                Err(e) => return Exec::Fault(format!("x87 FILD m32 读取失败: {e}")),
            },
            _ => match mem.read_u64(addr) {
                Ok(w) => w as i64,
                Err(e) => return Exec::Fault(format!("x87 FILD m64 读取失败: {e}")),
            },
        };
        self.x87_clear_c1();
        match self.x87_push(crate::x87::fild(v)) {
            Ok(()) => Exec::Normal,
            Err(e) => Exec::Fault(e),
        }
    }

    /// 0.60.0：FIST/FISTP/FISTTP 公共路径（读 ST0 → 转换 → 写内存 → 按需弹栈）。
    fn x87_fist_mem(
        &mut self,
        mem: &mut GuestMemory,
        addr: u64,
        bits: u32,
        cw: u16,
        truncate: bool,
        pop: bool,
    ) -> Exec {
        let v = match self.x87_read_st(0) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let (out, fl) = crate::x87::fist(v, bits, cw, truncate);
        let res = match bits {
            16 => mem.write(addr, &(out as u16).to_le_bytes()),
            32 => mem.write_u32(addr, out as u32),
            _ => mem.write_u64(addr, out),
        };
        if let Err(e) = res {
            return Exec::Fault(format!("x87 FIST m{bits} 写入失败: {e}"));
        }
        self.x87_set_c1(fl);
        if pop {
            self.x87_pop();
        }
        Exec::Normal
    }

    /// 0.60.0：FCMOVcc —— 条件为真时 ST(0) ← ST(i)；读空 ST(i) 无论条件真伪都置 IE|SF
    /// 并返回 Fault（真机探针确认：条件为假也触发 stack fault；本模型 fail-closed）。
    fn x87_fcmov(&mut self, i: u8, cond: bool) -> Exec {
        if let Err(e) = self.x87_read_st(0) {
            return Exec::Fault(e);
        }
        let si = match self.x87_read_st(i) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        if cond {
            self.x87_set_st(0, si);
        }
        Exec::Normal
    }

    /// 0.60.0：FCOM/FCOMP m32/m64（比较 ST(0) 与内存操作数；pop=true 为 FCOMP）。
    /// 内存操作数先经 fld32/fld64 转换（SNaN 静默化等转换标志与比较标志合并）。
    fn x87_fcom_mem(&mut self, mem: &mut GuestMemory, addr: u64, bits: u32, pop: bool) -> Exec {
        let (mv, conv) = if bits == 32 {
            let w = match mem.read_u32(addr) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(format!("x87 FCOM m32 读取失败: {e}")),
            };
            crate::x87::fld32(w)
        } else {
            let w = match mem.read_u64(addr) {
                Ok(v) => v,
                Err(e) => return Exec::Fault(format!("x87 FCOM m64 读取失败: {e}")),
            };
            crate::x87::fld64(w)
        };
        let s0 = match self.x87_read_st(0) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let fl = crate::x87::compare(s0, mv, crate::x87::CmpKind::Fcom);
        self.x87_apply_flags(conv | fl);
        if pop {
            self.x87_pop();
        }
        Exec::Normal
    }

    /// 0.60.0：FCOM/FCOMP/FUCOM/FUCOMP ST(i)（比较 ST(0) 与 ST(i)）。
    fn x87_fcom_reg(&mut self, i: u8, kind: crate::x87::CmpKind, pop: bool) -> Exec {
        let s0 = match self.x87_read_st(0) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let si = match self.x87_read_st(i) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let fl = crate::x87::compare(s0, si, kind);
        self.x87_apply_flags(fl);
        if pop {
            self.x87_pop();
        }
        Exec::Normal
    }

    /// 0.60.0：FCOMPP / FUCOMPP（比较 ST(0) 与 ST(1)，弹栈两次）。
    fn x87_fcompp(&mut self, kind: crate::x87::CmpKind) -> Exec {
        let s0 = match self.x87_read_st(0) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let s1 = match self.x87_read_st(1) {
            Ok(v) => v,
            Err(e) => return Exec::Fault(e),
        };
        let fl = crate::x87::compare(s0, s1, kind);
        self.x87_apply_flags(fl);
        self.x87_pop();
        self.x87_pop();
        Exec::Normal
    }

    fn x87_push(&mut self, v: u128) -> Result<(), String> {
        let dst = (self.x87_top + 7) & 7;
        let sh = dst as u32 * 2;
        if (self.x87_tag >> sh) & 3 != 3 {
            self.x87_sw |= crate::x87::IE | crate::x87::SF;
            return Err("x87 栈溢出（#IS 未建模，fail-closed）".into());
        }
        self.x87_set_top(dst);
        self.x87_put_slot(dst, v);
        Ok(())
    }

    fn x87_pop(&mut self) {
        let old = self.x87_top;
        self.x87_set_top(old.wrapping_add(1) & 7);
        let sh = old as u32 * 2;
        self.x87_tag = (self.x87_tag & !(3u16 << sh)) | (3u16 << sh);
    }

    fn x87_unsupported(&mut self, op: u8, modrm: u8, start: u64) -> Exec {
        self.unsupported_opcodes
            .insert(((op as u16) << 8) | modrm as u16);
        Exec::Fault(format!(
            "未实现 x87 形态 0x{op:02x} {modrm:02x} @{start:#x}"
        ))
    }

    /// 0.59.0 / WP3.7：x87（D8..DF）子集执行。
    ///
    /// 支持的形态：FLD/FSTP（m32/m64/m80）、FADD/FSUB/FSUBR/FMUL/FDIV/FDIVR 的
    /// m32/m64 与 ST(i) 形式、FADDP/FSUBP/FSUBRP/FMULP/FDIVP/FDIVRP、
    /// FXCH、FLDCW/FNSTCW、FINIT/FNINIT、FNSTSW m16/AX、FLD/FSTP ST(i)。
    /// 其余 x87 形态一律返回 Fault 并以 `(op<<8)|ModRM` 登记进 `unsupported_opcodes`。
    fn exec_x87(
        &mut self,
        op: u8,
        c: &mut Code<'_>,
        rex: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        use crate::x87::{self, ArithOp};
        let b = match c.u8() {
            Some(v) => v,
            None => return Exec::Fault("x87 ModRM 截断".into()),
        };
        let mod_ = b >> 6;
        let reg = (b >> 3) & 7;
        let rm = b & 7;
        let rip_next = start.wrapping_add(c.p as u64);
        let kind_mem = |r: u8| -> Option<ArithOp> {
            match r {
                0 => Some(ArithOp::Fadd),
                1 => Some(ArithOp::Fmul),
                4 => Some(ArithOp::Fsub),
                5 => Some(ArithOp::Fsubr),
                6 => Some(ArithOp::Fdiv),
                7 => Some(ArithOp::Fdivr),
                _ => None,
            }
        };
        let kind_d8 = |r: u8| -> Option<ArithOp> {
            match r {
                0 => Some(ArithOp::Fadd),
                1 => Some(ArithOp::Fmul),
                4 => Some(ArithOp::Fsub),
                5 => Some(ArithOp::Fsubr),
                6 => Some(ArithOp::Fdiv),
                7 => Some(ArithOp::Fdivr),
                _ => None,
            }
        };
        // DC/DE 的 reg 字段：4=FSUBR、5=FSUB、6=FDIVR、7=FDIV（方向与 D8 相反）。
        let kind_dcde = |r: u8| -> Option<ArithOp> {
            match r {
                0 => Some(ArithOp::Fadd),
                1 => Some(ArithOp::Fmul),
                4 => Some(ArithOp::Fsubr),
                5 => Some(ArithOp::Fsub),
                6 => Some(ArithOp::Fdivr),
                7 => Some(ArithOp::Fdiv),
                _ => None,
            }
        };
        if mod_ != 3 {
            let ea = match self.ea_operand(c, rex, mod_, rm) {
                Some(o) => o,
                None => return Exec::Fault("x87 寻址截断".into()),
            };
            let addr = match self.op_addr(&ea, rip_next) {
                Some(a) => a,
                None => return Exec::Fault("x87 寻址失败".into()),
            };
            match (op, reg) {
                (0xd8, r) => {
                    if r == 2 || r == 3 {
                        return self.x87_fcom_mem(mem, addr, 32, r == 3);
                    }
                    let kind = match kind_mem(r) {
                        Some(k) => k,
                        None => return self.x87_unsupported(op, b, start),
                    };
                    let w = match mem.read_u32(addr) {
                        Ok(v) => v,
                        Err(e) => return Exec::Fault(format!("x87 m32 读取失败: {e}")),
                    };
                    let (mv, conv) = x87::fld32(w);
                    let s0 = match self.x87_read_st(0) {
                        Ok(v) => v,
                        Err(e) => return Exec::Fault(e),
                    };
                    let (res, fl) = x87::arith(kind, s0, mv, self.x87_cw);
                    self.x87_apply_flags(conv | fl);
                    self.x87_set_st(0, res);
                    Exec::Normal
                }
                (0xdc, r) => {
                    if r == 2 || r == 3 {
                        return self.x87_fcom_mem(mem, addr, 64, r == 3);
                    }
                    let kind = match kind_mem(r) {
                        Some(k) => k,
                        None => return self.x87_unsupported(op, b, start),
                    };
                    let w = match mem.read_u64(addr) {
                        Ok(v) => v,
                        Err(e) => return Exec::Fault(format!("x87 m64 读取失败: {e}")),
                    };
                    let (mv, conv) = x87::fld64(w);
                    let s0 = match self.x87_read_st(0) {
                        Ok(v) => v,
                        Err(e) => return Exec::Fault(e),
                    };
                    let (res, fl) = x87::arith(kind, s0, mv, self.x87_cw);
                    self.x87_apply_flags(conv | fl);
                    self.x87_set_st(0, res);
                    Exec::Normal
                }
                (0xd9, 0) => {
                    let w = match mem.read_u32(addr) {
                        Ok(v) => v,
                        Err(e) => return Exec::Fault(format!("x87 FLD m32 读取失败: {e}")),
                    };
                    let (v, fl) = x87::fld32(w);
                    self.x87_apply_flags(fl);
                    match self.x87_push(v) {
                        Ok(()) => Exec::Normal,
                        Err(e) => Exec::Fault(e),
                    }
                }
                (0xd9, 3) => {
                    let v = match self.x87_read_st(0) {
                        Ok(v) => v,
                        Err(e) => return Exec::Fault(e),
                    };
                    let (w, fl) = x87::fst32(v, self.x87_cw);
                    if let Err(e) = mem.write_u32(addr, w) {
                        return Exec::Fault(format!("x87 FSTP m32 写入失败: {e}"));
                    }
                    self.x87_apply_flags(fl);
                    self.x87_pop();
                    Exec::Normal
                }
                (0xd9, 5) => {
                    let mut buf = [0u8; 2];
                    if let Err(e) = mem.read(addr, &mut buf) {
                        return Exec::Fault(format!("x87 FLDCW 读取失败: {e}"));
                    }
                    self.x87_cw = x87::sanitize_cw(u16::from_le_bytes(buf));
                    Exec::Normal
                }
                (0xd9, 7) => {
                    if let Err(e) = mem.write(addr, &self.x87_cw.to_le_bytes()) {
                        return Exec::Fault(format!("x87 FNSTCW 写入失败: {e}"));
                    }
                    Exec::Normal
                }
                (0xdd, 0) => {
                    let w = match mem.read_u64(addr) {
                        Ok(v) => v,
                        Err(e) => return Exec::Fault(format!("x87 FLD m64 读取失败: {e}")),
                    };
                    let (v, fl) = x87::fld64(w);
                    self.x87_apply_flags(fl);
                    match self.x87_push(v) {
                        Ok(()) => Exec::Normal,
                        Err(e) => Exec::Fault(e),
                    }
                }
                (0xdd, 3) => {
                    let v = match self.x87_read_st(0) {
                        Ok(v) => v,
                        Err(e) => return Exec::Fault(e),
                    };
                    let (w, fl) = x87::fst64(v, self.x87_cw);
                    if let Err(e) = mem.write_u64(addr, w) {
                        return Exec::Fault(format!("x87 FSTP m64 写入失败: {e}"));
                    }
                    self.x87_apply_flags(fl);
                    self.x87_pop();
                    Exec::Normal
                }
                (0xdd, 7) => {
                    if let Err(e) = mem.write(addr, &self.x87_sw.to_le_bytes()) {
                        return Exec::Fault(format!("x87 FNSTSW 写入失败: {e}"));
                    }
                    Exec::Normal
                }
                (0xdb, 5) => {
                    let mut buf = [0u8; 16];
                    if let Err(e) = mem.read(addr, &mut buf[..10]) {
                        return Exec::Fault(format!("x87 FLD m80 读取失败: {e}"));
                    }
                    let v = u128::from_le_bytes(buf) & x87::MASK80;
                    self.x87_clear_c1();
                    match self.x87_push(v) {
                        Ok(()) => Exec::Normal,
                        Err(e) => Exec::Fault(e),
                    }
                }
                (0xdb, 7) => {
                    let v = match self.x87_read_st(0) {
                        Ok(v) => v,
                        Err(e) => return Exec::Fault(e),
                    };
                    let bytes = v.to_le_bytes();
                    if let Err(e) = mem.write(addr, &bytes[..10]) {
                        return Exec::Fault(format!("x87 FSTP m80 写入失败: {e}"));
                    }
                    self.x87_clear_c1();
                    self.x87_pop();
                    Exec::Normal
                }
                // ---- 0.60.0：比较与整数转换（内存形态）----
                (0xdb, 0) => self.x87_fild_mem(mem, addr, 32),
                (0xdf, 0) => self.x87_fild_mem(mem, addr, 16),
                (0xdf, 5) => self.x87_fild_mem(mem, addr, 64),
                (0xdb, 1) => self.x87_fist_mem(mem, addr, 32, self.x87_cw, true, true),
                (0xdb, 2) => self.x87_fist_mem(mem, addr, 32, self.x87_cw, false, false),
                (0xdb, 3) => self.x87_fist_mem(mem, addr, 32, self.x87_cw, false, true),
                (0xdf, 1) => self.x87_fist_mem(mem, addr, 16, self.x87_cw, true, true),
                (0xdf, 2) => self.x87_fist_mem(mem, addr, 16, self.x87_cw, false, false),
                (0xdf, 3) => self.x87_fist_mem(mem, addr, 16, self.x87_cw, false, true),
                (0xdf, 7) => self.x87_fist_mem(mem, addr, 64, self.x87_cw, false, true),
                (0xdd, 1) => self.x87_fist_mem(mem, addr, 64, self.x87_cw, true, true),
                _ => self.x87_unsupported(op, b, start),
            }
        } else {
            match (op, reg) {
                (0xd9, 0) => {
                    let v = match self.x87_read_st(rm) {
                        Ok(v) => v,
                        Err(e) => return Exec::Fault(e),
                    };
                    self.x87_clear_c1();
                    match self.x87_push(v) {
                        Ok(()) => Exec::Normal,
                        Err(e) => Exec::Fault(e),
                    }
                }
                (0xd9, 1) => {
                    if let Err(e) = self.x87_read_st(0).and_then(|_| self.x87_read_st(rm)) {
                        return Exec::Fault(e);
                    }
                    let p0 = self.x87_top;
                    let pi = (self.x87_top + rm) & 7;
                    if p0 != pi {
                        self.x87_st.swap(p0 as usize, pi as usize);
                        let s0 = (p0 as u32) * 2;
                        let si = (pi as u32) * 2;
                        let t0 = (self.x87_tag >> s0) & 3;
                        let ti = (self.x87_tag >> si) & 3;
                        self.x87_tag = (self.x87_tag & !(3u16 << s0)) | (ti << s0);
                        self.x87_tag = (self.x87_tag & !(3u16 << si)) | (t0 << si);
                    }
                    self.x87_clear_c1();
                    Exec::Normal
                }
                (0xdd, 3) => {
                    let v = match self.x87_read_st(0) {
                        Ok(v) => v,
                        Err(e) => return Exec::Fault(e),
                    };
                    if rm != 0 {
                        if let Err(e) = self.x87_read_st(rm) {
                            return Exec::Fault(e);
                        }
                        self.x87_set_st(rm, v);
                    }
                    self.x87_clear_c1();
                    self.x87_pop();
                    Exec::Normal
                }
                (0xd8, r) if kind_d8(r).is_some() => {
                    let kind = match kind_d8(r) {
                        Some(k) => k,
                        None => unreachable!(),
                    };
                    let s0 = match self.x87_read_st(0) {
                        Ok(v) => v,
                        Err(e) => return Exec::Fault(e),
                    };
                    let si = match self.x87_read_st(rm) {
                        Ok(v) => v,
                        Err(e) => return Exec::Fault(e),
                    };
                    let (res, fl) = x87::arith(kind, s0, si, self.x87_cw);
                    self.x87_apply_flags(fl);
                    self.x87_set_st(0, res);
                    Exec::Normal
                }
                (0xdc, r) if kind_dcde(r).is_some() => {
                    let kind = match kind_dcde(r) {
                        Some(k) => k,
                        None => unreachable!(),
                    };
                    let s0 = match self.x87_read_st(0) {
                        Ok(v) => v,
                        Err(e) => return Exec::Fault(e),
                    };
                    let si = match self.x87_read_st(rm) {
                        Ok(v) => v,
                        Err(e) => return Exec::Fault(e),
                    };
                    let (res, fl) = x87::arith(kind, si, s0, self.x87_cw);
                    self.x87_apply_flags(fl);
                    self.x87_set_st(rm, res);
                    Exec::Normal
                }
                (0xde, r) if kind_dcde(r).is_some() => {
                    let kind = match kind_dcde(r) {
                        Some(k) => k,
                        None => unreachable!(),
                    };
                    let s0 = match self.x87_read_st(0) {
                        Ok(v) => v,
                        Err(e) => return Exec::Fault(e),
                    };
                    let si = match self.x87_read_st(rm) {
                        Ok(v) => v,
                        Err(e) => return Exec::Fault(e),
                    };
                    let (res, fl) = x87::arith(kind, si, s0, self.x87_cw);
                    self.x87_apply_flags(fl);
                    self.x87_set_st(rm, res);
                    self.x87_pop();
                    Exec::Normal
                }
                (0xdb, 4) if b == 0xe3 => {
                    // FINIT / FNINIT（DB E3）：控制字 0x037F、状态字清 0、栈空。
                    self.x87_cw = x87::DEFAULT_CW;
                    self.x87_sw = 0;
                    self.x87_top = 0;
                    self.x87_st = [0; 8];
                    self.x87_tag = 0xFFFF;
                    Exec::Normal
                }
                (0xdf, 4) if b == 0xe0 => {
                    // FNSTSW AX
                    self.regs[RAX] = (self.regs[RAX] & !0xFFFF) | self.x87_sw as u64;
                    Exec::Normal
                }
                // ---- 0.60.0：比较 / 条件码 / FCMOVcc（寄存器形态）----
                (0xd8, 2) | (0xd8, 3) => self.x87_fcom_reg(rm, x87::CmpKind::Fcom, reg == 3),
                (0xdc, 2) | (0xdc, 3) => self.x87_fcom_reg(rm, x87::CmpKind::Fcom, reg == 3),
                (0xdd, 4) => self.x87_fcom_reg(rm, x87::CmpKind::Fucom, false),
                (0xdd, 5) => self.x87_fcom_reg(rm, x87::CmpKind::Fucom, true),
                (0xde, 3) if b == 0xd9 => self.x87_fcompp(x87::CmpKind::Fcom),
                (0xda, 5) if b == 0xe9 => self.x87_fcompp(x87::CmpKind::Fucom),
                (0xd9, 4) if b == 0xe4 => {
                    // FTST：ST0 与 +0.0 的 FCOM 语义比较。
                    let s0 = match self.x87_read_st(0) {
                        Ok(v) => v,
                        Err(e) => return Exec::Fault(e),
                    };
                    let fl = x87::ftst(s0);
                    self.x87_apply_flags(fl);
                    Exec::Normal
                }
                (0xd9, 4) if b == 0xe5 => {
                    // FXAM：空栈合法（0101，不触发 stack fault）。
                    let phys = (self.x87_top & 7) as usize;
                    let empty = (self.x87_tag >> (phys * 2)) & 3 == 3;
                    let fl = if empty {
                        x87::FXAM_EMPTY
                    } else {
                        x87::fxam(self.x87_st[phys])
                    };
                    self.x87_apply_flags(fl);
                    Exec::Normal
                }
                (0xdb, 6) | (0xdb, 5) | (0xdf, 6) | (0xdf, 5) => {
                    // FCOMI/FUCOMI/FCOMIP/FUCOMIP：reg 6 = FCOMI 类（任意 NaN 置 IE），
                    // reg 5 = FUCOMI 类（仅 SNaN）；op=DF 为带弹栈的 I 版本。
                    let quiet = reg == 6;
                    let pop = op == 0xdf;
                    let s0 = match self.x87_read_st(0) {
                        Ok(v) => v,
                        Err(e) => return Exec::Fault(e),
                    };
                    let si = match self.x87_read_st(rm) {
                        Ok(v) => v,
                        Err(e) => return Exec::Fault(e),
                    };
                    let (ef, swf) = x87::comi(s0, si, quiet);
                    self.flags = (self.flags & !(CF | PF | AF | ZF | SF | OF)) | (ef as u64);
                    self.x87_sw |= swf;
                    if pop {
                        self.x87_pop();
                    }
                    Exec::Normal
                }
                (0xda, r) if r <= 3 => {
                    // FCMOVB / FCMOVE / FCMOVBE / FCMOVU
                    let cond = match r {
                        0 => self.flag(CF),
                        1 => self.flag(ZF),
                        2 => self.flag(CF) || self.flag(ZF),
                        _ => self.flag(PF),
                    };
                    self.x87_fcmov(rm, cond)
                }
                (0xdb, r) if r <= 3 => {
                    // FCMOVNB / FCMOVNE / FCMOVNBE / FCMOVNU
                    let cond = match r {
                        0 => !self.flag(CF),
                        1 => !self.flag(ZF),
                        2 => !self.flag(CF) && !self.flag(ZF),
                        _ => !self.flag(PF),
                    };
                    self.x87_fcmov(rm, cond)
                }
                _ => self.x87_unsupported(op, b, start),
            }
        }
    }

    // 0.27.0 / WP3.7：新增 rep 前缀后达到 8 参数；0.59.0 新增 x87 子集辅助后仍保持
    // 显式参数（打包成上下文会多一层间接、反而模糊语义），此处保留并豁免 lint。
    #[allow(clippy::too_many_arguments)]
    fn exec_opcode(
        &mut self,
        op: u8,
        c: &mut Code<'_>,
        rex: u8,
        width: u8,
        opsize16: bool,
        rep: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let rip_next = |c: &Code<'_>| start.wrapping_add(c.p as u64);

        // ---- 算术组 0x00..0x3F（含 8 位与立即数形式）；0x0F 是双字节转义前缀 ----
        if op < 0x40 && op != 0x0f {
            let alu = (op >> 3) & 7;
            let form = op & 7;
            let w = if form == 0 || form == 2 || form == 4 {
                8
            } else {
                width
            };
            match form {
                0..=3 => {
                    let (reg, rm) = match self.modrm(c, rex) {
                        Some(v) => v,
                        None => return Exec::Fault("ModRM 截断".into()),
                    };
                    let (a, b, dst) = if form == 0 || form == 1 {
                        let rv = self.get_reg(reg, w);
                        let mv = match self.read_op(mem, &rm, rip_next(c), w) {
                            Ok(v) => v,
                            Err(e) => return Exec::Fault(e.to_string()),
                        };
                        (mv, rv, rm)
                    } else {
                        let rv = self.get_reg(reg, w);
                        let mv = match self.read_op(mem, &rm, rip_next(c), w) {
                            Ok(v) => v,
                            Err(e) => return Exec::Fault(e.to_string()),
                        };
                        (rv, mv, Operand::Reg(reg))
                    };
                    let out = alu_apply(alu, a, b, w, &mut self.flags);
                    if alu != 7 {
                        // CMP 不写回
                        if let Err(e) = self.write_op(mem, &dst, rip_next(c), w, out) {
                            return Exec::Fault(e.to_string());
                        }
                    }
                    return Exec::Normal;
                }
                4 => {
                    let imm = match c.u8() {
                        Some(v) => v as u64,
                        None => return Exec::Fault("imm8 截断".into()),
                    };
                    let a = self.get_reg(RAX, 8);
                    let out = alu_apply(alu, a, imm, 8, &mut self.flags);
                    if alu != 7 {
                        self.set_reg(RAX, 8, out);
                    }
                    return Exec::Normal;
                }
                5 => {
                    let imm = if width == 16 {
                        c.u16().unwrap_or(0) as u64
                    } else {
                        match c.u32() {
                            Some(v) => v as u64,
                            None => return Exec::Fault("imm32 截断".into()),
                        }
                    };
                    let a = self.get_reg(RAX, width);
                    let out = alu_apply(alu, a, imm, width, &mut self.flags);
                    if alu != 7 {
                        self.set_reg(RAX, width, out);
                    }
                    return Exec::Normal;
                }
                _ => return Exec::Fault(format!("未实现算术形式 0x{op:02x}")),
            }
        }

        match op {
            // ---- 0.27.0 / WP3.7：LEAVE = MOV RSP,RBP; POP RBP ----
            // 真实函数尾声 `leave; ret` 的必要条件。0.26.0 只补了 ret 哨兵，
            // leave 仍是 fault，所以「以 ret 结尾」只在裸 ret 的合成样本上成立。
            0xc9 => {
                self.regs[RSP] = self.regs[RBP];
                match self.pop(mem) {
                    Ok(v) => {
                        self.regs[RBP] = v;
                        Exec::Normal
                    }
                    Err(e) => Exec::Fault(format!("leave 弹栈失败: {e}")),
                }
            }

            // ---- 0.27.0 / WP3.7：LOOP / LOOPE / LOOPNE（RCX-- 后按条件跳 rel8）----
            // 0xe0=LOOPNE(ZF=0)、0xe1=LOOPE(ZF=1)、0xe2=LOOP(无条件)。
            // 64 位模式下计数寄存器是 RCX，按 width 截断保证 32/16 位语义一致。
            0xe0..=0xe2 => {
                let rel = match c.i8() {
                    Some(v) => v as i64,
                    None => return Exec::Fault("loop rel8 截断".into()),
                };
                let mask = if width == 64 {
                    u64::MAX
                } else {
                    (1u64 << width) - 1
                };
                let next = self.regs[RCX].wrapping_sub(1) & mask;
                self.regs[RCX] = next;
                let take = next != 0
                    && match op {
                        0xe0 => !self.flag(ZF), // LOOPNE
                        0xe1 => self.flag(ZF),  // LOOPE
                        _ => true,
                    };
                if take {
                    Exec::Jump(rip_next(c).wrapping_add(rel as u64))
                } else {
                    Exec::Normal
                }
            }

            // ---- 0.30.0 / WP3.7：LAHF / SAHF ----
            // AF/PF 没有对应的 SETcc；LAHF 把 SF:ZF:0:AF:0:PF:1:CF 装进 AH，
            // 使这些标志能作为普通寄存器纳入 PFBT 真后端差分。
            // bit1 恒 1、bit3/bit5 恒 0 与真 CPU 一致（不是宿主噪声）。
            0x9f => {
                let mut ah = 0x02u64;
                if self.flag(CF) {
                    ah |= 0x01;
                }
                if self.flag(PF) {
                    ah |= 0x04;
                }
                if self.flag(AF) {
                    ah |= 0x10;
                }
                if self.flag(ZF) {
                    ah |= 0x40;
                }
                if self.flag(SF) {
                    ah |= 0x80;
                }
                let rax = self.regs[RAX];
                self.regs[RAX] = (rax & !0xff00) | (ah << 8);
                Exec::Normal
            }
            0x9e => {
                let ah = (self.regs[RAX] >> 8) & 0xff;
                self.flags &= !(CF | PF | AF | ZF | SF);
                if ah & 0x01 != 0 {
                    self.flags |= CF;
                }
                if ah & 0x04 != 0 {
                    self.flags |= PF;
                }
                if ah & 0x10 != 0 {
                    self.flags |= AF;
                }
                if ah & 0x40 != 0 {
                    self.flags |= ZF;
                }
                if ah & 0x80 != 0 {
                    self.flags |= SF;
                }
                Exec::Normal
            }

            // ---- 0.27.0 / WP3.7，0.29.0 扩 PF/AF：PUSHF / POPF ----
            // 只保存/恢复**已建模**的 FLAGS 位（CF/PF/AF/ZF/SF/OF/DF）；
            // 未建模位写入即丢弃并在 notes 层由「flags 子集」声明覆盖。
            0x9c => match self.push(mem, self.flags & MODELED_FLAGS) {
                Ok(()) => Exec::Normal,
                Err(e) => Exec::Fault(format!("pushf 压栈失败: {e}")),
            },
            0x9d => match self.pop(mem) {
                Ok(v) => {
                    self.flags = v & MODELED_FLAGS;
                    Exec::Normal
                }
                Err(e) => Exec::Fault(format!("popf 弹栈失败: {e}")),
            },

            // ---- 0.27.0 / WP3.7：串操作 MOVS / CMPS / STOS / LODS / SCAS ----
            0xa4 | 0xa5 | 0xa6 | 0xa7 | 0xaa | 0xab | 0xac | 0xad | 0xae | 0xaf => {
                self.exec_string(op, c, width, rep, mem, start)
            }

            // ---- PUSH / POP ----
            0x50..=0x57 => match self.push(mem, self.regs[(op - 0x50) as usize]) {
                Ok(()) => Exec::Normal,
                Err(e) => Exec::Fault(e.to_string()),
            },
            0x58..=0x5f => match self.pop(mem) {
                Ok(v) => {
                    self.regs[(op - 0x58) as usize] = v;
                    Exec::Normal
                }
                Err(e) => Exec::Fault(e.to_string()),
            },
            0x68 => {
                let v = match c.u32() {
                    Some(v) => v as i32 as i64 as u64,
                    None => return Exec::Fault("push imm32 截断".into()),
                };
                match self.push(mem, v) {
                    Ok(()) => Exec::Normal,
                    Err(e) => Exec::Fault(e.to_string()),
                }
            }
            0x6a => {
                let v = match c.u8() {
                    Some(v) => v as i8 as i64 as u64,
                    None => return Exec::Fault("push imm8 截断".into()),
                };
                match self.push(mem, v) {
                    Ok(()) => Exec::Normal,
                    Err(e) => Exec::Fault(e.to_string()),
                }
            }

            // ---- 0.27.0 / WP3.7：IMUL reg, r/m, imm ----
            // 0x69=imm32（符号扩展）、0x6b=imm8（符号扩展）。
            // 乘积按 width 截断；flags 只在 OF/CF 上反映溢出（整数乘法语义）。
            0x69 | 0x6b => {
                let (reg, rm) = match self.modrm(c, rex) {
                    Some(v) => v,
                    None => return Exec::Fault("IMUL imm ModRM 截断".into()),
                };
                let imm = if op == 0x69 {
                    match c.u32() {
                        Some(v) => v as i32 as i64 as u64,
                        None => return Exec::Fault("IMUL imm32 截断".into()),
                    }
                } else {
                    c.u8().unwrap_or(0) as i8 as i64 as u64
                };
                let a = match self.read_op(mem, &rm, rip_next(c), width) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e.to_string()),
                };
                let mask = if width == 64 {
                    u64::MAX
                } else {
                    (1u64 << width) - 1
                };
                let full = (a as i128) * (imm as i128);
                let r = full as u64 & mask;
                // OF/CF：宽乘积的低 width 位无法表示完整结果时置位。
                self.flags &= !(CF | OF);
                if full != (r as i128) {
                    self.flags |= CF | OF;
                }
                self.set_reg(reg, width, r);
                Exec::Normal
            }

            // ---- 0x80 / 0x81 / 0x83 group1 imm ----
            0x80 | 0x81 | 0x83 => {
                let (reg, rm) = match self.modrm(c, rex) {
                    Some(v) => v,
                    None => return Exec::Fault("group1 ModRM 截断".into()),
                };
                let w = if op == 0x80 { 8 } else { width };
                let imm: u64 = match op {
                    0x80 => c.u8().unwrap_or(0) as u64,
                    0x81 => {
                        if width == 16 {
                            c.u16().unwrap_or(0) as u64
                        } else {
                            match c.u32() {
                                Some(v) => v as i32 as i64 as u64,
                                None => return Exec::Fault("group1 imm32 截断".into()),
                            }
                        }
                    }
                    _ => c.u8().unwrap_or(0) as i8 as i64 as u64,
                };
                let a = match self.read_op(mem, &rm, rip_next(c), w) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e.to_string()),
                };
                let out = alu_apply(reg, a, imm, w, &mut self.flags);
                if reg != 7 {
                    if let Err(e) = self.write_op(mem, &rm, rip_next(c), w, out) {
                        return Exec::Fault(e.to_string());
                    }
                }
                Exec::Normal
            }

            // ---- TEST ----
            0x84 | 0x85 => {
                let w = if op == 0x84 { 8 } else { width };
                let (reg, rm) = match self.modrm(c, rex) {
                    Some(v) => v,
                    None => return Exec::Fault("TEST ModRM 截断".into()),
                };
                let a = match self.read_op(mem, &rm, rip_next(c), w) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e.to_string()),
                };
                let b = self.get_reg(reg, w);
                let r = a & b;
                self.set_zs(r, w);
                self.flags &= !(CF | OF);
                Exec::Normal
            }
            0xa8 => {
                let imm = c.u8().unwrap_or(0) as u64;
                let r = self.get_reg(RAX, 8) & imm;
                self.set_zs(r, 8);
                Exec::Normal
            }
            0xa9 => {
                let imm = c.u32().unwrap_or(0) as u64;
                let r = self.get_reg(RAX, width) & imm;
                self.set_zs(r, width);
                Exec::Normal
            }

            // ---- 0.27.0 / WP3.7：XCHG r/m, r ----
            0x86 | 0x87 => {
                let w = if op == 0x86 { 8 } else { width };
                let (reg, rm) = match self.modrm(c, rex) {
                    Some(v) => v,
                    None => return Exec::Fault("XCHG ModRM 截断".into()),
                };
                let a = match self.read_op(mem, &rm, rip_next(c), w) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e.to_string()),
                };
                let b = self.get_reg(reg, w);
                if let Err(e) = self.write_op(mem, &rm, rip_next(c), w, b) {
                    return Exec::Fault(e.to_string());
                }
                self.set_reg(reg, w, a);
                Exec::Normal
            }

            // ---- 0.27.0 / WP3.7：MOVSXD r64, r/m32（符号扩展 32→64）----
            0x63 => {
                let (reg, rm) = match self.modrm(c, rex) {
                    Some(v) => v,
                    None => return Exec::Fault("MOVSXD ModRM 截断".into()),
                };
                let v = match self.read_op(mem, &rm, rip_next(c), 32) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e.to_string()),
                };
                let extended = if v & 0x8000_0000 != 0 {
                    v | 0xffff_ffff_0000_0000
                } else {
                    v
                };
                self.set_reg(reg, width.max(32), extended);
                Exec::Normal
            }

            // ---- MOV / LEA ----
            0x88 | 0x89 | 0x8a | 0x8b | 0x8d => {
                let w = if op == 0x88 || op == 0x8a { 8 } else { width };
                let (reg, rm) = match self.modrm(c, rex) {
                    Some(v) => v,
                    None => return Exec::Fault("MOV ModRM 截断".into()),
                };
                if op == 0x8d {
                    let addr = match self.op_addr(&rm, rip_next(c)) {
                        Some(a) => a,
                        None => return Exec::Fault("LEA 源非内存".into()),
                    };
                    self.set_reg(reg, width, addr);
                    return Exec::Normal;
                }
                let (src, dst) = match op {
                    0x88 | 0x89 => (Operand::Reg(reg), rm),
                    _ => (rm, Operand::Reg(reg)),
                };
                let v = match self.read_op(mem, &src, rip_next(c), w) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e.to_string()),
                };
                match self.write_op(mem, &dst, rip_next(c), w, v) {
                    Ok(()) => Exec::Normal,
                    Err(e) => Exec::Fault(e.to_string()),
                }
            }

            // ---- MOV reg, imm ----
            0xb0..=0xb7 => {
                let v = match c.u8() {
                    Some(v) => v as u64,
                    None => return Exec::Fault("mov r8 imm8 截断".into()),
                };
                // REG-010：set_reg 对编码 4..=7（AH/CH/DH/BH）写 bits 8..15。
                self.set_reg((op - 0xb0) as usize, 8, v);
                Exec::Normal
            }
            0xb8..=0xbf => {
                let idx = (op - 0xb8) as usize | if rex & 1 != 0 { 8 } else { 0 };
                let v = if rex & 8 != 0 {
                    match c.u64() {
                        Some(v) => v,
                        None => return Exec::Fault("mov r64 imm64 截断".into()),
                    }
                } else if width == 16 {
                    c.u16().unwrap_or(0) as u64
                } else {
                    c.u32().unwrap_or(0) as u64
                };
                self.set_reg(idx, width, v);
                Exec::Normal
            }

            // ---- MOV r/m, imm ----
            0xc6 | 0xc7 => {
                let w = if op == 0xc6 { 8 } else { width };
                let (_reg, rm) = match self.modrm(c, rex) {
                    Some(v) => v,
                    None => return Exec::Fault("MOV imm ModRM 截断".into()),
                };
                let v = if w == 8 {
                    c.u8().unwrap_or(0) as u64
                } else if width == 16 {
                    c.u16().unwrap_or(0) as u64
                } else {
                    c.u32().unwrap_or(0) as i32 as i64 as u64
                };
                match self.write_op(mem, &rm, rip_next(c), w, v) {
                    Ok(()) => Exec::Normal,
                    Err(e) => Exec::Fault(e.to_string()),
                }
            }

            // ---- 移位 group2 ----
            0xc1 | 0xd1 | 0xd3 => {
                let (reg, rm) = match self.modrm(c, rex) {
                    Some(v) => v,
                    None => return Exec::Fault("移位 ModRM 截断".into()),
                };
                let count = match op {
                    0xc1 => c.u8().unwrap_or(0) as u64,
                    0xd1 => 1,
                    _ => self.get_reg(RCX, 8),
                } & 0x3f;
                let a = match self.read_op(mem, &rm, rip_next(c), width) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e.to_string()),
                };
                let mask = if width == 64 {
                    u64::MAX
                } else {
                    (1u64 << width) - 1
                };
                let r = match reg {
                    4 => a.wrapping_shl(count as u32) & mask, // SHL
                    5 => (a & mask) >> count,                 // SHR
                    6 => ((a as i64) >> count) as u64 & mask, // SAR
                    7 => a.rotate_right(count as u32) & mask, // ROR
                    _ => return Exec::Fault(format!("未实现移位 /{reg}")),
                };
                self.set_zs(r, width);
                match self.write_op(mem, &rm, rip_next(c), width, r) {
                    Ok(()) => Exec::Normal,
                    Err(e) => Exec::Fault(e.to_string()),
                }
            }

            // ---- 0.27.0 / WP3.7：group3（0xf6 8 位 / 0xf7 width 位）----
            // /0=TEST imm、/2=NOT、/3=NEG、/4=MUL、/5=IMUL、/6=DIV、/7=IDIV。
            // 除零 / 溢出必须 fail-closed（Step::Fault），绝不 panic、也不静默写 0。
            0xf6 | 0xf7 => {
                let w = if op == 0xf6 { 8 } else { width };
                let (reg, rm) = match self.modrm(c, rex) {
                    Some(v) => v,
                    None => return Exec::Fault("group3 ModRM 截断".into()),
                };
                let a = match self.read_op(mem, &rm, rip_next(c), w) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e.to_string()),
                };
                let mask = if w == 64 { u64::MAX } else { (1u64 << w) - 1 };
                match reg {
                    0 => {
                        // TEST r/m, imm：立即数宽度与操作数一致。
                        let imm = if op == 0xf6 {
                            c.u8().unwrap_or(0) as u64
                        } else if width == 16 {
                            c.u16().unwrap_or(0) as u64
                        } else {
                            c.u32().unwrap_or(0) as u64
                        };
                        self.set_zs(a & imm, w);
                        self.flags &= !(CF | OF); // AND 类指令清 CF/OF
                        Exec::Normal
                    }
                    2 => match self.write_op(mem, &rm, rip_next(c), w, !a & mask) {
                        Ok(()) => Exec::Normal,
                        Err(e) => Exec::Fault(e.to_string()),
                    },
                    3 => {
                        let r = 0u64.wrapping_sub(a) & mask;
                        self.set_zs(r, w);
                        self.flags |= CF; // NEG：非零操作数置 CF
                        match self.write_op(mem, &rm, rip_next(c), w, r) {
                            Ok(()) => Exec::Normal,
                            Err(e) => Exec::Fault(e.to_string()),
                        }
                    }
                    4 | 5 => {
                        // MUL / IMUL：单操作数隐含 RAX，结果写入 RDX:RAX（8 位写 AX）。
                        let acc = self.get_reg(RAX, w);
                        let (hi, lo, overflow) = if reg == 4 {
                            let full = (acc as u128) * (a as u128);
                            ((full >> w) as u64, full as u64 & mask, (full >> w) != 0)
                        } else {
                            let sign = |v: u64, bits: u8| {
                                let sh = 64 - bits;
                                (v << sh) as i64 >> sh
                            };
                            let full = (sign(acc, w) as i128) * (sign(a, w) as i128);
                            let lo = full as u64 & mask;
                            let hi = (full >> w) as u64 & mask;
                            let fits = full == (sign(lo, w) as i128);
                            (hi, lo, !fits)
                        };
                        self.flags &= !(CF | OF);
                        if overflow {
                            self.flags |= CF | OF;
                        }
                        if w == 8 {
                            // 8 位结果写入 AX：AL=lo、AH=hi。
                            self.set_reg(RAX, 16, lo | (hi << 8));
                        } else {
                            self.set_reg(RAX, w, lo);
                            self.set_reg(RDX, w, hi);
                        }
                        Exec::Normal
                    }
                    6 | 7 => {
                        // DIV / IDIV：被除数 RDX:RAX（8 位为 AX），商→RAX、余数→RDX。
                        if a == 0 {
                            return Exec::Fault("整数除法除零".into());
                        }
                        let dividend = if w == 8 {
                            self.get_reg(RAX, 16)
                        } else {
                            let hi = self.get_reg(RDX, w);
                            (hi << w) | self.get_reg(RAX, w)
                        };
                        let (q, r, overflow) = if reg == 6 {
                            let q = dividend / a;
                            (q, dividend % a, q > mask)
                        } else {
                            let sign = |v: u64, bits: u8| {
                                let sh = 64 - bits;
                                (v << sh) as i64 >> sh
                            };
                            let d = sign(dividend, w * 2) as i128;
                            let divisor = sign(a, w) as i128;
                            let q = d / divisor; // Rust 整数除法向零取整，与 IDIV 一致
                            let rem = d % divisor;
                            let sh = 128 - w as u32;
                            let min = ((1i128 << (w - 1)) as u128) << 1; // 占位，下面用移位重算
                            let _ = min;
                            let signed_min = -((1i128) << (w - 1));
                            let signed_max = ((1i128) << (w - 1)) - 1;
                            let fits = q >= signed_min && q <= signed_max;
                            let _ = sh;
                            (q as u64, rem as u64, !fits)
                        };
                        if overflow {
                            return Exec::Fault("整数除法商溢出".into());
                        }
                        if w == 8 {
                            self.set_reg(RAX, 16, (q & 0xff) | ((r & 0xff) << 8));
                        } else {
                            self.set_reg(RAX, w, q & mask);
                            self.set_reg(RDX, w, r & mask);
                        }
                        Exec::Normal
                    }
                    _ => Exec::Fault(format!("未实现 group3 /{reg}")),
                }
            }
            0xff => {
                let (reg, rm) = match self.modrm(c, rex) {
                    Some(v) => v,
                    None => return Exec::Fault("group5 ModRM 截断".into()),
                };
                let val = match self.read_op(mem, &rm, rip_next(c), width) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e.to_string()),
                };
                match reg {
                    0 => {
                        // INC
                        let r = val.wrapping_add(1);
                        self.set_zs(r, width);
                        match self.write_op(mem, &rm, rip_next(c), width, r) {
                            Ok(()) => Exec::Normal,
                            Err(e) => Exec::Fault(e.to_string()),
                        }
                    }
                    1 => {
                        let r = val.wrapping_sub(1);
                        self.set_zs(r, width);
                        match self.write_op(mem, &rm, rip_next(c), width, r) {
                            Ok(()) => Exec::Normal,
                            Err(e) => Exec::Fault(e.to_string()),
                        }
                    }
                    2 => Exec::Call(val),
                    4 => Exec::Jump(val),
                    6 => match self.push(mem, val) {
                        Ok(()) => Exec::Normal,
                        Err(e) => Exec::Fault(e.to_string()),
                    },
                    _ => Exec::Fault(format!("未实现 group5 /{reg}")),
                }
            }

            // ---- 控制流 ----
            0xe8 => {
                let rel = match c.i32() {
                    Some(v) => v as i64,
                    None => return Exec::Fault("call rel32 截断".into()),
                };
                Exec::Call(rip_next(c).wrapping_add(rel as u64))
            }
            0xe9 => {
                let rel = match c.i32() {
                    Some(v) => v as i64,
                    None => return Exec::Fault("jmp rel32 截断".into()),
                };
                Exec::Jump(rip_next(c).wrapping_add(rel as u64))
            }
            0xeb => {
                let rel = match c.i8() {
                    Some(v) => v as i64,
                    None => return Exec::Fault("jmp rel8 截断".into()),
                };
                Exec::Jump(rip_next(c).wrapping_add(rel as u64))
            }
            0x70..=0x7f => {
                let rel = match c.i8() {
                    Some(v) => v as i64,
                    None => return Exec::Fault("jcc rel8 截断".into()),
                };
                if self.condition(op & 0xf) {
                    Exec::Jump(rip_next(c).wrapping_add(rel as u64))
                } else {
                    Exec::Normal
                }
            }
            // ---- 0.31.0 / WP3.7：ENTER imm16, imm8（函数序言，64 位栈帧）----
            // Intel 伪代码（OperandSize=64，PushSize=8）：
            //   push RBP; frameTemp = RSP;
            //   if nesting > 0: for i=1..nesting-1 { RBP -= 8; push([RBP]) }; push(frameTemp)
            //   RBP = frameTemp; RSP -= frameSize
            // nesting=0 与 `push rbp; mov rbp,rsp; sub rsp,imm16` 等价（不压 frameTemp）。
            0xc8 => {
                let frame_size = c.u16().unwrap_or(0) as u64;
                let nesting = (c.u8().unwrap_or(0) & 0x1f) as usize;
                if let Err(e) = self.push(mem, self.regs[RBP]) {
                    return Exec::Fault(format!("enter 压栈 RBP 失败: {e}"));
                }
                let frame_temp = self.regs[RSP];
                if nesting > 0 {
                    for _ in 1..nesting {
                        let parent = self.regs[RBP].wrapping_sub(8);
                        let v = match mem.read_u64(parent) {
                            Ok(v) => v,
                            Err(e) => return Exec::Fault(format!("enter 读取外层帧失败: {e}")),
                        };
                        self.regs[RBP] = parent;
                        if let Err(e) = self.push(mem, v) {
                            return Exec::Fault(format!("enter 压栈外层帧失败: {e}"));
                        }
                    }
                    if let Err(e) = self.push(mem, frame_temp) {
                        return Exec::Fault(format!("enter 压栈 frameTemp 失败: {e}"));
                    }
                }
                self.regs[RBP] = frame_temp;
                self.regs[RSP] = self.regs[RSP].wrapping_sub(frame_size);
                Exec::Normal
            }
            0xc3 => Exec::Ret(0),
            0xc2 => {
                let imm = c.u16().unwrap_or(0) as u64;
                Exec::Ret(imm)
            }
            0x90 => Exec::Normal,
            0xf4 => Exec::Halt,
            0xcc => {
                // PANOPT ABI 桩：CC <u32 api_id>，CPU 完成 ret 语义。
                let id = c.u32().unwrap_or(0);
                match self.pop(mem) {
                    Ok(ret) => Exec::Api(id, ret),
                    Err(e) => Exec::Fault(format!("ABI 桩 ret 失败: {e}")),
                }
            }

            // ---- 0F 扩展 ----
            0x0f => self.exec_0f(c, rex, width, opsize16, rep, mem, start),

            // ---- 0.59.0 / WP3.7：x87 FPU 最小子集（D8..DF）----
            0xd8..=0xdf => self.exec_x87(op, c, rex, mem, start),

            // ---- 0.57.0 / WP3.7：VEX 前缀（FMA3，128 位 XMM 形态）----
            //
            // 0xC5：2 字节 VEX（仅 0F map, W=0）；布局 `C5 [R vvvv L pp]`
            // 0xC4：3 字节 VEX；布局 `C4 [R X B mmmmm] [W vvvv L pp]`
            // 本子集只接受：0F38 map（mmmmm=2，C4 时）、pp=66（pp=1）、L=0（128 位）、
            // opcode 0x98..0x9F（FMA3 的六个变体 + 两个 FMADDSUB/FMSUBADD），且 W 位
            // 决定标量双精度。其余一律 Fault（不进 unsupported 报表，属「遇到但不支持」）。
            0xc5 | 0xc4 => {
                if rex != 0 || opsize16 || rep != 0 {
                    return Exec::Fault("VEX 前不得有 REX/66/F2/F3（#UD）".into());
                }
                self.exec_vex(op, c, mem, start)
            }

            // ---- 0.72.0 / WP3.7：EVEX 前缀（AVX-512 128/256 位打包浮点算术）----
            0x62 => {
                if rex != 0 || opsize16 || rep != 0 {
                    return Exec::Fault("EVEX 前不得有 REX/66/F2/F3（#UD）".into());
                }
                self.exec_evex(c, mem, start)
            }

            _ => {
                self.unsupported_opcodes.insert(op as u16);
                Exec::Fault(format!("未实现 opcode 0x{op:02x} @{start:#x}"))
            }
        }
    }

    // 0.41.0 / WP3.7：0F 70 按前缀分派（F2=PSHUFLW / F3=PSHUFHW / 66=PSHUFD），
    // `rep` 首次下行到 exec_0f，参数达 7 个；与 exec_opcode 同理保留显式参数。
    #[allow(clippy::too_many_arguments)]
    fn exec_0f(
        &mut self,
        c: &mut Code<'_>,
        _rex: u8,
        width: u8,
        opsize16: bool,
        rep: u8,
        mem: &mut GuestMemory,
        start: u64,
    ) -> Exec {
        let op2 = match c.u8() {
            Some(v) => v,
            None => return Exec::Fault("0F 后缺 opcode".into()),
        };
        let rip_next = |c: &Code<'_>| start.wrapping_add(c.p as u64);
        match op2 {
            // ---- 0.32.0 / WP3.7：SSE2 最小可用子集（XMM 作为 128 位 u128）----
            // 本子集把 `mod=3` 的 ModRM 编号统一解释为 XMM 寄存器，
            // 与 GPR 解释器共享解码器但不共享状态数组。
            0x6f => {
                // MOVDQA xmm1, xmm2/m128（研究用子集不做对齐检查，按线性内存读）
                let (reg, rm) = match self.modrm(c, _rex) {
                    Some(v) => v,
                    None => return Exec::Fault("MOVDQA ModRM 截断".into()),
                };
                let v = match self.read_xmm(mem, &rm, rip_next(c)) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                match self.write_xmm(mem, &Operand::Reg(reg), rip_next(c), v) {
                    Ok(()) => Exec::Normal,
                    Err(e) => Exec::Fault(e),
                }
            }
            0xef => {
                // PXOR xmm1, xmm2/m128
                let (reg, rm) = match self.modrm(c, _rex) {
                    Some(v) => v,
                    None => return Exec::Fault("PXOR ModRM 截断".into()),
                };
                let rhs = match self.read_xmm(mem, &rm, rip_next(c)) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                self.xmm[reg as usize] ^= rhs;
                Exec::Normal
            }
            0xfe => {
                // PADDD xmm1, xmm2/m128（0F FE）：4 个 32 位 lane 各自 wrapping 加，互不进位。
                // 0.32.0 真后端差分纠正：初版误把 32 位 lane 加挂在 0xFD（那是 PADDW），
                // Unicorn 对照暴露 lane0 `ffffffff+1` 被算成 16 位，故改为规范 opcode 0xFE。
                let (reg, rm) = match self.modrm(c, _rex) {
                    Some(v) => v,
                    None => return Exec::Fault("PADDD ModRM 截断".into()),
                };
                let rhs = match self.read_xmm(mem, &rm, rip_next(c)) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                let lhs = self.xmm[reg as usize];
                let mut out = 0u128;
                for lane in 0..4 {
                    let shift = lane * 32;
                    let a = ((lhs >> shift) & 0xffff_ffff) as u32;
                    let b = ((rhs >> shift) & 0xffff_ffff) as u32;
                    out |= (a.wrapping_add(b) as u128) << shift;
                }
                self.xmm[reg as usize] = out;
                Exec::Normal
            }
            0xfd => {
                // PADDW xmm1, xmm2/m128（0F FD）：8 个 16 位 lane 各自 wrapping 加。
                let (reg, rm) = match self.modrm(c, _rex) {
                    Some(v) => v,
                    None => return Exec::Fault("PADDW ModRM 截断".into()),
                };
                let rhs = match self.read_xmm(mem, &rm, rip_next(c)) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e),
                };
                let lhs = self.xmm[reg as usize];
                let mut out = 0u128;
                for lane in 0..8 {
                    let shift = lane * 16;
                    let a = ((lhs >> shift) & 0xffff) as u16;
                    let b = ((rhs >> shift) & 0xffff) as u16;
                    out |= (a.wrapping_add(b) as u128) << shift;
                }
                self.xmm[reg as usize] = out;
                Exec::Normal
            }
            // ---- 0.43.0 / WP3.7：SSE2 跨 lane 归约与平均 ----
            0xf5 => {
                // PMADDWD：8 个 i16 两两相乘求和 → 4 个 32 位 lane（回绕，不饱和）。
                self.exec_xmm_reduce_op(c, _rex, mem, start, ("PMADDWD", 16, 32), |a, b| {
                    let p = ((a as u16 as i16) as i32).wrapping_mul((b as u16 as i16) as i32);
                    p as u32 as u128
                })
            }
            0xf6 => {
                // PSADBW：16 个 u8 字节绝对差，每 8 个累加成一个 64 位 lane。
                self.exec_xmm_reduce_op(c, _rex, mem, start, ("PSADBW", 8, 64), |a, b| {
                    a.abs_diff(b)
                })
            }
            0xe0 => {
                // PAVGB：(a+b+1)>>1，u128 中间值避免 8 位进位丢失。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PAVGB", 16, 8), |a, b| {
                    (a + b + 1) >> 1
                })
            }
            0xe3 => self.exec_xmm_lane_op(c, _rex, mem, start, ("PAVGW", 8, 16), |a, b| {
                (a + b + 1) >> 1
            }),
            // ---- 0.42.0 / WP3.7：SSE2 字节/字补齐 ----
            // 8 个 opcode 经 Unicorn 2.1.4 探针（2 组数据 × 8 指令 = 16/16 OK）
            // 与独立 Python 计算器逐位印证；PCMPGT* 有符号，PMULHUW 无符号高 16 位。
            0xfc => self.exec_xmm_lane_op(c, _rex, mem, start, ("PADDB", 16, 8), |a, b| a + b),
            0xf8 => self.exec_xmm_lane_op(c, _rex, mem, start, ("PSUBB", 16, 8), |a, b| {
                a.wrapping_sub(b)
            }),
            0x74 => self.exec_xmm_lane_op(c, _rex, mem, start, ("PCMPEQB", 16, 8), |a, b| {
                if a == b {
                    0xff
                } else {
                    0
                }
            }),
            0x75 => self.exec_xmm_lane_op(c, _rex, mem, start, ("PCMPEQW", 8, 16), |a, b| {
                if a == b {
                    0xffff
                } else {
                    0
                }
            }),
            0x64 => self.exec_xmm_lane_op(c, _rex, mem, start, ("PCMPGTB", 16, 8), |a, b| {
                if (a as u8 as i8) > (b as u8 as i8) {
                    0xff
                } else {
                    0
                }
            }),
            0x65 => self.exec_xmm_lane_op(c, _rex, mem, start, ("PCMPGTW", 8, 16), |a, b| {
                if (a as u16 as i16) > (b as u16 as i16) {
                    0xffff
                } else {
                    0
                }
            }),
            0x66 => self.exec_xmm_lane_op(c, _rex, mem, start, ("PCMPGTD", 4, 32), |a, b| {
                if (a as u32 as i32) > (b as u32 as i32) {
                    0xffff_ffff
                } else {
                    0
                }
            }),
            0xe4 => {
                // PMULHUW：8×16 位**无符号**相乘取高 16 位（与 PMULHW 的有符号相对）。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PMULHUW", 8, 16), |a, b| {
                    (a * b) >> 16
                })
            }
            // ---- 0.33.0 / WP3.7：SSE2 整数逻辑、减法与相等比较 ----
            0x76 => {
                // PCMPEQD xmm1, xmm2/m128：4 个 32 位 lane 相等则全 1，否则全 0。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PCMPEQD", 4, 32), |a, b| {
                    if a == b {
                        0xffff_ffff
                    } else {
                        0
                    }
                })
            }
            0xdb => {
                // PAND xmm1, xmm2/m128：128 位逐位与。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PAND", 1, 128), |a, b| a & b)
            }
            0xdf => {
                // PANDN xmm1, xmm2/m128：先按位取反目标，再与源逐位与。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PANDN", 1, 128), |a, b| (!a) & b)
            }
            0xeb => {
                // POR xmm1, xmm2/m128：128 位逐位或。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("POR", 1, 128), |a, b| a | b)
            }
            0xf9 => {
                // PSUBW xmm1, xmm2/m128：8 个 16 位 lane 各自 wrapping 减。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PSUBW", 8, 16), |a, b| {
                    a.wrapping_sub(b) & 0xffff
                })
            }
            0xfa => {
                // PSUBD xmm1, xmm2/m128：4 个 32 位 lane 各自 wrapping 减。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PSUBD", 4, 32), |a, b| {
                    a.wrapping_sub(b) & 0xffff_ffff
                })
            }
            // ---- 0.34.0 / WP3.7：SSE2 64 位整数加减与 16/32/64 位移位 ----
            0x71 => self.exec_xmm_imm_shift(c, _rex, 16),
            0x72 => self.exec_xmm_imm_shift(c, _rex, 32),
            0x73 => self.exec_xmm_imm_shift(c, _rex, 64),
            0xd4 => {
                // PADDQ xmm1, xmm2/m128：2 个 64 位 lane 各自 wrapping 加。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PADDQ", 2, 64), |a, b| {
                    Self::xmm_lane_add(a, b, 64)
                })
            }
            0xfb => {
                // PSUBQ xmm1, xmm2/m128：2 个 64 位 lane 各自 wrapping 减。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PSUBQ", 2, 64), |a, b| {
                    Self::xmm_lane_sub(a, b, 64)
                })
            }
            0xd1 => {
                // PSRLW xmm1, xmm2/m128：8 个 16 位 lane 逻辑右移。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PSRLW", 8, 16), |a, b| {
                    Self::xmm_lane_shr(a, b, 16)
                })
            }
            0xd2 => {
                // PSRLD xmm1, xmm2/m128：4 个 32 位 lane 逻辑右移。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PSRLD", 4, 32), |a, b| {
                    Self::xmm_lane_shr(a, b, 32)
                })
            }
            0xd3 => {
                // PSRLQ xmm1, xmm2/m128：2 个 64 位 lane 逻辑右移。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PSRLQ", 2, 64), |a, b| {
                    Self::xmm_lane_shr(a, b, 64)
                })
            }
            0xf1 => {
                // PSLLW xmm1, xmm2/m128：8 个 16 位 lane 逻辑左移。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PSLLW", 8, 16), |a, b| {
                    Self::xmm_lane_shl(a, b, 16)
                })
            }
            0xf2 => {
                // PSLLD xmm1, xmm2/m128：4 个 32 位 lane 逻辑左移。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PSLLD", 4, 32), |a, b| {
                    Self::xmm_lane_shl(a, b, 32)
                })
            }
            0xf3 => {
                // PSLLQ xmm1, xmm2/m128：2 个 64 位 lane 逻辑左移。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PSLLQ", 2, 64), |a, b| {
                    Self::xmm_lane_shl(a, b, 64)
                })
            }
            0xe1 => {
                // PSRAW xmm1, xmm2/m128：8 个 16 位 lane 算术右移。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PSRAW", 8, 16), |a, b| {
                    Self::xmm_lane_sar(a, b, 16)
                })
            }
            0xe2 => {
                // PSRAD xmm1, xmm2/m128：4 个 32 位 lane 算术右移。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PSRAD", 4, 32), |a, b| {
                    Self::xmm_lane_sar(a, b, 32)
                })
            }
            0x7e if opsize16 => {
                // MOVD r/m32, xmm（66 0F 7E /r）：reg 是 XMM 源，r/m 是 GPR/内存目标。
                // 这是把 SIMD 结果物化到 GPR、让语义档能逐位比较的通道。
                let (xmm_reg, dst) = match self.modrm(c, _rex) {
                    Some(v) => v,
                    None => return Exec::Fault("MOVD ModRM 截断".into()),
                };
                let v = self.xmm[xmm_reg as usize] as u32 as u64;
                match dst {
                    Operand::Reg(i) => {
                        self.set_reg(i, 32, v);
                        Exec::Normal
                    }
                    Operand::Mem(a) => match mem.write_u32(a, v as u32) {
                        Ok(()) => Exec::Normal,
                        Err(e) => Exec::Fault(format!("MOVD 写内存失败: {e}")),
                    },
                    Operand::RipRel(d) => {
                        match mem.write_u32(rip_next(c).wrapping_add(d as u64), v as u32) {
                            Ok(()) => Exec::Normal,
                            Err(e) => Exec::Fault(format!("MOVD rip 相对写失败: {e}")),
                        }
                    }
                }
            }
            // ---- 0.35.0 / WP3.7：SSE2 饱和整数加减 ----
            // 8/16 位 lane 各自饱和，结果不得跨 lane 传播。有符号用 i8/i16 的
            // saturating_*，无符号用 u8/u16 的 saturating_*；与 PADDD/PSUBD 的
            // wrapping 语义刻意区分。
            0xe8 => {
                // PSUBSB xmm1, xmm2/m128：16 个 8 位有符号 lane 饱和减。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PSUBSB", 16, 8), |a, b| {
                    (a as i8).saturating_sub(b as i8) as u8 as u128
                })
            }
            0xe9 => {
                // PSUBSW xmm1, xmm2/m128：8 个 16 位有符号 lane 饱和减。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PSUBSW", 8, 16), |a, b| {
                    (a as i16).saturating_sub(b as i16) as u16 as u128
                })
            }
            0xd8 => {
                // PSUBUSB xmm1, xmm2/m128：16 个 8 位无符号 lane 饱和减。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PSUBUSB", 16, 8), |a, b| {
                    (a as u8).saturating_sub(b as u8) as u128
                })
            }
            0xd9 => {
                // PSUBUSW xmm1, xmm2/m128：8 个 16 位无符号 lane 饱和减。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PSUBUSW", 8, 16), |a, b| {
                    (a as u16).saturating_sub(b as u16) as u128
                })
            }
            0xec => {
                // PADDSB xmm1, xmm2/m128：16 个 8 位有符号 lane 饱和加。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PADDSB", 16, 8), |a, b| {
                    (a as i8).saturating_add(b as i8) as u8 as u128
                })
            }
            0xed => {
                // PADDSW xmm1, xmm2/m128：8 个 16 位有符号 lane 饱和加。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PADDSW", 8, 16), |a, b| {
                    (a as i16).saturating_add(b as i16) as u16 as u128
                })
            }
            0xdc => {
                // PADDUSB xmm1, xmm2/m128：16 个 8 位无符号 lane 饱和加。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PADDUSB", 16, 8), |a, b| {
                    (a as u8).saturating_add(b as u8) as u128
                })
            }
            0xdd => {
                // PADDUSW xmm1, xmm2/m128：8 个 16 位无符号 lane 饱和加。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PADDUSW", 8, 16), |a, b| {
                    (a as u16).saturating_add(b as u16) as u128
                })
            }
            // ---- 0.36.0 / WP3.7：SSE2 整数乘法与 min/max 比较 ----
            // 6 个 opcode 经 Unicorn 2.1.4 最小实验确认编码与语义；沿用 lane 骨架。
            0xd5 => {
                // PMULLW xmm1, xmm2/m128：8 个 16 位有符号 lane 相乘，取低 16 位。
                // 低 16 位乘积的位模式与无符号乘相同，直接 wrapping 后由骨架 mask。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PMULLW", 8, 16), |a, b| {
                    a.wrapping_mul(b)
                })
            }
            0xe5 => {
                // PMULHW xmm1, xmm2/m128：8 个 16 位有符号 lane 相乘，取高 16 位。
                // 必须用 i32 中间值避免 i16 乘溢出，算术右移 16 后取低 16 位。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PMULHW", 8, 16), |a, b| {
                    let p = ((a as u16 as i16) as i32).wrapping_mul((b as u16 as i16) as i32);
                    (p >> 16) as u16 as u128
                })
            }
            0xda => {
                // PMINUB xmm1, xmm2/m128：16 个 8 位无符号 lane 逐位取最小值。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PMINUB", 16, 8), |a, b| a.min(b))
            }
            0xde => {
                // PMAXUB xmm1, xmm2/m128：16 个 8 位无符号 lane 逐位取最大值。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PMAXUB", 16, 8), |a, b| a.max(b))
            }
            0xea => {
                // PMINSW xmm1, xmm2/m128：8 个 16 位有符号 lane 逐位取最小值。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PMINSW", 8, 16), |a, b| {
                    (a as u16 as i16).min(b as u16 as i16) as u16 as u128
                })
            }
            0xee => {
                // PMAXSW xmm1, xmm2/m128：8 个 16 位有符号 lane 逐位取最大值。
                self.exec_xmm_lane_op(c, _rex, mem, start, ("PMAXSW", 8, 16), |a, b| {
                    (a as u16 as i16).max(b as u16 as i16) as u16 as u128
                })
            }
            // ---- 0.37.0 / WP3.7：SSE2 打包（窄化 + 饱和）----
            // 3 个 opcode 经 Unicorn 2.1.4 探针确认编码与语义；用 PACK 专用骨架。
            0x63 => {
                // PACKSSWB xmm1, xmm2/m128：8 个 16 位有符号 lane 饱和到 8 位有符号。
                self.exec_xmm_pack_op(c, _rex, mem, start, ("PACKSSWB", 16, 8), |a| {
                    (a as u16 as i16).clamp(i8::MIN as i16, i8::MAX as i16) as u8 as u128
                })
            }
            0x67 => {
                // PACKUSWB xmm1, xmm2/m128：8 个 16 位有符号 lane 饱和到 8 位无符号。
                self.exec_xmm_pack_op(c, _rex, mem, start, ("PACKUSWB", 16, 8), |a| {
                    (a as u16 as i16).clamp(0, u8::MAX as i16) as u8 as u128
                })
            }
            0x6b => {
                // PACKSSDW xmm1, xmm2/m128：4 个 32 位有符号 lane 饱和到 16 位有符号。
                self.exec_xmm_pack_op(c, _rex, mem, start, ("PACKSSDW", 32, 16), |a| {
                    (a as u32 as i32).clamp(i16::MIN as i32, i16::MAX as i32) as u16 as u128
                })
            }
            // ---- 0.38.0 / WP3.7：SSE2 PUNPCK 交错（L=低半 / H=高半）----
            // 8 个 opcode 经 Unicorn 2.1.4 探针确认编码、交错顺序与半边语义。
            0x60 => self.exec_xmm_unpack_op(c, _rex, mem, start, ("PUNPCKLBW", 8, false)),
            0x61 => self.exec_xmm_unpack_op(c, _rex, mem, start, ("PUNPCKLWD", 16, false)),
            0x62 => self.exec_xmm_unpack_op(c, _rex, mem, start, ("PUNPCKLDQ", 32, false)),
            0x6c => self.exec_xmm_unpack_op(c, _rex, mem, start, ("PUNPCKLQDQ", 64, false)),
            0x68 => self.exec_xmm_unpack_op(c, _rex, mem, start, ("PUNPCKHBW", 8, true)),
            0x69 => self.exec_xmm_unpack_op(c, _rex, mem, start, ("PUNPCKHWD", 16, true)),
            0x6a => self.exec_xmm_unpack_op(c, _rex, mem, start, ("PUNPCKHDQ", 32, true)),
            0x6d => self.exec_xmm_unpack_op(c, _rex, mem, start, ("PUNPCKHQDQ", 64, true)),
            // ---- 0.39.0 / WP3.7：SSE2 洗牌 + 无符号 32→64 乘 ----
            // 4 个 opcode 经 Unicorn 2.1.4 探针逐条确认编码与语义（源/目的、
            // 立即数位段、PSHUFD 源是 rm 不是 reg）。
            // ---- 0.48.0 / WP3.7：SSE 标量浮点（F3=单精度 SS / F2=双精度 SD）----
            // ---- 0.54.0 / WP3.7：浮点加载/存储（0F 10/11 四路 + 0F 28/29 两路）----
            // 真机探针（2026-12-20）：
            //   0F 10/11：无前缀 MOVUPS、66 MOVUPD、F3 MOVSS、F2 MOVSD；F2/F3 优先于 66
            //             （两者同现时最后一个生效，与 66 的顺序无关）；全部形态合法。
            //   0F 28/29：只有无前缀 MOVAPS / 66 MOVAPD；带 F2/F3（含与 66 叠加）→ #UD。
            //   0F 10：mem→reg 16B（MOVUPS/UPD）；F3/F2 标量 mem→reg 低 32/64、高位清零；
            //          reg→reg 低 32/64 写、高 96/64 保留（exec_xmm_movscalar）。
            //   0F 11：store；MOVUPS/UPD 整 16B，F3/F2 只写 4/8B；reg-reg 低写高保留。
            0x10 => match rep {
                0xf3 => self.exec_xmm_movscalar(c, _rex, mem, start, 32),
                0xf2 => self.exec_xmm_movscalar(c, _rex, mem, start, 64),
                _ => self.exec_xmm_mov_full(c, _rex, mem, start, false),
            },
            0x11 => match rep {
                0xf3 => self.exec_xmm_movscalar_store(c, _rex, mem, start, 32),
                0xf2 => self.exec_xmm_movscalar_store(c, _rex, mem, start, 64),
                _ => self.exec_xmm_mov_full(c, _rex, mem, start, true),
            },
            0x28 | 0x29 => {
                if rep != 0 {
                    return Exec::Fault(format!("0F {op2:02X} 带 F2/F3 前缀非法（真机 #UD）"));
                }
                self.exec_xmm_mov_full(c, _rex, mem, start, op2 == 0x29)
            }
            // ---- 0.55.0 / WP3.7：SSE 搬移 / 解包 / 重复（0F 12/13/14/15/16/17）----
            // 真机探针（2026-12-20）前缀矩阵：
            //   0F 12/16：mem 形式无前缀/66 半宽 load（MOVLPS/HPS/LPD/HPD），
            //             F2=MOVDDUP（仅 12）、F3=MOVSLDUP/MOVSHDUP；reg 形式无前缀
            //             =MOVHLPS/MOVLHPS、F3=MOVSLDUP/SHDUP、F2(仅 12)=MOVDDUP；
            //             66/F2+reg 组合非法 → #UD。
            //   0F 13/17：仅 mem 且无前缀/66 合法（8 字节 store），其它全部 #UD。
            //   0F 14/15：无前缀 UNPCKLPS/KHPS、66 UNPCKLPD/KHPD；F2/F3 → #UD。
            //   F2/F3 优先于 66 且与顺序无关；F3 的 mem 形式要求 16 字节对齐。
            0x12 => self.exec_xmm_mov12(c, _rex, mem, start, rep, opsize16),
            0x13 | 0x17 => self.exec_xmm_mov13_17(c, _rex, mem, start, op2, rep, opsize16),
            0x16 => self.exec_xmm_mov16(c, _rex, mem, start, rep, opsize16),
            0x14 | 0x15 => self.exec_xmm_unpck_fp(c, _rex, mem, start, op2, rep, opsize16),
            0x58 | 0x5c | 0x59 | 0x5e | 0x51 => {
                // 0.49.0 / WP3.7：同一组 opcode 四路分派：
                //   F3 → 标量 SS；F2 → 标量 SD；66 → 打包 PD；无前缀 → 打包 PS。
                //   （F2/F3 与 66 同时出现时以标量前缀优先，沿用 0.48.0 解析。）
                let kind = match op2 {
                    0x58 => 0, // ADD
                    0x5c => 1, // SUB
                    0x59 => 2, // MUL
                    0x5e => 3, // DIV
                    _ => 4,    // SQRT (0x51)
                };
                match rep {
                    0xf3 => self.exec_xmm_scalar_arith(c, _rex, mem, start, 32, kind),
                    0xf2 => self.exec_xmm_scalar_arith(c, _rex, mem, start, 64, kind),
                    _ if opsize16 => self.exec_xmm_packed_float(c, _rex, mem, start, 64, kind),
                    _ => self.exec_xmm_packed_float(c, _rex, mem, start, 32, kind),
                }
            }
            // ---- 0.52.0 / WP3.7：CVT* 无整数源组（0F 5A / 5B / E6）----
            // 真机探针：F2 0F 5B 与无前缀 0F E6 是 #UD；其余按 mandatory-prefix 四/三路。
            0x5a => match rep {
                0xf3 => self.exec_xmm_cvt_pd(c, _rex, mem, start, 2), // CVTSS2SD
                0xf2 => self.exec_xmm_cvt_pd(c, _rex, mem, start, 3), // CVTSD2SS
                _ if opsize16 => self.exec_xmm_cvt_pd(c, _rex, mem, start, 1), // CVTPD2PS
                _ => self.exec_xmm_cvt_pd(c, _rex, mem, start, 0),    // CVTPS2PD
            },
            0x5b => match rep {
                0xf2 => Exec::Fault("0F 5B 带 F2 前缀非法（真机 #UD）".into()),
                0xf3 => self.exec_xmm_cvt_dq(c, _rex, mem, start, 2), // CVTTPS2DQ
                _ if opsize16 => self.exec_xmm_cvt_dq(c, _rex, mem, start, 1), // CVTPS2DQ
                _ => self.exec_xmm_cvt_dq(c, _rex, mem, start, 0),    // CVTDQ2PS
            },
            0xe6 => match rep {
                0xf3 => self.exec_xmm_cvt_e6(c, _rex, mem, start, 0), // CVTDQ2PD
                0xf2 => self.exec_xmm_cvt_e6(c, _rex, mem, start, 1), // CVTPD2DQ
                _ if opsize16 => self.exec_xmm_cvt_e6(c, _rex, mem, start, 2), // CVTTPD2DQ
                _ => Exec::Fault("0F E6 无前缀非法（真机 #UD）".into()),
            },
            // ---- 0.50.0 / WP3.7：SSE 浮点位逻辑（AND/ANDN/OR/XOR）----
            // 真机探针：这组 opcode 的合法形式只有无前缀（PS）与 66（PD），
            // F2/F3 前缀在真机 #UD，必须显式 Fault，不能静默当 PS 执行。
            0x54..=0x57 => {
                if rep != 0 {
                    return Exec::Fault(format!("0F {op2:02X} 带 F2/F3 前缀非法（真机 #UD）"));
                }
                self.exec_xmm_fp_logic(c, _rex, mem, start, op2)
            }
            // ---- 0.50.0 / WP3.7：SSE 浮点极值 MIN/MAX 四路 mandatory-prefix ----
            // F3 → 标量 SS；F2 → 标量 SD；66 → 打包 PD；无前缀 → 打包 PS。
            // 真机探针：NaN 或 ±0 同号/异号时返回源2（rm）原样位模式（不 quiet）；
            // 标量只写低 lane、高位保留。
            0x5d | 0x5f => {
                let is_max = op2 == 0x5f;
                match rep {
                    0xf3 => self.exec_xmm_minmax(c, _rex, mem, start, (32, is_max, true)),
                    0xf2 => self.exec_xmm_minmax(c, _rex, mem, start, (64, is_max, true)),
                    _ if opsize16 => self.exec_xmm_minmax(c, _rex, mem, start, (64, is_max, false)),
                    _ => self.exec_xmm_minmax(c, _rex, mem, start, (32, is_max, false)),
                }
            }
            // ---- 0.51.0 / WP3.7：CMPPS/PD/SS/SD 四路 mandatory-prefix（0F C2 + imm8）----
            // F3 → CMPSS；F2 → CMPSD；66 → CMPPD；无前缀 → CMPPS。
            0xc2 => match rep {
                0xf3 => self.exec_xmm_cmp(c, _rex, mem, start, (32, true)),
                0xf2 => self.exec_xmm_cmp(c, _rex, mem, start, (64, true)),
                _ if opsize16 => self.exec_xmm_cmp(c, _rex, mem, start, (64, false)),
                _ => self.exec_xmm_cmp(c, _rex, mem, start, (32, false)),
            },
            // ---- 0.53.0 / WP3.7：标量↔整数转换（F3/F2 0F 2A / 2C / 2D，含 REX.W）----
            // 真机探针（2026-12-20）：F3=单精度 / F2=双精度，多个 legacy 前缀时 66 被忽略、
            // F2/F3 以最后一个为准；无 F3/F2 的 0F 2A 是 MMX CVTPI2PS/PD，0F 2C/2D 是
            // MMX CVT(T)PS2PI/CVT(T)PD2PI —— 有效但本子集无 MMX 状态，显式 Fault 不静默误执行。
            0x2a => match rep {
                0xf3 => self.exec_xmm_cvt_int_to_fp(c, _rex, mem, start, 32), // CVTSI2SS
                0xf2 => self.exec_xmm_cvt_int_to_fp(c, _rex, mem, start, 64), // CVTSI2SD
                _ => Exec::Fault("0F 2A 无 F3/F2（MMX CVTPI2PS/PD）未实现".into()),
            },
            0x2c => match rep {
                0xf3 => self.exec_xmm_cvt_fp_to_int(c, _rex, mem, start, 32, true), // CVTTSS2SI
                0xf2 => self.exec_xmm_cvt_fp_to_int(c, _rex, mem, start, 64, true), // CVTTSD2SI
                _ => Exec::Fault("0F 2C 无 F3/F2（MMX CVTTPS2PI/PD2PI）未实现".into()),
            },
            0x2d => match rep {
                0xf3 => self.exec_xmm_cvt_fp_to_int(c, _rex, mem, start, 32, false), // CVTSS2SI
                0xf2 => self.exec_xmm_cvt_fp_to_int(c, _rex, mem, start, 64, false), // CVTSD2SI
                _ => Exec::Fault("0F 2D 无 F3/F2（MMX CVTPS2PI/PD2PI）未实现".into()),
            },
            // ---- 0.51.0 / WP3.7：UCOMISS/UCOMISD（0F 2E）、COMISS/COMISD（0F 2F）----
            // 真机探针：只有无前缀（SS）与 66（SD）合法；F2/F3（含叠加 66）→ #UD。
            0x2e | 0x2f => {
                if rep != 0 {
                    return Exec::Fault(format!("0F {op2:02X} 带 F2/F3 前缀非法（真机 #UD）"));
                }
                let bits = if opsize16 { 64 } else { 32 };
                self.exec_xmm_ucomi(c, _rex, mem, start, bits)
            }
            0x70 => {
                // 0.41.0 / WP3.7：同一个 0F 70 有三种前缀形式，按 `rep` 分派。
                //   F2 0F 70 /r ib = PSHUFLW（低 4 个 word 用 imm8 选）
                //   F3 0F 70 /r ib = PSHUFHW（高 4 个 word 用 imm8 选）
                //   66 0F 70 /r ib = PSHUFD（4 个 dword 全用 imm8 选）
                // 无前缀 0F 70 是 MMX 形式 PSHUFW，作用于 MM0..MM7，本解释器
                // 的 XMM 子集里没有 MMX 状态 → 显式 Fault，不静默当成 PSHUFD。
                match rep {
                    0xf2 => self.exec_xmm_pshuf_w(c, _rex, mem, start, false),
                    0xf3 => self.exec_xmm_pshuf_w(c, _rex, mem, start, true),
                    _ if opsize16 => self.exec_xmm_pshufd(c, _rex, mem, start),
                    _ => Exec::Fault("0F 70 无前缀（MMX PSHUFW）未实现".into()),
                }
            }
            0xc6 => {
                // 0.44.0 / WP3.7：无前缀 SHUFPS / 66 SHUFPD，靠 opsize16 分派。
                if opsize16 {
                    self.exec_xmm_shufpd(c, _rex, mem, start)
                } else {
                    self.exec_xmm_shufps(c, _rex, mem, start)
                }
            }
            0xf4 => self.exec_xmm_pmuludq(c, _rex, mem, start),
            // ---- 0.44.0 / WP3.7：XMM↔GPR 掩码提取 / 字提取插入（清表）----
            0x50 => {
                // 无前缀 MOVMSKPS（4×dword 符号位）/ 66 MOVMSKPD（2×qword 符号位）。
                // 两者都是合法 SSE 指令，都不是 MMX，按 opsize16 分派。
                if opsize16 {
                    self.exec_xmm_msk(c, _rex, ("MOVMSKPD", 64))
                } else {
                    self.exec_xmm_msk(c, _rex, ("MOVMSKPS", 32))
                }
            }
            0xd7 => self.exec_xmm_msk(c, _rex, ("PMOVMSKB", 8)),
            0xc5 => {
                // 66 0F C5 = PEXTRW（XMM word→GPR）；无前缀 0F C5 是 MMX PEXTRW → Fault。
                if opsize16 {
                    self.exec_xmm_pextrw(c, _rex)
                } else {
                    Exec::Fault("0F C5 无前缀（MMX PEXTRW）未实现".into())
                }
            }
            0xc4 => {
                // 66 0F C4 = PINSRW（GPR→XMM word）；无前缀 0F C4 是 MMX PINSRW → Fault。
                if opsize16 {
                    self.exec_xmm_pinsrw(c, _rex, width)
                } else {
                    Exec::Fault("0F C4 无前缀（MMX PINSRW）未实现".into())
                }
            }
            0x38 => {
                // 0F 38 二级转义：当前只实现 66 0F 38 00 = PSHUFB。
                let op3 = match c.u8() {
                    Some(v) => v,
                    None => return Exec::Fault("0F 38 后缺 opcode".into()),
                };
                match op3 {
                    0x00 if opsize16 => self.exec_xmm_pshufb(c, _rex, mem, start),
                    _ => Exec::Fault(format!("0F 38 {op3:02X} 未实现")),
                }
            }
            0x05 => Exec::Syscall(self.regs[RAX]),
            0x0b => Exec::Fault("UD2：样本主动触发未定义指令".into()),
            0x1f => {
                // 多字节 NOP：仍需正确跳过 ModRM
                if self.modrm(c, 0).is_none() {
                    return Exec::Fault("0F 1F ModRM 截断".into());
                }
                Exec::Normal
            }
            0x31 => {
                // RDTSC：固定值，保证确定性
                let v = self.rdtsc;
                self.set_reg(RAX, 32, v & 0xffff_ffff);
                self.set_reg(RDX, 32, v >> 32);
                Exec::Normal
            }
            0xa2 => {
                // CPUID：返回固定的 GenuineIntel 风格值
                self.set_reg(RAX, 32, self.cpuid_eax as u64);
                self.set_reg(RBX, 32, self.cpuid_ebx as u64);
                self.set_reg(RCX, 32, self.cpuid_ecx as u64);
                self.set_reg(RDX, 32, self.cpuid_edx as u64);
                Exec::Normal
            }
            0x80..=0x8f => {
                let rel = match c.i32() {
                    Some(v) => v as i64,
                    None => return Exec::Fault("jcc rel32 截断".into()),
                };
                if self.condition(op2 & 0xf) {
                    Exec::Jump(rip_next(c).wrapping_add(rel as u64))
                } else {
                    Exec::Normal
                }
            }
            // ---- 0.27.0 / WP3.7：SETcc r/m8 —— 用同一 condition(cc)，与 Jcc 语义一致 ----
            0x90..=0x9f => {
                let (_reg, rm) = match self.modrm(c, _rex) {
                    Some(v) => v,
                    None => return Exec::Fault("SETcc ModRM 截断".into()),
                };
                let v = self.condition(op2 & 0xf) as u64;
                match self.write_op(mem, &rm, rip_next(c), 8, v) {
                    Ok(()) => Exec::Normal,
                    Err(e) => Exec::Fault(e.to_string()),
                }
            }
            // ---- 0.27.0 / WP3.7：CMOVcc r, r/m —— 条件不成立时完全不动（含 flags） ----
            0x40..=0x4f => {
                let (reg, rm) = match self.modrm(c, _rex) {
                    Some(v) => v,
                    None => return Exec::Fault("CMOVcc ModRM 截断".into()),
                };
                if self.condition(op2 & 0xf) {
                    let v = match self.read_op(mem, &rm, rip_next(c), width) {
                        Ok(v) => v,
                        Err(e) => return Exec::Fault(e.to_string()),
                    };
                    self.set_reg(reg, width, v);
                }
                Exec::Normal
            }
            // ---- 0.27.0 / WP3.7：MOVSX r, r/m8|r/m16 ----
            0xbe | 0xbf => {
                let w = if op2 == 0xbe { 8 } else { 16 };
                let (reg, rm) = match self.modrm(c, _rex) {
                    Some(v) => v,
                    None => return Exec::Fault("MOVSX ModRM 截断".into()),
                };
                let v = match self.read_op(mem, &rm, rip_next(c), w) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e.to_string()),
                };
                let sh = 64 - w;
                let extended = ((v << sh) as i64 >> sh) as u64;
                self.set_reg(reg, width, extended);
                Exec::Normal
            }
            // ---- 0.27.0 / WP3.7：BSWAP r32/r64 ----
            0xc8..=0xcf => {
                let idx = ((op2 - 0xc8) as usize) | if _rex & 1 != 0 { 8 } else { 0 };
                let v = self.regs[idx];
                self.regs[idx] = if width == 64 {
                    v.swap_bytes()
                } else {
                    (v as u32).swap_bytes() as u64
                };
                Exec::Normal
            }
            // ---- 0.27.0 / WP3.7：BT / BTS / BTR / BTC ----
            // ModRM.reg 是位索引，r/m 是被测字。CF = 原值；BTS/BTR/BTC 同时写回。
            0xa3 | 0xab | 0xb3 | 0xbb => {
                let (bitreg, rm) = match self.modrm(c, _rex) {
                    Some(v) => v,
                    None => return Exec::Fault("BT 组 ModRM 截断".into()),
                };
                let bit = self.get_reg(bitreg, 8) & (width as u64 - 1);
                let v = match self.read_op(mem, &rm, rip_next(c), width) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e.to_string()),
                };
                let old = (v >> bit) & 1;
                self.flags &= !CF;
                if old != 0 {
                    self.flags |= CF;
                }
                if op2 != 0xa3 {
                    let nv = match op2 {
                        0xab => v | (1u64 << bit),  // BTS
                        0xb3 => v & !(1u64 << bit), // BTR
                        _ => v ^ (1u64 << bit),     // BTC
                    };
                    if let Err(e) = self.write_op(mem, &rm, rip_next(c), width, nv) {
                        return Exec::Fault(e.to_string());
                    }
                }
                Exec::Normal
            }
            // ---- 0.27.0 / WP3.7：BSF / BSR（找不到置位时 ZF=1、目标保持 0）----
            0xbc | 0xbd => {
                let (reg, rm) = match self.modrm(c, _rex) {
                    Some(v) => v,
                    None => return Exec::Fault("BSF/BSR ModRM 截断".into()),
                };
                let v = match self.read_op(mem, &rm, rip_next(c), width) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e.to_string()),
                };
                let found = if op2 == 0xbc {
                    if v == 0 {
                        None
                    } else {
                        Some(v.trailing_zeros() as u64)
                    }
                } else if v == 0 {
                    None
                } else if width == 64 {
                    Some(63 - v.leading_zeros() as u64)
                } else {
                    let masked = (v & ((1u64 << width) - 1)) as u32;
                    Some((width as u32 - 1 - masked.leading_zeros()) as u64)
                };
                self.flags &= !ZF;
                match found {
                    Some(n) => self.set_reg(reg, width, n),
                    None => {
                        self.flags |= ZF;
                        self.set_reg(reg, width, 0);
                    }
                }
                Exec::Normal
            }
            0xb6 | 0xb7 => {
                let w = if op2 == 0xb6 { 8 } else { 16 };
                let (reg, rm) = match self.modrm(c, _rex) {
                    Some(v) => v,
                    None => return Exec::Fault("MOVZX ModRM 截断".into()),
                };
                let v = match self.read_op(mem, &rm, rip_next(c), w) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e.to_string()),
                };
                self.set_reg(reg, width, v);
                Exec::Normal
            }
            0xaf => {
                // IMUL r, r/m
                let (reg, rm) = match self.modrm(c, _rex) {
                    Some(v) => v,
                    None => return Exec::Fault("IMUL ModRM 截断".into()),
                };
                let b = match self.read_op(mem, &rm, rip_next(c), width) {
                    Ok(v) => v,
                    Err(e) => return Exec::Fault(e.to_string()),
                };
                let a = self.get_reg(reg, width);
                let r = a.wrapping_mul(b);
                self.set_reg(reg, width, r);
                Exec::Normal
            }
            _ => {
                self.unsupported_opcodes.insert(0x0f00 | op2 as u16);
                Exec::Fault(format!("未实现 0F {op2:02x}"))
            }
        }
    }

    fn modrm(&self, c: &mut Code<'_>, rex: u8) -> Option<(u8, Operand)> {
        let b = c.u8()?;
        let mod_ = b >> 6;
        let reg = ((b >> 3) & 7) | if rex & 4 != 0 { 8 } else { 0 };
        let rm = b & 7;
        if mod_ == 3 {
            return Some((reg, Operand::Reg(rm | if rex & 1 != 0 { 8 } else { 0 })));
        }
        Some((reg, self.ea_operand(c, rex, mod_, rm)?))
    }

    /// 0.80.0：EVEX 专用 ModRM 解码，寄存器号扩展到 0..31。
    /// 真机核准：`reg = R̄' R̄ reg3`、`rm(mod=3) = X̄ B̄ rm3`；内存寻址与 legacy
    /// 相同（GPR 0..15，`B̄` 扩 base、`X̄` 扩 SIB index）。
    fn modrm_evex(&self, c: &mut Code<'_>, evex: EvexPrefix) -> Option<(u8, Operand)> {
        let b = c.u8()?;
        let mod_ = b >> 6;
        let reg = (((evex.r_prime ^ 1) & 1) << 4) | (((evex.r ^ 1) & 1) << 3) | ((b >> 3) & 7);
        let rm3 = b & 7;
        if mod_ == 3 {
            let rm = (((evex.x ^ 1) & 1) << 4) | (((evex.b ^ 1) & 1) << 3) | rm3;
            return Some((reg, Operand::Reg(rm)));
        }
        Some((reg, self.ea_operand(c, evex.rex(), mod_, rm3)?))
    }

    /// 0.59.0：ModRM 的内存寻址部分（mod != 3），与 x87 专用解码共用。
    fn ea_operand(&self, c: &mut Code<'_>, rex: u8, mod_: u8, rm: u8) -> Option<Operand> {
        if mod_ == 0 && rm == 5 {
            let disp = c.i32()? as i64;
            return Some(Operand::RipRel(disp));
        }
        let mut base: u64 = 0;
        let mut has_base = true;
        let mut index: u64 = 0;
        if rm == 4 {
            let sib = c.u8()?;
            let scale = 1u64 << (sib >> 6);
            let idx = ((sib >> 3) & 7) | if rex & 2 != 0 { 8 } else { 0 };
            if idx != 4 || rex & 2 != 0 {
                index = self.regs[idx as usize].wrapping_mul(scale);
            }
            let bnum = (sib & 7) | if rex & 1 != 0 { 8 } else { 0 };
            if (sib & 7) == 5 && mod_ == 0 {
                has_base = false;
            } else {
                base = self.regs[bnum as usize];
            }
        } else {
            base = self.regs[(rm | if rex & 1 != 0 { 8 } else { 0 }) as usize];
        }
        let disp: i64 = match mod_ {
            1 => c.i8()? as i64,
            2 => c.i32()? as i64,
            _ => 0,
        };
        let addr = if has_base { base } else { 0 }
            .wrapping_add(index)
            .wrapping_add(disp as u64);
        Some(Operand::Mem(addr))
    }

    fn op_addr(&self, op: &Operand, rip_next: u64) -> Option<u64> {
        match op {
            Operand::Mem(a) => Some(*a),
            Operand::RipRel(d) => Some(rip_next.wrapping_add(*d as u64)),
            Operand::Reg(_) => None,
        }
    }

    fn read_op(
        &self,
        mem: &GuestMemory,
        op: &Operand,
        rip_next: u64,
        w: u8,
    ) -> Result<u64, MemError> {
        match op {
            Operand::Reg(i) => Ok(self.get_reg(*i as usize, w)),
            _ => {
                let a = self.op_addr(op, rip_next).ok_or(MemError::Unmapped(0))?;
                match w {
                    8 => mem.read_u8(a).map(|v| v as u64),
                    16 => {
                        let mut b = [0u8; 2];
                        mem.read(a, &mut b)?;
                        Ok(u16::from_le_bytes(b) as u64)
                    }
                    32 => mem.read_u32(a).map(|v| v as u64),
                    _ => mem.read_u64(a),
                }
            }
        }
    }

    fn write_op(
        &mut self,
        mem: &mut GuestMemory,
        op: &Operand,
        rip_next: u64,
        w: u8,
        v: u64,
    ) -> Result<(), MemError> {
        match op {
            Operand::Reg(i) => {
                self.set_reg(*i as usize, w, v);
                Ok(())
            }
            _ => {
                let a = self.op_addr(op, rip_next).ok_or(MemError::Unmapped(0))?;
                match w {
                    8 => mem.write_u8(a, v as u8),
                    16 => mem.write(a, &(v as u16).to_le_bytes()),
                    32 => mem.write_u32(a, v as u32),
                    _ => mem.write_u64(a, v),
                }
            }
        }
    }

    /// 简单执行循环：遇到 ABI/syscall/halt/fault 即返回，交给 OS 层分发。
    pub fn run(
        &mut self,
        mem: &mut GuestMemory,
        meter: &mut BudgetMeter,
        max_steps: u64,
    ) -> (u64, Step) {
        let mut n = 0u64;
        while n < max_steps {
            if !meter.tick(1) {
                return (n, Step::Fault("budget_exhausted".into()));
            }
            let s = self.step(mem);
            n += 1;
            match s {
                Step::Ok => continue,
                other => return (n, other),
            }
        }
        (n, Step::Fault("step_limit".into()))
    }
}

enum Exec {
    Normal,
    Jump(u64),
    Call(u64),
    /// 0.27.0 / WP3.7：串操作重复 —— 回到指令起点，下次 step 继续执行下一个元素。
    /// 与 Jump 的区别是它**不改变 RIP 的语义地址**，只是重放同一条指令。
    Repeat(u64),
    Ret(u64),
    Halt,
    Api(u32, u64),
    Syscall(u64),
    Fault(String),
}

#[derive(Debug, Clone, Copy)]
enum Operand {
    Reg(u8),
    Mem(u64),
    RipRel(i64),
}

struct Code<'a> {
    b: &'a [u8],
    p: usize,
}
impl<'a> Code<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, p: 0 }
    }
    fn peek(&self) -> Option<&u8> {
        self.b.get(self.p)
    }
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.p)?;
        self.p += 1;
        Some(v)
    }
    fn i8(&mut self) -> Option<i8> {
        Some(self.u8()? as i8)
    }
    fn u16(&mut self) -> Option<u16> {
        let s = self.b.get(self.p..self.p + 2)?;
        self.p += 2;
        Some(u16::from_le_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Option<u32> {
        let s = self.b.get(self.p..self.p + 4)?;
        self.p += 4;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn i32(&mut self) -> Option<i32> {
        Some(self.u32()? as i32)
    }
    fn u64(&mut self) -> Option<u64> {
        let s = self.b.get(self.p..self.p + 8)?;
        self.p += 8;
        Some(u64::from_le_bytes(s.try_into().ok()?))
    }
}

/// ALU 运算并更新标志。单独抽函数，让算术组与 group1 共用同一套语义。
/// 计算结果的奇偶性：低 8 位中 1 的个数为偶数时 PF=1（x86 只看低字节）。
fn parity_even(v: u64) -> bool {
    (v & 0xff).count_ones() % 2 == 0
}

/// ALU 标志计算（0.29.0 修复 OF 从未置位 / SBB 借位漏 CF / 新增 PF·AF）。
///
/// - `alu`：0=ADD 1=OR 2=ADC 3=SBB 4=AND 5=SUB 6=XOR 7=CMP。
/// - `w`：8/16/32/64 位宽；所有运算按宽度截断。
/// - 逻辑运算（OR/AND/XOR）清 CF/OF/AF，ZF/SF/PF 按结果（x86 语义）。
/// - 加减运算按有符号溢出置 OF、按低 4 位进位/借位置 AF。
fn alu_apply(alu: u8, a: u64, b: u64, w: u8, flags: &mut u64) -> u64 {
    let mask = if w == 64 { u64::MAX } else { (1u64 << w) - 1 };
    let a = a & mask;
    let b = b & mask;
    let sign = 1u64 << (w - 1);
    let carry_in = (*flags & CF != 0) as u64;
    let r = match alu {
        0 => a.wrapping_add(b) & mask,                        // ADD
        1 => (a | b) & mask,                                  // OR
        2 => a.wrapping_add(b).wrapping_add(carry_in) & mask, // ADC
        3 => a.wrapping_sub(b).wrapping_sub(carry_in) & mask, // SBB
        4 => (a & b) & mask,                                  // AND
        5 => a.wrapping_sub(b) & mask,                        // SUB
        6 => (a ^ b) & mask,                                  // XOR
        _ => a.wrapping_sub(b) & mask,                        // 7=CMP
    };

    // 先清全部 ALU 标志，再按结果逐位置位（逻辑运算天然保持 CF/OF/AF=0）。
    *flags &= !ALU_FLAGS;
    if r == 0 {
        *flags |= ZF;
    }
    if r & sign != 0 {
        *flags |= SF;
    }
    if parity_even(r) {
        *flags |= PF;
    }

    match alu {
        0 | 2 => {
            // 加法/带进位加法：无符号进位 + 有符号溢出 + 半进位 AF。
            let sum = (a as u128) + (b as u128) + (carry_in as u128);
            if sum > mask as u128 {
                *flags |= CF;
            }
            // 有符号溢出：两操作数同号而结果异号。
            if (a & sign == b & sign) && (r & sign != a & sign) {
                *flags |= OF;
            }
            // 低 4 位进位（含 carry-in）。
            if ((a & 0xf) + (b & 0xf) + carry_in) > 0xf {
                *flags |= AF;
            }
        }
        3 | 5 | 7 => {
            // 减法/带借位减法/比较：无符号借位 + 有符号溢出 + 半借位 AF。
            // 0.29.0 修复：SBB 的借位判定必须把输入 CF 计入（a < b + CF），
            // 旧代码只判 a < b，CF=1 且 a==b 时算出 -1 却没置 CF。
            let sub = (b as u128) + (carry_in as u128);
            if (a as u128) < sub {
                *flags |= CF;
            }
            // 有符号溢出：两操作数异号而结果与被减数异号。
            if (a & sign != b & sign) && (r & sign != a & sign) {
                *flags |= OF;
            }
            // 低 4 位借位（含 borrow-in = carry_in）。
            if (a & 0xf) < ((b & 0xf) + carry_in) {
                *flags |= AF;
            }
        }
        _ => {} // OR/AND/XOR：CF/OF/AF 保持清零
    }
    r
}

// ============================================================================
// 0.57.0 / WP3.7：FMA3 单舍入乘加内核（纯整数，128 位 XMM 形态）
// ============================================================================
//
// 设计要点（见 ADR 0057）：
// - FMA 的难点是**单次舍入**：a*b+c 的精确值只舍入一次。Rust 的 `f32::mul_add`
//   走宿主 fma 指令 / 平台 libm，不同平台可能给出不同位（NaN 选择、舍入），
//   且 CI runner 未必有 FMA；不满足「确定性」红线。故内核用纯整数实现。
// - 算法（与 Python 原型、libm fma/fmaf 逐位对照通过）：把有限输入写成
//   m × 2^(E - M)（normal: m 含隐藏位；subnormal: m 无隐藏位、E=1-bias）。
//   乘积 prod = ma×mb（≤106 位）与加数 mc（≤53 位）。以 k = min(pE, cE) 为
//   标度（较大 E 的那项左移 diff 位）。diff ≤ 100 时用 256 位大整数精确对齐求和
//   （i128 不够：106+100=206 位）；diff > 100 时小项完全落在结果最低位以下，
//   只以 sticky 位（1）参与。
// - 舍入：RNE（round to nearest, ties to even），溢出 → ±inf，下溢 → 次正规或 0。
// - NaN 传播：沿用 0.49.0 的 SSE 口径（源1 优先、quiet 化），但 0.58.0（REG-015）
//   真机复测确认顺序按语义操作数 (a→b→c)：132 = dst→rm→vvvv、213 = vvvv→dst→rm、
//   231 = vvvv→rm→dst；0.57.0 固定扫 dst→vvvv→rm 在多 NaN 冲突时选错（ADR 0058）。

/// FMA3 运算类型（opcode 0x98..0x9F，经 gcc 汇编器与 SDM 确认）：
///   98=VFMADD (W0:PS/SS?) → 由 W 位选 32/64；9A=VFMSUB；9C=VFNMADD；9E=VFNMSUB
/// 经 objdump 确认：99/9B/9D/9F 为 SS(W0)/SD(W1) 与 PS/PD 同 opcode 由 W 决定。
/// 这里 kind 用低 nibble 区分：ADD/SUB/NMADD/NMSUB。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FmaKind {
    Add,   // a*b + c
    Sub,   // a*b - c
    NmAdd, // -(a*b) + c   (VFNMADD)
    NmSub, // -(a*b) - c   (VFNMSUB)
}

/// 最多 256 位无符号整数（用于 FMA 对齐求和）。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct U256 {
    hi: u128,
    lo: u128,
}
impl U256 {
    fn from_u128(v: u128) -> Self {
        U256 { hi: 0, lo: v }
    }
    fn shl(self, d: u32) -> U256 {
        if d == 0 {
            self
        } else if d >= 256 {
            U256 { hi: 0, lo: 0 }
        } else if d >= 128 {
            U256 {
                hi: self.lo << (d - 128),
                lo: 0,
            }
        } else {
            U256 {
                hi: (self.hi << d) | (self.lo >> (128 - d)),
                lo: self.lo << d,
            }
        }
    }
    fn is_zero(self) -> bool {
        self.hi == 0 && self.lo == 0
    }
}
impl std::ops::Add for U256 {
    type Output = U256;
    fn add(self, o: U256) -> U256 {
        let (lo, c) = self.lo.overflowing_add(o.lo);
        U256 {
            hi: self.hi.wrapping_add(o.hi).wrapping_add(c as u128),
            lo,
        }
    }
}
impl std::ops::Sub for U256 {
    type Output = U256;
    fn sub(self, o: U256) -> U256 {
        let (lo, b) = self.lo.overflowing_sub(o.lo);
        U256 {
            hi: self.hi.wrapping_sub(o.hi).wrapping_sub(b as u128),
            lo,
        }
    }
}

/// 取 U256 的最高 54 位窗口：返回 `(window, sticky, bits)`。
/// `window` 的 bit53 = 1（当 bits>=54），或左对齐到 bit(bits-1)（bits<54）。
/// 语义：mag = window × 2^(bits-54) + sticky_residual。
fn u256_top54(mag: U256) -> (u64, bool, i64) {
    let bits: i64 = if mag.hi != 0 {
        256 - mag.hi.leading_zeros() as i64
    } else if mag.lo != 0 {
        128 - mag.lo.leading_zeros() as i64
    } else {
        return (0, false, 0);
    };
    if bits <= 54 {
        let w = if mag.hi != 0 {
            mag.hi as u64
        } else {
            mag.lo as u64
        };
        // 左对齐 54 位：bit(bits-1) 移到 bit53
        let w = w << (54 - bits) as u32;
        return (w, false, bits);
    }
    let sh = (bits - 54) as u32; // >0
                                 // 取 mag >> sh 的低 54 位；同时判定被截断部分是否非零
    let (low_part, sticky) = if sh < 128 {
        let v = (mag.hi << (128 - sh)) | (mag.lo >> sh);
        let mask = (1u128 << sh) - 1;
        (v as u64, (mag.lo & mask) != 0)
    } else {
        let s2 = sh - 128;
        let v = if s2 == 0 { mag.hi } else { mag.hi >> s2 };
        let mask = if s2 == 0 { 0u128 } else { (1u128 << s2) - 1 };
        (v as u64, ((mag.hi & mask) | mag.lo) != 0)
    };
    // sh 可能 > 256？ bits<=256 所以 sh<=202，这里 sh-128<=74 <128 ok
    (low_part & ((1u64 << 54) - 1), sticky, bits)
}

/// 把 `mag × 2^k`（U256）按 RNE 舍入到 f64 位模式。
fn round_u256_to_f64(mag: U256, neg: bool, k: i64) -> u64 {
    const EB: u32 = 11;
    const MB: u32 = 52;
    const MAXEXP: u64 = (1 << EB) - 1;
    const BIAS: i64 = (1 << (EB - 1)) - 1;
    let sbit = 1u64 << (EB + MB);
    let mk = |neg: bool| if neg { sbit } else { 0 };
    let (w, sticky, bits) = u256_top54(mag);
    if bits == 0 {
        return mk(neg);
    }
    // 值 = w × 2^(k + bits - 54)，w 最高位在 bit53
    let e = k + bits - 1; // floor(log2(value))
                          // top: 53 位（隐藏 1 + 52 尾数）; round 位 = w bit0; sticky 剩余
    let mut m = w >> 1; // 53 位
    let round_bit = (w & 1) != 0;
    if e < 1 - BIAS {
        // 次正规：量化步长 = 2^(1-BIAS-MB)。结果 = round(value / 2^(1-BIAS-MB))
        // value = w × 2^(k + bits - 54)，所以 right shift = (1-BIAS-MB) - (k + bits - 54)
        let sh = (1 - BIAS - MB as i64) - (k + bits - 54);
        let mut q: u64;
        if sh <= 0 {
            // 值已经 >= 步长，左移得到精确整数部分
            q = w << (-sh) as u32;
            // 但这个分支 e >= 1-BIAS 才对（sh<=0 等价 e 较大）—— 保险起见仍返回
            return mk(neg) | q;
        }
        if sh >= 54 {
            // 全部在舍入位以下：w 的位长只有 bits <= 54；当 sh>=54，w 最多到 half 以下？
            // 只有当 sh == 54 且 w 最高位在 bit53 时 恰为 half：处理 ties
            if sh == 54 {
                // w × 2^-54：round to nearest with tie even (0 is even → 0)
                // w > 2^53 → 1; w == 2^53 → tie → 0; w < 2^53 → 0
                let half = 1u64 << 53;
                if w > half {
                    q = 1;
                } else if w == half && sticky {
                    q = 1; // 比一半还多（sticky）
                } else {
                    q = 0;
                }
                return mk(neg) | q;
            }
            return mk(neg);
        }
        q = w >> sh;
        let rem = w & ((1u64 << sh) - 1);
        let half = 1u64 << (sh - 1);
        if rem > half || (rem == half && ((q & 1) == 1 || sticky)) {
            q += 1;
        }
        return mk(neg) | q;
    }
    // 正常
    if round_bit && (sticky || (m & 1) == 1) {
        m += 1;
    }
    let mut e = e;
    if m >= (1u64 << 53) {
        m >>= 1;
        e += 1;
    }
    if e > BIAS {
        return mk(neg) | (MAXEXP << MB);
    }
    mk(neg) | (((e + BIAS) as u64) << MB) | (m & ((1u64 << MB) - 1))
}

/// 把 `a*b ± c`（f64）只舍入一次（RNE）。输入为有限/非 NaN（NaN 由调用方先收口）。
fn fma_f64_finite(a: u64, b: u64, c: u64) -> u64 {
    const EB: u32 = 11;
    const MB: u32 = 52;
    const MAXEXP: u64 = (1 << EB) - 1;
    const BIAS: i64 = (1 << (EB - 1)) - 1;
    let part = |bits: u64| -> (bool, u64, u64) {
        (
            (bits >> (EB + MB)) & 1 != 0,
            (bits >> MB) & MAXEXP,
            bits & ((1 << MB) - 1),
        )
    };
    let (sa, ea, ma) = part(a);
    let (sb, eb, mb) = part(b);
    let (sc, ec, mc) = part(c);
    let az = ea == 0 && ma == 0;
    let ai = ea == MAXEXP;
    let bz = eb == 0 && mb == 0;
    let bi = eb == MAXEXP;
    let cz = ec == 0 && mc == 0;
    let ci = ec == MAXEXP;
    let psign = sa ^ sb;
    let mk = |neg: bool| if neg { 1u64 << 63 } else { 0 };
    let inf = |neg: bool| mk(neg) | (MAXEXP << MB);
    // 0 × inf → invalid → x86 indefinite（负 QNaN，0.58.0 REG-016）
    if (az && bi) || (ai && bz) {
        return 0xfff8_0000_0000_0000;
    }
    if ai || bi {
        if ci && sc != psign {
            return 0xfff8_0000_0000_0000; // inf - inf
        }
        return inf(psign);
    }
    if ci {
        return inf(sc);
    }
    if az || bz {
        if cz {
            return mk(psign & sc);
        }
        return c;
    }
    let eff = |e: u64, m: u64| -> (u128, i64) {
        if e == 0 {
            (m as u128, 1 - BIAS)
        } else {
            ((m | (1 << MB)) as u128, e as i64 - BIAS)
        }
    };
    let (ma_, ea_) = eff(ea, ma);
    let (mb_, eb_) = eff(eb, mb);
    let prod = ma_ * mb_;
    let p = ea_ + eb_ - 2 * MB as i64;
    if cz {
        // c 是 ±0：结果 = prod + (±0)；prod 非零时符号取 prod
        return round_u256_to_f64(U256::from_u128(prod), psign, p);
    }
    let (mc_, ec_) = eff(ec, mc);
    let q = ec_ - MB as i64;
    let (hi_m, hi_neg, hi_p, lo_m, lo_neg, lo_q) = if p >= q {
        (prod, psign, p, mc_, sc, q)
    } else {
        (mc_, sc, q, prod, psign, p)
    };
    let d = hi_p - lo_q;
    if d < 150 {
        let hi = U256::from_u128(hi_m).shl(d as u32);
        let lo = U256::from_u128(lo_m);
        let (mag, neg) = if hi_neg == lo_neg {
            (hi + lo, hi_neg)
        } else if hi >= lo {
            (hi - lo, hi_neg)
        } else {
            (lo - hi, lo_neg)
        };
        if mag.is_zero() {
            return 0;
        }
        return round_u256_to_f64(mag, neg, lo_q);
    }
    // 差距 >= 150 位：lo 完全在 hi 的 53 位舍入窗口之下（hi 最多 106 位宽），
    // 对 RNE 无影响 → 直接舍入 hi
    round_u256_to_f64(U256::from_u128(hi_m), hi_neg, hi_p)
}

fn fma_f32_finite(a: u32, b: u32, c: u32) -> u32 {
    const EB: u32 = 8;
    const MB: u32 = 23;
    const MAXEXP: u64 = (1 << EB) - 1;
    const BIAS: i64 = (1 << (EB - 1)) - 1;
    let part = |bits: u32| -> (bool, u64, u64) {
        (
            (bits >> (EB + MB)) & 1 != 0,
            ((bits >> MB) & MAXEXP as u32) as u64,
            (bits & ((1 << MB) - 1)) as u64,
        )
    };
    let (sa, ea, ma) = part(a);
    let (sb, eb, mb) = part(b);
    let (sc, ec, mc) = part(c);
    let az = ea == 0 && ma == 0;
    let ai = ea == MAXEXP;
    let bz = eb == 0 && mb == 0;
    let bi = eb == MAXEXP;
    let cz = ec == 0 && mc == 0;
    let ci = ec == MAXEXP;
    let psign = sa ^ sb;
    let mk = |neg: bool| if neg { 1u32 << 31 } else { 0 };
    let inf = |neg: bool| mk(neg) | ((MAXEXP as u32) << MB);
    if (az && bi) || (ai && bz) {
        return 0xffc0_0000;
    }
    if ai || bi {
        if ci && sc != psign {
            return 0xffc0_0000;
        }
        return inf(psign);
    }
    if ci {
        return inf(sc);
    }
    if az || bz {
        if cz {
            return mk(psign & sc);
        }
        return c;
    }
    let eff = |e: u64, m: u64| -> (u128, i64) {
        if e == 0 {
            (m as u128, 1 - BIAS)
        } else {
            ((m | (1 << MB)) as u128, e as i64 - BIAS)
        }
    };
    let (ma_, ea_) = eff(ea, ma);
    let (mb_, eb_) = eff(eb, mb);
    let prod = ma_ * mb_;
    let p = ea_ + eb_ - 2 * MB as i64;
    if cz {
        // c 是 ±0：结果 = prod + (±0)；prod 非零时符号取 prod
        return round_u256_to_f32(U256::from_u128(prod), psign, p);
    }
    let (mc_, ec_) = eff(ec, mc);
    let q = ec_ - MB as i64;
    let (hi_m, hi_neg, hi_p, lo_m, lo_neg, lo_q) = if p >= q {
        (prod, psign, p, mc_, sc, q)
    } else {
        (mc_, sc, q, prod, psign, p)
    };
    let d = hi_p - lo_q;
    if d < 100 {
        let hi = U256::from_u128(hi_m).shl(d as u32);
        let lo = U256::from_u128(lo_m);
        let (mag, neg) = if hi_neg == lo_neg {
            (hi + lo, hi_neg)
        } else if hi >= lo {
            (hi - lo, hi_neg)
        } else {
            (lo - hi, lo_neg)
        };
        if mag.is_zero() {
            return 0;
        }
        return round_u256_to_f32(mag, neg, lo_q);
    }
    round_u256_to_f32(U256::from_u128(hi_m), hi_neg, hi_p)
}

fn round_u256_to_f32(mag: U256, neg: bool, k: i64) -> u32 {
    const EB: u32 = 8;
    const MB: u32 = 23;
    const MAXEXP: u64 = (1 << EB) - 1;
    const BIAS: i64 = (1 << (EB - 1)) - 1;
    let sbit = 1u32 << (EB + MB);
    let mk = |neg: bool| if neg { sbit } else { 0 };
    let (w, sticky, bits) = u256_top54(mag);
    if bits == 0 {
        return mk(neg);
    }
    let e = k + bits - 1;
    // 从 54 位窗口 w 取 top 24 位（隐藏 1 + 23 尾数），bit 24 是 round位（如果存在）
    // 用 54 位窗口：w bit53 = 隐藏位；要 MB+1=24 位 → 右移 (54-24)=30
    let drop = 54 - (MB + 1); // 30
    let top = (w >> drop) as u32; // 24 位
    let round_bit = (w >> (drop - 1)) & 1 != 0;
    let low_mask = (1u64 << (drop - 1)) - 1;
    let low = w & low_mask;
    let sticky_all = sticky || low != 0;
    if e < 1 - BIAS {
        let sh = (1 - BIAS - MB as i64) - (k + bits - 54);
        if sh <= 0 {
            return mk(neg) | ((w << (-sh) as u32) as u32);
        }
        if sh >= 54 {
            let half = 1u64 << 53;
            let q = if w > half || (w == half && sticky) {
                1
            } else {
                0
            };
            return mk(neg) | q;
        }
        let mut q = w >> sh;
        let rem = w & ((1u64 << sh) - 1);
        let half = 1u64 << (sh - 1);
        if rem > half || (rem == half && ((q & 1) == 1 || sticky)) {
            q += 1;
        }
        return mk(neg) | q as u32;
    }
    let mut m = top; // 24 位 (隐藏 1 + 23)
    if round_bit && (sticky_all || (m & 1) == 1) {
        m += 1;
    }
    let mut e = e;
    if m >= (1u32 << (MB + 1)) {
        m >>= 1;
        e += 1;
    }
    if e > BIAS {
        return mk(neg) | ((MAXEXP as u32) << MB);
    }
    mk(neg) | (((e + BIAS) as u32) << MB) | (m & ((1u32 << MB) - 1))
}

/// 0.57.0：按 FmaKind 把「a*b ± c」落到 f64 单舍入内核。
fn fma_apply64(kind: FmaKind, a: u64, b: u64, c: u64) -> u64 {
    match kind {
        FmaKind::Add => fma_f64_finite(a, b, c),
        FmaKind::Sub => fma_f64_finite(a, b, c ^ 0x8000_0000_0000_0000),
        FmaKind::NmAdd => {
            // -(a*b) + c = (-a)*b + c
            fma_f64_finite(a ^ 0x8000_0000_0000_0000, b, c)
        }
        FmaKind::NmSub => {
            // -(a*b) - c = (-a)*b + (-c)
            fma_f64_finite(a ^ 0x8000_0000_0000_0000, b, c ^ 0x8000_0000_0000_0000)
        }
    }
}

/// 0.57.0：按 FmaKind 把「a*b ± c」落到 f32 单舍入内核。
fn fma_apply32(kind: FmaKind, a: u32, b: u32, c: u32) -> u32 {
    let neg = 0x8000_0000u32;
    match kind {
        FmaKind::Add => fma_f32_finite(a, b, c),
        FmaKind::Sub => fma_f32_finite(a, b, c ^ neg),
        FmaKind::NmAdd => fma_f32_finite(a ^ neg, b, c),
        FmaKind::NmSub => fma_f32_finite(a ^ neg, b, c ^ neg),
    }
}

/// 0.63.0：打包 FMA3 的 128 位单半求值（0.57.0/0.58.0 行为不变，抽成纯函数供
/// 256 位形态对低/高两半各调一次，避免两份 lane 循环漂移）。
///
/// 语义：结果 lane = a×b ± c（按 `op2` 的低 nibble 定 kind；6/7 为 addsub/subadd，
/// 偶 lane 减/奇 lane 加由调用方传入的 128 位半内 lane 编号 0..3/0..1 决定——256 位
/// 每半的起点 lane 都是偶数，所以半内奇偶与全局一致）；NaN 按 (a,b,c) 顺序取第一个
/// 并 quiet（REG-015）；0×inf / inf−inf → x86 负 indefinite（REG-016）。
fn fma_packed_128(op2: u8, a: u128, b: u128, c: u128, is_sd: bool) -> u128 {
    let low = op2 & 0x0f;
    let is_addsub = matches!(low, 0x6 | 0x7);
    let is_subadd = low == 0x7;
    let kind = match (op2 >> 1) & 3 {
        0 => FmaKind::Add,
        1 => FmaKind::Sub,
        2 => FmaKind::NmAdd,
        _ => FmaKind::NmSub,
    };
    let lbits: u32 = if is_sd { 64 } else { 32 };
    let nlanes = if is_sd { 2 } else { 4 };
    let mask: u128 = if is_sd { u64::MAX as u128 } else { 0xffff_ffff };
    let mut out: u128 = 0;
    for lane in 0..nlanes {
        let sh = lane * lbits;
        let av = ((a >> sh) & mask) as u64;
        let bv = ((b >> sh) & mask) as u64;
        let cv = ((c >> sh) & mask) as u64;
        let mut picked: Option<u64> = None;
        for v128 in [a, b, c] {
            let v = ((v128 >> sh) & mask) as u64;
            let nan = if is_sd {
                (v & 0x7fff_ffff_ffff_ffff) > 0x7ff0_0000_0000_0000
            } else {
                ((v as u32) & 0x7fff_ffff) > 0x7f80_0000
            };
            if nan {
                picked = Some(if is_sd {
                    v | 0x0008_0000_0000_0000
                } else {
                    ((v as u32) | 0x0040_0000) as u64
                });
                break;
            }
        }
        // 0.58.0 真机探针：VFMADDSUB 偶 lane 减 / 奇 lane 加；VFMSUBADD 相反。
        let lane_kind = if is_addsub {
            let even = (lane & 1) == 0;
            if even != is_subadd {
                FmaKind::Sub
            } else {
                FmaKind::Add
            }
        } else {
            kind
        };
        let r = if let Some(q) = picked {
            q
        } else if is_sd {
            fma_apply64(lane_kind, av, bv, cv)
        } else {
            fma_apply32(lane_kind, av as u32, bv as u32, cv as u32) as u64
        };
        out |= ((r as u128) & mask) << sh;
    }
    out
}

// ---- 0.64.0 / WP3.7：VEX 0F38/0F3A 128 位单半纯函数 ----
// 256 位形态对低/高两半各调一次（每半的 lane 选择索引从 0 重新开始），
// 与 FVECT9 独立 Python 语义模型逐 lane 对齐；真机黑盒标定见 ADR 0064。

/// VPERMILPS 寄存器形式：data=vvvv、idx=rm，逐 32 位 lane 取 `idx & 3`。
fn vpermilps_reg_128(data: u128, idx: u128) -> u128 {
    let mut out = 0u128;
    for i in 0..4 {
        let sel = (((idx >> (32 * i)) & 3) as usize) * 32;
        out |= ((data >> sel) & 0xffff_ffff) << (32 * i);
    }
    out
}

/// VPERMILPD 寄存器形式：data=vvvv、idx=rm，逐 64 位 lane 取 `(idx >> 1) & 1`。
fn vpermilpd_reg_128(data: u128, idx: u128) -> u128 {
    let mut out = 0u128;
    for i in 0..2 {
        let sel = ((((idx >> (64 * i)) >> 1) & 1) as usize) * 64;
        out |= ((data >> sel) & 0xffff_ffff_ffff_ffff) << (64 * i);
    }
    out
}

/// VPERMILPS imm8 形式：源=rm，lane i 取 `imm8[2i+1:2i]`。
fn vpermilps_imm_128(src: u128, imm: u8) -> u128 {
    let mut out = 0u128;
    for i in 0..4 {
        let sel = (((imm >> (2 * i)) & 3) as usize) * 32;
        out |= ((src >> sel) & 0xffff_ffff) << (32 * i);
    }
    out
}

/// VPERMILPD imm8 形式：源=rm，lane i 取 `imm8[i]`（bit stride=1，非 2）。
fn vpermilpd_imm_128(src: u128, imm: u8) -> u128 {
    let mut out = 0u128;
    for i in 0..2 {
        let sel = (((imm >> i) & 1) as usize) * 64;
        out |= ((src >> sel) & 0xffff_ffff_ffff_ffff) << (64 * i);
    }
    out
}

/// VBLENDPS/VBLENDPD：lane i 取 `b` 当 `imm8[i]=1`，否则取 `a`（PS/PD 均 bit stride=1）。
fn vblend_imm_128(a: u128, b: u128, imm: u8, bits: u32) -> u128 {
    let n = 128 / bits as usize;
    let mask = if bits == 64 {
        0xffff_ffff_ffff_ffffu128
    } else {
        0xffff_ffffu128
    };
    let mut out = 0u128;
    for i in 0..n {
        let sh = bits as usize * i;
        let v = if (imm >> i) & 1 != 0 { b } else { a };
        out |= ((v >> sh) & mask) << sh;
    }
    out
}

/// VTESTPS/VTESTPD 单半标志：返回 `(CF, ZF)`。
/// `ZF=1` 当且仅当所有参与 lane 无 `(a_sign & b_sign)`；
/// `CF=1` 当且仅当所有参与 lane 无 `((~a_sign) & b_sign)`。
fn vtest_flags_128(a: u128, b: u128, bits: u32) -> (bool, bool) {
    let sign = 1u128 << (bits - 1);
    let mask = (1u128 << bits) - 1;
    let n = 128 / bits as usize;
    let (mut cf, mut zf) = (true, true);
    for i in 0..n {
        let sh = bits as usize * i;
        let av = (a >> sh) & mask;
        let bv = (b >> sh) & mask;
        if (av & bv) & sign != 0 {
            zf = false;
        }
        if ((!av) & bv) & sign != 0 {
            cf = false;
        }
    }
    (cf, zf)
}

/// 0.65.0：VPERMD 全局 8 选 1（data=rm，idx=vvvv，每 lane 取 idx&7）。
fn avx2_vpermd(idx_lo: u128, idx_hi: u128, data_lo: u128, data_hi: u128) -> (u128, u128) {
    let data = [data_lo, data_hi];
    let idx = [idx_lo, idx_hi];
    let mut out = [0u128; 2];
    for h in 0..2 {
        let mut v = 0u128;
        for i in 0..4 {
            let sel = ((idx[h] >> (32 * i)) & 7) as usize;
            let lane = (data[sel / 4] >> (32 * (sel % 4))) & 0xffff_ffff;
            v |= lane << (32 * i);
        }
        out[h] = v;
    }
    (out[0], out[1])
}

/// 0.65.0：VPERMQ 从 256 位源的 4 个 qword 中选；低半用 imm[3:0]、高半用 imm[7:4]。
fn avx2_vpermq(src_lo: u128, src_hi: u128, imm: u8) -> (u128, u128) {
    let words = [src_lo, src_hi];
    let q = |sel: usize| -> u128 { (words[sel / 2] >> (64 * (sel % 2))) & 0xffff_ffff_ffff_ffff };
    let lo = q((imm & 3) as usize) | (q(((imm >> 2) & 3) as usize) << 64);
    let hi = q(((imm >> 4) & 3) as usize) | (q(((imm >> 6) & 3) as usize) << 64);
    (lo, hi)
}

/// 0.65.0：VPERM2I128 两半选择；imm[3]/[7] 清零，imm[2]/[6] 忽略。
fn avx2_vperm2i128(a_lo: u128, a_hi: u128, b_lo: u128, b_hi: u128, imm: u8) -> (u128, u128) {
    let table = [a_lo, a_hi, b_lo, b_hi];
    let lo = if imm & 0x08 != 0 {
        0
    } else {
        table[(imm & 3) as usize]
    };
    let hi = if imm & 0x80 != 0 {
        0
    } else {
        table[((imm >> 4) & 3) as usize]
    };
    (lo, hi)
}

/// 0.65.0：VPBLENDD 单个 128 位半逐 dword 混合（imm8[i]=1 取 b）。
fn avx2_vpblendd_128(a: u128, b: u128, imm: u8) -> u128 {
    let mut out = 0u128;
    for i in 0..4 {
        let mask = 0xffff_ffffu128 << (32 * i);
        out |= if (imm >> i) & 1 != 0 {
            b & mask
        } else {
            a & mask
        };
    }
    out
}

/// 0.65.0：VPBROADCASTB/W/D/Q 与 VBROADCASTI128 的广播填充。
fn avx2_broadcast(word: u128, width: u32, l: bool) -> (u128, u128) {
    let mask = if width == 128 {
        u128::MAX
    } else {
        (1u128 << width) - 1
    };
    let w = word & mask;
    let mut v = 0u128;
    for i in 0..(128 / width) {
        v |= w << (width * i);
    }
    (v, if l { v } else { 0 })
}

/// 0.66.0：AVX2 变量移位单个 128 位半（op=0x45 逻辑右移、0x46 算术右移、0x47 左移）。
fn avx2_varshift_128(data: u128, count: u128, op: u8, bits: u32) -> u128 {
    let lane_mask = (1u128 << bits) - 1;
    let mut out = 0u128;
    for i in 0..(128 / bits) {
        let d = (data >> (bits * i)) & lane_mask;
        let c = (count >> (bits * i)) & lane_mask;
        let v = match op {
            0x47 => {
                if c >= bits as u128 {
                    0
                } else {
                    (d << c) & lane_mask
                }
            }
            0x45 => {
                if c >= bits as u128 {
                    0
                } else {
                    d >> c
                }
            }
            0x46 => {
                let shift = c.min((bits - 1) as u128) as u32;
                if bits == 32 {
                    ((d as u32 as i32) >> shift) as u32 as u128
                } else {
                    ((d as u64 as i64) >> shift) as u64 as u128
                }
            }
            _ => unreachable!("avx2_varshift_128 仅接受 0x45/0x46/0x47"),
        };
        out |= v << (bits * i);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use panopt_core::budget::Budget;
    use panopt_core::memprot::Prot;

    fn setup(code: &[u8]) -> (Cpu, GuestMemory) {
        let mut m = GuestMemory::new(0x1000_0000, 0x1000_0000);
        m.map(0x1000, 0x4000, Prot::RWX, "code").unwrap();
        m.write(0x1000, code).unwrap();
        m.map(0x8000, 0x1000, Prot::RW, "stack").unwrap();
        let mut c = Cpu::new();
        c.rip = 0x1000;
        c.regs[RSP] = 0x8800;
        (c, m)
    }

    fn run(code: &[u8]) -> (Cpu, GuestMemory, Step) {
        let (mut c, mut m) = setup(code);
        let mut meter = BudgetMeter::new(Budget {
            fuel: 1000,
            wall_ms: 10_000,
            mem_bytes: 1 << 20,
        });
        let (_, s) = c.run(&mut m, &mut meter, 100);
        (c, m, s)
    }

    #[test]
    fn mov_imm64_and_halt() {
        // 48 B8 imm64; F4
        let mut code = vec![0x48, 0xB8];
        code.extend_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        code.push(0xF4);
        let (c, _, s) = run(&code);
        assert_eq!(s, Step::Halt);
        assert_eq!(c.regs[RAX], 0x1122_3344_5566_7788);
    }

    #[test]
    fn arithmetic_and_flags() {
        // xor eax,eax(31 C0) ; mov ecx, 5 (B9 05000000) ; sub eax,ecx (29 C8) ; cmp eax, 0 (83 F8 00) ; hlt
        let code = [
            0x31, 0xC0, 0xB9, 0x05, 0, 0, 0, 0x29, 0xC8, 0x83, 0xF8, 0x00, 0xF4,
        ];
        let (c, _, s) = run(&code);
        assert_eq!(s, Step::Halt);
        assert_eq!(c.regs[RAX] as i64, -5i64 as u32 as i64);
        assert!(c.flag(CF) || c.flag(SF));
    }

    #[test]
    fn conditional_jump_taken_and_not_taken() {
        // xor eax,eax ; jnz +2 (75 02) ; mov eax,1 (B8 01000000) ; hlt
        // 若 jnz 不跳转，会执行 mov eax,1
        let code = [0x31, 0xC0, 0x75, 0x02, 0xB8, 0x01, 0, 0, 0, 0xF4];
        let (c, _, s) = run(&code);
        assert_eq!(s, Step::Halt);
        assert_eq!(c.regs[RAX], 1, "ZF=1 时 jnz 不应跳转，但也不该跳过 mov");
    }

    #[test]
    fn memory_write_read_via_mov() {
        // mov rax, 0x2000 ; mov qword [rax], 0x4142 (48 C7 00 42410000) ; mov rbx,[rax] (48 8B 18) ; hlt
        let mut code = vec![0x48, 0xB8];
        code.extend_from_slice(&0x2000u64.to_le_bytes());
        code.extend_from_slice(&[0x48, 0xC7, 0x00, 0x42, 0x41, 0x00, 0x00]);
        code.extend_from_slice(&[0x48, 0x8B, 0x18, 0xF4]);
        let (c, _, s) = run(&code);
        assert_eq!(s, Step::Halt);
        assert_eq!(c.regs[RBX], 0x4142);
    }

    #[test]
    fn call_ret_roundtrip() {
        // call +3 (E8 03000000) ; hlt ; (子程序) mov eax,7 (B8 07...) ; ret(C3)
        let code = [0xE8, 0x01, 0, 0, 0, 0xF4, 0xB8, 0x07, 0, 0, 0, 0xC3];
        let (c, _, s) = run(&code);
        assert_eq!(c.regs[RAX], 7);
        assert_eq!(s, Step::Halt);
    }

    #[test]
    fn abi_stub_returns_apicall() {
        // call +1 (E8 01000000) 目标 0x1006 = CC <id=42> ; hlt
        let code = [0xE8, 0x01, 0, 0, 0, 0x90, 0xCC, 0x2A, 0, 0, 0, 0xF4];
        let (c, _, s) = run(&code);
        assert_eq!(
            s,
            Step::ApiCall {
                api_id: 42,
                ret_addr: 0x1005
            }
        );
        assert_eq!(c.rip, 0x1005);
    }

    #[test]
    fn syscall_dispatches_number_from_rax() {
        // mov eax,60 (B8 3C000000) ; syscall (0F 05)
        let code = [0xB8, 0x3C, 0, 0, 0, 0x0F, 0x05];
        let (_, _, s) = run(&code);
        assert_eq!(s, Step::Syscall { number: 60 });
    }

    #[test]
    fn rdtsc_is_deterministic() {
        let code = [0x0F, 0x31, 0xF4];
        let (a, _, _) = run(&code);
        let (b, _, _) = run(&code);
        assert_eq!(a.regs[RAX], b.regs[RAX]);
        assert_eq!(a.regs[RDX], b.regs[RDX]);
        assert_eq!(a.regs[RAX], 0x5678_9abc);
    }

    #[test]
    fn cpuid_returns_fixed_vendor() {
        let code = [0x0F, 0xA2, 0xF4];
        let (c, _, s) = run(&code);
        assert_eq!(s, Step::Halt);
        assert_eq!(c.regs[RBX] as u32, 0x756e_6547);
    }

    #[test]
    fn rip_relative_addressing() {
        // lea rax, [rip+0x10] (48 8D 05 10000000) ; hlt
        let code = [0x48, 0x8D, 0x05, 0x10, 0, 0, 0, 0xF4];
        let (c, _, s) = run(&code);
        assert_eq!(s, Step::Halt);
        assert_eq!(c.regs[RAX], 0x1000 + 7 + 0x10);
    }

    #[test]
    fn write_then_exec_surfaces_from_memory() {
        let (mut c, mut m) = setup(&[0xF4]);
        m.set_prot(0x1000, 0x1000, Prot::RW).unwrap();
        m.write(0x1000, &[0x90, 0xF4]).unwrap();
        m.set_prot(0x1000, 0x1000, Prot::RX).unwrap();
        let mut meter = BudgetMeter::new(Budget::quick());
        let (_, s) = c.run(&mut m, &mut meter, 10);
        assert_eq!(s, Step::Halt);
        assert_eq!(m.wx_hits().len(), 1, "取指必须暴露写后执行");
    }

    #[test]
    fn unknown_opcode_is_fault_not_panic() {
        let (c, _, s) = run(&[0xD6, 0xF4]); // SALC，未实现
        assert!(matches!(s, Step::Fault(_)));
        assert_eq!(c.rip, 0x1000, "出错时 rip 不推进，便于诊断");
    }

    #[test]
    fn nonexec_page_is_fault() {
        let mut m = GuestMemory::new(0x1000_0000, 0x1000);
        m.map(0x1000, 0x1000, Prot::RW, "data").unwrap();
        m.write(0x1000, &[0x90]).unwrap();
        let mut c = Cpu::new();
        c.rip = 0x1000;
        assert!(matches!(c.step(&mut m), Step::Fault(_)));
    }

    /// REG-010：`mov bh, 0x22` 必须写 RBX 的 bits 8..15，不是 RDI 低字节。
    /// 由 0.16.0 的 Unicorn 差分 case `mov_al_bh` 发现（语义档 regs[3]/regs[7] 分叉）。
    #[test]
    fn reg_010_high_byte_registers_are_bits_8_to_15() {
        // mov al, 0x11 ; mov bh, 0x22 ; hlt
        let (c, _, s) = run(&[0xB0, 0x11, 0xB7, 0x22, 0xF4]);
        assert_eq!(s, Step::Halt);
        assert_eq!(c.regs[RAX] & 0xff, 0x11, "AL 是 RAX 低字节");
        assert_eq!((c.regs[RBX] >> 8) & 0xff, 0x22, "BH 是 RBX 的 bits 8..15");
        assert_eq!(c.regs[RBX] & 0xff, 0, "BH 不得污染 BL");
        assert_eq!(c.regs[7], 0, "BH 不得写到 RDI");
    }

    /// REG-011：`exec_xmm_lane_op` 写回前必须把闭包结果 mask 到 lane 宽度。
    ///
    /// 缺陷：0.36.0 初版写回是 `out |= op(a, b) << shift`（无 mask）。PMULLW
    /// 的 16 位 lane 乘积是 32 位值，例如 lane0 的 `0x8000 * 0x0002 = 0x10000`
    /// 多出 bit16，左移后落进 lane1 的 bit0，把相邻 lane 的 0 污染成 1。
    /// 由 0.36.0 的 Unicorn 真后端差分与独立语义计算器发现，修复为
    /// `out |= (op(a, b) & mask) << shift`（ADR 0034 / AC-44）。
    ///
    /// 本测试只钉死「lane 隔离」这一条：lane0/lane1 各自 0x8000*0x0002 的结果
    /// 必须是 0x0000/0x0000，不得出现来自相邻 lane 溢出的高位。
    #[test]
    fn reg_011_xmm_lane_op_masks_result_to_lane_width() {
        // movabs rdx, data_addr ; movdqu xmm0,[rdx] ; movdqu xmm1,[rdx+16]
        // pmullw xmm0,xmm1 ; movd eax,xmm0 ; hlt
        const DATA: u64 = 0x9000;
        let mut code = vec![0x48, 0xBA];
        code.extend_from_slice(&DATA.to_le_bytes()); // movabs rdx, data_addr
        code.extend_from_slice(&[
            0xF3, 0x0F, 0x6F, 0x02, // movdqu xmm0, [rdx]      ← A
            0xF3, 0x0F, 0x6F, 0x4A, 0x10, // movdqu xmm1, [rdx+0x10] ← B
            0x66, 0x0F, 0xD5, 0xC1, // pmullw xmm0, xmm1
            0x66, 0x0F, 0x7E, 0xC0, // movd eax, xmm0
            0xF4, // hlt
        ]);
        // A：lane0=0x8000、lane1=0x8000（其余 lane 为 0）
        // B：lane0=0x0002、lane1=0x0002
        // 每 lane 有符号乘积 0x8000*0x0002 = 0x10000 → 取低 16 位为 0x0000。
        // 若写回未 mask，lane0 的 0x10000 会污染 lane1 的 bit0。
        let a = 0x0000_0000_0000_0000_0000_0000_8000_8000u128;
        let b = 0x0000_0000_0000_0000_0000_0000_0002_0002u128;
        let (mut c, mut m) = setup(&code);
        m.map(0x9000, 0x1000, Prot::RW, "data").unwrap();
        m.write(DATA, &a.to_le_bytes()).unwrap();
        m.write(DATA + 0x10, &b.to_le_bytes()).unwrap();

        let mut meter = BudgetMeter::new(Budget::quick());
        let (_, s) = c.run(&mut m, &mut meter, 100);
        assert_eq!(s, Step::Halt, "REG-011 样本必须正常停机");

        // lane0 与 lane1 都必须是 0x0000：lane1 的 bit0 不得被相邻 lane 的溢出置 1。
        assert_eq!(
            c.xmm[0] & 0xffff,
            0x0000,
            "lane0 的 0x8000*0x0002 低 16 位必须是 0"
        );
        assert_eq!(
            (c.xmm[0] >> 16) & 0xffff,
            0x0000,
            "lane1 不得被 lane0 的 32 位乘积高位污染（bit16 必须为 0）"
        );
        // 若未 mask，bit16 会被置 1：
        assert_eq!(
            c.xmm[0] & 0x0001_0000,
            0,
            "REG-011：写回未 mask 到 lane 宽度会让 lane1 的 bit0 被置 1"
        );
    }
}
