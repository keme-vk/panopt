//! # panopt-os
//!
//! 客户机 OS ABI 层：把「一个可执行文件」变成「一条可复现的行为轨迹」。
//!
//! **宿主 OS 完全不参与加载与执行**。PE 的节映射 / IAT 重定位、ELF 的 PT_LOAD 映射、
//! 初始栈构造、Windows API 与 Linux syscall 分发，全部在 `panopt_cpu::GuestMemory`
//! 这个纯用户态结构里完成。因此 Linux 宿主能跑 PE、Windows 宿主能跑 ELF —— 这正是
//! 需求②「双向跨平台」成立的原因，也是它与 Wine / WSL1 / QEMU user mode 的分水岭。
//!
//! 模块分层：
//! - [`abi`]        ：API / syscall 元数据表与「与 OS 无关」的能力标签
//! - [`loader`]     ：PE / ELF 加载，产出可执行的 [`Loaded`]
//! - [`emulation`]  ：解释执行 → ABI 分发 → 轨迹 → 写后执行 dump → 判定输入
//! - [`trace`]      ：统一事件流、CAPE JSON 导出、API 覆盖率
//! - [`environment`]：驻留内存的伪 VFS / 注册表 / 网络 / 进程表，绝不落宿主盘
//! - [`fixtures`]   ：12 个无害但有真实行为轨迹的合成 PoC，供 CI 回归

#![forbid(unsafe_code)]

pub mod abi;
pub mod emulation;
pub mod environment;
pub mod fixtures;
pub mod loader;
pub mod trace;

pub use emulation::{EmulationDetail, Emulator, EmulatorConfig, MemoryDump};
pub use environment::{Environment, SpoofConfig};
pub use loader::{load, load_bytes, LoadError, Loaded};
pub use trace::Trace;
