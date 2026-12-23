//! # panopt-cpu
//!
//! 客户机执行层：稀疏页虚拟内存、x86-64 子集解释器、可替换 CPU 后端。
//! 零外部依赖、禁止 `unsafe`；所有不可信输入都在 `panopt-core::reader` 的有界视图里解码。

#![forbid(unsafe_code)]

pub mod backend;
pub mod conclusions;
pub mod differential;
pub mod foreign;
pub mod memory;
pub mod replay;
pub mod x86;
mod x87;

pub use backend::{CpuBackend, Interpreted};
pub use memory::{GuestMemory, MemError, Snapshot, WriteThenExec};
pub use x86::{Cpu, Step};

/// 一次完整客户机运行的结果，供 `panopt-os` 产出轨迹。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunEnd {
    Halted,
    AbiCall { api_id: u32 },
    Syscall { number: u64 },
    Fault(String),
    BudgetExhausted,
}
