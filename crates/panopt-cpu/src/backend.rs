//! CPU 后端抽象（P3 · S3.1）：解释器是默认后端，未来可换 icicle-emu / Unicorn / WHP。
//! 契约保持稳定，因此换后端时上层 `panopt-os` 与全部单测原样复用。

use crate::memory::GuestMemory;
use crate::x86::{Cpu, Step};

pub trait CpuBackend: Send + Sync {
    fn name(&self) -> &'static str;
    fn step(&mut self, cpu: &mut Cpu, mem: &mut GuestMemory) -> Step;
}

/// 内置的 x86-64 子集解释器后端。
#[derive(Debug, Default, Clone)]
pub struct Interpreted {
    pub steps: u64,
}

impl CpuBackend for Interpreted {
    fn name(&self) -> &'static str {
        "interpreted-x86_64"
    }
    fn step(&mut self, cpu: &mut Cpu, mem: &mut GuestMemory) -> Step {
        self.steps += 1;
        cpu.step(mem)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use panopt_core::memprot::Prot;

    #[test]
    fn backend_is_replaceable_and_counted() {
        let mut m = GuestMemory::new(0x1000_0000, 0x1000);
        m.map(0x1000, 0x1000, Prot::RWX, "code").unwrap();
        m.write(0x1000, &[0x90, 0xF4]).unwrap();
        let mut cpu = Cpu::new();
        cpu.rip = 0x1000;
        let mut b = Interpreted::default();
        assert_eq!(b.name(), "interpreted-x86_64");
        assert_eq!(b.step(&mut cpu, &mut m), Step::Ok);
        assert_eq!(b.step(&mut cpu, &mut m), Step::Halt);
        assert_eq!(b.steps, 2);
    }
}
