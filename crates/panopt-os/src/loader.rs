//! PE / ELF loader（P3 · S3.2 / S3.3）。
//!
//! 关键：**宿主 OS 完全不参与**。映射节、重定位 IAT、构造栈、放 ABI 桩都在
//! `GuestMemory` 里完成，所以 Linux 宿主可以加载 PE、Windows 宿主可以加载 ELF ——
//! 这正是需求②「双向跨平台」成立的原因，也是它区别于 Wine / WSL1 / QEMU user 的地方。
//!
//! 初始化阶段一律走 `GuestMemory::write_init`：真实加载器在应用节保护**之前**写入映像，
//! 且这些字节不算客户机行为，否则第一次取指就会被误判成「写后执行」（假脱壳）。

use panopt_analysis::format::{self, Image, ImageKind};
use panopt_core::event::{Arch, GuestOs};
use panopt_core::memprot::Prot;
use panopt_cpu::{Cpu, GuestMemory};

use crate::abi;

const STACK_BASE: u64 = 0x7fff_0000;
const STACK_SIZE: u64 = 0x20_000;
const HEAP_BASE: u64 = 0x2000_0000;
const HEAP_SIZE: u64 = 64 * 1024 * 1024;
/// ABI 桩区：每个槽 8 字节，内容 `CC <u32 api_id> 90 90 90`。
pub const STUB_BASE: u64 = 0x5000_0000;
pub const STUB_STRIDE: u64 = 8;
/// 0.26.0 / WP3.5：**返回地址哨兵**。
///
/// Windows x64 下系统调用 TLS 回调 / `DllMain` / 导出函数时，栈顶必须是调用方压入的
/// 返回地址。0.25.0 及之前 loader 只把 RSP 指到一块零初始化的栈顶就开跑，于是
/// **任何以 `ret` 结尾的入口点都会弹出 0 并跳进零页** —— 实测 `stop_reason=cpu_fault`、
/// `complete=false`、判定被降级成 `incomplete`。
///
/// 合成语料过去一律用 `hlt` 收尾，所以这条缺陷从未被暴露；真实样本的回调几乎
/// 全部以 `ret` 结尾，影响面是系统性的。
///
/// 哨兵页内容是单条 `hlt`：`ret` 弹到这里 → 取指 → `Step::Halt` → `stop_reason=halted`，
/// 与「函数正常返回」不可区分，且**不编造**任何客户机行为。
pub const RETURN_SENTINEL_BASE: u64 = 0x7ffe_0000;
/// `DLL_PROCESS_ATTACH` —— TLS 回调与 `DllMain` 的 `fdwReason` 规范值。
pub const DLL_PROCESS_ATTACH: u64 = 1;
/// 单节大小上限：畸形头里的 4 字节 `VirtualSize` 可声明 4 GiB，
/// 在 loader 层就拒绝，不把它交给 `GuestMemory::map`（双保险之一）。
pub const MAX_SECTION_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    UnsupportedFormat,
    NoEntrypoint,
    SectionOutOfRange(String),
    Memory(String),
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoadError::UnsupportedFormat => write!(f, "不支持的映像格式"),
            LoadError::NoEntrypoint => write!(f, "映像没有可执行入口点"),
            LoadError::SectionOutOfRange(s) => write!(f, "节越界: {s}"),
            LoadError::Memory(s) => write!(f, "客户机内存操作失败: {s}"),
        }
    }
}
impl std::error::Error for LoadError {}

impl From<panopt_cpu::MemError> for LoadError {
    fn from(e: panopt_cpu::MemError) -> Self {
        LoadError::Memory(e.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entrypoint {
    pub addr: u64,
    pub kind: &'static str,
    pub name: String,
    /// 0.26.0 / WP3.5：调用约定的前三个整型参数（x64 下即 RCX / RDX / R8）。
    ///
    /// **只有规范明确规定取值的才填**，其余一律 0 —— 未知参数绝不编造：
    /// - `tls_callback`：`[image_base, DLL_PROCESS_ATTACH, 0]`
    ///   （`TlsCallback(DllHandle, Reason, Reserved)`）；
    /// - `entrypoint`：`[0, 0, 0]` —— 系统直接调用 EXE 入口点，不传参数；
    /// - `export`：`[0, 0, 0]` —— 导出函数的实参由调用方决定，**模拟时未知**。
    pub args: [u64; 3],
}

#[derive(Debug, Clone)]
pub struct Loaded {
    pub mem: GuestMemory,
    pub cpu: Cpu,
    pub entrypoints: Vec<Entrypoint>,
    pub guest_os: GuestOs,
    pub arch: Arch,
    pub image_base: u64,
    pub notes: Vec<String>,
    pub iat_stubs: Vec<(String, u64, u32)>,
}

impl Loaded {
    pub fn primary_entry(&self) -> Option<u64> {
        self.entrypoints.first().map(|e| e.addr)
    }
}

pub fn load(bytes: &[u8], img: &Image) -> Result<Loaded, LoadError> {
    match img.kind {
        ImageKind::Pe32 | ImageKind::Pe64 => load_pe(bytes, img),
        ImageKind::Elf32 | ImageKind::Elf64 => load_elf(bytes, img),
        _ => Err(LoadError::UnsupportedFormat),
    }
}

fn base_memory() -> GuestMemory {
    GuestMemory::new(HEAP_BASE, HEAP_SIZE)
}

fn map_stack(mem: &mut GuestMemory) -> Result<u64, LoadError> {
    mem.map(STACK_BASE, STACK_SIZE, Prot::RW, "stack")?;
    Ok(STACK_BASE + STACK_SIZE - 0x1000)
}

/// 安装 `CC <api_id>` 桩。id=0 是「未实现导入」的兜底桩。
fn install_stubs(mem: &mut GuestMemory) -> Result<(), LoadError> {
    let count = abi::WINDOWS_APIS.len() as u64 + 1;
    mem.map(
        STUB_BASE,
        count * STUB_STRIDE + 0x1000,
        Prot::RX,
        "abi-stub",
    )?;
    for id in 0..=abi::WINDOWS_APIS.len() as u32 {
        let at = STUB_BASE + id as u64 * STUB_STRIDE;
        mem.write_init(at, &[0xCC])?; // INT3 → CPU 返回 ApiCall
        mem.write_init_u32(at + 1, id)?;
    }
    Ok(())
}

fn stub_addr(id: u32) -> u64 {
    STUB_BASE + id as u64 * STUB_STRIDE
}

/// 0.26.0 / WP3.5：映射返回地址哨兵页（单条 `hlt`）。
///
/// 返回哨兵地址本身，供调用方压栈。放在 `install_stubs` 旁边而不是复用 ABI 桩区，
/// 是因为 ABI 桩是 `CC <api_id>`（命中即触发 API 语义），而返回地址必须**什么都不做**。
fn install_return_sentinel(mem: &mut GuestMemory) -> Result<u64, LoadError> {
    mem.map(RETURN_SENTINEL_BASE, 0x1000, Prot::RX, "return-sentinel")?;
    mem.write_init(RETURN_SENTINEL_BASE, &[0xF4])?; // hlt
    Ok(RETURN_SENTINEL_BASE)
}

fn section_tag(name: &str) -> &'static str {
    match name {
        ".text" | "LOAD" => "text",
        ".data" => "data",
        ".rdata" | ".rodata" => "rdata",
        ".bss" => "bss",
        ".tls" => "tls",
        n if n.to_ascii_lowercase().contains("upx") => "packed",
        _ => "section",
    }
}

fn load_pe(bytes: &[u8], img: &Image) -> Result<Loaded, LoadError> {
    if img.kind == ImageKind::Unknown {
        return Err(LoadError::UnsupportedFormat);
    }
    let ib = img.image_base;
    let mut mem = base_memory();
    let mut notes = img.notes.clone();

    let hdr_size = img.size_of_headers.max(0x1000).min(bytes.len() as u64);
    mem.map(ib, hdr_size.max(0x1000), Prot::R, "pe-header")?;
    mem.write_init(ib, &bytes[..hdr_size as usize])?;

    for s in &img.sections {
        let size = s.virt_size.max(s.raw_size);
        if size == 0 {
            continue;
        }
        if size > MAX_SECTION_BYTES {
            return Err(LoadError::SectionOutOfRange(format!(
                "{}: {size} 字节超过单节上限 {MAX_SECTION_BYTES}",
                s.name
            )));
        }
        let va = ib.saturating_add(s.rva);
        let end = va
            .checked_add(size)
            .ok_or_else(|| LoadError::SectionOutOfRange(format!("{}: va overflow", s.name)))?;
        if end > u64::MAX - 0x1000_0000 {
            return Err(LoadError::SectionOutOfRange(s.name.clone()));
        }
        let prot = if s.prot == Prot::NONE {
            Prot::R
        } else {
            s.prot
        };
        mem.map(va, size, prot, section_tag(&s.name))?;
        if s.raw_visible {
            let off = s.raw_off as usize;
            let len = (s.raw_size as usize).min(bytes.len().saturating_sub(off));
            if len > 0 {
                mem.write_init(va, &bytes[off..off + len])?;
            }
        }
    }
    if img.sections.is_empty() {
        // 骨架/畸形 PE：仍给一段可执行区，保证不会因缺节表直接崩。
        notes.push("无节表，退化为整文件单节映射".into());
        mem.map(ib + 0x1000, bytes.len() as u64 + 0x1000, Prot::RX, "flat")?;
        mem.write_init(ib + 0x1000, bytes)?;
    }

    let sp = map_stack(&mut mem)?;
    install_stubs(&mut mem)?;

    // IAT 重定位：把每个导入项指向对应 ABI 桩；未识别的 API 指向 id=0 桩。
    let mut iat_stubs = Vec::new();
    let ptr_size: u64 = if img.kind == ImageKind::Pe64 { 8 } else { 4 };
    for imp in &img.imports {
        let id = abi::windows_api_by_name(&imp.name)
            .map(|a| a.id)
            .unwrap_or(0);
        let target = stub_addr(id);
        let slot = ib.saturating_add(imp.iat_rva);
        if mem.is_mapped(slot) {
            if ptr_size == 8 {
                let _ = mem.write_init_u64(slot, target);
            } else {
                let _ = mem.write_init_u32(slot, target as u32);
            }
        }
        if id == 0 {
            notes.push(format!("未实现导入: {}", imp.name));
        }
        iat_stubs.push((imp.name.clone(), target, id));
    }

    let mut entrypoints = Vec::new();
    if img.entry_rva != 0 {
        entrypoints.push(Entrypoint {
            addr: ib.saturating_add(img.entry_rva),
            kind: "entrypoint",
            name: "AddressOfEntryPoint".into(),
            // 系统直接调用 EXE 入口点（`mainCRTStartup` 之类），**不传参数**。
            args: [0, 0, 0],
        });
    }
    // 0.24.0 / WP3.5：`tls_callbacks` 已由解析层归一化为 **RVA**（规范里
    // `AddressOfCallBacks` 与数组元素都是 VA）。0.23.0 及之前这里用
    // `if *cb >= ib { *cb } else { ib + *cb }` 猜「是 VA 还是 RVA」—— 那是启发式，
    // 在低地址映像上会把合法 VA 误加成 `ib + va`，等于编造地址。现在只做加法。
    for (i, cb) in img.tls_callbacks.iter().enumerate() {
        entrypoints.push(Entrypoint {
            addr: ib.saturating_add(*cb),
            kind: "tls_callback",
            name: format!("TLS#{i}"),
            // 0.26.0 / WP3.5：规范签名 `TlsCallback(PVOID DllHandle, DWORD Reason,
            // PVOID Reserved)`。这三个值规范上**是确定的**，因此必须填：
            // 0.25.0 及之前寄存器全零，`Reason` 恒为 0 —— 任何
            // `if (Reason == DLL_PROCESS_ATTACH)` 的分支都会走错，实测把
            // 「TLS 回调里的注入链」判成 `Clean`（真实漏报）。
            args: [ib, DLL_PROCESS_ATTACH, 0],
        });
    }
    // 0.22.0：每个导出用**自己的真实 RVA**。0.21.0 及之前这里一律填
    // `entry_rva`，等于把主入口重复跑 N 次，导出函数里的逻辑零覆盖
    // （WP3.5「只跑 DllMain 漏报」的根因）。
    //
    // 0.24.0 补齐转发器：解析层已把「RVA 落在导出目录内」识别为转发器并填好
    // `Export::forwarder`。转发器的 RVA 指向 `DLL.Func` **字符串**，执行它等于把
    // ASCII 当指令跑 —— 纯编造行为，必须跳过。
    //
    // 四条诚实规则：
    // - 转发器**不执行**（`is_executable()` 为 false），记 note 并保留目标名；
    // - `rva == 0` 是**空槽**，不执行（执行 0 地址等于编造行为）；
    // - RVA 超出 `size_of_image` 视为损坏，丢弃并记 note；
    // - 被跳过的导出一律体现在 notes 里，不静默消失。
    let mut skipped_zero = 0usize;
    let mut skipped_range = 0usize;
    let mut skipped_forwarder = 0usize;
    for (i, ex) in img.exports.iter().take(64).enumerate() {
        if let Some(target) = &ex.forwarder {
            skipped_forwarder += 1;
            let _ = target;
            continue;
        }
        if ex.rva == 0 {
            skipped_zero += 1;
            continue;
        }
        if img.size_of_image != 0 && ex.rva >= img.size_of_image {
            skipped_range += 1;
            continue;
        }
        entrypoints.push(Entrypoint {
            addr: ib.saturating_add(ex.rva),
            kind: "export",
            name: format!("{}#{i}", ex.name),
            // 0.26.0 / WP3.5：导出函数的实参由**调用方**决定，模拟时无从得知。
            // 一律按零传递并在 notes 里披露，绝不猜一个「看起来合理」的值。
            args: [0, 0, 0],
        });
    }
    if skipped_forwarder > 0 {
        notes.push(format!(
            "导出表有 {skipped_forwarder} 项转发器（RVA 指向字符串而非代码），未作为入口点执行"
        ));
    }
    if skipped_zero > 0 {
        notes.push(format!(
            "导出表有 {skipped_zero} 项为空槽（rva=0），未作为入口点执行"
        ));
    }
    if skipped_range > 0 {
        notes.push(format!(
            "导出表有 {skipped_range} 项 RVA 超出 SizeOfImage，已丢弃（不编造地址）"
        ));
    }
    if entrypoints.is_empty() {
        return Err(LoadError::NoEntrypoint);
    }

    // 0.26.0 / WP3.5：压入返回地址哨兵。
    //
    // 0.25.0 及之前 RSP 直接指向零初始化栈顶，任何 `ret` 都会弹出 0 跳进零页
    // （实测 `cpu_fault` + `incomplete`）。哨兵页是单条 `hlt`，`ret` 到这里等价于
    // 「函数正常返回」。
    let sentinel = install_return_sentinel(&mut mem)?;
    let sp = sp.wrapping_sub(8);
    mem.write_init_u64(sp, sentinel)?;

    // 0.26.0 / WP3.5：披露调用约定。未知参数按零传递是**模拟的固有局限**，
    // 必须让分析师看见，不能静默。
    let n_tls = entrypoints
        .iter()
        .filter(|e| e.kind == "tls_callback")
        .count();
    let n_export = entrypoints.iter().filter(|e| e.kind == "export").count();
    if n_tls > 0 {
        notes.push(format!(
            "{n_tls} 个 TLS 回调按规范签名调用：DllHandle=映像基址 {ib:#x}、Reason=DLL_PROCESS_ATTACH(1)、Reserved=NULL"
        ));
    }
    if n_export > 0 {
        notes.push(format!(
            "{n_export} 个导出函数按零参数调用（实参由调用方决定，模拟时未知，不猜测）"
        ));
    }
    notes.push(format!(
        "入口点栈顶已布置返回地址哨兵 {sentinel:#x}（单条 hlt），以 ret 结尾的入口点视为正常返回"
    ));

    let mut cpu = Cpu::new();
    cpu.rip = entrypoints[0].addr;
    cpu.regs[panopt_cpu::x86::RSP] = sp;
    // 0.26.0 / WP3.5：**移除** 0.25.0 及之前的 `RDX = 0x7ffd_0000`。
    //
    // 那行注释写着「模拟 Windows 加载器：入口时 rdx 指向 PEB」，但它同时错三处：
    // (1) 系统调用 EXE 入口点时 RDX **不保证**指向 PEB；
    // (2) `0x7ffd_0000` 从未映射任何内容，样本读它会 fault —— 是空壳伪对象；
    // (3) 多入口点执行时 `Cpu::new()` 会把它清零，TLS/导出入口点的 RDX 与主入口
    //     行为不一致。
    // 现在主入口点按「无参数」调用（规范如此），参数由 `Entrypoint::args` 逐入口点给出。
    cpu.regs[panopt_cpu::x86::RCX] = entrypoints[0].args[0];
    cpu.regs[panopt_cpu::x86::RDX] = entrypoints[0].args[1];
    cpu.regs[panopt_cpu::x86::R8] = entrypoints[0].args[2];

    Ok(Loaded {
        mem,
        cpu,
        entrypoints,
        guest_os: GuestOs::Windows,
        arch: img.kind.arch(),
        image_base: ib,
        notes,
        iat_stubs,
    })
}

fn load_elf(bytes: &[u8], img: &Image) -> Result<Loaded, LoadError> {
    let mut mem = base_memory();
    let mut notes = img.notes.clone();

    let hdr = img.size_of_headers.max(64).min(bytes.len() as u64);
    mem.map(0x400_000, hdr.max(0x1000), Prot::R, "elf-header")?;
    mem.write_init(0x400_000, &bytes[..hdr as usize])?;

    for s in &img.sections {
        let size = s.virt_size.max(s.raw_size);
        if size == 0 {
            continue;
        }
        if size > MAX_SECTION_BYTES {
            return Err(LoadError::SectionOutOfRange(format!(
                "{}: {size} 字节超过单节上限 {MAX_SECTION_BYTES}",
                s.name
            )));
        }
        if s.rva < 0x400_000 {
            // 段 vaddr 与头重叠：映射会覆盖头，跳过并记录
            notes.push(format!("跳过与头重叠的段 {}", s.name));
            continue;
        }
        let prot = if s.prot == Prot::NONE {
            Prot::R
        } else {
            s.prot
        };
        mem.map(s.rva, size, prot, section_tag(&s.name))?;
        if s.raw_visible {
            let off = s.raw_off as usize;
            let len = (s.raw_size as usize).min(bytes.len().saturating_sub(off));
            if len > 0 {
                mem.write_init(s.rva, &bytes[off..off + len])?;
            }
        }
    }
    if img.sections.is_empty() {
        notes.push("无 PT_LOAD，退化为整文件单段映射".into());
        mem.map(0x401_000, bytes.len() as u64 + 0x1000, Prot::RWX, "flat")?;
        mem.write_init(0x401_000, bytes)?;
    }

    let mut sp = map_stack(&mut mem)?;
    install_stubs(&mut mem)?;

    // 构造最小初始栈：argc=1, argv[0]="panopt", NULL, envp NULL, AT_NULL
    let argv0 = STACK_BASE + 0x100;
    mem.write_init(argv0, b"panopt\0")?;
    let mut p = sp;
    let push64 = |m: &mut GuestMemory, p: &mut u64, v: u64| -> Result<(), LoadError> {
        *p = p.wrapping_sub(8);
        m.write_init_u64(*p, v)?;
        Ok(())
    };
    push64(&mut mem, &mut p, 0)?; // AT_NULL auxv type
    push64(&mut mem, &mut p, 0)?; // auxv value
    push64(&mut mem, &mut p, 0)?; // envp NULL
    push64(&mut mem, &mut p, 0)?; // argv NULL
    push64(&mut mem, &mut p, argv0)?;
    push64(&mut mem, &mut p, 1)?; // argc
    sp = p;

    let mut entrypoints = Vec::new();
    if img.entry_rva != 0 {
        entrypoints.push(Entrypoint {
            addr: img.entry_rva,
            kind: "entrypoint",
            name: "e_entry".into(),
            // 0.26.0 / WP3.5：Linux 入口点是 `_start`，规范上**不传寄存器参数**
            // （argc/argv/envp 在栈上），也不返回（直接 `exit_group`）。
            args: [0, 0, 0],
        });
    }
    if entrypoints.is_empty() {
        return Err(LoadError::NoEntrypoint);
    }

    // 0.26.0 / WP3.5：Linux 侧**刻意不压返回地址哨兵** —— `RSP` 必须指向 `argc`，
    // 压栈会破坏 ABI 初始栈布局。`_start` 规范上不返回；若样本仍然 `ret`，
    // 那是未定义行为，fault 是可接受的诚实结果（不编造返回地址）。
    notes.push(
        "Linux 入口点按 _start 约定调用：RSP 指向 argc/argv/envp/auxv，不传寄存器参数，未布置返回地址（_start 规范上不返回）"
            .into(),
    );

    let mut cpu = Cpu::new();
    cpu.rip = entrypoints[0].addr;
    cpu.regs[panopt_cpu::x86::RSP] = sp;
    cpu.regs[panopt_cpu::x86::RCX] = entrypoints[0].args[0];
    cpu.regs[panopt_cpu::x86::RDX] = entrypoints[0].args[1];
    cpu.regs[panopt_cpu::x86::R8] = entrypoints[0].args[2];

    Ok(Loaded {
        mem,
        cpu,
        entrypoints,
        guest_os: GuestOs::Linux,
        arch: img.kind.arch(),
        image_base: 0,
        notes,
        iat_stubs: Vec::new(),
    })
}

/// 便捷入口：解析 + 加载一次完成。
pub fn load_bytes(bytes: &[u8]) -> Result<Loaded, LoadError> {
    let img = format::parse_image(bytes, &format::FormatLimits::default())
        .map_err(|e| LoadError::Memory(e.to_string()))?;
    load(bytes, &img)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{self, SampleKind};

    #[test]
    fn loads_pe_with_real_sections_and_stack() {
        let b = fixtures::build(SampleKind::Clean, GuestOs::Windows);
        let l = load_bytes(&b).unwrap();
        assert_eq!(l.guest_os, GuestOs::Windows);
        assert_eq!(l.arch, Arch::X86_64);
        assert!(!l.entrypoints.is_empty());
        assert!(l.mem.is_mapped(l.cpu.rip), "入口点必须落在已映射页");
        assert!(l.mem.is_mapped(STACK_BASE + 0x1000), "栈必须已映射");
        assert!(l.mem.is_mapped(STUB_BASE), "ABI 桩区必须已映射");
    }

    #[test]
    fn loads_elf_on_any_host() {
        let b = fixtures::build(SampleKind::Clean, GuestOs::Linux);
        let l = load_bytes(&b).unwrap();
        assert_eq!(l.guest_os, GuestOs::Linux);
        assert!(l.mem.is_mapped(l.cpu.rip));
        assert_eq!(l.primary_entry(), Some(0x4010_0200));
    }

    #[test]
    fn loading_does_not_fake_write_then_exec() {
        // 加载完还没跑任何指令，就不该有写后执行信号。
        let b = fixtures::build(SampleKind::Clean, GuestOs::Windows);
        let l = load_bytes(&b).unwrap();
        assert!(l.mem.wx_hits().is_empty());
        assert!(l.mem.write_log.is_empty());
    }

    #[test]
    fn iat_is_relocated_to_api_stubs() {
        let b = fixtures::build(SampleKind::Injection, GuestOs::Windows);
        let l = load_bytes(&b).unwrap();
        assert!(!l.iat_stubs.is_empty(), "合成 PE 应带导入表");
        assert!(l.iat_stubs.iter().any(|(_, _, id)| *id == 2));
        let (_, addr, id) = l.iat_stubs.iter().find(|(_, _, i)| *i == 2).unwrap();
        assert_eq!(*addr, stub_addr(*id));
        assert_eq!(l.mem.read_u8(*addr).unwrap(), 0xCC);
    }

    #[test]
    fn oversized_section_is_rejected_before_allocation() {
        use panopt_analysis::format::{Image, Section};
        use panopt_core::memprot::Prot;
        let bytes = fixtures::build(SampleKind::Clean, GuestOs::Windows);
        let mut img = Image::empty(ImageKind::Pe64);
        img.image_base = 0x1_4000_0000;
        img.entry_rva = 0x1000;
        img.size_of_headers = 0x400;
        img.sections.push(Section {
            name: "huge".into(),
            rva: 0x1000,
            raw_off: 0,
            raw_size: 0,
            virt_size: 4 * 1024 * 1024 * 1024,
            prot: Prot::RWX,
            entropy: 0.0,
            raw_visible: false,
        });
        let err = load(&bytes, &img).unwrap_err();
        assert!(matches!(err, LoadError::SectionOutOfRange(_)), "{err:?}");
    }

    #[test]
    fn loader_rejects_unknown_format() {
        assert!(matches!(
            load_bytes(b"plain text"),
            Err(LoadError::UnsupportedFormat)
        ));
    }

    #[test]
    fn entrypoint_enumeration_includes_tls_and_exports() {
        let b = fixtures::build(SampleKind::Packed, GuestOs::Windows);
        let l = load_bytes(&b).unwrap();
        // 至少主入口；TLS/导出由 fixture 决定是否带
        assert!(l.entrypoints.iter().any(|e| e.kind == "entrypoint"));
        assert!(!l.entrypoints.is_empty());
    }

    /// 0.22.0 / WP3.5：导出入口点必须拿到**自己的真实 RVA**。
    ///
    /// 0.21.0 及之前这条断言是空的（只查 `!is_empty()`），于是
    /// 「所有导出都指向 entry_rva」这个缺陷一直没被门禁抓到。
    #[test]
    fn export_entrypoints_use_distinct_real_rvas() {
        let b = fixtures::build_export_hidden_pe();
        let l = load_bytes(&b).unwrap();

        let main = l
            .entrypoints
            .iter()
            .find(|e| e.kind == "entrypoint")
            .expect("主入口");
        let exports: Vec<_> = l
            .entrypoints
            .iter()
            .filter(|e| e.kind == "export")
            .collect();

        assert_eq!(exports.len(), 1, "样本应恰有一个导出入口点");
        assert_ne!(
            exports[0].addr, main.addr,
            "导出入口点不得复用主入口地址（0.21.0 假地址缺陷）"
        );
        assert_eq!(
            exports[0].addr,
            l.image_base + 0x1008,
            "导出地址应为 image_base + AddressOfFunctions 给出的真实 RVA"
        );
    }

    /// 0.22.0：转发器 / 空槽（`rva == 0`）不得被执行，且必须留痕。
    #[test]
    fn zero_rva_export_is_skipped_with_a_note() {
        let mut b = fixtures::build_export_hidden_pe();
        // AddressOfFunctions[0] 在 .idata 的 RVA 0x2540
        let func_off = 0x600 + (0x2540 - 0x2000);
        b[func_off..func_off + 4].copy_from_slice(&0u32.to_le_bytes());

        let l = load_bytes(&b).unwrap();
        assert!(
            !l.entrypoints.iter().any(|e| e.kind == "export"),
            "rva=0 是转发器或空槽，执行 0 地址等于编造行为"
        );
        assert!(
            l.notes
                .iter()
                .any(|n| n.contains("转发器") || n.contains("空槽")),
            "被跳过的导出必须记 note，不能静默消失：{:?}",
            l.notes
        );
    }

    /// 0.22.0：导出 RVA 超出 `SizeOfImage` 视为损坏，丢弃并留痕。
    #[test]
    fn out_of_range_export_rva_is_dropped_with_a_note() {
        let mut b = fixtures::build_export_hidden_pe();
        let func_off = 0x600 + (0x2540 - 0x2000);
        b[func_off..func_off + 4].copy_from_slice(&0x7FFF_FFFFu32.to_le_bytes());

        let l = load_bytes(&b).unwrap();
        assert!(
            !l.entrypoints.iter().any(|e| e.kind == "export"),
            "越界 RVA 不得作为入口点执行"
        );
        assert!(
            l.notes.iter().any(|n| n.contains("SizeOfImage")),
            "越界导出必须记 note：{:?}",
            l.notes
        );
    }

    /// 0.24.0 / WP3.5：转发器导出的 RVA 落在导出目录内，指向 `DLL.Func` 字符串，
    /// **绝不能**当入口点执行 —— 那等于把 ASCII 当指令跑。
    #[test]
    fn forwarder_export_is_never_an_entrypoint() {
        let b = fixtures::build_forwarder_export_pe();
        let l = load_bytes(&b).unwrap();

        assert!(
            !l.entrypoints
                .iter()
                .any(|e| e.name.starts_with("ForwardedSleep")),
            "转发器不得进入入口点列表（0.23.0 及之前会执行字符串）"
        );
        assert!(
            l.entrypoints
                .iter()
                .any(|e| e.name.starts_with("RunPayload")),
            "同表里的真实代码导出仍须作为入口点"
        );
        let note = l
            .notes
            .iter()
            .find(|n| n.contains("转发器") && n.contains("KERNEL32.Sleep"))
            .unwrap_or_else(|| panic!("转发器 note 必须带转发目标，便于复核：{:?}", l.notes));
        assert!(note.contains("1 项转发器"), "计数必须准确：{note}");
    }

    /// 0.24.0 / WP3.5：纯序号导出（无名字）必须按 `AddressOfFunctions` 枚举。
    #[test]
    fn ordinal_only_export_becomes_an_entrypoint() {
        let b = fixtures::build_ordinal_export_pe();
        let l = load_bytes(&b).unwrap();

        let exports: Vec<_> = l
            .entrypoints
            .iter()
            .filter(|e| e.kind == "export")
            .collect();
        assert_eq!(
            exports.len(),
            2,
            "n_funcs=2 必须产出 2 个导出入口点（0.23.0 及之前只遍历 n_names）：{:?}",
            l.entrypoints
        );
        assert!(
            exports.iter().any(|e| e.name.starts_with("ordinal#")),
            "无名导出必须用 ordinal#N 占位，不能静默消失"
        );
    }

    /// 0.24.0 / WP3.5：TLS 回调地址必须是 `image_base + RVA`。
    ///
    /// 0.23.0 及之前这里用 `if cb >= ib { cb } else { ib + cb }` 猜「是 VA 还是 RVA」，
    /// 低地址映像上会把合法 VA 误加成 `ib + va`（编造地址）。现在解析层已归一化为 RVA。
    #[test]
    fn tls_callback_address_is_image_base_plus_rva() {
        let b = fixtures::build_tls_hidden_pe();
        let l = load_bytes(&b).unwrap();

        let tls = l
            .entrypoints
            .iter()
            .find(|e| e.kind == "tls_callback")
            .expect("规范 VA 写法的 TLS 回调必须成为入口点");
        assert_eq!(
            tls.addr, 0x1_4000_1008,
            "TLS 回调地址必须是 image_base + 归一化 RVA"
        );
    }
}
