//! 真实 PE / ELF 结构化解析（P2 · S2.2）。
//!
//! 与骨架 `parse::triage` 的区别：这里产出可供 loader 直接使用的 `Image`
//! （节表、导入表、TLS 回调、导出、重定位、入口点、映像基址），而不是只认魔术字节。
//!
//! 三条硬约束：
//! 1. **有界**：文件大小、节数、导入数、字符串长度、目录数量全部有上限（R10）。
//! 2. **容错**：畸形头不得 panic；能读多少解析多少，缺字段记入 `notes` 而非直接失败。
//!    `notes` 后续喂给「API 覆盖率 / 分析不完整」判定，避免把解析失败伪装成 clean。
//! 3. **不分配攻击者指定的大内存**：所有 `offset + size` 先 `checked_add` 再比较。

use panopt_core::error::{Error, Result};
use panopt_core::reader::{Endian, Reader};
use panopt_core::util::shannon_entropy;

pub use panopt_core::memprot::Prot;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageKind {
    Pe32,
    Pe64,
    Elf32,
    Elf64,
    MachO,
    Unknown,
}

impl ImageKind {
    pub fn is_pe(self) -> bool {
        matches!(self, ImageKind::Pe32 | ImageKind::Pe64)
    }
    pub fn is_elf(self) -> bool {
        matches!(self, ImageKind::Elf32 | ImageKind::Elf64)
    }
    pub fn guest_os(self) -> panopt_core::event::GuestOs {
        if self.is_pe() {
            panopt_core::event::GuestOs::Windows
        } else {
            panopt_core::event::GuestOs::Linux
        }
    }
    pub fn arch(self) -> panopt_core::event::Arch {
        match self {
            ImageKind::Pe32 | ImageKind::Elf32 => panopt_core::event::Arch::X86,
            _ => panopt_core::event::Arch::X86_64,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Section {
    pub name: String,
    pub rva: u64,
    pub raw_off: u64,
    pub raw_size: u64,
    pub virt_size: u64,
    pub prot: Prot,
    pub entropy: f32,
    pub raw_visible: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Import {
    pub dll: String,
    pub name: String,
    pub ordinal: Option<u16>,
    pub iat_rva: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    pub name: String,
    /// `AddressOfFunctions[ordinal]` 给出的函数 RVA。**0 表示空槽**
    /// （真实 PE 里 `rva == 0` 不代表地址 0，而代表「这里没有代码」）。
    ///
    /// 0.24.0 修正：0.22.0 的注释把 `rva == 0` 称作「转发器或空槽」，这是错的 ——
    /// 规范里的**转发器** `rva != 0`，它落在导出目录范围内、指向 `DLL.Func` 字符串。
    /// 转发器由 [`Export::forwarder`] 单独表达，不再与空槽混为一谈。
    pub rva: u64,
    /// 0.24.0 / WP3.5：转发器目标（如 `KERNEL32.Sleep`）。
    ///
    /// `Some` 时 `rva` 指向的是**字符串**而不是代码，loader **绝不能**把它当入口点
    /// 执行 —— 那等于把 ASCII 当指令跑，纯属编造行为。
    pub forwarder: Option<String>,
}

impl Export {
    /// 该导出是否可作为入口点执行。空槽与转发器都不可执行。
    pub fn is_executable(&self) -> bool {
        self.rva != 0 && self.forwarder.is_none()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataDir {
    pub rva: u64,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Image {
    pub kind: ImageKind,
    pub entry_rva: u64,
    pub image_base: u64,
    pub section_alignment: u64,
    pub file_alignment: u64,
    pub size_of_image: u64,
    pub size_of_headers: u64,
    pub is_dll: bool,
    pub subsystem: u16,
    pub machine: u16,
    pub sections: Vec<Section>,
    pub imports: Vec<Import>,
    /// 0.22.0：由「只有名字」改为带真实函数 RVA。0.21.0 及之前 loader 只能拿到
    /// 名字，于是把每个导出入口点都填成 `entry_rva`，等于重复跑主入口。
    pub exports: Vec<Export>,
    pub tls_callbacks: Vec<u64>,
    pub dirs: Vec<DataDir>,
    pub has_relocs: bool,
    pub entry_section: Option<usize>,
    /// 解析过程中的降级说明；非空时引擎必须体现在「分析不完整 / 覆盖度」里。
    pub notes: Vec<String>,
}

impl Image {
    pub fn empty(kind: ImageKind) -> Self {
        Self {
            kind,
            entry_rva: 0,
            image_base: 0,
            section_alignment: 0x1000,
            file_alignment: 0x200,
            size_of_image: 0,
            size_of_headers: 0,
            is_dll: false,
            subsystem: 0,
            machine: 0,
            sections: Vec::new(),
            imports: Vec::new(),
            exports: Vec::new(),
            tls_callbacks: Vec::new(),
            dirs: Vec::new(),
            has_relocs: false,
            entry_section: None,
            notes: Vec::new(),
        }
    }

    pub fn dir(&self, index: usize) -> Option<&DataDir> {
        self.dirs.get(index).filter(|d| d.rva != 0)
    }

    /// RVA → 文件偏移。节外（头内）RVA 直接按文件偏移处理。
    pub fn rva_to_offset(&self, rva: u64) -> Option<u64> {
        for s in &self.sections {
            let span = s.virt_size.max(s.raw_size);
            if span > 0 && rva >= s.rva && rva < s.rva + span {
                let delta = rva - s.rva;
                if delta < s.raw_size {
                    return Some(s.raw_off + delta);
                }
                return None; // 落在 BSS，文件中无内容
            }
        }
        if rva < self.size_of_headers {
            return Some(rva);
        }
        None
    }

    pub fn section_of(&self, rva: u64) -> Option<&Section> {
        self.sections.iter().find(|s| {
            let span = s.virt_size.max(s.raw_size);
            span > 0 && rva >= s.rva && rva < s.rva + span
        })
    }

    /// 静态加壳判据聚合，供 `packer` 模块与 triage 漏斗共用。
    pub fn wx_sections(&self) -> usize {
        self.sections.iter().filter(|s| s.prot.is_wx()).count()
    }
    pub fn raw_virt_anomaly(&self) -> bool {
        self.sections.iter().any(|s| {
            s.raw_size > 0
                && s.virt_size > 0
                && (s.raw_size > s.virt_size.saturating_mul(8)
                    || s.virt_size > s.raw_size.saturating_mul(16))
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct FormatLimits {
    pub max_size: usize,
    pub max_sections: usize,
    pub max_imports: usize,
    pub max_exports: usize,
    pub max_dirs: usize,
    pub max_string: usize,
    pub max_tls_callbacks: usize,
}

impl Default for FormatLimits {
    fn default() -> Self {
        Self {
            max_size: 128 * 1024 * 1024,
            max_sections: 96,
            max_imports: 4096,
            max_exports: 1024,
            max_dirs: 16,
            max_string: 256,
            max_tls_callbacks: 64,
        }
    }
}

/// 主入口。返回 `Unknown` 表示无法识别，但**不视为错误**（由上层判 incomplete）。
pub fn parse_image(bytes: &[u8], limits: &FormatLimits) -> Result<Image> {
    if bytes.len() > limits.max_size {
        return Err(Error::LimitExceeded {
            what: "文件大小",
            limit: limits.max_size,
        });
    }
    if bytes.len() < 4 {
        return Err(Error::Truncated {
            offset: bytes.len(),
            need: 4,
        });
    }
    if &bytes[0..2] == b"MZ" {
        return parse_pe(bytes, limits);
    }
    if &bytes[0..4] == b"\x7fELF" {
        return parse_elf(bytes, limits);
    }
    if matches!(
        &bytes[0..4],
        b"\xcf\xfa\xed\xfe" | b"\xfe\xed\xfa\xcf" | b"\xce\xfa\xed\xfe" | b"\xfe\xed\xfa\xce"
    ) {
        let mut i = Image::empty(ImageKind::MachO);
        i.notes.push("Mach-O 解析尚未实现".into());
        return Ok(i);
    }
    let mut i = Image::empty(ImageKind::Unknown);
    i.notes.push("未知格式".into());
    Ok(i)
}

// ---------------------------------------------------------------- PE

fn parse_pe(bytes: &[u8], limits: &FormatLimits) -> Result<Image> {
    let r = Reader::new(bytes, Endian::Little).with_max_blob(limits.max_size);
    let pe_off = r.u32le_at(0x3c)? as usize;
    if pe_off
        .checked_add(6)
        .map(|e| e > bytes.len())
        .unwrap_or(true)
    {
        return Err(Error::Truncated {
            offset: pe_off,
            need: 6,
        });
    }
    if r.slice_at(pe_off, 4)? != b"PE\0\0" {
        return Err(Error::Unsupported("MZ 但无 PE 签名"));
    }

    let coff = pe_off + 4;
    let n_sections = r.u16le_at(coff + 2).unwrap_or(0) as usize;
    if n_sections > limits.max_sections {
        return Err(Error::LimitExceeded {
            what: "节数量",
            limit: limits.max_sections,
        });
    }
    let opt_size = r.u16le_at(coff + 16).unwrap_or(0) as usize;
    let characteristics = r.u16le_at(coff + 18).unwrap_or(0);
    let opt = coff + 20;

    let magic = r.u16le_at(opt).unwrap_or(0);
    let kind = if magic == 0x20b {
        ImageKind::Pe64
    } else {
        ImageKind::Pe32
    };
    let pe64 = kind == ImageKind::Pe64;
    let mut img = Image::empty(kind);
    img.machine = r.u16le_at(coff).unwrap_or(0);
    img.is_dll = characteristics & 0x2000 != 0;
    img.image_base = if pe64 {
        r.u64le_at(opt + 24).unwrap_or(0x1_4000_0000)
    } else {
        r.u32le_at(opt + 28).unwrap_or(0x400_000) as u64
    };
    img.entry_rva = r.u32le_at(opt + 16).unwrap_or(0) as u64;
    img.section_alignment = (r.u32le_at(opt + 32).unwrap_or(0x1000) as u64).max(1);
    img.file_alignment = (r.u32le_at(opt + 36).unwrap_or(0x200) as u64).max(1);
    img.size_of_image = r.u32le_at(opt + 56).unwrap_or(0) as u64;
    img.size_of_headers = r.u32le_at(opt + 60).unwrap_or(0) as u64;
    img.subsystem = r.u16le_at(opt + 68).unwrap_or(0);

    if opt_size == 0 || magic == 0 {
        img.notes
            .push("可选头缺失或不可读，采用 PE32 默认布局".into());
    }

    let n_dirs = r.u32le_at(opt + if pe64 { 108 } else { 92 }).unwrap_or(0) as usize;
    if n_dirs > limits.max_dirs {
        img.notes
            .push(format!("数据目录数 {n_dirs} 超过上限，截断"));
    }
    let dir_base = opt + if pe64 { 112 } else { 96 };
    for i in 0..n_dirs.min(limits.max_dirs) {
        let off = dir_base + i * 8;
        let (rva, size) = match (r.u32le_at(off), r.u32le_at(off + 4)) {
            (Ok(a), Ok(b)) => (a as u64, b as u64),
            _ => {
                img.notes.push("数据目录表截断".into());
                break;
            }
        };
        img.dirs.push(DataDir { rva, size });
    }
    img.has_relocs = img.dir(5).is_some();

    // 节表：容错解析，缺几条就少几条，绝不 panic。
    let sec_base = opt + opt_size;
    for i in 0..n_sections {
        let off = match sec_base.checked_add(i.saturating_mul(40)) {
            Some(v) => v,
            None => break,
        };
        let name_raw = match r.slice_at(off, 8) {
            Ok(s) => s,
            Err(_) => {
                img.notes.push(format!("节表第 {i} 项截断，停止解析节表"));
                break;
            }
        };
        let name = String::from_utf8_lossy(name_raw)
            .trim_end_matches('\0')
            .to_string();
        let virt_size = r.u32le_at(off + 8).unwrap_or(0) as u64;
        let rva = r.u32le_at(off + 12).unwrap_or(0) as u64;
        let raw_size = r.u32le_at(off + 16).unwrap_or(0) as u64;
        let raw_off = r.u32le_at(off + 20).unwrap_or(0) as u64;
        let chars = r.u32le_at(off + 36).unwrap_or(0);
        let prot = Prot {
            read: chars & 0x4000_0000 != 0,
            write: chars & 0x8000_0000 != 0,
            exec: chars & 0x2000_0000 != 0,
        };
        let visible = raw_off
            .checked_add(raw_size)
            .map(|e| e <= bytes.len() as u64 && raw_size > 0)
            .unwrap_or(false);
        let entropy = if visible {
            let s = raw_off as usize;
            let e = s + raw_size as usize;
            // 单节熵计算也有上限，避免超大节拖慢 triage
            shannon_entropy(&bytes[s..e.min(s.saturating_add(1 << 20))])
        } else {
            0.0
        };
        img.sections.push(Section {
            name,
            rva,
            raw_off,
            raw_size,
            virt_size,
            prot,
            entropy,
            raw_visible: visible,
        });
    }
    if img.sections.len() < n_sections {
        img.notes.push(format!(
            "节表声明 {n_sections} 项，实际可读 {} 项",
            img.sections.len()
        ));
    }

    img.entry_section = img.sections.iter().position(|s| {
        let span = s.virt_size.max(s.raw_size);
        span > 0 && img.entry_rva >= s.rva && img.entry_rva < s.rva + span
    });

    parse_pe_imports(bytes, &r, limits, pe64, &mut img);
    parse_pe_exports(bytes, &r, limits, &mut img);
    parse_pe_tls(bytes, &r, limits, pe64, &mut img);

    Ok(img)
}

fn parse_pe_imports(
    bytes: &[u8],
    r: &Reader<'_>,
    limits: &FormatLimits,
    pe64: bool,
    img: &mut Image,
) {
    let Some(dir) = img.dir(1).copied() else {
        img.notes.push("无导入目录".into());
        return;
    };
    let mut off = match img.rva_to_offset(dir.rva) {
        Some(v) => v as usize,
        None => {
            img.notes.push("导入目录 RVA 无法映射".into());
            return;
        }
    };
    let ptr_size: u64 = if pe64 { 8 } else { 4 };
    let mut count = 0usize;
    loop {
        if count >= limits.max_imports {
            img.notes.push("导入数达到上限，停止".into());
            break;
        }
        let desc = match r.slice_at(off, 20) {
            Ok(s) => s,
            Err(_) => break,
        };
        let oft = u32::from_le_bytes(desc[0..4].try_into().unwrap());
        let name_rva = u32::from_le_bytes(desc[12..16].try_into().unwrap());
        let ft = u32::from_le_bytes(desc[16..20].try_into().unwrap());
        if oft == 0 && name_rva == 0 && ft == 0 {
            break; // 结束描述符
        }
        let dll = r
            .cstr(
                img.rva_to_offset(name_rva as u64)
                    .unwrap_or(name_rva as u64) as usize,
                limits.max_string,
            )
            .unwrap_or_default();
        let thunk_rva = if oft != 0 { oft } else { ft };
        let mut thunk_off = img
            .rva_to_offset(thunk_rva as u64)
            .unwrap_or(thunk_rva as u64) as usize;
        let mut idx = 0u64;
        loop {
            if count >= limits.max_imports {
                break;
            }
            let val = if pe64 {
                match r.u64le_at(thunk_off) {
                    Ok(v) => v,
                    Err(_) => break,
                }
            } else {
                match r.u32le_at(thunk_off) {
                    Ok(v) => v as u64,
                    Err(_) => break,
                }
            };
            if val == 0 {
                break;
            }
            let ordinal_bit = if pe64 { 1u64 << 63 } else { 1u64 << 31 };
            let (name, ordinal) = if val & ordinal_bit != 0 {
                (format!("#{}", val & 0xffff), Some((val & 0xffff) as u16))
            } else {
                let hint_off = img.rva_to_offset(val).unwrap_or(val) as usize;
                let s = r
                    .cstr(hint_off.saturating_add(2), limits.max_string)
                    .unwrap_or_default();
                (s, None)
            };
            img.imports.push(Import {
                dll: dll.clone(),
                name,
                ordinal,
                iat_rva: ft as u64 + idx * ptr_size,
            });
            count += 1;
            idx += 1;
            thunk_off = match thunk_off.checked_add(ptr_size as usize) {
                Some(v) => v,
                None => break,
            };
        }
        off = match off.checked_add(20) {
            Some(v) => v,
            None => break,
        };
        let _ = bytes; // 显式说明本函数只通过 Reader 访问，避免误用裸切片
    }
}

/// 解析 PE 导出目录。
///
/// `IMAGE_EXPORT_DIRECTORY` 布局（偏移相对目录起始）：
/// `+16` Base、`+20` NumberOfFunctions、`+24` NumberOfNames、`+28` AddressOfFunctions、
/// `+32` AddressOfNames、`+36` AddressOfNameOrdinals。
///
/// 0.22.0 修复：0.21.0 及之前只读 `AddressOfNames` 取名字，**从不读函数 RVA**，
/// 于是 loader 只能把每个导出入口点都填成 `entry_rva`。现在按
/// name → ordinal → function RVA 映射，每个导出拿到自己的真实地址。
///
/// 0.24.0 / WP3.5 补齐两项（均由探针实证为真实缺陷）：
///
/// 1. **转发器识别**。0.22.0 把 `rva == 0` 称作「转发器或空槽」，这是错的：规范里
///    转发器的 `rva` **落在导出目录范围内**、指向 `DLL.Func` 字符串。实测
///    `rva = 0x2560` 落在目录 `[0x2500, 0x2600)` 内却被当成普通函数，loader 会把
///    ASCII 字符串当指令执行 —— 纯属编造行为。现在识别后写进
///    [`Export::forwarder`]，loader 一律不执行。
/// 2. **纯序号导出**。0.22.0 只遍历 `NumberOfNames`，`NumberOfFunctions` 更大时
///    无名导出被整条丢弃（实测 `n_funcs=2 / n_names=1` 只产出 1 条）。现在按
///    `AddressOfFunctions` 全量枚举，名字缺失用 `ordinal#<Base+idx>` 占位。
///
/// 四条诚实规则：
/// - `ordinal >= NumberOfFunctions` 视为损坏，丢弃并记 note，不编造地址；
/// - `rva == 0` 是**空槽**，保留名字但不可执行；
/// - `rva` 落在导出目录范围内是**转发器**，记录目标字符串但不可执行；
/// - 名字为空时用 `ordinal#N` 占位，避免导出列表无声少项。
fn parse_pe_exports(bytes: &[u8], r: &Reader<'_>, limits: &FormatLimits, img: &mut Image) {
    let Some(dir) = img.dir(0).copied() else {
        return;
    };
    let base = match img.rva_to_offset(dir.rva) {
        Some(v) => v as usize,
        None => return,
    };
    let ordinal_base = r.u32le_at(base + 16).unwrap_or(0);
    let n_funcs = r.u32le_at(base + 20).unwrap_or(0) as usize;
    let n_names = r.u32le_at(base + 24).unwrap_or(0) as usize;
    let funcs_rva = r.u32le_at(base + 28).unwrap_or(0) as u64;
    let names_rva = r.u32le_at(base + 32).unwrap_or(0) as u64;
    let ords_rva = r.u32le_at(base + 36).unwrap_or(0) as u64;

    let funcs_off = img.rva_to_offset(funcs_rva);
    if funcs_off.is_none() {
        img.notes
            .push("导出表 AddressOfFunctions 无法映射到文件偏移，导出地址未知".into());
    }
    let names_off = img.rva_to_offset(names_rva);
    let ords_off = img.rva_to_offset(ords_rva);

    // 转发器判定区间：导出目录自身的 [rva, rva+size)。
    let fwd_lo = dir.rva;
    let fwd_hi = dir.rva.saturating_add(dir.size);

    // 第一遍：名字 → ordinal 映射（可能缺失或损坏）。
    let mut names: Vec<Option<String>> = Vec::new();
    let mut dropped = 0usize;
    if let (Some(no), Some(oo)) = (names_off, ords_off) {
        for i in 0..n_names.min(limits.max_exports) {
            let Some(off) = (no as usize).checked_add(i.saturating_mul(4)) else {
                break;
            };
            let Ok(name_rva) = r.u32le_at(off) else { break };
            let s = r
                .cstr(
                    img.rva_to_offset(name_rva as u64)
                        .unwrap_or(name_rva as u64) as usize,
                    limits.max_string,
                )
                .unwrap_or_default();
            let ord_at = (oo as usize).checked_add(i.saturating_mul(2));
            let ordinal = match ord_at.and_then(|o| r.u16le_at(o).ok()) {
                Some(v) => v as usize,
                None => {
                    dropped += 1;
                    continue;
                }
            };
            if ordinal >= n_funcs {
                dropped += 1;
                continue;
            }
            if names.len() <= ordinal {
                names.resize(ordinal + 1, None);
            }
            names[ordinal] = Some(s);
        }
    } else if n_names > 0 {
        img.notes.push(
            "导出表缺少 AddressOfNames / AddressOfNameOrdinals，导出名字未知（仅按序号枚举）"
                .into(),
        );
    }

    // 第二遍：按 AddressOfFunctions 全量枚举，覆盖纯序号导出。
    let mut forwarders = 0usize;
    let mut empty_slots = 0usize;
    if let Some(fo) = funcs_off {
        for idx in 0..n_funcs.min(limits.max_exports) {
            let Some(f_at) = (fo as usize).checked_add(idx.saturating_mul(4)) else {
                break;
            };
            let Ok(raw) = r.u32le_at(f_at) else { break };
            let func_rva = raw as u64;

            let name = names
                .get(idx)
                .and_then(|n| n.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("ordinal#{}", ordinal_base as usize + idx));

            if func_rva == 0 {
                empty_slots += 1;
                img.exports.push(Export {
                    name,
                    rva: 0,
                    forwarder: None,
                });
                continue;
            }

            // 转发器：RVA 落在导出目录内，指向 "DLL.Func" 字符串。
            if func_rva >= fwd_lo && func_rva < fwd_hi {
                let target = r
                    .cstr(
                        img.rva_to_offset(func_rva).unwrap_or(func_rva) as usize,
                        limits.max_string,
                    )
                    .unwrap_or_default();
                forwarders += 1;
                img.exports.push(Export {
                    name,
                    rva: func_rva,
                    forwarder: Some(if target.is_empty() {
                        "<无法读取的转发目标>".into()
                    } else {
                        target
                    }),
                });
                continue;
            }

            img.exports.push(Export {
                name,
                rva: func_rva,
                forwarder: None,
            });
        }
    }

    if dropped > 0 {
        img.notes.push(format!(
            "导出表有 {dropped} 项序号越界或读取失败，已丢弃（不编造地址）"
        ));
    }
    if forwarders > 0 {
        let targets: Vec<&str> = img
            .exports
            .iter()
            .filter_map(|e| e.forwarder.as_deref())
            .take(8)
            .collect();
        img.notes.push(format!(
            "导出表有 {forwarders} 项转发器（RVA 落在导出目录内，指向字符串而非代码），\
             不作为入口点执行；目标：{}",
            targets.join(", ")
        ));
    }
    if empty_slots > 0 {
        img.notes.push(format!(
            "导出表有 {empty_slots} 项空槽（rva == 0），不作为入口点执行"
        ));
    }
    let _ = bytes;
}

/// 解析 PE TLS 目录的回调数组。
///
/// `IMAGE_TLS_DIRECTORY64` 布局（偏移相对目录起始）：
/// `+0` StartAddressOfRawData、`+8` EndAddressOfRawData、`+16` AddressOfIndex、
/// `+24` **AddressOfCallBacks**。PE32 对应 `+0/+4/+8/+12`。
///
/// 0.24.0 / WP3.5 修复（探针实证的真实漏报）：
///
/// `AddressOfCallBacks` 与回调数组的**每个元素**按 PE 规范都是 **VA**（虚拟地址），
/// 不是 RVA。0.23.0 及之前这里把两者都当 RVA 去 `rva_to_offset` 查节表，于是
/// **规范写法的 PE 一个回调都解析不出来**：
///
/// ```text
/// 规范写法（字段=VA, 元素=VA）  →  tls_callbacks=[]        ← 回调从未生效
/// 非规范写法（字段=RVA）        →  tls_callbacks=[5368713224]
/// ```
///
/// 现有测试只断言「入口点列表非空」，所以这个洞和 0.22.0 的导出缺陷一样一直没被
/// 门禁抓到 —— 断言看起来存在，实际证明不了任何事。
///
/// 修复策略（不猜、只归一化）：
/// - 先按规范把字段当 VA，减 `image_base` 得 RVA；数组元素同理；
/// - 若减去 `image_base` 后落不进任何节，**再**回退到「原值即 RVA」的兼容读法，
///   并**记 note** 说明这是非规范写法 —— 兼容但不静默；
/// - 越界 / 读不出的回调丢弃并记 note，绝不编造地址；
/// - `tls_callbacks` 一律存**归一化后的 RVA**，loader 不再需要 `cb >= ib` 这种猜测。
fn parse_pe_tls(bytes: &[u8], r: &Reader<'_>, limits: &FormatLimits, pe64: bool, img: &mut Image) {
    let Some(dir) = img.dir(9).copied() else {
        return;
    };
    let base = match img.rva_to_offset(dir.rva) {
        Some(v) => v as usize,
        None => return,
    };
    let cb_field = if pe64 {
        r.u64le_at(base + 24).unwrap_or(0)
    } else {
        r.u32le_at(base + 12).unwrap_or(0) as u64
    };
    if cb_field == 0 {
        return;
    }

    let ib = img.image_base;
    // 规范：字段是 VA。回退：非规范写法直接写 RVA —— 兼容但必须留痕。
    let (array_rva, nonstandard) = match cb_field.checked_sub(ib) {
        Some(rva) if img.rva_to_offset(rva).is_some() => (rva, false),
        _ => (cb_field, true),
    };
    if nonstandard {
        img.notes.push(format!(
            "TLS AddressOfCallBacks={cb_field:#x} 不是 VA（减 image_base {ib:#x} 后落不进任何节），\
             按非规范 RVA 写法兼容读取"
        ));
    }

    let mut off = match img.rva_to_offset(array_rva) {
        Some(v) => v as usize,
        None => {
            img.notes
                .push("TLS 回调数组无法映射到文件偏移，回调未解析".into());
            return;
        }
    };

    let mut dropped = 0usize;
    let mut hit_terminator = false;
    for _ in 0..limits.max_tls_callbacks {
        let v = if pe64 {
            r.u64le_at(off).unwrap_or(0)
        } else {
            r.u32le_at(off).unwrap_or(0) as u64
        };
        if v == 0 {
            hit_terminator = true;
            break;
        }
        // 元素同样是 VA：减 image_base 归一化为 RVA。
        let rva = match v.checked_sub(ib) {
            Some(x) if img.rva_to_offset(x).is_some() => x,
            _ => {
                // 兼容非规范 RVA 元素，但只在能映射到文件时才接受。
                if img.rva_to_offset(v).is_some() {
                    v
                } else {
                    dropped += 1;
                    off = match off.checked_add(if pe64 { 8 } else { 4 }) {
                        Some(x) => x,
                        None => break,
                    };
                    continue;
                }
            }
        };
        if img.size_of_image != 0 && rva >= img.size_of_image {
            dropped += 1;
        } else {
            img.tls_callbacks.push(rva);
        }
        off = match off.checked_add(if pe64 { 8 } else { 4 }) {
            Some(x) => x,
            None => break,
        };
    }
    if !hit_terminator {
        img.notes.push(format!(
            "TLS 回调数量超过上限 {}，仅解析前 {} 个（有界遍历，未见 NULL 终止符）",
            limits.max_tls_callbacks, limits.max_tls_callbacks
        ));
    }
    if dropped > 0 {
        img.notes.push(format!(
            "TLS 回调数组有 {dropped} 项无法映射或越界，已丢弃（不编造地址）"
        ));
    }
    let _ = bytes;
}

// ---------------------------------------------------------------- ELF

fn parse_elf(bytes: &[u8], limits: &FormatLimits) -> Result<Image> {
    let endian = if bytes.get(5) == Some(&2) {
        Endian::Big
    } else {
        Endian::Little
    };
    let is64 = bytes.get(4) == Some(&2);
    let r = Reader::new(bytes, endian).with_max_blob(limits.max_size);
    let kind = if is64 {
        ImageKind::Elf64
    } else {
        ImageKind::Elf32
    };
    let mut img = Image::empty(kind);
    img.section_alignment = 0x1000;
    img.file_alignment = 0x1000;

    if bytes.len() < 16 {
        img.notes.push("ELF ident 截断".into());
        return Ok(img);
    }
    img.machine = read_u16(&r, 18, endian).unwrap_or(0);

    let (entry, phoff, shoff, phentsize, phnum, shentsize, shnum) = if is64 {
        (
            read_u64(&r, 24, endian).unwrap_or(0),
            read_u64(&r, 32, endian).unwrap_or(0),
            read_u64(&r, 40, endian).unwrap_or(0),
            read_u16(&r, 54, endian).unwrap_or(56) as u64,
            read_u16(&r, 56, endian).unwrap_or(0) as usize,
            read_u16(&r, 58, endian).unwrap_or(64) as u64,
            read_u16(&r, 60, endian).unwrap_or(0) as usize,
        )
    } else {
        (
            read_u32(&r, 24, endian).unwrap_or(0) as u64,
            read_u32(&r, 28, endian).unwrap_or(0) as u64,
            read_u32(&r, 32, endian).unwrap_or(0) as u64,
            read_u16(&r, 42, endian).unwrap_or(32) as u64,
            read_u16(&r, 44, endian).unwrap_or(0) as usize,
            read_u16(&r, 46, endian).unwrap_or(40) as u64,
            read_u16(&r, 48, endian).unwrap_or(0) as usize,
        )
    };
    img.entry_rva = entry;
    img.size_of_headers = if is64 { 64 } else { 52 };

    if shnum > limits.max_sections || phnum > limits.max_sections {
        return Err(Error::LimitExceeded {
            what: "ELF 节/程序头数量",
            limit: limits.max_sections,
        });
    }
    if shnum > 0 || phnum > 0 {
        // 段落上限检查：任何 header 表都不能越出文件。
        let ph_end = phoff.saturating_add(phentsize.saturating_mul(phnum as u64));
        let sh_end = shoff.saturating_add(shentsize.saturating_mul(shnum as u64));
        if ph_end > bytes.len() as u64 || sh_end > bytes.len() as u64 {
            img.notes.push("ELF 头表越界，降级为部分解析".into());
        }
    }

    // Program headers → 可加载段（PT_LOAD=1）
    for i in 0..phnum {
        let off = phoff as usize + i * phentsize as usize;
        let p_type = match read_u32(&r, off, endian) {
            Ok(v) => v,
            Err(_) => break,
        };
        if p_type != 1 {
            continue;
        }
        let (flags, p_off, vaddr, filesz, memsz) = if is64 {
            (
                read_u32(&r, off + 4, endian).unwrap_or(0),
                read_u64(&r, off + 8, endian).unwrap_or(0),
                read_u64(&r, off + 16, endian).unwrap_or(0),
                read_u64(&r, off + 32, endian).unwrap_or(0),
                read_u64(&r, off + 40, endian).unwrap_or(0),
            )
        } else {
            (
                read_u32(&r, off + 24, endian).unwrap_or(0),
                read_u32(&r, off + 4, endian).unwrap_or(0) as u64,
                read_u32(&r, off + 8, endian).unwrap_or(0) as u64,
                read_u32(&r, off + 16, endian).unwrap_or(0) as u64,
                read_u32(&r, off + 20, endian).unwrap_or(0) as u64,
            )
        };
        let prot = Prot {
            read: flags & 4 != 0,
            write: flags & 2 != 0,
            exec: flags & 1 != 0,
        };
        let visible = p_off
            .checked_add(filesz)
            .map(|e| e <= bytes.len() as u64 && filesz > 0)
            .unwrap_or(false);
        let entropy = if visible {
            let s = p_off as usize;
            let e = (p_off + filesz) as usize;
            shannon_entropy(&bytes[s..e.min(s.saturating_add(1 << 20))])
        } else {
            0.0
        };
        let name = match flags & 7 {
            5 => ".text",
            6 => ".data",
            4 => ".rodata",
            _ => "LOAD",
        };
        img.sections.push(Section {
            name: name.into(),
            rva: vaddr,
            raw_off: p_off,
            raw_size: filesz,
            virt_size: memsz,
            prot,
            entropy,
            raw_visible: visible,
        });
        img.image_base = img.image_base.min(vaddr);
    }
    if img.image_base == 0 {
        img.image_base = 0x400_000;
    }
    img.size_of_image = img
        .sections
        .iter()
        .map(|s| s.rva.saturating_add(s.virt_size))
        .max()
        .unwrap_or(0);

    img.entry_section = img.sections.iter().position(|s| {
        let span = s.virt_size.max(s.raw_size);
        span > 0 && entry >= s.rva && entry < s.rva + span
    });

    // 节名表：用于保留真实节名（供加壳识别），不覆盖 PT_LOAD 的保护属性。
    if shnum > 0 && shoff > 0 {
        let shstrndx = read_u16(&r, if is64 { 62 } else { 50 }, endian).unwrap_or(0) as usize;
        let str_off = if is64 {
            read_u64(
                &r,
                shoff as usize + shstrndx * shentsize as usize + 24,
                endian,
            )
            .unwrap_or(0)
        } else {
            read_u32(
                &r,
                shoff as usize + shstrndx * shentsize as usize + 16,
                endian,
            )
            .unwrap_or(0) as u64
        };
        if str_off > 0 {
            let mut names = Vec::new();
            for i in 0..shnum.min(limits.max_sections) {
                let off = shoff as usize + i * shentsize as usize;
                let name_idx = read_u32(&r, off, endian).unwrap_or(0) as u64;
                names.push(
                    r.cstr(str_off.saturating_add(name_idx) as usize, limits.max_string)
                        .unwrap_or_default(),
                );
            }
            // 按出现顺序，把非空节名补到对应 PT_LOAD 段上（仅用于加壳判据）
            let mut ni = names.iter().filter(|n| !n.is_empty());
            for s in &mut img.sections {
                if s.name == "LOAD" {
                    if let Some(n) = ni.next() {
                        s.name = n.clone();
                    }
                }
            }
        }
    }

    if phnum == 0 {
        img.notes.push("ELF 无程序头，无法映射可加载段".into());
    }
    Ok(img)
}

fn read_u16(r: &Reader<'_>, off: usize, e: Endian) -> Result<u16> {
    let s = r.slice_at(off, 2)?;
    Ok(match e {
        Endian::Little => u16::from_le_bytes([s[0], s[1]]),
        Endian::Big => u16::from_be_bytes([s[0], s[1]]),
    })
}
fn read_u32(r: &Reader<'_>, off: usize, e: Endian) -> Result<u32> {
    let s = r.slice_at(off, 4)?;
    Ok(match e {
        Endian::Little => u32::from_le_bytes([s[0], s[1], s[2], s[3]]),
        Endian::Big => u32::from_be_bytes([s[0], s[1], s[2], s[3]]),
    })
}
fn read_u64(r: &Reader<'_>, off: usize, e: Endian) -> Result<u64> {
    let s = r.slice_at(off, 8)?;
    Ok(match e {
        Endian::Little => u64::from_le_bytes(s.try_into().expect("长度固定 8")),
        Endian::Big => u64::from_be_bytes(s.try_into().expect("长度固定 8")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 生成一份结构完整、可读的 PE32+ 测试映像（供解析与后续 loader 共用）。
    pub fn build_pe64(n_sections: u16, code: &[u8], extra_sections: &[Section]) -> Vec<u8> {
        const OPT: usize = 0x98;
        const SEC: usize = OPT + 240; // 可选头 240 字节
        let mut b = vec![0u8; SEC + 40 * (n_sections as usize)];
        b[0..2].copy_from_slice(b"MZ");
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        // COFF
        b[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
        b[0x86..0x88].copy_from_slice(&n_sections.to_le_bytes());
        b[0x94..0x96].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader
        b[0x96..0x98].copy_from_slice(&0x0002u16.to_le_bytes()); // EXECUTABLE_IMAGE
                                                                 // Optional header PE32+
        b[OPT..OPT + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        b[OPT + 16..OPT + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // EntryPoint
        b[OPT + 24..OPT + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
        b[OPT + 32..OPT + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        b[OPT + 36..OPT + 40].copy_from_slice(&0x200u32.to_le_bytes());
        b[OPT + 56..OPT + 60].copy_from_slice(&0x10000u32.to_le_bytes());
        b[OPT + 60..OPT + 64].copy_from_slice(&(SEC as u32).to_le_bytes());
        b[OPT + 68..OPT + 70].copy_from_slice(&3u16.to_le_bytes()); // CUI
        b[OPT + 108..OPT + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
                                                                       // Section .text: RVA 0x1000, raw at SEC+40*n
        let text_off = SEC + 40 * n_sections as usize;
        let so = SEC;
        b[so..so + 5].copy_from_slice(b".text");
        b[so + 8..so + 12].copy_from_slice(&(code.len() as u32).to_le_bytes());
        b[so + 12..so + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        b[so + 16..so + 20].copy_from_slice(&(code.len() as u32).to_le_bytes());
        b[so + 20..so + 24].copy_from_slice(&(text_off as u32).to_le_bytes());
        b[so + 36..so + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CODE|EXEC|READ
        for (i, s) in extra_sections.iter().enumerate() {
            let o = SEC + 40 * (i + 1);
            if o + 40 > b.len() {
                break;
            }
            let n = s.name.as_bytes();
            b[o..o + n.len().min(8)].copy_from_slice(&n[..n.len().min(8)]);
            b[o + 8..o + 12].copy_from_slice(&(s.virt_size as u32).to_le_bytes());
            b[o + 12..o + 16].copy_from_slice(&(s.rva as u32).to_le_bytes());
            b[o + 16..o + 20].copy_from_slice(&(s.raw_size as u32).to_le_bytes());
            b[o + 20..o + 24].copy_from_slice(&(s.raw_off as u32).to_le_bytes());
            let mut ch = 0x4000_0000u32;
            if s.prot.write {
                ch |= 0x8000_0000;
            }
            if s.prot.exec {
                ch |= 0x2000_0000;
            }
            b[o + 36..o + 40].copy_from_slice(&ch.to_le_bytes());
        }
        b.resize(text_off, 0);
        b.extend_from_slice(code);
        b
    }

    #[test]
    fn parse_real_pe64_structure() {
        let b = build_pe64(1, &[0x90, 0xC3], &[]);
        let img = parse_image(&b, &FormatLimits::default()).unwrap();
        assert_eq!(img.kind, ImageKind::Pe64);
        assert_eq!(img.image_base, 0x1_4000_0000);
        assert_eq!(img.entry_rva, 0x1000);
        assert_eq!(img.sections.len(), 1);
        assert_eq!(img.sections[0].name, ".text");
        assert!(img.sections[0].prot.exec && img.sections[0].prot.read);
        assert!(!img.sections[0].prot.write);
        assert_eq!(img.entry_section, Some(0));
        assert_eq!(img.dirs.len(), 16);
    }

    #[test]
    fn parse_rva_to_offset_and_bss() {
        let b = build_pe64(1, &[0x90; 16], &[]);
        let img = parse_image(&b, &FormatLimits::default()).unwrap();
        let sec_off = img.sections[0].raw_off;
        assert_eq!(img.rva_to_offset(0x1000), Some(sec_off));
        assert_eq!(img.rva_to_offset(0x1008), Some(sec_off + 8));
        assert_eq!(img.rva_to_offset(0x9000), None);
    }

    #[test]
    fn parse_wx_section_detected() {
        let wx = Section {
            name: ".pack".into(),
            rva: 0x2000,
            raw_off: 0,
            raw_size: 0,
            virt_size: 0x1000,
            prot: Prot {
                read: true,
                write: true,
                exec: true,
            },
            entropy: 0.0,
            raw_visible: false,
        };
        let b = build_pe64(2, &[0x90], &[wx]);
        let img = parse_image(&b, &FormatLimits::default()).unwrap();
        assert_eq!(img.wx_sections(), 1);
    }

    #[test]
    fn parse_elf64_program_headers() {
        let mut b = vec![0u8; 0x200];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2; // 64
        b[5] = 1; // LE
        b[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        b[18..20].copy_from_slice(&0x3eu16.to_le_bytes()); // x86-64
        b[24..32].copy_from_slice(&0x4010_0000u64.to_le_bytes()); // entry
        b[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        b[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        b[56..58].copy_from_slice(&1u16.to_le_bytes()); // phnum
        b[60..62].copy_from_slice(&0u16.to_le_bytes()); // shnum
                                                        // PT_LOAD
        let p = 64usize;
        b[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
        b[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes()); // R|X
        b[p + 8..p + 16].copy_from_slice(&0x200u64.to_le_bytes()); // offset
        b[p + 16..p + 24].copy_from_slice(&0x4010_0000u64.to_le_bytes()); // vaddr
        b[p + 32..p + 40].copy_from_slice(&0x10u64.to_le_bytes()); // filesz
        b[p + 40..p + 48].copy_from_slice(&0x10u64.to_le_bytes()); // memsz
        let img = parse_image(&b, &FormatLimits::default()).unwrap();
        assert_eq!(img.kind, ImageKind::Elf64);
        assert_eq!(img.entry_rva, 0x4010_0000);
        assert_eq!(img.sections.len(), 1);
        assert!(img.sections[0].prot.exec && !img.sections[0].prot.write);
        assert_eq!(img.entry_section, Some(0));
    }

    #[test]
    fn parse_big_endian_elf32_header() {
        let mut b = vec![0u8; 0x80];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 1; // 32
        b[5] = 2; // BE
        b[24..28].copy_from_slice(&0x0804_8000u32.to_be_bytes());
        b[28..32].copy_from_slice(&52u32.to_be_bytes());
        b[42..44].copy_from_slice(&32u16.to_be_bytes());
        b[44..46].copy_from_slice(&0u16.to_be_bytes());
        let img = parse_image(&b, &FormatLimits::default()).unwrap();
        assert_eq!(img.kind, ImageKind::Elf32);
        assert_eq!(img.entry_rva, 0x0804_8000);
    }

    #[test]
    fn parse_limits_bound_section_count_and_size() {
        let b = build_pe64(1, &[0x90], &[]);
        let l = FormatLimits {
            max_sections: 0,
            ..Default::default()
        };
        assert!(matches!(
            parse_image(&b, &l),
            Err(Error::LimitExceeded { .. })
        ));
        let l2 = FormatLimits {
            max_size: 8,
            ..Default::default()
        };
        assert!(matches!(
            parse_image(&b, &l2),
            Err(Error::LimitExceeded { .. })
        ));
    }

    #[test]
    fn parse_truncated_never_panics() {
        // 对任意截断前缀都不允许 panic
        let b = build_pe64(1, &[0x90; 64], &[]);
        for n in 0..b.len() {
            let _ = parse_image(&b[..n], &FormatLimits::default());
        }
        // 随机畸形字节
        let mut seed = 0x1234_5678u32;
        for _ in 0..256 {
            let mut v = vec![0u8; 256];
            for x in &mut v {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *x = (seed >> 24) as u8;
            }
            v[0..2].copy_from_slice(b"MZ");
            let _ = parse_image(&v, &FormatLimits::default());
        }
    }

    /// 0.24.0 / WP3.5：规范 VA 写法的 TLS 回调必须被解析并归一化为 RVA。
    ///
    /// 0.23.0 及之前把 `AddressOfCallBacks` 当 RVA 查节表，规范写法下一个回调都
    /// 解析不出来（真实漏报）。这里直接构造最小 PE 钉死「VA → RVA」这一步。
    #[test]
    fn tls_callbacks_are_parsed_from_va_and_normalised_to_rva() {
        let mut b = build_pe64(1, &[0xF4], &[]);
        // 定位可选头与节表，模拟一个 .tls 风格的节承载 TLS 目录与回调数组。
        let opt = 0x98usize;
        let sec = opt + 240;
        let tls_rva = 0x2000u32;
        let arr_rva = 0x2040u32;
        let cb_rva = 0x2080u32; // 必须落在某个节内，否则 rva_to_offset 判为无法映射
        let ib = 0x1_4000_0000u64;
        // 节：RVA 0x2000，raw 紧随头部
        let raw_off = (sec + 40) as u32;
        b[sec..sec + 5].copy_from_slice(b".tls\0");
        b[sec + 8..sec + 12].copy_from_slice(&0x100u32.to_le_bytes()); // VirtualSize
        b[sec + 12..sec + 16].copy_from_slice(&tls_rva.to_le_bytes());
        b[sec + 16..sec + 20].copy_from_slice(&0x100u32.to_le_bytes()); // SizeOfRawData
        b[sec + 20..sec + 24].copy_from_slice(&raw_off.to_le_bytes());
        b.resize(raw_off as usize + 0x100, 0);

        // DataDirectory[9] = TLS
        let dd = opt + 112 + 9 * 8;
        b[dd..dd + 4].copy_from_slice(&tls_rva.to_le_bytes());
        b[dd + 4..dd + 8].copy_from_slice(&40u32.to_le_bytes());
        // AddressOfCallBacks = VA
        let t = raw_off as usize;
        b[t + 24..t + 32].copy_from_slice(&(ib + arr_rva as u64).to_le_bytes());
        // 回调数组元素 = VA，NULL 结尾
        let a = raw_off as usize + (arr_rva - tls_rva) as usize;
        b[a..a + 8].copy_from_slice(&(ib + cb_rva as u64).to_le_bytes());
        b[a + 8..a + 16].copy_from_slice(&0u64.to_le_bytes());

        let img = parse_image(&b, &FormatLimits::default()).expect("必须能解析");
        assert_eq!(
            img.tls_callbacks,
            vec![cb_rva as u64],
            "必须解析出 1 个回调并归一化为 RVA（0.23.0 及之前这里是空）"
        );
        assert!(
            !img.notes.iter().any(|n| n.contains("不是 VA")),
            "规范写法不该触发非规范兼容 note：{:?}",
            img.notes
        );
    }

    /// 0.24.0 / WP3.5：非规范 RVA 写法仍兼容，但**必须留 note**，不能静默。
    #[test]
    fn nonstandard_rva_tls_callback_is_accepted_but_noted() {
        let mut b = build_pe64(1, &[0xF4], &[]);
        let opt = 0x98usize;
        let sec = opt + 240;
        let tls_rva = 0x2000u32;
        let arr_rva = 0x2040u32;
        let cb_rva = 0x2080u32; // 必须落在某个节内，否则 rva_to_offset 判为无法映射
        let raw_off = (sec + 40) as u32;
        b[sec..sec + 5].copy_from_slice(b".tls\0");
        b[sec + 8..sec + 12].copy_from_slice(&0x100u32.to_le_bytes());
        b[sec + 12..sec + 16].copy_from_slice(&tls_rva.to_le_bytes());
        b[sec + 16..sec + 20].copy_from_slice(&0x100u32.to_le_bytes());
        b[sec + 20..sec + 24].copy_from_slice(&raw_off.to_le_bytes());
        b.resize(raw_off as usize + 0x100, 0);

        let dd = opt + 112 + 9 * 8;
        b[dd..dd + 4].copy_from_slice(&tls_rva.to_le_bytes());
        b[dd + 4..dd + 8].copy_from_slice(&40u32.to_le_bytes());
        // 非规范：字段与元素都直接写 RVA
        let t = raw_off as usize;
        b[t + 24..t + 32].copy_from_slice(&(arr_rva as u64).to_le_bytes());
        let a = raw_off as usize + (arr_rva - tls_rva) as usize;
        b[a..a + 8].copy_from_slice(&(cb_rva as u64).to_le_bytes());
        b[a + 8..a + 16].copy_from_slice(&0u64.to_le_bytes());

        let img = parse_image(&b, &FormatLimits::default()).expect("必须能解析");
        assert_eq!(img.tls_callbacks, vec![cb_rva as u64], "兼容读取必须仍生效");
        assert!(
            img.notes.iter().any(|n| n.contains("不是 VA")),
            "非规范写法必须留 note，不能静默兼容：{:?}",
            img.notes
        );
    }

    /// 0.24.0 / WP3.5：`Export::is_executable` 把空槽与转发器都判为不可执行。
    #[test]
    fn export_is_executable_rejects_empty_slot_and_forwarder() {
        let ok = Export {
            name: "Real".into(),
            rva: 0x1008,
            forwarder: None,
        };
        let empty = Export {
            name: "Empty".into(),
            rva: 0,
            forwarder: None,
        };
        let fwd = Export {
            name: "Fwd".into(),
            rva: 0x2590,
            forwarder: Some("KERNEL32.Sleep".into()),
        };
        assert!(ok.is_executable());
        assert!(!empty.is_executable(), "空槽不可执行");
        assert!(!fwd.is_executable(), "转发器指向字符串，不可执行");
    }

    #[test]
    fn parse_notes_record_degraded_parsing() {
        // 骨架时代的最小 MZ 头：可选头完全缺失，必须降级而不是 panic
        let mut b = vec![0u8; 0x90];
        b[0..2].copy_from_slice(b"MZ");
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
        let img = parse_image(&b, &FormatLimits::default()).unwrap();
        assert_eq!(img.kind, ImageKind::Pe32);
        assert!(!img.notes.is_empty(), "降级必须留痕，供覆盖度判定");
    }
}
