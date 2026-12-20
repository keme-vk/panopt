//! 稀疏页客户机内存（P2 · S2.3 / P3 · S3.1）。
//!
//! 这是真正存放字节的虚拟内存，不是事件记录器：
//! - 4 KiB 页按需分配，`map` / `set_prot` / `read` / `write` / `fetch` 全带权限检查；
//! - 写后执行（write-then-exec）在**取指时**产生信号，同时供「脱壳 OEP」和
//!   「内存载荷执行」两个能力复用，避免写两套 hook；
//! - 自修改代码（SMC）单独留痕；快照可 `save` / `restore`，支撑确定性回放。

use panopt_core::memprot::Prot;
use std::collections::BTreeMap;

pub const PAGE_SIZE: u64 = 4096;
const PAGE_MASK: u64 = !(PAGE_SIZE - 1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemError {
    Unmapped(u64),
    NotReadable(u64),
    NotWritable(u64),
    NotExecutable(u64),
    Overflow,
    OutOfHeap,
}

impl std::fmt::Display for MemError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MemError::Unmapped(a) => write!(f, "地址 {a:#x} 未映射"),
            MemError::NotReadable(a) => write!(f, "地址 {a:#x} 不可读"),
            MemError::NotWritable(a) => write!(f, "地址 {a:#x} 不可写"),
            MemError::NotExecutable(a) => write!(f, "地址 {a:#x} 不可执行"),
            MemError::Overflow => write!(f, "内存范围溢出"),
            MemError::OutOfHeap => write!(f, "客户机堆耗尽"),
        }
    }
}
impl std::error::Error for MemError {}

pub type MemResult<T> = std::result::Result<T, MemError>;

#[derive(Debug, Clone)]
pub struct Page {
    pub data: Box<[u8; PAGE_SIZE as usize]>,
    pub prot: Prot,
    pub tag: &'static str,
    pub written: bool,
    pub executed: bool,
    pub wx_reported: bool,
}

impl Page {
    fn new(prot: Prot, tag: &'static str) -> Self {
        Self {
            data: Box::new([0u8; PAGE_SIZE as usize]),
            prot,
            tag,
            written: false,
            executed: false,
            wx_reported: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteThenExec {
    pub page: u64,
    pub addr: u64,
    pub tag: &'static str,
}

#[derive(Debug, Clone)]
pub struct Snapshot {
    pages: BTreeMap<u64, Page>,
    wx: Vec<WriteThenExec>,
    smc: Vec<u64>,
    heap_next: u64,
}

/// 客户机页表硬上限。畸形 PE/ELF 头里的 4 字节 `VirtualSize` 就能声明 4 GiB，
/// 没有这道闸门 `map` 会瞬间分配上百万个 4 KiB 页（抗 DoS 红线 R10）。
pub const DEFAULT_MAX_PAGES: usize = 65_536; // 256 MiB

#[derive(Debug, Clone)]
pub struct GuestMemory {
    pages: BTreeMap<u64, Page>,
    wx: Vec<WriteThenExec>,
    smc: Vec<u64>,
    heap_base: u64,
    heap_next: u64,
    heap_end: u64,
    max_pages: usize,
    /// 是否把每条写操作都记录成事件（研究模式开，批量快路径关）。
    pub trace_writes: bool,
    pub write_log: Vec<(u64, u32)>,
}

impl GuestMemory {
    pub fn new(heap_base: u64, heap_size: u64) -> Self {
        Self {
            pages: BTreeMap::new(),
            wx: Vec::new(),
            smc: Vec::new(),
            heap_base,
            heap_next: heap_base,
            heap_end: heap_base.saturating_add(heap_size),
            max_pages: DEFAULT_MAX_PAGES,
            trace_writes: false,
            write_log: Vec::new(),
        }
    }

    /// 收紧页表上限，供单测快速验证边界（生产用 [`DEFAULT_MAX_PAGES`]）。
    pub fn with_max_pages(mut self, n: usize) -> Self {
        self.max_pages = n.max(1);
        self
    }
    pub fn max_pages(&self) -> usize {
        self.max_pages
    }

    fn align_down(a: u64) -> u64 {
        a & PAGE_MASK
    }
    fn align_up(a: u64) -> MemResult<u64> {
        a.checked_add(PAGE_SIZE - 1)
            .map(|v| v & PAGE_MASK)
            .ok_or(MemError::Overflow)
    }

    /// 映射 `[base, base+size)`，按页对齐扩展。已存在页只更新权限与 tag。
    pub fn map(&mut self, base: u64, size: u64, prot: Prot, tag: &'static str) -> MemResult<()> {
        if size == 0 {
            return Ok(());
        }
        let start = Self::align_down(base);
        let end = Self::align_up(base.checked_add(size).ok_or(MemError::Overflow)?)?;
        let mut p = start;
        while p < end {
            if !self.pages.contains_key(&p) && self.pages.len() >= self.max_pages {
                return Err(MemError::OutOfHeap);
            }
            let e = self.pages.entry(p).or_insert_with(|| Page::new(prot, tag));
            e.prot = prot;
            e.tag = tag;
            p = p.checked_add(PAGE_SIZE).ok_or(MemError::Overflow)?;
        }
        Ok(())
    }

    /// 模拟 VirtualProtect / mprotect：返回被改权限的页数。
    pub fn set_prot(&mut self, base: u64, size: u64, prot: Prot) -> MemResult<usize> {
        let start = Self::align_down(base);
        let end = Self::align_up(base.checked_add(size).ok_or(MemError::Overflow)?)?;
        let mut n = 0;
        let mut p = start;
        while p < end {
            match self.pages.get_mut(&p) {
                Some(page) => {
                    page.prot = prot;
                    n += 1;
                }
                None => return Err(MemError::Unmapped(p)),
            }
            p = p.checked_add(PAGE_SIZE).ok_or(MemError::Overflow)?;
        }
        Ok(n)
    }

    pub fn prot_at(&self, addr: u64) -> Option<Prot> {
        self.pages.get(&Self::align_down(addr)).map(|p| p.prot)
    }
    pub fn tag_at(&self, addr: u64) -> Option<&'static str> {
        self.pages.get(&Self::align_down(addr)).map(|p| p.tag)
    }
    pub fn is_mapped(&self, addr: u64) -> bool {
        self.pages.contains_key(&Self::align_down(addr))
    }
    pub fn page_count(&self) -> usize {
        self.pages.len()
    }
    /// 只读页表视图，供 CPU 后端差分逐页核对保护位、tag 与内容。
    /// 返回的引用不可变，差分框架不会借此绕过权限检查。
    pub fn pages(&self) -> &BTreeMap<u64, Page> {
        &self.pages
    }
    pub fn heap_base(&self) -> u64 {
        self.heap_base
    }
    pub fn heap_used(&self) -> u64 {
        self.heap_next.saturating_sub(self.heap_base)
    }
    pub fn mapped_bytes(&self) -> u64 {
        self.pages.len() as u64 * PAGE_SIZE
    }

    fn page_for(&self, addr: u64, want: Prot) -> MemResult<u64> {
        let base = Self::align_down(addr);
        let p = self.pages.get(&base).ok_or(MemError::Unmapped(addr))?;
        if !want.read && !want.write && !want.exec {
            return Ok(base);
        }
        if want.read && !p.prot.read {
            return Err(MemError::NotReadable(addr));
        }
        if want.write && !p.prot.write {
            return Err(MemError::NotWritable(addr));
        }
        if want.exec && !p.prot.exec {
            return Err(MemError::NotExecutable(addr));
        }
        Ok(base)
    }

    pub fn read(&self, addr: u64, out: &mut [u8]) -> MemResult<()> {
        let mut cur = addr;
        let mut done = 0;
        while done < out.len() {
            let base = self.page_for(cur, Prot::R)?;
            let off = (cur - base) as usize;
            let n = (PAGE_SIZE as usize - off).min(out.len() - done);
            let p = &self.pages[&base];
            out[done..done + n].copy_from_slice(&p.data[off..off + n]);
            done += n;
            cur = cur.checked_add(n as u64).ok_or(MemError::Overflow)?;
        }
        Ok(())
    }

    pub fn read_u64(&self, addr: u64) -> MemResult<u64> {
        let mut b = [0u8; 8];
        self.read(addr, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    pub fn read_u32(&self, addr: u64) -> MemResult<u32> {
        let mut b = [0u8; 4];
        self.read(addr, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    pub fn read_u8(&self, addr: u64) -> MemResult<u8> {
        let mut b = [0u8; 1];
        self.read(addr, &mut b)?;
        Ok(b[0])
    }

    pub fn write(&mut self, addr: u64, data: &[u8]) -> MemResult<()> {
        // 先整段校验权限，避免写到一半才发现越权造成状态不一致。
        let mut probe = addr;
        for _ in 0..data.len().div_ceil(PAGE_SIZE as usize) + 1 {
            self.page_for(probe, Prot::RW)?;
            probe = probe.saturating_add(PAGE_SIZE);
            if probe >= addr.saturating_add(data.len() as u64) {
                break;
            }
        }
        let mut cur = addr;
        let mut done = 0;
        while done < data.len() {
            let base = Self::align_down(cur);
            let off = (cur - base) as usize;
            let n = (PAGE_SIZE as usize - off).min(data.len() - done);
            let p = self.pages.get_mut(&base).ok_or(MemError::Unmapped(cur))?;
            p.data[off..off + n].copy_from_slice(&data[done..done + n]);
            if p.executed {
                self.smc.push(base);
            }
            p.written = true;
            done += n;
            cur = cur.checked_add(n as u64).ok_or(MemError::Overflow)?;
        }
        if self.trace_writes {
            self.write_log.push((addr, data.len() as u32));
        }
        Ok(())
    }

    pub fn write_u64(&mut self, addr: u64, v: u64) -> MemResult<()> {
        self.write(addr, &v.to_le_bytes())
    }
    pub fn write_u32(&mut self, addr: u64, v: u32) -> MemResult<()> {
        self.write(addr, &v.to_le_bytes())
    }
    pub fn write_u8(&mut self, addr: u64, v: u8) -> MemResult<()> {
        self.write(addr, &[v])
    }

    /// 取指。除了权限检查，还在这里产生写后执行信号。
    pub fn fetch(&mut self, addr: u64, out: &mut [u8]) -> MemResult<()> {
        let mut cur = addr;
        let mut done = 0;
        while done < out.len() {
            let base = self.page_for(cur, Prot::RX)?;
            let off = (cur - base) as usize;
            let n = (PAGE_SIZE as usize - off).min(out.len() - done);
            let p = self.pages.get_mut(&base).ok_or(MemError::Unmapped(cur))?;
            out[done..done + n].copy_from_slice(&p.data[off..off + n]);
            let was_written = p.written;
            let reported = p.wx_reported;
            let tag = p.tag;
            p.executed = true;
            if was_written && !reported {
                p.wx_reported = true;
                self.wx.push(WriteThenExec {
                    page: base,
                    addr: cur,
                    tag,
                });
            }
            done += n;
            cur = cur.checked_add(n as u64).ok_or(MemError::Overflow)?;
        }
        Ok(())
    }

    pub fn wx_hits(&self) -> &[WriteThenExec] {
        &self.wx
    }
    pub fn take_wx(&mut self) -> Vec<WriteThenExec> {
        std::mem::take(&mut self.wx)
    }
    pub fn smc_hits(&self) -> &[u64] {
        &self.smc
    }

    /// 简易 bump 分配器，模拟 VirtualAlloc / mmap 的客户机侧。
    pub fn alloc(&mut self, size: u64, prot: Prot, tag: &'static str) -> MemResult<u64> {
        let aligned = Self::align_up(size.max(1))?;
        let end = self
            .heap_next
            .checked_add(aligned)
            .ok_or(MemError::OutOfHeap)?;
        if end > self.heap_end {
            return Err(MemError::OutOfHeap);
        }
        let base = self.heap_next;
        self.map(base, aligned, prot, tag)?;
        self.heap_next = end;
        Ok(base)
    }

    /// 加载器初始化写入：把映像字节/节内容/ABI 桩/初始栈放进页里。
    ///
    /// 与 [`GuestMemory::write`] 的**语义区别**是这里特意设计的：
    /// 1. 只要求页已映射，不检查写权限 —— 真实 OS 的加载器在应用节保护之前就写入内容；
    /// 2. **不设置 `written`** —— 否则程序第一次在 `.text` 取指就会被误判成
    ///    「写后执行」，凭空产生一个假脱壳信号和一份假 dump（R4 误报源）；
    /// 3. 不记 SMC、不进 `write_log` —— 加载不是客户机行为，不该出现在轨迹里。
    pub fn write_init(&mut self, addr: u64, data: &[u8]) -> MemResult<()> {
        let mut cur = addr;
        let mut done = 0;
        while done < data.len() {
            let base = Self::align_down(cur);
            let off = (cur - base) as usize;
            let n = (PAGE_SIZE as usize - off).min(data.len() - done);
            let p = self.pages.get_mut(&base).ok_or(MemError::Unmapped(cur))?;
            p.data[off..off + n].copy_from_slice(&data[done..done + n]);
            done += n;
            cur = cur.checked_add(n as u64).ok_or(MemError::Overflow)?;
        }
        Ok(())
    }
    pub fn write_init_u32(&mut self, addr: u64, v: u32) -> MemResult<()> {
        self.write_init(addr, &v.to_le_bytes())
    }
    pub fn write_init_u64(&mut self, addr: u64, v: u64) -> MemResult<()> {
        self.write_init(addr, &v.to_le_bytes())
    }

    /// dump 一段客户机内存：未映射的页填 0，不因局部空洞而失败。
    pub fn dump(&self, base: u64, size: u64) -> Vec<u8> {
        let mut out = vec![0u8; size as usize];
        let mut off = 0usize;
        while off < out.len() {
            let addr = base.saturating_add(off as u64);
            let pbase = Self::align_down(addr);
            if let Some(p) = self.pages.get(&pbase) {
                let poff = (addr - pbase) as usize;
                let n = (PAGE_SIZE as usize - poff).min(out.len() - off);
                out[off..off + n].copy_from_slice(&p.data[poff..poff + n]);
                off += n;
            } else {
                let n = (PAGE_SIZE as usize - (addr - pbase) as usize).min(out.len() - off);
                off += n.max(1);
            }
        }
        out
    }

    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            pages: self.pages.clone(),
            wx: self.wx.clone(),
            smc: self.smc.clone(),
            heap_next: self.heap_next,
        }
    }
    pub fn restore(&mut self, s: &Snapshot) {
        self.pages = s.pages.clone();
        self.wx = s.wx.clone();
        self.smc = s.smc.clone();
        self.heap_next = s.heap_next;
        self.write_log.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mem() -> GuestMemory {
        GuestMemory::new(0x1000_0000, 0x10_0000)
    }

    #[test]
    fn memory_read_write_roundtrip_across_pages() {
        let mut m = mem();
        m.map(0x1000, 0x3000, Prot::RW, "heap").unwrap();
        let payload: Vec<u8> = (0..5000u32).map(|x| x as u8).collect();
        m.write(0x1f00, &payload).unwrap();
        let mut out = vec![0u8; payload.len()];
        m.read(0x1f00, &mut out).unwrap();
        assert_eq!(out, payload);
    }

    #[test]
    fn memory_enforces_permissions() {
        let mut m = mem();
        m.map(0x1000, 0x1000, Prot::R, "rodata").unwrap();
        assert!(matches!(
            m.write(0x1100, b"A"),
            Err(MemError::NotWritable(_))
        ));
        assert!(matches!(
            m.fetch(0x1100, &mut [0u8; 1]),
            Err(MemError::NotExecutable(_))
        ));
        let mut out = [0u8; 1];
        m.read(0x1100, &mut out).unwrap();
        assert!(matches!(
            m.read(0x9000, &mut out),
            Err(MemError::Unmapped(_))
        ));
    }

    #[test]
    fn write_then_exec_is_reported_once_per_page() {
        let mut m = mem();
        m.map(0x2000, 0x1000, Prot::RW, "unpack").unwrap();
        m.write(0x2100, &[0xC3]).unwrap();
        let mut buf = [0u8; 1];
        assert!(m.fetch(0x2100, &mut buf).is_err(), "RW 页不能取指");
        m.set_prot(0x2000, 0x1000, Prot::RX).unwrap();
        assert_eq!(buf, [0]);
        m.fetch(0x2100, &mut buf).unwrap();
        assert_eq!(buf, [0xC3]);
        assert_eq!(m.wx_hits().len(), 1);
        m.fetch(0x2110, &mut buf).unwrap();
        assert_eq!(m.wx_hits().len(), 1, "同一页只报一次");
        assert_eq!(m.wx_hits()[0].tag, "unpack");
    }

    #[test]
    fn self_modifying_code_is_tracked_separately() {
        let mut m = mem();
        m.map(0x3000, 0x1000, Prot::RWX, "stub").unwrap();
        let mut b = [0u8; 1];
        m.fetch(0x3000, &mut b).unwrap();
        assert!(m.smc_hits().is_empty());
        m.write(0x3000, &[0x90]).unwrap();
        assert_eq!(m.smc_hits(), &[0x3000]);
    }

    #[test]
    fn alloc_bump_and_out_of_heap() {
        let mut m = GuestMemory::new(0x1000_0000, 0x3000);
        let a = m.alloc(0x10, Prot::RW, "a").unwrap();
        let b = m.alloc(0x2000, Prot::RW, "b").unwrap();
        assert_eq!(a, 0x1000_0000);
        assert_eq!(b, 0x1000_1000);
        assert!(matches!(
            m.alloc(0x1000, Prot::RW, "c"),
            Err(MemError::OutOfHeap)
        ));
    }

    #[test]
    fn snapshot_restore_is_exact() {
        let mut m = mem();
        m.map(0x4000, 0x2000, Prot::RW, "state").unwrap();
        m.write(0x4010, b"before").unwrap();
        let snap = m.snapshot();
        m.write(0x4010, b"AFTER!").unwrap();
        m.map(0x8000, 0x1000, Prot::RX, "new").unwrap();
        let mut out = [0u8; 6];
        m.read(0x4010, &mut out).unwrap();
        assert_eq!(&out, b"AFTER!");
        m.restore(&snap);
        m.read(0x4010, &mut out).unwrap();
        assert_eq!(&out, b"before");
        assert!(!m.is_mapped(0x8000), "快照后新增的映射必须撤销");
    }

    #[test]
    fn dump_handles_holes_without_panic() {
        let mut m = mem();
        m.map(0x5000, 0x1000, Prot::RW, "partial").unwrap();
        m.write(0x5000, b"MZ").unwrap();
        let d = m.dump(0x5000, 0x2000);
        assert_eq!(&d[..2], b"MZ");
        assert_eq!(d.len(), 0x2000);
        assert!(d[0x1000..].iter().all(|&x| x == 0));
    }

    #[test]
    fn overflow_never_panics() {
        let mut m = mem();
        assert!(m.map(u64::MAX - 4, 0x100, Prot::RW, "x").is_err());
        assert!(m.write(u64::MAX - 2, &[1, 2, 3, 4]).is_err());
    }

    /// REG-001：loader 初始化写入曾污染写后执行判据，把正常加载误报成脱壳。
    #[test]
    fn write_init_works_on_rx_pages_without_faking_unpacking() {
        // 模拟 loader：把代码写进只读可执行页，然后立刻从该页取指。
        let mut m = mem();
        m.map(0x6000, 0x1000, Prot::RX, "text").unwrap();
        m.write_init(0x6000, &[0x90, 0xF4]).unwrap();
        let mut b = [0u8; 1];
        m.fetch(0x6000, &mut b).unwrap();
        assert_eq!(b, [0x90]);
        assert!(m.wx_hits().is_empty(), "加载写入绝不能被当作脱壳信号");
        assert!(m.smc_hits().is_empty());
        assert!(m.write_log.is_empty(), "加载写入不进客户机行为轨迹");
        assert!(
            m.write(0x6000, &[0x90]).is_err(),
            "节保护生效后客户机仍不能写"
        );
    }

    /// REG-001 编号锚点；保留原测试名以稳定既有文档中的命令。
    #[test]
    fn reg_001_write_init_does_not_fake_unpacking() {
        write_init_works_on_rx_pages_without_faking_unpacking();
    }

    /// REG-004：畸形头 4 字节 `VirtualSize` 曾可申请约 4 GiB 宿主内存。
    #[test]
    fn hostile_section_size_cannot_exhaust_host_memory() {
        // 畸形头里的 4 字节 VirtualSize 可声明 4 GiB；map 必须在上限处熔断。
        let mut m = GuestMemory::new(0x1000_0000, 0x1000).with_max_pages(64);
        assert!(matches!(
            m.map(0x1_0000, 4 * 1024 * 1024 * 1024, Prot::RW, "hostile"),
            Err(MemError::OutOfHeap)
        ));
        assert!(m.page_count() <= 64, "不得真的分配上百万个页");
        assert_eq!(m.max_pages(), 64);
    }

    /// REG-004 编号锚点；`format::parse_limits_bound_section_count_and_size` 是解析侧第二锚点。
    #[test]
    fn reg_004_hostile_section_size_is_bounded() {
        hostile_section_size_cannot_exhaust_host_memory();
    }
}
