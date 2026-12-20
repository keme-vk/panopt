//! 合成样本工厂（P0 · S0.4 / P4 · G10 回归集）。
//!
//! **CI 里不放真实恶意样本**。这里生成的 12 个 PoC 全部无害，但内含真实可解释执行的
//! x86-64 代码：调用 ABI 桩 → 产出系统行为轨迹 → 触发判定规则；加壳 PoC 会真的
//! 申请内存、写入 `MZ`/`\x7fELF`、改权限、跳过去执行（写后执行 → dump）。
//!
//! 六类：干净 / 加壳 stub / 进程注入 / 自启动持久化 / 反模拟 / 畸形头，PE 与 ELF 各一套。

use panopt_core::event::GuestOs;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SampleKind {
    Clean,
    Packed,
    Injection,
    Persistence,
    AntiAnalysis,
    Malformed,
}

impl SampleKind {
    pub const ALL: [SampleKind; 6] = [
        SampleKind::Clean,
        SampleKind::Packed,
        SampleKind::Injection,
        SampleKind::Persistence,
        SampleKind::AntiAnalysis,
        SampleKind::Malformed,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            SampleKind::Clean => "clean",
            SampleKind::Packed => "packed",
            SampleKind::Injection => "injection",
            SampleKind::Persistence => "persistence",
            SampleKind::AntiAnalysis => "anti_analysis",
            SampleKind::Malformed => "malformed",
        }
    }
}

/// 全部 12 个样本，`(名字, 字节)`，供 CLI 落盘与 G10 回归。
pub fn all() -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for os in [GuestOs::Windows, GuestOs::Linux] {
        for k in SampleKind::ALL {
            let name = format!(
                "{}_{}.{}",
                k.as_str(),
                os.as_str(),
                if os == GuestOs::Windows { "exe" } else { "elf" }
            );
            out.push((name, build(k, os)));
        }
    }
    out
}

pub fn build(kind: SampleKind, os: GuestOs) -> Vec<u8> {
    if kind == SampleKind::Malformed {
        return match os {
            GuestOs::Windows => {
                let mut b = vec![0u8; 0x40];
                b[0..2].copy_from_slice(b"MZ");
                b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes()); // e_lfanew 越界
                b
            }
            _ => {
                let mut b = vec![0u8; 0x20];
                b[0..4].copy_from_slice(b"\x7fELF");
                b[4] = 2;
                b[5] = 1;
                b[16..18].copy_from_slice(&2u16.to_le_bytes());
                b
            }
        };
    }
    let (code, stub_ids) = gen_code(kind, os);
    match os {
        GuestOs::Windows => {
            let imports: Vec<String> = stub_ids
                .iter()
                .filter_map(|id| crate::abi::windows_api(*id).map(|a| a.name.to_string()))
                .collect();
            build_pe64(&code, &imports)
        }
        _ => build_elf64(&code),
    }
}

// ---------------------------------------------------------------- 迷你汇编器

struct Asm {
    code: Vec<u8>,
    calls: Vec<(usize, u32)>,
    stub_ids: Vec<u32>,
}

impl Asm {
    fn new() -> Self {
        Self {
            code: Vec::new(),
            calls: Vec::new(),
            stub_ids: Vec::new(),
        }
    }
    fn emit(&mut self, b: &[u8]) {
        self.code.extend_from_slice(b);
    }
    /// MOV reg64, imm64
    fn mov64(&mut self, reg: u8, imm: u64) {
        let rex = 0x48 | if reg >= 8 { 1 } else { 0 };
        self.code.push(rex);
        self.code.push(0xB8 + (reg & 7));
        self.code.extend_from_slice(&imm.to_le_bytes());
    }
    /// MOV reg32, imm32（写 32 位会自动零扩展到 64 位）
    fn mov32(&mut self, reg: u8, imm: u32) {
        if reg >= 8 {
            self.code.push(0x41);
        }
        self.code.push(0xB8 + (reg & 7));
        self.code.extend_from_slice(&imm.to_le_bytes());
    }
    /// XOR reg64, reg64
    fn xor_reg(&mut self, a: u8, b: u8) {
        let rex = 0x48 | if b >= 8 { 4 } else { 0 } | if a >= 8 { 1 } else { 0 };
        self.emit(&[rex, 0x31, 0xC0 | ((b & 7) << 3) | (a & 7)]);
    }
    /// MOV dst64, src64
    fn mov_reg(&mut self, dst: u8, src: u8) {
        let rex = 0x48 | if src >= 8 { 4 } else { 0 } | if dst >= 8 { 1 } else { 0 };
        self.emit(&[rex, 0x89, 0xC0 | ((src & 7) << 3) | (dst & 7)]);
    }
    /// MOV BYTE [r12 + disp8], imm8（脱壳 stub 写内存用）
    fn write_r12_byte(&mut self, disp: u8, val: u8) {
        if disp == 0 {
            self.emit(&[0x41, 0xC6, 0x04, 0x24, val]);
        } else {
            self.emit(&[0x41, 0xC6, 0x44, 0x24, disp, val]);
        }
    }
    /// CALL rel32 → ABI 桩（占位，finish 时回填）
    fn call_api(&mut self, id: u32) {
        let pos = self.code.len() + 1;
        self.emit(&[0xE8, 0, 0, 0, 0]);
        self.calls.push((pos, id));
        if !self.stub_ids.contains(&id) {
            self.stub_ids.push(id);
        }
    }
    /// CALL reg64（跳到解出来的内存执行，触发写后执行）
    fn call_reg(&mut self, reg: u8) {
        let rex = 0x40 | if reg >= 8 { 1 } else { 0 };
        self.emit(&[rex, 0xFF, 0xD0 | (reg & 7)]);
    }
    fn syscall(&mut self) {
        self.emit(&[0x0F, 0x05]);
    }
    /// 0.25.0 / WP3.5：`TEST RAX, RAX`（`48 85 C0`），设置 ZF 供后续 Jcc 用。
    fn test_rax(&mut self) {
        self.emit(&[0x48, 0x85, 0xC0]);
    }
    /// 0.25.0 / WP3.5：发射一条 `JNZ rel8`，rel8 待回填，返回回填位置。
    ///
    /// 条件性样本（探测环境 → 按结果分支）必须靠真实条件跳转；用「无条件跳过」
    /// 或直接 hlt 都无法证明「编造的环境值真的改变了执行路径」。
    fn jnz_placeholder(&mut self) -> usize {
        let pos = self.code.len();
        self.emit(&[0x75, 0x00]);
        pos + 1
    }
    /// 把 `jnz_placeholder` 留下的 rel8 回填成「跳到 `target`（代码内偏移）」。
    ///
    /// 调用方必须保证 `target` 在 `finish()` 的 stub 填充之前 —— `finish` 会在
    /// 代码末尾补 NOP 对齐，那之后的偏移才不可靠。
    fn patch_rel8(&mut self, patch_pos: usize, target: usize) {
        let next = patch_pos + 1;
        let rel = target as i64 - next as i64;
        assert!(
            (i8::MIN as i64..=i8::MAX as i64).contains(&rel),
            "条件跳转距离 {rel} 超出 rel8 范围，样本构造有误"
        );
        self.code[patch_pos] = rel as i8 as u8;
    }
    fn hlt(&mut self) {
        self.emit(&[0xF4]);
    }
    /// 0.26.0 / WP3.5：`CMP RDX, imm8`（`48 83 FA ib`），设置 ZF 供后续 Jcc 用。
    ///
    /// 入口点参数语义建模的探针/负样本需要它：TLS 回调与 `DllMain` 的第二个参数
    /// 是 `fdwReason`，样本必须能**按 Reason 真实分支**才能证明参数值是否正确。
    fn cmp_rdx_imm8(&mut self, imm: i8) {
        self.emit(&[0x48, 0x83, 0xFA, imm as u8]);
    }
    /// 0.26.0 / WP3.5：`CMP RCX, imm8`（`48 83 F9 ib`）。
    ///
    /// 第一个参数 `hModule` / `DllHandle` 必须是映像基址；样本要能断言它非零。
    fn cmp_rcx_imm8(&mut self, imm: i8) {
        self.emit(&[0x48, 0x83, 0xF9, imm as u8]);
    }
    /// 0.26.0 / WP3.5：发射一条 `JNE rel8`（`75 00`），rel8 待回填，返回回填位置。
    fn jne_placeholder(&mut self) -> usize {
        let pos = self.code.len();
        self.emit(&[0x75, 0x00]);
        pos + 1
    }
    /// 0.26.0 / WP3.5：发射一条 `JE rel8`（`74 00`），rel8 待回填，返回回填位置。
    fn je_placeholder(&mut self) -> usize {
        let pos = self.code.len();
        self.emit(&[0x74, 0x00]);
        pos + 1
    }
    /// 0.26.0 / WP3.5：`RET`（`C3`）。
    ///
    /// 真实样本的 TLS 回调 / `DllMain` / 导出函数几乎**都以 `ret` 结尾**，而 0.25.0
    /// 及之前入口点栈顶没有返回地址 —— 这条指令决定「跑完的回调是正常返回还是
    /// 跳进零页」。合成样本过去全用 `hlt` 收尾，因此从未暴露这一点。
    fn ret(&mut self) {
        self.emit(&[0xC3]);
    }

    fn finish(mut self) -> (Vec<u8>, Vec<u32>) {
        let stub_base = (self.code.len() + 7) & !7;
        let mut ids = self.stub_ids.clone();
        ids.sort_unstable();
        ids.dedup();
        for (pos, id) in &self.calls {
            let idx = ids.iter().position(|x| x == id).unwrap_or(0);
            let target = stub_base + idx * 8;
            let rel = target as i64 - (*pos as i64 + 4);
            let bytes = (rel as i32).to_le_bytes();
            self.code[*pos..*pos + 4].copy_from_slice(&bytes);
        }
        self.code.resize(stub_base, 0x90);
        for id in &ids {
            self.code.push(0xCC); // PANOPT ABI 桩
            self.code.extend_from_slice(&id.to_le_bytes());
            self.code.extend_from_slice(&[0x90, 0x90, 0x90]);
        }
        (self.code, self.stub_ids)
    }
}

fn gen_code(kind: SampleKind, os: GuestOs) -> (Vec<u8>, Vec<u32>) {
    let mut a = Asm::new();
    if os == GuestOs::Windows {
        gen_windows(&mut a, kind);
    } else {
        gen_linux(&mut a, kind);
    }
    a.finish()
}

fn gen_windows(a: &mut Asm, kind: SampleKind) {
    match kind {
        SampleKind::Clean => {
            a.mov32(1, 1); // mov ecx, 1
            a.hlt();
        }
        SampleKind::Packed => {
            // VirtualAlloc(0, 0x1000, MEM_COMMIT|RESERVE, PAGE_EXECUTE_READWRITE)
            a.mov64(1, 0);
            a.mov64(2, 0x1000);
            a.mov64(8, 0x3000);
            a.mov64(9, 0x40);
            a.call_api(1);
            a.mov_reg(12, 0); // r12 = rax
                              // 写入脱壳后的字节：C3 (ret) + MZ
            a.write_r12_byte(0, 0xC3);
            a.write_r12_byte(1, 0x4D);
            a.write_r12_byte(2, 0x5A);
            // VirtualProtect(addr, 0x1000, PAGE_EXECUTE_READ, 0)
            a.mov_reg(1, 12);
            a.mov64(2, 0x1000);
            a.mov64(8, 0x20);
            a.xor_reg(9, 9);
            a.call_api(3);
            // 跳过去执行：写后执行 → OEP / dump
            a.call_reg(12);
            a.hlt();
        }
        SampleKind::Injection => {
            a.mov64(1, 0xFFFF); // hProcess
            a.mov64(2, 0);
            a.mov64(8, 0x1000);
            a.mov64(9, 0x40);
            a.call_api(2); // VirtualAllocEx
            a.mov_reg(12, 0);
            a.mov64(1, 0xFFFF);
            a.mov_reg(2, 12);
            a.mov64(8, 0x4141_4141);
            a.mov64(9, 4);
            a.call_api(4); // WriteProcessMemory
            a.mov64(1, 0xFFFF);
            a.xor_reg(2, 2);
            a.xor_reg(8, 8);
            a.mov_reg(9, 12);
            a.call_api(6); // CreateRemoteThread
            a.hlt();
        }
        SampleKind::Persistence => {
            a.mov64(1, 0x8000_0002); // HKEY_CURRENT_USER
            a.mov64(2, 0x3000); // lpSubKey（伪）
            a.xor_reg(8, 8);
            a.mov64(9, 0x2_0006);
            a.call_api(8); // RegOpenKeyExW
            a.mov_reg(1, 0);
            a.mov64(2, 0x3100);
            a.xor_reg(8, 8);
            a.mov64(9, 1);
            a.call_api(10); // RegSetValueExW
            a.hlt();
        }
        SampleKind::AntiAnalysis => {
            a.call_api(23); // IsDebuggerPresent
            a.mov64(1, 60_000);
            a.call_api(22); // Sleep(60s) → 虚拟时钟推进 → 预算熔断
            a.hlt();
        }
        SampleKind::Malformed => unreachable!("畸形样本在 build() 提前返回"),
    }
}

fn emit_sys(a: &mut Asm, nr: u32) {
    a.mov32(0, nr); // eax = syscall number
    a.syscall();
}

fn gen_linux(a: &mut Asm, kind: SampleKind) {
    match kind {
        SampleKind::Clean => {
            a.mov32(0, 60);
            a.xor_reg(7, 7);
            a.syscall();
        }
        SampleKind::Packed => {
            // mmap(0, 0x1000, PROT_READ|WRITE|EXEC, MAP_PRIVATE|ANON, -1, 0)
            a.mov32(0, 9);
            a.mov64(7, 0);
            a.mov64(6, 0x1000);
            a.mov64(2, 7);
            a.mov64(10, 0x22);
            a.xor_reg(8, 8);
            a.xor_reg(9, 9);
            a.syscall();
            a.mov_reg(12, 0);
            a.write_r12_byte(0, 0xC3);
            a.write_r12_byte(1, 0x7F);
            a.write_r12_byte(2, 0x45);
            a.write_r12_byte(3, 0x4C);
            a.write_r12_byte(4, 0x46);
            // mprotect(addr, 0x1000, PROT_READ|EXEC)
            a.mov32(0, 10);
            a.mov_reg(7, 12);
            a.mov64(6, 0x1000);
            a.mov64(2, 5);
            a.syscall();
            a.call_reg(12);
            a.mov32(0, 60);
            a.xor_reg(7, 7);
            a.syscall();
        }
        SampleKind::Injection => {
            a.mov32(0, 9);
            a.mov64(7, 0);
            a.mov64(6, 0x1000);
            a.mov64(2, 7);
            a.mov64(10, 0x22);
            a.xor_reg(8, 8);
            a.xor_reg(9, 9);
            a.syscall();
            a.mov_reg(12, 0);
            emit_sys(a, 310); // process_vm_writev
            emit_sys(a, 56); // clone
            a.mov32(0, 60);
            a.xor_reg(7, 7);
            a.syscall();
        }
        SampleKind::Persistence => {
            emit_sys(a, 257); // openat → RegOpenKey（能力归一）
            emit_sys(a, 82); // rename → RegSetValueEx
            a.mov32(0, 60);
            a.xor_reg(7, 7);
            a.syscall();
        }
        SampleKind::AntiAnalysis => {
            emit_sys(a, 35); // nanosleep
            emit_sys(a, 39); // getpid
            a.mov32(0, 60);
            a.xor_reg(7, 7);
            a.syscall();
        }
        SampleKind::Malformed => unreachable!(),
    }
}

// ---------------------------------------------------------------- PE64 builder

const PE_OFF: usize = 0x80;
const OPT_OFF: usize = 0x98;
const OPT_SIZE: usize = 240;
const SEC_OFF: usize = OPT_OFF + OPT_SIZE;
const HEADERS: usize = 0x400;
const TEXT_FILE_OFF: usize = 0x400;
const IDATA_FILE_OFF: usize = 0x600;
const IDATA_RAW: usize = 0x600;
const FILE_LEN: usize = IDATA_FILE_OFF + IDATA_RAW;

fn build_pe64(code: &[u8], imports: &[String]) -> Vec<u8> {
    assert!(
        code.len() <= 0x200,
        "合成代码超过单节布局容量，需要扩展节表布局"
    );
    let mut b = vec![0u8; FILE_LEN];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&(PE_OFF as u32).to_le_bytes());
    b[PE_OFF..PE_OFF + 4].copy_from_slice(b"PE\0\0");
    // COFF
    b[PE_OFF + 4..PE_OFF + 6].copy_from_slice(&0x8664u16.to_le_bytes());
    b[PE_OFF + 6..PE_OFF + 8].copy_from_slice(&2u16.to_le_bytes());
    b[PE_OFF + 20..PE_OFF + 22].copy_from_slice(&(OPT_SIZE as u16).to_le_bytes());
    b[PE_OFF + 22..PE_OFF + 24].copy_from_slice(&0x0002u16.to_le_bytes());
    // Optional header PE32+
    let o = OPT_OFF;
    b[o..o + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    b[o + 16..o + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // EntryPoint
    b[o + 24..o + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
    b[o + 32..o + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    b[o + 36..o + 40].copy_from_slice(&0x200u32.to_le_bytes());
    b[o + 56..o + 60].copy_from_slice(&0x3000u32.to_le_bytes()); // SizeOfImage
    b[o + 60..o + 64].copy_from_slice(&(HEADERS as u32).to_le_bytes());
    b[o + 68..o + 70].copy_from_slice(&3u16.to_le_bytes());
    b[o + 108..o + 112].copy_from_slice(&16u32.to_le_bytes());
    if !imports.is_empty() {
        let d = o + 112 + 8; // DataDirectory[1] = Import
        b[d..d + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        b[d + 4..d + 8].copy_from_slice(&0x600u32.to_le_bytes());
    }

    // 节表
    let text_raw = align_up(code.len().max(1), 0x200);
    section(
        &mut b,
        SEC_OFF,
        ".text",
        code.len() as u32,
        0x1000,
        text_raw as u32,
        TEXT_FILE_OFF as u32,
        0x6000_0020,
    );
    section(
        &mut b,
        SEC_OFF + 40,
        ".idata",
        IDATA_RAW as u32,
        0x2000,
        IDATA_RAW as u32,
        IDATA_FILE_OFF as u32,
        0xC000_0040,
    );

    // .text 内容
    b[TEXT_FILE_OFF..TEXT_FILE_OFF + code.len()].copy_from_slice(code);

    // 导入表（.idata）
    if !imports.is_empty() {
        write_imports(&mut b, imports);
    }
    b
}

/// 0.22.0 / WP3.5：**行为藏在导出函数里、主入口空转**的合成 PE。
///
/// 主入口只有一个 `hlt`（不产生任何事件）；真正的进程注入行为放在导出函数
/// `RunPayload` 里。0.21.0 及之前 loader 把所有导出入口点都填成 `entry_rva`，
/// 于是这个样本只会重复跑那个空转主入口 → **必然漏报**。修复后导出函数用真实
/// RVA 执行，注入行为被捕获。
///
/// 刻意**不进 [`all`]**：12 条 golden 基线保持零变动，这条负样本由
/// `tests/entrypoints.rs` 单独驱动。
pub fn build_export_hidden_pe() -> Vec<u8> {
    let mut a = Asm::new();
    gen_windows(&mut a, SampleKind::Injection);
    let (export_code, stub_ids) = a.finish();
    let imports: Vec<String> = stub_ids
        .iter()
        .filter_map(|id| crate::abi::windows_api(*id).map(|a| a.name.to_string()))
        .collect();

    // 主入口：单个 hlt，零事件。
    let mut code = vec![0xF4u8];
    let export_off = align_up(code.len(), 8);
    code.resize(export_off, 0x90);
    code.extend_from_slice(&export_code);
    let export_rva = 0x1000 + export_off as u32;

    let mut b = build_pe64(&code, &imports);
    write_exports(&mut b, &[("RunPayload".to_string(), export_rva)]);
    b
}

/// 把导出目录写进 `.idata` 的空闲段（RVA `0x2500..0x2600`）。
///
/// `IMAGE_EXPORT_DIRECTORY` 布局：`+12` Name、`+16` Base、`+20` NumberOfFunctions、
/// `+24` NumberOfNames、`+28` AddressOfFunctions、`+32` AddressOfNames、
/// `+36` AddressOfNameOrdinals。
fn write_exports(b: &mut [u8], exports: &[(String, u32)]) {
    const DIR_RVA: u32 = 0x2500;
    const FUNC_RVA: u32 = 0x2540;
    const NAME_RVA: u32 = 0x2548;
    const ORD_RVA: u32 = 0x2550;
    const STR_RVA: u32 = 0x2560;
    const DLLNAME_RVA: u32 = 0x25C0;

    // DataDirectory[0] = Export
    let dd = OPT_OFF + 112;
    b[dd..dd + 4].copy_from_slice(&DIR_RVA.to_le_bytes());
    b[dd + 4..dd + 8].copy_from_slice(&0x80u32.to_le_bytes());

    let d = idata_off(DIR_RVA);
    b[d + 12..d + 16].copy_from_slice(&DLLNAME_RVA.to_le_bytes());
    b[d + 16..d + 20].copy_from_slice(&1u32.to_le_bytes()); // Base
    b[d + 20..d + 24].copy_from_slice(&(exports.len() as u32).to_le_bytes());
    b[d + 24..d + 28].copy_from_slice(&(exports.len() as u32).to_le_bytes());
    b[d + 28..d + 32].copy_from_slice(&FUNC_RVA.to_le_bytes());
    b[d + 32..d + 36].copy_from_slice(&NAME_RVA.to_le_bytes());
    b[d + 36..d + 40].copy_from_slice(&ORD_RVA.to_le_bytes());

    let mut str_cursor = STR_RVA;
    for (i, (name, rva)) in exports.iter().enumerate() {
        let f = idata_off(FUNC_RVA) + i * 4;
        b[f..f + 4].copy_from_slice(&rva.to_le_bytes());
        let n = idata_off(NAME_RVA) + i * 4;
        b[n..n + 4].copy_from_slice(&str_cursor.to_le_bytes());
        let o = idata_off(ORD_RVA) + i * 2;
        b[o..o + 2].copy_from_slice(&(i as u16).to_le_bytes());
        let s = idata_off(str_cursor);
        let nb = name.as_bytes();
        b[s..s + nb.len()].copy_from_slice(nb);
        str_cursor += nb.len() as u32 + 1;
    }
    let dn = idata_off(DLLNAME_RVA);
    b[dn..dn + 8].copy_from_slice(b"exp.dll\0");
}

#[allow(clippy::too_many_arguments)]
fn section(
    b: &mut [u8],
    off: usize,
    name: &str,
    vsize: u32,
    rva: u32,
    raw: u32,
    ptr: u32,
    chars: u32,
) {
    let n = name.as_bytes();
    b[off..off + n.len().min(8)].copy_from_slice(&n[..n.len().min(8)]);
    b[off + 8..off + 12].copy_from_slice(&vsize.to_le_bytes());
    b[off + 12..off + 16].copy_from_slice(&rva.to_le_bytes());
    b[off + 16..off + 20].copy_from_slice(&raw.to_le_bytes());
    b[off + 20..off + 24].copy_from_slice(&ptr.to_le_bytes());
    b[off + 36..off + 40].copy_from_slice(&chars.to_le_bytes());
}

fn idata_off(rva: u32) -> usize {
    IDATA_FILE_OFF + (rva - 0x2000) as usize
}

fn write_imports(b: &mut [u8], imports: &[String]) {
    const DESC_RVA: u32 = 0x2000;
    const INT_RVA: u32 = 0x2100;
    const IAT_RVA: u32 = 0x2200;
    const HINT_RVA: u32 = 0x2300;
    const DLL_RVA: u32 = 0x2400;

    let d = idata_off(DESC_RVA);
    b[d..d + 4].copy_from_slice(&INT_RVA.to_le_bytes());
    b[d + 12..d + 16].copy_from_slice(&DLL_RVA.to_le_bytes());
    b[d + 16..d + 20].copy_from_slice(&IAT_RVA.to_le_bytes());
    // 结束描述符已经由全 0 初始化覆盖

    let mut hint_cursor = HINT_RVA;
    for (i, name) in imports.iter().enumerate() {
        let int_slot = idata_off(INT_RVA) + i * 8;
        b[int_slot..int_slot + 8].copy_from_slice(&(hint_cursor as u64).to_le_bytes());
        // hint/name: u16 hint + NUL 结尾名字，2 字节对齐
        let h = idata_off(hint_cursor);
        b[h..h + 2].copy_from_slice(&0u16.to_le_bytes());
        let nb = name.as_bytes();
        b[h + 2..h + 2 + nb.len()].copy_from_slice(nb);
        hint_cursor += (2 + nb.len() + 2) as u32;
        hint_cursor = (hint_cursor + 1) & !1u32;
    }
    let dll = idata_off(DLL_RVA);
    b[dll..dll + 12].copy_from_slice(b"KERNEL32.dll");
}

fn align_up(n: usize, a: usize) -> usize {
    (n + a - 1) & !(a - 1)
}

// ---------------------------------------------------------------- ELF64 builder

const ELF_CODE_OFF: usize = 0x200;
const ELF_ENTRY: u64 = 0x4010_0200;
const ELF_BASE: u64 = 0x4010_0000;

fn build_elf64(code: &[u8]) -> Vec<u8> {
    let len = align_up(ELF_CODE_OFF + code.len(), 0x100);
    let mut b = vec![0u8; len];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2; // ELFCLASS64
    b[5] = 1; // ELFDATA2LSB
    b[6] = 1;
    b[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    b[18..20].copy_from_slice(&0x3eu16.to_le_bytes()); // EM_X86_64
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[24..32].copy_from_slice(&ELF_ENTRY.to_le_bytes());
    b[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    b[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    b[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
    b[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
                                                     // e_shnum = 0
    phdr(
        &mut b,
        64,
        1,
        7,
        0,
        ELF_BASE,
        len as u64,
        len as u64 + 0x10000,
    );
    phdr(&mut b, 120, 1, 6, 0, ELF_BASE + 0x10_0000, 0, 0x10000);
    b[ELF_CODE_OFF..ELF_CODE_OFF + code.len()].copy_from_slice(code);
    b
}

/// 0.24.0 / WP3.5：**TLS 回调藏行为**负样本。
///
/// 主入口只有一个 `hlt`（零事件），进程注入链藏在 TLS 回调里。
/// 0.23.0 及之前 `parse_pe_tls` 把 `AddressOfCallBacks` 当 RVA 查节表，而规范里
/// 它是 **VA** —— 于是规范写法的 PE **一个回调都解析不出来**，这条负样本会被判
/// `Clean`（真实漏报）。
///
/// 刻意**不进 [`all`]**：12 条 golden 基线保持零变动，由 `tests/entrypoints.rs`
/// 单独驱动。
pub fn build_tls_hidden_pe() -> Vec<u8> {
    let mut a = Asm::new();
    gen_windows(&mut a, SampleKind::Injection);
    let (tls_code, stub_ids) = a.finish();
    let imports: Vec<String> = stub_ids
        .iter()
        .filter_map(|id| crate::abi::windows_api(*id).map(|a| a.name.to_string()))
        .collect();

    // 主入口：单个 hlt，零事件。
    let mut code = vec![0xF4u8];
    let tls_off = align_up(code.len(), 8);
    code.resize(tls_off, 0x90);
    code.extend_from_slice(&tls_code);
    let tls_rva = 0x1000 + tls_off as u32;

    let mut b = build_pe64(&code, &imports);
    write_tls_callbacks(&mut b, &[tls_rva]);
    b
}

/// 0.25.0 / WP3.5：**条件性**反模拟负样本 —— 环境欺骗必须能改变判定。
///
/// 样本逻辑（真实条件跳转，不是无条件跳过）：
///
/// ```text
///     call IsDebuggerPresent      ; rax = SpoofConfig.debugger_present
///     test rax, rax
///     jnz  exit                   ; 「检测到调试器」→ 什么都不做直接退出
///     ... 进程注入链 ...           ; 否则执行 VirtualAllocEx/WriteProcessMemory/CreateRemoteThread
///     hlt
/// exit:
///     hlt
/// ```
///
/// **同一份字节**在两种 `SpoofConfig` 下必须给出两种判定：
/// - `debugger_present = false`（默认）→ 注入链暴露 → `Malicious`；
/// - `debugger_present = true` → 提前退出 → `Clean`。
///
/// 这才是「环境欺骗」的真实价值：`SpoofConfig` 的文档一直写着「可强制触发
/// 条件性恶意行为」，但 0.24.0 及之前**从未端到端验证过判定真的随之改变** ——
/// 现有 `spoof_forces_debugger_branch` 只断言了返回值与标签。
///
/// 刻意不进 `all()`：12 条 golden 保持不变。
pub fn build_conditional_anti_analysis_pe() -> Vec<u8> {
    let mut a = Asm::new();
    a.call_api(23); // IsDebuggerPresent
    a.test_rax();
    let patch = a.jnz_placeholder();
    // ---- 注入链（与 SampleKind::Injection 相同的三步）----
    a.mov64(1, 0xFFFF);
    a.mov64(2, 0);
    a.mov64(8, 0x1000);
    a.mov64(9, 0x40);
    a.call_api(2); // VirtualAllocEx
    a.mov_reg(12, 0);
    a.mov64(1, 0xFFFF);
    a.mov_reg(2, 12);
    a.mov64(8, 0x4141_4141);
    a.mov64(9, 4);
    a.call_api(4); // WriteProcessMemory
    a.mov64(1, 0xFFFF);
    a.xor_reg(2, 2);
    a.xor_reg(8, 8);
    a.mov_reg(9, 12);
    a.call_api(6); // CreateRemoteThread
                   // ---- 提前退出分支 ----
    let exit = a.code.len();
    a.hlt();
    a.patch_rel8(patch, exit);

    let (code, stub_ids) = a.finish();
    let imports: Vec<String> = stub_ids
        .iter()
        .filter_map(|id| crate::abi::windows_api(*id).map(|a| a.name.to_string()))
        .collect();
    build_pe64(&code, &imports)
}

/// 0.26.0 / WP3.5 探针：**TLS 回调按 `fdwReason` 真实分支**。
///
/// 规范签名 `VOID WINAPI TlsCallback(PVOID DllHandle, DWORD Reason, PVOID Reserved)`：
/// `Reason` 必须是 `DLL_PROCESS_ATTACH`（1）。样本逻辑：
///
/// ```text
///     cmp rdx, 1                ; Reason == DLL_PROCESS_ATTACH ?
///     jne exit                  ; 不是 → 什么都不做直接退出
///     ... 进程注入链 ...
/// exit:
///     hlt
/// ```
///
/// 0.25.0 及之前入口点**从不设置参数寄存器**（`Cpu::new()` 全零，loader 只写 RSP），
/// 因此 `Reason` 恒为 0 → 走 `exit` → 零事件 → 判 `Clean`。规范语义下应为 `Malicious`。
///
/// 刻意不进 [`all`]：12 条 golden 基线保持不变。
pub fn build_tls_reason_branch_pe() -> Vec<u8> {
    let mut a = Asm::new();
    a.cmp_rdx_imm8(1); // Reason == DLL_PROCESS_ATTACH ?
    let patch = a.jne_placeholder();
    // ---- 注入链（与 SampleKind::Injection 相同的三步）----
    a.mov64(1, 0xFFFF);
    a.mov64(2, 0);
    a.mov64(8, 0x1000);
    a.mov64(9, 0x40);
    a.call_api(2); // VirtualAllocEx
    a.mov_reg(12, 0);
    a.mov64(1, 0xFFFF);
    a.mov_reg(2, 12);
    a.mov64(8, 0x4141_4141);
    a.mov64(9, 4);
    a.call_api(4); // WriteProcessMemory
    a.mov64(1, 0xFFFF);
    a.xor_reg(2, 2);
    a.xor_reg(8, 8);
    a.mov_reg(9, 12);
    a.call_api(6); // CreateRemoteThread
    let exit = a.code.len();
    a.hlt();
    a.patch_rel8(patch, exit);

    let (tls_code, stub_ids) = a.finish();
    let imports: Vec<String> = stub_ids
        .iter()
        .filter_map(|id| crate::abi::windows_api(*id).map(|a| a.name.to_string()))
        .collect();

    let mut code = vec![0xF4u8]; // 主入口：单个 hlt，零事件
    let tls_off = align_up(code.len(), 8);
    code.resize(tls_off, 0x90);
    code.extend_from_slice(&tls_code);
    let tls_rva = 0x1000 + tls_off as u32;

    let mut b = build_pe64(&code, &imports);
    write_tls_callbacks(&mut b, &[tls_rva]);
    b
}

/// 0.26.0 / WP3.5 探针：**入口点以 `ret` 结尾**。
///
/// 真实样本的 TLS 回调 / `DllMain` / 导出函数几乎都以 `ret` 收尾，而 0.25.0 及之前
/// 入口点栈顶**没有返回地址** —— `ret` 会弹出零页上的 0 并跳进地址 0。
///
/// 样本逻辑：注入链三步 → `ret`（不是 `hlt`）。
///
/// 刻意不进 [`all`]：12 条 golden 基线保持不变。
pub fn build_ret_terminated_pe() -> Vec<u8> {
    let mut a = Asm::new();
    a.mov64(1, 0xFFFF);
    a.mov64(2, 0);
    a.mov64(8, 0x1000);
    a.mov64(9, 0x40);
    a.call_api(2); // VirtualAllocEx
    a.mov_reg(12, 0);
    a.mov64(1, 0xFFFF);
    a.mov_reg(2, 12);
    a.mov64(8, 0x4141_4141);
    a.mov64(9, 4);
    a.call_api(4); // WriteProcessMemory
    a.mov64(1, 0xFFFF);
    a.xor_reg(2, 2);
    a.xor_reg(8, 8);
    a.mov_reg(9, 12);
    a.call_api(6); // CreateRemoteThread
    a.ret(); // ← 关键：不是 hlt

    let (code, stub_ids) = a.finish();
    let imports: Vec<String> = stub_ids
        .iter()
        .filter_map(|id| crate::abi::windows_api(*id).map(|a| a.name.to_string()))
        .collect();
    build_pe64(&code, &imports)
}

/// 0.26.0 / WP3.5 探针：**`hModule` 非零断言**。
///
/// 第一个参数 `hModule` / `DllHandle` 规范上必须是映像基址（`0x1_4000_0000`）。
/// 样本逻辑：`cmp rcx, 0` → `jne exit` → 注入链；即「基址为零就什么都不做」。
/// 0.25.0 及之前 `RCX` 恒为 0 → 判 `Clean`。
///
/// 刻意不进 [`all`]：12 条 golden 基线保持不变。
pub fn build_module_handle_branch_pe() -> Vec<u8> {
    let mut a = Asm::new();
    a.cmp_rcx_imm8(0); // hModule != 0 ?
    let patch = a.jne_placeholder();
    a.mov64(1, 0xFFFF);
    a.mov64(2, 0);
    a.mov64(8, 0x1000);
    a.mov64(9, 0x40);
    a.call_api(2); // VirtualAllocEx
    a.mov_reg(12, 0);
    a.mov64(1, 0xFFFF);
    a.mov_reg(2, 12);
    a.mov64(8, 0x4141_4141);
    a.mov64(9, 4);
    a.call_api(4); // WriteProcessMemory
    a.mov64(1, 0xFFFF);
    a.xor_reg(2, 2);
    a.xor_reg(8, 8);
    a.mov_reg(9, 12);
    a.call_api(6); // CreateRemoteThread
    let exit = a.code.len();
    a.hlt();
    a.patch_rel8(patch, exit);

    let (code, stub_ids) = a.finish();
    let imports: Vec<String> = stub_ids
        .iter()
        .filter_map(|id| crate::abi::windows_api(*id).map(|a| a.name.to_string()))
        .collect();
    build_pe64(&code, &imports)
}

/// 0.26.0 / WP3.5：**TLS 回调按 `DllHandle` 真实分支**。
///
/// 规范上第一个参数 `DllHandle` 必须是映像基址（`0x1_4000_0000`，非零）。样本逻辑：
///
/// ```text
///     cmp rcx, 0                ; DllHandle != 0 ?
///     je  exit                  ; 为零 → 什么都不做直接退出
///     ... 进程注入链 ...
/// exit:
///     hlt
/// ```
///
/// 0.25.0 及之前 `RCX` 恒为 0 → 走 `exit` → 零事件 → 判 `Clean`；规范语义下 `Malicious`。
///
/// 注意与 [`build_module_handle_branch_pe`] 的区别：那个样本把分支放在**主入口点**，
/// 而主入口点规范上**无参数**（`RCX=0` 正确），因此它验证的是「主入口点不得被塞参数」；
/// `hModule` 只在 TLS 回调 / `DllMain` 场景下才有规范取值。
///
/// 刻意不进 [`all`]：12 条 golden 基线保持不变。
pub fn build_tls_module_handle_pe() -> Vec<u8> {
    let mut a = Asm::new();
    a.cmp_rcx_imm8(0); // DllHandle != 0 ?
    let patch = a.je_placeholder();
    a.mov64(1, 0xFFFF);
    a.mov64(2, 0);
    a.mov64(8, 0x1000);
    a.mov64(9, 0x40);
    a.call_api(2); // VirtualAllocEx
    a.mov_reg(12, 0);
    a.mov64(1, 0xFFFF);
    a.mov_reg(2, 12);
    a.mov64(8, 0x4141_4141);
    a.mov64(9, 4);
    a.call_api(4); // WriteProcessMemory
    a.mov64(1, 0xFFFF);
    a.xor_reg(2, 2);
    a.xor_reg(8, 8);
    a.mov_reg(9, 12);
    a.call_api(6); // CreateRemoteThread
    let exit = a.code.len();
    a.hlt();
    a.patch_rel8(patch, exit);

    let (tls_code, stub_ids) = a.finish();
    let imports: Vec<String> = stub_ids
        .iter()
        .filter_map(|id| crate::abi::windows_api(*id).map(|a| a.name.to_string()))
        .collect();

    let mut code = vec![0xF4u8]; // 主入口：单个 hlt，零事件
    let tls_off = align_up(code.len(), 8);
    code.resize(tls_off, 0x90);
    code.extend_from_slice(&tls_code);
    let tls_rva = 0x1000 + tls_off as u32;

    let mut b = build_pe64(&code, &imports);
    write_tls_callbacks(&mut b, &[tls_rva]);
    b
}

/// 把 TLS 目录与回调数组写进 `.idata` 的空闲段。
///
/// **按规范写 VA**（不是 RVA）：`IMAGE_TLS_DIRECTORY64.AddressOfCallBacks` 是 VA，
/// 回调数组的每个元素也是 VA。这是 0.24.0 修复的正是这一点 —— 0.23.0 的解析器
/// 把它们当 RVA，规范样本因此零回调。
fn write_tls_callbacks(b: &mut [u8], callback_rvas: &[u32]) {
    // `.idata` 覆盖 RVA 0x2000..0x2600；导入表用到 0x2400、导出目录用 0x2500 起，
    // 因此 TLS 目录与回调数组放在 0x2440..0x2500 这段空闲区。
    const DIR_RVA: u32 = 0x2460;
    const ARRAY_RVA: u32 = 0x2490;
    const IMAGE_BASE: u64 = 0x1_4000_0000;

    // DataDirectory[9] = TLS
    let dd = OPT_OFF + 112 + 9 * 8;
    b[dd..dd + 4].copy_from_slice(&DIR_RVA.to_le_bytes());
    b[dd + 4..dd + 8].copy_from_slice(&40u32.to_le_bytes());

    // IMAGE_TLS_DIRECTORY64：+24 AddressOfCallBacks（VA）
    let d = idata_off(DIR_RVA);
    let array_va = IMAGE_BASE + ARRAY_RVA as u64;
    b[d + 24..d + 32].copy_from_slice(&array_va.to_le_bytes());

    // 回调数组：每个元素是 VA，以 NULL 结尾。
    let a = idata_off(ARRAY_RVA);
    for (i, rva) in callback_rvas.iter().enumerate() {
        let va = IMAGE_BASE + *rva as u64;
        let o = a + i * 8;
        b[o..o + 8].copy_from_slice(&va.to_le_bytes());
    }
    let term = a + callback_rvas.len() * 8;
    b[term..term + 8].copy_from_slice(&0u64.to_le_bytes());
}

/// 0.24.0 / WP3.5：**转发器导出**负样本。
///
/// 导出表里两项：一项是真实代码（注入链），另一项是**转发器** —— 其
/// `AddressOfFunctions` 的 RVA 落在导出目录范围内，指向 `KERNEL32.Sleep` 字符串。
/// 0.23.0 及之前不识别转发器，会把这个 RVA 当代码地址执行，等于把 ASCII 当指令跑
/// （编造行为）。
///
/// 刻意**不进 [`all`]**。
pub fn build_forwarder_export_pe() -> Vec<u8> {
    let mut a = Asm::new();
    gen_windows(&mut a, SampleKind::Injection);
    let (export_code, stub_ids) = a.finish();
    let imports: Vec<String> = stub_ids
        .iter()
        .filter_map(|id| crate::abi::windows_api(*id).map(|a| a.name.to_string()))
        .collect();

    let mut code = vec![0xF4u8];
    let export_off = align_up(code.len(), 8);
    code.resize(export_off, 0x90);
    code.extend_from_slice(&export_code);
    let export_rva = 0x1000 + export_off as u32;

    let mut b = build_pe64(&code, &imports);
    // 第二项的 RVA 落在导出目录内 → 转发器。`write_exports` 的目录大小是 0x80
    // （0x2500..0x2580），名字串占 0x2560..0x257A，放不下转发目标字符串，
    // 因此这里把目录扩到 0x100 并把转发目标写到 0x2590。
    write_exports(
        &mut b,
        &[
            ("RunPayload".to_string(), export_rva),
            ("ForwardedSleep".to_string(), 0x2590),
        ],
    );
    let dd = OPT_OFF + 112;
    b[dd + 4..dd + 8].copy_from_slice(&0x100u32.to_le_bytes());
    let s = idata_off(0x2590);
    let t = b"KERNEL32.Sleep\0";
    b[s..s + t.len()].copy_from_slice(t);
    b
}

/// 0.24.0 / WP3.5：**纯序号导出**负样本。
///
/// `NumberOfFunctions = 2` 但 `NumberOfNames = 1`：第二项没有名字，只能按序号枚举。
/// 0.23.0 及之前只遍历 `NumberOfNames`，这条无名导出被整条丢弃（漏报）。
///
/// 刻意**不进 [`all`]**。
pub fn build_ordinal_export_pe() -> Vec<u8> {
    let mut a = Asm::new();
    gen_windows(&mut a, SampleKind::Injection);
    let (export_code, stub_ids) = a.finish();
    let imports: Vec<String> = stub_ids
        .iter()
        .filter_map(|id| crate::abi::windows_api(*id).map(|a| a.name.to_string()))
        .collect();

    let mut code = vec![0xF4u8];
    let export_off = align_up(code.len(), 8);
    code.resize(export_off, 0x90);
    code.extend_from_slice(&export_code);
    let export_rva = 0x1000 + export_off as u32;

    let mut b = build_pe64(&code, &imports);
    write_exports_named(
        &mut b,
        &[
            ("RunPayload".to_string(), export_rva),
            (String::new(), export_rva),
        ],
        1,
    );
    b
}

/// 与 [`write_exports`] 相同，但允许「函数项比名字项多」—— 用于纯序号导出。
fn write_exports_named(b: &mut [u8], funcs: &[(String, u32)], n_names: u32) {
    const DIR_RVA: u32 = 0x2500;
    const FUNC_RVA: u32 = 0x2540;
    const NAME_RVA: u32 = 0x2548;
    const ORD_RVA: u32 = 0x2550;
    const STR_RVA: u32 = 0x2560;
    const DLLNAME_RVA: u32 = 0x25C0;

    let dd = OPT_OFF + 112;
    b[dd..dd + 4].copy_from_slice(&DIR_RVA.to_le_bytes());
    b[dd + 4..dd + 8].copy_from_slice(&0x80u32.to_le_bytes());

    let d = idata_off(DIR_RVA);
    b[d + 12..d + 16].copy_from_slice(&DLLNAME_RVA.to_le_bytes());
    b[d + 16..d + 20].copy_from_slice(&1u32.to_le_bytes());
    b[d + 20..d + 24].copy_from_slice(&(funcs.len() as u32).to_le_bytes());
    b[d + 24..d + 28].copy_from_slice(&n_names.to_le_bytes());
    b[d + 28..d + 32].copy_from_slice(&FUNC_RVA.to_le_bytes());
    b[d + 32..d + 36].copy_from_slice(&NAME_RVA.to_le_bytes());
    b[d + 36..d + 40].copy_from_slice(&ORD_RVA.to_le_bytes());

    let mut str_cursor = STR_RVA;
    for (i, (name, rva)) in funcs.iter().enumerate() {
        let f = idata_off(FUNC_RVA) + i * 4;
        b[f..f + 4].copy_from_slice(&rva.to_le_bytes());
        if (i as u32) < n_names {
            let n = idata_off(NAME_RVA) + i * 4;
            b[n..n + 4].copy_from_slice(&str_cursor.to_le_bytes());
            let o = idata_off(ORD_RVA) + i * 2;
            b[o..o + 2].copy_from_slice(&(i as u16).to_le_bytes());
            let s = idata_off(str_cursor);
            let nb = name.as_bytes();
            b[s..s + nb.len()].copy_from_slice(nb);
            str_cursor += nb.len() as u32 + 1;
        }
    }
    let dn = idata_off(DLLNAME_RVA);
    b[dn..dn + 8].copy_from_slice(b"exp.dll\0");
}

#[allow(clippy::too_many_arguments)]
fn phdr(
    b: &mut [u8],
    off: usize,
    ty: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
) {
    b[off..off + 4].copy_from_slice(&ty.to_le_bytes());
    b[off + 4..off + 8].copy_from_slice(&flags.to_le_bytes());
    b[off + 8..off + 16].copy_from_slice(&offset.to_le_bytes());
    b[off + 16..off + 24].copy_from_slice(&vaddr.to_le_bytes());
    b[off + 32..off + 40].copy_from_slice(&filesz.to_le_bytes());
    b[off + 40..off + 48].copy_from_slice(&memsz.to_le_bytes());
    b[off + 48..off + 56].copy_from_slice(&0x1000u64.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use panopt_analysis::format::{parse_image, FormatLimits, ImageKind};

    #[test]
    fn generates_twelve_samples() {
        let a = all();
        assert_eq!(a.len(), 12);
        let mut names: Vec<&str> = a.iter().map(|(n, _)| n.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 12);
        assert!(a.iter().all(|(_, b)| !b.is_empty()));
    }

    #[test]
    fn pe_samples_parse_with_real_sections_and_imports() {
        for k in SampleKind::ALL
            .iter()
            .copied()
            .filter(|k| *k != SampleKind::Malformed)
        {
            let b = build(k, GuestOs::Windows);
            let img = parse_image(&b, &FormatLimits::default()).unwrap();
            assert_eq!(img.kind, ImageKind::Pe64, "{k:?}");
            assert_eq!(img.sections.len(), 2, "{k:?} 应有 .text/.idata");
            assert_eq!(img.entry_rva, 0x1000);
            if k == SampleKind::Injection {
                assert!(img.imports.iter().any(|i| i.name == "VirtualAllocEx"));
                assert!(img.imports.iter().any(|i| i.name == "CreateRemoteThread"));
            }
        }
    }

    #[test]
    fn elf_samples_parse_with_loadable_segments() {
        for k in SampleKind::ALL
            .iter()
            .copied()
            .filter(|k| *k != SampleKind::Malformed)
        {
            let b = build(k, GuestOs::Linux);
            let img = parse_image(&b, &FormatLimits::default()).unwrap();
            assert_eq!(img.kind, ImageKind::Elf64, "{k:?}");
            assert_eq!(img.entry_rva, ELF_ENTRY);
            assert!(img.sections.iter().any(|s| s.prot.exec));
        }
    }

    #[test]
    fn generated_code_contains_abi_stubs() {
        let (code, ids) = gen_code(SampleKind::Injection, GuestOs::Windows);
        assert!(ids.contains(&2) && ids.contains(&4) && ids.contains(&6));
        assert!(code.windows(5).any(|w| w[0] == 0xCC));
        assert!(code.contains(&0xF4), "必须以 hlt 结束");
    }

    #[test]
    fn malformed_samples_are_truncated_but_nonempty() {
        let p = build(SampleKind::Malformed, GuestOs::Windows);
        assert_eq!(p.len(), 0x40);
        assert!(parse_image(&p, &FormatLimits::default()).is_err());
        let e = build(SampleKind::Malformed, GuestOs::Linux);
        assert_eq!(e.len(), 0x20);
    }

    #[test]
    fn fixture_generation_is_deterministic() {
        assert_eq!(all(), all(), "同输入必须产出逐字节相同的样本");
    }
}
