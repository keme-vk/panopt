//! 客户机伪环境：VFS / 注册表 / 网络 / 进程对象，全部驻留内存，不落宿主盘、不联网。
//! `SpoofConfig` 是模拟执行相对真实沙箱最被低估的优势：可强制触发条件性恶意行为。

use std::collections::BTreeMap;

#[derive(Debug, Clone, Default)]
pub struct Vfs {
    files: BTreeMap<String, Vec<u8>>,
    pub open_count: u32,
}

impl Vfs {
    pub fn create(&mut self, path: &str) -> u64 {
        self.open_count = self.open_count.saturating_add(1);
        self.files.entry(path.to_string()).or_default();
        self.open_count as u64
    }
    pub fn write(&mut self, path: &str, data: &[u8]) {
        let f = self.files.entry(path.to_string()).or_default();
        // 客户机写入量级受上层 BudgetMeter 约束，这里再给一个硬上限防失控。
        let n = data.len().min(1 << 20);
        f.extend_from_slice(&data[..n]);
    }
    pub fn read(&self, path: &str) -> Option<&[u8]> {
        self.files.get(path).map(Vec::as_slice)
    }
    /// 0.11.0：删除一个虚拟文件，供 unlinkat / DeleteFile 类真桩产生真实状态副作用。
    pub fn remove(&mut self, path: &str) -> bool {
        self.files.remove(path).is_some()
    }
    pub fn paths(&self) -> impl Iterator<Item = &String> {
        self.files.keys()
    }
    pub fn len(&self) -> usize {
        self.files.len()
    }
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }
}

#[derive(Debug, Clone, Default)]
pub struct Registry {
    keys: BTreeMap<String, String>,
}
impl Registry {
    pub fn open(&mut self, key: &str) -> u64 {
        self.keys.entry(key.to_string()).or_default();
        0x1234
    }
    pub fn set(&mut self, key: &str, value: &str) {
        self.keys.insert(key.to_string(), value.to_string());
    }
    /// 0.11.0：删除一个注册表值，供 RegDeleteValue* 真桩产生状态副作用。
    pub fn delete(&mut self, key: &str) -> bool {
        self.keys.remove(key).is_some()
    }
    pub fn get(&self, key: &str) -> Option<&str> {
        self.keys.get(key).map(String::as_str)
    }
    pub fn entries(&self) -> impl Iterator<Item = (&String, &String)> {
        self.keys.iter()
    }
    pub fn len(&self) -> usize {
        self.keys.len()
    }
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

#[derive(Debug, Clone, Default)]
pub struct NetworkSinks {
    pub endpoints: Vec<String>,
    pub bytes_out: u64,
}
impl NetworkSinks {
    pub fn connect(&mut self, host: &str) -> u64 {
        self.endpoints.push(host.to_string());
        self.endpoints.len() as u64
    }
    pub fn send(&mut self, n: u64) {
        self.bytes_out = self.bytes_out.saturating_add(n);
    }
}

#[derive(Debug, Clone, Default)]
pub struct ProcessTable {
    procs: BTreeMap<u32, String>,
    next_pid: u32,
}
impl ProcessTable {
    pub fn new() -> Self {
        Self {
            procs: BTreeMap::new(),
            next_pid: 1000,
        }
    }
    pub fn spawn(&mut self, what: &str) -> u32 {
        let pid = self.next_pid;
        self.next_pid = self.next_pid.saturating_add(1);
        self.procs.insert(pid, what.to_string());
        pid
    }
    pub fn get(&self, pid: u32) -> Option<&str> {
        self.procs.get(&pid).map(String::as_str)
    }
    pub fn len(&self) -> usize {
        self.procs.len()
    }
    pub fn is_empty(&self) -> bool {
        self.procs.is_empty()
    }
}

/// 环境欺骗配置（S5.2）。所有字段确定性，回放可复现。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoofConfig {
    /// GetSystemTime / gettimeofday 返回的固定 FILETIME 风格值。
    pub system_time: u64,
    /// IsDebuggerPresent 返回值；true 可用于触发「检测到调试器就提前退出」的反分析分支。
    pub debugger_present: bool,
    pub computer_name: String,
    pub user_name: String,
    /// 按 API/syscall 名强制覆盖返回值，用于逼出条件性恶意行为。
    pub return_override: BTreeMap<String, i64>,
    /// 伪注册表中预置的键值。
    pub registry_seed: BTreeMap<String, String>,
}

impl Default for SpoofConfig {
    fn default() -> Self {
        Self {
            system_time: 0x01D0_0000_0000_0000,
            debugger_present: false,
            computer_name: "PANOPT-LAB".into(),
            user_name: "analyst".into(),
            return_override: BTreeMap::new(),
            registry_seed: BTreeMap::new(),
        }
    }
}

impl SpoofConfig {
    pub fn override_ret(&self, name: &str, default: i64) -> i64 {
        self.return_override
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| *v)
            .unwrap_or(default)
    }

    /// 0.25.0 / WP3.5：`return_override` 里是否**显式指定**了这个名字。
    ///
    /// 与 `override_ret` 的区别很重要：后者只回答「值是多少」，前者回答
    /// 「分析师有没有干预过这个事件」。0.24.0 及之前用 `overridden != retval`
    /// 判断是否打 `spoofed` 标签，于是**覆盖值恰好等于原值时完全无痕** ——
    /// 分析师设了覆盖，报告里却看不到任何痕迹。
    ///
    /// 披露要回答的是「多少事件被显式干预」，不是「多少事件的值碰巧变了」。
    pub fn has_override(&self, name: &str) -> bool {
        self.return_override
            .keys()
            .any(|k| k.eq_ignore_ascii_case(name))
    }

    /// 0.25.0 / WP3.5：这个 API/syscall 的返回值是否**本身**就来自伪环境。
    ///
    /// 0.24.0 及之前只有 `return_override` 命中才打 `spoofed` 标签，于是
    /// `IsDebuggerPresent` 返回 `debugger_present`、`GetSystemTime` 写入
    /// `system_time`、`GetComputerNameW` 写入 `computer_name` 这些**固有编造**
    /// 在轨迹上与「真实桩返回值」无法区分 —— 报告等于隐瞒了「这个判定建立在
    /// 编造的环境之上」。这不是漏报，是**披露缺失**。
    ///
    /// 返回 `true` 的名字在事件上打 `spoofed:builtin`，与 `return_override`
    /// 命中的 `spoofed:override` 分开计数，便于复核「多少证据来自编造环境」。
    ///
    /// 判据是**保守**的：只有返回值/写入值直接取自 `SpoofConfig` 字段的才算。
    /// VFS / 注册表 / 网络 sink / 进程表虽然也是伪环境，但它们是模拟执行的
    /// 固有语义（`attempted` 已声明），不是「欺骗」—— 把它们全标成 spoofed
    /// 会让标签失去区分度。
    pub fn is_builtin_spoofed(name: &str) -> bool {
        matches!(
            name,
            "IsDebuggerPresent"
                | "GetSystemTime"
                | "GetComputerNameW"
                | "GetComputerNameExW"
                | "GetUserNameW"
                | "gettimeofday"
                | "clock_gettime"
        )
    }
}

#[derive(Debug, Clone)]
pub struct Environment {
    pub vfs: Vfs,
    pub registry: Registry,
    pub network: NetworkSinks,
    pub processes: ProcessTable,
    /// 0.11.0：句柄表的内存镜像。只在客户机内驻留，句柄号确定性分配，便于回放。
    pub handles: BTreeMap<String, u64>,
    pub spoof: SpoofConfig,
}

impl Default for Environment {
    fn default() -> Self {
        Self::new(SpoofConfig::default())
    }
}

impl Environment {
    pub fn new(spoof: SpoofConfig) -> Self {
        let mut registry = Registry::default();
        for (k, v) in &spoof.registry_seed {
            registry.set(k, v);
        }
        Self {
            vfs: Vfs::default(),
            registry,
            network: NetworkSinks::default(),
            processes: ProcessTable::new(),
            handles: BTreeMap::new(),
            spoof,
        }
    }

    /// 为模块 / 进程 / 节等对象分配一个稳定的客户机句柄。
    /// 键相同则句柄相同，保证同输入回放逐字节一致。
    pub fn intern_handle(&mut self, key: &str) -> u64 {
        if let Some(h) = self.handles.get(key) {
            return *h;
        }
        let h = 0x5000_0000u64 + (self.handles.len() as u64 + 1) * 0x1000;
        self.handles.insert(key.to_string(), h);
        h
    }

    pub fn handle(&self, key: &str) -> Option<u64> {
        self.handles.get(key).copied()
    }

    pub fn close_handle(&mut self, h: u64) -> bool {
        let key = self
            .handles
            .iter()
            .find(|(_, v)| **v == h)
            .map(|(k, _)| k.clone());
        match key {
            Some(k) => self.handles.remove(&k).is_some(),
            None => false,
        }
    }

    /// 从虚拟内存读一个以 NUL 结尾的字符串（有界，抗畸形指针）。
    pub fn read_cstring(mem: &panopt_cpu::GuestMemory, addr: u64, max: usize) -> String {
        if addr == 0 {
            return String::new();
        }
        let mut out = Vec::new();
        for i in 0..max.min(256) {
            let mut b = [0u8; 1];
            if mem.read(addr.wrapping_add(i as u64), &mut b).is_err() {
                break;
            }
            if b[0] == 0 {
                break;
            }
            out.push(b[0]);
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    /// 从客户机内存读 UTF-16LE 字符串（Windows 宽 API 参数）。
    pub fn read_wstring(mem: &panopt_cpu::GuestMemory, addr: u64, max_chars: usize) -> String {
        if addr == 0 {
            return String::new();
        }
        let mut units = Vec::new();
        for i in 0..max_chars.min(256) {
            let mut b = [0u8; 2];
            if mem.read(addr.wrapping_add((i * 2) as u64), &mut b).is_err() {
                break;
            }
            let u = u16::from_le_bytes(b);
            if u == 0 {
                break;
            }
            units.push(u);
        }
        String::from_utf16_lossy(&units)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vfs_and_registry_stay_in_memory() {
        let mut e = Environment::default();
        e.vfs.create("C:\\Temp\\drop.bin");
        e.vfs.write("C:\\Temp\\drop.bin", b"MZ");
        assert_eq!(e.vfs.read("C:\\Temp\\drop.bin"), Some(&b"MZ"[..]));
        e.registry
            .open("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run");
        e.registry.set("HKCU\\Run\\evil", "C:\\evil.exe");
        assert_eq!(e.registry.get("HKCU\\Run\\evil"), Some("C:\\evil.exe"));
    }

    #[test]
    fn spoof_return_override_is_case_insensitive() {
        let mut s = SpoofConfig::default();
        s.return_override.insert("IsDebuggerPresent".into(), 0);
        assert_eq!(s.override_ret("isdebuggerpresent", 1), 0);
        assert_eq!(s.override_ret("Sleep", 42), 42);
    }

    #[test]
    fn spoof_registry_seed_is_applied() {
        let mut s = SpoofConfig::default();
        s.registry_seed
            .insert("HKLM\\Date".into(), "2026-11-10".into());
        let e = Environment::new(s);
        assert_eq!(e.registry.get("HKLM\\Date"), Some("2026-11-10"));
    }

    #[test]
    fn read_cstring_is_bounded() {
        use panopt_core::memprot::Prot;
        use panopt_cpu::GuestMemory;
        let mut m = GuestMemory::new(0x1000_0000, 0x1000);
        m.map(0x2000, 0x1000, Prot::RW, "str").unwrap();
        m.write(0x2000, b"hello\0world").unwrap();
        assert_eq!(Environment::read_cstring(&m, 0x2000, 4), "hell");
        assert_eq!(Environment::read_cstring(&m, 0x2000, 256), "hello");
        assert_eq!(Environment::read_cstring(&m, 0x9000, 256), "");
    }

    #[test]
    fn handles_are_stable_and_closeable() {
        let mut e = Environment::default();
        let h1 = e.intern_handle("module:evil.dll");
        let h2 = e.intern_handle("module:evil.dll");
        assert_eq!(h1, h2);
        assert_eq!(e.handle("module:evil.dll"), Some(h1));
        assert!(e.close_handle(h1));
        assert_eq!(e.handle("module:evil.dll"), None);
        assert!(!e.close_handle(h1));
    }

    #[test]
    fn vfs_remove_and_registry_delete_are_real() {
        let mut e = Environment::default();
        e.vfs.create("/tmp/x");
        assert!(e.vfs.remove("/tmp/x"));
        assert!(!e.vfs.remove("/tmp/x"));
        e.registry.set("HKCU\\Run\\x", "y");
        assert!(e.registry.delete("HKCU\\Run\\x"));
        assert!(!e.registry.delete("HKCU\\Run\\x"));
    }

    #[test]
    fn read_wstring_decodes_utf16() {
        use panopt_core::memprot::Prot;
        use panopt_cpu::GuestMemory;
        let mut m = GuestMemory::new(0x1000_0000, 0x1000);
        m.map(0x2000, 0x1000, Prot::RW, "str").unwrap();
        let s: Vec<u16> = "evil.exe".encode_utf16().chain([0]).collect();
        let bytes: Vec<u8> = s.iter().flat_map(|u| u.to_le_bytes()).collect();
        m.write(0x2000, &bytes).unwrap();
        assert_eq!(Environment::read_wstring(&m, 0x2000, 64), "evil.exe");
    }
}
