//! ABI 元数据表：Windows API 与 Linux syscall 的编号、参数名、能力标签。
//!
//! `capability` 是「与 OS 无关的能力名」，正是判定层 `behavior::normalize` 用来
//! 把 Windows / Linux 两条轨迹归一化到同一套规则上的键（前两篇 R6 的对策）。

use panopt_core::event::EventKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiDef {
    pub id: u32,
    pub name: &'static str,
    pub args: &'static [&'static str],
    pub capability: &'static str,
    pub kind: EventKind,
}

/// `cap:*` 能力标签：与 `panopt_analysis::behavior::canonical` 的键保持一致。
pub mod cap {
    pub const ALLOC_EXEC: &str = "alloc_exec";
    pub const REMOTE_WRITE: &str = "remote_write";
    pub const REMOTE_THREAD: &str = "remote_thread";
    pub const PERSIST: &str = "persist";
    /// 持久化「打开写入位置」这一阶段，单独拆出来才能与 `PERSIST` 组成两阶段行为链。
    pub const PERSIST_OPEN: &str = "persist_open";
    pub const NETWORK: &str = "network";
    pub const FILE: &str = "file";
    pub const DISCOVERY: &str = "discovery";
    pub const ANTI_ANALYSIS: &str = "anti_analysis";
    pub const IMPACT: &str = "impact";
    pub const MICRO: &str = "micro";
    /// 0.8.0 新增：凭据访问（句柄获取 + 目标内存读取 + 外带）。
    pub const CREDENTIAL: &str = "credential";
    /// 0.8.0 新增：落盘/下载后执行（下载器与投放器主链）。
    pub const DOWNLOAD_EXEC: &str = "download_exec";
    /// 0.8.0 新增：进程镂空 / 映射替换等强规避。
    pub const HOLLOWING: &str = "hollowing";
    /// 0.8.0 新增：通用执行（创建进程 / shell 执行）。
    pub const EXEC: &str = "exec";
}

/// ABI 覆盖深度（0.8.0 / ADR 0006）。
///
/// 元数据表只表达「认识这个调用」，不等于「真的模拟了它的副作用」。把两者拆开，
/// 才能在扩大 ABI 覆盖时不制造「表里登记即已实现」的假象：
/// - `Emulated`：`handle_api` / `handle_syscall` 有显式分支，改变模拟状态或返回有语义的值；
/// - `Observed` ：已登记，事件/参数/能力标签照常产出，但只有中性返回值，未模拟副作用；
/// - `Unknown`  ：表外未知调用，必然 `unimplemented`，压低覆盖率。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmulationTier {
    Emulated,
    Observed,
    Unknown,
}

/// 有显式行为桩的 Windows API id。必须与 `emulation::handle_api` 的显式 match 分支同步；
/// `abi_tests` 里的一致性测试会复验，新增桩时必须同时更新这里。
pub const EMULATED_WINDOWS_API_IDS: &[u32] = &[
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
    27, 28, 29, 30, 31, 32, 33, 34, 35, 37, 38, 39, 40, 43, 44, 45, 47, 48, 58, 60,
];

/// 有显式行为桩的 Linux syscall 号，语义同上。
pub const EMULATED_LINUX_SYSCALL_NRS: &[u64] = &[
    0, 1, 2, 5, 9, 10, 17, 18, 20, 22, 35, 39, 41, 42, 43, 44, 45, 56, 57, 59, 60, 63, 82, 83, 87,
    94, 96, 101, 102, 228, 231, 257, 269, 310, 322,
];

pub fn windows_tier(id: u32) -> EmulationTier {
    if windows_api(id).is_none() {
        EmulationTier::Unknown
    } else if EMULATED_WINDOWS_API_IDS.contains(&id) {
        EmulationTier::Emulated
    } else {
        EmulationTier::Observed
    }
}

pub fn linux_tier(nr: u64) -> EmulationTier {
    if linux_syscall(nr).is_none() {
        EmulationTier::Unknown
    } else if EMULATED_LINUX_SYSCALL_NRS.contains(&nr) {
        EmulationTier::Emulated
    } else {
        EmulationTier::Observed
    }
}

/// 0.13.0 识别面扩展用的紧凑构造器。新增项一律不在 `EMULATED_WINDOWS_API_IDS`
/// 中，因此 `windows_tier()` 会诚实标成 `Observed`，不会被误读成真桩。
macro_rules! observed_api {
    ($id:expr, $name:literal, $cap:expr, $kind:expr, $($arg:literal),* $(,)?) => {
        ApiDef {
            id: $id,
            name: $name,
            args: &[$($arg),*],
            capability: $cap,
            kind: $kind,
        }
    };
}

pub const WINDOWS_APIS: &[ApiDef] = &[
    ApiDef {
        id: 1,
        name: "VirtualAlloc",
        args: &["lpAddress", "dwSize", "flAllocationType", "flProtect"],
        capability: cap::ALLOC_EXEC,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 2,
        name: "VirtualAllocEx",
        args: &[
            "hProcess",
            "lpAddress",
            "dwSize",
            "flAllocationType",
            "flProtect",
        ],
        capability: cap::ALLOC_EXEC,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 3,
        name: "VirtualProtect",
        args: &["lpAddress", "dwSize", "flNewProtect", "lpflOldProtect"],
        capability: cap::ALLOC_EXEC,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 4,
        name: "WriteProcessMemory",
        args: &["hProcess", "lpBaseAddress", "lpBuffer", "nSize"],
        capability: cap::REMOTE_WRITE,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 5,
        name: "NtWriteVirtualMemory",
        args: &[
            "ProcessHandle",
            "BaseAddress",
            "Buffer",
            "NumberOfBytesToWrite",
        ],
        capability: cap::REMOTE_WRITE,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 6,
        name: "CreateRemoteThread",
        args: &[
            "hProcess",
            "lpThreadAttributes",
            "dwStackSize",
            "lpStartAddress",
        ],
        capability: cap::REMOTE_THREAD,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 7,
        name: "NtCreateThreadEx",
        args: &["ThreadHandle", "ProcessHandle", "StartRoutine"],
        capability: cap::REMOTE_THREAD,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 8,
        name: "RegOpenKeyExW",
        args: &["hKey", "lpSubKey", "ulOptions", "samDesired"],
        capability: cap::PERSIST_OPEN,
        kind: EventKind::Registry,
    },
    ApiDef {
        id: 9,
        name: "RegOpenKey",
        args: &["hKey", "lpSubKey", "phkResult"],
        capability: cap::PERSIST_OPEN,
        kind: EventKind::Registry,
    },
    ApiDef {
        id: 10,
        name: "RegSetValueExW",
        args: &["hKey", "lpValueName", "dwType", "lpData"],
        capability: cap::PERSIST,
        kind: EventKind::Registry,
    },
    ApiDef {
        id: 11,
        name: "RegSetValueEx",
        args: &["hKey", "lpValueName", "dwType", "lpData"],
        capability: cap::PERSIST,
        kind: EventKind::Registry,
    },
    ApiDef {
        id: 12,
        name: "CreateServiceW",
        args: &["hSCManager", "lpServiceName", "lpBinaryPathName"],
        capability: cap::PERSIST,
        kind: EventKind::Process,
    },
    ApiDef {
        id: 13,
        name: "CreateFileW",
        args: &[
            "lpFileName",
            "dwDesiredAccess",
            "dwShareMode",
            "dwCreationDisposition",
        ],
        capability: cap::FILE,
        kind: EventKind::File,
    },
    ApiDef {
        id: 14,
        name: "WriteFile",
        args: &["hFile", "lpBuffer", "nNumberOfBytesToWrite"],
        capability: cap::FILE,
        kind: EventKind::File,
    },
    ApiDef {
        id: 15,
        name: "ReadFile",
        args: &["hFile", "lpBuffer", "nNumberOfBytesToRead"],
        capability: cap::FILE,
        kind: EventKind::File,
    },
    ApiDef {
        id: 16,
        name: "DeleteFileW",
        args: &["lpFileName"],
        capability: cap::IMPACT,
        kind: EventKind::File,
    },
    ApiDef {
        id: 17,
        name: "WinHttpOpen",
        args: &["pszAgentW", "dwAccessType"],
        capability: cap::NETWORK,
        kind: EventKind::Network,
    },
    ApiDef {
        id: 18,
        name: "WinHttpConnect",
        args: &["hSession", "pswzServerName", "nServerPort"],
        capability: cap::NETWORK,
        kind: EventKind::Network,
    },
    ApiDef {
        id: 19,
        name: "WinHttpSendRequest",
        args: &["hRequest", "lpszHeaders", "dwOptionalLength"],
        capability: cap::NETWORK,
        kind: EventKind::Network,
    },
    ApiDef {
        id: 20,
        name: "WSAConnect",
        args: &["s", "name", "namelen"],
        capability: cap::NETWORK,
        kind: EventKind::Network,
    },
    ApiDef {
        id: 21,
        name: "connect",
        args: &["sockfd", "addr", "addrlen"],
        capability: cap::NETWORK,
        kind: EventKind::Network,
    },
    ApiDef {
        id: 22,
        name: "Sleep",
        args: &["dwMilliseconds"],
        capability: cap::ANTI_ANALYSIS,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 23,
        name: "IsDebuggerPresent",
        args: &[],
        capability: cap::ANTI_ANALYSIS,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 24,
        name: "NtQueryInformationProcess",
        args: &["ProcessHandle", "ProcessInformationClass"],
        capability: cap::ANTI_ANALYSIS,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 25,
        name: "GetSystemTime",
        args: &["lpSystemTime"],
        capability: cap::DISCOVERY,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 26,
        name: "GetComputerNameW",
        args: &["lpBuffer", "lpnSize"],
        capability: cap::DISCOVERY,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 27,
        name: "CreateToolhelp32Snapshot",
        args: &["dwFlags", "th32ProcessID"],
        capability: cap::DISCOVERY,
        kind: EventKind::Process,
    },
    ApiDef {
        id: 28,
        name: "ExitProcess",
        args: &["uExitCode"],
        capability: cap::MICRO,
        kind: EventKind::Process,
    },
    ApiDef {
        id: 29,
        name: "GetProcAddress",
        args: &["hModule", "lpProcName"],
        capability: cap::MICRO,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 30,
        name: "LoadLibraryW",
        args: &["lpLibFileName"],
        capability: cap::MICRO,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 31,
        name: "CloseHandle",
        args: &["hObject"],
        capability: cap::MICRO,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 32,
        name: "VirtualFree",
        args: &["lpAddress", "dwSize", "dwFreeType"],
        capability: cap::MICRO,
        kind: EventKind::Api,
    },
    // ---- 0.8.0 / WP2.2：凭据访问链 ----
    ApiDef {
        id: 33,
        name: "OpenProcess",
        args: &["dwDesiredAccess", "bInheritHandle", "dwProcessId"],
        capability: cap::CREDENTIAL,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 34,
        name: "ReadProcessMemory",
        args: &["hProcess", "lpBaseAddress", "lpBuffer", "nSize"],
        capability: cap::CREDENTIAL,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 35,
        name: "NtOpenProcess",
        args: &["ProcessHandle", "DesiredAccess", "ClientId"],
        capability: cap::CREDENTIAL,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 36,
        name: "MiniDumpWriteDump",
        args: &["hProcess", "ProcessId", "hFile", "DumpType"],
        capability: cap::CREDENTIAL,
        kind: EventKind::Api,
    },
    // ---- 0.8.0 / WP2.2：进程镂空与远程线程 ----
    ApiDef {
        id: 37,
        name: "NtUnmapViewOfSection",
        args: &["ProcessHandle", "BaseAddress"],
        capability: cap::HOLLOWING,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 38,
        name: "VirtualProtectEx",
        args: &["hProcess", "lpAddress", "dwSize", "flNewProtect"],
        capability: cap::HOLLOWING,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 39,
        name: "NtCreateSection",
        args: &["SectionHandle", "DesiredAccess", "MaximumSize"],
        capability: cap::HOLLOWING,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 40,
        name: "NtMapViewOfSection",
        args: &["SectionHandle", "ProcessHandle", "BaseAddress"],
        capability: cap::HOLLOWING,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 41,
        name: "QueueUserAPC",
        args: &["pfnAPC", "hThread", "dwData"],
        capability: cap::REMOTE_THREAD,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 42,
        name: "SetThreadContext",
        args: &["hThread", "lpContext"],
        capability: cap::REMOTE_THREAD,
        kind: EventKind::Api,
    },
    // ---- 0.8.0 / WP2.2：下载执行链 ----
    ApiDef {
        id: 43,
        name: "URLDownloadToFileW",
        args: &["pCaller", "szURL", "szFileName", "dwReserved"],
        capability: cap::DOWNLOAD_EXEC,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 44,
        name: "WinExec",
        args: &["lpCmdLine", "uCmdShow"],
        capability: cap::EXEC,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 45,
        name: "CreateProcessW",
        args: &["lpApplicationName", "lpCommandLine", "lpProcessAttributes"],
        capability: cap::EXEC,
        kind: EventKind::Process,
    },
    ApiDef {
        id: 46,
        name: "ShellExecuteW",
        args: &["hwnd", "lpOperation", "lpFile", "lpParameters"],
        capability: cap::EXEC,
        kind: EventKind::Api,
    },
    // ---- 0.8.0 / WP2.2：持久化补充 ----
    ApiDef {
        id: 47,
        name: "RegCreateKeyExW",
        args: &["hKey", "lpSubKey", "Reserved", "phkResult"],
        capability: cap::PERSIST_OPEN,
        kind: EventKind::Registry,
    },
    ApiDef {
        id: 48,
        name: "RegDeleteValueW",
        args: &["hKey", "lpValueName"],
        capability: cap::IMPACT,
        kind: EventKind::Registry,
    },
    ApiDef {
        id: 49,
        name: "SetWindowsHookExW",
        args: &["idHook", "lpfn", "hMod", "dwThreadId"],
        capability: cap::PERSIST,
        kind: EventKind::Api,
    },
    // ---- 0.8.0 / WP2.2：反分析补充 ----
    ApiDef {
        id: 50,
        name: "CheckRemoteDebuggerPresent",
        args: &["hProcess", "pbDebuggerPresent"],
        capability: cap::ANTI_ANALYSIS,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 51,
        name: "NtQuerySystemInformation",
        args: &["SystemInformationClass", "SystemInformation"],
        capability: cap::ANTI_ANALYSIS,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 52,
        name: "GetTickCount",
        args: &[],
        capability: cap::ANTI_ANALYSIS,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 53,
        name: "OutputDebugStringW",
        args: &["lpOutputString"],
        capability: cap::ANTI_ANALYSIS,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 54,
        name: "NtSetInformationThread",
        args: &["ThreadHandle", "ThreadInformationClass"],
        capability: cap::ANTI_ANALYSIS,
        kind: EventKind::Api,
    },
    // ---- 0.8.0 / WP2.2：发现补充 ----
    ApiDef {
        id: 55,
        name: "GetSystemInfo",
        args: &["lpSystemInfo"],
        capability: cap::DISCOVERY,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 56,
        name: "GetModuleHandleW",
        args: &["lpModuleName"],
        capability: cap::DISCOVERY,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 57,
        name: "GetAdaptersInfo",
        args: &["pAdapterInfo", "pOutBufLen"],
        capability: cap::DISCOVERY,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 58,
        name: "GetUserNameW",
        args: &["lpBuffer", "pcbBuffer"],
        capability: cap::DISCOVERY,
        kind: EventKind::Api,
    },
    ApiDef {
        id: 59,
        name: "GetComputerNameExW",
        args: &["NameType", "lpBuffer", "lpnSize"],
        capability: cap::DISCOVERY,
        kind: EventKind::Api,
    },
    // ---- 0.8.0 / WP2.2：文件与网络补充 ----
    ApiDef {
        id: 60,
        name: "CopyFileW",
        args: &["lpExistingFileName", "lpNewFileName", "bFailIfExists"],
        capability: cap::FILE,
        kind: EventKind::File,
    },
    ApiDef {
        id: 61,
        name: "MoveFileExW",
        args: &["lpExistingFileName", "lpNewFileName", "dwFlags"],
        capability: cap::FILE,
        kind: EventKind::File,
    },
    ApiDef {
        id: 62,
        name: "CreateDirectoryW",
        args: &["lpPathName", "lpSecurityAttributes"],
        capability: cap::FILE,
        kind: EventKind::File,
    },
    ApiDef {
        id: 63,
        name: "FindFirstFileW",
        args: &["lpFileName", "lpFindFileData"],
        capability: cap::DISCOVERY,
        kind: EventKind::File,
    },
    ApiDef {
        id: 64,
        name: "InternetOpenUrlW",
        args: &["hInternet", "lpszUrl", "lpszHeaders", "dwHeadersLength"],
        capability: cap::NETWORK,
        kind: EventKind::Network,
    },
    // ---- 0.13.0 / H2-WP2.2：识别面扩展到 150 项（全部 Observed） ----
    // 这里登记的是「能识别调用名与能力归因」，不新增行为桩；真桩集合仍保持 46 项。
    observed_api!(
        65,
        "VirtualQuery",
        cap::DISCOVERY,
        EventKind::Api,
        "lpAddress",
        "lpBuffer",
        "dwLength"
    ),
    observed_api!(
        66,
        "VirtualQueryEx",
        cap::DISCOVERY,
        EventKind::Api,
        "hProcess",
        "lpAddress",
        "lpBuffer"
    ),
    observed_api!(
        67,
        "VirtualLock",
        cap::MICRO,
        EventKind::Api,
        "lpAddress",
        "dwSize"
    ),
    observed_api!(
        68,
        "VirtualUnlock",
        cap::MICRO,
        EventKind::Api,
        "lpAddress",
        "dwSize"
    ),
    observed_api!(
        69,
        "VirtualAllocExNuma",
        cap::ALLOC_EXEC,
        EventKind::Api,
        "hProcess",
        "lpAddress",
        "dwSize",
        "flProtect"
    ),
    observed_api!(
        70,
        "CreateFileMappingW",
        cap::ALLOC_EXEC,
        EventKind::Api,
        "hFile",
        "lpAttributes",
        "flProtect"
    ),
    observed_api!(
        71,
        "OpenFileMappingW",
        cap::ALLOC_EXEC,
        EventKind::Api,
        "dwDesiredAccess",
        "bInheritHandle",
        "lpName"
    ),
    observed_api!(
        72,
        "MapViewOfFile",
        cap::ALLOC_EXEC,
        EventKind::Api,
        "hFileMappingObject",
        "dwDesiredAccess",
        "dwFileOffsetHigh"
    ),
    observed_api!(
        73,
        "MapViewOfFileEx",
        cap::ALLOC_EXEC,
        EventKind::Api,
        "hFileMappingObject",
        "dwDesiredAccess",
        "lpBaseAddress"
    ),
    observed_api!(
        74,
        "UnmapViewOfFile",
        cap::HOLLOWING,
        EventKind::Api,
        "lpBaseAddress"
    ),
    observed_api!(
        75,
        "FlushViewOfFile",
        cap::FILE,
        EventKind::Api,
        "lpBaseAddress",
        "dwNumberOfBytesToFlush"
    ),
    observed_api!(
        76,
        "HeapAlloc",
        cap::MICRO,
        EventKind::Api,
        "hHeap",
        "dwFlags",
        "dwBytes"
    ),
    observed_api!(
        77,
        "HeapFree",
        cap::MICRO,
        EventKind::Api,
        "hHeap",
        "dwFlags",
        "lpMem"
    ),
    observed_api!(
        78,
        "HeapCreate",
        cap::MICRO,
        EventKind::Api,
        "flOptions",
        "dwInitialSize",
        "dwMaximumSize"
    ),
    observed_api!(79, "HeapDestroy", cap::MICRO, EventKind::Api, "hHeap"),
    observed_api!(
        80,
        "LocalAlloc",
        cap::MICRO,
        EventKind::Api,
        "uFlags",
        "uBytes"
    ),
    observed_api!(
        81,
        "GlobalAlloc",
        cap::MICRO,
        EventKind::Api,
        "uFlags",
        "dwBytes"
    ),
    observed_api!(
        82,
        "RtlAllocateHeap",
        cap::MICRO,
        EventKind::Api,
        "HeapHandle",
        "Flags",
        "Size"
    ),
    observed_api!(
        83,
        "RtlFreeHeap",
        cap::MICRO,
        EventKind::Api,
        "HeapHandle",
        "Flags",
        "BaseAddress"
    ),
    observed_api!(
        84,
        "NtAllocateVirtualMemory",
        cap::ALLOC_EXEC,
        EventKind::Api,
        "ProcessHandle",
        "BaseAddress",
        "RegionSize",
        "Protect"
    ),
    observed_api!(
        85,
        "NtFreeVirtualMemory",
        cap::MICRO,
        EventKind::Api,
        "ProcessHandle",
        "BaseAddress",
        "RegionSize",
        "FreeType"
    ),
    observed_api!(
        86,
        "NtProtectVirtualMemory",
        cap::ALLOC_EXEC,
        EventKind::Api,
        "ProcessHandle",
        "BaseAddress",
        "RegionSize",
        "NewAccessProtection"
    ),
    observed_api!(
        87,
        "NtQueryVirtualMemory",
        cap::DISCOVERY,
        EventKind::Api,
        "ProcessHandle",
        "BaseAddress",
        "MemoryInformationClass"
    ),
    observed_api!(
        88,
        "NtCreateFile",
        cap::PERSIST_OPEN,
        EventKind::File,
        "FileHandle",
        "DesiredAccess",
        "ObjectAttributes"
    ),
    observed_api!(
        89,
        "NtOpenFile",
        cap::PERSIST_OPEN,
        EventKind::File,
        "FileHandle",
        "DesiredAccess",
        "ObjectAttributes"
    ),
    observed_api!(
        90,
        "NtReadFile",
        cap::FILE,
        EventKind::File,
        "FileHandle",
        "Buffer",
        "Length"
    ),
    observed_api!(
        91,
        "NtWriteFile",
        cap::FILE,
        EventKind::File,
        "FileHandle",
        "Buffer",
        "Length"
    ),
    observed_api!(
        92,
        "NtDeviceIoControlFile",
        cap::ANTI_ANALYSIS,
        EventKind::Api,
        "FileHandle",
        "IoControlCode",
        "InputBuffer"
    ),
    observed_api!(
        93,
        "CreateProcessA",
        cap::EXEC,
        EventKind::Process,
        "lpApplicationName",
        "lpCommandLine",
        "lpProcessAttributes"
    ),
    observed_api!(
        94,
        "CreateProcessAsUserW",
        cap::EXEC,
        EventKind::Process,
        "hToken",
        "lpApplicationName",
        "lpCommandLine"
    ),
    observed_api!(
        95,
        "CreateProcessWithTokenW",
        cap::EXEC,
        EventKind::Process,
        "hToken",
        "lpApplicationName",
        "lpCommandLine"
    ),
    observed_api!(
        96,
        "OpenThread",
        cap::REMOTE_THREAD,
        EventKind::Api,
        "dwDesiredAccess",
        "bInheritHandle",
        "dwThreadId"
    ),
    observed_api!(
        97,
        "CreateRemoteThreadEx",
        cap::REMOTE_THREAD,
        EventKind::Api,
        "hProcess",
        "lpStartAddress",
        "lpParameter"
    ),
    observed_api!(
        98,
        "NtCreateThread",
        cap::REMOTE_THREAD,
        EventKind::Api,
        "ThreadHandle",
        "ProcessHandle",
        "StartRoutine"
    ),
    observed_api!(
        99,
        "NtOpenThread",
        cap::REMOTE_THREAD,
        EventKind::Api,
        "ThreadHandle",
        "DesiredAccess",
        "ClientId"
    ),
    observed_api!(
        100,
        "NtResumeThread",
        cap::REMOTE_THREAD,
        EventKind::Api,
        "ThreadHandle",
        "SuspendCount"
    ),
    observed_api!(
        101,
        "NtSuspendThread",
        cap::ANTI_ANALYSIS,
        EventKind::Api,
        "ThreadHandle",
        "SuspendCount"
    ),
    observed_api!(
        102,
        "NtSetContextThread",
        cap::REMOTE_THREAD,
        EventKind::Api,
        "ThreadHandle",
        "Context"
    ),
    observed_api!(
        103,
        "NtGetContextThread",
        cap::REMOTE_THREAD,
        EventKind::Api,
        "ThreadHandle",
        "Context"
    ),
    observed_api!(
        104,
        "NtQueueApcThread",
        cap::REMOTE_THREAD,
        EventKind::Api,
        "ThreadHandle",
        "ApcRoutine",
        "ApcArgument1"
    ),
    observed_api!(
        105,
        "NtQueueApcThreadEx",
        cap::REMOTE_THREAD,
        EventKind::Api,
        "ThreadHandle",
        "ApcRoutine",
        "ApcArgument1"
    ),
    observed_api!(
        106,
        "QueueUserWorkItem",
        cap::REMOTE_THREAD,
        EventKind::Api,
        "Function",
        "Context",
        "Flags"
    ),
    observed_api!(
        107,
        "CreateThread",
        cap::EXEC,
        EventKind::Process,
        "lpThreadAttributes",
        "dwStackSize",
        "lpStartAddress"
    ),
    observed_api!(
        108,
        "NtTerminateProcess",
        cap::IMPACT,
        EventKind::Process,
        "ProcessHandle",
        "ExitStatus"
    ),
    observed_api!(
        109,
        "TerminateProcess",
        cap::IMPACT,
        EventKind::Process,
        "hProcess",
        "uExitCode"
    ),
    observed_api!(
        110,
        "TerminateThread",
        cap::IMPACT,
        EventKind::Process,
        "hThread",
        "dwExitCode"
    ),
    observed_api!(
        111,
        "WaitForSingleObject",
        cap::MICRO,
        EventKind::Api,
        "hHandle",
        "dwMilliseconds"
    ),
    observed_api!(
        112,
        "WaitForMultipleObjects",
        cap::MICRO,
        EventKind::Api,
        "nCount",
        "lpHandles",
        "bWaitAll"
    ),
    observed_api!(
        113,
        "GetThreadContext",
        cap::REMOTE_THREAD,
        EventKind::Api,
        "hThread",
        "lpContext"
    ),
    observed_api!(
        114,
        "GetProcessImageFileNameW",
        cap::DISCOVERY,
        EventKind::Api,
        "hProcess",
        "lpImageFileName",
        "nSize"
    ),
    observed_api!(
        115,
        "QueryFullProcessImageNameW",
        cap::DISCOVERY,
        EventKind::Api,
        "hProcess",
        "dwFlags",
        "lpExeName"
    ),
    observed_api!(
        116,
        "EnumProcesses",
        cap::DISCOVERY,
        EventKind::Process,
        "lpidProcess",
        "cb",
        "lpcbNeeded"
    ),
    observed_api!(
        117,
        "Process32FirstW",
        cap::DISCOVERY,
        EventKind::Process,
        "hSnapshot",
        "lppe"
    ),
    observed_api!(
        118,
        "Process32NextW",
        cap::DISCOVERY,
        EventKind::Process,
        "hSnapshot",
        "lppe"
    ),
    observed_api!(
        119,
        "Module32FirstW",
        cap::DISCOVERY,
        EventKind::Process,
        "hSnapshot",
        "lpme"
    ),
    observed_api!(
        120,
        "Module32NextW",
        cap::DISCOVERY,
        EventKind::Process,
        "hSnapshot",
        "lpme"
    ),
    observed_api!(
        121,
        "RegQueryValueExW",
        cap::DISCOVERY,
        EventKind::Registry,
        "hKey",
        "lpValueName",
        "lpData"
    ),
    observed_api!(
        122,
        "RegEnumKeyExW",
        cap::DISCOVERY,
        EventKind::Registry,
        "hKey",
        "dwIndex",
        "lpName"
    ),
    observed_api!(
        123,
        "RegEnumValueW",
        cap::DISCOVERY,
        EventKind::Registry,
        "hKey",
        "dwIndex",
        "lpValueName"
    ),
    observed_api!(
        124,
        "RegDeleteKeyW",
        cap::IMPACT,
        EventKind::Registry,
        "hKey",
        "lpSubKey"
    ),
    observed_api!(125, "RegCloseKey", cap::MICRO, EventKind::Registry, "hKey"),
    observed_api!(
        126,
        "RegFlushKey",
        cap::PERSIST,
        EventKind::Registry,
        "hKey"
    ),
    observed_api!(
        127,
        "RegSaveKeyW",
        cap::CREDENTIAL,
        EventKind::Registry,
        "hKey",
        "lpFile",
        "lpSecurityAttributes"
    ),
    observed_api!(
        128,
        "RegLoadKeyW",
        cap::PERSIST,
        EventKind::Registry,
        "hKey",
        "lpSubKey",
        "lpFile"
    ),
    observed_api!(
        129,
        "RegUnLoadKeyW",
        cap::PERSIST,
        EventKind::Registry,
        "hKey",
        "lpSubKey"
    ),
    observed_api!(
        130,
        "RegConnectRegistryW",
        cap::DISCOVERY,
        EventKind::Registry,
        "lpMachineName",
        "hKey",
        "phkResult"
    ),
    observed_api!(
        131,
        "CreateServiceA",
        cap::PERSIST,
        EventKind::Process,
        "hSCManager",
        "lpServiceName",
        "lpBinaryPathName"
    ),
    observed_api!(
        132,
        "OpenServiceW",
        cap::PERSIST_OPEN,
        EventKind::Process,
        "hSCManager",
        "lpServiceName",
        "dwDesiredAccess"
    ),
    observed_api!(
        133,
        "StartServiceW",
        cap::PERSIST,
        EventKind::Process,
        "hService",
        "dwNumServiceArgs",
        "lpServiceArgVectors"
    ),
    observed_api!(
        134,
        "ControlService",
        cap::PERSIST,
        EventKind::Process,
        "hService",
        "dwControl",
        "lpStatus"
    ),
    observed_api!(
        135,
        "DeleteService",
        cap::IMPACT,
        EventKind::Process,
        "hService"
    ),
    observed_api!(
        136,
        "ChangeServiceConfigW",
        cap::PERSIST,
        EventKind::Process,
        "hService",
        "dwServiceType",
        "lpBinaryPathName"
    ),
    observed_api!(
        137,
        "QueryServiceConfigW",
        cap::DISCOVERY,
        EventKind::Process,
        "hService",
        "lpServiceConfig",
        "cbBufSize"
    ),
    observed_api!(
        138,
        "SchRpcRegisterTask",
        cap::PERSIST,
        EventKind::Process,
        "path",
        "xml",
        "flags"
    ),
    observed_api!(
        139,
        "SchRpcRun",
        cap::PERSIST,
        EventKind::Process,
        "path",
        "arg_string",
        "flags"
    ),
    observed_api!(
        140,
        "CreateProcessWithLogonW",
        cap::EXEC,
        EventKind::Process,
        "lpUsername",
        "lpDomain",
        "lpPassword"
    ),
    observed_api!(
        141,
        "CreateFileA",
        cap::FILE,
        EventKind::File,
        "lpFileName",
        "dwDesiredAccess",
        "dwCreationDisposition"
    ),
    observed_api!(
        142,
        "ReadFileEx",
        cap::FILE,
        EventKind::File,
        "hFile",
        "lpBuffer",
        "nNumberOfBytesToRead"
    ),
    observed_api!(
        143,
        "WriteFileEx",
        cap::FILE,
        EventKind::File,
        "hFile",
        "lpBuffer",
        "nNumberOfBytesToWrite"
    ),
    observed_api!(
        144,
        "GetFileSizeEx",
        cap::DISCOVERY,
        EventKind::File,
        "hFile",
        "lpFileSize"
    ),
    observed_api!(
        145,
        "SetFilePointerEx",
        cap::FILE,
        EventKind::File,
        "hFile",
        "liDistanceToMove",
        "dwMoveMethod"
    ),
    observed_api!(
        146,
        "FindNextFileW",
        cap::DISCOVERY,
        EventKind::File,
        "hFindFile",
        "lpFindFileData"
    ),
    observed_api!(147, "FindClose", cap::MICRO, EventKind::File, "hFindFile"),
    observed_api!(
        148,
        "GetTempPathW",
        cap::DISCOVERY,
        EventKind::File,
        "nBufferLength",
        "lpBuffer"
    ),
    observed_api!(
        149,
        "GetTempFileNameW",
        cap::FILE,
        EventKind::File,
        "lpPathName",
        "lpPrefixString",
        "uUnique"
    ),
    observed_api!(
        150,
        "GetFullPathNameW",
        cap::DISCOVERY,
        EventKind::File,
        "lpFileName",
        "nBufferLength",
        "lpBuffer"
    ),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyscallDef {
    pub nr: u64,
    pub name: &'static str,
    pub args: &'static [&'static str],
    pub capability: &'static str,
}

/// 0.13.0 识别面扩展用的紧凑构造器。新增项不进入 `EMULATED_LINUX_SYSCALL_NRS`，
/// 因此只会得到 `Observed` tier 与 `observed_only` 标签。
macro_rules! observed_syscall {
    ($nr:expr, $name:literal, $cap:expr, $($arg:literal),* $(,)?) => {
        SyscallDef {
            nr: $nr,
            name: $name,
            args: &[$($arg),*],
            capability: $cap,
        }
    };
}

pub const LINUX_SYSCALLS: &[SyscallDef] = &[
    SyscallDef {
        nr: 0,
        name: "read",
        args: &["fd", "buf", "count"],
        capability: cap::FILE,
    },
    SyscallDef {
        nr: 1,
        name: "write",
        args: &["fd", "buf", "count"],
        capability: cap::FILE,
    },
    SyscallDef {
        nr: 2,
        name: "open",
        args: &["filename", "flags", "mode"],
        capability: cap::PERSIST_OPEN,
    },
    SyscallDef {
        nr: 3,
        name: "close",
        args: &["fd"],
        capability: cap::MICRO,
    },
    SyscallDef {
        nr: 4,
        name: "stat",
        args: &["filename", "statbuf"],
        capability: cap::DISCOVERY,
    },
    SyscallDef {
        nr: 9,
        name: "mmap",
        args: &["addr", "len", "prot", "flags", "fd"],
        capability: cap::ALLOC_EXEC,
    },
    SyscallDef {
        nr: 10,
        name: "mprotect",
        args: &["addr", "len", "prot"],
        capability: cap::ALLOC_EXEC,
    },
    SyscallDef {
        nr: 11,
        name: "munmap",
        args: &["addr", "len"],
        capability: cap::MICRO,
    },
    SyscallDef {
        nr: 12,
        name: "brk",
        args: &["addr"],
        capability: cap::MICRO,
    },
    SyscallDef {
        nr: 35,
        name: "nanosleep",
        args: &["rqtp", "rmtp"],
        capability: cap::ANTI_ANALYSIS,
    },
    SyscallDef {
        nr: 39,
        name: "getpid",
        args: &[],
        capability: cap::DISCOVERY,
    },
    SyscallDef {
        nr: 41,
        name: "socket",
        args: &["domain", "type", "protocol"],
        capability: cap::NETWORK,
    },
    SyscallDef {
        nr: 42,
        name: "connect",
        args: &["sockfd", "addr", "addrlen"],
        capability: cap::NETWORK,
    },
    SyscallDef {
        nr: 44,
        name: "sendto",
        args: &["sockfd", "buf", "len", "flags"],
        capability: cap::NETWORK,
    },
    SyscallDef {
        nr: 56,
        name: "clone",
        args: &["flags", "stack", "parent_tid"],
        capability: cap::REMOTE_THREAD,
    },
    SyscallDef {
        nr: 59,
        name: "execve",
        args: &["filename", "argv", "envp"],
        capability: cap::PERSIST,
    },
    SyscallDef {
        nr: 60,
        name: "exit",
        args: &["status"],
        capability: cap::MICRO,
    },
    SyscallDef {
        nr: 63,
        name: "uname",
        args: &["buf"],
        capability: cap::DISCOVERY,
    },
    SyscallDef {
        nr: 82,
        name: "rename",
        args: &["old", "new"],
        capability: cap::IMPACT,
    },
    SyscallDef {
        nr: 87,
        name: "unlink",
        args: &["pathname"],
        capability: cap::IMPACT,
    },
    SyscallDef {
        nr: 96,
        name: "gettimeofday",
        args: &["tv", "tz"],
        capability: cap::DISCOVERY,
    },
    SyscallDef {
        nr: 101,
        name: "ptrace",
        args: &["request", "pid", "addr", "data"],
        capability: cap::REMOTE_WRITE,
    },
    SyscallDef {
        nr: 102,
        name: "getuid",
        args: &[],
        capability: cap::DISCOVERY,
    },
    SyscallDef {
        nr: 158,
        name: "arch_prctl",
        args: &["code", "addr"],
        capability: cap::MICRO,
    },
    SyscallDef {
        nr: 231,
        name: "exit_group",
        args: &["status"],
        capability: cap::MICRO,
    },
    SyscallDef {
        nr: 257,
        name: "openat",
        args: &["dfd", "filename", "flags"],
        capability: cap::PERSIST_OPEN,
    },
    SyscallDef {
        nr: 310,
        name: "process_vm_writev",
        args: &["pid", "lvec", "liovcnt"],
        capability: cap::REMOTE_WRITE,
    },
    // ---- 0.8.0 / WP2.2：文件与发现补充 ----
    SyscallDef {
        nr: 5,
        name: "fstat",
        args: &["fd", "statbuf"],
        capability: cap::DISCOVERY,
    },
    SyscallDef {
        nr: 6,
        name: "lstat",
        args: &["pathname", "statbuf"],
        capability: cap::DISCOVERY,
    },
    SyscallDef {
        nr: 17,
        name: "pread64",
        args: &["fd", "buf", "count", "offset"],
        capability: cap::FILE,
    },
    SyscallDef {
        nr: 18,
        name: "pwrite64",
        args: &["fd", "buf", "count", "offset"],
        capability: cap::FILE,
    },
    SyscallDef {
        nr: 19,
        name: "readv",
        args: &["fd", "iov", "iovcnt"],
        capability: cap::FILE,
    },
    SyscallDef {
        nr: 20,
        name: "writev",
        args: &["fd", "iov", "iovcnt"],
        capability: cap::FILE,
    },
    SyscallDef {
        nr: 21,
        name: "access",
        args: &["pathname", "mode"],
        capability: cap::DISCOVERY,
    },
    SyscallDef {
        nr: 22,
        name: "pipe",
        args: &["pipefd"],
        capability: cap::MICRO,
    },
    SyscallDef {
        nr: 40,
        name: "sendfile",
        args: &["out_fd", "in_fd", "offset", "count"],
        capability: cap::FILE,
    },
    SyscallDef {
        nr: 72,
        name: "fcntl",
        args: &["fd", "cmd", "arg"],
        capability: cap::MICRO,
    },
    SyscallDef {
        nr: 79,
        name: "getrusage",
        args: &["who", "usage"],
        capability: cap::DISCOVERY,
    },
    SyscallDef {
        nr: 89,
        name: "readlink",
        args: &["path", "buf", "bufsiz"],
        capability: cap::DISCOVERY,
    },
    SyscallDef {
        nr: 94,
        name: "getcwd",
        args: &["buf", "size"],
        capability: cap::DISCOVERY,
    },
    SyscallDef {
        nr: 104,
        name: "getgid",
        args: &[],
        capability: cap::DISCOVERY,
    },
    SyscallDef {
        nr: 110,
        name: "getppid",
        args: &[],
        capability: cap::DISCOVERY,
    },
    SyscallDef {
        nr: 186,
        name: "gettid",
        args: &[],
        capability: cap::DISCOVERY,
    },
    SyscallDef {
        nr: 217,
        name: "getdents64",
        args: &["fd", "dirent", "count"],
        capability: cap::DISCOVERY,
    },
    SyscallDef {
        nr: 262,
        name: "newfstatat",
        args: &["dirfd", "pathname", "statbuf", "flags"],
        capability: cap::DISCOVERY,
    },
    // ---- 0.8.0 / WP2.2：网络与下载执行锚点 ----
    SyscallDef {
        nr: 43,
        name: "recvfrom",
        args: &["sockfd", "buf", "len", "flags"],
        capability: cap::DOWNLOAD_EXEC,
    },
    SyscallDef {
        nr: 45,
        name: "sendmsg",
        args: &["sockfd", "msg", "flags"],
        capability: cap::NETWORK,
    },
    SyscallDef {
        nr: 46,
        name: "recvmsg",
        args: &["sockfd", "msg", "flags"],
        capability: cap::NETWORK,
    },
    SyscallDef {
        nr: 47,
        name: "shutdown",
        args: &["sockfd", "how"],
        capability: cap::NETWORK,
    },
    SyscallDef {
        nr: 48,
        name: "bind",
        args: &["sockfd", "addr", "addrlen"],
        capability: cap::NETWORK,
    },
    SyscallDef {
        nr: 49,
        name: "listen",
        args: &["sockfd", "backlog"],
        capability: cap::NETWORK,
    },
    SyscallDef {
        nr: 322,
        name: "execveat",
        args: &["dirfd", "pathname", "argv", "envp"],
        capability: cap::EXEC,
    },
    // ---- 0.8.0 / WP2.2：进程、持久化与影响 ----
    SyscallDef {
        nr: 57,
        name: "fork",
        args: &[],
        capability: cap::REMOTE_THREAD,
    },
    SyscallDef {
        nr: 58,
        name: "vfork",
        args: &[],
        capability: cap::REMOTE_THREAD,
    },
    SyscallDef {
        nr: 62,
        name: "kill",
        args: &["pid", "sig"],
        capability: cap::IMPACT,
    },
    SyscallDef {
        nr: 83,
        name: "mkdir",
        args: &["pathname", "mode"],
        capability: cap::PERSIST,
    },
    SyscallDef {
        nr: 84,
        name: "rmdir",
        args: &["pathname"],
        capability: cap::IMPACT,
    },
    SyscallDef {
        nr: 88,
        name: "symlink",
        args: &["target", "linkpath"],
        capability: cap::PERSIST_OPEN,
    },
    SyscallDef {
        nr: 90,
        name: "chmod",
        args: &["pathname", "mode"],
        capability: cap::IMPACT,
    },
    SyscallDef {
        nr: 116,
        name: "setrlimit",
        args: &["resource", "rlim"],
        capability: cap::ANTI_ANALYSIS,
    },
    SyscallDef {
        nr: 228,
        name: "clock_gettime",
        args: &["clk_id", "tp"],
        capability: cap::ANTI_ANALYSIS,
    },
    SyscallDef {
        nr: 234,
        name: "tgkill",
        args: &["tgid", "tid", "sig"],
        capability: cap::IMPACT,
    },
    SyscallDef {
        nr: 266,
        name: "renameat",
        args: &["olddirfd", "oldpath", "newdirfd", "newpath"],
        capability: cap::IMPACT,
    },
    SyscallDef {
        nr: 269,
        name: "unlinkat",
        args: &["dirfd", "pathname", "flags"],
        capability: cap::IMPACT,
    },
    SyscallDef {
        nr: 272,
        name: "mkdirat",
        args: &["dirfd", "pathname", "mode"],
        capability: cap::PERSIST,
    },
    // ---- 0.13.0 / H2-WP2.2：识别面扩展到 105 项（全部 Observed） ----
    // 编号取自 x86-64 ABI；这里只登记元数据与能力归因，不新增行为桩。
    observed_syscall!(7, "poll", cap::MICRO, "ufds", "nfds", "timeout_msecs"),
    observed_syscall!(8, "lseek", cap::FILE, "fd", "offset", "whence"),
    observed_syscall!(13, "rt_sigaction", cap::ANTI_ANALYSIS, "sig", "act", "oact"),
    observed_syscall!(
        14,
        "rt_sigprocmask",
        cap::ANTI_ANALYSIS,
        "how",
        "set",
        "oset"
    ),
    observed_syscall!(16, "ioctl", cap::ANTI_ANALYSIS, "fd", "cmd", "arg"),
    observed_syscall!(
        25,
        "mremap",
        cap::ALLOC_EXEC,
        "old_address",
        "old_size",
        "new_size"
    ),
    observed_syscall!(28, "madvise", cap::MICRO, "addr", "len", "advice"),
    observed_syscall!(29, "shmget", cap::ALLOC_EXEC, "key", "size", "shmflg"),
    observed_syscall!(30, "shmat", cap::ALLOC_EXEC, "shmid", "shmaddr", "shmflg"),
    observed_syscall!(32, "dup", cap::MICRO, "oldfd"),
    observed_syscall!(33, "dup2", cap::MICRO, "oldfd", "newfd"),
    observed_syscall!(50, "getsockname", cap::NETWORK, "sockfd", "addr", "addrlen"),
    observed_syscall!(51, "getpeername", cap::NETWORK, "sockfd", "addr", "addrlen"),
    observed_syscall!(52, "socketpair", cap::NETWORK, "domain", "type", "protocol"),
    observed_syscall!(53, "setsockopt", cap::NETWORK, "sockfd", "level", "optname"),
    observed_syscall!(54, "getsockopt", cap::NETWORK, "sockfd", "level", "optname"),
    observed_syscall!(61, "wait4", cap::DISCOVERY, "pid", "status", "options"),
    observed_syscall!(73, "flock", cap::FILE, "fd", "operation"),
    observed_syscall!(76, "truncate", cap::IMPACT, "path", "length"),
    observed_syscall!(78, "getdents", cap::DISCOVERY, "fd", "dirent", "count"),
    observed_syscall!(80, "chdir", cap::FILE, "filename"),
    observed_syscall!(85, "creat", cap::FILE, "pathname", "mode"),
    observed_syscall!(86, "link", cap::PERSIST_OPEN, "oldpath", "newpath"),
    observed_syscall!(91, "fchmod", cap::IMPACT, "fd", "mode"),
    observed_syscall!(92, "chown", cap::IMPACT, "pathname", "owner", "group"),
    observed_syscall!(105, "setuid", cap::IMPACT, "uid"),
    observed_syscall!(106, "setgid", cap::IMPACT, "gid"),
    observed_syscall!(107, "geteuid", cap::DISCOVERY,),
    observed_syscall!(112, "setsid", cap::MICRO,),
    observed_syscall!(126, "capset", cap::IMPACT, "header", "data"),
    observed_syscall!(155, "pivot_root", cap::IMPACT, "new_root", "put_old"),
    observed_syscall!(157, "prctl", cap::ANTI_ANALYSIS, "option", "arg2", "arg3"),
    observed_syscall!(161, "chroot", cap::IMPACT, "filename"),
    observed_syscall!(165, "mount", cap::IMPACT, "source", "target", "flags"),
    observed_syscall!(175, "init_module", cap::IMPACT, "umod", "len", "uargs"),
    observed_syscall!(317, "seccomp", cap::ANTI_ANALYSIS, "op", "flags", "uargs"),
    observed_syscall!(318, "getrandom", cap::MICRO, "buf", "buflen", "flags"),
    observed_syscall!(319, "memfd_create", cap::ALLOC_EXEC, "name", "flags"),
    observed_syscall!(321, "bpf", cap::ANTI_ANALYSIS, "cmd", "attr", "size"),
    observed_syscall!(323, "userfaultfd", cap::ALLOC_EXEC, "flags"),
];

pub fn windows_api(id: u32) -> Option<&'static ApiDef> {
    WINDOWS_APIS.iter().find(|a| a.id == id)
}
pub fn windows_api_by_name(name: &str) -> Option<&'static ApiDef> {
    WINDOWS_APIS
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(name))
}
pub fn linux_syscall(nr: u64) -> Option<&'static SyscallDef> {
    LINUX_SYSCALLS.iter().find(|s| s.nr == nr)
}

/// Linux syscall 名 → Windows 侧「能力等价名」，供判定层规则复用。
/// 只做**能力**映射，不冒充真实 API；原始 syscall 名保留在 `Event.name`，
/// 归一化副本仅供 `RuleSet::eval` 使用（见 `behavior::normalize`）。
pub fn capability_to_windows_name(cap: &str) -> Option<&'static str> {
    match cap {
        cap::ALLOC_EXEC => Some("VirtualAllocEx"),
        cap::REMOTE_WRITE => Some("WriteProcessMemory"),
        cap::REMOTE_THREAD => Some("CreateRemoteThread"),
        cap::PERSIST => Some("RegSetValueEx"),
        cap::PERSIST_OPEN => Some("RegOpenKey"),
        // 0.8.0 新增能力锚点：让新增规则同样能跨平台命中。
        cap::CREDENTIAL => Some("OpenProcess"),
        cap::DOWNLOAD_EXEC => Some("URLDownloadToFileW"),
        cap::EXEC => Some("CreateProcessW"),
        cap::HOLLOWING => Some("NtUnmapViewOfSection"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_ids_are_unique_and_nonzero() {
        let mut ids: Vec<u32> = WINDOWS_APIS.iter().map(|a| a.id).collect();
        ids.sort_unstable();
        let n = ids.len();
        ids.dedup();
        assert_eq!(ids.len(), n);
        assert!(!ids.contains(&0));
    }

    #[test]
    fn syscall_numbers_are_unique() {
        let mut nrs: Vec<u64> = LINUX_SYSCALLS.iter().map(|s| s.nr).collect();
        nrs.sort_unstable();
        let n = nrs.len();
        nrs.dedup();
        assert_eq!(nrs.len(), n);
    }

    #[test]
    fn lookup_works_both_directions() {
        assert_eq!(windows_api(4).unwrap().name, "WriteProcessMemory");
        assert_eq!(windows_api_by_name("regsetvalueex").unwrap().id, 11);
        assert_eq!(linux_syscall(9).unwrap().name, "mmap");
        assert!(linux_syscall(9999).is_none());
    }

    #[test]
    fn capability_names_line_up_with_builtin_rules() {
        // 内置规则用到的三个名字必须都能由能力映射产出
        assert_eq!(
            capability_to_windows_name(cap::ALLOC_EXEC),
            Some("VirtualAllocEx")
        );
        assert_eq!(
            capability_to_windows_name(cap::REMOTE_WRITE),
            Some("WriteProcessMemory")
        );
        assert_eq!(
            capability_to_windows_name(cap::REMOTE_THREAD),
            Some("CreateRemoteThread")
        );
    }

    // ---- 0.8.0 / WP2.2：ABI 覆盖分层与表完整性 ----

    #[test]
    fn windows_api_names_are_unique() {
        let mut names: Vec<&str> = WINDOWS_APIS.iter().map(|a| a.name).collect();
        names.sort_unstable();
        let n = names.len();
        names.dedup();
        assert_eq!(names.len(), n, "windows_api_by_name 不应有歧义");
    }

    #[test]
    fn every_registered_entry_has_a_non_unknown_tier() {
        // 表内条目必须明确标成 Emulated 或 Observed，禁止「登记了却没语义」。
        assert!(WINDOWS_APIS
            .iter()
            .all(|a| windows_tier(a.id) != EmulationTier::Unknown));
        assert!(LINUX_SYSCALLS
            .iter()
            .all(|s| linux_tier(s.nr) != EmulationTier::Unknown));
        // 表外调用必须落 Unknown（fail-closed）。
        assert_eq!(windows_tier(9999), EmulationTier::Unknown);
        assert_eq!(linux_tier(9999), EmulationTier::Unknown);
    }

    #[test]
    fn emulated_sets_are_subsets_of_registered_tables() {
        // 桩集合里出现的 id/nr 必须先在元数据表里登记，否则 handle_* 会打出无元数据事件。
        assert!(EMULATED_WINDOWS_API_IDS
            .iter()
            .all(|id| windows_api(*id).is_some()));
        assert!(EMULATED_LINUX_SYSCALL_NRS
            .iter()
            .all(|nr| linux_syscall(*nr).is_some()));
    }

    #[test]
    fn new_capabilities_have_cross_os_norm_anchors() {
        for c in [
            cap::CREDENTIAL,
            cap::DOWNLOAD_EXEC,
            cap::EXEC,
            cap::HOLLOWING,
        ] {
            assert!(
                capability_to_windows_name(c).is_some(),
                "新增能力 {c} 缺少 norm 锚点，规则无法跨平台"
            );
        }
    }

    #[test]
    fn abi_coverage_reaches_080_milestone() {
        // H2/WP2.2 中期目标：不是终局 150/100，但必须显著高于 0.7.0 的 32/27。
        assert!(WINDOWS_APIS.len() >= 60, "Windows API 覆盖不足");
        assert!(LINUX_SYSCALLS.len() >= 55, "Linux syscall 覆盖不足");
        // 真桩比例必须诚实披露：扩展的是「识别面」，不是「模拟面」。
        assert!(EMULATED_WINDOWS_API_IDS.len() < WINDOWS_APIS.len());
        assert!(EMULATED_LINUX_SYSCALL_NRS.len() < LINUX_SYSCALLS.len());
    }

    #[test]
    fn abi_upgrade_reaches_011_milestone() {
        // 0.11.0 升级的是「模拟面」：Windows 27 → 46，Linux 20 → 35。
        // 0.13.0 只扩展识别面，不改变这两个历史真桩计数。
        assert!(WINDOWS_APIS.len() >= 64);
        assert!(LINUX_SYSCALLS.len() >= 65);
        assert_eq!(EMULATED_WINDOWS_API_IDS.len(), 46);
        assert_eq!(EMULATED_LINUX_SYSCALL_NRS.len(), 35);
        for id in [
            15, 29, 30, 31, 32, 33, 34, 35, 37, 38, 39, 40, 43, 44, 45, 47, 48, 58, 60,
        ] {
            assert_eq!(
                windows_tier(id),
                EmulationTier::Emulated,
                "Windows id={id} 应在 0.11.0 升级为真桩"
            );
        }
        for nr in [0, 5, 17, 18, 20, 22, 43, 45, 57, 59, 83, 94, 228, 269, 322] {
            assert_eq!(
                linux_tier(nr),
                EmulationTier::Emulated,
                "Linux nr={nr} 应在 0.11.0 升级为真桩"
            );
        }
        // 真桩集合必须有序且无重复，否则测试与文档计数会漂移。
        let mut w = EMULATED_WINDOWS_API_IDS.to_vec();
        w.sort_unstable();
        w.dedup();
        assert_eq!(w.len(), EMULATED_WINDOWS_API_IDS.len());
        let mut l = EMULATED_LINUX_SYSCALL_NRS.to_vec();
        l.sort_unstable();
        l.dedup();
        assert_eq!(l.len(), EMULATED_LINUX_SYSCALL_NRS.len());
    }

    #[test]
    fn abi_recognition_reaches_013_milestone() {
        // H2/WP2.2 终局门槛：识别面 Windows ≥150 / Linux ≥100。
        // 注意这是「认识名字和能力」的门槛，不是真桩覆盖门槛。
        assert!(
            WINDOWS_APIS.len() >= 150,
            "Windows 识别面 {} < 150",
            WINDOWS_APIS.len()
        );
        assert!(
            LINUX_SYSCALLS.len() >= 100,
            "Linux 识别面 {} < 100",
            LINUX_SYSCALLS.len()
        );
        assert!(EMULATED_WINDOWS_API_IDS.len() < WINDOWS_APIS.len());
        assert!(EMULATED_LINUX_SYSCALL_NRS.len() < LINUX_SYSCALLS.len());

        // 0.13.0 新增项全部是 Observed；不能因为进表就冒充已模拟。
        for id in 65..=150 {
            assert_eq!(
                windows_tier(id),
                EmulationTier::Observed,
                "Windows id={id} 应为 Observed"
            );
        }
        for nr in [
            7, 8, 13, 14, 16, 25, 28, 29, 30, 32, 33, 50, 51, 52, 53, 54, 61, 73, 76, 78, 80, 85,
            86, 91, 92, 105, 106, 107, 112, 126, 155, 157, 161, 165, 175, 317, 318, 319, 321, 323,
        ] {
            assert_eq!(
                linux_tier(nr),
                EmulationTier::Observed,
                "Linux nr={nr} 应为 Observed"
            );
        }

        // 边界锚点：首尾都能查到，且老真桩仍然保持 Emulated。
        assert_eq!(windows_api(150).unwrap().name, "GetFullPathNameW");
        assert_eq!(linux_syscall(323).unwrap().name, "userfaultfd");
        assert_eq!(windows_tier(1), EmulationTier::Emulated);
        assert_eq!(linux_tier(9), EmulationTier::Emulated);
    }
}
