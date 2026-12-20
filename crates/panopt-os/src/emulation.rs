//! 执行闭环（P3/P4/P6）：加载 → 解释执行 → ABI 分发 → 轨迹 → 写后执行 dump → 判定输入。
//!
//! 三条红线在这里落地为代码，而不只是文档：
//! 1. 事件一律 `attempted`（`Trace::push` 强制）；
//! 2. 预算耗尽 / CPU fault / 未实现调用 => `complete = false`，上层必须输出「分析不完整」；
//! 3. `Sleep` / `nanosleep` 只推进**虚拟时钟**，不会真的等 60 秒，也不消耗真实时间。

use crate::abi::{self, cap};
use crate::environment::{Environment, SpoofConfig};
use crate::loader::{self, Loaded};
use crate::trace::Trace;
use panopt_core::budget::{BudgetMeter, Exhausted};
use panopt_core::event::EventKind;
use panopt_core::memprot::Prot;
use panopt_cpu::{Cpu, CpuBackend, Interpreted, Step};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryDump {
    pub base: u64,
    pub bytes: Vec<u8>,
    pub reason: &'static str,
    pub tag: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmulationDetail {
    pub events: Vec<panopt_core::event::Event>,
    pub dumps: Vec<MemoryDump>,
    pub notes: Vec<String>,
    pub stop_reason: String,
    /// false = 预算耗尽 / CPU fault / 解析或加载失败，绝不能报 clean。
    pub complete: bool,
    pub instructions: u64,
    pub coverage: u8,
    pub wx_hits: usize,
    pub entrypoints_run: usize,
    pub virtual_ms: u64,
    pub cape_json: String,
    /// 0.25.0 / WP3.5：本次执行中有多少事件的返回值来自编造环境。
    ///
    /// 0.24.0 及之前 `Trace::spoofed_events` 只在内部统计，从未暴露到
    /// `EmulationDetail` / `Report` —— 环境欺骗**完全不可观测**，报告无法
    /// 声明「这个判定有多少证据建立在编造的环境之上」。
    pub spoofed_events: u32,
    /// 其中由 `return_override` 显式覆盖的次数。
    pub spoofed_override_events: u32,
    /// 其中返回值本身取自 `SpoofConfig`（固有编造）的次数。
    pub spoofed_builtin_events: u32,
    /// 0.27.0 / WP3.7：本次执行命中但解释器未实现的 opcode（hex 字符串）。
    /// 已实现的 opcode 绝不进这里 —— 报表回答「样本用到了哪些我们跑不了」。
    /// 刻意不写进 `notes`：报告指纹覆盖 notes，写入会造成全量 golden 漂移。
    pub unsupported_opcodes: Vec<String>,
}

impl Default for EmulationDetail {
    fn default() -> Self {
        Self {
            events: Vec::new(),
            dumps: Vec::new(),
            notes: Vec::new(),
            stop_reason: "none".into(),
            // 默认「不完整」，只有明确正常 halt 才翻成 true（fail-closed）。
            complete: false,
            instructions: 0,
            coverage: 100,
            wx_hits: 0,
            entrypoints_run: 0,
            virtual_ms: 0,
            cape_json: String::new(),
            spoofed_events: 0,
            spoofed_override_events: 0,
            spoofed_builtin_events: 0,
            unsupported_opcodes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmulatorConfig {
    pub spoof: SpoofConfig,
    /// 单次分析最多执行多少个入口点（S5.3 全入口点遍历的有界版）。
    pub entrypoint_limit: usize,
    /// 最多保留多少个内存 dump，防止加壳循环把内存撑爆。
    pub max_dumps: usize,
    pub dump_size: u64,
    pub trace_writes: bool,
}

impl Default for EmulatorConfig {
    fn default() -> Self {
        Self {
            spoof: SpoofConfig::default(),
            entrypoint_limit: 4,
            max_dumps: 8,
            dump_size: 0x1000,
            trace_writes: false,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Emulator {
    pub config: EmulatorConfig,
}

/// 0.11.0：给 GetProcAddress 一类查询桩一个稳定、可回放的返回值。
fn stable_u64(s: &str) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for b in s.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn write_cstring(mem: &mut panopt_cpu::GuestMemory, addr: u64, s: &str) {
    if addr == 0 {
        return;
    }
    let mut bytes = s.as_bytes().to_vec();
    bytes.push(0);
    let _ = mem.write(addr, &bytes);
}

fn write_wstring(mem: &mut panopt_cpu::GuestMemory, addr: u64, s: &str) {
    if addr == 0 {
        return;
    }
    let units: Vec<u8> = s
        .encode_utf16()
        .chain([0])
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let _ = mem.write(addr, &units);
}

impl Emulator {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_spoof(spoof: SpoofConfig) -> Self {
        Self {
            config: EmulatorConfig {
                spoof,
                ..Default::default()
            },
        }
    }

    pub fn run_bytes(&self, bytes: &[u8], meter: &mut BudgetMeter) -> EmulationDetail {
        match loader::load_bytes(bytes) {
            Ok(loaded) => self.run_loaded(loaded, meter),
            Err(e) => EmulationDetail {
                complete: false,
                stop_reason: "load_failed".into(),
                coverage: 0,
                notes: vec![format!("加载失败: {e}")],
                ..Default::default()
            },
        }
    }

    pub fn run_loaded(&self, loaded: Loaded, meter: &mut BudgetMeter) -> EmulationDetail {
        let mut backend = Interpreted::default();
        self.run_loaded_with_backend(loaded, meter, &mut backend)
    }

    /// 0.19.0：让外部 PFBT 见证后端进入同一条执行闭环（ABI 桩、轨迹、判定输入都不分叉）。
    /// 默认 `run_loaded` 仍使用内置解释器，公开契约零变化。
    pub fn run_loaded_with_backend<B: CpuBackend>(
        &self,
        mut loaded: Loaded,
        meter: &mut BudgetMeter,
        backend: &mut B,
    ) -> EmulationDetail {
        let mut trace = Trace::new(loaded.arch, loaded.guest_os);
        let mut env = Environment::new(self.config.spoof.clone());
        loaded.mem.trace_writes = self.config.trace_writes;

        let mut detail = EmulationDetail::default();
        detail.notes.extend(loaded.notes.iter().cloned());
        let initial_snapshot = loaded.mem.snapshot();
        let initial_sp = loaded.cpu.regs[panopt_cpu::x86::RSP];
        let mut wx_seen = 0usize;
        let mut halted = false;
        let mut fault: Option<String> = None;

        let eps: Vec<_> = loaded
            .entrypoints
            .iter()
            .take(self.config.entrypoint_limit)
            .cloned()
            .collect();

        for (ep_idx, ep) in eps.iter().enumerate() {
            if ep_idx > 0 {
                loaded.mem.restore(&initial_snapshot);
                loaded.cpu = Cpu::new();
                loaded.cpu.regs[panopt_cpu::x86::RSP] = initial_sp;
                wx_seen = 0;
            }
            loaded.cpu.rip = ep.addr;
            // 0.26.0 / WP3.5：**逐入口点**设置调用约定参数。
            //
            // 0.25.0 及之前这里只写 RIP 与 RSP，RCX/RDX/R8 保持 `Cpu::new()` 的全零
            // —— TLS 回调的 `Reason` 因此恒为 0，`if (Reason == DLL_PROCESS_ATTACH)`
            // 一律走错分支（实测把 TLS 回调里的注入链判成 Clean）。
            // 参数取值来自 loader：规范明确的填真值，未知的填 0 并在 notes 披露。
            loaded.cpu.regs[panopt_cpu::x86::RCX] = ep.args[0];
            loaded.cpu.regs[panopt_cpu::x86::RDX] = ep.args[1];
            loaded.cpu.regs[panopt_cpu::x86::R8] = ep.args[2];
            // 每个入口点一个虚拟线程，TLS / 导出轨迹不会混成一团。
            trace.tid = ep_idx as u32;
            detail.entrypoints_run += 1;
            if ep.kind != "entrypoint" {
                trace.push(
                    EventKind::Process,
                    format!("entrypoint:{}", ep.kind),
                    vec![("name".into(), ep.name.clone())],
                    0,
                    ep.addr,
                    "panopt",
                    &["entrypoint"],
                );
            }

            loop {
                if meter.exhausted() != Exhausted::None || !meter.tick(1) {
                    detail.stop_reason = match meter.exhausted() {
                        Exhausted::Fuel => "fuel_exhausted".into(),
                        Exhausted::Wall => "virtual_time_exhausted".into(),
                        Exhausted::Memory => "memory_exhausted".into(),
                        Exhausted::None => "fuel_exhausted".into(),
                    };
                    break;
                }
                detail.instructions += 1;
                let step = backend.step(&mut loaded.cpu, &mut loaded.mem);
                match step {
                    Step::Ok => {}
                    Step::Halt => {
                        halted = true;
                        detail.stop_reason = "halted".into();
                        break;
                    }
                    Step::ApiCall { api_id, .. } => {
                        self.handle_api(api_id, &mut loaded, &mut env, &mut trace, meter);
                    }
                    Step::Syscall { number } => {
                        self.handle_syscall(number, &mut loaded, &mut env, &mut trace, meter);
                    }
                    Step::Fault(reason) => {
                        fault = Some(reason.clone());
                        detail.stop_reason = "cpu_fault".into();
                        detail
                            .notes
                            .push(format!("CPU fault @{:#x}: {reason}", loaded.cpu.rip));
                        trace.push(
                            EventKind::Api,
                            "emulation_fault",
                            vec![("reason".into(), reason)],
                            0,
                            loaded.cpu.rip,
                            "panopt",
                            &["unimplemented"],
                        );
                        break;
                    }
                }
                self.collect_wx(&mut loaded, &mut trace, &mut detail, &mut wx_seen);
                if loaded.cpu.halted {
                    halted = true;
                    detail.stop_reason = "halted".into();
                    break;
                }
            }

            // 预算是全局的；一旦熔断或 CPU 不支持该指令，继续跑其它入口点没有意义。
            if fault.is_some() || meter.exhausted() != Exhausted::None {
                break;
            }
            if halted && ep_idx + 1 < eps.len() {
                halted = false; // 下一个入口点重新判定
            }
        }

        if detail.stop_reason.is_empty() {
            detail.stop_reason = "no_progress".into();
        }
        // fail-closed：只有「无故障 + 已 halt + 未触发任何预算」才算完整。
        detail.complete = fault.is_none()
            && halted
            && detail.stop_reason == "halted"
            && meter.exhausted() == Exhausted::None;

        detail.events = trace.events.clone();
        detail.coverage = trace.coverage();
        detail.virtual_ms = meter.usage().virtual_ms;
        detail.cape_json = trace.to_cape_json();
        detail.spoofed_events = trace.spoofed_events;
        detail.spoofed_override_events = trace.spoofed_override_events;
        detail.spoofed_builtin_events = trace.spoofed_builtin_events;
        // 0.27.0 / WP3.7：未实现 opcode 报表。BTreeSet → 有序 hex 列表，
        // 不进 notes（notes 在 report_fingerprint 里，写入会造成全量 golden 漂移）。
        detail.unsupported_opcodes = loaded
            .cpu
            .unsupported_opcodes
            .iter()
            .map(|op| {
                if op >> 8 == 0x0f {
                    format!("0f{:02x}", op & 0xff)
                } else {
                    format!("{:02x}", op)
                }
            })
            .collect();
        // 0.25.0 / WP3.5：环境欺骗必须**主动披露**，不能只在轨迹标签里藏着。
        // 「判定建立在编造环境之上」是分析结论的置信度前提 —— 报告不说，
        // 使用者就会把模拟结果当成对真实环境的观测。
        if trace.spoofed_events > 0 {
            detail.notes.push(format!(
                "环境欺骗：{} 个事件的返回值来自编造环境（return_override {} 次 / SpoofConfig 固有编造 {} 次），判定依据的不是真实环境观测",
                trace.spoofed_events,
                trace.spoofed_override_events,
                trace.spoofed_builtin_events
            ));
        }
        for (name, n) in trace.top_missing(5) {
            detail
                .notes
                .push(format!("未实现调用 {name} × {n}，覆盖率已下调"));
        }
        detail
    }

    fn collect_wx(
        &self,
        loaded: &mut Loaded,
        trace: &mut Trace,
        detail: &mut EmulationDetail,
        wx_seen: &mut usize,
    ) {
        let hits = loaded.mem.wx_hits();
        while *wx_seen < hits.len() && detail.dumps.len() < self.config.max_dumps {
            let h = &hits[*wx_seen];
            *wx_seen += 1;
            trace.push(
                EventKind::MemExec,
                "write_then_exec",
                vec![
                    ("page".into(), format!("{:#x}", h.page)),
                    ("tag".into(), h.tag.into()),
                ],
                0,
                h.addr,
                h.tag,
                &["cap:alloc_exec", "unpack", "memory_payload"],
            );
            let bytes = loaded.mem.dump(h.page, self.config.dump_size);
            let mut tag = "generic";
            if bytes.windows(2).any(|w| w == b"MZ") {
                tag = "mz_header";
            } else if bytes.windows(4).any(|w| w == b"\x7fELF") {
                tag = "elf_header";
            }
            if tag != "generic" {
                trace.push(
                    EventKind::MemWrite,
                    "unpacked_image_header",
                    vec![("signature".into(), tag.into())],
                    0,
                    h.page,
                    h.tag,
                    &["unpack", "ioc"],
                );
            }
            detail.dumps.push(MemoryDump {
                base: h.page,
                bytes,
                reason: "write_then_exec",
                tag,
            });
        }
        detail.wx_hits = *wx_seen;
    }

    fn args_pairs(names: &[&str], values: &[u64]) -> Vec<(String, String)> {
        names
            .iter()
            .zip(values.iter())
            .map(|(k, v)| ((*k).to_string(), format!("{v:#x}")))
            .collect()
    }

    /// 0.8.0 / ADR 0006：能力标签与"模拟深度"分开表达。
    ///
    /// 过去 `implemented = def.is_some()` 把「表里登记」等同于「已实现」，
    /// 扩表时会把只返回中性值的调用伪装成完整模拟。现在三档各自留痕：
    /// `Emulated` 不加额外标签，`Observed` 打 `observed_only`，表外 `Unknown` 仍打
    /// `unimplemented` 并压低覆盖率。判定层只看 `cap:` / `norm:`，不受影响。
    fn tags_for(capability: &str, tier: abi::EmulationTier) -> Vec<String> {
        let mut t = vec![format!("cap:{capability}")];
        if let Some(n) = abi::capability_to_windows_name(capability) {
            t.push(format!("norm:{n}"));
        }
        match tier {
            abi::EmulationTier::Emulated => {}
            abi::EmulationTier::Observed => t.push("observed_only".into()),
            abi::EmulationTier::Unknown => t.push("unimplemented".into()),
        }
        t
    }

    fn handle_api(
        &self,
        id: u32,
        loaded: &mut Loaded,
        env: &mut Environment,
        trace: &mut Trace,
        meter: &mut BudgetMeter,
    ) {
        let def = abi::windows_api(id);
        let name = def.map(|d| d.name).unwrap_or("UnknownApi");
        let capability = def.map(|d| d.capability).unwrap_or(cap::MICRO);
        let arg_names = def.map(|d| d.args).unwrap_or(&[]);
        let args = [
            loaded.cpu.regs[1], // rcx
            loaded.cpu.regs[2], // rdx
            loaded.cpu.regs[8], // r8
            loaded.cpu.regs[9], // r9
        ];
        let tier = abi::windows_tier(id);
        // 覆盖率按「认识这个调用」统计：表内即覆盖，表外才压低置信度。
        // 模拟深度由 `observed_only` 标签单独表达，二者不可混为一谈。
        trace.record_call(tier != abi::EmulationTier::Unknown);
        if tier == abi::EmulationTier::Unknown {
            trace.note_unimplemented(&format!("api#{id}"));
        }
        let mut retval: i64 = 0;

        match id {
            1 | 2 => {
                let size = if id == 2 { args[2] } else { args[1] };
                let size = size.clamp(0x1000, 16 * 1024 * 1024);
                let p = Prot::from_page_protect(args[3] as u32);
                if meter.alloc(size as usize) {
                    retval = loaded
                        .mem
                        .alloc(size, p, "guest-alloc")
                        .map(|a| a as i64)
                        .unwrap_or(0);
                }
            }
            3 => {
                let p = Prot::from_page_protect(args[2] as u32);
                retval = loaded
                    .mem
                    .set_prot(args[0], args[1].max(1), p)
                    .map(|n| n as i64)
                    .unwrap_or(0);
            }
            4 | 5 => {
                // 真的往目标地址写，让后续「写后执行」有机会被观测到。
                let base = args[1];
                let n = (args[3] as usize).min(4096);
                if base != 0 && loaded.mem.is_mapped(base) {
                    let _ = loaded.mem.write(base, &vec![0x90u8; n]);
                }
                retval = 1;
            }
            6 | 7 => retval = env.processes.spawn("remote-thread") as i64,
            8 | 9 => retval = env.registry.open("HKCU\\Software\\Run") as i64,
            10 | 11 => {
                env.registry.set("HKCU\\Software\\Run\\panopt", "payload");
                retval = 1;
            }
            12 => retval = env.processes.spawn("service") as i64,
            13 => {
                let p = Environment::read_wstring(&loaded.mem, args[0], 128);
                let p = if p.is_empty() {
                    "C:\\unnamed".into()
                } else {
                    p
                };
                retval = env.vfs.create(&p) as i64;
            }
            14 => {
                env.vfs.write("C:\\drop.bin", &[0x4D, 0x5A]);
                retval = args[2] as i64;
            }
            // ---- 0.11.0 / WP2.2：Observed → Emulated 真桩升级 ----
            15 => {
                let data = env
                    .vfs
                    .read("C:\\drop.bin")
                    .map(<[u8]>::to_vec)
                    .unwrap_or_default();
                let n = data.len().min(args[2] as usize).min(4096);
                if args[1] != 0 {
                    let _ = loaded.mem.write(args[1], &data[..n]);
                }
                retval = n as i64;
            }
            16 => retval = 1,
            17..=21 => {
                let host = Environment::read_wstring(&loaded.mem, args[1], 128);
                let host = if host.is_empty() {
                    "unknown:443".into()
                } else {
                    host
                };
                retval = env.network.connect(&host) as i64;
                env.network.send(args[2]);
            }
            22 => {
                // 虚拟时钟：Sleep(60000) 不占真实时间，但会消耗虚拟时间预算。
                meter.advance_clock(args[0]);
            }
            23 => retval = i64::from(env.spoof.debugger_present),
            24 => retval = 0,
            25 => {
                if loaded.mem.is_mapped(args[0]) {
                    let _ = loaded.mem.write_u64(args[0], env.spoof.system_time);
                }
            }
            26 => {
                if loaded.mem.is_mapped(args[0]) {
                    let units: Vec<u8> = env
                        .spoof
                        .computer_name
                        .encode_utf16()
                        .chain([0])
                        .flat_map(|u| u.to_le_bytes())
                        .collect();
                    let _ = loaded.mem.write(args[0], &units);
                }
            }
            27 => retval = 0x1234,
            28 => {
                loaded.cpu.halted = true;
                retval = args[0] as i64;
            }
            29 => {
                let proc = Environment::read_cstring(&loaded.mem, args[1], 128);
                retval = if proc.is_empty() {
                    0
                } else {
                    (0x6000_0000u64 + (stable_u64(&proc) & 0xffff)) as i64
                };
            }
            30 => {
                let lib = Environment::read_wstring(&loaded.mem, args[0], 128);
                let lib = if lib.is_empty() {
                    "unknown.dll".to_string()
                } else {
                    lib
                };
                retval = env.intern_handle(&format!("module:{lib}")) as i64;
            }
            31 => retval = i64::from(env.close_handle(args[0])),
            32 => {
                retval = i64::from(
                    loaded
                        .mem
                        .set_prot(args[0], args[1].max(0x1000), Prot::NONE)
                        .is_ok(),
                );
            }
            33 | 35 => {
                let pid = args[2];
                retval = env.intern_handle(&format!("process:{pid:#x}")) as i64;
            }
            34 => {
                let n = (args[3] as usize).min(4096);
                let mut buf = vec![0u8; n];
                if args[2] != 0 && loaded.mem.read(args[1], &mut buf).is_ok() {
                    let _ = loaded.mem.write(args[2], &buf);
                    retval = n as i64;
                }
            }
            37 => {
                retval = i64::from(
                    loaded
                        .mem
                        .set_prot(args[1], args[2].max(0x1000), Prot::NONE)
                        .is_ok(),
                );
            }
            38 => {
                let p = Prot::from_page_protect(args[3] as u32);
                retval = loaded
                    .mem
                    .set_prot(args[1], args[2].max(1), p)
                    .map(|_| 1)
                    .unwrap_or(0);
            }
            39 => {
                let size = args[2].clamp(0x1000, 16 * 1024 * 1024);
                retval = env.intern_handle(&format!("section:{size:#x}")) as i64;
            }
            40 => {
                let size = 0x1000u64;
                if meter.alloc(size as usize) {
                    retval = loaded
                        .mem
                        .alloc(size, Prot::RWX, "section-view")
                        .map(|a| a as i64)
                        .unwrap_or(0);
                }
            }
            43 => {
                let url = Environment::read_wstring(&loaded.mem, args[1], 128);
                let path = Environment::read_wstring(&loaded.mem, args[2], 128);
                let path = if path.is_empty() {
                    "C:\\drop.exe".to_string()
                } else {
                    path
                };
                if !url.is_empty() {
                    env.network.connect(&url);
                }
                env.vfs.create(&path);
                env.vfs.write(&path, b"MZ\x90\x00");
                retval = 0;
            }
            44 => {
                let cmd = Environment::read_cstring(&loaded.mem, args[0], 128);
                retval = env.processes.spawn(&format!("winexec:{cmd}")) as i64;
            }
            45 => {
                let app = Environment::read_wstring(&loaded.mem, args[0], 128);
                let cmd = Environment::read_wstring(&loaded.mem, args[1], 128);
                let name = if app.is_empty() { cmd } else { app };
                retval = env.processes.spawn(&format!("process:{name}")) as i64;
            }
            47 => {
                let sub = Environment::read_wstring(&loaded.mem, args[1], 128);
                retval = env.registry.open(&format!("HKCU\\{sub}")) as i64;
            }
            48 => {
                let key = Environment::read_wstring(&loaded.mem, args[0], 128);
                let value = Environment::read_wstring(&loaded.mem, args[1], 128);
                retval = i64::from(env.registry.delete(&format!("{key}\\{value}")));
            }
            58 => {
                let name = env.spoof.user_name.clone();
                write_wstring(&mut loaded.mem, args[0], &name);
                retval = name.encode_utf16().count() as i64;
            }
            60 => {
                let src = Environment::read_wstring(&loaded.mem, args[0], 128);
                let dst = Environment::read_wstring(&loaded.mem, args[1], 128);
                let bytes = env.vfs.read(&src).map(<[u8]>::to_vec);
                if let Some(bytes) = bytes {
                    env.vfs.create(&dst);
                    env.vfs.write(&dst, &bytes);
                    retval = 1;
                }
            }
            _ => retval = 0,
        }

        let overridden = env.spoof.override_ret(name, retval);
        // 0.25.0 / WP3.5：两类编造分开计数。
        // - override：`return_override` 显式覆盖（分析师主动改写返回值）；
        // - builtin：返回值本身取自 SpoofConfig（固有编造，0.24.0 及之前不打标）。
        let builtin_spoof = SpoofConfig::is_builtin_spoofed(name);
        // 0.25.0：按「是否显式指定」计数，而不是「值是否变了」——
        // 覆盖值恰好等于原值时也必须留痕，否则分析师的干预完全不可见。
        let explicit_override = env.spoof.has_override(name);
        if explicit_override {
            trace.spoofed_override_events += 1;
        }
        if builtin_spoof {
            trace.spoofed_builtin_events += 1;
        }
        trace.spoofed_events = trace.spoofed_override_events + trace.spoofed_builtin_events;
        loaded.cpu.regs[0] = overridden as u64;
        let mut tags = Self::tags_for(capability, tier);
        // 0.12.0：Unknown 事件只有 UnknownApi 这个名字，必须把精确编号带在轨迹上，
        // 否则 Top-N 报表会把所有未知调用挤成同一个桶。
        if tier == abi::EmulationTier::Unknown {
            tags.push(format!("abi_unknown:api#{id}"));
        }
        if explicit_override {
            tags.push("spoofed:override".into());
        }
        if builtin_spoof {
            tags.push("spoofed:builtin".into());
        }
        let tag_refs: Vec<&str> = tags.iter().map(String::as_str).collect();
        trace.push(
            def.map(|d| d.kind).unwrap_or(EventKind::Api),
            name,
            Self::args_pairs(arg_names, &args),
            overridden,
            loaded.cpu.rip,
            if name.starts_with("Nt") {
                "ntdll"
            } else {
                "kernel32"
            },
            &tag_refs,
        );
    }

    fn handle_syscall(
        &self,
        nr: u64,
        loaded: &mut Loaded,
        env: &mut Environment,
        trace: &mut Trace,
        meter: &mut BudgetMeter,
    ) {
        let def = abi::linux_syscall(nr);
        let name = def.map(|d| d.name).unwrap_or("unknown_syscall");
        let capability = def.map(|d| d.capability).unwrap_or(cap::MICRO);
        let arg_names = def.map(|d| d.args).unwrap_or(&[]);
        let args = [
            loaded.cpu.regs[7],  // rdi
            loaded.cpu.regs[6],  // rsi
            loaded.cpu.regs[2],  // rdx
            loaded.cpu.regs[10], // r10
            loaded.cpu.regs[8],  // r8
            loaded.cpu.regs[9],  // r9
        ];
        let tier = abi::linux_tier(nr);
        // 覆盖率按「认识这个调用」统计；模拟深度由 `observed_only` 标签表达。
        trace.record_call(tier != abi::EmulationTier::Unknown);
        if tier == abi::EmulationTier::Unknown {
            trace.note_unimplemented(&format!("syscall#{nr}"));
        }
        let mut retval: i64 = 0;

        match nr {
            9 => {
                let size = args[1].clamp(0x1000, 16 * 1024 * 1024);
                let p = linux_prot(args[2] as u32);
                if meter.alloc(size as usize) {
                    retval = loaded
                        .mem
                        .alloc(size, p, "mmap")
                        .map(|a| a as i64)
                        .unwrap_or(0);
                }
            }
            10 => {
                retval = loaded
                    .mem
                    .set_prot(args[0], args[1].max(1), linux_prot(args[2] as u32))
                    .map(|n| n as i64)
                    .unwrap_or(0);
            }
            1 | 2 | 257 => {
                // write(1) 的 buf 与 openat(257) 的 filename 都在 rsi；open(2) 在 rdi。
                let ptr = if matches!(nr, 1 | 257) {
                    args[1]
                } else {
                    args[0]
                };
                let p = Environment::read_cstring(&loaded.mem, ptr, 128);
                let p = if p.is_empty() {
                    "/tmp/panopt".into()
                } else {
                    p
                };
                env.vfs.create(&p);
                env.vfs.write(&p, &[0x7f, b'E', b'L', b'F']);
                retval = 3;
            }
            35 => {
                // 只推进虚拟时钟；返回值表示是否熔断，由循环顶部统一判定。
                let _ = meter.advance_clock(args[0].max(1000));
            }
            39 | 102 => retval = 1000,
            41 | 42 | 44 => {
                retval = env.network.connect("127.0.0.1:4444") as i64;
                env.network.send(args[2]);
            }
            56 => retval = env.processes.spawn("clone") as i64,
            60 | 231 => loaded.cpu.halted = true,
            63 => {
                if loaded.mem.is_mapped(args[0]) {
                    let _ = loaded.mem.write(args[0], b"Linux\0");
                }
            }
            82 | 87 => {
                env.registry.set("/etc/cron.d/panopt", "* * * * * /tmp/x");
                retval = 0;
            }
            96 => {
                if loaded.mem.is_mapped(args[0]) {
                    let _ = loaded.mem.write_u64(args[0], env.spoof.system_time);
                }
            }
            101 | 310 => {
                // 进程注入链里的「写目标进程」阶段
                retval = args[2] as i64;
            }
            // ---- 0.11.0 / WP2.2：Observed → Emulated 真桩升级 ----
            0 | 17 => {
                let data = env
                    .vfs
                    .read("/tmp/panopt")
                    .map(<[u8]>::to_vec)
                    .unwrap_or_default();
                let n = data.len().min(args[2] as usize).min(4096);
                if args[1] != 0 {
                    let _ = loaded.mem.write(args[1], &data[..n]);
                }
                retval = n as i64;
            }
            5 | 6 => {
                if args[1] != 0 {
                    let _ = loaded.mem.write_u64(args[1], 0x1000);
                }
                retval = 0;
            }
            18 => {
                let n = (args[2] as usize).min(4096);
                let mut buf = vec![0u8; n];
                if loaded.mem.read(args[1], &mut buf).is_ok() {
                    env.vfs.write("/tmp/panopt", &buf);
                    retval = n as i64;
                }
            }
            20 => {
                env.vfs.write("/tmp/panopt", &[0x7f, b'E', b'L', b'F']);
                retval = args[2] as i64;
            }
            22 => {
                if args[0] != 0 {
                    let _ = loaded.mem.write_u64(args[0], 3);
                    let _ = loaded.mem.write_u64(args[0].wrapping_add(8), 4);
                }
                retval = 0;
            }
            43 => {
                let data = b"PANOPT\0";
                if args[1] != 0 {
                    let _ = loaded.mem.write(args[1], data);
                }
                retval = data.len() as i64;
            }
            45 => {
                env.network.send(args[2]);
                retval = args[2] as i64;
            }
            57 => retval = env.processes.spawn("fork") as i64,
            59 => {
                let path = Environment::read_cstring(&loaded.mem, args[0], 128);
                retval = env.processes.spawn(&format!("execve:{path}")) as i64;
            }
            83 => {
                let path = Environment::read_cstring(&loaded.mem, args[0], 128);
                env.vfs.create(&format!("{path}/"));
                retval = 0;
            }
            94 => {
                write_cstring(&mut loaded.mem, args[0], "/tmp/panopt");
                retval = 12;
            }
            228 => {
                if args[1] != 0 {
                    let _ = loaded.mem.write_u64(args[1], env.spoof.system_time);
                }
                retval = 0;
            }
            269 => {
                let path = Environment::read_cstring(&loaded.mem, args[1], 128);
                retval = i64::from(env.vfs.remove(&path));
            }
            322 => {
                let path = Environment::read_cstring(&loaded.mem, args[1], 128);
                retval = env.processes.spawn(&format!("execveat:{path}")) as i64;
            }
            _ => retval = 0,
        }

        let overridden = env.spoof.override_ret(name, retval);
        // 0.25.0 / WP3.5：同 handle_api，两类编造分开计数与打标。
        let builtin_spoof = SpoofConfig::is_builtin_spoofed(name);
        // 0.25.0：按「是否显式指定」计数，而不是「值是否变了」——
        // 覆盖值恰好等于原值时也必须留痕，否则分析师的干预完全不可见。
        let explicit_override = env.spoof.has_override(name);
        if explicit_override {
            trace.spoofed_override_events += 1;
        }
        if builtin_spoof {
            trace.spoofed_builtin_events += 1;
        }
        trace.spoofed_events = trace.spoofed_override_events + trace.spoofed_builtin_events;
        loaded.cpu.regs[0] = overridden as u64;
        let mut tags = Self::tags_for(capability, tier);
        // 0.12.0：同上，syscall 的精确编号随事件走，便于跨样本聚合 Top-N。
        if tier == abi::EmulationTier::Unknown {
            tags.push(format!("abi_unknown:syscall#{nr}"));
        }
        if explicit_override {
            tags.push("spoofed:override".into());
        }
        if builtin_spoof {
            tags.push("spoofed:builtin".into());
        }
        let tag_refs: Vec<&str> = tags.iter().map(String::as_str).collect();
        trace.push(
            EventKind::Syscall,
            name,
            Self::args_pairs(arg_names, &args),
            overridden,
            loaded.cpu.rip,
            "syscall",
            &tag_refs,
        );
    }
}

fn linux_prot(p: u32) -> Prot {
    Prot {
        read: p & 1 != 0,
        write: p & 2 != 0,
        exec: p & 4 != 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{self, SampleKind};
    use panopt_core::budget::Budget;
    use panopt_core::event::GuestOs;

    fn run(kind: SampleKind, os: GuestOs, spoof: SpoofConfig) -> EmulationDetail {
        let b = fixtures::build(kind, os);
        let mut meter = BudgetMeter::new(Budget {
            fuel: 5_000_000,
            wall_ms: 10_000,
            mem_bytes: 64 * 1024 * 1024,
        });
        Emulator::with_spoof(spoof).run_bytes(&b, &mut meter)
    }

    // ---- 0.11.0 / WP2.2：真桩升级的状态副作用测试夹具 ----

    fn harness(os: GuestOs) -> (Loaded, Environment, Trace, BudgetMeter) {
        let bytes = fixtures::build(SampleKind::Clean, os);
        let loaded = crate::loader::load_bytes(&bytes).expect("合成样本必须可加载");
        let trace = Trace::new(loaded.arch, loaded.guest_os);
        let meter = BudgetMeter::new(Budget {
            fuel: 5_000_000,
            wall_ms: 10_000,
            mem_bytes: 64 * 1024 * 1024,
        });
        (loaded, Environment::default(), trace, meter)
    }

    fn region(loaded: &mut Loaded, bytes: &[u8]) -> u64 {
        let addr = loaded
            .mem
            .alloc(0x1000, Prot::RW, "test-buffer")
            .expect("测试缓冲区分配失败");
        if !bytes.is_empty() {
            loaded.mem.write(addr, bytes).expect("测试缓冲区写入失败");
        }
        addr
    }

    fn put_ws(loaded: &mut Loaded, s: &str) -> u64 {
        let bytes: Vec<u8> = s
            .encode_utf16()
            .chain([0])
            .flat_map(|u| u.to_le_bytes())
            .collect();
        region(loaded, &bytes)
    }

    fn put_cs(loaded: &mut Loaded, s: &str) -> u64 {
        let mut bytes = s.as_bytes().to_vec();
        bytes.push(0);
        region(loaded, &bytes)
    }

    fn dispatch_api(
        id: u32,
        emulator: &Emulator,
        loaded: &mut Loaded,
        env: &mut Environment,
        trace: &mut Trace,
        meter: &mut BudgetMeter,
    ) -> i64 {
        emulator.handle_api(id, loaded, env, trace, meter);
        loaded.cpu.regs[0] as i64
    }

    fn dispatch_syscall(
        nr: u64,
        emulator: &Emulator,
        loaded: &mut Loaded,
        env: &mut Environment,
        trace: &mut Trace,
        meter: &mut BudgetMeter,
    ) -> i64 {
        emulator.handle_syscall(nr, loaded, env, trace, meter);
        loaded.cpu.regs[0] as i64
    }

    #[test]
    fn windows_injection_produces_full_capability_chain() {
        let d = run(
            SampleKind::Injection,
            GuestOs::Windows,
            SpoofConfig::default(),
        );
        let names: Vec<&str> = d.events.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"VirtualAllocEx"), "{names:?}");
        assert!(names.contains(&"WriteProcessMemory"));
        assert!(names.contains(&"CreateRemoteThread"));
        assert!(d.complete, "应正常 halt: {}", d.stop_reason);
        assert_eq!(d.coverage, 100);
        assert!(d.cape_json.contains("\"api\":\"VirtualAllocEx\""));
    }

    #[test]
    fn linux_injection_produces_syscall_chain_with_norm_tags() {
        let d = run(
            SampleKind::Injection,
            GuestOs::Linux,
            SpoofConfig::default(),
        );
        let names: Vec<&str> = d.events.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"mmap"), "{names:?}");
        assert!(names.contains(&"process_vm_writev"));
        assert!(names.contains(&"clone"));
        let normed: Vec<String> = d
            .events
            .iter()
            .flat_map(|e| e.tags.iter().filter(|t| t.starts_with("norm:")))
            .cloned()
            .collect();
        assert!(normed.contains(&"norm:VirtualAllocEx".to_string()));
        assert!(normed.contains(&"norm:WriteProcessMemory".to_string()));
    }

    #[test]
    fn packed_sample_dumps_real_unpacked_bytes() {
        let d = run(SampleKind::Packed, GuestOs::Windows, SpoofConfig::default());
        assert!(d.wx_hits >= 1, "写后执行必须被观测到");
        assert!(!d.dumps.is_empty());
        let dump = &d.dumps[0];
        assert_eq!(dump.reason, "write_then_exec");
        assert!(dump.bytes.windows(2).any(|w| w == b"MZ"), "dump 里应有 MZ");
        assert_eq!(dump.tag, "mz_header");
        assert!(d.events.iter().any(|e| e.name == "unpacked_image_header"));
    }

    #[test]
    fn linux_packed_dumps_elf_header() {
        let d = run(SampleKind::Packed, GuestOs::Linux, SpoofConfig::default());
        assert!(!d.dumps.is_empty(), "{:?}", d.notes);
        assert_eq!(d.dumps[0].tag, "elf_header");
    }

    #[test]
    fn clean_sample_is_complete_without_fake_wx() {
        let d = run(SampleKind::Clean, GuestOs::Windows, SpoofConfig::default());
        assert!(d.complete, "{}", d.stop_reason);
        assert_eq!(d.stop_reason, "halted");
        assert_eq!(d.wx_hits, 0, "加载写入不得产生假脱壳信号");
        assert!(d.dumps.is_empty());
    }

    #[test]
    fn sleep_uses_virtual_clock_and_exhausts_budget() {
        let d = run(
            SampleKind::AntiAnalysis,
            GuestOs::Windows,
            SpoofConfig::default(),
        );
        assert!(!d.complete, "Sleep(60s) 必须熔断，不能报 clean");
        assert_eq!(d.stop_reason, "virtual_time_exhausted");
        assert!(d.virtual_ms >= 10_000, "虚拟时钟应推进到预算上限");
        assert!(!d.events.is_empty(), "熔断前的轨迹必须保留");
    }

    #[test]
    fn spoof_forces_debugger_branch() {
        let mut s = SpoofConfig::default();
        s.return_override.insert("IsDebuggerPresent".into(), 1);
        let d = run(SampleKind::AntiAnalysis, GuestOs::Windows, s);
        let e = d
            .events
            .iter()
            .find(|e| e.name == "IsDebuggerPresent")
            .unwrap();
        assert_eq!(e.retval, 1);
        // 0.25.0：标签细分为 spoofed:override / spoofed:builtin。
        // override 与 builtin 必须**同时**出现 —— 这个名字既被 return_override
        // 覆盖，本身也取自 SpoofConfig.debugger_present。
        assert!(
            e.tags.iter().any(|t| t == "spoofed:override"),
            "return_override 命中必须打 spoofed:override：{:?}",
            e.tags
        );
        assert!(
            e.tags.iter().any(|t| t == "spoofed:builtin"),
            "固有编造必须打 spoofed:builtin：{:?}",
            e.tags
        );
        assert_eq!(d.spoofed_override_events, 1);
        assert_eq!(d.spoofed_builtin_events, 1);
        assert_eq!(d.spoofed_events, 2, "两类计数之和");
    }

    /// 0.25.0 / WP3.5：固有编造值**必须**被标记并披露。
    ///
    /// 0.24.0 及之前 `IsDebuggerPresent` 返回 `SpoofConfig::debugger_present`
    /// 却不打任何 spoofed 标签、也不计数 —— 轨迹上它与「真实桩返回值」无法
    /// 区分，报告等于隐瞒了「判定建立在编造环境之上」。
    #[test]
    fn builtin_spoof_is_tagged_counted_and_disclosed() {
        let d = run(
            SampleKind::AntiAnalysis,
            GuestOs::Windows,
            SpoofConfig::default(),
        );
        let e = d
            .events
            .iter()
            .find(|e| e.name == "IsDebuggerPresent")
            .expect("反模拟样本必须调用 IsDebuggerPresent");
        assert!(
            e.tags.iter().any(|t| t == "spoofed:builtin"),
            "固有编造必须打 spoofed:builtin（0.24.0 及之前这里什么都没有）：{:?}",
            e.tags
        );
        assert!(
            !e.tags.iter().any(|t| t == "spoofed:override"),
            "未设 return_override 时不该有 override 标签：{:?}",
            e.tags
        );
        assert_eq!(d.spoofed_override_events, 0);
        assert!(
            d.spoofed_builtin_events >= 1,
            "固有编造必须计数：{}",
            d.spoofed_builtin_events
        );
        assert_eq!(
            d.spoofed_events,
            d.spoofed_override_events + d.spoofed_builtin_events
        );
        assert!(
            d.notes.iter().any(|n| n.contains("环境欺骗")),
            "报告必须主动披露编造环境，不能只在标签里藏着：{:?}",
            d.notes
        );
    }

    /// 0.25.0 / WP3.5：`Sleep` 不是固有编造 —— 它只推进虚拟时钟，
    /// 返回值不来自 `SpoofConfig`。把非编造事件标成 spoofed 会让标签失去区分度。
    #[test]
    fn non_spoofed_events_are_not_tagged() {
        let d = run(
            SampleKind::AntiAnalysis,
            GuestOs::Windows,
            SpoofConfig::default(),
        );
        let sleep = d
            .events
            .iter()
            .find(|e| e.name == "Sleep")
            .expect("反模拟样本必须调用 Sleep");
        assert!(
            !sleep.tags.iter().any(|t| t.starts_with("spoofed")),
            "Sleep 不该被标成编造：{:?}",
            sleep.tags
        );
    }

    /// 0.25.0 / WP3.5：Linux 侧时间类 syscall 同样必须披露。
    #[test]
    fn linux_time_syscalls_are_builtin_spoofed() {
        let d = run(
            SampleKind::AntiAnalysis,
            GuestOs::Linux,
            SpoofConfig::default(),
        );
        // 反模拟 Linux 样本走 nanosleep/getpid/exit，不含时间 syscall；
        // 这里直接验证判据本身，避免「样本没覆盖就等于通过」。
        assert!(SpoofConfig::is_builtin_spoofed("gettimeofday"));
        assert!(SpoofConfig::is_builtin_spoofed("clock_gettime"));
        assert!(SpoofConfig::is_builtin_spoofed("GetSystemTime"));
        assert!(SpoofConfig::is_builtin_spoofed("GetComputerNameW"));
        assert!(SpoofConfig::is_builtin_spoofed("GetUserNameW"));
        // 反例：伪 VFS / 注册表是模拟执行的固有语义，不是「欺骗」。
        assert!(!SpoofConfig::is_builtin_spoofed("CreateFileW"));
        assert!(!SpoofConfig::is_builtin_spoofed("RegSetValueEx"));
        assert!(!SpoofConfig::is_builtin_spoofed("nanosleep"));
        let _ = d;
    }

    #[test]
    fn all_events_are_attempted() {
        for os in [GuestOs::Windows, GuestOs::Linux] {
            for k in SampleKind::ALL {
                let d = run(k, os, SpoofConfig::default());
                assert!(d.events.iter().all(|e| !e.observed), "{k:?}/{os:?}");
            }
        }
    }

    #[test]
    fn malformed_samples_are_incomplete_not_panic() {
        for os in [GuestOs::Windows, GuestOs::Linux] {
            let d = run(SampleKind::Malformed, os, SpoofConfig::default());
            assert!(!d.complete);
            assert!(d.stop_reason == "load_failed" || d.stop_reason == "cpu_fault");
        }
    }

    #[test]
    fn persistence_registry_and_network_side_effects_are_recorded() {
        let d = run(
            SampleKind::Persistence,
            GuestOs::Windows,
            SpoofConfig::default(),
        );
        assert!(d.events.iter().any(|e| e.name == "RegOpenKeyExW"));
        assert!(d.events.iter().any(|e| e.name == "RegSetValueExW"));
    }

    #[test]
    fn emulation_is_deterministic_across_runs() {
        let a = run(
            SampleKind::Injection,
            GuestOs::Windows,
            SpoofConfig::default(),
        );
        let b = run(
            SampleKind::Injection,
            GuestOs::Windows,
            SpoofConfig::default(),
        );
        assert_eq!(a.cape_json, b.cape_json, "同输入必须产出逐字节相同轨迹");
    }

    // ---- 0.8.0 / WP2.2：覆盖分层的可观测语义 ----

    #[test]
    fn tier_tags_distinguish_emulated_observed_and_unknown() {
        let emulated = Emulator::tags_for(cap::FILE, abi::EmulationTier::Emulated);
        assert!(!emulated
            .iter()
            .any(|t| t == "observed_only" || t == "unimplemented"));
        let observed = Emulator::tags_for(cap::FILE, abi::EmulationTier::Observed);
        assert!(observed.iter().any(|t| t == "observed_only"));
        assert!(!observed.iter().any(|t| t == "unimplemented"));
        let unknown = Emulator::tags_for(cap::FILE, abi::EmulationTier::Unknown);
        assert!(unknown.iter().any(|t| t == "unimplemented"));
        assert!(!unknown.iter().any(|t| t == "observed_only"));
        // 三档都保留能力标签，判定层的 cap:/norm: 输入不受分层影响。
        for tags in [&emulated, &observed, &unknown] {
            assert!(tags.iter().any(|t| t == "cap:file"));
        }
    }

    #[test]
    fn unknown_abi_events_carry_exact_gap_tag() {
        // 0.12.0：Unknown 不能再塌缩成 UnknownApi / unknown_syscall，
        // 顶层 Top-N 报表要能按精确编号聚合。
        let emu = Emulator::new();
        let (mut loaded, mut env, mut trace, mut meter) = harness(GuestOs::Windows);
        dispatch_api(9999, &emu, &mut loaded, &mut env, &mut trace, &mut meter);
        assert!(trace
            .events
            .last()
            .unwrap()
            .tags
            .iter()
            .any(|t| t == "abi_unknown:api#9999"));

        let (mut loaded, mut env, mut trace, mut meter) = harness(GuestOs::Linux);
        dispatch_syscall(9999, &emu, &mut loaded, &mut env, &mut trace, &mut meter);
        assert!(trace
            .events
            .last()
            .unwrap()
            .tags
            .iter()
            .any(|t| t == "abi_unknown:syscall#9999"));
    }

    #[test]
    fn recognition_only_entries_emit_observed_events() {
        // 0.13.0：进表只代表「认识」，Observed 必须继续打 observed_only，
        // 不能因为表规模达标而被当成真桩。
        let emu = Emulator::new();
        let (mut loaded, mut env, mut trace, mut meter) = harness(GuestOs::Windows);
        let ret = dispatch_api(150, &emu, &mut loaded, &mut env, &mut trace, &mut meter);
        assert_eq!(ret, 0);
        let e = trace.events.last().unwrap();
        assert_eq!(e.name, "GetFullPathNameW");
        assert!(e.tags.iter().any(|t| t == "observed_only"));
        assert!(e.tags.iter().any(|t| t.starts_with("cap:")));
        assert!(!e.tags.iter().any(|t| t == "unimplemented"));

        let (mut loaded, mut env, mut trace, mut meter) = harness(GuestOs::Linux);
        let ret = dispatch_syscall(323, &emu, &mut loaded, &mut env, &mut trace, &mut meter);
        assert_eq!(ret, 0);
        let e = trace.events.last().unwrap();
        assert_eq!(e.name, "userfaultfd");
        assert!(e.tags.iter().any(|t| t == "observed_only"));
        assert!(e.tags.iter().any(|t| t.starts_with("cap:")));
        assert!(!e.tags.iter().any(|t| t == "unimplemented"));
    }

    #[test]
    fn golden_sample_apis_all_have_real_stubs() {
        // G8 样本命中的 API/syscall 必须全部落在 Emulated 档：
        // 否则分层改动会改变轨迹语义，golden 指纹就会漂移。
        for os in [GuestOs::Windows, GuestOs::Linux] {
            for k in SampleKind::ALL {
                let d = run(k, os, SpoofConfig::default());
                for e in &d.events {
                    // 只查带 cap: 的 ABI 事件；write_then_exec 等内部事件名字不在表里。
                    if !e.tags.iter().any(|t| t.starts_with("cap:")) {
                        continue;
                    }
                    let tier = if os == GuestOs::Windows {
                        abi::windows_api_by_name(&e.name).map(|def| abi::windows_tier(def.id))
                    } else {
                        abi::LINUX_SYSCALLS
                            .iter()
                            .find(|s| s.name == e.name)
                            .map(|s| abi::linux_tier(s.nr))
                    };
                    if let Some(tier) = tier {
                        assert_eq!(
                            tier,
                            abi::EmulationTier::Emulated,
                            "{k:?}/{os:?} 的 {} 在 G8 样本里不应是 Observed",
                            e.name
                        );
                    }
                }
            }
        }
    }

    // ---- 0.11.0 / WP2.2：真桩升级的可观测语义 ----

    fn assert_no_shallow_tags(trace: &Trace) {
        for e in &trace.events {
            assert!(
                !e.tags
                    .iter()
                    .any(|t| t == "observed_only" || t == "unimplemented"),
                "真桩事件 {} 不应带浅层标签：{:?}",
                e.name,
                e.tags
            );
        }
    }

    #[test]
    fn upgraded_windows_stubs_have_real_side_effects() {
        let emu = Emulator::new();
        let (mut loaded, mut env, mut trace, mut meter) = harness(GuestOs::Windows);

        // ReadFile：从伪 VFS 真读出 WriteFile 写入的字节。
        env.vfs.create("C:\\drop.bin");
        env.vfs.write("C:\\drop.bin", b"MZPAYLOAD");
        let out = region(&mut loaded, &[0u8; 64]);
        loaded.cpu.regs[1] = 0;
        loaded.cpu.regs[2] = out;
        loaded.cpu.regs[8] = 64;
        assert_eq!(
            dispatch_api(15, &emu, &mut loaded, &mut env, &mut trace, &mut meter),
            9
        );
        let mut got = [0u8; 9];
        loaded.mem.read(out, &mut got).unwrap();
        assert_eq!(&got, b"MZPAYLOAD");

        // LoadLibraryW + CloseHandle：句柄表真实增删。
        let lib = put_ws(&mut loaded, "evil.dll");
        loaded.cpu.regs[1] = lib;
        let h = dispatch_api(30, &emu, &mut loaded, &mut env, &mut trace, &mut meter);
        assert_eq!(Some(h as u64), env.handle("module:evil.dll"));
        loaded.cpu.regs[1] = h as u64;
        assert_eq!(
            dispatch_api(31, &emu, &mut loaded, &mut env, &mut trace, &mut meter),
            1
        );
        assert_eq!(env.handle("module:evil.dll"), None);

        // RegDeleteValueW：注册表值真实删除。
        env.registry.set("HKCU\\Software\\Run\\panopt", "payload");
        let key = put_ws(&mut loaded, "HKCU\\Software\\Run");
        let value = put_ws(&mut loaded, "panopt");
        loaded.cpu.regs[1] = key;
        loaded.cpu.regs[2] = value;
        assert_eq!(
            dispatch_api(48, &emu, &mut loaded, &mut env, &mut trace, &mut meter),
            1
        );
        assert_eq!(env.registry.get("HKCU\\Software\\Run\\panopt"), None);

        // URLDownloadToFileW：落盘 + 网络端点双副作用。
        let url = put_ws(&mut loaded, "http://evil.example/x.exe");
        let path = put_ws(&mut loaded, "C:\\down.exe");
        loaded.cpu.regs[1] = 0;
        loaded.cpu.regs[2] = url;
        loaded.cpu.regs[8] = path;
        assert_eq!(
            dispatch_api(43, &emu, &mut loaded, &mut env, &mut trace, &mut meter),
            0
        );
        assert!(env.vfs.read("C:\\down.exe").is_some());
        assert_eq!(
            env.network.endpoints.last().map(String::as_str),
            Some("http://evil.example/x.exe")
        );

        // CreateProcessW：子进程表真实新增。
        let app = put_ws(&mut loaded, "C:\\down.exe");
        loaded.cpu.regs[1] = app;
        loaded.cpu.regs[2] = 0;
        loaded.cpu.regs[8] = 0;
        let pid = dispatch_api(45, &emu, &mut loaded, &mut env, &mut trace, &mut meter);
        assert!(env
            .processes
            .get(pid as u32)
            .unwrap_or("")
            .contains("process:C:\\down.exe"));

        // VirtualProtectEx + NtMapViewOfSection：页保护与映射真实变化。
        let page = region(&mut loaded, &[0x90; 16]);
        loaded.cpu.regs[1] = 0xffff;
        loaded.cpu.regs[2] = page;
        loaded.cpu.regs[8] = 16;
        loaded.cpu.regs[9] = 0x20;
        assert_eq!(
            dispatch_api(38, &emu, &mut loaded, &mut env, &mut trace, &mut meter),
            1
        );
        loaded.cpu.regs[1] = 0;
        loaded.cpu.regs[2] = 0;
        loaded.cpu.regs[8] = 0;
        loaded.cpu.regs[9] = 0;
        let view = dispatch_api(40, &emu, &mut loaded, &mut env, &mut trace, &mut meter);
        assert!(view != 0 && loaded.mem.is_mapped(view as u64));

        assert_no_shallow_tags(&trace);
    }

    #[test]
    fn upgraded_linux_syscalls_have_real_side_effects() {
        let emu = Emulator::new();
        let (mut loaded, mut env, mut trace, mut meter) = harness(GuestOs::Linux);

        // pwrite64 → read：虚拟文件真写真读。
        let payload = b"\x7fELFPAYLOAD";
        let src = region(&mut loaded, payload);
        loaded.cpu.regs[7] = 3;
        loaded.cpu.regs[6] = src;
        loaded.cpu.regs[2] = payload.len() as u64;
        loaded.cpu.regs[10] = 0;
        assert_eq!(
            dispatch_syscall(18, &emu, &mut loaded, &mut env, &mut trace, &mut meter),
            payload.len() as i64
        );
        assert_eq!(env.vfs.read("/tmp/panopt"), Some(&payload[..]));
        let out = region(&mut loaded, &[]);
        loaded.cpu.regs[7] = 3;
        loaded.cpu.regs[6] = out;
        loaded.cpu.regs[2] = 64;
        let n = dispatch_syscall(0, &emu, &mut loaded, &mut env, &mut trace, &mut meter);
        let mut got = vec![0u8; n as usize];
        loaded.mem.read(out, &mut got).unwrap();
        assert_eq!(got, payload);

        // fork / execveat：子进程表真实新增。
        let pid = dispatch_syscall(57, &emu, &mut loaded, &mut env, &mut trace, &mut meter);
        assert_eq!(env.processes.get(pid as u32), Some("fork"));
        let path = put_cs(&mut loaded, "/tmp/drop");
        loaded.cpu.regs[7] = 0xffff_ff9cu64;
        loaded.cpu.regs[6] = path;
        let ep_pid = dispatch_syscall(322, &emu, &mut loaded, &mut env, &mut trace, &mut meter);
        assert!(env
            .processes
            .get(ep_pid as u32)
            .unwrap_or("")
            .contains("execveat:/tmp/drop"));

        // unlinkat：虚拟文件真实删除。
        let del = put_cs(&mut loaded, "/tmp/panopt");
        loaded.cpu.regs[7] = 0;
        loaded.cpu.regs[6] = del;
        assert_eq!(
            dispatch_syscall(269, &emu, &mut loaded, &mut env, &mut trace, &mut meter),
            1
        );
        assert_eq!(env.vfs.read("/tmp/panopt"), None);

        // getcwd：写入客户机缓冲区。
        let cwd = region(&mut loaded, &[]);
        loaded.cpu.regs[7] = cwd;
        loaded.cpu.regs[6] = 64;
        assert_eq!(
            dispatch_syscall(94, &emu, &mut loaded, &mut env, &mut trace, &mut meter),
            12
        );
        let mut cwd_bytes = [0u8; 12];
        loaded.mem.read(cwd, &mut cwd_bytes).unwrap();
        assert_eq!(&cwd_bytes[..11], b"/tmp/panopt");
        assert_eq!(cwd_bytes[11], 0);

        // clock_gettime：写入可欺骗的虚拟时间。
        let tp = region(&mut loaded, &[]);
        loaded.cpu.regs[7] = 0;
        loaded.cpu.regs[6] = tp;
        assert_eq!(
            dispatch_syscall(228, &emu, &mut loaded, &mut env, &mut trace, &mut meter),
            0
        );
        let mut raw = [0u8; 8];
        loaded.mem.read(tp, &mut raw).unwrap();
        assert_eq!(u64::from_le_bytes(raw), env.spoof.system_time);

        assert_no_shallow_tags(&trace);
    }

    #[test]
    fn explicit_interpreted_backend_matches_default_path() {
        let bytes = fixtures::build(SampleKind::Clean, GuestOs::Windows);
        let mut default_meter = BudgetMeter::new(Budget {
            fuel: 5_000_000,
            wall_ms: 10_000,
            mem_bytes: 64 * 1024 * 1024,
        });
        let default = Emulator::new().run_bytes(&bytes, &mut default_meter);

        let loaded = crate::loader::load_bytes(&bytes).expect("合成样本必须可加载");
        let mut backend_meter = BudgetMeter::new(Budget {
            fuel: 5_000_000,
            wall_ms: 10_000,
            mem_bytes: 64 * 1024 * 1024,
        });
        let mut backend = Interpreted::default();
        let explicit =
            Emulator::new().run_loaded_with_backend(loaded, &mut backend_meter, &mut backend);

        assert!(backend.steps > 0);
        assert_eq!(default, explicit);
    }

    #[test]
    fn every_emulated_entry_dispatches_without_shallow_tags() {
        let emu = Emulator::new();
        let (mut loaded, mut env, mut trace, mut meter) = harness(GuestOs::Windows);
        for id in abi::EMULATED_WINDOWS_API_IDS {
            let before = trace.events.len();
            dispatch_api(*id, &emu, &mut loaded, &mut env, &mut trace, &mut meter);
            assert_eq!(trace.events.len(), before + 1, "Windows id={id} 未产出事件");
        }
        assert_no_shallow_tags(&trace);

        let (mut loaded, mut env, mut trace, mut meter) = harness(GuestOs::Linux);
        for nr in abi::EMULATED_LINUX_SYSCALL_NRS {
            let before = trace.events.len();
            dispatch_syscall(*nr, &emu, &mut loaded, &mut env, &mut trace, &mut meter);
            assert_eq!(trace.events.len(), before + 1, "Linux nr={nr} 未产出事件");
        }
        assert_no_shallow_tags(&trace);
    }
}
