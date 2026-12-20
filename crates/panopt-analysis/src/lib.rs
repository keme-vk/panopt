//! # panopt-analysis
//!
//! 可独立测试的细分能力层：有界解析 → 内存事件 → 脱壳判据 → 规则 → 打分 → 能力标签。
//! 每个 `pub mod` 自带 `#[cfg(test)]`，互不依赖全局状态。

pub mod format;

pub mod parse {
    use panopt_core::error::{Error, Result};
    use panopt_core::util::shannon_entropy;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FileKind {
        Pe,
        Elf,
        MachO,
        Unknown,
    }

    #[derive(Debug, Clone, PartialEq)]
    pub struct Triage {
        pub kind: FileKind,
        pub entropy: f32,
        pub section_count: usize,
        pub w_x_sections: usize,
        pub low_imports: bool,
        pub suspicious_sections: Vec<String>,
    }

    impl Triage {
        /// 只有可疑样本才允许进模拟，这是"快"的第一杠杆。
        pub fn needs_emulation(&self) -> bool {
            self.entropy > 7.0
                || self.w_x_sections > 0
                || self.low_imports
                || !self.suspicious_sections.is_empty()
        }
        pub fn likely_clean(&self) -> bool {
            !self.needs_emulation() && self.entropy < 6.0 && self.kind != FileKind::Unknown
        }
    }

    /// 0.25.0 / WP3.5：`low_imports` 的导入数上限。
    ///
    /// 0.24.0 及之前是 **3**，这是个没有依据的魔法数字，而且造成了一个真实漏报：
    /// 静态 triage 只凭「低熵 + 无壳标记 + 无 W+X + 导入数 > 3」就把样本判为
    /// `likely_clean` 并**跳过模拟**。实测：
    ///
    /// | 样本 | 导入数 | `low_imports` | 结果 |
    /// |---|---|---|---|
    /// | 注入链（3 导入） | 3 | true | 进模拟 → **Malicious** |
    /// | 注入链 + `IsDebuggerPresent`（4 导入） | 4 | false | `fast_path` → **Clean** |
    ///
    /// **攻击者只要多用一个 API 导入，就能完全绕过模拟。** 这不是理论风险 ——
    /// 上面两行是同一段注入链代码，只差一个探测 API。
    ///
    /// 提到 8 是把绕过门槛从「4 个导入」抬到「9 个导入」，**不是根治**：静态特征
    /// 永远可以被攻击者满足。研究场景要真正保证「一定模拟」，必须用
    /// `Engine::scan_with` 的 `ScanOptions::force_emulate`（见 ADR 0023）。
    pub const LOW_IMPORT_THRESHOLD: usize = 8;

    /// 复杂度上限：内存安全 ≠ 抗 DoS，必须自己限制数量与范围。
    #[derive(Debug, Clone, Copy)]
    pub struct ParseLimits {
        pub max_size: usize,
        pub max_sections: usize,
        pub max_strings: usize,
    }
    impl Default for ParseLimits {
        fn default() -> Self {
            Self {
                max_size: 128 * 1024 * 1024,
                max_sections: 96,
                max_strings: 4096,
            }
        }
    }

    /// 常见壳的节名 / 标志串。真实节名 + 裸串双路匹配。
    pub const PACKER_MARKERS: &[&str] = &[
        "upx",
        "aspack",
        "themida",
        "vmprotect",
        "nspack",
        "pecompact",
        "mpress",
        ".petite",
        "yoda",
        "fsg",
        "upack",
        "rlpack",
        "enigma",
        "obsidium",
    ];

    /// 公开契约保持不变（P1 冻结），内部已切换到真实 `format::parse_image`。
    /// 老的 5 条 parse 单测可原样复用，这正是「契约先冻结」的收益。
    pub fn triage(bytes: &[u8], limits: &ParseLimits) -> Result<Triage> {
        Ok(triage_full(bytes, limits)?.0)
    }

    /// 一次解析同时产出 triage 与结构化 `Image`，避免 Engine 重复解析同一份字节。
    pub fn triage_full(
        bytes: &[u8],
        limits: &ParseLimits,
    ) -> Result<(Triage, super::format::Image)> {
        use super::format::{FormatLimits, ImageKind};

        let fl = FormatLimits {
            max_size: limits.max_size,
            max_sections: limits.max_sections,
            max_imports: limits.max_strings.min(4096),
            max_exports: limits.max_strings.min(1024),
            ..Default::default()
        };
        let img = super::format::parse_image(bytes, &fl)?;

        let kind = match img.kind {
            ImageKind::Pe32 | ImageKind::Pe64 => FileKind::Pe,
            ImageKind::Elf32 | ImageKind::Elf64 => FileKind::Elf,
            ImageKind::MachO => FileKind::MachO,
            ImageKind::Unknown => FileKind::Unknown,
        };

        let mut suspicious = Vec::new();
        for s in &img.sections {
            let lower = s.name.to_ascii_lowercase();
            if let Some(m) = PACKER_MARKERS.iter().find(|p| lower.contains(**p)) {
                if suspicious.len() < limits.max_strings {
                    suspicious.push((*m).to_string());
                }
            }
        }
        for needle in [
            b"UPX".as_slice(),
            b".aspack".as_slice(),
            b".themida".as_slice(),
        ] {
            if find_subslice(bytes, needle).is_some() && suspicious.len() < limits.max_strings {
                let s = String::from_utf8_lossy(needle)
                    .trim_start_matches('.')
                    .to_string();
                if !suspicious.contains(&s) {
                    suspicious.push(s);
                }
            }
        }

        let t = Triage {
            kind,
            entropy: shannon_entropy(bytes),
            section_count: img.sections.len(),
            w_x_sections: img.wx_sections(),
            // 只有「存在导入目录但数量异常少」才算判据；
            // 完全无导入目录的最小/畸形映像不据此定罪，避免把解析降级当可疑。
            // 0.25.0：阈值 3 → LOW_IMPORT_THRESHOLD（8）。原值让「4 个导入的注入链」
            // 被 fast_path 跳过模拟，实测判 Clean —— 见该常量文档。
            low_imports: !img.imports.is_empty() && img.imports.len() <= LOW_IMPORT_THRESHOLD,
            suspicious_sections: suspicious,
        };
        Ok((t, img))
    }

    fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        if needle.is_empty() || needle.len() > haystack.len() {
            return None;
        }
        haystack.windows(needle.len()).position(|w| w == needle)
    }

    // 以下两个小工具仍保留，供其它模块与老测试复用。
    pub fn u16le(b: &[u8], off: usize) -> Result<u16> {
        if off + 2 > b.len() {
            return Err(Error::Truncated {
                offset: off,
                need: 2,
            });
        }
        Ok(u16::from_le_bytes([b[off], b[off + 1]]))
    }
    pub fn u32le(b: &[u8], off: usize) -> Result<u32> {
        if off + 4 > b.len() {
            return Err(Error::Truncated {
                offset: off,
                need: 4,
            });
        }
        Ok(u32::from_le_bytes([
            b[off],
            b[off + 1],
            b[off + 2],
            b[off + 3],
        ]))
    }
}

pub mod mem {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Prot {
        Read,
        ReadWrite,
        ReadWriteExec,
        ReadExec,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Region {
        pub base: u64,
        pub size: u64,
        pub prot: Prot,
        pub tag: &'static str,
        pub write_count: u32,
        pub exec_count: u32,
    }

    /// 虚拟内存 + 内存 tag 追踪。写后执行既是"疑似脱壳"，也是"疑似内存载荷"，
    /// 两个能力共用同一套 hook，不写两遍。
    #[derive(Debug, Default)]
    pub struct MemoryMap {
        regions: Vec<Region>,
        written_pages: Vec<u64>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct WriteThenExec {
        pub page: u64,
        pub region_base: u64,
        pub tag: &'static str,
    }

    impl MemoryMap {
        pub fn new() -> Self {
            Self::default()
        }
        pub fn map(&mut self, base: u64, size: u64, prot: Prot, tag: &'static str) {
            self.regions.push(Region {
                base,
                size,
                prot,
                tag,
                write_count: 0,
                exec_count: 0,
            });
        }
        pub fn region_mut(&mut self, base: u64) -> Option<&mut Region> {
            self.regions.iter_mut().find(|r| r.base == base)
        }
        pub fn on_write(&mut self, addr: u64) {
            let page = addr & !0xfff;
            if !self.written_pages.contains(&page) {
                self.written_pages.push(page);
            }
            if let Some(r) = self
                .regions
                .iter_mut()
                .find(|r| addr >= r.base && addr < r.base + r.size)
            {
                r.write_count += 1;
            }
        }
        /// 取指时调用：返回写后执行信号（OEP / 内存载荷候选）。
        pub fn on_exec(&mut self, addr: u64) -> Option<WriteThenExec> {
            if let Some(r) = self
                .regions
                .iter_mut()
                .find(|r| addr >= r.base && addr < r.base + r.size)
            {
                r.exec_count += 1;
            }
            let page = addr & !0xfff;
            if !self.written_pages.contains(&page) {
                return None;
            }
            self.regions
                .iter()
                .find(|r| addr >= r.base && addr < r.base + r.size)
                .map(|r| WriteThenExec {
                    page,
                    region_base: r.base,
                    tag: r.tag,
                })
        }
        pub fn regions(&self) -> &[Region] {
            &self.regions
        }
    }
}

pub mod unpack {
    use super::mem::WriteThenExec;
    use panopt_core::event::Event;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Dump {
        pub base: u64,
        pub size_hint: u64,
        pub reason: &'static str,
    }

    /// OEP 判据收集器。真实实现再补 tail jump / 编译器入口指纹 / IAT 膨胀。
    pub struct OepDetector {
        hits: Vec<WriteThenExec>,
        dumps: Vec<Dump>,
    }

    impl OepDetector {
        pub fn new() -> Self {
            Self {
                hits: Vec::new(),
                dumps: Vec::new(),
            }
        }
        pub fn observe(&mut self, w: WriteThenExec) {
            self.dumps.push(Dump {
                base: w.region_base,
                size_hint: 0x1000,
                reason: "write_then_exec",
            });
            self.hits.push(w);
        }
        /// 用统一事件流核对：确认附近存在取指事件才认作 OEP，降低误报。
        pub fn confirm(&self, events: &[Event], w: &WriteThenExec) -> bool {
            events
                .iter()
                .any(|e| e.caller_pc >= w.region_base && e.caller_pc < w.region_base + 0x1000)
        }
        pub fn dumps(&self) -> &[Dump] {
            &self.dumps
        }
        pub fn layer_count(&self) -> usize {
            self.hits.len()
        }
    }
    impl Default for OepDetector {
        fn default() -> Self {
            Self::new()
        }
    }
}

pub mod rules {
    use panopt_core::event::Event;

    /// 组合规则：required 中的名字必须按 **seq 顺序** 全部出现才算命中。
    /// 单个 API 永远不构成一条规则（设计红线）。
    /// 0.23.0 / WP3.3：字段由 `&'static str` 改为 owned `String`。
    ///
    /// 原因：Detection as Code 要求规则集能从**外部文本**加载并做版本/指纹绑定，
    /// 而 `&'static str` 只能来自编译期字面量 —— 那等于规则永远无法在不改代码的
    /// 前提下变更，「规则改动不静默失效」（R12）也就无从谈起。
    /// 内置规则集仍是冻结基线，行为零变化。
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Rule {
        pub name: String,
        pub objective: String,
        pub required: Vec<String>,
        pub severity: u8,
        pub confidence: u8,
        pub weight: u8,
        pub attack: Vec<String>,
        pub mbc: Vec<String>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Match {
        pub name: String,
        pub objective: String,
        pub seqs: Vec<u64>,
        pub severity: u8,
        pub confidence: u8,
        pub weight: u8,
        pub attack: Vec<String>,
        pub mbc: Vec<String>,
    }

    impl Match {
        pub fn raw_points(&self) -> u32 {
            self.severity as u32 * self.confidence as u32 * self.weight as u32
        }
    }

    /// 事件参与规则匹配的名字集合：原始名 + `norm:` 归一化能力名。
    ///
    /// Windows 侧直接以 `VirtualAllocEx` 命中；Linux 侧轨迹保留 `mmap` 原名，
    /// 但 ABI 层会打上 `norm:VirtualAllocEx` 标签，于是同一条组合规则能覆盖两个 OS。
    /// **原始名永不改写**，证据链里的 `seq` 仍指向真实 syscall 事件（R6）。
    pub fn names_of(e: &Event) -> Vec<&str> {
        let mut out = vec![e.name.as_str()];
        for t in &e.tags {
            if let Some(n) = t.strip_prefix("norm:") {
                out.push(n);
            }
        }
        out
    }

    /// 启动期编译（AOT）后的规则集：扫描期零解析。
    #[derive(Debug, Default)]
    pub struct RuleSet {
        rules: Vec<Rule>,
    }

    impl RuleSet {
        pub fn compile(rules: Vec<Rule>) -> Result<Self, &'static str> {
            for r in &rules {
                if r.required.len() < 2 {
                    return Err("单事件规则被禁止");
                }
                if r.severity == 0 || r.severity > 3 || r.confidence > 100 || r.weight == 0 {
                    return Err("规则元数据越界");
                }
            }
            Ok(Self { rules })
        }
        pub fn len(&self) -> usize {
            self.rules.len()
        }
        pub fn is_empty(&self) -> bool {
            self.rules.is_empty()
        }
        /// 0.23.0 / WP3.3：只读访问已编译规则。
        ///
        /// Detection as Code 需要在**不重新求值**的前提下拿到规则的规范化文本与指纹
        /// （见 `panopt_sdk::ruleset`）。编译期校验已在 `compile` 完成，这里只暴露
        /// 只读视图，不提供任何绕过 `compile` 的构造路径。
        pub fn rules(&self) -> &[Rule] {
            &self.rules
        }

        pub fn eval(&self, events: &[Event]) -> Vec<Match> {
            let mut out = Vec::new();
            for r in &self.rules {
                let mut cursor = 0usize;
                let mut seqs = Vec::new();
                for name in &r.required {
                    if let Some(pos) = events
                        .iter()
                        .enumerate()
                        .skip(cursor)
                        .find(|(_, e)| names_of(e).iter().any(|n| n == name))
                        .map(|(i, _)| i)
                    {
                        seqs.push(events[pos].seq);
                        cursor = pos + 1;
                    } else {
                        seqs.clear();
                        break;
                    }
                }
                if seqs.len() == r.required.len() {
                    out.push(Match {
                        name: r.name.clone(),
                        objective: r.objective.clone(),
                        seqs,
                        severity: r.severity,
                        confidence: r.confidence,
                        weight: r.weight,
                        attack: r.attack.clone(),
                        mbc: r.mbc.clone(),
                    });
                }
            }
            out
        }
    }

    pub fn builtin_rules() -> Vec<Rule> {
        vec![
            Rule {
                name: "process_injection_chain".into(),
                objective: "defense-evasion".into(),
                required: vec![
                    "VirtualAllocEx".into(),
                    "WriteProcessMemory".into(),
                    "CreateRemoteThread".into(),
                ],
                severity: 3,
                confidence: 90,
                weight: 3,
                attack: vec!["T1055".into()],
                mbc: vec!["E1055".into()],
            },
            Rule {
                name: "persistence_run_key".into(),
                objective: "persistence".into(),
                required: vec!["RegOpenKey".into(), "RegSetValueEx".into()],
                severity: 2,
                confidence: 75,
                weight: 2,
                attack: vec!["T1547.001".into()],
                mbc: vec!["F0012".into()],
            },
            // ---- 0.8.0 / WP2.2：新增四条组合规则，均不误命中现有 12 个样本 ----
            // 凭据转储：取句柄 → 读目标内存 → 外带落盘。
            Rule {
                name: "credential_dump_chain".into(),
                objective: "credential-access".into(),
                required: vec![
                    "OpenProcess".into(),
                    "ReadProcessMemory".into(),
                    "WriteFile".into(),
                ],
                severity: 3,
                confidence: 80,
                weight: 3,
                attack: vec!["T1003".into()],
                mbc: vec!["E1115".into()],
            },
            // 下载执行：投放器主链；Linux recvfrom/execveat 经 norm 同样命中。
            Rule {
                name: "download_and_execute_chain".into(),
                objective: "execution".into(),
                required: vec!["URLDownloadToFileW".into(), "CreateProcessW".into()],
                severity: 3,
                confidence: 85,
                weight: 3,
                attack: vec!["T1105".into(), "T1204.002".into()],
                mbc: vec!["B0023".into()],
            },
            // 进程镂空：卸载合法映像 → 写入载荷 → 远程起线程。
            Rule {
                name: "process_hollowing_chain".into(),
                objective: "defense-evasion".into(),
                required: vec![
                    "NtUnmapViewOfSection".into(),
                    "WriteProcessMemory".into(),
                    "CreateRemoteThread".into(),
                ],
                severity: 3,
                confidence: 90,
                weight: 3,
                attack: vec!["T1055.012".into()],
                mbc: vec!["E1055".into()],
            },
            // 持久化后执行：写自启动位置 → 拉起进程（补齐 persistence_run_key 的后半段）。
            Rule {
                name: "persist_and_execute_chain".into(),
                objective: "persistence".into(),
                required: vec![
                    "RegOpenKey".into(),
                    "RegSetValueEx".into(),
                    "CreateProcessW".into(),
                ],
                severity: 2,
                confidence: 80,
                weight: 2,
                attack: vec!["T1547.001".into(), "T1053".into()],
                mbc: vec!["F0012".into()],
            },
        ]
    }
}

pub mod score {
    use super::rules::Match;
    use panopt_core::verdict::{Evidence, Label, Verdict};
    use std::collections::HashMap;

    /// 每个 MBC objective 的贡献上限，防止同一动作被 5 条相似规则顶满分。
    pub const GROUP_CAP: u32 = 900;

    pub fn score(matches: &[Match], api_coverage: u8) -> Verdict {
        let mut per_objective: HashMap<String, u32> = HashMap::new();
        let mut v = Verdict::clean();
        v.api_coverage = api_coverage.min(100);

        for m in matches {
            let slot = per_objective.entry(m.objective.clone()).or_insert(0);
            let contribution = m.raw_points().min(GROUP_CAP.saturating_sub(*slot));
            *slot += contribution;
            v.score = v
                .score
                .saturating_add(contribution.min(u16::MAX as u32) as u16);
            for t in &m.attack {
                if !v.attack.contains(t) {
                    v.attack.push(t.clone());
                }
            }
            for t in &m.mbc {
                if !v.mbc.contains(t) {
                    v.mbc.push(t.clone());
                }
            }
            for &s in &m.seqs {
                v.add_evidence(Evidence {
                    seq: s,
                    api: m.name.to_string(),
                    detail: format!("objective={}", m.objective),
                });
            }
        }

        v.label = if v.score >= 600 {
            Label::Malicious
        } else if v.score >= 150 {
            Label::Suspicious
        } else {
            Label::Clean
        };

        // 未实现 API 越多，置信度必须越低；同分不同覆盖度不能给同一结论。
        let mut confidence = 50u16 + v.score / 10;
        if api_coverage < 50 {
            confidence = confidence.min(api_coverage as u16 + 20);
        }
        v.set_confidence(confidence.min(100) as u8);
        v
    }
}

pub mod behavior {
    use std::collections::HashMap;

    /// Windows API ↔ Linux syscall 能力映射，按"能力标签"而非 API 名组织规则。
    pub fn canonical(capability: &str) -> Option<(&'static str, &'static str)> {
        match capability {
            "alloc_exec" => Some((
                "VirtualAlloc/NtAllocateVirtualMemory",
                "mmap/mprotect(PROT_EXEC)",
            )),
            "remote_write" => Some((
                "WriteProcessMemory/NtWriteVirtualMemory",
                "process_vm_writev/ptrace",
            )),
            "remote_thread" => Some(("CreateRemoteThread/NtCreateThreadEx", "clone/ptrace")),
            "persist" => Some((
                "RegSetValueEx/CreateService",
                "crontab/systemd unit/ld.so.preload",
            )),
            "network" => Some((
                "WSAConnect/WinHttpSendRequest",
                "connect/sendto/getaddrinfo",
            )),
            // 0.8.0 新增能力：与 `abi::cap` 的键严格一致。
            "credential" => Some(("OpenProcess/ReadProcessMemory", "ptrace/process_vm_readv")),
            "download_exec" => Some(("URLDownloadToFileW/WinExec", "recvfrom/execveat")),
            "exec" => Some(("CreateProcessW/ShellExecuteW", "execve/execveat")),
            "hollowing" => Some(("NtUnmapViewOfSection/VirtualProtectEx", "mmap/mprotect")),
            _ => None,
        }
    }

    pub fn attck_navigator_layer(tags: &[String]) -> HashMap<&'static str, usize> {
        let mut m = HashMap::new();
        for t in tags {
            if let Some((_, _)) = canonical(t) {
                *m.entry("covered").or_insert(0) += 1;
            } else {
                *m.entry("micro_behavior").or_insert(0) += 1;
            }
        }
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use panopt_core::event::{Event, EventKind};

    fn pe(n_sections: u16, payload: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 0x90];
        b[0..2].copy_from_slice(b"MZ");
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b[0x86..0x88].copy_from_slice(&n_sections.to_le_bytes());
        b.extend_from_slice(payload);
        b
    }

    // ---- parse ----
    #[test]
    fn parse_recognises_pe_and_elf() {
        let l = parse::ParseLimits::default();
        assert_eq!(
            parse::triage(&pe(2, b"hello"), &l).unwrap().kind,
            parse::FileKind::Pe
        );
        let mut e = vec![0u8; 0x40];
        e[0..4].copy_from_slice(b"\x7fELF");
        assert_eq!(parse::triage(&e, &l).unwrap().kind, parse::FileKind::Elf);
    }

    #[test]
    fn parse_rejects_truncated_and_oversize_without_panic() {
        let l = parse::ParseLimits {
            max_size: 1024,
            max_sections: 96,
            max_strings: 8,
        };
        assert!(matches!(
            parse::triage(&[], &l),
            Err(panopt_core::error::Error::Truncated { .. })
        ));
        assert!(matches!(
            parse::triage(&[0u8; 4096], &l),
            Err(panopt_core::error::Error::LimitExceeded { .. })
        ));
        let mut bad = pe(2, b"");
        bad.truncate(0x40); // MZ 在但 e_lfanew 越界
        assert!(parse::triage(&bad, &l).is_err());
    }

    #[test]
    fn parse_enforces_section_count_limit() {
        let l = parse::ParseLimits {
            max_size: 1 << 20,
            max_sections: 4,
            max_strings: 8,
        };
        assert!(parse::triage(&pe(5, b""), &l).is_err());
        assert!(parse::triage(&pe(4, b""), &l).is_ok());
    }

    #[test]
    fn triage_gate_keeps_clean_files_out_of_emulation() {
        let l = parse::ParseLimits::default();
        let mut t = parse::triage(&pe(3, b"plain ascii content...."), &l).unwrap();
        assert!(t.likely_clean());
        assert!(!t.needs_emulation());
        t.suspicious_sections.push("UPX".into()); // 出现壳特征 → 进模拟
        assert!(t.needs_emulation());
        assert!(!t.likely_clean());
    }

    #[test]
    fn high_entropy_triggers_emulation() {
        let l = parse::ParseLimits::default();
        let mut b = pe(1, b"");
        b.extend((0..=255u8).cycle().take(4096));
        assert!(parse::triage(&b, &l).unwrap().needs_emulation());
    }

    // ---- mem ----
    #[test]
    fn write_then_exec_is_detected_with_page_alignment() {
        let mut m = mem::MemoryMap::new();
        m.map(0x1000, 0x4000, mem::Prot::ReadWriteExec, "heap");
        m.on_write(0x2abc);
        assert!(m.region_mut(0x1000).unwrap().write_count == 1);
        let hit = m.on_exec(0x2fff).expect("应检出写后执行");
        assert_eq!(hit.page, 0x2000);
        assert_eq!(hit.tag, "heap");
    }

    #[test]
    fn exec_without_prior_write_is_not_flagged() {
        let mut m = mem::MemoryMap::new();
        m.map(0x1000, 0x4000, mem::Prot::ReadExec, "module");
        assert!(m.on_exec(0x1100).is_none());
    }

    #[test]
    fn memory_tags_are_preserved_for_sensitive_structures() {
        let mut m = mem::MemoryMap::new();
        m.map(0xffff_f800_0000_0000, 0x1000, mem::Prot::ReadWrite, "SSDT");
        m.on_write(0xffff_f800_0000_0010);
        assert!(m.on_exec(0xffff_f800_0000_0010).unwrap().tag == "SSDT");
    }

    // ---- unpack ----
    #[test]
    fn oep_detector_accumulates_multiple_pack_layers() {
        let mut d = unpack::OepDetector::new();
        d.observe(mem::WriteThenExec {
            page: 0x2000,
            region_base: 0x2000,
            tag: "heap",
        });
        d.observe(mem::WriteThenExec {
            page: 0x3000,
            region_base: 0x3000,
            tag: "heap",
        });
        assert_eq!(d.layer_count(), 2);
        assert_eq!(d.dumps().len(), 2);
        assert_eq!(d.dumps()[0].reason, "write_then_exec");
    }

    #[test]
    fn oep_requires_corroborating_fetch_event() {
        let w = mem::WriteThenExec {
            page: 0x2000,
            region_base: 0x2000,
            tag: "heap",
        };
        let d = unpack::OepDetector::new();
        assert!(!d.confirm(&[], &w));
        let mut e = Event::new(1, EventKind::MemExec, "exec");
        e.caller_pc = 0x2100;
        assert!(d.confirm(&[e], &w));
    }

    // ---- rules ----
    fn ev(seq: u64, name: &str) -> Event {
        Event::new(seq, EventKind::Api, name)
    }

    #[test]
    fn rule_compile_rejects_single_event_rules() {
        let mut r = rules::builtin_rules().remove(0);
        r.required = vec!["VirtualAllocEx".into()];
        assert!(rules::RuleSet::compile(vec![r]).is_err());
    }

    #[test]
    fn rule_compile_rejects_bad_metadata() {
        let mut r = rules::builtin_rules().remove(0);
        r.confidence = 200;
        assert!(rules::RuleSet::compile(vec![r]).is_err());
    }

    #[test]
    fn combination_rule_requires_order_and_all_steps() {
        let rs = rules::RuleSet::compile(rules::builtin_rules()).unwrap();
        assert_eq!(rs.len(), 6);
        let good = vec![
            ev(1, "VirtualAllocEx"),
            ev(2, "WriteProcessMemory"),
            ev(3, "CreateRemoteThread"),
        ];
        let m = rs.eval(&good);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].seqs, vec![1, 2, 3]); // 天然证据链

        let wrong_order = vec![
            ev(1, "CreateRemoteThread"),
            ev(2, "WriteProcessMemory"),
            ev(3, "VirtualAllocEx"),
        ];
        assert!(rs.eval(&wrong_order).is_empty());

        let missing = vec![ev(1, "VirtualAllocEx"), ev(2, "CreateRemoteThread")];
        assert!(rs.eval(&missing).is_empty());
    }

    #[test]
    fn unrelated_events_do_not_trigger_any_rule() {
        let rs = rules::RuleSet::compile(rules::builtin_rules()).unwrap();
        let benign = vec![
            ev(1, "CreateFileW"),
            ev(2, "ReadFile"),
            ev(3, "CloseHandle"),
        ];
        assert!(rs.eval(&benign).is_empty());
    }

    #[test]
    fn norm_tags_let_linux_syscalls_match_windows_rules() {
        let rs = rules::RuleSet::compile(rules::builtin_rules()).unwrap();
        let mut linux = vec![
            Event::new(1, EventKind::Syscall, "mmap"),
            Event::new(2, EventKind::Syscall, "process_vm_writev"),
            Event::new(3, EventKind::Syscall, "clone"),
        ];
        linux[0].tags.push("norm:VirtualAllocEx".into());
        linux[1].tags.push("norm:WriteProcessMemory".into());
        linux[2].tags.push("norm:CreateRemoteThread".into());

        let m = rs.eval(&linux);
        assert_eq!(m.len(), 1, "Linux syscall 链必须命中跨平台注入规则");
        assert_eq!(m[0].name, "process_injection_chain");
        assert_eq!(m[0].seqs, vec![1, 2, 3], "证据链仍指向真实 syscall 序号");
        assert_eq!(linux[0].name, "mmap", "原始事件名不得被归一化改写");

        // 同名但没有能力标签的轨迹不该被误命中（防止只看 seq 不看语义）。
        let raw = vec![
            Event::new(1, EventKind::Syscall, "mmap"),
            Event::new(2, EventKind::Syscall, "process_vm_writev"),
            Event::new(3, EventKind::Syscall, "clone"),
        ];
        assert!(rs.eval(&raw).is_empty());
    }

    // ---- score ----
    #[test]
    fn group_cap_prevents_score_saturation() {
        let base = rules::builtin_rules().remove(0);
        let names = ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7"];
        let cloned: Vec<rules::Rule> = names
            .iter()
            .map(|n| {
                let mut r = base.clone();
                r.name = (*n).to_string(); // 8 条同 objective 的相似规则
                r
            })
            .collect();
        let rs = rules::RuleSet::compile(cloned).unwrap();
        let events = vec![
            ev(1, "VirtualAllocEx"),
            ev(2, "WriteProcessMemory"),
            ev(3, "CreateRemoteThread"),
        ];
        let matches = rs.eval(&events);
        assert_eq!(matches.len(), 8, "8 条相似规则都应命中");

        let total = score::score(&matches, 100).score;
        let single = score::score(&matches[0..1], 100).score;
        assert!(
            total <= score::GROUP_CAP as u16,
            "同 objective 必须封顶，实得 {total} > {}",
            score::GROUP_CAP
        );
        assert!(
            total >= single && total - single < 200,
            "封顶后重复规则的增量必须很小，single={single} total={total}"
        );
    }

    #[test]
    fn low_api_coverage_reduces_confidence() {
        let rs = rules::RuleSet::compile(rules::builtin_rules()).unwrap();
        let events = vec![
            ev(1, "VirtualAllocEx"),
            ev(2, "WriteProcessMemory"),
            ev(3, "CreateRemoteThread"),
        ];
        let m = rs.eval(&events);
        let high = score::score(&m, 100);
        let low = score::score(&m, 20);
        assert!(low.confidence < high.confidence);
        assert_eq!(low.score, high.score, "分数相同但置信度必须不同");
    }

    #[test]
    fn verdict_carries_labels_and_evidence_not_just_a_number() {
        let rs = rules::RuleSet::compile(rules::builtin_rules()).unwrap();
        let events = vec![
            ev(1, "VirtualAllocEx"),
            ev(2, "WriteProcessMemory"),
            ev(3, "CreateRemoteThread"),
        ];
        let v = score::score(&rs.eval(&events), 100);
        assert!(v.is_actionable());
        assert!(!v.attack.is_empty() && !v.mbc.is_empty());
        assert_eq!(v.evidence.len(), 3);
    }

    // ---- behavior ----
    #[test]
    fn capability_mapping_is_symmetric_and_complete() {
        let cases = [
            ("alloc_exec", "VirtualAlloc", "mmap"),
            ("remote_write", "WriteProcessMemory", "process_vm_writev"),
            ("remote_thread", "CreateRemoteThread", "clone"),
            ("persist", "RegSetValueEx", "crontab"),
            ("network", "WSAConnect", "connect"),
        ];
        for (cap, win_part, lin_part) in cases {
            let (win, lin) = behavior::canonical(cap).expect("能力映射缺失");
            assert!(win.contains(win_part), "{cap} 缺 Windows 侧 {win_part}");
            assert!(lin.contains(lin_part), "{cap} 缺 Linux 侧 {lin_part}");
        }
        assert!(behavior::canonical("unknown_xyz").is_none());
    }

    #[test]
    fn unknown_events_are_micro_behaviors_only() {
        let tags = vec!["alloc_exec".to_string(), "socket".to_string()];
        let m = behavior::attck_navigator_layer(&tags);
        assert_eq!(m.get("covered"), Some(&1));
        assert_eq!(m.get("micro_behavior"), Some(&1));
    }

    // ---- 0.8.0 / WP2.2：新规则与跨平台归一 ----

    fn tagged(seq: u64, name: &str, kind: EventKind, tags: &[&str]) -> Event {
        let mut e = Event::new(seq, kind, name);
        e.tags = tags.iter().map(|s| (*s).to_string()).collect();
        e
    }

    #[test]
    fn all_builtin_rules_satisfy_red_lines() {
        let rules = rules::builtin_rules();
        assert_eq!(rules.len(), 6);
        for r in &rules {
            assert!(r.required.len() >= 2, "{} 违反单事件红线", r.name);
            assert!(
                !r.attack.is_empty() && !r.mbc.is_empty(),
                "{} 缺 ATT&CK / MBC 映射",
                r.name
            );
        }
        assert_eq!(rules::RuleSet::compile(rules).unwrap().len(), 6);
    }

    #[test]
    fn new_rules_do_not_fire_on_legacy_golden_chains() {
        let rs = rules::RuleSet::compile(rules::builtin_rules()).unwrap();
        let win = vec![
            tagged(
                1,
                "VirtualAllocEx",
                EventKind::Api,
                &["cap:alloc_exec", "norm:VirtualAllocEx"],
            ),
            tagged(
                2,
                "WriteProcessMemory",
                EventKind::Api,
                &["cap:remote_write", "norm:WriteProcessMemory"],
            ),
            tagged(
                3,
                "CreateRemoteThread",
                EventKind::Api,
                &["cap:remote_thread", "norm:CreateRemoteThread"],
            ),
        ];
        let m = rs.eval(&win);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].name, "process_injection_chain");

        let lin = vec![
            tagged(
                1,
                "mmap",
                EventKind::Syscall,
                &["cap:alloc_exec", "norm:VirtualAllocEx"],
            ),
            tagged(
                2,
                "process_vm_writev",
                EventKind::Syscall,
                &["cap:remote_write", "norm:WriteProcessMemory"],
            ),
            tagged(
                3,
                "clone",
                EventKind::Syscall,
                &["cap:remote_thread", "norm:CreateRemoteThread"],
            ),
        ];
        let m = rs.eval(&lin);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].name, "process_injection_chain");

        let pers = vec![
            tagged(
                1,
                "RegOpenKeyExW",
                EventKind::Registry,
                &["cap:persist_open", "norm:RegOpenKey"],
            ),
            tagged(
                2,
                "RegSetValueExW",
                EventKind::Registry,
                &["cap:persist", "norm:RegSetValueEx"],
            ),
        ];
        let m = rs.eval(&pers);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].name, "persistence_run_key");
    }

    #[test]
    fn credential_dump_rule_requires_full_chain() {
        let rs = rules::RuleSet::compile(rules::builtin_rules()).unwrap();
        let full = vec![
            tagged(
                1,
                "OpenProcess",
                EventKind::Api,
                &["cap:credential", "norm:OpenProcess"],
            ),
            tagged(
                2,
                "ReadProcessMemory",
                EventKind::Api,
                &["cap:credential", "norm:OpenProcess"],
            ),
            tagged(3, "WriteFile", EventKind::File, &["cap:file"]),
        ];
        assert!(rs
            .eval(&full)
            .iter()
            .any(|x| x.name == "credential_dump_chain"));
        let partial = vec![full[0].clone(), full[1].clone()];
        assert!(rs
            .eval(&partial)
            .iter()
            .all(|x| x.name != "credential_dump_chain"));
    }

    #[test]
    fn download_and_execute_rule_matches_cross_os_norm() {
        let rs = rules::RuleSet::compile(rules::builtin_rules()).unwrap();
        let win = vec![
            tagged(
                1,
                "URLDownloadToFileW",
                EventKind::Api,
                &["cap:download_exec", "norm:URLDownloadToFileW"],
            ),
            tagged(
                2,
                "CreateProcessW",
                EventKind::Process,
                &["cap:exec", "norm:CreateProcessW"],
            ),
        ];
        assert!(rs
            .eval(&win)
            .iter()
            .any(|x| x.name == "download_and_execute_chain"));

        let lin = vec![
            tagged(
                1,
                "recvfrom",
                EventKind::Syscall,
                &["cap:download_exec", "norm:URLDownloadToFileW"],
            ),
            tagged(
                2,
                "execveat",
                EventKind::Syscall,
                &["cap:exec", "norm:CreateProcessW"],
            ),
        ];
        let m = rs.eval(&lin);
        let hit = m
            .iter()
            .find(|x| x.name == "download_and_execute_chain")
            .expect("Linux 侧应经 norm 命中下载执行规则");
        assert_eq!(hit.seqs, vec![1, 2], "证据链仍指向真实 syscall seq");
        assert_eq!(lin[0].name, "recvfrom", "原始 syscall 名不得被改写");
    }

    #[test]
    fn process_hollowing_rule_is_order_sensitive() {
        let rs = rules::RuleSet::compile(rules::builtin_rules()).unwrap();
        let good = vec![
            tagged(
                1,
                "NtUnmapViewOfSection",
                EventKind::Api,
                &["cap:hollowing", "norm:NtUnmapViewOfSection"],
            ),
            tagged(
                2,
                "WriteProcessMemory",
                EventKind::Api,
                &["cap:remote_write", "norm:WriteProcessMemory"],
            ),
            tagged(
                3,
                "CreateRemoteThread",
                EventKind::Api,
                &["cap:remote_thread", "norm:CreateRemoteThread"],
            ),
        ];
        assert!(rs
            .eval(&good)
            .iter()
            .any(|x| x.name == "process_hollowing_chain"));
        let bad = vec![good[2].clone(), good[1].clone(), good[0].clone()];
        assert!(rs
            .eval(&bad)
            .iter()
            .all(|x| x.name != "process_hollowing_chain"));
    }

    #[test]
    fn behavior_canonical_covers_new_capabilities() {
        for c in ["credential", "download_exec", "exec", "hollowing"] {
            let (w, l) = behavior::canonical(c).expect("新能力缺跨平台映射");
            assert!(!w.is_empty() && !l.is_empty(), "{c} 映射为空");
        }
    }
}
