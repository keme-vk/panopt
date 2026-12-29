//! 外部 CPU 后端轨迹协议 PFBT v1（0.15.0 / H2-WP2.1）。
//!
//! 目标：让 Unicorn / icicle-emu / WHP 这类**独立进程**里的真后端把执行结果交给
//! PANOPT 差分框架，而不把 emulator 塞进 Cargo workspace（零外部 crate 依赖、
//! C ABI 与 `PanoptResult` 布局零变化）。
//!
//! # 行协议
//!
//! ```text
//! PFBT1
//! BACKEND unicorn-x86_64
//! CASE nop_halt
//! STATE 1 ok regs=<16×16hex,逗号分隔> xmm=<16×32hex,逗号分隔> \
//!       rip=<hex> flags=<hex> halted=<0|1> rdtsc=<hex> cpuid=<4×8hex> \
//!       pages=<base:prot:tag:hash:w:e:wr,...> heap=<hex> mapped=<hex> wx= smc=
//! END halt
//! ```
//!
//! - `xmm` 是 0.32.0 新增字段（16 个 128 位 SSE2 寄存器）；缺省视为全 0，
//!   从而保持对旧 PFBT v1 轨迹的向后兼容；
//! - `prot` 是位和：read=4 / write=2 / exec=1；
//! - `wx` / `smc` 是本解释器专有的研究信号，外部后端统一留空；
//! - `fault:` 后文本中的空格用 `_` 转义；
//! - 只解析白名单字段，未知行/字段一律 fail-closed 报错，不静默跳过。
//!
//! 语义档 [`crate::differential::ComparisonProfile::Semantic`] 忽略真 CPU 必然不同、
//! 但与客户机语义无关的字段；严格档仍逐字段比较，保证同实现回归不退化。

use crate::backend::Interpreted;
use crate::differential::{
    cases, compare_traces_with, run_case, BackendState, BackendTrace, ComparisonProfile, Diff,
    DiffKind, DiffReport, DiffSuite, EndReason, MemoryState, PageState, ProgramCase, StepRecord,
};
use crate::x86::Step;
use panopt_core::memprot::Prot;
use std::fmt::Write as _;

pub const SCHEMA: &str = "PFBT1";

fn leak(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

fn parse_hex(s: &str) -> Result<u64, String> {
    let t = s.strip_prefix("0x").unwrap_or(s);
    u64::from_str_radix(t, 16).map_err(|_| format!("非法 hex: {s}"))
}

fn parse_hex_list(s: &str, want: usize) -> Result<Vec<u64>, String> {
    let items: Vec<&str> = if s.is_empty() {
        Vec::new()
    } else {
        s.split(',').collect()
    };
    if items.len() != want {
        return Err(format!("字段需要 {want} 项，实际 {} 项", items.len()));
    }
    items.iter().map(|v| parse_hex(v)).collect()
}

/// 0.32.0：解析 16 个 128 位 XMM 值（32 位十六进制，可带 0x 前缀）。
fn parse_xmm_list(s: &str) -> Result<[u128; 16], String> {
    let mut out = [0u128; 16];
    if s.is_empty() {
        return Ok(out); // 向后兼容：旧后端不提供 XMM 时视为全 0。
    }
    let items: Vec<&str> = s.split(',').collect();
    if items.len() != 16 {
        return Err(format!("xmm 字段需要 16 项，实际 {} 项", items.len()));
    }
    for (i, v) in items.iter().enumerate() {
        let t = v.strip_prefix("0x").unwrap_or(v);
        out[i] = u128::from_str_radix(t, 16).map_err(|_| format!("非法 xmm 值: {v}"))?;
    }
    Ok(out)
}

/// 0.78.0：解析 32 个 128 位 ZMM 高半 lane（ZMM[511:128]）。
fn parse_zmm_list(s: &str) -> Result<[[u128; 2]; 16], String> {
    let mut out = [[0u128; 2]; 16];
    if s.is_empty() {
        return Ok(out);
    }
    let items: Vec<&str> = s.split(',').collect();
    if items.len() != 32 {
        return Err(format!("zmm 字段需要 32 项，实际 {} 项", items.len()));
    }
    for (i, v) in items.iter().enumerate() {
        let t = v.strip_prefix("0x").unwrap_or(v);
        out[i / 2][i % 2] = u128::from_str_radix(t, 16).map_err(|_| format!("非法 zmm 值: {v}"))?;
    }
    Ok(out)
}

/// 可选字段：缺失时返回 None（用于向后兼容新增字段）。
fn opt_field<'a>(kv: &'a [&'a str], key: &str) -> Option<&'a str> {
    let needle = format!("{key}=");
    kv.iter().find_map(|t| t.strip_prefix(&needle))
}

fn field<'a>(kv: &'a [&'a str], key: &str) -> Result<&'a str, String> {
    let needle = format!("{key}=");
    kv.iter()
        .find_map(|t| t.strip_prefix(&needle))
        .ok_or_else(|| format!("缺少字段 {key}"))
}

fn prot_from_digit(d: u8) -> Prot {
    Prot {
        read: d & 4 != 0,
        write: d & 2 != 0,
        exec: d & 1 != 0,
    }
}

fn prot_digit(p: Prot) -> u8 {
    (if p.read { 4 } else { 0 }) | (if p.write { 2 } else { 0 }) | (if p.exec { 1 } else { 0 })
}

fn parse_pages(s: &str) -> Result<Vec<PageState>, String> {
    let mut out = Vec::new();
    if s.is_empty() {
        return Ok(out);
    }
    for item in s.split(',') {
        let f: Vec<&str> = item.split(':').collect();
        if f.len() != 7 {
            return Err(format!("页记录必须 7 段: {item}"));
        }
        let prot = f[1]
            .parse::<u8>()
            .map_err(|_| format!("prot 非法: {}", f[1]))?;
        if prot > 7 {
            return Err(format!("prot 越界: {prot}"));
        }
        out.push(PageState {
            base: parse_hex(f[0])?,
            prot: prot_from_digit(prot),
            tag: f[2].to_string(),
            written: f[4] == "1",
            executed: f[5] == "1",
            wx_reported: f[6] == "1",
            data_hash: parse_hex(f[3])?,
        });
    }
    Ok(out)
}

fn fmt_pages(pages: &[PageState]) -> String {
    pages
        .iter()
        .map(|p| {
            format!(
                "{:#x}:{}:{}:{:016x}:{}:{}:{}",
                p.base,
                prot_digit(p.prot),
                p.tag,
                p.data_hash,
                u8::from(p.written),
                u8::from(p.executed),
                u8::from(p.wx_reported)
            )
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn parse_end(s: &str) -> Result<EndReason, String> {
    if let Some(rest) = s.strip_prefix("api_call:") {
        return Ok(EndReason::ApiCall {
            api_id: rest.parse().map_err(|_| "api_call id 非法".to_string())?,
        });
    }
    if let Some(rest) = s.strip_prefix("syscall:") {
        return Ok(EndReason::Syscall {
            number: rest.parse().map_err(|_| "syscall nr 非法".to_string())?,
        });
    }
    if let Some(rest) = s.strip_prefix("fault:") {
        return Ok(EndReason::Fault(rest.replace('_', " ")));
    }
    match s {
        "halt" => Ok(EndReason::Halt),
        "step_limit" => Ok(EndReason::StepLimit),
        "budget_exhausted" => Ok(EndReason::BudgetExhausted),
        _ => Err(format!("未知 END: {s}")),
    }
}

fn fmt_end(e: &EndReason) -> String {
    match e {
        EndReason::Halt => "halt".into(),
        EndReason::ApiCall { api_id } => format!("api_call:{api_id}"),
        EndReason::Syscall { number } => format!("syscall:{number}"),
        EndReason::Fault(s) => format!("fault:{}", s.replace(' ', "_")),
        EndReason::StepLimit => "step_limit".into(),
        EndReason::BudgetExhausted => "budget_exhausted".into(),
    }
}

fn parse_step(s: &str, rip: u64) -> Result<Step, String> {
    if let Some(rest) = s.strip_prefix("api:") {
        return Ok(Step::ApiCall {
            api_id: rest.parse().map_err(|_| "api id 非法".to_string())?,
            ret_addr: rip,
        });
    }
    if let Some(rest) = s.strip_prefix("syscall:") {
        return Ok(Step::Syscall {
            number: rest.parse().map_err(|_| "syscall nr 非法".to_string())?,
        });
    }
    if let Some(rest) = s.strip_prefix("fault:") {
        return Ok(Step::Fault(rest.replace('_', " ")));
    }
    match s {
        "ok" => Ok(Step::Ok),
        "halt" => Ok(Step::Halt),
        _ => Err(format!("未知 step: {s}")),
    }
}

fn fmt_step(s: &Step) -> String {
    match s {
        Step::Ok => "ok".into(),
        Step::Halt => "halt".into(),
        Step::ApiCall { api_id, .. } => format!("api:{api_id}"),
        Step::Syscall { number } => format!("syscall:{number}"),
        Step::Fault(t) => format!("fault:{}", t.replace(' ', "_")),
    }
}

fn parse_state_fields(kv: &[&str]) -> Result<BackendState, String> {
    let regs_v = parse_hex_list(field(kv, "regs")?, 16)?;
    let mut regs = [0u64; 16];
    regs.copy_from_slice(&regs_v);
    let rip = parse_hex(field(kv, "rip")?)?;
    let cpuid_v = parse_hex_list(field(kv, "cpuid")?, 4)?;
    let halted = match field(kv, "halted")? {
        "0" => false,
        "1" => true,
        v => return Err(format!("halted 非法: {v}")),
    };
    // wx / smc 是解释器专有信号：必须存在，但内容由外部后端留空。
    for key in ["wx", "smc"] {
        if !field(kv, key)?.is_empty() {
            return Err(format!("外部后端不得提供 {key} 信号"));
        }
    }
    // xmm 是 0.32.0 新增字段：缺失时全 0，保持对旧 PFBT v1 轨迹的向后兼容。
    let xmm = match opt_field(kv, "xmm") {
        Some(v) => parse_xmm_list(v)?,
        None => [0u128; 16],
    };
    // 0.61.0：ymm_hi 是 AVX YMM 高 128 位；旧后端/PFBT 缺省视为全 0（向后兼容）。
    let ymm_hi = match opt_field(kv, "ymm") {
        Some(v) => parse_xmm_list(v)?,
        None => [0u128; 16],
    };
    // 0.61.0：vex_vvvv 是解释器影子字段，真 CPU 无对应架构状态；外部 PFBT 缺省为 0。
    let vex_vvvv = match opt_field(kv, "vvvv") {
        Some(v) => parse_hex(v)? as u8,
        None => 0,
    };
    // 0.74.0：k0..k7 为 AVX-512 架构可见状态；旧 PFBT v1 轨迹缺省视为全 0。
    let k_list = match opt_field(kv, "k") {
        Some(v) => parse_hex_list(v, 8)?,
        None => vec![0; 8],
    };
    let mut kregs = [0u64; 8];
    kregs.copy_from_slice(&k_list);
    // 0.78.0：zmm_hi256 为 ZMM[511:128] 的高 256 位（32 个 128 位 lane）；
    // 旧后端/PFBT 缺省视为全 0（向后兼容）。
    let zmm_hi256 = match opt_field(kv, "zmm") {
        Some(v) => parse_zmm_list(v)?,
        None => [[0u128; 2]; 16],
    };
    // 0.80.0：EVEX 扩展寄存器 xmm/ymm/zmm16..31，旧 PFBT v1 缺省视为全 0。
    let xmm_ext = match opt_field(kv, "xmm16") {
        Some(v) => parse_xmm_list(v)?,
        None => [0u128; 16],
    };
    let ymm_ext = match opt_field(kv, "ymm16") {
        Some(v) => parse_xmm_list(v)?,
        None => [0u128; 16],
    };
    let zmm_ext = match opt_field(kv, "zmm16") {
        Some(v) => parse_zmm_list(v)?,
        None => [[0u128; 2]; 16],
    };
    Ok(BackendState {
        regs,
        xmm,
        ymm_hi,
        vex_vvvv,
        kregs,
        zmm_hi256,
        xmm_ext,
        ymm_ext,
        zmm_ext,
        rip,
        flags: parse_hex(field(kv, "flags")?)?,
        halted,
        rdtsc: parse_hex(field(kv, "rdtsc")?)?,
        cpuid: [
            cpuid_v[0] as u32,
            cpuid_v[1] as u32,
            cpuid_v[2] as u32,
            cpuid_v[3] as u32,
        ],
        mem: MemoryState {
            pages: parse_pages(field(kv, "pages")?)?,
            heap_used: parse_hex(field(kv, "heap")?)?,
            mapped_bytes: parse_hex(field(kv, "mapped")?)?,
            wx: Vec::new(),
            smc: Vec::new(),
        },
    })
}

fn parse_state(rest: &str) -> Result<(u64, Step, BackendState), String> {
    let mut tok = rest.split_whitespace();
    let index = tok
        .next()
        .ok_or("STATE 缺序号")?
        .parse::<u64>()
        .map_err(|_| "STATE 序号非法".to_string())?;
    let step_kind = tok.next().ok_or("STATE 缺 step 类型")?;
    let kv: Vec<&str> = tok.collect();
    let state = parse_state_fields(&kv)?;
    Ok((index, parse_step(step_kind, state.rip)?, state))
}

fn parse_init(rest: &str) -> Result<BackendState, String> {
    let kv: Vec<&str> = rest.split_whitespace().collect();
    parse_state_fields(&kv)
}

/// 解析外部后端输出的 PFBT v1 文本。多个 `CASE` 块可以一次导入。
pub fn parse_foreign_trace(text: &str) -> Result<Vec<BackendTrace>, String> {
    let mut lines = text.lines();
    let first = lines.next().ok_or("PFBT 轨迹为空")?.trim();
    if first != SCHEMA {
        return Err(format!("PFBT 版本不匹配: {first}（期望 {SCHEMA}）"));
    }
    let mut out = Vec::new();
    let mut backend = "foreign-backend";
    let mut current: Option<BackendTrace> = None;
    let mut init: Option<BackendState> = None;
    let mut prev: Option<BackendState> = None;
    for (i, raw) in lines.enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let (key, rest) = line.split_once(' ').unwrap_or((line, ""));
        match key {
            "CASE" => {
                if let Some(t) = current.take() {
                    out.push(t);
                }
                if rest.is_empty() {
                    return Err(format!("第 {} 行 CASE 缺名称", i + 2));
                }
                current = Some(BackendTrace {
                    backend: leak(backend.to_string()),
                    case: leak(rest.to_string()),
                    records: Vec::new(),
                    end: EndReason::StepLimit,
                });
                init = None;
                prev = None;
            }
            "BACKEND" => {
                if rest.is_empty() {
                    return Err(format!("第 {} 行 BACKEND 缺名称", i + 2));
                }
                backend = leak(rest.to_string());
            }
            "END" => {
                let t = current.as_mut().ok_or("END 出现在 CASE 之前")?;
                t.end = parse_end(rest)?;
            }
            "INIT" => {
                init = Some(parse_init(rest)?);
                prev = init.clone();
            }
            "STATE" => {
                let (index, step, after) = parse_state(rest)?;
                let before = prev
                    .clone()
                    .or_else(|| init.clone())
                    .ok_or("STATE 前缺 INIT：无法确定指令前状态")?;
                prev = Some(after.clone());
                let t = current.as_mut().ok_or("STATE 出现在 CASE 之前")?;
                t.records.push(StepRecord {
                    index,
                    before,
                    step,
                    after,
                });
            }
            _ => return Err(format!("第 {} 行未知记录: {key}", i + 2)),
        }
    }
    if let Some(t) = current.take() {
        out.push(t);
    }
    if out.is_empty() {
        return Err("PFBT 未包含任何 CASE".into());
    }
    Ok(out)
}

fn fmt_state(a: &BackendState) -> String {
    let regs = a
        .regs
        .iter()
        .map(|v| format!("{v:016x}"))
        .collect::<Vec<_>>()
        .join(",");
    let cpuid = a
        .cpuid
        .iter()
        .map(|v| format!("{v:08x}"))
        .collect::<Vec<_>>()
        .join(",");
    let xmm = a
        .xmm
        .iter()
        .map(|v| format!("{v:032x}"))
        .collect::<Vec<_>>()
        .join(",");
    let ymm = a
        .ymm_hi
        .iter()
        .map(|v| format!("{v:032x}"))
        .collect::<Vec<_>>()
        .join(",");
    let kregs = a
        .kregs
        .iter()
        .map(|v| format!("{v:016x}"))
        .collect::<Vec<_>>()
        .join(",");
    let zmm = a
        .zmm_hi256
        .iter()
        .flat_map(|h| h.iter())
        .map(|v| format!("{v:032x}"))
        .collect::<Vec<_>>()
        .join(",");
    // 0.80.0：扩展寄存器全 0 时省略可选字段，保持既有 PFBT v1 轨迹字节级兼容。
    let has_ext = a.xmm_ext.iter().any(|&v| v != 0)
        || a.ymm_ext.iter().any(|&v| v != 0)
        || a.zmm_ext.iter().any(|&h| h[0] != 0 || h[1] != 0);
    let ext = if has_ext {
        let xmm16 = a
            .xmm_ext
            .iter()
            .map(|v| format!("{v:032x}"))
            .collect::<Vec<_>>()
            .join(",");
        let ymm16 = a
            .ymm_ext
            .iter()
            .map(|v| format!("{v:032x}"))
            .collect::<Vec<_>>()
            .join(",");
        let zmm16 = a
            .zmm_ext
            .iter()
            .flat_map(|h| h.iter())
            .map(|v| format!("{v:032x}"))
            .collect::<Vec<_>>()
            .join(",");
        format!(" xmm16={xmm16} ymm16={ymm16} zmm16={zmm16}")
    } else {
        String::new()
    };
    format!(
        "regs={} xmm={} ymm={} zmm={} vvvv={:#x} k={} rip={:#x} flags={:#x} halted={} rdtsc={:#x} cpuid={} pages={} heap={:#x} mapped={:#x} wx= smc={}",
        regs,
        xmm,
        ymm,
        zmm,
        a.vex_vvvv,
        kregs,
        a.rip,
        a.flags,
        u8::from(a.halted),
        a.rdtsc,
        cpuid,
        fmt_pages(&a.mem.pages),
        a.mem.heap_used,
        a.mem.mapped_bytes,
        ext
    )
}

/// 把内部轨迹序列化成 PFBT v1，用于自产自销往返测试，也给外部后端一个参考实现。
pub fn to_pfbt(t: &BackendTrace) -> String {
    let mut s = format!("{SCHEMA}\nBACKEND {}\nCASE {}\n", t.backend, t.case);
    if let Some(first) = t.records.first() {
        let _ = writeln!(s, "INIT {}", fmt_state(&first.before));
    }
    for r in &t.records {
        let _ = writeln!(
            s,
            "STATE {} {} {}",
            r.index,
            fmt_step(&r.step),
            fmt_state(&r.after)
        );
    }
    let _ = writeln!(s, "END {}", fmt_end(&t.end));
    s
}

/// 把外部轨迹与内置解释器对照。未知 case 不静默跳过，而是产出明确差异。
pub fn compare_foreign(
    foreign: &[BackendTrace],
    profile: ComparisonProfile,
    max_steps: u64,
) -> DiffSuite {
    let known: &[ProgramCase] = cases();
    let mut reports = Vec::new();
    for t in foreign {
        if let Some(c) = known.iter().find(|c| c.name == t.case) {
            let mut b = Interpreted::default();
            let local = run_case(&mut b, c, max_steps);
            reports.push(compare_traces_with(&local, t, profile));
        } else {
            reports.push(DiffReport {
                case: t.case,
                left: "interpreted-x86_64",
                right: t.backend,
                steps: t.records.len(),
                diffs: vec![Diff {
                    step: 0,
                    kind: DiffKind::Step,
                    field: "unknown_case".into(),
                    left: "registered".into(),
                    right: "foreign".into(),
                }],
            });
        }
    }
    DiffSuite {
        backend_left: "interpreted-x86_64",
        backend_right: "foreign-pfbt-v1",
        max_steps,
        reports,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::differential::run_pair;

    #[test]
    fn f1_pfbt_roundtrip_is_exact() {
        let mut b = Interpreted::default();
        let c = cases()
            .iter()
            .find(|c| c.name == "memory_write_read")
            .unwrap();
        let trace = run_case(&mut b, c, 256);
        let text = to_pfbt(&trace);
        let parsed = parse_foreign_trace(&text).expect("PFBT 往返必须可解析");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].case, trace.case);
        assert_eq!(parsed[0].records.len(), trace.records.len());
        assert!(compare_traces_with(&trace, &parsed[0], ComparisonProfile::Strict).equal());
    }

    #[test]
    fn f2_tampered_rip_is_detected_in_semantic_profile() {
        let mut b = Interpreted::default();
        let c = cases().iter().find(|c| c.name == "mov_add_halt").unwrap();
        let trace = run_case(&mut b, c, 256);
        let text = to_pfbt(&trace).replace("rip=0x100009", "rip=0xdeadbeef");
        let parsed = parse_foreign_trace(&text).expect("篡改后仍应是合法 PFBT");
        let suite = compare_foreign(&parsed, ComparisonProfile::Semantic, 256);
        assert!(!suite.all_equal());
        assert!(suite.reports[0]
            .diffs
            .iter()
            .any(|d| d.kind == DiffKind::Rip));
    }

    #[test]
    fn f3_unknown_case_is_not_silently_skipped() {
        let text = format!("{SCHEMA}\nBACKEND fake\nCASE not_registered\nEND halt\n");
        let parsed = parse_foreign_trace(&text).unwrap();
        let suite = compare_foreign(&parsed, ComparisonProfile::Strict, 256);
        assert_eq!(suite.reports.len(), 1);
        assert!(!suite.all_equal());
        assert_eq!(suite.reports[0].diffs[0].field, "unknown_case");
    }

    #[test]
    fn f4_bad_schema_and_fields_fail_closed() {
        assert!(parse_foreign_trace("PFBT0\nCASE x\nEND halt\n").is_err());
        assert!(
            parse_foreign_trace(&format!("{SCHEMA}\nCASE x\nEND halt\nSTATE 1 ok regs=00\n"))
                .is_err()
        );
        assert!(parse_foreign_trace(&format!("{SCHEMA}\nWAT x\n")).is_err());
    }

    #[test]
    fn f5_foreign_noise_passes_semantic_and_fails_strict() {
        let mut b = Interpreted::default();
        let c = cases().iter().find(|c| c.name == "nop_halt").unwrap();
        let local = run_case(&mut b, c, 256);
        let mut fake = local.clone();
        for r in fake.records.iter_mut() {
            r.after.rdtsc = 0x1234;
            r.after.flags = 0xdead;
        }
        assert!(!compare_traces_with(&local, &fake, ComparisonProfile::Strict).equal());
        assert!(compare_traces_with(&local, &fake, ComparisonProfile::Semantic).equal());
    }

    #[test]
    fn f6_run_pair_strict_still_green() {
        let suite = run_pair(
            &mut Interpreted::default(),
            &mut Interpreted::default(),
            256,
        );
        assert!(suite.all_equal());
    }

    // 0.28.0：新接入的 opcode case 全部可走 PFBT 往返；注入宿主噪声后
    // 语义档相等、严格档差异可全部归档为 KnownNoise。
    // 这条不依赖外部 Unicorn，CI 无真后端时也能守住「新 case 进了见证链路」。
    #[test]
    fn f7_new_opcode_cases_survive_pfbt_roundtrip_with_host_noise() {
        let names = [
            "leave_restores_rsp_rbp",
            "loop_thrice",
            "setcc_zf_materialize",
            "cmovcc_move",
            "xchg_reg",
            "movsxd_sign_extend",
            "bswap_rax",
            "imul_imm8",
            "mul_ebx",
            "div_ebx",
            "idiv_ebx_negative",
            "bsf_eax",
            "bsr_eax",
            "bts_mutates_eax",
            "test_al_imm8_setcc",
            "rep_movsb_single",
            "repe_cmpsb_single",
            // 0.30.0：AF/PUSHF 用 LAHF 物化后接入 PFBT 往返。
            "af_carry_lahf",
            "af_borrow_lahf",
            "sahf_clears_aux",
            "pushf_popf_lahf",
            // 0.31.0：ENTER 栈帧 case 接入 PFBT 往返。
            "enter_level0_frame",
            "enter_level1_frame",
            "enter_level2_frame",
            "enter_leave_roundtrip",
            // 0.32.0：SSE2 子集 case 接入 PFBT 往返（XMM 逐位往返）。
            "sse2_movdqa_load",
            "sse2_pxor_lanes",
            "sse2_paddd_lanes",
            "sse2_movd_from_xmm",
            // 0.33.0：SSE2 整数逻辑、减法与相等比较 case 接入 PFBT 往返。
            "sse2_logic_lanes",
            "sse2_psubd_lanes",
            "sse2_psubw_lanes",
            "sse2_pcmpeqd_lanes",
            // 0.34.0：SSE2 64 位加减与 16/32/64 位移位 case 接入 PFBT 往返。
            "sse2_paddq_lanes",
            "sse2_psubq_lanes",
            "sse2_word_shifts",
            "sse2_dword_shifts",
            "sse2_qword_shifts",
        ];
        let mut b = Interpreted::default();
        let mut text = String::new();
        for name in names {
            let c = cases().iter().find(|c| c.name == name).unwrap();
            let trace = run_case(&mut b, c, 256);
            let piece = to_pfbt(&trace);
            // 多 CASE 共用一个 PFBT1 头：首块保留 SCHEMA 头，其后各块去掉自己的头。
            if text.is_empty() {
                text.push_str(&piece);
            } else {
                text.push_str(piece.strip_prefix(&format!("{SCHEMA}\n")).unwrap());
            }
        }
        let parsed = parse_foreign_trace(&text).expect("新 opcode case 的 PFBT 必须可解析");
        assert_eq!(parsed.len(), 38);
        // 注入真 CPU 必然出现的宿主噪声：RFLAGS 未用位、RDTSC、R8–R15。
        let mut noisy = parsed.clone();
        for t in noisy.iter_mut() {
            for r in t.records.iter_mut() {
                r.after.flags |= 0x8000_0000;
                r.after.rdtsc = 0x1234;
                for reg in r.after.regs.iter_mut().skip(8) {
                    *reg ^= 0xff;
                }
            }
        }
        let semantic = compare_foreign(&noisy, ComparisonProfile::Semantic, 256);
        assert!(semantic.all_equal(), "宿主噪声下语义档应相等");
        let strict = compare_foreign(&noisy, ComparisonProfile::Strict, 256);
        assert!(strict.total_diffs() > 0, "严格档应保留差异供归档");
        use crate::conclusions::{ConclusionReport, Disposition};
        let conclusions = ConclusionReport::from_suite(&strict);
        assert!(conclusions.accepted(), "严格档所有差异都应可归档");
        assert!(conclusions
            .cases
            .iter()
            .flat_map(|c| c.items.iter())
            .all(|i| i.disposition == Disposition::KnownNoise));
    }
}
