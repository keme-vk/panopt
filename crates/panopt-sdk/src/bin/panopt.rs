//! PANOPT CLI：终端恶意代码研究的日常入口。
//!
//! 子命令覆盖「取样本 → 跑轨迹 → 导内存 → 看报告 → 回放 → 压测」全流程。
//! 为兼容 P1 时代的用法，`panopt <file> [quick|research]` 仍然等价于 `scan`。

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::event::{Arch, Event, EventKind, GuestOs};
use panopt_core::verdict::Label;
use panopt_cpu::conclusions::ConclusionReport;
use panopt_cpu::differential::{
    self, ComparisonProfile, DiffSuite, FaultInjector, FaultMode, ProgramCase,
};
use panopt_cpu::foreign;
use panopt_cpu::replay::PfbtWitnessBackend;
use panopt_cpu::x86::RAX;
use panopt_cpu::Interpreted;
use panopt_os::loader::Entrypoint;
use panopt_os::{Emulator, Loaded};
use panopt_sdk::Engine;
use std::time::Instant;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(run(&args));
}

fn run(args: &[String]) -> i32 {
    if args.is_empty() {
        usage();
        return 64;
    }
    let cmd = args[0].as_str();
    let rest = &args[1..];
    match cmd {
        "scan" => cmd_scan(rest),
        "trace" => cmd_trace(rest),
        "dump" => cmd_dump(rest),
        "report" => cmd_report(rest),
        "coverage" => cmd_coverage(rest),
        "cpu-diff" => cmd_cpu_diff(rest),
        "backend-verify" => cmd_backend_verify(rest),
        "fixtures" => cmd_fixtures(rest),
        "corpus" => cmd_corpus(rest),
        "ledger" => cmd_ledger(rest),
        "audit" => cmd_audit(rest),
        "release" => cmd_release(rest),
        "rules" => cmd_rules(rest),
        "bench" => cmd_bench(rest),
        "fuzz" => cmd_fuzz(rest),
        "replay" => cmd_replay(rest),
        "isolate" => cmd_isolate(rest),
        "isolation-probe" => cmd_isolation_probe(),
        "drill-crash" => cmd_drill_crash(rest),
        "version" | "-V" | "--version" => {
            println!("panopt {VERSION} · PANOPT/百眼");
            0
        }
        "help" | "-h" | "--help" => {
            usage();
            0
        }
        // 兼容模式：第一个参数不是子命令 ⇒ 当成文件路径
        _ if !cmd.starts_with('-') => {
            let mut v = vec![cmd.to_string()];
            v.extend_from_slice(rest);
            cmd_scan_compat(&v)
        }
        _ => {
            usage();
            64
        }
    }
}

fn usage() {
    eprintln!(
        "PANOPT/百眼 v{VERSION} — 终端恶意代码研究的隔离模拟执行工具\n\
         \n\
         用法:\n\
         \x20 panopt scan <file> [--budget quick|research]\n\
         \x20 panopt trace <file> [--format cape|jsonl] [--out <file>]\n\
         \x20 panopt dump <file> [--out-dir <dir>]\n\
         \x20 panopt report <file>\n\
         \x20 panopt coverage <file> [--top N] [--budget quick|research]\n\
         \x20                                      # ABI 缺口 Top-N JSON：unknown / observed 分开统计\n\
         \x20 panopt cpu-diff [--inject] [--verbose] [--max-steps N]\n\
         \x20                                      # CPU 后端差分骨架；--inject 故意制造偏差验证门禁\n\
         \x20 panopt cpu-diff --emit-cases          # 导出 129 个 case 定义给外部后端\n\
         \x20 panopt cpu-diff --emit-foreign        # 导出内置解释器的 PFBT v1 参考轨迹\n\
         \x20 panopt cpu-diff --foreign <file> [--strict]  # 导入外部后端轨迹并对照（默认语义档）\n\
         \x20 panopt cpu-diff --foreign <file> --classify  # 严格档差异归档为人工结论（有 NeedsReview 退出 1）\n\
         \x20 panopt backend-verify --trace <PFBT1.json|txt> --case <name> [--strict]\n\
         \x20                                      # PFBT 外部轨迹见证主执行路径（语义档默认）；失败退出 3\n\
         \x20 panopt replay <cape.json|trace.jsonl> [--coverage N]\n\
         \x20 panopt fixtures [--list] [--out-dir <dir>]\n\
         \x20 panopt corpus --generate N [--seed S] [--manifest <file>] [--out-dir <dir>]\n\
         \x20                                      # 合成语料确定性重建 + 哈希清单；CI 只存清单不存字节\n\
         \x20 panopt corpus --verify --manifest <file> [--dir <dir>]\n\
         \x20                                      # 按清单校验重建字节（篡改/缺失/多余都会失败）\n\
         \x20 panopt corpus --stats --count N [--seed S]  # 按来源/形态/OS 分层统计 JSON\n\
         \x20 panopt ledger --manifest <PANOC1.json> [--out <file>]\n\
         \x20                                      # 从合成清单构建准入账本并输出统计 JSON；\n\
         \x20                                      # 合成样本不是 ground truth，不计算检出率/误报率\n\
         \x20 panopt audit --export <file> [--budget quick|research] [--out <file>]\n\
         \x20                                      # 导出 PANOPT-AUDIT1 单次判定审计链（新 Engine，拒绝缓存报告）\n\
         \x20 panopt audit --verify --audit <file> [--out <file>]\n\
         \x20                                      # 包内自洽校验（哈希链 + 判定全字段 + 公共指纹）；无密钥，失败退出 3\n\
         \x20 panopt audit --replay --audit <file> <file>\n\
         \x20                                      # 用原始样本重扫复核；不一致退出 3\n\
         \x20 panopt release --generate [--third-party <file>] [--out <file>]\n\
         \x20                                      # 生成 PANOPT-REL1 发布清单（golden 回放 + 许可复核）\n\
         \x20 panopt release --verify --manifest <file> [--third-party <file>]\n\
         \x20                                      # 复核清单：三平台 golden 回放一致，失败退出 3\n\
         \x20 panopt scan <file> [--force-emulate]                 # 0.25.0：跳过静态 triage 快路径，一定进模拟\n\
         \x20 panopt release --cross-check --manifests <f1,f2,f3> [--out <file>]\n\
         \x20                                      # 三平台清单交叉核对，不一致退出 3\n\
         \x20 panopt rules [--from <PANOPT-RULES1 文件>] [--lint] [--fingerprint] [--coverage] [--replay] [--out <file>]\n\
         \x20                                      # 规则 Detection as Code：默认用内置规则集；\n\
         \x20                                      # --lint 有 error 或 --replay 有漂移都退出 3（fail-closed）\n\
         \x20 panopt bench <file> [--iters N]\n\
         \x20 panopt fuzz [--seed N] [--iters N] [--target all|parse|reader|mem|cpu|engine]\n\
         \x20                                      # 确定性 fuzz 冒烟，种子可复现；debug 下 catch_unwind 有效\n\
         \x20 panopt isolate <file> [--timeout-ms N] [--strict-isolation] [--readonly-root] [--harden-writes]\n\
         \x20                                      # 子进程隔离 + 超时熔断；strict 先验证再放行\n\
         \x20                                      # --readonly-root 须与 strict 同用：独立 mount ns + 只读根\n\
         \x20                                      # --harden-writes 须与 strict 同用：写家族 fd>=3 一律拒绝\n\
         \x20 panopt isolation-probe               # 打印当前进程隔离自检 JSON（验证探针）\n\
         \x20 panopt drill-crash --mode abort|panic  # 崩溃注入演练（仅供隔离测试）\n\
         \x20 panopt <file> [quick|research]        # 等价于 scan（兼容旧用法）\n\
         \x20 panopt version | help\n\
         \n\
         scan 退出码: 0 clean / 1 suspicious / 2 malicious / 3 incomplete；其它错误 64。\n\
         模拟事件一律 attempted；执行不完整绝不报 clean。"
    );
}

// ---------------------------------------------------------------- 参数

fn opt_value(args: &[String], key: &str) -> Option<String> {
    args.iter()
        .position(|a| a == key)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

/// 取第一个位置参数；跳过 `--key value` 形式的值。
fn positional(args: &[String]) -> Option<String> {
    let valued = [
        "--budget",
        "--out",
        "--out-dir",
        "--iters",
        "--format",
        "--coverage",
        "--top",
        "--max-steps",
        "--foreign",
        "--timeout-ms",
        "--generate",
        "--seed",
        "--manifest",
        "--audit",
        "--dir",
        "--count",
    ];
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if valued.contains(&a.as_str()) {
            i += 2;
            continue;
        }
        if a.starts_with("--") {
            i += 1;
            continue;
        }
        return Some(a.clone());
    }
    None
}

fn budget_of(args: &[String]) -> Budget {
    if opt_value(args, "--budget").as_deref() == Some("quick") {
        Budget::quick()
    } else {
        Budget::research_default()
    }
}

fn read_bytes(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("读取失败 {path}: {e}"))
}

fn write_text(path: &str, text: &str) -> Result<(), String> {
    std::fs::write(path, text).map_err(|e| format!("写入失败 {path}: {e}"))
}

fn exit_code(label: Label) -> i32 {
    match label {
        Label::Clean => 0,
        Label::Suspicious => 1,
        Label::Malicious => 2,
        Label::Incomplete => 3,
    }
}

fn fail(msg: impl AsRef<str>) -> i32 {
    eprintln!("panopt: {}", msg.as_ref());
    64
}

// ---------------------------------------------------------------- cpu-diff

/// 内置解释器 self-vs-self（或注入故障）的差分 suite。
/// `inject` 时第 2 步改 RAX：证明差分框架真的会失败，而不是恒真自检。
fn local_suite(inject: bool, max_steps: u64) -> DiffSuite {
    let mut left = Interpreted::default();
    if inject {
        let mut right = FaultInjector::new(
            Interpreted::default(),
            2,
            FaultMode::Reg {
                index: RAX,
                delta: 1,
            },
        );
        differential::run_pair(&mut left, &mut right, max_steps)
    } else {
        let mut right = Interpreted::default();
        differential::run_pair(&mut left, &mut right, max_steps)
    }
}

/// 纯函数，便于单测与 CI 共用同一份 JSON 语义。
fn cpu_diff_json(inject: bool, verbose: bool, max_steps: u64) -> String {
    local_suite(inject, max_steps).to_json(verbose)
}

/// 导入外部后端的 PFBT v1 轨迹，得到差分 suite。
/// 默认语义档；`--strict` 切到逐字段严格档。
fn foreign_suite(text: &str, strict: bool, max_steps: u64) -> Result<DiffSuite, String> {
    let traces = foreign::parse_foreign_trace(text)?;
    let profile = if strict {
        ComparisonProfile::Strict
    } else {
        ComparisonProfile::Semantic
    };
    Ok(foreign::compare_foreign(&traces, profile, max_steps))
}

fn cpu_diff_foreign_json(
    text: &str,
    strict: bool,
    verbose: bool,
    max_steps: u64,
) -> Result<String, String> {
    Ok(foreign_suite(text, strict, max_steps)?.to_json(verbose))
}

/// 0.16.0：把严格档差异归档为人工结论 JSON。
/// 语义档 diffs=0、无差异可归档；归档必须跑严格档，否则门禁会恒真失去意义。
/// 返回 (JSON, accepted)：`accepted=false` 表示存在 NeedsReview 差异。
fn cpu_diff_classify(
    text: Option<&str>,
    inject: bool,
    verbose: bool,
    max_steps: u64,
) -> Result<(String, bool), String> {
    let suite = match text {
        Some(t) => foreign_suite(t, true, max_steps)?,
        None => local_suite(inject, max_steps),
    };
    let report = ConclusionReport::from_suite(&suite);
    let accepted = report.accepted();
    Ok((report.to_json(verbose), accepted))
}

/// 把内置解释器在全部 case 上的轨迹导出为 PFBT v1，给外部后端做参考实现。
fn emit_foreign_pfbt(max_steps: u64) -> String {
    let mut out = String::new();
    for (i, c) in differential::cases().iter().enumerate() {
        let mut b = Interpreted::default();
        let trace = differential::run_case(&mut b, c, max_steps);
        let text = foreign::to_pfbt(&trace);
        if i == 0 {
            out.push_str(&text);
        } else {
            // 多 CASE 共用一个 PFBT1 头：parse_foreign_trace 按 CASE 分块。
            let body = text.strip_prefix("PFBT1\n").unwrap_or(&text);
            out.push_str(body);
        }
    }
    out
}

fn cmd_cpu_diff(args: &[String]) -> i32 {
    let verbose = args.iter().any(|a| a == "--verbose");
    let max_steps = opt_value(args, "--max-steps")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(256)
        .clamp(1, 100_000);
    if args.iter().any(|a| a == "--emit-cases") {
        println!("{}", differential::emit_cases_json());
        return 0;
    }
    if args.iter().any(|a| a == "--emit-foreign") {
        print!("{}", emit_foreign_pfbt(max_steps));
        return 0;
    }
    // 0.16.0：严格档差异归档。--foreign 时归档外部真后端差异；否则归档内置注入自检。
    // 有 NeedsReview 差异时返回 1，便于 CI 断言「差异都有人工结论」。
    if args.iter().any(|a| a == "--classify") {
        let mut text_buf = None;
        if let Some(path) = opt_value(args, "--foreign") {
            let bytes = match read_bytes(&path) {
                Ok(b) => b,
                Err(e) => return fail(e),
            };
            let text = match String::from_utf8(bytes) {
                Ok(t) => t,
                Err(_) => return fail("PFBT 轨迹必须是 UTF-8 文本"),
            };
            text_buf = Some(text);
        }
        let inject = args.iter().any(|a| a == "--inject");
        return match cpu_diff_classify(text_buf.as_deref(), inject, verbose, max_steps) {
            Ok((json, accepted)) => {
                println!("{json}");
                if accepted {
                    0
                } else {
                    1
                }
            }
            Err(e) => fail(format!("差异归档失败: {e}")),
        };
    }
    if let Some(path) = opt_value(args, "--foreign") {
        let bytes = match read_bytes(&path) {
            Ok(b) => b,
            Err(e) => return fail(e),
        };
        let text = match String::from_utf8(bytes) {
            Ok(t) => t,
            Err(_) => return fail("PFBT 轨迹必须是 UTF-8 文本"),
        };
        let strict = args.iter().any(|a| a == "--strict");
        return match cpu_diff_foreign_json(&text, strict, verbose, max_steps) {
            Ok(json) => {
                println!("{json}");
                0
            }
            Err(e) => fail(format!("PFBT 导入失败: {e}")),
        };
    }
    let inject = args.iter().any(|a| a == "--inject");
    println!("{}", cpu_diff_json(inject, verbose, max_steps));
    0
}

// ---------------------------------------------------------------- scan

fn cmd_scan_compat(args: &[String]) -> i32 {
    let Some(path) = args.first().cloned() else {
        usage();
        return 64;
    };
    let budget = if args.get(1).map(String::as_str) == Some("quick") {
        Budget::quick()
    } else {
        Budget::research_default()
    };
    let bytes = match read_bytes(&path) {
        Ok(b) => b,
        Err(e) => return fail(e),
    };
    let report = Engine::new().scan(&bytes, budget);
    println!("{}", report.to_json());
    exit_code(report.verdict.label)
}

fn cmd_scan(args: &[String]) -> i32 {
    let Some(path) = positional(args) else {
        usage();
        return 64;
    };
    let bytes = match read_bytes(&path) {
        Ok(b) => b,
        Err(e) => return fail(e),
    };
    // 0.25.0 / WP3.5：--force-emulate 跳过静态 triage 的快路径。
    // 静态特征（低熵 + 无壳标记 + 无 W+X + 导入数 > 阈值）可被攻击者满足，
    // 研究场景要真正保证「一定模拟」必须显式打开。
    let report = Engine::new().scan_with(
        &bytes,
        budget_of(args),
        panopt_sdk::ScanOptions {
            force_emulate: args.iter().any(|a| a == "--force-emulate"),
        },
    );
    println!("{}", report.to_json());
    exit_code(report.verdict.label)
}

// ---------------------------------------------------------------- trace

fn cmd_trace(args: &[String]) -> i32 {
    let Some(path) = positional(args) else {
        usage();
        return 64;
    };
    let bytes = match read_bytes(&path) {
        Ok(b) => b,
        Err(e) => return fail(e),
    };
    let mut meter = BudgetMeter::new(budget_of(args));
    let d = panopt_os::Emulator::new().run_bytes(&bytes, &mut meter);
    let format = opt_value(args, "--format").unwrap_or_else(|| "cape".into());
    let text = match format.as_str() {
        "jsonl" => d
            .events
            .iter()
            .map(|e| e.cape_json())
            .collect::<Vec<_>>()
            .join("\n"),
        "cape" => d.cape_json.clone(),
        _ => return fail("--format 只支持 cape | jsonl"),
    };
    if let Some(out) = opt_value(args, "--out") {
        if let Err(e) = write_text(&out, &text) {
            return fail(e);
        }
        println!(
            "{{\"written\":\"{}\",\"events\":{},\"complete\":{},\"stop_reason\":\"{}\",\"coverage\":{}}}",
            panopt_core::event::esc(&out),
            d.events.len(),
            d.complete,
            panopt_core::event::esc(&d.stop_reason),
            d.coverage
        );
        0
    } else {
        println!("{text}");
        if d.complete {
            0
        } else {
            3
        }
    }
}

// ---------------------------------------------------------------- dump

fn cmd_dump(args: &[String]) -> i32 {
    let Some(path) = positional(args) else {
        usage();
        return 64;
    };
    let bytes = match read_bytes(&path) {
        Ok(b) => b,
        Err(e) => return fail(e),
    };
    let mut meter = BudgetMeter::new(budget_of(args));
    let d = panopt_os::Emulator::new().run_bytes(&bytes, &mut meter);
    let mut written = Vec::new();
    if let Some(dir) = opt_value(args, "--out-dir") {
        if let Err(e) = std::fs::create_dir_all(&dir) {
            return fail(format!("创建目录失败 {dir}: {e}"));
        }
        for (i, dump) in d.dumps.iter().enumerate() {
            let p = format!("{dir}/dump{i}_{:x}_{}.bin", dump.base, dump.tag);
            if let Err(e) = std::fs::write(&p, &dump.bytes) {
                return fail(format!("写入失败 {p}: {e}"));
            }
            written.push(p);
        }
    }
    println!(
        "{{\"dumps\":{},\"wx_hits\":{},\"complete\":{},\"stop_reason\":\"{}\",\"files\":{}}}",
        d.dumps.len(),
        d.wx_hits,
        d.complete,
        panopt_core::event::esc(&d.stop_reason),
        str_list(&written)
    );
    for dump in &d.dumps {
        eprintln!(
            "  dump @{:#x}  {}  {} bytes  reason={}",
            dump.base,
            dump.tag,
            dump.bytes.len(),
            dump.reason
        );
    }
    0
}

fn str_list(v: &[String]) -> String {
    let items: Vec<String> = v
        .iter()
        .map(|s| format!("\"{}\"", panopt_core::event::esc(s)))
        .collect();
    format!("[{}]", items.join(","))
}

// ---------------------------------------------------------------- report

fn cmd_report(args: &[String]) -> i32 {
    let Some(path) = positional(args) else {
        usage();
        return 64;
    };
    let bytes = match read_bytes(&path) {
        Ok(b) => b,
        Err(e) => return fail(e),
    };
    let r = Engine::new().scan(&bytes, budget_of(args));
    println!("PANOPT v{VERSION} · 分析报告：{path}");
    println!("  文件类型    : {}", r.file_kind);
    println!(
        "  判定        : {}  (置信度 {}, 分数 {})",
        r.verdict.label.as_str(),
        r.verdict.confidence,
        r.verdict.score
    );
    println!("  ATT&CK     : {}", joined_or(&r.verdict.attack, "-"));
    println!("  MBC        : {}", joined_or(&r.verdict.mbc, "-"));
    println!(
        "  证据链      : {} 条（seq 可在 CAPE 轨迹中展开）",
        r.verdict.evidence.len()
    );
    println!("  API 覆盖率 : {}%", r.verdict.api_coverage);
    if let Some(why) = &r.verdict.incomplete_reason {
        println!("  不完整原因  : {why}");
    }
    println!(
        "  模拟        : emulated={} complete={} stop={}",
        r.emulated, r.complete, r.stop_reason
    );
    println!(
        "  执行        : {} 条指令 / {} 个事件 / {} 份内存 dump",
        r.instructions, r.event_count, r.dumps
    );
    println!(
        "  预算        : fuel {} / virtual {} ms",
        r.usage.fuel_used, r.usage.virtual_ms
    );
    println!("  CAPE 轨迹   : {} 字节", r.cape_json.len());
    for n in &r.notes {
        println!("  说明        : {n}");
    }
    exit_code(r.verdict.label)
}

// ---------------------------------------------------------------- coverage

/// 0.12.0：ABI 覆盖率缺口报表。固定 JSON schema，便于 CI diff 与批量脚本消费。
fn cmd_coverage(args: &[String]) -> i32 {
    let Some(path) = positional(args) else {
        usage();
        return 64;
    };
    let bytes = match read_bytes(&path) {
        Ok(b) => b,
        Err(e) => return fail(e),
    };
    let top = opt_value(args, "--top")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(10)
        .clamp(1, 1_000);
    let report = Engine::new().coverage_report(&bytes, budget_of(args));
    println!("{}", report.to_json_with_top(Some(top)));
    0
}

fn joined_or(v: &[String], fallback: &str) -> String {
    if v.is_empty() {
        fallback.to_string()
    } else {
        v.join(", ")
    }
}

// ---------------------------------------------------------------- fixtures

fn cmd_fixtures(args: &[String]) -> i32 {
    let all = panopt_os::fixtures::all();
    if let Some(dir) = opt_value(args, "--out-dir") {
        if let Err(e) = std::fs::create_dir_all(&dir) {
            return fail(format!("创建目录失败 {dir}: {e}"));
        }
        for (name, bytes) in &all {
            let p = format!("{dir}/{name}");
            if let Err(e) = std::fs::write(&p, bytes) {
                return fail(format!("写入失败 {p}: {e}"));
            }
            println!("{p}\t{} bytes", bytes.len());
        }
    } else {
        println!("PANOPT 合成 PoC 回归集（无害，但内含真实可解释执行的 x86-64 代码）：");
        for (name, bytes) in &all {
            println!("  {name:<28} {:>6} bytes", bytes.len());
        }
        println!("\n用 `panopt fixtures --out-dir ./samples` 导出；CI 不放真实恶意样本。");
    }
    0
}

// ---------------------------------------------------------------- corpus

/// 0.17.0 / WP2.3：合成语料集与哈希清单。
///
/// 诚实边界：这里只处理**合成变异语料**，不是真实恶意样本集；
/// CI 只存清单（哈希/标签），不存字节。字节可随时由 (seed, count) 重建。
fn cmd_corpus(args: &[String]) -> i32 {
    use panopt_sdk::corpus::CorpusManifest;

    let seed = opt_value(args, "--seed")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(2026);

    if args.iter().any(|a| a == "--stats") {
        let count = opt_value(args, "--count")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(1000);
        let (manifest, _) = CorpusManifest::generate(seed, count);
        println!("{}", manifest.stats());
        return 0;
    }

    if args.iter().any(|a| a == "--verify") {
        let Some(list_path) = opt_value(args, "--manifest") else {
            return fail("--verify 需要 --manifest <file>");
        };
        let text = match std::fs::read_to_string(&list_path) {
            Ok(t) => t,
            Err(e) => return fail(format!("读取清单失败 {list_path}: {e}")),
        };
        let manifest: CorpusManifest = match serde_parse_manifest(&text) {
            Ok(m) => m,
            Err(e) => return fail(e),
        };
        let dir = opt_value(args, "--dir").unwrap_or_else(|| "corpus-samples".into());
        let mut files = Vec::new();
        let entries = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) => return fail(format!("读取语料目录失败 {dir}: {e}")),
        };
        for ent in entries.flatten() {
            if ent.path().is_file() {
                if let Ok(bytes) = std::fs::read(ent.path()) {
                    files.push((ent.file_name().to_string_lossy().into_owned(), bytes));
                }
            }
        }
        let report = manifest.verify(&files);
        println!("{}", report.to_json());
        return if report.all_match { 0 } else { 3 };
    }

    // 默认：--generate（生成语料 + 清单，可选落盘字节）
    let count = opt_value(args, "--generate")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(1000);
    if count > 100_000 {
        return fail("--generate 上限 100000，防止误操作撑爆磁盘");
    }
    let (manifest, files) = CorpusManifest::generate(seed, count);

    if let Some(dir) = opt_value(args, "--out-dir") {
        if let Err(e) = std::fs::create_dir_all(&dir) {
            return fail(format!("创建目录失败 {dir}: {e}"));
        }
        for (name, bytes) in &files {
            let p = format!("{dir}/{name}");
            if let Err(e) = std::fs::write(&p, bytes) {
                return fail(format!("写入失败 {p}: {e}"));
            }
        }
        println!(
            "已落盘 {} 个合成语料到 {dir}/（不是真实恶意样本）",
            files.len()
        );
    }

    if let Some(list_path) = opt_value(args, "--manifest") {
        if let Err(e) = std::fs::write(&list_path, manifest.to_json()) {
            return fail(format!("写入清单失败 {list_path}: {e}"));
        }
        println!("已写入哈希清单 {list_path}（CI 只存此文件，不存语料字节）");
    } else {
        // 不落盘字节时，默认打印清单到 stdout（可重定向为 CI 产物）。
        println!("{}", manifest.to_json());
    }
    0
}

/// 0.18.0 / WP2.3：从合成语料清单构建准入账本，输出诚实的逐条统计视图。
///
/// 这里只消费 `PANOC1` 清单（哈希/来源/标签），不读取任何样本字节；
/// 合成语料固定为 `SyntheticPoc`，报告必须 `metrics_available:false`。
fn cmd_ledger(args: &[String]) -> i32 {
    use panopt_sdk::ledger::Ledger;

    let Some(list_path) = opt_value(args, "--manifest") else {
        return fail("--manifest 需要 <PANOC1.json>（panopt corpus --generate 的产物）");
    };
    let text = match std::fs::read_to_string(&list_path) {
        Ok(t) => t,
        Err(e) => return fail(format!("读取清单失败 {list_path}: {e}")),
    };
    let manifest = match serde_parse_manifest(&text) {
        Ok(m) => m,
        Err(e) => return fail(e),
    };
    let ledger = match Ledger::from_synthetic_corpus(&manifest) {
        Ok(l) => l,
        Err(e) => return fail(format!("账本准入失败: {e}")),
    };
    if let Err(e) = ledger.validate() {
        return fail(format!("账本自检失败: {e}"));
    }
    let report = ledger.report().to_json();
    match opt_value(args, "--out") {
        Some(path) => {
            if let Err(e) = std::fs::write(&path, format!("{report}\n")) {
                return fail(format!("写入账本报告失败 {path}: {e}"));
            }
        }
        None => println!("{report}"),
    }
    0
}

/// 0.21.0 / PANOPT-AUDIT1：单次判定审计链导出、自洽复核与原始样本回放。
///
/// 诚实边界：`--verify` 没有密钥，只查包内自洽（防误改/半套篡改，不抵抗敌手伪造）；
/// `--replay` 必须用原始样本重扫，才证明「报告与实际分析一致」。`--export` 用新 Engine，
/// 避免把 `Engine::scan()` 的 verdict 缓存当成一次真实分析。
fn cmd_audit(args: &[String]) -> i32 {
    use panopt_sdk::audit::AuditChain;

    let emit = |text: String| -> i32 {
        match opt_value(args, "--out") {
            Some(path) => match std::fs::write(&path, format!("{text}\n")) {
                Ok(()) => 0,
                Err(e) => fail(format!("写入审计清单失败 {path}: {e}")),
            },
            None => {
                println!("{text}");
                0
            }
        }
    };

    if args.iter().any(|a| a == "--export") {
        let Some(path) = positional(args) else {
            return fail("audit --export 需要 <file>");
        };
        let bytes = match read_bytes(&path) {
            Ok(b) => b,
            Err(e) => return fail(e),
        };
        let budget = budget_of(args);
        let report = Engine::new().scan(&bytes, budget);
        let chain = match AuditChain::from_scan(&bytes, budget, &report) {
            Ok(c) => c,
            Err(e) => return fail(format!("导出审计链失败: {e}")),
        };
        return emit(chain.to_json());
    }

    if args.iter().any(|a| a == "--verify") {
        let Some(path) = opt_value(args, "--audit") else {
            return fail("audit --verify 需要 --audit <file>");
        };
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => return fail(format!("读取审计清单失败 {path}: {e}")),
        };
        let chain = match AuditChain::parse(text.trim()) {
            Ok(c) => c,
            Err(e) => return fail(e.to_string()),
        };
        let report = chain.verify();
        let json = report.to_json();
        let rc = if report.ok { 0 } else { 3 };
        return match emit(json) {
            0 => rc,
            other => other,
        };
    }

    if args.iter().any(|a| a == "--replay") {
        let Some(audit_path) = opt_value(args, "--audit") else {
            return fail("audit --replay 需要 --audit <file>");
        };
        let Some(sample_path) = positional(args) else {
            return fail("audit --replay 需要原始样本 <file>");
        };
        let text = match std::fs::read_to_string(&audit_path) {
            Ok(t) => t,
            Err(e) => return fail(format!("读取审计清单失败 {audit_path}: {e}")),
        };
        let chain = match AuditChain::parse(text.trim()) {
            Ok(c) => c,
            Err(e) => return fail(e.to_string()),
        };
        let bytes = match read_bytes(&sample_path) {
            Ok(b) => b,
            Err(e) => return fail(e),
        };
        let report = match chain.replay(&bytes) {
            Ok(r) => r,
            Err(e) => return fail(format!("审计回放失败: {e}")),
        };
        let json = report.to_json();
        let rc = if report.ok { 0 } else { 3 };
        return match emit(json) {
            0 => rc,
            other => other,
        };
    }

    fail("audit 需要 --export / --verify / --replay 之一")
}

/// 0.20.0 / WP2.7：三平台发布清单的生成、复核与交叉核对。
/// 全程不读样本字节，只回放内置合成 fixture 并绑定 THIRD_PARTY.md 哈希。
fn cmd_release(args: &[String]) -> i32 {
    use panopt_sdk::release::{cross_check, ReleaseManifest, THIRD_PARTY_FILE};

    // 第三方清单默认取当前目录的 THIRD_PARTY.md；路径可显式覆盖（测试/CI 从不同 cwd 运行）。
    let tp_path = opt_value(args, "--third-party").unwrap_or_else(|| THIRD_PARTY_FILE.into());
    let tp_bytes = match std::fs::read(&tp_path) {
        Ok(b) => b,
        Err(e) => return fail(format!("读取第三方清单失败 {tp_path}: {e}")),
    };
    let tp_hash = panopt_sdk::release::third_party_hash(&tp_bytes);

    let emit = |text: String| -> i32 {
        match opt_value(args, "--out") {
            Some(path) => match std::fs::write(&path, format!("{text}\n")) {
                Ok(()) => 0,
                Err(e) => fail(format!("写入发布清单失败 {path}: {e}")),
            },
            None => {
                println!("{text}");
                0
            }
        }
    };

    if args.iter().any(|a| a == "--generate") {
        let manifest = match ReleaseManifest::generate(&tp_hash) {
            Ok(m) => m,
            Err(e) => return fail(format!("生成发布清单失败: {e}")),
        };
        return emit(manifest.to_json());
    }

    if args.iter().any(|a| a == "--verify") {
        let Some(path) = opt_value(args, "--manifest") else {
            return fail("--verify 需要 --manifest <file>");
        };
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => return fail(format!("读取清单失败 {path}: {e}")),
        };
        let manifest = match ReleaseManifest::parse(&text) {
            Ok(m) => m,
            Err(e) => return fail(e.to_string()),
        };
        match manifest.verify(&tp_hash) {
            Ok(()) => {
                return emit(format!(
                    "{{\"schema\":\"PANOPT-REL1\",\"ok\":true,\"golden_digest\":\"{}\",\"samples\":{},\"abi_version\":\"{}\"}}",
                    manifest.golden_digest,
                    manifest.golden.len(),
                    manifest.abi_version
                ));
            }
            Err(e) => {
                // 复核失败是发布门禁失败（退出 3），不是用法错误（64）。
                println!(
                    "{{\"schema\":\"PANOPT-REL1\",\"ok\":false,\"reason\":\"{}\"}}",
                    json_quote(&e.to_string())
                );
                return 3;
            }
        }
    }

    if args.iter().any(|a| a == "--cross-check") {
        let Some(list) = opt_value(args, "--manifests") else {
            return fail("--cross-check 需要 --manifests <f1,f2,f3>");
        };
        let mut items = Vec::new();
        for path in list.split(',').filter(|s| !s.is_empty()) {
            let text = match std::fs::read_to_string(path) {
                Ok(t) => t,
                Err(e) => return fail(format!("读取平台清单失败 {path}: {e}")),
            };
            let manifest = match ReleaseManifest::parse(&text) {
                Ok(m) => m,
                Err(e) => return fail(format!("{path}: {e}")),
            };
            items.push((path.to_string(), manifest));
        }
        let report = cross_check(&items);
        let json = report.to_json();
        let rc = if report.ok { 0 } else { 3 };
        match opt_value(args, "--out") {
            Some(path) => {
                if let Err(e) = std::fs::write(&path, format!("{json}\n")) {
                    return fail(format!("写入交叉核对报告失败 {path}: {e}"));
                }
            }
            None => println!("{json}"),
        }
        return rc;
    }

    fail("release 需要 --generate / --verify / --cross-check 之一")
}

/// 0.23.0 / WP3.3：规则 Detection as Code。
///
/// 默认作用于内置规则集；`--from <file>` 加载外部 `PANOPT-RULES1` 文本。
/// `--lint` 有 error、或 `--replay` 出现判定漂移，一律退出 3（fail-closed）——
/// 「规则改了但没人知道」这条 R12 风险只能靠 fail-closed 兜住。
fn cmd_rules(args: &[String]) -> i32 {
    use panopt_sdk::ruleset;

    let rules = match opt_value(args, "--from") {
        Some(path) => {
            let text = match std::fs::read_to_string(&path) {
                Ok(t) => t,
                Err(e) => return fail(format!("读取规则集失败 {path}: {e}")),
            };
            match ruleset::parse(&text) {
                Ok(r) => r,
                Err(e) => return fail(format!("{path}: {e}")),
            }
        }
        None => panopt_analysis::rules::builtin_rules(),
    };

    let lint = args.iter().any(|a| a == "--lint");
    let fp = args.iter().any(|a| a == "--fingerprint");
    let cov = args.iter().any(|a| a == "--coverage");
    let rep = args.iter().any(|a| a == "--replay");
    if !(lint || fp || cov || rep) {
        return fail("rules 需要 --lint / --fingerprint / --coverage / --replay 至少之一");
    }

    let mut out = String::new();
    let mut bad = false;

    if fp {
        out.push_str(&ruleset::to_text(&rules));
        out.push_str(&format!("# fingerprint {}\n", ruleset::fingerprint(&rules)));
    }
    if lint {
        let r = ruleset::lint(&rules);
        out.push_str(&r.to_json());
        out.push('\n');
        bad |= !r.ok();
    }
    if cov {
        out.push_str(&ruleset::coverage(&rules).to_json());
        out.push('\n');
    }
    if rep {
        match ruleset::compare_with_builtin(&rules) {
            Ok(c) => {
                out.push_str(&c.to_json());
                out.push('\n');
                bad |= !c.ok();
            }
            Err(e) => return fail(format!("规则回放失败：{e}")),
        }
    }

    match opt_value(args, "--out") {
        Some(path) => {
            if let Err(e) = write_text(&path, &out) {
                return fail(e);
            }
        }
        None => print!("{out}"),
    }
    if bad {
        3
    } else {
        0
    }
}

fn json_quote(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn loaded_from_case(c: &ProgramCase) -> Loaded {
    let (cpu, mem) = differential::setup_case(c);
    Loaded {
        mem,
        cpu,
        entrypoints: vec![Entrypoint {
            addr: c.code_addr,
            kind: "entrypoint",
            name: c.name.into(),
            // 0.26.0：差分 case 是裸代码片段，不是真实映像 —— 无调用约定参数。
            args: [0, 0, 0],
        }],
        guest_os: GuestOs::Windows,
        arch: Arch::X86_64,
        image_base: c.code_addr,
        notes: Vec::new(),
        iat_stubs: Vec::new(),
    }
}

/// 0.19.0：用 PFBT 外部轨迹见证一次主执行路径；返回稳定 JSON 与是否通过。
fn backend_verify_json(text: &str, case: &str, strict: bool) -> Result<(String, bool), String> {
    let traces = foreign::parse_foreign_trace(text)?;
    let trace = traces
        .iter()
        .find(|t| t.case == case)
        .ok_or_else(|| format!("PFBT 中找不到 case: {case}"))?;
    let profile = if strict {
        ComparisonProfile::Strict
    } else {
        ComparisonProfile::Semantic
    };
    let c = differential::cases()
        .iter()
        .find(|c| c.name == case)
        .ok_or_else(|| format!("未注册的差分 case: {case}"))?;
    let expected_steps = trace.records.len();
    let external_backend = trace.backend.to_string();
    let mut backend = PfbtWitnessBackend::with_profile(trace.clone(), profile);
    let mut meter = BudgetMeter::new(Budget {
        fuel: 10_000,
        wall_ms: 10_000,
        mem_bytes: 64 * 1024 * 1024,
    });
    let detail =
        Emulator::new().run_loaded_with_backend(loaded_from_case(c), &mut meter, &mut backend);
    let consumed = backend.consumed();
    let mismatch = backend.mismatch().unwrap_or("");
    let passed = detail.complete && mismatch.is_empty();
    let json = format!(
        concat!(
            "{{\"schema\":\"PANOPT-BV1\",\"backend\":\"{}\",\"case\":\"{}\",",
            "\"profile\":\"{}\",\"expected_steps\":{},\"consumed\":{},",
            "\"witness_ok\":{},\"complete\":{},\"stop_reason\":\"{}\",",
            "\"instructions\":{},\"events\":{},\"mismatch\":\"{}\"}}"
        ),
        json_quote(&external_backend),
        json_quote(case),
        if strict { "strict" } else { "semantic" },
        expected_steps,
        consumed,
        mismatch.is_empty(),
        detail.complete,
        json_quote(&detail.stop_reason),
        detail.instructions,
        detail.events.len(),
        json_quote(mismatch)
    );
    Ok((json, passed))
}

fn cmd_backend_verify(args: &[String]) -> i32 {
    let Some(path) = opt_value(args, "--trace") else {
        eprintln!("backend-verify 需要 --trace <PFBT 文件>");
        return 64;
    };
    let Some(case) = opt_value(args, "--case") else {
        eprintln!("backend-verify 需要 --case <名称>");
        return 64;
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("读取 PFBT 失败 {path}: {e}");
            return 64;
        }
    };
    match backend_verify_json(&text, &case, args.iter().any(|a| a == "--strict")) {
        Ok((json, passed)) => {
            println!("{json}");
            if passed {
                0
            } else {
                3
            }
        }
        Err(e) => {
            eprintln!("PFBT 见证失败: {e}");
            64
        }
    }
}

/// 从 JSON 文本解析清单。字段顺序固定，这里用极小手工解析（零外部 crate）。
fn serde_parse_manifest(text: &str) -> Result<panopt_sdk::corpus::CorpusManifest, String> {
    use panopt_sdk::corpus::{CorpusEntry, CorpusManifest, GENERATOR, SCHEMA, SOURCE_SYNTHETIC};
    let t = text.trim();
    if !t.starts_with('{') || !t.ends_with('}') {
        return Err("清单不是 JSON 对象".into());
    }
    let field = |key: &str| -> Option<String> {
        let needle = format!("\"{key}\":");
        let i = t.find(&needle)? + needle.len();
        let rest = &t[i..];
        let rest = rest.trim_start();
        if let Some(r) = rest.strip_prefix('"') {
            let end = r.find('"')?;
            Some(r[..end].to_string())
        } else {
            let end = rest.find([',', '}']).unwrap_or(rest.len());
            Some(rest[..end].trim().to_string())
        }
    };
    let schema = field("schema").ok_or("缺 schema")?;
    if schema != SCHEMA {
        return Err(format!("schema 不匹配: {schema}（期望 {SCHEMA}）"));
    }
    let generator = field("generator").unwrap_or_else(|| GENERATOR.into());
    let seed: u64 = field("seed")
        .ok_or("缺 seed")?
        .parse()
        .map_err(|_| "seed 非法")?;
    let count: usize = field("count")
        .ok_or("缺 count")?
        .parse()
        .map_err(|_| "count 非法")?;
    if field("synthetic_only").as_deref() != Some("true") {
        return Err("清单未标记 synthetic_only:true，拒绝（可能含非合成来源）".into());
    }

    // 逐条解析 entries 数组。每条形如 {...}，字段无嵌套对象。
    let ei = t.find("\"entries\":[").ok_or("缺 entries")? + "\"entries\":[".len();
    let erest = &t[ei..];
    let end = erest.find("]}").ok_or("entries 未闭合")?;
    let body = &erest[..end];
    let mut entries = Vec::new();
    let mut depth = 0usize;
    let mut start = None;
    for (idx, ch) in body.char_indices() {
        match ch {
            '{' => {
                if depth == 0 {
                    start = Some(idx);
                }
                depth += 1;
            }
            '}' => {
                depth -= 1;
                if depth == 0 {
                    let s = start.ok_or("entry 起始缺失")?;
                    let obj = &body[s..=idx];
                    let ef = |key: &str| -> Option<String> {
                        let needle = format!("\"{key}\":\"");
                        let i = obj.find(&needle)? + needle.len();
                        let r = &obj[i..];
                        let e = r.find('"')?;
                        Some(r[..e].to_string())
                    };
                    let num = |key: &str| -> Option<usize> {
                        let needle = format!("\"{key}\":");
                        let i = obj.find(&needle)? + needle.len();
                        let r = &obj[i..];
                        let e = r.find([',', '}']).unwrap_or(r.len());
                        r[..e].trim().parse().ok()
                    };
                    entries.push(CorpusEntry {
                        id: ef("id").ok_or("entry 缺 id")?,
                        name: ef("name").ok_or("entry 缺 name")?,
                        source: ef("source").unwrap_or_else(|| SOURCE_SYNTHETIC.into()),
                        seed_kind: ef("seed_kind").ok_or("entry 缺 seed_kind")?,
                        guest_os: ef("guest_os").ok_or("entry 缺 guest_os")?,
                        label: ef("label").ok_or("entry 缺 label")?,
                        sha256: ef("sha256").ok_or("entry 缺 sha256")?,
                        size: num("size").ok_or("entry 缺 size")?,
                        variant: num("variant").ok_or("entry 缺 variant")?,
                    });
                }
            }
            _ => {}
        }
    }
    if entries.len() != count {
        return Err(format!("entries 条数 {} != count {count}", entries.len()));
    }
    Ok(CorpusManifest {
        schema,
        generator,
        seed,
        count,
        synthetic_only: true,
        entries,
    })
}

// ---------------------------------------------------------------- isolate

/// S6.1：把扫描放进独立 worker 子进程，父进程只做超时熔断与退出码归一。
/// 子进程崩溃 / 死循环 / 畸形输入拖死都不会带崩调用方，这是「零宿主崩溃」的第一层保障。
fn cmd_isolate(args: &[String]) -> i32 {
    use panopt_core::verdict::Verdict;
    use panopt_sdk::report::Report;
    use panopt_sdk::sandbox::{self, IsolatedOutcome};
    use std::io::Write;

    let Some(path) = positional(args) else {
        usage();
        return 64;
    };
    let timeout_ms = opt_value(args, "--timeout-ms")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(sandbox::DEFAULT_TIMEOUT_MS);
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => return fail(format!("无法定位自身可执行文件: {e}")),
    };
    let readonly_root = args.iter().any(|a| a == "--readonly-root");
    let harden_writes = args.iter().any(|a| a == "--harden-writes");
    if args.iter().any(|a| a == "--strict-isolation") {
        return cmd_isolate_strict(&path, timeout_ms, &exe, readonly_root, harden_writes);
    }
    if readonly_root || harden_writes {
        eprintln!("panopt: --readonly-root / --harden-writes 必须与 --strict-isolation 同用");
        usage();
        return 64;
    }
    let outcome = sandbox::run_isolated(
        &exe,
        &[
            std::ffi::OsStr::new("scan"),
            std::ffi::OsStr::new(path.as_str()),
        ],
        timeout_ms,
    );
    match outcome {
        IsolatedOutcome::Completed {
            code,
            stdout,
            stderr,
        } => {
            // 子进程输出必须显式刷出：父进程随后 std::process::exit，不跑析构。
            let _ = std::io::stdout().write_all(stdout.as_bytes());
            let _ = std::io::stdout().flush();
            if !stderr.is_empty() {
                eprint!("{stderr}");
            }
            code
        }
        IsolatedOutcome::SpawnFailed(e) => fail(format!("隔离 worker 启动失败: {e}")),
        IsolatedOutcome::TimedOut { timeout_ms } => {
            // 红线：超时属于「分析不完整」，绝不输出 clean。
            let mut v = Verdict::clean();
            v.mark_incomplete("isolated_worker_timeout");
            let r = Report::minimal(v, "isolated".into(), "isolated_worker_timeout");
            eprintln!("panopt: worker 超时 {timeout_ms} ms，已 kill；按分析不完整处理");
            println!("{}", r.to_json());
            3
        }
    }
}

// ---------------------------------------------------------------- 隔离自检 / 崩溃演练

/// 在**当前进程里实测**宿主隔离状态。父进程用它做 strict 模式的验证探针：
/// 只看预检能力不够，必须证明 seccomp 真的拦下了 socket、rlimit 真的生效。
fn cmd_isolation_probe() -> i32 {
    println!("{}", panopt_sdk::isolation::inspect_self().to_json());
    0
}

/// 崩溃注入演练：刻意让 worker 以 abort / panic 结束，用于验证「子进程崩溃不带崩父进程」。
/// 这是 AC-11 要求的故障注入入口；不参与任何真实样本分析。
fn cmd_drill_crash(args: &[String]) -> i32 {
    match opt_value(args, "--mode").as_deref() {
        Some("abort") => std::process::abort(),
        Some("panic") => panic!("drill-crash: 刻意触发的 panic（隔离演练）"),
        _ => {
            eprintln!("panopt: drill-crash 需要 --mode abort|panic");
            64
        }
    }
}

/// 隔离失败统一落到 `incomplete` + exit 3，绝不输出 clean，也不吞掉细节。
fn isolation_incomplete(reason: &str, detail: &str) -> i32 {
    use panopt_core::verdict::Verdict;
    use panopt_sdk::report::Report;
    let mut v = Verdict::clean();
    v.mark_incomplete(reason);
    let r = Report::minimal(v, "isolated".into(), reason);
    eprintln!("panopt: {detail}");
    println!("{}", r.to_json());
    3
}

/// S6.2：`--strict-isolation` 三段式 —— 预检闸门 → 验证探针 → 才允许跑真实 worker。
///
/// 关键点是「先验证、后执行」：如果内核不允许叠加 seccomp，或策略在子进程里没真正生效，
/// 探针会如实报 `network_blocked=false`，此时输出 `incomplete` 并**不启动扫描**。
fn cmd_isolate_strict(
    path: &str,
    timeout_ms: u64,
    exe: &std::path::Path,
    readonly_root: bool,
    harden_writes: bool,
) -> i32 {
    use panopt_sdk::isolation::{self, IsolationPolicy, IsolationStatus};
    use panopt_sdk::sandbox::{self, IsolatedOutcome, IsolationGate};
    use std::ffi::OsStr;
    use std::io::Write;

    // 默认 strict 保持 0.4.0 零漂移；0.5.0 / 0.6.0 的两个强化都靠显式开关叠加。
    let policy = match (readonly_root, harden_writes) {
        (false, false) => IsolationPolicy::strict(),
        (true, false) => IsolationPolicy::strict_with_readonly_root(),
        (false, true) => IsolationPolicy::strict_hardened(),
        (true, true) => IsolationPolicy::strict_hardened_with_readonly_root(),
    };

    // 1) 验证探针：与真实 worker 走完全相同的 pre_exec 策略路径。
    let probe = sandbox::run_isolated_with_policy(
        exe,
        &[OsStr::new("isolation-probe")],
        timeout_ms,
        &policy,
    );
    if let IsolationGate::Blocked(why) = &probe.gate {
        return isolation_incomplete("isolation_unavailable", why);
    }
    let Some(status) = IsolationStatus::from_json(probe.outcome.stdout()) else {
        return isolation_incomplete(
            "isolation_verification_failed",
            "验证探针输出不可解析（worker 未产出自检 JSON）",
        );
    };
    // 0.4.0 起验证条件集中在 satisfies_strict，CLI 与 tests/isolation.rs 共用；
    // 0.5.0 只在显式 --readonly-root 时追加第八项，默认 strict 行为零漂移。
    if !status.satisfies_strict(&policy) {
        return isolation_incomplete(
            "isolation_verification_failed",
            &format!("探针实测未达标: {}", status.to_json()),
        );
    }

    let parent_ns = isolation::netns_id();
    let parent_mnt = isolation::mount_ns_id();
    let mount_ns_changed = !parent_mnt.is_empty() && status.mount_ns != parent_mnt;
    // 只读根要两条独立证据：worker 内 mountinfo + EROFS（satisfies_strict 管），
    // 以及父子 mount ns inode 真的不同（这里管）。少了后者就是「改了标志没换 ns」。
    if policy.readonly_root && !mount_ns_changed {
        return isolation_incomplete(
            "isolation_verification_failed",
            "只读根要求独立 mount namespace，但探针的 mnt ns 与父进程相同",
        );
    }
    eprintln!(
        "panopt: 隔离验证通过 seccomp_mode={} netns_changed={} socket_errno={} fs_write_errno={} uid={} gid={} open_fds={} mount_ns_changed={} root_readonly={} root_write_errno={} fd_write_errno={} 已知缺口={} 项（见 KNOWN_GAPS）",
        status.seccomp_mode,
        !parent_ns.is_empty() && status.netns != parent_ns,
        status.network_socket_errno,
        status.fs_write_errno,
        status.uid,
        status.gid,
        status.open_fds,
        mount_ns_changed,
        status.root_readonly,
        status.root_write_errno,
        status.fd_write_errno,
        isolation::active_gaps(&status, &policy).len()
    );

    // 2) 验证通过后才允许 spawn 真正的扫描 worker。
    let run = sandbox::run_isolated_with_policy(
        exe,
        &[OsStr::new("scan"), OsStr::new(path)],
        timeout_ms,
        &policy,
    );
    match run.outcome {
        IsolatedOutcome::Completed {
            code,
            stdout,
            stderr,
        } => {
            let _ = std::io::stdout().write_all(stdout.as_bytes());
            let _ = std::io::stdout().flush();
            if !stderr.is_empty() {
                eprint!("{stderr}");
            }
            code
        }
        IsolatedOutcome::SpawnFailed(e) => {
            isolation_incomplete("isolation_worker_spawn_failed", &e)
        }
        IsolatedOutcome::TimedOut { timeout_ms } => isolation_incomplete(
            "isolated_worker_timeout",
            &format!("worker 超时 {timeout_ms} ms，已 kill；按分析不完整处理"),
        ),
    }
}

// ---------------------------------------------------------------- bench

fn cmd_bench(args: &[String]) -> i32 {
    let Some(path) = positional(args) else {
        usage();
        return 64;
    };
    let bytes = match read_bytes(&path) {
        Ok(b) => b,
        Err(e) => return fail(e),
    };
    let iters: u32 = opt_value(args, "--iters")
        .and_then(|s| s.parse().ok())
        .unwrap_or(200)
        .clamp(1, 1_000_000);
    // 绕过 Engine 缓存，直接压测「加载 + 解释执行 + ABI 分发」这条真实热路径。
    let emu = panopt_os::Emulator::new();
    let t0 = Instant::now();
    let mut total_insns = 0u64;
    for _ in 0..iters {
        let mut meter = BudgetMeter::new(Budget::quick());
        let d = emu.run_bytes(&bytes, &mut meter);
        total_insns += d.instructions;
    }
    let elapsed = t0.elapsed();
    let per = elapsed.as_secs_f64() / f64::from(iters);
    println!(
        "{{\"iters\":{},\"bytes\":{},\"elapsed_ms\":{:.3},\"us_per_sample\":{:.2},\
         \"samples_per_sec\":{:.0},\"avg_instructions\":{:.1}}}",
        iters,
        bytes.len(),
        elapsed.as_secs_f64() * 1000.0,
        per * 1_000_000.0,
        if per > 0.0 { 1.0 / per } else { 0.0 },
        total_insns as f64 / f64::from(iters)
    );
    0
}

// ---------------------------------------------------------------- fuzz

/// 0.10.0：确定性 fuzz 冒烟。种子可复现，多入口分别汇总。
/// 注意：这里跑在 process 里，debug 构建下 catch_unwind 有效；
/// release（panic=abort）下不应依赖它做运行时防线。
fn cmd_fuzz(args: &[String]) -> i32 {
    use panopt_sdk::fuzz::{fuzz, fuzz_all, Target};
    use std::str::FromStr;

    let seed: u64 = opt_value(args, "--seed")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0x9e37_79b9_7f4a_7c15);
    let iters: usize = opt_value(args, "--iters")
        .and_then(|s| s.parse().ok())
        .unwrap_or(2000)
        .clamp(1, 1_000_000);
    let which = opt_value(args, "--target").unwrap_or_else(|| "all".into());

    let reports = if which == "all" {
        fuzz_all(seed, iters)
    } else {
        match Target::from_str(&which) {
            Ok(t) => vec![fuzz(t, seed, iters)],
            Err(e) => return fail(e),
        }
    };
    let total_panics: usize = reports.iter().map(|r| r.panics).sum();
    let arr = reports
        .iter()
        .map(|r| r.to_json())
        .collect::<Vec<_>>()
        .join(",");
    println!(
        "{{\"schema_version\":1,\"seed\":{},\"iters_per_target\":{},\
         \"total_panics\":{},\"ok\":{},\"targets\":[{}]}}",
        seed,
        iters,
        total_panics,
        total_panics == 0,
        arr
    );
    if total_panics == 0 {
        0
    } else {
        2
    }
}

// ---------------------------------------------------------------- replay

/// 极简 JSON 取值器：只消费 PANOPT 自己产出的 CAPE JSON / JSONL，不引入 serde。
fn json_str(s: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let i = s.find(&pat)? + pat.len();
    let mut out = String::new();
    let mut chars = s[i..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('u') => {
                    for _ in 0..4 {
                        chars.next();
                    }
                    out.push('\u{fffd}');
                }
                Some(x) => out.push(x),
                None => break,
            },
            _ => out.push(c),
        }
    }
    None
}

fn json_i64(s: &str, key: &str) -> i64 {
    let pat = format!("\"{key}\":");
    let Some(i) = s.find(&pat).map(|p| p + pat.len()) else {
        return 0;
    };
    let n: String = s[i..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    n.parse().unwrap_or(0)
}

fn kind_of(s: &str) -> EventKind {
    match s {
        "syscall" => EventKind::Syscall,
        "mem_write" => EventKind::MemWrite,
        "mem_exec" => EventKind::MemExec,
        "file" => EventKind::File,
        "registry" => EventKind::Registry,
        "network" => EventKind::Network,
        "process" => EventKind::Process,
        _ => EventKind::Api,
    }
}
fn arch_of(s: &str) -> Arch {
    match s {
        "x86" => Arch::X86,
        "arm" => Arch::Arm,
        "arm64" => Arch::Arm64,
        _ => Arch::X86_64,
    }
}
fn os_of(s: &str) -> GuestOs {
    match s {
        "linux" => GuestOs::Linux,
        "macos" => GuestOs::MacOS,
        _ => GuestOs::Windows,
    }
}

/// 从 CAPE 外壳里切出事件对象数组；JSONL 则按行处理。
fn split_event_objects(text: &str) -> Vec<String> {
    if let Some((_, rest)) = text.split_once("\"calls\":[") {
        let inner = rest.strip_suffix("]}").unwrap_or(rest);
        if inner.trim().is_empty() {
            return Vec::new();
        }
        let parts: Vec<&str> = inner.split("},{").collect();
        let n = parts.len();
        parts
            .into_iter()
            .enumerate()
            .map(|(i, p)| {
                let mut o = String::new();
                if i > 0 {
                    o.push('{');
                }
                o.push_str(p);
                if i + 1 < n {
                    o.push('}');
                }
                o
            })
            .collect()
    } else {
        text.lines()
            .filter(|l| l.trim_start().starts_with('{'))
            .map(|l| l.trim().to_string())
            .collect()
    }
}

/// 还原 `tags` 数组。PANOPT 的 `norm:*` 能力标签就在这里，
/// 缺了它回放 Linux 轨迹时跨平台规则不会命中。
fn parse_tags(o: &str) -> Vec<String> {
    let pat = "\"tags\":[";
    let Some(start) = o.find(pat).map(|p| p + pat.len()) else {
        return Vec::new();
    };
    let rest = &o[start..];
    let Some(end) = rest.find(']') else {
        return Vec::new();
    };
    rest[..end]
        .split(',')
        .filter_map(|s| {
            let s = s.trim().strip_prefix('"')?.strip_suffix('"')?;
            let mut out = String::new();
            let mut it = s.chars();
            while let Some(c) = it.next() {
                if c == '\\' {
                    match it.next() {
                        Some('"') => out.push('"'),
                        Some('\\') => out.push('\\'),
                        Some('n') => out.push('\n'),
                        Some(x) => out.push(x),
                        None => break,
                    }
                } else {
                    out.push(c);
                }
            }
            Some(out)
        })
        .collect()
}

fn event_from_json(o: &str) -> Option<Event> {
    let name = json_str(o, "api")?;
    // 外部 JSONL 可能缺元数据字段；缺失时按最保守默认值补齐，不丢弃事件。
    let kind = kind_of(&json_str(o, "kind").unwrap_or_else(|| "api".into()));
    let mut e = Event::new(json_i64(o, "seq") as u64, kind, name);
    e.tid = json_i64(o, "tid") as u32;
    e.retval = json_i64(o, "retval");
    e.arch = arch_of(&json_str(o, "arch").unwrap_or_default());
    e.guest_os = os_of(&json_str(o, "guest_os").unwrap_or_default());
    e.module = json_str(o, "module").unwrap_or_default();
    e.tags = parse_tags(o);
    e.observed = json_str(o, "status").as_deref() == Some("observed");
    Some(e)
}

fn cmd_replay(args: &[String]) -> i32 {
    let Some(path) = positional(args) else {
        usage();
        return 64;
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => return fail(format!("读取失败 {path}: {e}")),
    };
    let events: Vec<Event> = split_event_objects(&text)
        .iter()
        .filter_map(|o| event_from_json(o))
        .collect();
    if events.is_empty() {
        return fail(format!("{path} 里没有可回放的事件"));
    }
    // CAPE 外壳带 api_coverage；纯 JSONL 没有。未知时按 0 保守降置信并明确告知，
    // 而不是默默给出一个看起来很确定的高置信结论。
    let coverage = opt_value(args, "--coverage")
        .and_then(|s| s.parse::<i64>().ok())
        .or_else(|| {
            text.contains("\"api_coverage\":")
                .then(|| json_i64(&text, "api_coverage"))
        })
        .unwrap_or_else(|| {
            eprintln!(
                "panopt: 轨迹不含 api_coverage，按 0（未知）保守降置信；可用 --coverage N 指定"
            );
            0
        })
        .clamp(0, 100) as u8;
    let rs = match panopt_analysis::rules::RuleSet::compile(panopt_analysis::rules::builtin_rules())
    {
        Ok(r) => r,
        Err(e) => return fail(format!("规则编译失败: {e}")),
    };
    let matches = rs.eval(&events);
    let v = panopt_analysis::score::score(&matches, coverage);
    println!(
        "{{\"replayed_events\":{},\"matches\":{},\"label\":\"{}\",\"confidence\":{},\
         \"score\":{},\"api_coverage\":{},\"attack\":{},\"evidence\":{}}}",
        events.len(),
        matches.len(),
        v.label.as_str(),
        v.confidence,
        v.score,
        coverage,
        str_list(&v.attack),
        v.evidence.len()
    );
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args_of(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn tmp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "panopt-cli-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        dir
    }

    fn fixture_dir() -> std::path::PathBuf {
        let dir = tmp_dir("fixtures");
        let d = dir.to_string_lossy().into_owned();
        assert_eq!(cmd_fixtures(&args_of(&["--out-dir", &d])), 0);
        dir
    }

    #[test]
    fn run_dispatch_help_version_and_usage_exit_codes() {
        assert_eq!(run(&[]), 64, "无参数必须是用法错误 64");
        assert_eq!(run(&args_of(&["help"])), 0);
        assert_eq!(run(&args_of(&["-h"])), 0);
        assert_eq!(run(&args_of(&["--help"])), 0);
        assert_eq!(run(&args_of(&["version"])), 0);
        assert_eq!(run(&args_of(&["-V"])), 0);
        assert_eq!(run(&args_of(&["--version"])), 0);
        assert_eq!(run(&args_of(&["--nope"])), 64, "未知 -- 选项走用法 64");
        assert_eq!(run(&args_of(&["scan"])), 64, "缺位置参数走用法 64");
        assert_eq!(run(&args_of(&["trace"])), 64);
        assert_eq!(run(&args_of(&["dump"])), 64);
        assert_eq!(run(&args_of(&["report"])), 64);
        assert_eq!(run(&args_of(&["coverage"])), 64);
        assert_eq!(run(&args_of(&["bench"])), 64);
        assert_eq!(run(&args_of(&["replay"])), 64);
        assert_eq!(run(&args_of(&["isolate"])), 64);
        assert_eq!(
            run(&args_of(&["scan", "/nonexistent/xyz"])),
            64,
            "读不到文件应 64"
        );
        assert_eq!(run(&args_of(&["--"])), 64);
    }

    #[test]
    fn scan_commands_cover_windows_linux_and_compat_path() {
        let dir = fixture_dir();
        let inj = dir
            .join("injection_windows.exe")
            .to_string_lossy()
            .into_owned();
        let lin = dir
            .join("injection_linux.elf")
            .to_string_lossy()
            .into_owned();
        assert_eq!(run(&args_of(&["scan", &inj])), 2);
        assert_eq!(run(&args_of(&["scan", &lin])), 2);
        assert_eq!(run(&args_of(&["scan", &inj, "--budget", "quick"])), 2);
        assert_eq!(run(&args_of(&["scan", &inj, "--budget", "research"])), 2);
        assert_eq!(run(&args_of(&["scan", &inj, "--force-emulate"])), 2);
        // 兼容模式：第一个参数不是子命令 ⇒ 当成文件路径。
        assert_eq!(run(&args_of(&[&inj])), 2);
        assert_eq!(run(&args_of(&[&inj, "quick"])), 2);
        // 非可执行格式必须 incomplete 且退出 3（红线：不完整绝不报 clean）。
        assert_eq!(run(&args_of(&["scan", "Cargo.toml"])), 3);
    }

    #[test]
    fn trace_dump_report_coverage_fixtures_and_bench_commands() {
        let dir = fixture_dir();
        let packed = dir
            .join("packed_windows.exe")
            .to_string_lossy()
            .into_owned();
        let pers = dir
            .join("persistence_windows.exe")
            .to_string_lossy()
            .into_owned();
        let inj = dir
            .join("injection_windows.exe")
            .to_string_lossy()
            .into_owned();

        // trace：cape + --out，jsonl 形式，以及带 --budget。
        let out = dir.join("t.cape.json").to_string_lossy().into_owned();
        assert_eq!(
            cmd_trace(&args_of(&[&packed, "--format", "cape", "--out", &out])),
            0
        );
        assert!(std::path::Path::new(&out).exists());
        assert_eq!(cmd_trace(&args_of(&[&packed, "--format", "jsonl"])), 0);
        assert_eq!(cmd_trace(&args_of(&[&packed, "--budget", "quick"])), 0);
        assert_eq!(cmd_trace(&args_of(&[&packed, "--format", "bogus"])), 64);

        // dump：带 --out-dir 与不带。
        let dd = dir.join("dumps").to_string_lossy().into_owned();
        assert_eq!(cmd_dump(&args_of(&[&packed, "--out-dir", &dd])), 0);
        assert_eq!(cmd_dump(&args_of(&[&packed])), 0);
        assert_eq!(cmd_dump(&args_of(&[&packed, "--budget", "quick"])), 0);

        // report：clean / malicious / 不完整 三路。
        assert_eq!(
            cmd_report(&args_of(&[&pers])),
            1,
            "persistence 判 suspicious（1）"
        );
        let clean = dir.join("clean_windows.exe").to_string_lossy().into_owned();
        assert_eq!(cmd_report(&args_of(&[&clean])), 0);
        assert_eq!(cmd_report(&args_of(&[&inj])), 2);
        assert_eq!(cmd_report(&args_of(&["Cargo.toml"])), 3);

        // coverage：--top 与默认 top。
        assert_eq!(cmd_coverage(&args_of(&[&inj, "--top", "5"])), 0);
        assert_eq!(cmd_coverage(&args_of(&[&inj])), 0);
        assert_eq!(cmd_coverage(&args_of(&[&inj, "--budget", "quick"])), 0);

        // fixtures：列表模式（不带 --out-dir）。
        assert_eq!(cmd_fixtures(&[]), 0);
        assert_eq!(cmd_fixtures(&args_of(&["--list"])), 0);

        // bench：iters 与默认。
        assert_eq!(cmd_bench(&args_of(&[&inj, "--iters", "1"])), 0);
        assert_eq!(cmd_bench(&args_of(&[&inj])), 0);
        assert_eq!(cmd_bench(&args_of(&[&inj, "--iters", "0"])), 0);
    }

    #[test]
    fn corpus_ledger_and_audit_cli_full_matrix() {
        let dir = tmp_dir("corpus");
        let man = dir.join("PANOC1.json").to_string_lossy().into_owned();
        let man2 = dir.join("PANOC2.json").to_string_lossy().into_owned();
        let samples = dir.join("samples").to_string_lossy().into_owned();

        // corpus --stats / --generate / --verify / --out-dir。
        assert_eq!(
            cmd_corpus(&args_of(&["--stats", "--count", "8", "--seed", "1"])),
            0
        );
        assert_eq!(cmd_corpus(&args_of(&["--stats"])), 0);
        assert_eq!(
            cmd_corpus(&args_of(&[
                "--generate",
                "8",
                "--seed",
                "1",
                "--manifest",
                &man,
                "--out-dir",
                &samples
            ])),
            0
        );
        assert!(std::path::Path::new(&man).exists());
        // 注意：同 seed/count 的一次 --generate（写 man）与另一次同参数生成（写 man2）
        // 会覆盖同一路径，所以两份清单必须分别用不同参数生成。
        assert_eq!(
            cmd_corpus(&args_of(&[
                "--generate",
                "4",
                "--seed",
                "2",
                "--manifest",
                &man2
            ])),
            0
        );
        assert_eq!(
            cmd_corpus(&args_of(&["--generate", "4", "--seed", "2"])),
            0,
            "默认 stdout"
        );
        // 验证 man 对应的 8 条语料（samples 目录）。
        assert_eq!(
            cmd_corpus(&args_of(&[
                "--verify",
                "--manifest",
                &man,
                "--dir",
                &samples
            ])),
            0
        );
        // 验证 man2（4 条）与 samples（8 条）不匹配 → 校验失败必须 exit 3。
        assert_eq!(
            cmd_corpus(&args_of(&[
                "--verify",
                "--manifest",
                &man2,
                "--dir",
                &samples
            ])),
            3
        );
        assert_eq!(
            cmd_corpus(&args_of(&[
                "--verify",
                "--manifest",
                &man,
                "--dir",
                "/nonexistent/dir"
            ])),
            64
        );
        assert_eq!(
            cmd_corpus(&args_of(&[
                "--verify",
                "--manifest",
                "/nonexistent/man.json"
            ])),
            64
        );
        assert_eq!(cmd_corpus(&args_of(&["--verify"])), 64, "缺 --manifest");
        assert_eq!(
            cmd_corpus(&args_of(&["--generate", "100001"])),
            64,
            "上限 100000"
        );

        // ledger：无 --manifest / 正常 / --out。
        assert_eq!(cmd_ledger(&[]), 64);
        assert_eq!(
            cmd_ledger(&args_of(&["--manifest", "/nonexistent/x.json"])),
            64
        );
        assert_eq!(cmd_ledger(&args_of(&["--manifest", &man])), 0);
        let out = dir.join("out.json").to_string_lossy().into_owned();
        assert_eq!(
            cmd_ledger(&args_of(&["--manifest", &man, "--out", &out])),
            0
        );
        assert!(std::path::Path::new(&out).exists());

        // 写一个坏清单，covered 失败分支。
        let badman = dir.join("bad.json").to_string_lossy().into_owned();
        std::fs::write(&badman, "{}").unwrap();
        assert_eq!(
            cmd_corpus(&args_of(&["--verify", "--manifest", &badman])),
            64
        );
        assert_eq!(cmd_ledger(&args_of(&["--manifest", &badman])), 64);

        // audit 错误分支。
        assert_eq!(cmd_audit(&[]), 64, "缺 --export/--verify/--replay");
        assert_eq!(cmd_audit(&args_of(&["--export"])), 64, "缺样本");
        assert_eq!(cmd_audit(&args_of(&["--export", "/nonexistent/x.exe"])), 64);
        assert_eq!(cmd_audit(&args_of(&["--verify"])), 64, "缺 --audit");
        assert_eq!(
            cmd_audit(&args_of(&["--verify", "--audit", "/nonexistent/a.json"])),
            64
        );
        assert_eq!(
            cmd_audit(&args_of(&["--replay", "--audit", "/nonexistent/a.json"])),
            64
        );
        let bad_audit = dir.join("bad-audit.json").to_string_lossy().into_owned();
        std::fs::write(&bad_audit, "not-json").unwrap();
        assert_eq!(
            cmd_audit(&args_of(&["--verify", "--audit", &bad_audit])),
            64
        );
        assert_eq!(
            cmd_audit(&args_of(&["--replay", "--audit", &bad_audit, &man])),
            64
        );
        assert_eq!(
            cmd_audit(&args_of(&["--replay", "--audit", &bad_audit])),
            64
        );
    }

    #[test]
    fn release_and_backend_verify_cli_error_paths() {
        let dir = tmp_dir("release-cli");
        // release：缺 --third-party 存在性 / 缺模式 / 缺 manifest / 缺 manifests。
        assert_eq!(
            cmd_release(&args_of(&[
                "--generate",
                "--third-party",
                "/nonexistent/tp.md"
            ])),
            64
        );
        assert_eq!(cmd_release(&args_of(&["--verify"])), 64, "缺 --manifest");
        assert_eq!(
            cmd_release(&args_of(&["--cross-check"])),
            64,
            "缺 --manifests"
        );
        let tp = dir.join("tp.md");
        std::fs::write(
            &tp, b"tp
",
        )
        .unwrap();
        let tp_arg = tp.to_string_lossy().into_owned();
        assert_eq!(
            cmd_release(&args_of(&[
                "--verify",
                "--manifest",
                "/nonexistent/m.json",
                "--third-party",
                &tp_arg
            ])),
            64
        );
        assert_eq!(
            cmd_release(&args_of(&[
                "--cross-check",
                "--manifests",
                "/nonexistent/m.json",
                "--third-party",
                &tp_arg
            ])),
            64
        );
        let bad = dir.join("bad.json");
        std::fs::write(&bad, "not-json").unwrap();
        let bad_arg = bad.to_string_lossy().into_owned();
        assert_eq!(
            cmd_release(&args_of(&[
                "--verify",
                "--manifest",
                &bad_arg,
                "--third-party",
                &tp_arg
            ])),
            64
        );
        assert_eq!(cmd_release(&[]), 64, "缺模式（但 third-party 可读）");

        // backend-verify：缺 --trace / --case / 文件不存在 / 失败路径。
        assert_eq!(cmd_backend_verify(&[]), 64);
        assert_eq!(cmd_backend_verify(&args_of(&["--trace", "x"])), 64);
        assert_eq!(
            cmd_backend_verify(&args_of(&["--case", "mov_add_halt"])),
            64
        );
        assert_eq!(
            cmd_backend_verify(&args_of(&[
                "--trace",
                "/nonexistent/pfbt",
                "--case",
                "mov_add_halt"
            ])),
            64
        );
        let pfbt = dir.join("OK1.pfbt");
        std::fs::write(&pfbt, emit_foreign_pfbt(256)).unwrap();
        let pa = pfbt.to_string_lossy().into_owned();
        assert_eq!(
            cmd_backend_verify(&args_of(&["--trace", &pa, "--case", "mov_add_halt"])),
            0
        );
        assert_eq!(
            cmd_backend_verify(&args_of(&[
                "--trace",
                &pa,
                "--case",
                "mov_add_halt",
                "--strict"
            ])),
            0
        );
        assert_eq!(
            cmd_backend_verify(&args_of(&["--trace", &pa, "--case", "no_such_case"])),
            64
        );
        let tampered = std::fs::read_to_string(&pfbt)
            .unwrap()
            .replace("rip=0x100009", "rip=0xdeadbeef");
        let bad_pfbt = dir.join("BAD1.pfbt");
        std::fs::write(&bad_pfbt, tampered).unwrap();
        let ba = bad_pfbt.to_string_lossy().into_owned();
        assert_eq!(
            cmd_backend_verify(&args_of(&["--trace", &ba, "--case", "mov_add_halt"])),
            3
        );
    }

    #[test]
    fn cpu_diff_subcommand_matches_pure_helpers() {
        let dir = tmp_dir("cpu-diff-cli");
        let cases = cmd_cpu_diff(&args_of(&["--emit-cases"]));
        assert_eq!(cases, 0);
        let foreign = cmd_cpu_diff(&args_of(&["--emit-foreign"]));
        assert_eq!(foreign, 0);
        assert_eq!(cmd_cpu_diff(&args_of(&[])), 0);
        assert_eq!(
            cmd_cpu_diff(&args_of(&["--inject", "--verbose", "--max-steps", "64"])),
            0
        );
        assert_eq!(cmd_cpu_diff(&args_of(&["--max-steps", "0"])), 0);
        let pfbt = dir.join("ok.pfbt");
        std::fs::write(&pfbt, emit_foreign_pfbt(256)).unwrap();
        let pa = pfbt.to_string_lossy().into_owned();
        assert_eq!(cmd_cpu_diff(&args_of(&["--foreign", &pa])), 0);
        assert_eq!(cmd_cpu_diff(&args_of(&["--foreign", &pa, "--strict"])), 0);
        assert_eq!(cmd_cpu_diff(&args_of(&["--foreign", "/nonexistent/x"])), 64);
        let bad = dir.join("not-utf8.pfbt");
        std::fs::write(&bad, [0xff, 0xfe, 0x00]).unwrap();
        let ba = bad.to_string_lossy().into_owned();
        assert_eq!(
            cmd_cpu_diff(&args_of(&["--foreign", &ba])),
            64,
            "非 UTF-8 必须拒绝"
        );
        assert_eq!(
            cmd_cpu_diff(&args_of(&["--foreign", &ba, "--classify"])),
            64
        );
        assert_eq!(cmd_cpu_diff(&args_of(&["--classify"])), 0);
        assert_eq!(cmd_cpu_diff(&args_of(&["--classify", "--inject"])), 1);
        assert_eq!(cmd_cpu_diff(&args_of(&["--foreign", &pa, "--classify"])), 0);
        // 简单坏 schema 必须 fail-closed（64）。
        let bad2 = dir.join("bad.pfbt");
        std::fs::write(&bad2, "PFBT0\nCASE x\n").unwrap();
        let b2 = bad2.to_string_lossy().into_owned();
        assert_eq!(cmd_cpu_diff(&args_of(&["--foreign", &b2])), 64);
    }

    #[test]
    fn fuzz_and_isolate_commands_cover_cli_paths() {
        assert_eq!(cmd_fuzz(&args_of(&["--iters", "1", "--seed", "7"])), 0);
        assert_eq!(
            cmd_fuzz(&args_of(&["--iters", "1", "--target", "parse"])),
            0
        );
        assert_eq!(
            cmd_fuzz(&args_of(&["--iters", "1", "--target", "bogus"])),
            64
        );

        // isolate：非 strict 路径以 std::env::current_exe() 作为 worker ——
        // 在 `cargo test` 里那是测试二进制而不是 panopt CLI（子进程会把 `scan`
        // 当测试过滤词退出 0），所以单元测试不断言「样本 → 判定」这一段；
        // 真子进程路径由 tests/sandbox.rs / tests/isolation.rs 用 CARGO_BIN_EXE_panopt 覆盖。
        // 这里只覆盖不依赖 spawn 成功与否的用法错误分支（两条都是 64，先于 spawn 返回）。
        let flags_only = |extra: &[&str]| -> i32 {
            let mut v = vec!["/nonexistent/x".to_string()];
            v.extend(extra.iter().map(|s| s.to_string()));
            cmd_isolate(&v)
        };
        assert_eq!(flags_only(&["--readonly-root"]), 64);
        assert_eq!(flags_only(&["--harden-writes"]), 64);

        // isolation-probe：直接输出 JSON 并退出 0。
        assert_eq!(cmd_isolation_probe(), 0);

        // drill-crash：无 mode / 非法 mode。
        assert_eq!(cmd_drill_crash(&[]), 64);
        assert_eq!(cmd_drill_crash(&args_of(&["--mode", "segv"])), 64);
    }

    #[test]
    fn split_cape_shell_into_objects() {
        let s = "{\"schema_version\":1,\"calls\":[{\"seq\":0,\"api\":\"A\"},{\"seq\":1,\"api\":\"B\"}]}";
        let parts = split_event_objects(s);
        assert_eq!(parts.len(), 2);
        assert_eq!(json_str(&parts[0], "api").as_deref(), Some("A"));
        assert_eq!(json_str(&parts[1], "api").as_deref(), Some("B"));
        assert_eq!(json_i64(&parts[1], "seq"), 1);
    }

    #[test]
    fn split_jsonl_and_escapes() {
        let s = "{\"api\":\"a\\\"b\",\"status\":\"attempted\",\"seq\":3}\n{\"api\":\"C\",\"status\":\"observed\"}";
        let parts = split_event_objects(s);
        assert_eq!(parts.len(), 2);
        assert_eq!(json_str(&parts[0], "api").as_deref(), Some("a\"b"));
        let e = event_from_json(&parts[1]).unwrap();
        assert!(e.observed);
    }

    #[test]
    fn positional_skips_option_values() {
        let a: Vec<String> = ["--budget", "quick", "sample.exe", "--out", "x"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(positional(&a).as_deref(), Some("sample.exe"));
    }

    #[test]
    fn positional_skips_top_option_value() {
        let a: Vec<String> = ["coverage", "--top", "5", "sample.exe"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(positional(&a[1..]).as_deref(), Some("sample.exe"));
    }

    #[test]
    fn exit_code_mapping_is_stable() {
        assert_eq!(exit_code(Label::Clean), 0);
        assert_eq!(exit_code(Label::Malicious), 2);
        assert_eq!(exit_code(Label::Incomplete), 3);
    }

    #[test]
    fn replay_restores_norm_tags_for_cross_platform_rules() {
        // Linux syscall 轨迹：原始名是 mmap/clone，靠 norm: 标签命中 Windows 侧规则。
        let mk = |seq: u64, api: &str, norm: &str| {
            let mut e = Event::new(seq, EventKind::Syscall, api);
            e.tags = vec!["cap:test".to_string(), format!("norm:{norm}")];
            e.cape_json()
        };
        let text = format!(
            "{{\"schema_version\":1,\"api_coverage\":100,\"calls\":[{},{},{}]}}",
            mk(0, "mmap", "VirtualAllocEx"),
            mk(1, "process_vm_writev", "WriteProcessMemory"),
            mk(2, "clone", "CreateRemoteThread"),
        );
        let events: Vec<Event> = split_event_objects(&text)
            .iter()
            .filter_map(|o| event_from_json(o))
            .collect();
        assert_eq!(events.len(), 3);
        assert!(events[0].tags.iter().any(|t| t == "norm:VirtualAllocEx"));
        assert_eq!(events[0].name, "mmap", "原始名不得被改写");
        let rs = panopt_analysis::rules::RuleSet::compile(panopt_analysis::rules::builtin_rules())
            .unwrap();
        assert_eq!(
            rs.eval(&events).len(),
            1,
            "轨迹 → 回放必须闭合，跨平台规则仍要命中"
        );
    }

    #[test]
    fn positional_skips_timeout_option_value() {
        let a: Vec<String> = ["--timeout-ms", "5000", "sample.exe"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(positional(&a).as_deref(), Some("sample.exe"));
    }

    #[test]
    fn positional_skips_strict_isolation_flag() {
        let a: Vec<String> = ["--strict-isolation", "--timeout-ms", "9", "sample.exe"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(positional(&a).as_deref(), Some("sample.exe"));
        assert!(a.iter().any(|x| x == "--strict-isolation"));
    }

    #[test]
    fn drill_crash_rejects_missing_or_unknown_mode() {
        assert_eq!(cmd_drill_crash(&[]), 64);
        let bad: Vec<String> = ["--mode", "segv"].iter().map(|s| s.to_string()).collect();
        assert_eq!(
            cmd_drill_crash(&bad),
            64,
            "只允许 abort|panic 两种确定的崩溃方式"
        );
    }

    #[test]
    fn isolation_probe_output_is_parseable_by_the_same_schema() {
        use panopt_sdk::isolation::IsolationStatus;
        let json = panopt_sdk::isolation::inspect_self().to_json();
        let parsed = IsolationStatus::from_json(&json).expect("自检 JSON 必须能被父进程解析");
        assert_eq!(parsed.platform, std::env::consts::OS);
        assert!(!parsed.network_blocked, "未加策略的 CLI 自身不应自报已被拦");
    }

    #[test]
    fn cpu_diff_json_is_stable_and_detects_injected_fault() {
        let clean = cpu_diff_json(false, false, 256);
        let injected = cpu_diff_json(true, false, 256);
        assert_eq!(clean, cpu_diff_json(false, false, 256));
        assert!(
            clean.contains("\"diffs\":0,\"equal\":true,\"reports\":"),
            "干净对照的顶层字段必须是 diffs=0 / equal=true"
        );
        assert!(
            injected.contains("\"equal\":false,\"reports\":"),
            "注入偏差后顶层必须变成 equal=false"
        );
        assert!(injected.contains("fault-injected-x86_64"));
    }

    #[test]
    fn cpu_diff_foreign_roundtrip_and_tamper() {
        let pfbt = emit_foreign_pfbt(256);
        assert!(pfbt.starts_with("PFBT1\n"));
        // 0.57.0：case 从 110 扩到 112（2 个覆盖 VEX FMA3 的 case）。
        // 0.58.0：case 扩到 113（+ vex_fma3_addsub 覆盖 VFMADDSUB/VFMSUBADD）。
        // 0.59.0：case 扩到 114（+ x87_fpu_subset 覆盖 x87 80 位栈/控制字/四则/转换）。
        // 0.60.0：case 扩到 115（+ x87_fpu_cmp 覆盖比较/条件码/FILD/FIST/FISTTP）。
        // 0.61.0：case 扩到 118（+ avx_vex128_fp/int/convert 覆盖 AVX VEX.128 子集）。
        // 0.62.0：case 扩到 119（+ avx_vex256_fp 覆盖 AVX VEX.256 YMM 高半读写）。
        // 0.63.0：case 扩到 120（+ fma3_ymm_packed 覆盖 FMA3 的 YMM 形态 VEX.256）。
        // 0.69.0：case 扩到 126（+ avx2_extend 覆盖 AVX2 窄到宽符号/零扩展搬移）。
        // 0.70.0：case 扩到 127（+ avx2_intmul 覆盖 AVX2 整数乘加/水平减法/符号/绝对值/舍入乘法）。
        // 0.71.0：case 扩到 128（+ avx2_minmax 覆盖 AVX2/SSE4.1 有符号/无符号整数极值）。
        // 0.72.0：case 扩到 129（+ avx512_fp_arith 覆盖 EVEX/AVX-512 128/256 位打包浮点算术）。
        // 0.75.0：case 扩到 132（+ avx512_opmask_logic 覆盖 AVX-512 opmask 逻辑/测试族）。
        // 0.80.0：case 扩到 137（+ avx512_ext_regs 覆盖 EVEX 扩展寄存器 xmm/ymm/zmm16..31）。
        // 0.82.0：case 扩到 139（+ avx512_scalef_er 覆盖 EVEX map=0F38 VSCALEF* 与 {er}/{sae} 静态舍入）。
        assert_eq!(pfbt.matches("\nCASE ").count(), 139);

        let clean = cpu_diff_foreign_json(&pfbt, false, false, 256).expect("PFBT 往返必须可导入");
        assert!(clean.contains("\"diffs\":0,\"equal\":true,\"reports\":"));
        let strict = cpu_diff_foreign_json(&pfbt, true, false, 256).expect("严格档也应可导入");
        assert!(strict.contains("\"diffs\":0,\"equal\":true,\"reports\":"));

        let tampered = pfbt.replace("rip=0x100009", "rip=0xdeadbeef");
        let bad = cpu_diff_foreign_json(&tampered, false, false, 256).expect("篡改后仍是合法 PFBT");
        assert!(bad.contains("\"equal\":false,\"reports\":"));
        assert!(cpu_diff_foreign_json("PFBT0\nCASE x\n", false, false, 256).is_err());
    }

    #[test]
    fn cpu_diff_classify_archives_strict_diffs_and_flags_needs_review() {
        // 内置解释器自比：严格档 diffs=0 ⇒ 全部差异都有结论（空集），accepted=true。
        let clean = cpu_diff_classify(None, false, false, 256).expect("内置严格档归档");
        assert!(clean.1, "无差异时 accepted 必须为 true");
        assert!(
            clean
                .0
                .contains("\"needs_review\":0,\"accepted\":true,\"cases\":["),
            "归档 JSON 顶层字段顺序必须稳定"
        );

        // 注入故障：客户机可见语义差异 ⇒ NeedsReview ⇒ accepted=false。
        let injected = cpu_diff_classify(None, true, false, 256).expect("注入归档");
        assert!(!injected.1, "注入的语义差异必须有人工结论，不得自动放行");

        // 外部轨迹篡改 RIP：严格档差异被归档，RIP 差异归 NeedsReview。
        let pfbt = emit_foreign_pfbt(256);
        let tampered = pfbt.replace("rip=0x100009", "rip=0xdeadbeef");
        let foreign = cpu_diff_classify(Some(&tampered), false, false, 256)
            .expect("外部严格档归档必须可导入");
        assert!(
            !foreign.1,
            "RIP 篡改属于客户机可见语义差异，必须 NeedsReview"
        );

        // 错误 schema 必须 fail-closed。
        assert!(cpu_diff_classify(Some("PFBT0\nCASE x\n"), false, false, 256).is_err());
    }

    #[test]
    fn isolate_timeout_reports_incomplete_in_canonical_schema() {
        use panopt_core::verdict::Verdict;
        let mut v = Verdict::clean();
        v.mark_incomplete("isolated_worker_timeout");
        let r =
            panopt_sdk::report::Report::minimal(v, "isolated".into(), "isolated_worker_timeout");
        let json = r.to_json();
        assert!(json.contains("\"label\":\"incomplete\""));
        assert!(json.contains("\"incomplete_reason\":\"isolated_worker_timeout\""));
        assert!(json.contains("\"complete\":false"));
        assert_eq!(exit_code(r.verdict.label), 3);
    }

    #[test]
    fn corpus_manifest_json_roundtrip_and_verify() {
        let (m, files) = panopt_sdk::corpus::CorpusManifest::generate(2026, 36);
        let json = m.to_json();
        let parsed = serde_parse_manifest(&json).expect("自家清单必须能解析");
        assert_eq!(parsed, m, "解析后必须与原文逐字段一致");
        assert!(parsed.verify(&files).all_match);

        // 篡改一个字节：verify 必须失败（门禁不是恒真）。
        let mut bad = files.clone();
        bad[2].1[0] ^= 0xff;
        assert!(!parsed.verify(&bad).all_match);

        // 拒绝伪造成分：把 synthetic_only 改成 false。
        let forged = json.replace("\"synthetic_only\":true", "\"synthetic_only\":false");
        assert!(serde_parse_manifest(&forged).is_err());
        // 拒绝错 schema。
        let wrong = json.replace("PANOC1", "PANOC0");
        assert!(serde_parse_manifest(&wrong).is_err());
    }

    #[test]
    fn corpus_stats_json_is_stable() {
        let (m, _) = panopt_sdk::corpus::CorpusManifest::generate(7, 24);
        assert_eq!(m.stats(), m.stats());
        assert!(m.stats().contains("\"synthetic\""));
        assert!(m.stats().contains("\"windows\"") && m.stats().contains("\"linux\""));
    }

    #[test]
    fn backend_verify_gates_main_path_with_pfbt() {
        let pfbt = emit_foreign_pfbt(256);
        let (json, ok) = backend_verify_json(&pfbt, "mov_add_halt", false).expect("见证可执行");
        assert!(ok);
        assert!(json.contains("\"witness_ok\":true"));
        assert!(json.contains("\"complete\":true"));

        let tampered = pfbt.replace("rip=0x100009", "rip=0xdeadbeef");
        let (bad_json, ok) =
            backend_verify_json(&tampered, "mov_add_halt", false).expect("篡改轨迹仍合法");
        assert!(!ok);
        assert!(bad_json.contains("\"witness_ok\":false"));
        assert!(bad_json.contains("rip"));
    }

    #[test]
    fn ledger_report_from_corpus_is_honest() {
        let (m, _) = panopt_sdk::corpus::CorpusManifest::generate(2026, 36);
        let json = m.to_json();
        let parsed = serde_parse_manifest(&json).expect("自家清单必须能解析");
        let ledger =
            panopt_sdk::ledger::Ledger::from_synthetic_corpus(&parsed).expect("合成清单必须可准入");
        ledger.validate().expect("账本自检必须通过");
        let report = ledger.report();
        assert_eq!(report.synthetic_samples, 36);
        assert_eq!(report.scored, 0);
        assert!(!report.metrics_available);
        assert!(report.to_json().contains("\"metrics_available\":false"));
    }

    /// 0.20.0：release CLI 的 generate/verify/cross-check 三段闭环，
    /// 用临时目录里的 THIRD_PARTY.md 模拟三平台各自看到的许可清单。
    #[test]
    fn release_generate_verify_and_cross_check_roundtrip() {
        use panopt_sdk::release::{third_party_hash, ReleaseManifest};
        let dir = std::env::temp_dir().join(format!("panopt-release-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let tp = dir.join("THIRD_PARTY.md");
        std::fs::write(&tp, b"panopt third party test\n").expect("写许可清单");
        let tp_arg = tp.to_string_lossy().into_owned();

        // generate：清单 canonical 且 golden 12 条。
        let gen = cmd_release(&["--generate".into(), "--third-party".into(), tp_arg.clone()]);
        assert_eq!(gen, 0);
        let manifest = ReleaseManifest::generate(&third_party_hash(b"panopt third party test\n"))
            .expect("生成清单");
        assert_eq!(manifest.golden.len(), 12);
        let mpath = dir.join("manifest.json");
        std::fs::write(&mpath, format!("{}\n", manifest.to_json())).expect("写清单");

        // verify：自家清单必须 ok:true / rc=0。
        let vpath = mpath.to_string_lossy().into_owned();
        let verify = cmd_release(&[
            "--verify".into(),
            "--manifest".into(),
            vpath.clone(),
            "--third-party".into(),
            tp_arg.clone(),
        ]);
        assert_eq!(verify, 0);

        // cross-check：三份相同清单必须 ok:true / rc=0。
        let list = format!("{vpath},{vpath},{vpath}");
        let cc = cmd_release(&[
            "--cross-check".into(),
            "--manifests".into(),
            list.clone(),
            "--third-party".into(),
            tp_arg.clone(),
        ]);
        assert_eq!(cc, 0);

        // 篡改 golden 后 verify 必须 rc=3。
        let mut tampered = manifest.clone();
        tampered.golden[0].fingerprint ^= 1;
        let badpath = dir.join("bad.json");
        std::fs::write(&badpath, format!("{}\n", tampered.to_json())).expect("写篡改清单");
        let bad = cmd_release(&[
            "--verify".into(),
            "--manifest".into(),
            badpath.to_string_lossy().into_owned(),
            "--third-party".into(),
            tp_arg.clone(),
        ]);
        assert_eq!(bad, 3);

        // 交叉核对混入篡改清单必须 rc=3。
        let cc_bad = cmd_release(&[
            "--cross-check".into(),
            "--manifests".into(),
            format!("{vpath},{}", badpath.to_string_lossy()),
            "--third-party".into(),
            tp_arg,
        ]);
        assert_eq!(cc_bad, 3);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 0.21.0：audit CLI 的 export → verify → replay 三段闭环，
    /// 并确认证据字段篡改后 verify 必须 rc=3（门禁不是恒真）。
    #[test]
    fn audit_cli_export_verify_replay_and_tamper_roundtrip() {
        use panopt_core::event::GuestOs;
        use panopt_os::fixtures::{self, SampleKind};

        let dir = std::env::temp_dir().join(format!("panopt-audit-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let sample = dir.join("sample.exe");
        std::fs::write(
            &sample,
            fixtures::build(SampleKind::Injection, GuestOs::Windows),
        )
        .expect("写合成样本");
        let sample_arg = sample.to_string_lossy().into_owned();
        let audit = dir.join("audit.json");
        let audit_arg = audit.to_string_lossy().into_owned();

        let exported = cmd_audit(&[
            "--export".into(),
            sample_arg.clone(),
            "--out".into(),
            audit_arg.clone(),
        ]);
        assert_eq!(exported, 0);
        let text = std::fs::read_to_string(&audit).expect("读审计清单");
        assert!(text.contains("\"schema\":\"PANOPT-AUDIT1\""));
        assert!(text.contains("\"report_fingerprint\":\"0x"));

        let verified = cmd_audit(&["--verify".into(), "--audit".into(), audit_arg.clone()]);
        assert_eq!(verified, 0);

        let replayed = cmd_audit(&[
            "--replay".into(),
            "--audit".into(),
            audit_arg.clone(),
            sample_arg.clone(),
        ]);
        assert_eq!(replayed, 0);

        let tampered = text.replacen(
            "\"api\":\"process_injection_chain\"",
            "\"api\":\"process_injection_chain_tampered\"",
            1,
        );
        assert_ne!(tampered, text, "必须找到证据锚点");
        let bad = dir.join("tampered.json");
        let bad_arg = bad.to_string_lossy().into_owned();
        std::fs::write(&bad, tampered).expect("写篡改清单");
        let rc = cmd_audit(&["--verify".into(), "--audit".into(), bad_arg]);
        assert_eq!(rc, 3, "篡改证据字段必须被 audit --verify 拒绝");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 0.23.0 / WP3.3：rules CLI 的 lint / fingerprint / coverage / replay 四段闭环。
    ///
    /// 重点是 fail-closed：外部规则集写错（单事件规则）或改了判定（删掉注入链），
    /// 退出码必须是 3，而不是「照常跑完并输出 0」。
    #[test]
    fn rules_cli_lints_and_replays_with_fail_closed_exit_codes() {
        use panopt_sdk::ruleset;

        let dir = std::env::temp_dir().join(format!("panopt-rules-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("建临时目录");

        // 1. 内置规则集：四模式都必须过。
        let out = dir.join("builtin.rules");
        let out_arg = out.to_string_lossy().into_owned();
        assert_eq!(
            cmd_rules(&[
                "--fingerprint".into(),
                "--lint".into(),
                "--coverage".into(),
                "--replay".into(),
                "--out".into(),
                out_arg.clone(),
            ]),
            0
        );
        let text = std::fs::read_to_string(&out).expect("读规则输出");
        assert!(text.contains("PANOPT-RULES1"));
        assert!(text.contains("\"ok\":true"));
        assert!(text.contains("# fingerprint "));

        // 2. 外部规则集：单事件规则必须被 lint 拒（exit 3）。
        let single = dir.join("single.rules");
        std::fs::write(
            &single,
            format!(
                "{}\nprocess_injection_chain|defense-evasion|3|90|3|VirtualAllocEx|T1055|E1055\n",
                ruleset::SCHEMA
            ),
        )
        .expect("写单事件规则集");
        let single_arg = single.to_string_lossy().into_owned();
        assert_eq!(
            cmd_rules(&["--from".into(), single_arg.clone(), "--lint".into()]),
            3,
            "单事件规则必须 fail-closed"
        );

        // 3. 外部规则集：删掉注入链规则必须被回放拒（exit 3）。
        let mut drifted = panopt_analysis::rules::builtin_rules();
        drifted.retain(|r| r.name != "process_injection_chain");
        let drift = dir.join("drift.rules");
        std::fs::write(&drift, ruleset::to_text(&drifted)).expect("写漂移规则集");
        let drift_arg = drift.to_string_lossy().into_owned();
        assert_eq!(
            cmd_rules(&["--from".into(), drift_arg.clone(), "--replay".into()]),
            3,
            "删规则导致的判定漂移必须 fail-closed"
        );

        // 4. 非法 schema 必须报错（exit 64），不能当成空规则集放行。
        let bogus = dir.join("bogus.rules");
        std::fs::write(&bogus, "NOT-A-RULESET\n").expect("写非法规则集");
        let bogus_arg = bogus.to_string_lossy().into_owned();
        assert_eq!(
            cmd_rules(&["--from".into(), bogus_arg, "--lint".into()]),
            64
        );

        // 5. 没有任何模式时必须报错，而不是静默返回 0。
        assert_eq!(cmd_rules(&[]), 64);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
