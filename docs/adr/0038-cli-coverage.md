# ADR 0038：CLI 入口可测试性收口（`panopt.rs` 覆盖率 61.79% → 91.25% 行）

- 状态：Accepted
- 日期：2026-12-16
- 版本：0.40.0
- 相关：ADR 0018（发布清单）、ADR 0019（审计链）、ADR 0021（规则 DaC）、
  ADR 0025（x86 指令覆盖）、ADR 0037（SSE2 洗牌）、AC-48

## 背景

0.39.0 的全量审计（测试 + 审核，A–E 五项）把 `crates/panopt-sdk/src/bin/panopt.rs`
单独测了一遍：**行覆盖率 61.79%（575/1571 未覆盖）**，是全工作区覆盖率最低的
单文件。CI G6 门禁只要求**全工作区 ≥ 80%**，一个 1571 行的 CLI 入口把它拉低到
87.25%（0.27.0 实测），剩下的量全是「子命令分发 + 参数解析 + 退出码」——**恰好是
用户真正会按的键**。

根因不是写得烂，是**入口不可测**：

- `run(args: &[String], out: &mut impl Write) -> i32` 是唯一的测试缝，但它要求
  每个子命令都准备一个真实目录、真实样本、真实 `--out` 文件；
- 0.39.0 之前只有 3 个 CLI 测试（`corpus` / `ledger` / `backend-verify` 各 1）。
- 覆盖率不是虚荣指标：**未覆盖的分支里藏着一个真实的行为断言错误**——
  `persistence_windows.exe` 的 `cmd_report` 被判 **1（suspicious）** 而不是 0，
  这是按「干净样本必 0」的直觉写错的那行，只有真跑一遍才会暴露。

## 决策

### 1. 不重构 CLI，只补「缝」

不把 `panopt.rs` 拆成模块、不引入测试专用开关。新增两个本地辅助函数
（`#[cfg(test)]` 内）：

- `args_of(v: &[&str]) -> Vec<String>`：把 `&["scan", "x.exe"]` 转成调用形状；
- `tmp_dir(tag) -> PathBuf`：`temp_dir/panopt-cli-{tag}-{pid}-{nanos}`，
  **先 `remove_dir_all` 再 `create_dir_all`**，避免上一轮留下的脏文件让断言假绿。

`fixture_dir()` 调一次 `cmd_fixtures(--out-dir)` 生成 12 个样本，其余测试复用。

### 2. 7 条新测试，按子命令族分组

| 测试 | 覆盖 |
|---|---|
| `run_dispatch_help_version_and_usage_exit_codes` | `--help` / `--version` / 未知子命令 / 缺参数的退出码矩阵 |
| `scan_commands_cover_windows_linux_and_compat_path` | `scan` 的 Windows / Linux 样本与 `--compat` 路径 |
| `trace_dump_report_coverage_fixtures_and_bench_commands` | `trace` / `dump` / `report` / `coverage` / `fixtures` / `bench` |
| `corpus_ledger_and_audit_cli_full_matrix` | `corpus --generate/--verify/--stats`、`ledger`、`audit --export/--verify/--replay` |
| `release_and_backend_verify_cli_error_paths` | `release --generate/--verify`、`backend-verify` 的错误路径（缺文件 / 篡改） |
| `cpu_diff_subcommand_matches_pure_helpers` | `cpu-diff` 的 `--emit-cases` / `--foreign` / `--classify` 与纯函数结果一致 |
| `fuzz_and_isolate_commands_cover_cli_paths` | `fuzz` 固定种子、`isolate` 的参数守卫 |

### 3. 三条写测试时踩到的边界（如实登记）

- **`persistence_windows.exe` 判 `suspicious` 不是 `clean`**：`cmd_report` 返回 **1**。
  原断言写 0 是错的；改正后另加 `clean_windows.exe → 0` 作为对照，
  否则「两个样本都判 1」也能让测试通过。
- **`--generate` 同种子会覆盖同一 `man` 路径**：`corpus --generate 4 --seed 2`
  写成 4 条，与先前 8 条的 `samples/` 不匹配，`--verify` 必 exit 3。改为独立
  `man2` 文件，并**显式断言「man2 + 8 条 samples → 3」**作为负例（门禁不是恒真）。
- **`cmd_isolate` 在 `cargo test` 下不可用**：它取 `std::env::current_exe()`，
  在测试进程里那是测试二进制，子进程会把 `scan` 当过滤词退出 0/64 不定。
  因此只断言 `flags_only(&["--readonly-root"]) == 64` 与 `flags_only(&["--harden-writes"]) == 64`
  （`isolate` 的参数守卫），真正的子进程路径留给 `tests/sandbox.rs` / `tests/isolation.rs`。
  **不为了让 CLI 好测而改 `isolate` 的语义** —— 那是隔离措施，不是测试钩子。

## 后果

- 正面：`bin/panopt.rs` **61.79% → 89.49% 区域 / 91.25% 行**（0.39.0 基线 61.79% 行，
  575/1571 未覆盖）；全工作区 **87.94% → 90.85% 区域、90.74% 行**，
  CI G6 的 ≥ 80% 门禁从「勉强过」变成有富余；全量测试 **521 → 528**。
- 负面：新增 7 条测试使 `panopt` 单测 21 → 28；测试本身依赖临时目录，
  失败时会在 `temp_dir` 留残留（下次运行先清）。
- 边界：覆盖率数字来自 `cargo llvm-cov --workspace --all-targets`，
  **不是** CI 里每次都会跑的门禁（CI 只在 Linux job 上跑 G6）；
  87% 的行覆盖不等于「每条错误消息都被断言过」——断言的是**行为**（退出码 / 判定），
  不是逐字文案。

## 边界（如实登记）

- 未改动任何 CLI 子命令的语义、退出码约定或输出 JSON 形状；公开契约零改动。
- `isolate` 的子进程路径在 `cargo test` 下**不可测**，这是设计边界不是缺陷：
  隔离措施必须由真实子进程验证（`tests/isolation.rs` 18 条 + `tests/sandbox.rs` 5 条）。
- 覆盖率仍不是「无缺陷证明」：本 ADR 没有引用任何未见过的分支作为已测。

## 验证

- `cargo test --workspace --all-targets`：**528** 测试全绿（debug / release）。
- `cargo llvm-cov --workspace --all-targets`：区域 90.85% / 行 90.74%；
  `src/bin/panopt.rs` 89.49% 区域 / 91.25% 行。
- CI G6：全工作区 ≥ 80%、`panopt-core` ≥ 90%，常绿。
- 12 条 golden 判定逐字段零变化，`golden_digest=0x34c07b816b4d3943`；
  `release --verify ok:true`。
