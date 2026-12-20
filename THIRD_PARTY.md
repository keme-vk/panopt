# 第三方依赖与许可清单 · THIRD_PARTY

> 最后核对：2026-12-09（0.27.0 / S7.1）。对应当前 `Cargo.toml` / `Cargo.lock`。本文件是发布流程 S7.1 的交付物，
> 每次引入或移除依赖都必须同步更新，并在 CHANGELOG 里记录许可影响。

## 1. 当前状态：零外部 crate 依赖

`panopt-core` / `panopt-cpu` / `panopt-analysis` / `panopt-os` / `panopt-sdk` / `panopt-capi` 六个 crate
**只依赖 Rust 标准库 `std`**，工作区内部依赖均为自研 `panopt-*` crate。因此：

- 无供应链传递依赖，`cargo build` 可离线复现；
- MIT OR Apache-2.0 双许可覆盖全部自研代码，闭源分发**不触发**任何 GPL 义务；
- 解析器、解释器、加载器、ABI 桩全部自研，没有「仅可信输入」类库被暴露给任意样本。
- **0.4.0 复核**：隔离基线通过 `extern "C"` 直接调用进程自带的 libc
  （`prctl` / `setrlimit` / `getrlimit` / `unshare` / `socket` / `getuid` / `getgid` /
  `setuid` / `setgid` / `syscall` / `open` / `unlink` / `close`），**没有引入 `libc` /
  `nix` / `libseccomp` 等 crate**；`Cargo.lock` 仍只含工作区内部 crate，零外部依赖结论不变。
  0.4.0 新增的 `close_range` 走 `syscall(436, ...)`，`CLOSE_RANGE_CLOEXEC` / syscall 号 /
  open flags 全部对照内核头文件手写并用单测钉死，不因此产生任何链接依赖。
- **0.5.0 复核**：只读根只新增 `mount` / `access` 两个 `extern "C"` libc 直调，
  `CLONE_NEWNS` / `MS_*` / `EROFS` / `W_OK` 常量对照 `linux/sched.h` / `linux/mount.h` /
  `asm-generic/errno-base.h` / `unistd.h` 手写并由单测钉死；`/dev/shm` 只是运行时路径选择，
  不产生任何链接依赖。`Cargo.lock` 仍只含工作区内部 6 个 crate、`source =` 行 0 条，
  零外部依赖结论不变。
- **0.6.0 复核**：写家族 fd 收口继续复用 0.3.0 的 `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER)`
  与手写 classic-BPF 静态数组，只新增 7 个 syscall 号和 `WRITE_FD_DENY` 常量；
  `fd_write_probe()` 只新增 `pipe` / `write` 两个 `extern "C"` 直调，`EPERM` / `O_*` 常量
  手写并由单测钉死。没有引入 `libseccomp` / `libc` / `nix` crate，`Cargo.lock` 的
  `source =` 行仍为 0 条。
- **0.7.0 复核**：`REG-001`～`REG-009` 只新增 9 条 `reg_NNN_*` 锚点测试与一份缺陷索引，
  没有新增运行时代码路径、FFI 或依赖；workspace 升 `0.7.0` 仍不影响独立 C ABI 版本。
  `cargo-llvm-cov` 仅用于 CI 覆盖率门禁，不作为 SDK 运行时/链接依赖。
- **0.8.0 复核**：ABI 覆盖分层与 API/syscall 表扩展只改 Rust 内部元数据与
  `panopt-analysis` 的规则常量，没有新增 FFI、外部 crate 或运行时依赖；
  `Cargo.lock` 的 `source =` 行仍为 0 条。workspace 升 `0.8.0` 仍不影响独立 C ABI 版本
  （`panopt_version() == 0x000100`）。
- **0.9.0 复核**：Python 研究层（`python/panopt/`）只用 Python **标准库**
  （`ctypes` / `subprocess` / `json` / `dataclasses` / `unittest`），**零 pip 依赖**；
  按 ADR 0007 明确不引入 PyO3 / maturin（避免编译链与供应链成本）。
  Rust 侧只在 `Report::to_json()` 追加 `evidence` 数组，无新增 FFI/外部 crate；
  `Cargo.lock` 的 `source =` 行仍为 0 条。workspace 升 `0.9.0` 不影响独立 C ABI 版本。
- **0.10.0 复核**：确定性 fuzz 内核（`panopt_sdk::fuzz`）为纯 `std` 实现
  （xorshift PRNG + 变异算子 + `catch_unwind`），**不引入 `libfuzzer-sys` / nightly**
  （ADR 0008）；无新增 FFI、外部 crate 或运行时依赖，`Cargo.lock` 的 `source =`
  行仍为 0 条。workspace 升 `0.10.0` 不影响独立 C ABI 版本。
- **0.11.0 复核**：ABI 真桩升级（`abi` / `emulation` / `environment`）只使用 `std` 与自研 crate，
  新增的句柄表 / VFS 删除 / 注册表删除均为纯内存 `BTreeMap` 操作（ADR 0009）；
  **无 FFI、外部 crate 或运行时依赖**，`Cargo.lock` 的 `source =` 行仍为 0 条。
  workspace 升 `0.11.0` 不影响独立 C ABI 版本（`panopt_version() == 0x000100`）。
- **0.12.0 复核**：覆盖率缺口报表（`coverage` / `Engine::coverage_report` / `panopt coverage`）
  只使用 `std` 与自研 crate，缺口聚合为 `BTreeMap` 与手写 JSON；不引入 serde / 外部 crate，
  **无 FFI 或运行时依赖**，`Cargo.lock` 的 `source =` 行仍为 0 条。
  workspace 升 `0.12.0` 不影响独立 C ABI 版本（`panopt_version() == 0x000100`，ADR 0010）。
- **0.13.0 复核**：ABI 识别面扩展只新增静态元数据项与紧凑 `macro_rules!` 构造器，
  只用 `std` 与自研 crate；不引入外部 crate、FFI、运行时依赖或新的能力标签，
  `Cargo.lock` 的 `source =` 行仍为 0 条。workspace 升 `0.13.0` 不影响独立 C ABI 版本
  （`panopt_version() == 0x000100`，ADR 0011）。
- **0.14.0 复核**：CPU 后端差分骨架只用 `std` 与自研 crate（FNV-1a 摘要自实现），
  不链接 icicle-emu / Unicorn / WHP，也不引入任何 emulator crate；`CpuBackend` trait
  与 C ABI 门面零改动，`Cargo.lock` 的 `source =` 行仍为 0 条。ADR 0012 明确真后端
  未来若采用 GPL 组件，必须走「独立进程 + 离线对照 + 分离分发」，不得进主产物。
- **0.15.0 复核**：PFBT v1（`panopt_cpu::foreign`）只用 `std` 与自研 crate，手写行协议解析
  与 JSON，不引入 serde / 外部 crate / FFI。Unicorn 2.1.4（`unicorn` pip 包，**GPL-2.0** 许可）
  **仅用于离线对照桥 `differential/unicorn_bridge.py`**：独立 Python 进程、不进 Cargo workspace、
  不被 `cargo test` 依赖、不链接进 `rlib` / `cdylib` / CLI / Python 主包（`python/`）；它只在
  CI Gate 3h 与研究对照时临时 `pip install`。`Cargo.lock` 的 `source =` 行仍为 0 条，
  `CpuBackend` trait 与 C ABI 门面零改动（ADR 0013）。这正面回应了 ADR 0012 的约束：
  真后端若采用第三方/GPL 组件，走「独立进程 + 文本协议 + 分离分发」，不进主产物。
- **0.16.0 复核**：新增 `panopt_cpu::conclusions` 与 CLI `--classify` 均为纯 `std` 自研实现，
  差异归档只消费 PFBT v1 文本与内置差分结果，不引入任何第三方 crate。差分 case 12→24 与
  REG-010 修复均在既有 crate 内完成。`Cargo.lock` 的 `source =` 行仍为 0 条，
  `CpuBackend` trait 与 C ABI 门面零改动，Unicorn 仍只在 CI Gate 3h 离线桥临时使用（ADR 0014）。
- **0.17.0 复核**：新增 `panopt_sdk::corpus` 的 SHA-256 为纯 `std` 自研实现（未用 `sha2` crate），
  清单 JSON 解析亦为手工解析（未用 `serde_json`）。语料全部来自 12 个内置合成 PoC 的确定性
  变异，**未引入、未下载任何真实样本**。`Cargo.lock` 的 `source =` 行仍为 0 条，C ABI 门面
  零改动（ADR 0015）。
- **0.18.0 复核**：新增 `panopt_sdk::ledger` 为纯 `std` 自研实现（BTreeMap / 手写稳定 JSON /
  复用 `corpus::sha256_hex`），未引入数据库、serde 或任何第三方 crate；账本只记录哈希与
  元数据，**未引入、未下载任何真实样本字节**。`Cargo.lock` 的 `source =` 行仍为 0 条，
  C ABI 门面零改动，Unicorn 仍只在 CI Gate 3h 离线桥临时使用（ADR 0016）。
- **0.19.0 复核**：新增 `panopt_cpu::replay::PfbtWitnessBackend` 与
  `panopt_os::Emulator::run_loaded_with_backend` 均为纯 `std` 自研泛型实现，只消费既有
  PFBT v1 文本与内置差分快照，未引入第三方 CPU 后端、库或 crate；`Cargo.lock` 的
  `source =` 行仍为 0 条，C ABI 门面零改动，Unicorn 仍只在离线桥临时使用（ADR 0017）。
- **0.20.0 复核**：新增 `panopt_sdk::release` 与 `panopt release` CLI 均为纯 `std` 自研实现，
  复用 `corpus::sha256`，JSON 解析为手写严格子集解析器，未引入 serde / 任何第三方 crate；
  三平台 CI（`ci.yml` 的 `release-smoke` / `release-crosscheck`、`release.yml`）只使用
  GitHub 官方 actions（checkout / toolchain / cache / upload-artifact / download-artifact /
  action-gh-release），这些 action 只在 CI 运行、不进入主产物、不改变 Rust 依赖图。
  `Cargo.lock` 的 `source =` 行仍为 0 条，C ABI 门面零改动。许可复核以 `Cargo.toml`
  的 `license = "MIT OR Apache-2.0"` 与 `THIRD_PARTY.md` 哈希为准；本仓库**无独立 LICENSE
  文件**，`release` 清单不编造该文件（ADR 0018）。

- **0.21.0 复核**：新增 `panopt_sdk::audit` 与 `panopt audit` CLI 均为纯 `std` 自研实现，
  复用 `corpus::sha256` 与 `release::report_fingerprint`，JSON 解析仍是手写严格子集解析器，
  未引入 serde / 签名库 / 任何第三方 crate；审计链只是完整性哈希链，**不是数字签名**，
  不依赖任何密码学服务或外部密钥。`Cargo.lock` 的 `source =` 行仍为 0 条，C ABI 门面零改动。
  许可复核以 `Cargo.toml` 的 `license = "MIT OR Apache-2.0"` 与 `THIRD_PARTY.md` 哈希为准；
  本仓库**无独立 LICENSE 文件**，`release` 清单不编造该文件（ADR 0019）。
- **0.22.0 复核**：导出入口点修复（`panopt-analysis::format` 的 `Export` 结构与
  `parse_pe_exports` 补 `AddressOfFunctions` / `AddressOfNameOrdinals` 解析、
  `panopt-os::loader` 的入口点构造、`fixtures::build_export_hidden_pe` 与
  `tests/entrypoints.rs`）全部为纯 `std` 自研实现，只读 PE 字节与自研 `Reader`，
  未引入任何第三方 crate / 解析库；CI 只新增一个 `cargo test` 步骤（Gate 3n），
  不引入新 action。`Cargo.lock` 的 `source =` 行仍为 0 条，C ABI 门面与
  `PanoptResult` 布局零改动。许可复核仍以 `Cargo.toml` 的
  `license = "MIT OR Apache-2.0"` 与 `THIRD_PARTY.md` 哈希为准（ADR 0020）。
- **0.23.0 复核**：规则 Detection as Code（`panopt_sdk::rules` 的 `PANOPT-RULES1` schema、
  `Rule` / `Match` 由 `&'static str` 改 owned `String`、规则集指纹、12 项 lint、
  ATT&CK / MBC 覆盖度、历史回放防静默失效 R12）全部为纯 `std` 自研实现，指纹复用
  `corpus::sha256`，JSON 仍是手写严格子集解析器，**未引入** `serde` / `regex` /
  `yara-x` / 任何规则引擎 crate；capa-rules 与 Falco rules 仍只按语义移植判据，
  **不随包分发规则原文**（见 §2）。`Cargo.lock` 的 `source =` 行仍为 0 条，
  C ABI 门面与 `PanoptResult` 布局零改动。许可复核仍以 `Cargo.toml` 的
  `license = "MIT OR Apache-2.0"` 与 `THIRD_PARTY.md` 哈希为准（ADR 0021）。
- **0.24.0 复核**：全入口点收口（`parse_pe_tls` 的回调 VA→RVA 归一化、
  `Export.forwarder: Option<String>` 与 `is_executable()`、纯序号导出按
  `AddressOfFunctions` 全量枚举、`tests/entrypoints.rs` 扩充）全部为纯 `std` 自研实现，
  只读 PE 字节与自研 `Reader`，**未引入** `goblin` / `object` / 任何 PE 解析库；
  转发器**只识别、绝不执行**，不因此产生任何对目标 DLL 的加载依赖。CI 只新增
  Gate 3p 一个 `cargo test` 步骤，不引入新 action。`Cargo.lock` 的 `source =` 行仍为 0 条，
  C ABI 门面与 `PanoptResult` 布局零改动（ADR 0022）。
- **0.25.0 复核**：环境欺骗可观测性与 triage 绕过修复（`SpoofConfig::is_builtin_spoofed` /
  `has_override`、`spoofed:builtin` / `spoofed:override` 标签细分、`Trace` →
  `EmulationDetail` → `SimOutput` → `Report` → `to_json` 三处计数贯穿、
  `parse::LOW_IMPORT_THRESHOLD` 3→8、`ScanOptions::force_emulate` 与
  `panopt scan --force-emulate`、`PANOPT-AUDIT1` 扩展三个 spoofed 字段、
  `tests/environment_spoof.rs`、CI Gate 3q）全部为纯 `std` 自研实现，**未引入**
  任何第三方 crate、配置库或 CLI 解析库（`--force-emulate` 用
  `args.iter().any(|a| a == "--force-emulate")` 手写识别）。环境欺骗只改写
  模拟环境内的返回值，不触碰宿主环境、不发起任何真实系统调用。
  `Cargo.lock` 的 `source =` 行仍为 0 条，C ABI 门面与 `PanoptResult` 布局零改动。
  许可复核仍以 `Cargo.toml` 的 `license = "MIT OR Apache-2.0"` 与
  `THIRD_PARTY.md` 哈希为准（ADR 0023）。
- **0.26.0 复核**：入口点调用约定建模（`loader::install_return_sentinel` 映射
  返回地址哨兵页、`Entrypoint::args` 逐入口点参数、`panopt_cpu::x86` 补齐
  `R8`–`R15` 命名常量、`emulation` 逐入口点写 RCX/RDX/R8、移除主入口点编造的
  伪 PEB 地址 `RDX = 0x7ffd_0000`、`fixtures` 新增 `ret` / `cmp` / `je` 发射能力
  与三个负样本、`tests/entrypoint_abi.rs`、CI Gate 3r）全部为纯 `std` 自研实现：
  哨兵页内容是单条 `hlt`，**不引入任何宿主调用、不发起任何真实系统调用**；
  参数取值只填规范明确规定的（TLS 回调的 `DllHandle` / `Reason` / `Reserved`），
  未知参数按零传递并在 notes 披露，**不引入**任何第三方 crate、ABI 库或配置库。
  `Cargo.lock` 的 `source =` 行仍为 0 条，C ABI 门面与 `PanoptResult` 布局零改动。
  许可复核仍以 `Cargo.toml` 的 `license = "MIT OR Apache-2.0"` 与
  `THIRD_PARTY.md` 哈希为准（ADR 0024）。
- **0.27.0 复核**：x86 指令覆盖补齐（`LEAVE` / `LOOP*` / `PUSHF` / `POPF` /
  串操作 `MOVS`·`CMPS`·`STOS`·`LODS`·`SCAS` 与 `REP`/`REPE`/`REPNE` /
  `XCHG` / `MOVSXD` / `MOVSX` / `BSWAP` / `IMUL` 三形式 / `MUL`·`DIV`·`IDIV` /
  `SETcc` / `CMOVcc` / `BT` 组 / `BSF`·`BSR` / `TEST r8,imm8`）、未实现 opcode
  报表与 CI Gate 3s 全部为纯 `std` 自研实现：串操作每次 `step()` 只处理一个
  元素、靠 `Exec::Repeat` 交还控制流给 `run()` 逐元素扣 fuel，**不发起任何
  真实系统调用、不访问宿主文件系统**；`REP` 的 `RCX=u64::MAX` 由既有预算
  护栏收口，不引入任何第三方 crate、ABI 库或配置库。
  `Cargo.lock` 的 `source =` 行仍为 0 条，C ABI 门面与 `PanoptResult` 布局零改动。
  许可复核仍以 `Cargo.toml` 的 `license = "MIT OR Apache-2.0"` 与
  `THIRD_PARTY.md` 哈希为准（ADR 0025）。

| 类别 | 组件 | 许可 | 用途 | 是否链接进主产物 |
|---|---|---|---|---|
| 语言运行时 | Rust `std` / `core` | MIT OR Apache-2.0 | 全部基础能力 | 是（语言自带） |
| 研究层 | Python 3 标准库（`ctypes`/`subprocess`/`json`/`dataclasses`/`unittest`） | PSF（Python 自带） | Python 研究层（0.9.0） | 否（独立包，零 pip 依赖） |
| 自研 crate | `panopt-*` ×6 | MIT OR Apache-2.0 | 引擎全部逻辑 | 是 |
| 构建工具 | `cargo` / `rustfmt` / `clippy` | MIT OR Apache-2.0 | 构建与静态检查 | 否 |
| CI 工具 | `cargo-llvm-cov`、`criterion`；fuzz 用纯 std 内核（0.10.0） | 见各自仓库 | 覆盖率 / 基准 / 模糊测试 | 否（仅测试期） |
| 离线对照 | `unicorn` pip 包 2.1.4（0.15.0） | **GPL-2.0** | Unicorn → PFBT v1 离线桥（`differential/unicorn_bridge.py`），独立进程真后端差分 | 否（独立 Python 进程，仅 CI Gate 3h / 研究对照） |

## 2. 计划引入但**尚未接入**的依赖（接入前须重新评估）

以下组件写在实施计划 P2–P7 里，当前代码**一个都没有引入**。列出许可是为了让「接入即触发的义务」
提前可见，而不是等到发布前才发现。

| 组件 | 许可 | 拟用阶段 | 用途 | 风险 / 义务 |
|---|---|---|---|---|
| `goblin` | MIT | P2 | 零拷贝 PE/ELF 解析 | 低；仍需保留自研上限校验 |
| `icicle-emu` | MIT / Apache-2.0 | P3 | JIT 后端、fuel 预算 | 低；替换 `CpuBackend` 实现，契约不变 |
| `yara-x` | BSD-3-Clause | P4 | 内存 dump 规则扫描 | 低 |
| capa-rules 语义 | Apache-2.0 | P4 | 组合规则判据 | 只移植语义，不随包分发规则原文 |
| Falco rules | Apache-2.0 | P4 | syscall 行为判据 | 同上 |
| `pyo3` + `maturin` | MIT / Apache-2.0 | P5 | Python 绑定 | **0.9.0 已用纯标准库 ctypes + CLI 替代并按 ADR 0007 归档，不再是当前路线**；保留此行仅为追溯 |
| `rayon` | MIT / Apache-2.0 | P5 | 批量并行 | 低；注意轨迹排序确定性 |
| `criterion` | MIT / Apache-2.0 | P6 | 性能基准 | 仅测试期 |
| `cargo-fuzz` / libFuzzer | Apache-2.0 / MIT | P6 | 模糊测试 | **0.10.0 已用纯 std 确定性 fuzz 内核替代并按 ADR 0008 归档，不再是当前路线**；真 libFuzzer 需 nightly |
| Unicorn（`unicorn` pip 2.1.4）/ Qiling / Sogen / CAPEv2 | Unicorn **GPL-2.0**（官方 COPYING / README 确认，非 BSD）；其余 **GPL-2.0 / GPL-3.0** | P6 | **离线对照基准与第二引擎** | Unicorn 已作 0.15.0 离线桥接入（见上表，独立进程）；Qiling / Sogen / CAPEv2 仍未接入，见下 |

## 3. GPL 边界（工程篇 §10 的落地条款）

- GPL 组件**仅**用于 L4 差分测试与离线对照流水线，**绝不链接进 SDK 主产物**
  （`rlib` / `cdylib` / CLI / Python 包）。它们以独立进程、独立仓库、独立 CI job 的形式存在。
- 自用、内部研究、开源分发：无额外义务。
- **闭源对外分发主产物时**：只要不携带 GPL 组件即无义务；一旦把对照工具打进同一分发包，
  GPL 义务复活，须改为分离分发或换成 MIT/Apache-2.0 的等价实现。
- 每次 release 前由 `S7.1` 复核本清单，并在 CHANGELOG 标注 `ABI_VERSION` 与规则版本。

## 4. 明确排除的组件

| 组件 | 许可 | 排除原因 |
|---|---|---|
| `object` crate | Apache-2.0 | README 自述面向**可信输入**、不适合恶意软件分析；内存安全 ≠ 抗 DoS |
| `libseccomp` / `nix` / `libc` crate | 各异 | 0.3.0 选择手写 classic-BPF + 直接 FFI，0.4.0 沿用（参数化 BPF / `close_range` FFI），0.5.0 沿用（`mount` / `access` FFI 与手写 `MS_*` 常量），0.6.0 沿用（第四套 BPF 数组 / `pipe` + `write` FFI 与手写 syscall 号），以保住「零外部 crate 依赖」这条 M2 门槛；若未来接入须重新评估许可与供应链 |

> 结论：当前交付物**可闭源分发**。真正的许可风险只出现在未来把 GPL 对照引擎打进分发包时，
> 已通过「离线对照 + 分离分发」在设计上规避。
