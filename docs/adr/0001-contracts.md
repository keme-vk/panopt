# ADR 0001 · 冻结三份公开契约

- **状态**：Accepted（P1 冻结，0.2.0～0.13.0 仍有效，零改动；0.9.0 的 `Report::to_json()` 追加 `evidence`、0.10.0 新增 `fuzz` 模块、0.11.0 升级 ABI 真桩、0.12.0 新增 `coverage` 模块与 `panopt coverage`、0.13.0 扩展 ABI 识别面元数据，均属 Rust JSON 视图 / 内部模拟语义 / 独立模块增量，不改 C ABI / `PanoptResult` 布局）
- **日期**：2026-11-10（0.2.0 复核：2026-11-11）
- **对应步骤**：实施计划 S0.6 / P1

## 背景

PANOPT 的核心风险不在「能不能跑起来」，而在「后端换了几轮之后，上层研究和外部工具链还能不能
原样复用」。P2 起要把骨架解析换成真实 PE/ELF 解析，P3 起要接真实 CPU / OS ABI 后端，P5 起要
加 Python / C 绑定 —— 如果每次都改公开契约，45 条契约测试就得反复重写，回归真值也随之漂移。

## 决策

在 P1 一次性冻结三份契约，**后续只增不删**：

1. `panopt-core::event::Event` —— 统一事件流与 CAPE JSON 导出。
   字段只增不删，新增字段带默认值；`schema_version` 随不兼容变更递增，回放器按版本分派。
2. `panopt-core::verdict::Verdict` —— 标签 / 置信度 / 证据链 / API 覆盖率。
   `mark_incomplete` 不得丢弃已收集的证据，语义由单测锁死。
3. `capi::PanoptResult` 与 `panopt_scan` / `panopt_version` —— C ABI。
   独立 `PANOPT_ABI_VERSION`；结构体保留 `reserved` 字段；破坏性变更升主版本并换符号名，
   绝不就地改布局。

配套决策：

- `Emulator` trait 只强制 `run()`，`run_full*` 提供默认实现。**新增能力走默认方法**，
  老实现（含测试用的 `NullEmulator` / `ScriptedEmulator`）零改动继续工作。
- `RuleSet::compile` 在启动期校验规则元数据，不合法规则**直接拒绝加载**，不静默降级。
- 产品构建 `panic = "abort"`，C ABI 内不做 `catch_unwind`（虚假安全感）；崩溃隔离由
  `sandbox::run_isolated` 的 worker 进程边界负责（0.2.0 落地）。

## 后果

**正面**：0.1.0 → 0.2.0 的迭代（新增 sandbox 模块、golden 门禁、isolate 子命令、独立
`panopt-capi` cdylib 门面）没有改动任何一份公开契约，P1 的 45 条契约测试原样复用；后端从
`NullEmulator` 换到 `RealEmulator` 时同样如此。

**0.2.0 关于 C ABI 的一处结构性调整（不构成契约变更）**：为满足 `cargo test --all-targets
--release` 能同时编译 `rlib` 与 `cdylib`（cargo#6313 同名输出冲突），把 `#[no_mangle]`
导出符号从 `panopt-sdk` 下沉到独立的 `panopt-capi` crate（纯 `cdylib`），`panopt-sdk`
回归纯 `rlib`。C 侧可见的 `panopt_scan` / `panopt_version` 名字、参数、`PanoptResult`
`#[repr(C)]` 布局、错误码 `ERR_NULL` / `ERR_LEN` **逐字节不变**（已由 `nm -D` 与
`panopt-capi` 单测验证）。因此 `PANOPT_ABI_VERSION` 保持 1.0.0，不随 workspace 版本
升到 0.2.0 —— 这正是「C ABI 独立版本」规则的实际用例。Rust 侧 `panopt_sdk::capi`
模块与其单测保留，仅在门面层转发。

**负面**：字段只增不删意味着结构体可能缓慢膨胀；`Event` 的 CAPE JSON 必须手工维护
`schema_version` 兼容分支，不能靠 serde 自动派生。这是刻意的取舍——可复核性优先于便利。

## 变更规则

任何触及这三份契约的 PR 必须：① 附 ADR 修订或新 ADR；② 规则/事件模型变更需 2 人评审；
③ 黄金轨迹 diff 为空或附评审批准的 diff 理由；④ CHANGELOG 标注 ABI / schema 版本变化。
