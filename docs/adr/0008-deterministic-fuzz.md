# ADR 0008 · 确定性 fuzz：纯 std 内核替代 libFuzzer

- **状态**：Accepted（0.10.0 / H1-WP1.6 收口）
- **日期**：2026-11-26
- **决策者**：PANOPT 研发

## 背景

长期计划 M3 门槛④要求「真 `cargo-fuzz` 24h 0 panic」，H1/WP1.6 也把 fuzz 列为
唯一剩余项。0.1.0–0.9.0 一直用「256 组随机畸形 + 全截断前缀」作轻量替代
（`tests/integration.rs`），能挡住一类回归，但不是可点名、可复现、多入口的 fuzz 资产。

直接上 `cargo-fuzz` / libFuzzer 有三个硬障碍：

1. **零外部 crate 依赖是 M2 门槛**：libFuzzer 需 `libfuzzer-sys`，nightly +
   `-Z sanitizer`，把稳定工具链和依赖树分叉。
2. **CI 承载不了 24h**：门禁要分钟级反馈；24h 盲跑无法进 PR 流程。
3. **不可复盘**：覆盖率引导的随机种子难以在别人机器上逐字节重放。

## 决策

实现**确定性 fuzz 内核**（`panopt_sdk::fuzz`，纯 `std`，零依赖）：

- **PRNG**：xorshift64*，种子显式，同种子 ⇒ 同输入序列 ⇒ 可复现。
- **变异算子**：位翻转、字节替换、块复制（splice）、区间删除、区间插入；
  输入长度硬上限 `MAX_INPUT = 64 KiB`，先防自身 OOM。
- **种子语料**：空/极小输入、伪装 PE（MZ + 极值节数）、伪装 ELF（magic + 极值
  e_shnum/e_phnum）、全 0xff——逼解析器走深层与无符号饱和路径。
- **多入口**：`parse`（`parse_image`）、`reader`（Reader 全套读法）、
  `mem`（GuestMemory map/write/set_prot/read）、`cpu`（Cpu::run 32 步）、
  `engine`（`Engine::scan` + 不完整不报干净的断言）。
- **panic 捕获**：`catch_unwind(AssertUnwindSafe(...))`，逐条统计 `panics`。
- **可观测**：CLI `panopt fuzz --seed N --iters N --target all|...` 输出 JSON 汇总。

### 诚实边界（必须写进代码与文档，不只写注释）

- `catch_unwind` **只在 debug 测试构建有效**。release profile 是 `panic = "abort"`，
  那里捕获不到；因此 fuzz 只在测试 / CI 运行，**不作为运行时防线**。
  运行时防线仍是外层 worker 进程隔离（`sandbox`）。
- fuzz 0 panic 只证明「这些输入序列下不崩」，**不证明无 bug、不等于真后端验证**。
- 这不是覆盖率引导的 libFuzzer：不追 24h 形式，追的是「CI 可承载、种子可复现、
  多入口点名」的实质。M3 门槛④的「真 cargo-fuzz 24h」字面仍未达成。

## 后果

- 正面：G9 成为常驻门禁（多入口 × 多种子 0 panic + CLI 冒烟）；缺陷可在任意
 机器上按种子复现；零依赖门槛不破。
- 代价：无覆盖率引导，发现能力弱于 libFuzzer；需要真 24h 时仍须另起 ADR
  评估 nightly 工具链与依赖成本。
- 验收口径：`verify_100.sh` 中 fuzz 单测 6 + 集成测试 5 + CLI 5000×5 全 0 panic。
