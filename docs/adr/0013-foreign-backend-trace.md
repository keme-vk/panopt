# ADR 0013：PFBT v1 外部后端轨迹协议与首次真后端差分

- 状态：Accepted（0.15.0）
- 日期：2026-11-30
- 关联：ADR 0001（契约冻结）、ADR 0012（CPU 后端差分骨架）、WP2.1

## 背景

ADR 0012 落了差分骨架，但左右两侧仍是内置解释器，`--inject` 只证明门禁会失败，
不构成"真后端已接入"的证据。WP2.1 要求真正把外部 CPU 模拟器（Unicorn / icicle-emu /
WHP）的执行结果与子集解释器对照。

直接把 emulator crate 链进 Cargo workspace 会破坏"零外部 crate 依赖"约束，也会让 C ABI /
`PanoptResult` 布局面临漂移风险。本轮采用**进程隔离 + 文本协议**：真后端在独立进程里跑，
把逐指令轨迹导出成可校验的文本，再由 PANOPT 差分框架导入对照。

## 决策

- 新增 **PFBT v1（PANOPT Foreign Backend Trace v1）**行协议，schema 标识 `PFBT1`。
  记录类型白名单：`PFBT1` / `BACKEND` / `CASE` / `INIT` / `STATE` / `END`。
  只解析白名单字段；未知行、未知字段、错误 schema、非法数值一律 fail-closed 报错，
  不静默跳过。
- `STATE` 同时携带指令前后状态：`INIT` 行给初始状态，后续每条 `STATE` 用"上一条的
  after"还原 before；这样外部后端只需导出 after 序列，PANOPT 侧即可重建完整差分快照。
- `prot` 用位和编码（read=4 / write=2 / exec=1）；页内容用 FNV-1a 摘要；`wx` / `smc`
  是本解释器专有研究信号，外部后端必须留空，填值即报错。
- 新增 `ComparisonProfile::{Strict, Semantic}`：严格档逐字段比较（保持 0.14.0 语义），
  用于同实现回归；语义档忽略真 CPU 必然不同但与客户机语义无关的字段——flags 未用位、
  RDTSC/CPUID 的原始值、R8–R15、written/executed/wx_reported 研究信号。
- `rdtsc_cpuid` 这个专门探测真 CPU 的 case，其 RAX/RBX/RCX/RDX 是 RDTSC/CPUID 的宿主相关
  输出，语义档按 case 声明跳过这些寄存器；严格档仍逐位比较。UD2 故障只比故障码
  （`UD2`），忽略解释器的中文诊断后缀。
- CLI 新增 `panopt cpu-diff --emit-cases`（导出 case 定义 JSON）、
  `--foreign <file> [--strict]`（导入外部轨迹并对照）。
- Unicorn 桥 `differential/unicorn_bridge.py` 是**离线对照工具**：不进 Cargo workspace、
  不被 `cargo test` 依赖、不链接进 `rlib` / `cdylib` / CLI / Python 包。依赖
  `pip install unicorn`（**GPL-2.0**；2026-12-19 核对官方 COPYING 修正，原文误记为 BSD），以独立进程读取 case、执行后输出 PFBT v1。

## 关键实现约束

- C ABI `PanoptResult` 布局与 `panopt_version() == 0x000100` 零改动（ADR 0001）；
  `Cargo.lock` 的 `source =` 行仍为 0 条，不引入任何外部 crate。
- `Report::to_json()`、G8 黄金轨迹、ABI 表规模 150/105、真桩 46/35 全部零漂移。
- PFBT 是差分输入协议，不进入 `Engine::scan()` 运行时路径，不影响任何安全判定。
- 未登记 case 不静默跳过，而是产出 `unknown_case` 差异并让整组 `equal:false`。

## 首次真后端实测

- Unicorn 2.1.4 跑完 12 个 case，输出 26456 字节 PFBT v1。
- **语义档：12/12 case 相等，`diffs:0`、`equal:true`**。
- 严格档：205 处差异，全部落在真 CPU 与子集解释器必然不同的字段（RDTSC/CPUID 值、
  flags 细节、诊断文本等），符合预期。
- 篡改外部轨迹的 RIP 后，语义档立即 `equal:false`，证明语义档不是恒真门禁。

## 边界

- 这是"外部真后端轨迹成功接入差分框架"，**不是** Unicorn 进入 SDK 主执行路径。真后端仍
  在独立 Python 进程，SDK 本身零外部依赖。
- 语义档跳过的是经过论证的宿主相关字段，不代表任意真后端都已验证正确；换其它后端时需
  复核 volatile 寄存器表与噪声字段清单。
- 12 个 case 覆盖已实现子集，不代表完整 x86-64 语义一致性；真实样本集差分仍未完成。

## 验收

- `cargo test -p panopt-cpu --lib foreign::` → 6 条全过（往返精确、篡改检测、未知 case
  不跳过、错误 schema/字段 fail-closed、语义档噪声通过、run_pair 严格档仍绿）。
- `cargo test -p panopt-cpu --lib differential::` → 9 条全过（新增 d9 语义档归一化）。
- CI Gate 3h：Unicorn 离线桥产出 PFBT，导入后语义档必须 12/12 相等；篡改必须被抓到。
