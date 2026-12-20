# ADR 0011：ABI 识别面扩展到 Windows 150+ / Linux 100+

- 状态：Accepted（0.13.0）
- 日期：2026-11-28
- 关联：ADR 0006（覆盖分层）、ADR 0009（真桩升级）、ADR 0010（缺口报表）、WP2.2

## 背景

0.8.0 建立 `EmulationTier` 三档，把「表内识别」与「真实模拟」拆开；0.11.0 把高价值调用
升级为真桩（Windows 46 / Linux 35）；0.12.0 用 Top-N 报表让缺口可度量。此时长期计划中
WP2.2 仍有一个明确门槛没有达成：**识别面 Windows ≥150 / Linux ≥100**。

此前表规模是 Windows 64 / Linux 65。若直接扩表而不加约束，很容易把「登记了名字」误写成
「模拟了副作用」；因此本轮把识别面与模拟面再次显式分开。

## 决策

- Windows API 表从 64 扩展到 **150**，新增 86 项全部落在 `Observed`；
- Linux syscall 表从 65 扩展到 **105**，新增 40 项全部落在 `Observed`；
- 真桩集合保持 **Windows 46 / Linux 35** 不变，不借扩表冲淡模拟深度；
- 新增项只使用已有 `cap:` 词汇，不新增能力标签、不新增 `norm:` 映射，
  因此 G8 黄金轨迹与 `Report::to_json()` 契约零漂移。

## 关键实现约束

- 新 API/syscall 不进入 `EMULATED_WINDOWS_API_IDS` / `EMULATED_LINUX_SYSCALL_NRS`，
  `windows_tier()` / `linux_tier()` 必须给出 `Observed`；
- 调用 `observed_api!` / `observed_syscall!` 时只产生事件与能力归因，返回中性值，
  不改 VFS / 注册表 / 句柄表 / 网络 sink / 进程表；
- 事件标签必须保留 `observed_only`，不得出现 `unimplemented`；
- G8 样本仍只命中真桩；Top-N 覆盖率报表不把新增 Observed 条目算作真桩；
- 表规模、tier 分布、代表性边界调用由 Gate 3f 钉死，防止后续「只加表不加语义」。

## 边界

- 这是**识别面**达标，不是模拟面终局。Windows ≥150 / Linux ≥100 只说明引擎认识这些调用
  并能给出能力归因；未模拟副作用的调用仍是 `Observed`。
- 真 CPU 后端、真实样本集、真 libFuzzer、三平台发布均不在本轮范围。
- Linux x86-64 表中历史条目存在少量编号与名称不完全对齐的情况；本轮不借扩表静默改写
  已有语义，避免破坏 G8 与真桩测试。该问题应作为独立缺陷回归处理。

## 验收

- `abi::tests::abi_recognition_reaches_013_milestone`：Windows ≥150、Linux ≥100，
  新增 id/nr 全为 `Observed`，真桩严格小于表规模；
- `emulation::tests::recognition_only_entries_emit_observed_events`：
  边界调用 `GetFullPathNameW` / `userfaultfd` 产出 `observed_only` 事件；
- Gate 3c/3d/3e/3f 联合通过，G8 零漂移，C ABI 仍 `0x000100`。
