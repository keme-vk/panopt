# ADR 0010：ABI 覆盖率缺口 Top-N 报表

- 状态：Accepted（0.12.0）
- 日期：2026-11-27
- 关联：ADR 0006（覆盖分层）、ADR 0009（真桩升级）、WP2.2

## 背景

0.8.0 引入 `EmulationTier` 后，轨迹能区分 `Emulated` / `Observed` / `Unknown`；0.11.0 又把
34 个高价值调用升成真桩。但缺口信息仍散落在两处：

1. `Trace.unimplemented` 只在 `notes` 中以 `未实现调用 X × N` 出现，无法按文件、批次聚合；
2. `observed_only` 只在事件标签里，没有与 Unknown 分开的 Top-N 排序。

这使 WP2.2「Top-N 缺失调用报表」无法验收，也无法回答「下一轮该补哪几个 API/syscall」。

## 决策

新增 `panopt_sdk::coverage` 模块，提供：

- `GapKind::{Unknown, Observed}`：未知编号与「已登记但缺副作用」分开统计；
- `CoverageReport`：总数、已知数、真桩/浅层/未知数、可合并的缺口表；
- `CoverageReport::merge()`：批量合并且 `complete` 取 AND，避免把不完整样本洗白；
- `to_json_with_top(Some(n))`：字段顺序固定、可逐字节 diff 的 Top-N 报表。

SDK 侧新增 `Engine::coverage_report(bytes, budget)`，CLI 侧新增 `panopt coverage <file> [--top N]`。

## 关键实现约束

- **精确编号随事件走**：`Unknown` 事件原本只有 `UnknownApi` / `unknown_syscall` 名字。
  0.12.0 给这类事件追加 `abi_unknown:api#N` / `abi_unknown:syscall#N` 标签，
  Top-N 可按编号聚合，不再把所有未知调用挤成一个桶。该标签只在 Unknown 分支产生，
  G8 样本全为真桩，因此轨迹指纹零漂移。
- **内部事件不算 ABI 调用**：`write_then_exec` / `unpacked_image_header` /
  `emulation_fault` 即使带 `cap:` 也排除；只统计 API/syscall/File/Registry/Network/Process
  且带 `cap:` 的事件。
- **排序确定**：count 降序，同 count 时 Unknown 在 Observed 前，再按 name 字典序。
- **不做静默缓存**：报表直接重跑一次模拟，不读 `Engine` 的 verdict 缓存——缓存只保留
  `Verdict`，无法还原事件与标签。
- **公开契约不漂移**：`Report` 结构与 `Report::to_json()` 不改；`PanoptResult` 布局与
  `panopt_version() == 0x000100` 不改；Python 研究层无需同步改契约。

## 边界

- 这是 **研究/治理工具**，不是检测结论。Unknown 多不代表恶意，Observed 多不代表安全。
- 报表只覆盖本次合成/真实输入实际走到的调用；未走到的 ABI 不会凭空进入 Top-N。
- Windows ≥150 / Linux ≥100 **识别面**目标在 0.13.0 达成（ADR 0011）；模拟面终局与
  真实样本集闸门仍未打开。

## 验收

- `tests/coverage.rs`：Unknown/Observed 区分、批量合并、Top-N 确定性、真实后端零浅层缺口、
  unknown_format fail-closed。
- `coverage.rs` 单测：分类、合并交换律、JSON 稳定性与转义。
- CI Gate 3e + Gate 5b CLI 冒烟；G8 黄金轨迹保持零漂移。
