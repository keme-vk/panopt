# ADR 0006 · ABI 覆盖分层：把「认识调用」与「模拟副作用」分开

- **状态**：Accepted（0.8.0）
- **日期**：2026-11-23
- **对应步骤**：第五篇 H2 / WP2.2（ABI 覆盖扩展）；验收标准 AC-24 / AC-11 能力边界
- **前置**：ADR 0001（公开契约冻结、C ABI 独立版本）继续有效；本 ADR 只改 Rust 内部实现与元数据规模，不改 `Engine` / `Emulator` / `Report` / C ABI 的任何签名与布局。

## 背景

0.7.0 的 ABI 表是 32 个 Windows API + 27 个 Linux syscall。H2 / WP2.2 的长期目标是
Windows ≥150 / Linux ≥100，但直接扩表面临一个诚实性陷阱：`emulation.rs` 里
`implemented = def.is_some()`，即「表里登记了」被当成「已实现」。实际 `handle_api` 的
`match` 中，`ReadFile(15)` / `GetProcAddress(29)` / `LoadLibraryW(30)` / `CloseHandle(31)` /
`VirtualFree(32)` 等大量表内条目落到 `_ => retval = 0`，只返回中性值、没有副作用。
若照此扩表，覆盖率会虚假上升，轨迹里会出现大量「看起来已模拟、实则什么都没做」的事件，
直接违反两条既定红线：**能力 ≠ 恶意**、**未实现不得静默给出高置信结论**。

## 决策

1. **引入三档覆盖深度 `EmulationTier`**，作为表外挂语义而非改 `ApiDef` / `SyscallDef` 结构：
   - `Emulated`：`handle_api` / `handle_syscall` 有显式 `match` 分支，改变模拟状态或返回有语义的值；
   - `Observed`：已登记，事件 / 参数 / `cap:` / `norm:` 标签照常产出，但只有中性返回值，未模拟副作用；
   - `Unknown`：表外未知调用，必然 `unimplemented`，压低覆盖率。
   显式集合固化在 `EMULATED_WINDOWS_API_IDS` / `EMULATED_LINUX_SYSCALL_NRS`，
   `windows_tier()` / `linux_tier()` 统一查询。**新增真实桩时必须同步更新集合**，
   由 `abi_tests` 的表完整性测试与 `emulation_tests` 的一致性测试复核。

2. **覆盖率与模拟深度解耦**：`Trace::record_call` 的入参从「是否实现」改为「是否认识」
   （`tier != Unknown`）。表内 `Observed` 调用仍算覆盖——因为引擎确实识别了它、能给出能力归因，
   不算「未知漏判」；但它会额外携带 `observed_only` 标签，明确昭示副作用未被模拟。
   判定层只看 `cap:` / `norm:`，因此三档事件都能进规则匹配，`attempted` 红线不变。

3. **只新增不改已有**：新增 4 个能力标签 `credential` / `download_exec` / `exec` / `hollowing`
   及其 `norm:` 锚点；原有 5 个 `capability_to_windows_name` 映射（
   `alloc_exec` / `remote_write` / `remote_thread` / `persist` / `persist_open`）
   一字未动。Windows API 表扩到 **64**，Linux syscall 表扩到 **65**；
   其中真桩分别只有 **27** 与 **20**，比例在测试里被显式断言为「真桩 < 表规模」，
   防止把「识别面扩大」误读成「模拟面扩大」。

4. **规则从 2 条扩到 6 条**：新增 `credential_dump_chain`、`download_and_execute_chain`、
   `process_hollowing_chain`、`persist_and_execute_chain`。每条仍是 ≥2 事件的组合规则、
   仍走 `norm:` 跨平台归一、仍保留 ATT&CK / MBC 映射与 seq 证据链。
   规则设计刻意避开现有 12 个样本的事件序列，`golden_traces_match_committed_baseline`
   逐字节验证 G8 指纹零漂移。

5. **中期目标而非终局**：0.8.0 不是 H2 的 150/100 终态。剩余覆盖继续按「有真实行为价值
   或明确能力锚点」逐个补，不搞无语义的堆表；真 `cargo-fuzz`、真实样本集、PyO3、
   三平台发布仍在 H2/H3 原计划内。

## 实测结果（2026-11-23）

```
ABI 表规模：Windows 32 → 64，Linux 27 → 65；真桩 27 / 20
内置规则：2 → 6；全量测试：222 → 235（debug / release 各 235 passed）
G8 黄金轨迹：12 个样本指纹零漂移
fmt：零 diff；clippy -D warnings：零告警
```

## 刻意不做

- **不改公开契约**：`ApiDef` / `SyscallDef` 结构体字段零改动（ADR 0001），
  C ABI 仍 `0x000100`；workspace 升 `0.8.0` 不影响任何 C 符号与 `PanoptResult` 布局。
- **不把 `Observed` 伪装成 `Emulated`**：不为凑覆盖率给表内条目补空桩；
  真桩数量在测试里保持显著小于表规模。
- **不打开真实样本集闸门**、**不宣称 M3 达成**、**不动 AC-11 ⚠️ 状态**。
- **不改默认隔离策略**：本轮不涉及 seccomp / mount ns / 降权，0.3.0～0.6.0 的隔离语义零漂移。
