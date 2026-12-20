# ADR 0009 · 高价值 ABI 调用从 Observed 升级为 Emulated

- **状态**：Accepted（0.11.0）
- **日期**：2026-11-27
- **对应工作项**：H2 / WP2.2「ABI 覆盖扩展」；CI Gate 3d

## 背景

0.8.0 用 `EmulationTier` 把「识别面」与「模拟面」拆开，避免把元数据表登记误当成真实模拟。
当时 Windows API 64 / Linux syscall 65 只是识别面，真桩仅 27 / 20；大量与恶意代码研究强相关的
调用（读文件、模块加载、进程创建、注册表删除、网络接收、下载执行等）只产出事件和能力标签，
事件带 `observed_only`，没有状态副作用，行为链的可信度因此受限。

继续扩大识别面（Windows ≥150 / Linux ≥100）仍需要真实样本集与 Top-N 缺失统计，不能靠拍脑袋。
但把已经登记、语义清晰、且可在纯内存伪环境中落地的调用升级为真桩，不依赖真样本、不引入外部
依赖，也不改公开契约。这是当前阶段性价比最高的推进方向。

## 决策

在 0.11.0 把 19 个 Windows API 与 15 个 Linux syscall 从 `Observed` 升级为 `Emulated`：

- Windows：15、29–35、37–40、43–45、47、48、58、60；
- Linux：0、5、17、18、20、22、43、45、57、59、83、94、228、269、322。

升级项必须满足至少一个条件：

1. 改变客户机可见状态（VFS、注册表、句柄表、进程表、网络 sink、客户机内存或页保护）；
2. 返回有语义的值（稳定句柄、长度、用户名、解析地址等），而不是中性 `0`；
3. 返回值可被 `SpoofConfig` 覆盖，用于逼出条件分支。

为支撑真实状态，新增三项**纯内存**环境能力：`Vfs::remove`、`Registry::delete`、
`Environment::intern_handle` / `handle` / `close_handle`。句柄号确定性分配，同输入回放一致。

明确不升级的情形：只有参数、没有可定义副作用的调用继续保持 `Observed`；
没有真实 DLL / rootfs / 注册表，所谓「真桩」是**客户机内存中的语义等价物**，不是宿主 OS 调用。

## 后果

**正面**：

- 真桩规模 Windows **27 → 46**、Linux **20 → 35**，判定层的组合规则不再只靠事件标签猜测；
- 新增测试直接验证状态副作用（读回 VFS 字节、句柄增删、注册表删除、进程表新增、页保护变化）；
- `observed_only` / `unimplemented` 不再出现在升级事件的标签里，能力标签与 `norm:` 映射不变；
- G8 十二个金样本指纹零漂移；`ApiDef` / `SyscallDef` / C ABI / `PanoptResult` / schema_version
  均零变化。

**负面 / 代价**：

- 伪环境状态模型比中性返回复杂，必须靠单测钉死确定性，避免引入新漂移源；
- `GetProcAddress` 等返回值是**稳定伪地址**，不是真实 DLL 导出地址；只能用于行为链归因；
- 识别面仍是 64 / 65，H2 终局 Windows ≥150 / Linux ≥100 **未达成**；
- 真样本集闸门仍未打开，M3 未达成、AC-11 ⚠️ 的结论不变。

## 验收

- `abi_upgrade_reaches_011_milestone`：表规模仍 64 / 65，真桩 46 / 35，升级集合逐项核对；
- `upgraded_windows_stubs_have_real_side_effects` / `upgraded_linux_syscalls_have_real_side_effects`：
  升级项确实产生状态副作用或语义返回值；
- `every_emulated_entry_dispatches_without_shallow_tags`：所有 Emulated 条目都不带
  `observed_only` 或 `unimplemented`；
- `golden_traces_match_committed_baseline`：G8 指纹零漂移；
- CI Gate 3d 常驻上述检查。
