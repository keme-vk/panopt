# ADR 0023 · 环境欺骗可观测性与有效性；静态 triage 快路径的绕过

- **状态**：已采纳（0.25.0 / WP3.5）
- **相关**：[ADR 0021 规则 Detection as Code](./0021-rules-detection-as-code.md)、[ADR 0001 契约冻结](./0001-contracts.md)、[ADR 0022 全入口点收口](./0022-full-entrypoint-coverage.md)

## 背景

WP3.5 剩「环境欺骗 API」一项。0.25.0 先写探针逐条实证，结论是两条独立主张都不成立，
另外**顺带发现一个比 0.22.0 / 0.24.0 都更严重的真实漏报**。

### 主张一：编造的环境值被完整披露 —— 不成立

`SpoofConfig` 是模拟执行相对真实沙箱最核心的优势：可以**强制触发条件性恶意行为**。
但 0.24.0 及之前：

| 环节 | 0.24.0 状态 |
|---|---|
| `Trace::spoofed_events` | 只统计 `return_override` 命中，**固有编造不计数** |
| 事件标签 | 只有 `return_override` 改变返回值时才打 `spoofed` |
| `EmulationDetail` / `Report` | **根本没有这个字段** |
| `notes` | 无任何披露 |

探针实测：`IsDebuggerPresent` 的返回值取自 `SpoofConfig::debugger_present`，
`GetSystemTime` 写入 `system_time`，`GetComputerNameW` 写入 `computer_name` ——
这些**本身就是编造的环境值**，但在轨迹上与「真实桩返回值」**完全无法区分**。

后果不是漏报，是**披露缺失**：报告等于隐瞒了「这个判定建立在编造环境之上」。
使用者会把模拟结果当成对真实环境的观测。

### 主张二：环境欺骗真能改变判定 —— 从未验证

`SpoofConfig` 的文档一直写着「可强制触发条件性恶意行为」，但 0.24.0 及之前**没有任何
测试端到端验证过判定真的随之改变**。`spoof_forces_debugger_branch` 只断言了返回值
与标签 —— 它证明不了「编造值改变了执行路径」。

### 缺陷三（意外发现）：`low_imports` 阈值让「多用一个导入」成为绕过手段

静态 triage 的快路径是「快」的第一杠杆：`likely_clean()` 为真就**跳过模拟**直接报
clean。判据之一是 `low_imports: !imports.is_empty() && imports.len() <= 3`。

探针实测同一段注入链代码：

| 样本 | 导入数 | `low_imports` | `likely_clean` | 结果 |
|---|---|---|---|---|
| 注入链（3 导入） | 3 | true | false | 进模拟 → **Malicious** |
| 注入链 + `IsDebuggerPresent`（4 导入） | 4 | **false** | **true** | `fast_path` → **Clean** |

**攻击者只要多用一个 API 导入，就能完全绕过模拟。** 这不是理论风险 —— 上面两行是
同一段注入链代码，只差一个探测 API。这是本项目迄今发现的最严重的漏报：0.22.0 与
0.24.0 修的都是「模拟内部的错误」，而这个是**根本没进模拟**。

## 决策

### 1. 披露：编造值必须打标、计数、主动声明

- `SpoofConfig::is_builtin_spoofed(name)` 判定「返回值是否取自 `SpoofConfig` 字段」。
  判据**保守**：只有 `IsDebuggerPresent` / `GetSystemTime` / `GetComputerNameW` /
  `GetComputerNameExW` / `GetUserNameW` / `gettimeofday` / `clock_gettime` 算编造。
  伪 VFS / 注册表 / 网络 sink / 进程表**不算** —— 它们是模拟执行的固有语义
  （`attempted` 已声明），全标成 spoofed 会让标签失去区分度。
- 事件标签细分为 `spoofed:builtin`（固有编造）与 `spoofed:override`（显式覆盖）。
- `Trace` / `EmulationDetail` / `SimOutput` / `Report` / `to_json` 全部暴露
  `spoofed_events` / `spoofed_override_events` / `spoofed_builtin_events`。
- `notes` 主动声明：「N 个事件的返回值来自编造环境……判定依据的不是真实环境观测」。
- `PANOPT-AUDIT1` **扩展**三个字段。旧归档（0.21.0–0.24.0 导出）会因缺字段被
  `parse` **明确拒绝**，而不是静默按 0 复核 —— 后者才是危险的。

### 2. `return_override` 按「是否显式指定」计数，而非「值是否变了」

0.24.0 用 `overridden != retval` 判断，于是**覆盖值恰好等于原值时完全无痕** ——
分析师设了覆盖，报告里看不到任何痕迹。披露要回答的是「多少事件被显式干预」，
不是「多少事件的值碰巧变了」。新增 `SpoofConfig::has_override`。

### 3. 有效性：条件性样本 + 真实条件跳转

新增 `fixtures::build_conditional_anti_analysis_pe`：

```text
    call IsDebuggerPresent      ; rax = SpoofConfig.debugger_present
    test rax, rax
    jnz  exit                   ; 「检测到调试器」→ 直接退出
    ... 进程注入链 ...           ; 否则 VirtualAllocEx / WriteProcessMemory / CreateRemoteThread
    hlt
exit:
    hlt
```

**同一份字节**在两种 `SpoofConfig` 下必须给出两种判定：`debugger_present=false` →
`Malicious`；`=true` → `Clean`。用无条件跳过或直接 hlt 构造的样本证明不了
「编造的环境值改变了执行路径」，所以门禁额外断言样本含 `TEST RAX,RAX`（`48 85 C0`）
与 `JNZ rel8`（`75 xx`），且两个分支的事件数真的不同。

### 4. 反模拟探测**刻意不定罪**

`cap::ANTI_ANALYSIS` 覆盖 8 个 Windows API 与 5 个 Linux syscall，0.25.0 之前**没有任何
规则消费它**。本版**决定不加规则**，理由：

`Sleep` / `GetTickCount` / `OutputDebugStringW` 在良性程序里极常见，「≥2 个探测 API」的
组合规则会**系统性误报**。环境探测本身不是恶意行为，它是**条件性行为的开关**；
它的价值在于配合 spoof 逼出后续行为，而不在于给探测本身定罪。

门禁 `anti_analysis_probing_alone_never_convicts` 把这条决策钉死，并断言内置规则集里
不出现以环境探测 API 为 `required` 的规则 —— 防止后人「顺手加条规则」。

### 5. `low_imports` 阈值 3 → 8，并新增 `ScanOptions::force_emulate`

- 阈值提到 `parse::LOW_IMPORT_THRESHOLD`（8）。**12 条 golden 行为不变**
  （0/2/3 导入都不受影响，实测 11 条指纹零漂移）。
- **这不根治**：静态特征永远可以被攻击者满足，阈值只是把绕过门槛从「4 个导入」
  抬到「9 个导入」。因此新增 `Engine::scan_with(bytes, budget, ScanOptions)` 与
  CLI `panopt scan --force-emulate`：**一定**进模拟。
- 定位：研究场景（「我要看这个样本到底做了什么」）应当打开；批量初筛
  （「一百万个文件里挑可疑的」）应当保持默认，否则失去「快」的意义。

## 后果

- golden `anti_analysis_windows.exe` 指纹 `0x3b835e2c474b8aef` → `0xf0a45523bfa3b60a`。
  **判定零变化**（`incomplete` / score 0 / evidence 0 / `virtual_time_exhausted` 全部不变），
  漂移只来自 `spoofed:builtin` 标签与 notes 披露行。门禁
  `disclosure_change_did_not_alter_the_verdict` 逐字段钉死这一点 ——
  否则「加披露」就等于「改结论」，那是把可观测性做成了行为变更。
  其余 11 条逐条未动。
- `ruleset` 的 12 条回放指纹基线同步更新同一条，标签同样未变。
- 规则集指纹 `ec73e75f…dd98` **未变**（本版不加规则）。
- 测试 393 → 408（`environment_spoof` 集成 +11、golden +1、`panopt-os` lib +3）。

## 边界

- `is_builtin_spoofed` 的名单是**白名单**，新增取自 `SpoofConfig` 的桩必须同步加入，
  否则会退回「编造却不披露」。这是刻意选的保守方向：漏标比多标危险，但名单需要维护。
- `force_emulate` 让每个样本都进模拟，**会显著变慢**；它是研究开关，不是默认值。
- 阈值 8 仍是魔法数字。真正的根治是「静态 triage 永不作为不模拟的充分条件」，
  但那等于取消快路径 —— 与「足够快」的定位冲突。本版如实登记这个取舍。
- 条件性样本只覆盖「检测到调试器就退出」一种分支；`SpoofConfig` 的
  `computer_name` / `user_name` / `registry_seed` 尚未有对应的条件性样本。
- AC-11 ⚠️、真实样本集、真 CPU 后端、真 fuzz 24h、PyO3 仍未达成，
  **M3 停在 3/8 的结论不变**（零外部 crate 依赖红线保持）。
