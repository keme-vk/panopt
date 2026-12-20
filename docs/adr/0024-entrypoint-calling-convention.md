# ADR 0024 · 入口点调用约定：参数语义、返回地址哨兵与伪 PEB 的移除

- **状态**：已采纳（0.26.0 / WP3.5）
- **相关**：[ADR 0022 全入口点收口](./0022-full-entrypoint-coverage.md)、[ADR 0023 环境欺骗可观测性](./0023-environment-spoof-and-triage-bypass.md)、[ADR 0001 契约冻结](./0001-contracts.md)

## 背景

0.22.0 修「导出入口点假地址」、0.24.0 修「TLS 回调 VA/RVA 解析」与「转发器误执行」，
三版都在回答同一个问题：**哪些地址该被当作入口点执行**。0.26.0 问的是紧接着的下一个
问题：**入口点被调用时，调用约定对不对**。

先写探针逐条实证，结论是三条主张全部不成立，其中两条是真实漏报 / 系统性降级。

### 主张一：入口点按规范传参 —— 不成立

0.25.0 及之前，`loader` 只设置 `RIP` 与 `RSP`，`emulation` 在切换入口点时
`Cpu::new()` 之后也只补 `RIP` / `RSP` —— **RCX / RDX / R8 恒为 0**。

TLS 回调的规范签名是：

```c
VOID WINAPI TlsCallback(PVOID DllHandle, DWORD Reason, PVOID Reserved);
```

`Reason` 在进程附加时**必须是 `DLL_PROCESS_ATTACH`(1)**。`Reason` 恒为 0 意味着任何
`if (Reason == DLL_PROCESS_ATTACH)` 的分支都走错。

探针实测（`build_tls_reason_branch_pe`：真实 `cmp rdx,1` + `jne` 条件分支，注入链藏在
`Reason` 成立的分支里）：

| 状态 | 判定 | 证据 |
|---|---|---|
| 0.25.0（参数全零） | **clean** | 0 |
| 规范语义（`Reason=1`） | malicious | 3 |

**这是真实漏报**，与 0.25.0 修的 triage 绕过同级 —— 恶意代码只要把行为放在
`Reason` 成立的分支里，就能让模拟执行完全看不到它。

`DllHandle` 同理：规范上必须是映像基址（非零），0.25.0 恒为 0。

### 主张二：入口点能正常返回 —— 不成立（影响面最大）

0.25.0 及之前，入口点的 `RSP` 直接指向一块**零初始化**的栈顶。真实样本的 TLS 回调 /
`DllMain` / 导出函数几乎**全部以 `ret` 结尾**，而 `ret` 会弹出零页上的 0 并跳进地址 0。

探针实测（`build_ret_terminated_pe`：注入链三步 → `ret`）：

```
stop_reason = cpu_fault
complete    = false
label       = incomplete
notes       = ["CPU fault @0x0: 取指失败 @0x0"]
```

注意 `score=810 / evidence=3` **已经拿到了证据**，判定却因 `complete=false` 被降级成
`incomplete`。也就是说：一条以 `ret` 收尾的回调，会让「已经观测到的注入链」变成
「分析未完成」。

**为什么前 25 版都没发现**：合成语料一律用 `hlt` 收尾，从来没有样本执行到 `ret`。
这条缺陷恰好落在「合成语料与真实样本的形态差异」上 —— 与 0.25.0 的 triage 绕过
（「4 导入」这个真实样本形态）同一类盲区。

### 主张三：主入口点的 RDX 指向 PEB —— 是编造

0.25.0 及之前 loader 里有这一行：

```rust
// 模拟 Windows 加载器：入口时 rdx 指向 PEB（伪对象），rax 为返回地址
cpu.regs[panopt_cpu::x86::RDX] = 0x7ffd_0000;
```

它同时错三处：

1. 系统调用 EXE 入口点时 **RDX 并不保证指向 PEB**；
2. `0x7ffd_0000` **从未映射任何内容** —— 样本读它会 fault，是空壳伪对象；
3. 多入口点执行时 `Cpu::new()` 会把它清零，于是主入口点的 RDX 与 TLS / 导出入口点
   **行为自相矛盾**。

注释里的「rax 为返回地址」也从未兑现（RAX 保持 0）。

## 决策

### 1. 参数按「规范是否明确规定取值」二分，绝不猜测

`Entrypoint` 新增 `args: [u64; 3]`（x64 下即 RCX / RDX / R8）：

| 入口点种类 | `args` | 依据 |
|---|---|---|
| `tls_callback` | `[image_base, DLL_PROCESS_ATTACH, 0]` | 规范签名，取值确定 |
| `entrypoint` | `[0, 0, 0]` | 系统直接调用 EXE 入口点，**不传参数** |
| `export` | `[0, 0, 0]` | 实参由调用方决定，**模拟时未知** |

导出函数的参数是本版刻意不做的事：猜一个「看起来合理」的值会把编造注入判定。
按零传递并在 `notes` 里披露，让分析师知道这条路径的参数是不可信的。

### 2. 返回地址哨兵：单条 `hlt`

`loader::install_return_sentinel` 映射一页 `0x7ffe_0000`，内容是**单条 `hlt`**，并在
Windows 入口点栈顶压入该地址。`ret` 弹到这里 → 取指 → `Step::Halt` →
`stop_reason=halted`，与「函数正常返回」不可区分。

**Linux 侧刻意不压**：`RSP` 必须指向 `argc`，压返回地址会破坏 ABI 初始栈布局。
`_start` 规范上不返回；若样本仍然 `ret`，那是未定义行为，fault 是可接受的诚实结果。
`notes` 里明确披露这一差异。

哨兵页不引入任何宿主调用、不发起任何真实系统调用，也不编造任何客户机行为。

### 3. 移除伪 PEB

删除 `RDX = 0x7ffd_0000`。主入口点按规范「无参数」调用。
门禁 `primary_entrypoint_is_called_without_arguments` 钉死 `args == [0,0,0]` 且初始
`RDX == 0`，防止后人「顺手补一个 PEB」。

### 4. `emulation` 逐入口点设置参数

切换入口点时不再只写 `RIP` / `RSP`，而是按 `ep.args` 写 RCX / RDX / R8。
这是 `zeroing_the_reason_argument_changes_the_verdict` 退回验证成立的前提。

### 5. 顺手修掉一个既有 CI 缺陷

核对 Gate 3r 时用 pyyaml 校验 `ci.yml`，发现**整个 workflow 解析失败**：

```yaml
run: cargo test -p panopt-sdk --lib isolation:: -- --nocapture
```

普通标量里的 `:: `（冒号 + 空格）会被 YAML 当成第二个 key。这行自 0.4.0 起就存在，
意味着**所有门禁都无法被 GitHub Actions 加载**。已加引号消除歧义，全文件扫描确认
仅此一处；`ci.yml`（7 jobs）与 `release.yml`（2 jobs）现在都能解析。

## 后果

- **修掉一条真实漏报**：TLS 回调 `Reason` 恒 0 → 条件分支走错 → 判 Clean。
- **修掉一条系统性降级**：以 `ret` 结尾的入口点不再 `cpu_fault` + `incomplete`。
- **消除一处编造**：主入口点不再携带未映射的伪 PEB 地址。
- **新增披露**：三类入口点的调用约定与返回地址哨兵都进 `notes`。
- **12 条 golden 判定零变化**：`label` / `score` / `evidence` / `instructions` /
  `stop_reason` / `complete` / `event_count` 逐条与 0.25.0 一致。9 条指纹漂移**只来自
  新增的 notes 行**；`ins` 零变化证明哨兵没有改变执行路径（合成样本用 `hlt` 收尾，
  走不到 `ret`）。3 条未漂移（`fast_path` / `parse_error` / `no_executable_layout`）
  都没进 loader。规则集指纹 `ec73e75f…dd98` 未变（本版不加规则）。
- **C ABI 零改动**：`PanoptResult` 布局、`panopt_version() == 0x000100`、事件 schema
  全部不变；`Cargo.lock` 的 `source =` 行仍为 0 条。

## 边界与未达成

- **导出函数参数仍未知**。按零传递 + 披露是诚实解，不是正确解 —— 真实调用方传什么
  无从得知。根治需要「按调用点上下文推断」，属 WP3.2 范畴。
- **`DllMain` 未与导出区分**。导出表里的 `DllMain` 目前按「导出函数」处理（参数全零），
  而规范上它应收到 `hModule` / `DLL_PROCESS_ATTACH`。识别 `DllMain` 名字需要额外
  约定，本版不做。
- **Windows 主入口点未建模 PEB / TEB**。真实样本大量遍历 PEB 做环境检测，现在读
  `0x7ffd_0000` 会 fault。这是「不编造」与「不漏报」之间的已知缺口 —— 建模 PEB 属
  独立工作项。
- **哨兵只处理 `ret`，不处理 `ret imm16`（`C2`）之外的栈形态**；`leave` + `ret`
  依赖 `RBP` 由样本自己设置，不受影响。
- **WP3.5 整体仍未达成**：转发器链不追到目标 DLL、TLS 回调参数语义已建模但
  `DllMain` 未覆盖、序号导出 `ordinal_base` 不做反查、环境欺骗 API 的条件性样本未做。
- **M3 仍停在 3/8**（按既定决策保持零外部 crate 红线）：真 CPU 后端、真实样本集
  ≥1000、真 `cargo-fuzz` 24h、PyO3 四项阻塞；AC-11 仍 ⚠️ 部分达成。
