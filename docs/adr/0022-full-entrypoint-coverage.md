# ADR 0022 · 全入口点收口：TLS 回调 VA、转发器识别与纯序号导出

- **状态**：已采纳（0.24.0 / WP3.5）
- **相关**：[ADR 0020 导出入口点真实 RVA](./0020-export-entrypoint-rva.md)、[ADR 0001 契约冻结](./0001-contracts.md)

## 背景

WP3.5 的验收门槛是「**只跑 DllMain 漏报**用例被捕获」。0.22.0 修掉了其中一条路径
（导出入口点复用 `entry_rva`），但**另外三条路径从未被验证过**。0.24.0 先用探针逐条
实证，结论是：**三条都是真实缺陷**，而且其中一条比 0.22.0 那个更严重。

### 缺陷一：TLS 回调在规范写法下解析为 0 个（真实漏报）

`IMAGE_TLS_DIRECTORY64.AddressOfCallBacks` 按 PE 规范是 **VA**（虚拟地址），回调数组的
每个元素同样是 VA。0.23.0 及之前的 `parse_pe_tls` 把两者都当 RVA 去 `rva_to_offset`
查节表。探针实测四种写法：

| 写法 | 解析结果 |
|---|---|
| **规范（字段=VA，元素=VA）** | **`tls_callbacks=[]`** |
| 字段=RVA，元素=VA | `[5368713224]`（未归一化的 VA） |
| 字段=VA，元素=RVA | `[]` |
| 字段=RVA，元素=RVA | `[4104]` |

也就是说：**标准 PE 的 TLS 回调从来没生效过**。loader 侧的
`if cb >= ib { cb } else { ib + cb }` 是在猜「这是 VA 还是 RVA」—— 启发式，在低地址
映像上会把合法 VA 误加成 `ib + va`，等于编造地址。

### 缺陷二：转发器被当代码执行（编造行为）

0.22.0 把 `rva == 0` 称作「转发器或空槽」，**这是错的**。规范里转发器的 `rva != 0`：
它落在导出目录 `[dir.rva, dir.rva + dir.size)` 范围内，指向 `DLL.Func` 形式的字符串。

探针实测：`rva = 0x2560` 落在目录 `[0x2500, 0x2600)` 内，却被当成普通函数
（`Export { name: "ordinal#0", rva: 9568 }`）。loader 会执行它 —— **把 ASCII 字符串当
指令跑**。这比漏报更糟：它不是「没看见」，而是「编造了不存在的行为」。

### 缺陷三：纯序号导出被整条丢弃（漏报）

0.22.0 的 `parse_pe_exports` 只遍历 `NumberOfNames`。当 `NumberOfFunctions` 更大时
（纯序号导出，只有 ordinal 没有名字），那些函数被整条丢弃。探针实测
`n_funcs=2 / n_names=1` 只产出 1 条。

### 为什么一直没被门禁抓到

与 0.22.0 完全相同的模式：`entrypoint_enumeration_includes_tls_and_exports` 只断言
`!is_empty()` 与「至少主入口」。**断言看起来存在，实际证明不了任何事。**

## 决策

### 1. TLS：按 VA 解析，归一化为 RVA，不猜

- `AddressOfCallBacks` 先按规范当 VA，减 `image_base` 得 RVA；数组元素同理；
- 若减去 `image_base` 后落不进任何节，**再**回退到「原值即 RVA」的兼容读法，
  并**记 note** 说明这是非规范写法 —— 兼容但不静默；
- 越界 / 无法映射的回调丢弃并记 note，绝不编造地址；
- `tls_callbacks` 一律存**归一化后的 RVA**；loader 侧删除 `cb >= ib` 启发式，
  只做 `ib + rva` 加法；
- 超过 `max_tls_callbacks`（64）未见 NULL 终止符时记 note，明说这是**有界遍历**。

### 2. 转发器：识别、记录、绝不执行

`Export` 新增 `forwarder: Option<String>` 与 `is_executable()`：

```rust
pub struct Export {
    pub name: String,
    pub rva: u64,                      // 0 = 空槽（不再是「转发器或空槽」）
    pub forwarder: Option<String>,     // Some = 转发器，rva 指向字符串
}
```

- `rva` 落在导出目录范围内 → 读出目标字符串写进 `forwarder`；
- loader 一律跳过转发器，note 里带目标名便于复核；
- 空槽（`rva == 0`）与转发器在 note 里**分开计数**，不再混为一谈。

### 3. 纯序号导出：按 `AddressOfFunctions` 全量枚举

第二遍遍历改为 `0..NumberOfFunctions`，名字来自第一遍的 name → ordinal 映射；
名字缺失时用 `ordinal#<Base + idx>` 占位。`NumberOfNames` 只决定「有多少条有名字」，
不再决定「有多少条导出」。

### 4. 四条诚实规则（导出）

- `ordinal >= NumberOfFunctions` 视为损坏，丢弃并记 note；
- `rva == 0` 是**空槽**，保留名字但不可执行；
- `rva` 落在导出目录内是**转发器**，记录目标但不可执行；
- 名字为空用 `ordinal#N` 占位，避免列表无声少项。

## 负样本与反证

三条负样本**刻意不进 `fixtures::all()`**，12 条 golden 基线保持零变动：

| 样本 | 构造 | 反证 |
|---|---|---|
| `build_tls_hidden_pe` | 主入口单个 `hlt`，注入链在 TLS 回调 | 只跑主入口必须 0 进程事件 |
| `build_forwarder_export_pe` | 一项真实代码 + 一项转发器 `KERNEL32.Sleep` | 转发器 RVA 必须真在目录内 |
| `build_ordinal_export_pe` | `n_funcs=2 / n_names=1` | 枚举必须走函数表而非名字表 |

### 决定性验证（逐条退回 0.23.0 写法）

| 退回项 | 实测结果 |
|---|---|
| TLS 字段当 RVA | 样本判 **`Clean`（证据为空）** —— 真实漏报，3 条测试红 |
| 不识别转发器 | 2 条测试红（转发器进入口点列表） |
| 只遍历 `NumberOfNames` | 2 条测试红（无名导出消失） |

「只跑主入口必须 0 进程事件」这条反证尤其重要：如果它不成立，说明样本构造有问题，
上面那条「全遍历捕获」测试就是恒真的。

## 影响

| 项 | 0.23.0 | 0.24.0 |
|---|---|---|
| TLS 回调（规范 VA） | 解析为 0 个 | 正确解析并归一化为 RVA |
| 转发器 | 被当代码执行 | 识别 + 记录目标 + 不执行 |
| 纯序号导出 | 整条丢弃 | 按函数表全量枚举 |
| `Export` 字段 | `name` / `rva` | `name` / `rva` / `forwarder` |
| loader TLS 地址 | `cb >= ib` 启发式 | `ib + rva`（无猜测） |
| 测试总数 | 375 | 393 |
| golden 摘要 | `0x4edaaa145dc55759` | `0x4edaaa145dc55759`（**零漂移**） |

## 边界与未达成

- WP3.5 门槛「只跑 DllMain 漏报用例被捕获」在**四条路径**上都有负样本与反证
  （主入口 / 导出 / TLS 回调 / 纯序号导出），但入口点遍历仍受 `entrypoint_limit`
  （默认 4）约束，是**有界遍历**而非全量，超限不执行也不谎称覆盖。
- **转发器链不追到目标 DLL** —— 本工具不加载真实 DLL，转发目标只作为字符串记录。
  追链需要真实 DLL 快照，属 WP3.2。
- TLS 目录的其它字段（`StartAddressOfRawData` / `AddressOfIndex` / `SizeOfZeroFill`）
  未用于模拟，仅解析回调数组。TLS 回调的**参数语义**（`hModule` / `reason` / `reserved`）
  未建模。
- 序号导出的 `ordinal_base` 只用于占位名字，**不做 ordinal → 名字的反查**。
- AC-11 ⚠️、真实样本集、真 CPU 后端、真 fuzz 24h、PyO3 仍未达成，
  **M3 停在 3/8 的结论不变**（零外部 crate 依赖红线保持）。
