# ADR 0026：新 opcode 接入 PFBT v1 真后端差分

- 状态：Accepted
- 日期：2026-12-09
- 版本：0.28.0
- 工作包：WP3.7 延续
- 相关：ADR 0012（差分骨架）、ADR 0013（PFBT v1）、ADR 0014（差异结论归档）、
  ADR 0025（x86 指令覆盖）、AC-36

## 背景

0.27.0 全量补齐 20+ opcode，由 `tests/opcode_coverage.rs`（27 条）逐条钉死语义，
但如实登记了一条边界：

> 新 opcode 未接入 CPU 后端差分 case（PFBT v1 的 24 case 仍基于旧子集）。

这不是单纯的工程欠账，而是**前三次同类盲区的翻版**：0.25.0 / 0.26.0 / 0.27.0
三次都栽在「合成语料只覆盖解释器已实现子集」。0.27.0 的新 opcode 语义只有
**内置解释器自证**（测试期望值来自同一套语义实现），没有独立真后端交叉验证。
如果某条新指令的寄存器 / flags / RIP 语义实现错了，而单测期望值也按同样错误
写入，现有门禁全绿也无法发现。

用户决策：**接入真后端差分**，用 Unicorn 2.1.4 以独立进程交叉验证 0.27.0 新增的
20+ opcode 语义。

## 决策

### 1. 17 个新 opcode case 接入 `CASES`，24→41

从 0.27.0 新增指令中选取 17 个可形成确定性、真后端可比轨迹的 case：
`LEAVE`、`LOOP`、`SETcc`、`CMOVcc`、`XCHG`、`MOVSXD`、`BSWAP`、`IMUL imm8`、
`MUL`、`DIV`、`IDIV`、`BSF`、`BSR`、`BTS`、`TEST r8,imm8`、`REP MOVSB`、
`REPE CMPSB`。设计原则：

- **flags 敏感指令物化结果**：用 `SETcc` / 条件跳转 / `CMOVcc` 把 flags 结论写进
  **前 8 个通用寄存器**（语义档实际比较字段），避免真 CPU 未建模的 RFLAGS 位
  污染比较。例：`setcc_zf_materialize` 用 `xor eax,eax; sete al` 把 ZF 物化到 AL。
- **`REP` 用 `RCX=1` 单元素**：绕开解释器逐元素 step 与 Unicorn 宏指令 step 的
  粒度分叉，同时仍真实验证前缀 + opcode 的数据搬运与 RSI/RDI/RCX 更新。
- **`PUSHF`/`POPF` 排除**：真 CPU 压入的完整 RFLAGS 与解释器建模 flags 子集
  （CF/ZF/SF/OF/DF）不同，栈内容必然分叉；这两条继续由 `opcode_coverage.rs`
  单测覆盖，不纳入 PFBT 差分。**排除是范围声明，不是放宽比较。**

### 2. 归一化 Unicorn 前缀指令 step 粒度（仅驱动层）

实测差异：`f3 a4`（`rep movsb`）在 Unicorn `emu_start(rip, 0, count=1)` 后
**数据已搬移但 RIP 不前进**，第二次 `emu_start` 才推进 RIP；PFBT 因此多出一条
STATE。内置解释器把「前缀 + opcode」当一条 step，两边 step 边界不一致。

桥接层在 `differential/unicorn_bridge.py` 对前缀指令 `0xF2`/`0xF3`/`0x66`/
`0x40..0x4F`（REX）继续喂 `emu_start(count=1)` 直到 RIP 前进，上限 8 次防死循环。

**关键约束：这是驱动层的 step 边界归一化，不改变 CPU 执行的寄存器 / 内存结果，
也不放宽语义档比较字段。**修的是观测粒度，不是执行语义。

### 3. 语义档比较字段边界：反「恒绿」设计

语义档忽略真 CPU 必然不同、但客户机语义无关的字段：RFLAGS 未用位、`RDTSC`、
`CPUID`、R8–R15、`halted` 内部位、wx/SMC 研究信号等。实际比较：

- 前 8 个通用寄存器 `RAX`–`RDI`；
- `RIP`；
- 页身份 / 内容摘要；
- step 语义类型；
- `END` 故障码。

PM→真实 CPU 的这些差异不是「噪声」,而是语义档的定义域。**严格档保留全部差异**
供归档，避免语义档变成「恒绿」——差异结论归档见 ADR 0014。

### 4. 反证链：case 在册 + 结果可篡改检测 + PFBT 往返噪声容忍

- `d7_new_opcode_cases_are_registered_and_terminate`：17 个新 case 全部在册、
  非空 step、正常 `Halt`。
- `d8_semantic_profile_detects_tampered_new_opcode_result`：以 `bswap_rax` 为例
  篡改 RAX，语义档必须报 `DiffKind::Registers` / `regs[0]`。
- `f7_new_opcode_cases_survive_pfbt_roundtrip_with_host_noise`：17 个新 case 走
  PFBT 往返并注入宿主噪声（RFLAGS 未用位 / RDTSC / R8–R15），语义档全等，
  严格档差异全部归档为 `KnownNoise`。CI 无 Unicorn 时也能验证见证链路。
- **CI Gate 3h 双篡改断言**：篡改 `mov_add_halt` 的 RIP、篡改 `bswap_rax` 的 RAX，
  两者都必须 `accepted:false`（退出 1）。两条断言**各自从干净副本出发**——
  否则第二条会继承第一条的篡改，`accepted:false` 无法单独归因于 `bswap_rax`，
  失去证明力。

## 后果

### 正面

- PFBT v1 差分 case 24→41，0.27.0 新 opcode 从「解释器自证」升级为
  **独立真后端交叉验证**，消掉 CHANGELOG 0.27.0 的登记边界。
- 41 case 语义档全等（`diffs:0` / `equal:true`）；严格档 685 处差异全部
  `KnownNoise`（`needs_review:0` / `accepted:true`），比 0.27.0 的 441 处增加
  244 处，均来自新增 case 的宿主噪声而非语义分叉。
- 新 opcode 语义若有错，语义档或篡改断言必红；反证链不止「恒绿」。
- **12 条 golden 判定逐字段零变化**，`golden_digest` 与规则集指纹未变。

### 负面 / 边界（如实登记）

- `PUSHF`/`POPF` 仍未纳入真后端差分（范围声明见决策 1）。
- 严格档 685 处差异按 `DiffKind` / 字段规则归档，不是逐条人工审阅；误归档风险
  由双篡改断言反证，但规则本身仍是启发式。
- Unicorn 仍是**离线桥**，并非实时接管主执行路径；icicle-emu / WHP 适配层与
  真实样本差分仍未接入。
- `REP` 预算语义与真实硬件不等价（真实硬件可被中断），沿用 0.27.0 边界。
- **WP3.7 整体仍未达成**；**M3 仍停在 3/8**（保持零外部 crate 红线）；AC-11 ⚠️。

## 验证

- `cargo test -p panopt-cpu`：lib 56 / 集成 27 全绿（新增 d7 / d8 / f7）。
- `panopt cpu-diff --emit-cases`：41 个 case；Unicorn 桥导出 PFBT v1 后
  `panopt cpu-diff --foreign`：41/41 语义档相等，`diffs:0` / `equal:true`。
- `panopt cpu-diff --foreign /tmp/unicorn.pfbt --classify`：
  `total:685` / `known_noise:685` / `needs_review:0` / `accepted:true`，退出 0。
- 篡改 RIP 与篡改 `bswap_rax` RAX：各自 `accepted:false`，退出 1。
- CI Gate 3h 完整流程本地实跑通过；`ci.yml` / `release.yml` 整文件 YAML 可解析。
- **12 条 golden 判定逐字段零变化**，`golden_digest` `0x34c07b816b4d3943` 未变，
  `release --verify ok:true`。
