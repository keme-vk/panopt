# ADR 0025：x86 指令覆盖补齐与未实现 opcode 报表

- 状态：Accepted
- 日期：2026-12-09
- 版本：0.27.0
- 工作包：WP3.7（新增）
- 相关：ADR 0008（复杂度护栏）、ADR 0023（triage 绕过）、ADR 0024（入口点调用约定）、AC-35

## 背景

0.25.0 修掉「静态 triage 绕过」（4 个导入的注入链直接判 Clean），0.26.0 修掉
「入口点调用约定」（TLS 回调 `Reason` 恒 0 导致漏报、`ret` 结尾被判 incomplete）。
两次都落在**同一类盲区**：合成语料只用了解释器已实现的指令子集，真实样本的形态
从未被检验。

0.27.0 先写探针、再动手。实测结论：**所有真实函数与常见编译器产物都在解释器
支持范围之外**：

| 类别 | 0.26.0 实测 | 规范语义 |
|---|---|---|
| `LEAVE` (0xc9) | `FAULT: 未实现 opcode 0xc9` | `MOV RSP,RBP; POP RBP` |
| `LOOP`/`LOOPE`/`LOOPNE` (0xe0–e2) | FAULT | `RCX--` 后按条件跳 rel8 |
| `PUSHF`/`POPF` (0x9c/0x9d) | FAULT | 保存/恢复 FLAGS |
| `MOVS`/`STOS`/`LODS`/`CMPS`/`SCAS` + `REP` | FAULT | 逐元素搬运，受 RCX 与 DF 约束 |
| `XCHG`/`MOVSXD`/`MOVSX`/`BSWAP` | FAULT | 数据移动与符号扩展 |
| `IMUL` 立即数 / `MUL` / `DIV` / `IDIV` | FAULT | 乘除，除零 fail-closed |
| `SETcc` / `CMOVcc` | FAULT | 复用 `condition(cc)` 的条件物化 |
| `BT`/`BTS`/`BTR`/`BTC` / `BSF`/`BSR` / `TEST r8,imm8` | FAULT | 位测试与扫描 |

后果链路与 0.26.0 完全同构：

```
未实现 opcode → Step::Fault → stop_reason=cpu_fault → complete=false
             → 已拿到的证据被降级为 incomplete
```

**0.26.0 的 `ret` 修复在真实样本上仍不成立**：真实函数尾声是 `leave; ret`，
`leave` 直接 fault。0.26.0 的 `build_ret_terminated_pe` 用裸 `ret`，
恰好绕过了 `leave` —— 这是第三次同类盲区。

## 决策

### 1. 补齐 20+ opcode 的语义，而非仅「不再 fault」

每条新指令都按 x86-64 规范实现寄存器 / 内存 / flags / RIP 的完整语义，并由
`tests/opcode_coverage.rs`（27 条）逐条钉死。例如：

- `LEAVE` 必须先 `MOV RSP,RBP` 再 `POP RBP`（顺序错则恢复的 RBP 来自错误栈帧）；
- `CMOVcc` 条件不成立时**完全不动**，包括不改写 flags；
- `DIV`/`IDIV` 除零返回 `Step::Fault`，绝不 panic、也不静默写 0；
- `SETcc`/`CMOVcc` 复用 `condition(cc)`，与 `Jcc` 在同一 flags 下结论一致；
- `BSF`/`BSR` 源为零时置 ZF 并写 0，不让目标寄存器保持脏值。

### 2. REP 必须跨 step、逐元素扣 fuel

**错误做法**：单条 `step()` 内 `while RCX--` 跑完。
`RCX=0xFFFF_FFFF` 的 `rep stosb` 会在一次 step 里跑 4 GiB，绕过 WP1.2 的
复杂度护栏（0.27.0 的 `rep_with_huge_rcx_stays_within_budget` 钉死这点）。

**采用做法**：`Exec::Repeat(start)` 把 RIP 拨回指令起点（含前缀），
每次 `step()` 只处理一个元素；上层 `run()` / emulation 循环每次 `step()` 扣一次
fuel。REP 因此与单条指令一样受同一套预算约束，且 `RCX` 不会被偷偷清零。

`REPE`/`REPNE` 只对 `CMPS`/`SCAS` 生效：本轮比较**先执行**（ZF 已更新），
再按 ZF 决定是否提前退出 —— 与 x86 的 do-while 语义一致。

### 3. 未实现 opcode 报表：只报「跑不了的」，不报「跑得了的」

`Cpu::unsupported_opcodes: BTreeSet<u16>` 只在两个主 fault 点记录
（`未实现 opcode` / `未实现 0F`）。单字节编码为 `opcode`，双字节编码为
`0x0f00 | op2`。已实现的 opcode **绝不进报表** —— 报表回答的是
「样本用到了哪些我们跑不了」，不是「样本用到了哪些指令」。

报表贯穿 `Cpu` → `EmulationDetail` → `SimOutput` → `Report` → `to_json`，
并扩展 `PANOPT-AUDIT1`：旧归档因缺字段被 `parse` 明确拒绝，而非静默按空复核。

**刻意不写 `notes`**：`report_fingerprint` 覆盖 `notes`，写入会造成全量
golden 指纹漂移，把「观测性增强」伪装成「判定变化」。0.27.0 的
`golden_digest` 保持 `0x34c07b816b4d3943` 不变，证明这条约束生效。

### 4. 全量补齐、不做「高频优先」

用户决策：全量补齐 20+ opcode，而非只补 6 个最高频的。
理由：遗漏任何一个都可能成为下一个「合成语料碰不到」的盲区；
而每条指令的实现与单测成本可控，且现有 CPU 后端差分框架（PFBT v1）可用于交叉验证。

## 后果

### 正面

- 真实函数尾声 `leave; ret`、内存搬运 `rep movsb`、条件物化 `setcc`/`cmovcc`
  不再 `cpu_fault` —— 0.25.0 / 0.26.0 / 0.27.0 三次同类盲区在本版收口。
- 未实现 opcode 从「隐含在 notes 的 CPU fault 文本里」变成结构化报表，
  可批量统计真实样本撞到哪些解释器缺口。
- REP 受预算约束，不给攻击者「单条指令耗尽分析资源」的把手。
- **12 条 golden 判定逐字段零变化**，`golden_digest` 与规则集指纹均未变。

### 负面 / 边界（如实登记）

- **仍不实现**：x87 / SSE / AVX 浮点、x86-64 之外模式、`SYSCALL` 之外的特权指令、
  `ENTER`、分段前缀完整语义、`PF`/`AF` 标志位。
- `REP` 的预算语义与真实硬件不等价（真实硬件可被中断），这点必须披露。
- `DIV`/`IDIV` 的商溢出按 `Step::Fault` 处理，与真实 CPU 的 `#DE` 异常语义等价，
  但上层只报 `cpu_fault`，不区分异常号。
- `PUSHF`/`POPF` 只保存/恢复已建模位（CF/ZF/SF/OF/DF），未建模位写入即丢弃。
- **WP3.7 整体仍未达成**（本报告是首版落地）；**M3 仍停在 3/8**（保持零外部
  crate 红线）；AC-11 仍 ⚠️。
- 新 opcode 未接入 CPU 后端差分 case（PFBT v1 的 24 case 仍基于旧子集）——
  属于下一版工作。

## 验证

- `tests/opcode_coverage.rs`：27 条全绿，覆盖 20+ opcode 语义 + 报表反证 +
  确定性 + 超预算 REP。
- 退回验证：把 `LEAVE` 改回 fault → 2 条红，恢复后 27 条全绿。
- 全量 `cargo test --workspace --all-targets`：447 passed / 0 failed。
- `golden_digest` `0x34c07b816b4d3943` 未变，`release --verify ok:true`。
- CI Gate 3s 就位；`ci.yml` 与 `release.yml` 整文件 YAML 可解析。
