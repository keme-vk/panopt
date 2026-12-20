# ADR 0014：差分 case 扩展到 24 与严格档差异人工结论归档

- 状态：Accepted
- 版本：0.16.0
- 关联：WP2.1（真 CPU 后端差分）、ADR 0012（差分骨架）、ADR 0013（PFBT v1 外部真后端轨迹）

## 背景

WP2.1 的验收门槛是「双后端同输入轨迹一致**或有人工结论**」。0.15.0 首次真后端差分
把语义档做到 12/12 相等，但严格档的 205 处差异只是一张原始 diff 列表——它说明哪里不同，
却没有回答「哪些差异允许、哪些必须定论」。同时 12 个 case 只覆盖了解释器 opcode 子集的一小部分，
不足以支撑「有人工结论」的说服力：覆盖太少时，一致可能是采样偏差。

此外，0.16.0 把 case 从 12 扩到 24 时，Unicorn 差分抓到一个真实解释器缺陷
（REG-010：`AH/CH/DH/BH` 高字节寄存器被误当低字节，污染跨平台轨迹）。这证明差分门禁
不是纸面文章——它确实在发现 bug。

## 决策

### 1. 差分 case 集 12 → 24

新增 12 个 case，覆盖更多已实现的 opcode 与边界：

`xor_sub_cmp`、`test_jnz_not_taken`、`push_imm8_pop`、`movzx_al`、`shl_eax`、
`imul_eax_ecx`、`lea_rip_relative`、`sub64_regs`、`je_near_taken`、`and_or_xor`、
`mov_al_bh`、`multi_push_pop`。

每个 case 都在 `differential.rs` 里钉死解释器期望结果；`mov_al_bh` 作为 REG-010 的回归锚点。

### 2. REG-010：8 位高字节寄存器修复

无 REX 前缀时，8 位寄存器编码 `4..=7` 是 `AH/CH/DH/BH`，读写 RAX/RBX/RCX/RDX 的 bits 8..15，
而不是低字节；有 REX 时 ModRM 已把 `4..=7` 重映射到 `SPL/BPL/SIL/DIL`（低字节），保持原逻辑。
修复落在 `get_reg` / `set_reg`，因此 MOV imm8 与 ModRM 8 位读写路径一并受益。

### 3. 严格档差异人工结论归档模块 `panopt_cpu::conclusions`

定义两档处置：

- `Disposition::KnownNoise`：真 CPU 与子集解释器必然不同、语义档已论证可忽略的字段——
  RFLAGS 未用位、RDTSC/CPUID 宿主值、R8–R15、wx/SMC 研究信号、`page_research_flags`、
  仅诊断文本不同的 EndReason / step 故障、以及解释器内部 `halted` 布尔位；
- `Disposition::NeedsReview`：客户机可见语义差异——ABI 寄存器、RIP、`pages` 身份/内容、
  控制流分叉（step 的 case/record_count 等）、故障码本身不同。

`ConclusionReport::accepted()` 在全部差异都有结论（无 NeedsReview）时为 true。
`to_json()` 输出稳定字段顺序，便于 golden diff 与 CI 文本断言。

**关键不变量**：分类规则与 `ComparisonProfile::Semantic` 忽略清单严格对齐。
凡语义档判定相等的 case，其严格档差异必须全部可归为 `KnownNoise`；只要出现一处
`NeedsReview`，语义档也必然报差异，门禁不会假绿。该不变量由单测 c3 钉死。

### 4. 差异拆分：pages 与 page_research_flags

严格档原先的 `pages` 差异把页身份/内容与 `written/executed/wx_reported` 研究信号混在一起，
导致结论分类无法精确。0.16.0 拆成 `pages`（语义相关）与 `page_research_flags`（研究信号），
使后者可归 KnownNoise、前者保持 NeedsReview。

### 5. CLI `--classify`

`panopt cpu-diff --foreign <file> --classify` 用严格档跑差分并把每处差异归档为人工结论；
`--verbose` 输出逐条 reason。存在 NeedsReview 时退出码 1，便于 CI 断言「差异都有结论」。
不带 `--foreign` 时退化为内置注入自检（`--inject`），证明门禁非恒真。

## 实测结果

- 24 case 语义档：24/24 相等，`diffs:0`，`equal:true`。
- 24 case 严格档 `--classify`：441 处差异全部 `KnownNoise`，`needs_review:0`，`accepted:true`，退出码 0。
- 篡改 RIP 后严格档归档：4 处 `NeedsReview`，`accepted:false`，退出码 1。
- `conclusions` 5 条单测 + CLI 14 条单测全绿。

## 边界与红线

- 差异归档**不是自动放行**：`NeedsReview` 一律要求人工结论，`accepted()` 只对「全为已知噪声」为真。
- `halted` 归 KnownNoise 的前提是停机语义由 `EndReason=Halt` 比较兜底；若真后端不停机，
  会体现为 EndReason / step 差异并保持 NeedsReview。
- 严格档 step 的 Fault 文本仅裸故障码相同时才归 KnownNoise；故障码不同仍需人工结论。
- Unicorn 仍是离线桥（ADR 0013），不进入 SDK 主执行路径、不进 Cargo workspace / C ABI。
- case 集扩展到 24 不等于「真后端本体已接入 SDK」；WP2.1 的真后端适配层仍未落地。

## 后果

- 新增 `panopt_cpu::conclusions` 模块与 CLI `--classify`，差分可验收。
- CI Gate 3h 升级：24 case 语义档全绿 + 严格档归档 `accepted:true` + 篡改检测。
- REG-010 入库 `docs/REGRESSIONS.md`，锚点测试 `reg_010_high_byte_registers_are_bits_8_to_15`。
