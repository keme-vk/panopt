# ADR 0037：SSE2 洗牌与 PMULUDQ（PSHUFD / SHUFPS / PSHUFB / PMULUDQ）

- 状态：Accepted
- 日期：2026-12-16
- 版本：0.39.0
- 相关：ADR 0013（PFBT v1）、ADR 0014（严格档归档）、ADR 0032（SSE2 最小子集）、
  ADR 0035（PACK 非对称骨架）、ADR 0036（PUNPCK 交错骨架）、AC-47

## 背景

0.38.0 补齐 PUNPCK 交错后，边界清单仍点名 **SHUF/PSHUFD 洗牌** 与 **PMULUDQ** 未实现。
字节级查表（PSHUFB）、dword 重排（PSHUFD / SHUFPS）是 SIMD 数据重排的常见基础原语，
32→64 位无符号乘（PMULUDQ）是乘加/校验和类代码的基本构件；落到 Unsupported 会让
这类样本无法逐位复核。

以下来自 0.39.0 的 Unicorn 2.1.4 探针（`/tmp/probe_shuf_039.py`）与独立 Python
语义计算器的双重印证：

- **PSHUFD 的源是 rm（源操作数），不是目的 reg**。初版探针把 `66 0F 70 /r` 的
  「源」弄错，Unicorn 对照立刻暴露（`imm=0x1B` 得 `13121110_17161514_1b1a1918_1f1e1d1c`
  而不是把 A 重排）。这类「源/目的搞反」在 PUNPCK/PACK 时代都栽过，本 ADR 起把
  「探针先跑、期望值独立算、Unicorn 逐位印证」作为固定次序。
- **SHUFPS 不对称**：低 2 个 dword 取自**目的 reg**、高 2 个 dword 取自**源 rm**，
  每 2 位 imm8 各选一个 dword。与 PSHUFD 的「全取自源 rm」正好相反。
- **PSHUFB 走 `0F 38` 二级转义**（`66 0F 38 00 /r`），逐字节查表：
  mask 第 i 字节 bit7=1 → 结果第 i 字节清零，否则取目的 reg 的 `(mask[i] & 0x0F)` 字节。
- **PMULUDQ 是「2 × 64 位 lane，每 lane 只看两源的低 32 位」**，与 `exec_xmm_lane_op`
  的等宽 lane 不同（不能用 64 位 lane 闭包，否则高 32 位也被乘进去）。

## 决策

### 1. 新增 4 条 SSE2 / SSE 指令

| 指令 | 编码 | 语义 | 专用骨架 |
|---|---|---|---|
| `PMULUDQ` | `66 0F F4 /r` | 2×64 位 lane；每 lane 取两源低 32 位无符号乘得 64 位 | `exec_xmm_pmuludq` |
| `PSHUFD` | `66 0F 70 /r ib8` | 单源洗牌；imm8 每 2 位选**源 rm**的 1 个 dword | `exec_xmm_pshufd` |
| `SHUFPS` | `0F C6 /r ib8` | 低 2 dword 取**目的 reg**、高 2 dword 取**源 rm** | `exec_xmm_shufps` |
| `PSHUFB` | `66 0F 38 00 /r` | 逐字节查表；mask 在**源 rm**，bit7 → 清零，否则 `&0x0F` 取字节 | `exec_xmm_pshufb` |

`0F 70` / `0F C6` / `0F F4` 在 `exec_0f` 前缀表内无冲突；`0F 38` 是二级转义，
新增一个 `0x38 => { let op3 = c.u8()?; match op3 { 0x00 => pshufb, _ => Fault } }`
分支（`0F 38 xx` 未实现的 xx 显式 Fault 而不是静默吞掉）。

### 2. 四个专用骨架

与 `exec_xmm_lane_op`（逐 lane 对位）、`exec_xmm_pack_op`（两源各自窄化）、
`exec_xmm_unpack_op`（同半半边交错）保持分离 —— 这四类新语义各自形态不同：

- `exec_xmm_pmuludq`：2 个 64 位 lane，每 lane 只取低 32 位，用 `u32 as u64` 无符号乘；
- `exec_xmm_pshufd`：读完 `imm8` 后对 4 个 dword 逐位选择（源是 rm）；
- `exec_xmm_shufps`：低 2 dword 来自 `lhs`（目的 reg）、高 2 来自 `rhs`（源 rm）；
- `exec_xmm_pshufb`：bit7 置位清零，否则 `(m & 0x0F)` 索引目的 reg 的字节；
  索引天然被 0x0F 收口到 0..15，不会越界。

四个骨架都在写回前按位 mask/收口到 lane 宽度（REG-011 的教训：lane 溢出不得串到邻 lane）。

### 3. 探针、差分 case 与反证

- 探针 `/tmp/probe_shuf_039.py`：4 条指令逐条确认编码与语义。
  *反证记录*：PSHUFD 初版把源写成目的 reg 得到错误结果，Unicorn 立刻暴露；
  改正「源 = rm」后 4 条指令全部 OK。
- differential 新增 `SSE_MULUDQ_AB`（PMULUDQ 的两组 dword）与 `SSE_PSHUFB_AB`
  （PSHUFB 的 32 字节：前 16 = 被查表源、后 16 = mask）；新增 4 case：
  `sse2_pmuludq`、`sse2_pshufd`、`sse2_shufps`、`sse2_pshufb`（共 85 case）。
  四条指令形态各异（66 0F F4 / 66 0F 70 imm8 / 0F C6 imm8 / 66 0F 38 00 二级转义），
  无法套 `lane_case2!` 的 `66 0F $op` 模板，改用**完整字节序列**手写 case；
  每 case 两条指令，第一条结果物化 eax、第二条 ecx，末态 xmm0 = 第二条结果。
- d16 新增 4 条断言：末态 xmm0 与 eax 逐位相符；期望值由独立 Python 语义计算器从
  差分字节常量推导、与 Unicorn 2.1.4 真后端逐位印证（**不从解释器输出抄写**）。
- opcode_coverage 75→79：4 个测试覆盖 4 条指令的完整 XMM0 语义。
- differential d25：翻转 `sse2_pshufd` 末态 XMM0 的 lane3（bit96），语义档必须指认
  `xmm[0]`。
- CI Gate 3h 加第 13 条篡改断言：翻转 PFBT 里 `sse2_pshufd` 的 XMM0 bit96，
  严格档归档必须 `accepted:false`，并点名 `sse2_pshufd`。13 条断言各自从干净副本出发。

### 4. 一条被自己抓到的抄写错误

d16 的 `sse2_pshufd` 期望值初稿把 `imm=0x1B` 的结果写成了「按 A 重排」的错值。
单测以 `left/right` 精确差值抓到后，按 Unicorn 对照值
（`13121110_17161514_1b1a1918_1f1e1d1c`）改正——再次说明逐位期望断言在守护语义。

## 后果

- 正面：PSHUFD / SHUFPS / PSHUFB / PMULUDQ 不再是 Unsupported；case 81→85、
  语义档 85/85 相等、`diffs:0`、`equal:true`；严格档 2234 处差异全 KnownNoise、
  `needs_review:0` / `accepted:true`；第 13 条篡改反证证明洗牌结果的高 lane 也进了
  逐位比较视野。
- 负面：PFBT 轨迹继续变长（严格档差异 2042→2234 处，仍全 KnownNoise）；
  `exec_0f` 多了 3 个单字节分支 + 1 个二级转义分支。
- 边界：`0F 38` 只实现 `00`（PSHUFB）；`0F 38` 其它二级 opcode 显式 Fault。
  SHUF/PSHUFD 只覆盖 dword 粒度，没有覆盖 `PSHUFLW` / `PSHUFHW` / `PSHUFD` 的
  内存源变体单独测试（复用 `read_xmm` 已覆盖）。

## 边界（如实登记）

- 仍不实现 `PSHUFLW` / `PSHUFHW`、`PSHUFW`、SSE2 饱和乘、x87 / AVX / FMA / SSE 浮点算术，
  x86-64 之外模式、特权指令、分段前缀完整语义。
- 严格档 2234 处差异按 `DiffKind` / 字段规则归档，非逐条人工审阅。
- Unicorn 仍是离线桥、非实时接管；icicle-emu / WHP 适配层与真实样本差分仍未接入。
- **WP3.7 整体仍未达成**；**M3 仍停在 3/8**（保持零外部 crate 红线）；AC-11 ⚠️。

## 验证

- `cargo test --workspace --all-targets`：521 测试全绿（debug/release）。
- `panopt cpu-diff --foreign <unicorn.pfbt>`：85 case，语义档 `diffs:0` / `equal:true`。
- `panopt cpu-diff --foreign <unicorn.pfbt> --classify`：`needs_review:0` /
  `accepted:true`，2234 处全 KnownNoise。
- 13 条篡改断言各自 `accepted:false`，其中第 13 条针对 `sse2_pshufd` 的 lane3（bit96）。
- 12 条 golden 零变化，`golden_digest=0x34c07b816b4d3943`；规则指纹未变；
  `release --verify ok:true`。
