# ADR 0032：SSE2 64 位整数与移位 lane 语义

- 状态：Accepted
- 日期：2026-12-14
- 版本：0.34.0
- 工作包：WP3.7 延续
- 相关：ADR 0013（PFBT v1）、ADR 0014（差异结论归档）、ADR 0030（SSE2 最小子集）、
  ADR 0031（SSE2 整数逻辑/减法/比较）、AC-41 / AC-42

## 背景

0.33.0 覆盖了 SSE2 的 16/32 位逻辑、减法与相等比较，但 `PADDQ`/`PSUBQ`
以及 16/32/64 位移位仍落到 Unsupported。真实样本里掩码生成、位域提取、
常量传播常用这些 lane 操作；如果只用 `u128` 整体运算，低 lane 的进位、
借位或移位溢出会污染相邻 lane，得到看似合理但不可复核的结果。

## 决策

### 1. 新增 10 条 SSE2 整数指令

| 指令 | 编码（寄存器计数形式） | 语义 |
|---|---|---|
| PADDQ | `66 0F D4 /r` | 2×64 位 lane wrapping 加 |
| PSUBQ | `66 0F FB /r` | 2×64 位 lane wrapping 减 |
| PSLLW / PSLLD / PSLLQ | `66 0F F1/F2/F3 /r` | 8×16 / 4×32 / 2×64 位逻辑左移 |
| PSRLW / PSRLD / PSRLQ | `66 0F D1/D2/D3 /r` | 8×16 / 4×32 / 2×64 位逻辑右移 |
| PSRAW / PSRAD | `66 0F E1/E2 /r` | 8×16 / 4×32 位算术右移 |

同时实现立即数形式 `66 0F 71/72/73 /sub ib`：`/2` 为逻辑右移、`/4` 为算术右移、
`/6` 为逻辑左移；`0x71/0x72/0x73` 分别对应 16/32/64 位 lane。

### 2. lane 隔离辅助函数

新增 `xmm_lane_add` / `xmm_lane_sub` / `xmm_lane_shl` / `xmm_lane_shr` /
`xmm_lane_sar`，统一先按 lane 宽度生成 mask，再把回调结果约束回 lane 内。

- 加减：wrapping 运算后 `& mask`，一个 lane 的进位/借位绝不进入相邻 lane。
- 逻辑移位：count 达到或超过 lane 宽度时整条 lane 归零。
- 算术右移：count 超界时按符号位饱和到全 0 / 全 1；未超界时高位补符号位。

`exec_xmm_lane_op` 继续负责寄存器计数形式；新增 `exec_xmm_imm_shift` 负责
立即数形式并解析 ModRM 的 `/sub` 字段。两条路径共用同一组 lane 辅助函数。

### 3. 真后端差分抓到 Unicorn 桥 quirk，差分改用立即数形式

首版差分 case 用寄存器计数形式，Unicorn 2.1.4 `emu_start` 给出错误结果：

- PSLLQ / PSRLQ 的 lane1 复用了 lane0 的 count；
- PSLLW / PSRLW 的结果未提交；
- PSRAW 只写入部分 lane。

直接对 Unicorn 做最小实验后确认：立即数形式 `66 0F 71/72/73 /sub ib`
执行正确。决策是**不改坏 x86 语义去迁就桥缺陷**：解释器保留两种形式，
差分 case 改用立即数形式；寄存器计数形式的实现不被 Unicorn 桥背书，
这一边界在 AC-42 与本 ADR 中如实登记。

### 4. 差分 case 与反证

新增 5 个 case：`sse2_paddq_lanes`、`sse2_psubq_lanes`、`sse2_word_shifts`、
`sse2_dword_shifts`、`sse2_qword_shifts`，沿用 PFBT `xmm=` 字段，无需改协议。

- opcode_coverage 52→60：补 PADDQ/PSUBQ 跨 lane 借位反证、16/32/64 位移位
  的 count 超界与符号位饱和、立即数形式 `/sub` 字段解码。
- differential d16 扩到 13 个 SSE case，逐位断言末态 XMM0/EAX；新增 d19 翻转
  `sse2_qword_shifts` 的高 64 位 lane，语义档必须指认 `xmm[0]`。
- CI Gate 3h 加第 8 条篡改断言：翻转 PFBT 里 `sse2_qword_shifts` 的 XMM0 lane1，
  严格档归档必须 `accepted:false`。八条断言各自从干净副本出发。

## 后果

- 正面：SSE2 64 位整数与移位不再是 Unsupported；case 62→67，语义档
  67/67 相等，严格档 1370 处差异全 KnownNoise，第 8 条篡改反证证明高 64 位
  lane 也进入逐位比较视野。
- 负面：PFBT 轨迹继续变长，严格档差异从 1194 增至 1370 处（仍全 KnownNoise）；
  `exec_0f` 的 match 分支继续增多，且需要同时维护两种移位编码。
- 边界：立即数形式只覆盖 count ≤ 255 的常规场景；寄存器计数形式虽已实现，
  但当前 Unicorn 桥不能作为其真后端证据。

## 边界（如实登记）

- 仍不实现 x87 / AVX / FMA / SSE 浮点算术、SSE2 饱和整数运算、
  x86-64 之外模式、特权指令、分段前缀完整语义。
- 严格档 1370 处差异按 `DiffKind` / 字段规则归档，非逐条人工审阅。
- Unicorn 仍是离线桥、非实时接管；icicle-emu / WHP 适配层与真实样本差分仍未接入。
- **WP3.7 整体仍未达成**；**M3 仍停在 3/8**（保持零外部 crate 红线）；AC-11 ⚠️。

## 验证

- `cargo test --workspace --all-targets`：495 测试全绿（debug/release）。
- `panopt cpu-diff --foreign <unicorn.pfbt>`：67 case，语义档 `diffs:0` / `equal:true`。
- `panopt cpu-diff --foreign <unicorn.pfbt> --classify`：`needs_review:0` /
  `accepted:true`，1370 处全 KnownNoise。
- 8 条篡改断言各自 `accepted:false`，其中第 8 条针对 PSRLQ 高 64 位 lane。
- 12 条 golden 零变化，`golden_digest=0x34c07b816b4d3943`；规则指纹
  `ec73e75f…dd98`；`release --verify ok:true`。
