# ADR 0031：SSE2 整数逻辑、减法与相等比较

- 状态：Accepted
- 日期：2026-12-13
- 版本：0.33.0
- 工作包：WP3.7 延续
- 相关：ADR 0013（PFBT v1）、ADR 0014（差异结论归档）、ADR 0030（SSE2 最小子集）、
  AC-40 / AC-41

## 背景

0.32.0 让 XMM 首次逐位进入 PFBT v1 真后端差分，但只覆盖
`MOVDQU`/`PXOR`/`PADDD`/`PADDW`/`MOVD`。真实样本里常见的按位掩码
（`PAND`/`PANDN`/`POR`）、整数减法（`PSUBW`/`PSUBD`）与相等比较（`PCMPEQD`）
仍落到 Unsupported。只在 128 位整体上做 `u128` 加减会让低 lane 的借位污染相邻
lane，必须先把每条 lane mask 成独立无符号值。

## 决策

### 1. 新增 6 条 SSE2 整数指令

| 指令 | 编码 | 语义 |
|---|---|---|
| PAND | `66 0F DB /r` | 128 位逐位与 |
| PANDN | `66 0F DF /r` | `~dest & src`，不是 `dest & ~src` |
| POR | `66 0F EB /r` | 128 位逐位或 |
| PSUBW | `66 0F F9 /r` | 8×16 位 lane 各自 wrapping 减 |
| PSUBD | `66 0F FA /r` | 4×32 位 lane 各自 wrapping 减 |
| PCMPEQD | `66 0F 76 /r` | 4×32 位 lane 相等写全 1、不等写全 0 |

解释器沿用 0.32.0 的前缀忽略策略；差分 case 用 `66` 前缀规避 Unicorn 2.1.4
`emu_start` 的无前缀 XMM 提交 quirk，两侧语义一致。

### 2. 公共骨架先 mask lane，再回调

`exec_xmm_lane_op` 接收 `lane_count` / `lane_bits` 与一个 `Fn(u128,u128)->u128`：

- `lane_bits=128`：用于 PAND/PANDN/POR，整寄存器视作 1 条 lane；
- `lane_bits=16/32`：先把每个 lane 抽成独立值，PSUBW/PSUBD 的 wrapping 减再
  `& 0xffff` / `& 0xffff_ffff`，确保借位不跨 lane；
- PCMPEQD 在 lane 相等时返回 `0xffff_ffff`，否则 0。

这让 lane 语义与「进位/借位不得跨 lane」成为同一个可复用实现，而不是 6 段
各自为政的位运算。

### 3. 差分 case 与协议不变

新增 4 个 case：`sse2_logic_lanes`、`sse2_psubd_lanes`、`sse2_psubw_lanes`、
`sse2_pcmpeqd_lanes`，全部沿用既有 PFBT `xmm=` 字段，无需改协议。语义档继续
逐位比较 XMM0..15；`DiffKind::Xmm` 继续归 `NeedsReview`。`MOVD` 仍作为 SIMD
结果物化到 GPR 的通道，让 EAX 也能交叉验证。

### 4. 反证链

- opcode_coverage 48→52：补 PAND/PANDN/POR、PSUBW、PSUBD、PCMPEQD 的 lane
  反证（如 PSUBD lane0 `0-1→ffffffff`，不得把借位传播到 lane1）。
- differential d16 扩到 8 个 SSE case，逐位断言 XMM0/EAX；新增 d18 翻转
  PSUBD 的 lane1，语义档必须指认 `xmm[0]`。
- CI Gate 3h 加第 7 条篡改断言：翻转 PFBT 里 `sse2_psubd_lanes` 的 XMM0 lane1，
  严格档归档必须 `accepted:false`。每条断言从干净副本出发。
- 顺带修掉一处潜伏的 CI 脚本缺陷：regs 类篡改原以 `' rip='` 作为字段收口，
  0.32.0 在 regs 与 rip 之间插入 `xmm=` 后会把 16 个 XMM 值混进 regs 列表；
  现改为 `' xmm='` 收口，七条断言均已本地重跑且各自命中目标 case。

## 后果

- 正面：SSE2 整数逻辑/减法/比较不再是 Unsupported；case 58→62，语义档
  62/62 相等，严格档 1194 处差异全 KnownNoise，且新增篡改反证证明高 lane
  也进入差分视野。
- 负面：PFBT 轨迹继续变长，严格档差异从 1058 增至 1194 处（仍全 KnownNoise）；
  `exec_0f` 的 match 分支继续增多。
- 边界：`PANDN` 的语义是 `~dest & src`，不要按直觉写成 `dest & ~src`；
  SSE 前缀仍被研究子集忽略，不能据此推断完整前缀语义已建模。

## 边界（如实登记）

- 仍不实现 x87 / AVX / FMA / SSE 浮点算术、`PADDQ`/`PSUBQ`、SSE2 饱和整数
  运算、x86-64 之外模式、特权指令、分段前缀完整语义。
- 严格档 1194 处差异按 `DiffKind` / 字段规则归档，非逐条人工审阅。
- Unicorn 仍是离线桥、非实时接管；icicle-emu / WHP 适配层与真实样本差分仍未接入。
- **WP3.7 整体仍未达成**；**M3 仍停在 3/8**（保持零外部 crate 红线）；AC-11 ⚠️。

## 验证

- `cargo test --workspace --all-targets`：486 测试全绿（debug/release）。
- `panopt cpu-diff --foreign <unicorn.pfbt>`：62 case，语义档 `diffs:0` / `equal:true`。
- `panopt cpu-diff --foreign <unicorn.pfbt> --classify`：`needs_review:0` /
  `accepted:true`，1194 处全 KnownNoise。
- 7 条篡改断言各自 `accepted:false`，其中第 7 条针对 PSUBD 高 lane。
- 12 条 golden 零变化，`golden_digest=0x34c07b816b4d3943`；规则指纹
  `ec73e75f…dd98`；`release --verify ok:true`。
