# ADR 0036：SSE2 PUNPCK 交错 lane 语义

- 状态：Accepted
- 日期：2026-12-15
- 版本：0.38.0
- 相关：ADR 0013（PFBT v1）、ADR 0014（严格档归档）、ADR 0032（SSE2 最小子集）、
  ADR 0034（等宽 lane 骨架）、ADR 0035（PACK 非对称骨架）、AC-46

## 背景

0.37.0 补齐了打包窄化，但边界清单仍点名 PUNPCK 交错未实现。字节/字图的通道
交织、SIMD 数据重排常用 `PUNPCKL*` / `PUNPCKH*`；落到 Unsupported 会让这类样本
无法逐位复核。

与 PACK 不同，PUNPCK **不改变 lane 宽度**：它从两个源的**同一半边**取元素
（L = 低 64 位、H = 高 64 位），按 8/16/32/64 位 lane 交错成一个 128 位结果，
目的 reg 元素落在偶数 lane、源 rm 元素落在奇数 lane。这既不是等宽同宽二元运算
（不是逐 lane 对位），也不是 PACK 的「各自窄化到半宽」，需要第三个专用骨架。

## 决策

### 1. 新增 8 条 SSE2 PUNPCK 指令

| 指令 | 编码 | 取数半边 | lane 语义 |
|---|---|---|---|
| `PUNPCKLBW` | `66 0F 60 /r` | 低 64 位 | 16 个 8 位字节交错 |
| `PUNPCKLWD` | `66 0F 61 /r` | 低 64 位 | 8 个 16 位 lane 交错 |
| `PUNPCKLDQ` | `66 0F 62 /r` | 低 64 位 | 4 个 32 位 lane 交错 |
| `PUNPCKLQDQ` | `66 0F 6C /r` | 低 64 位 | 2 个 64 位 lane 交错 |
| `PUNPCKHBW` | `66 0F 68 /r` | 高 64 位 | 16 个 8 位字节交错 |
| `PUNPCKHWD` | `66 0F 69 /r` | 高 64 位 | 8 个 16 位 lane 交错 |
| `PUNPCKHDQ` | `66 0F 6A /r` | 高 64 位 | 4 个 32 位 lane 交错 |
| `PUNPCKHQDQ` | `66 0F 6D /r` | 高 64 位 | 2 个 64 位 lane 交错 |

`0F 60/61/62/68/69/6A/6C/6D` 在 `exec_0f` 前缀表内无冲突（`68` 在主表是
`PUSH imm32`，不在 0F 表）。8 个编码经 Unicorn 2.1.4 最小探针逐字节确认。

### 2. 新增 `exec_xmm_unpack_op` 专用骨架

```rust
fn exec_xmm_unpack_op(
    &mut self,
    c, rex, mem, start,
    spec: (&'static str, u32, bool), // (label, lane_bits, high)
) -> Exec
```

- `half = (128 / lane_bits) / 2`，`base = if high { half } else { 0 }`；
- 对 `i in 0..half`，从目的 reg 与源 rm 的 `base + i` 号 lane 取数，
  分别写到结果的 `2i` 与 `2i+1` 号 lane；
- 写回前按 `lane_bits` mask，避免高 lane 的残留位串扰。

与 `exec_xmm_lane_op`（逐 lane 对位）和 `exec_xmm_pack_op`（两源各自窄化到半宽）
保持分离，各自只承担一类非对称语义。

### 3. 探针、差分 case 与反证

- 探针 `/tmp/probe_punpck_038.py`：用 A=00..0f、B=10..1f 逐字节递增数据，
  8 个 opcode 全部被 Unicorn 2.1.4 确认 OK；反证确认「交错顺序颠倒」与
  「L/H 半边混淆」都能被逐位结果区分。
- differential 新增 `SSE_PUNPCK_AB` 常量与 4 个 case：
  `sse2_punpck_low_bw_wd`、`sse2_punpck_low_dq_qdq`、
  `sse2_punpck_high_bw_wd`、`sse2_punpck_high_dq_qdq`，共覆盖 8 个 opcode。
  沿用 `lane_case2!`：第一条结果物化到 EAX、第二条到 ECX，末态 XMM0 是
  第二条完整 128 位交错结果。
- d16 逐位断言 4 个 case 的末态 XMM0/EAX；d20 断言 EAX/ECX。期望值由独立
  Python 计算器 `/tmp/calc_038_expect.py` 从差分字节常量推导，并与 Unicorn
  真后端逐位交叉印证，**不从解释器输出抄写**。
- opcode_coverage 71→75：4 个测试覆盖 8 个 opcode 的完整 XMM0 语义。
- differential d24 翻转 `sse2_punpck_high_bw_wd` 的 lane1（bit8，来自源 rm
  的交错元素），语义档必须指认 `xmm[0]`。
- CI Gate 3h 加第 12 条篡改断言：翻转 PFBT 里该 case 的 XMM0 bit8，严格档归档
  必须 `accepted:false`。12 条断言各自从干净副本出发。

### 4. 抄写错误的即时反证

d16 初稿把 `sse2_punpck_high_bw_wd` 的 XMM0 末两组手抄成 `1909_1808`，
计算器输出实为 `1918_0908`。单测以 `left-right = 0xEF100` 的精确差值抓到，
按计算器原文改正后全绿——说明逐位期望断言确实在守护语义，而非摆设。

## 后果

- 正面：SSE2 PUNPCK 不再是 Unsupported；case 77→81，语义档 81/81 相等，
  严格档 2042 处差异全 KnownNoise，第 12 条篡改反证证明交错结果中来自源 rm
  的奇数 lane 也进入逐位比较视野。
- 负面：PFBT 轨迹继续变长，严格档差异从 1850 增至 2042 处（仍全 KnownNoise）；
  `exec_0f` 的 match 分支继续增多。
- 边界：PUNPCK 骨架只处理「同半边等宽交错」；洗牌（SHUF/PSHUFD）与
  浮点 SSE 仍是另一类语义。

## 边界（如实登记）

- 仍不实现 SHUF/PSHUFD 洗牌、x87 / AVX / FMA / SSE 浮点算术、SSE2 饱和乘、
  `PMULUDQ`，x86-64 之外模式、特权指令、分段前缀完整语义。
- 严格档 2042 处差异按 `DiffKind` / 字段规则归档，非逐条人工审阅。
- Unicorn 仍是离线桥、非实时接管；icicle-emu / WHP 适配层与真实样本差分仍未接入。
- **WP3.7 整体仍未达成**；**M3 仍停在 3/8**（保持零外部 crate 红线）；AC-11 ⚠️。

## 验证

- `cargo test --workspace --all-targets`：515 测试全绿（debug/release）。
- `panopt cpu-diff --foreign <unicorn.pfbt>`：81 case，语义档 `diffs:0` / `equal:true`。
- `panopt cpu-diff --foreign <unicorn.pfbt> --classify`：`needs_review:0` /
  `accepted:true`，2042 处全 KnownNoise。
- 12 条篡改断言各自 `accepted:false`，其中第 12 条针对 PUNPCK 交错结果的
  奇数 lane（来自源 rm）。
- 12 条 golden 零变化，`golden_digest=0x34c07b816b4d3943`；规则指纹未变；
  `release --verify ok:true`。
