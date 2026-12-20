# ADR 0041：SSE2 字节/字补齐（PADDB/PSUBB/PCMPEQ*/PCMPGT*/PMULHUW）

- 状态：Accepted
- 日期：2026-12-18
- 版本：0.42.0
- 相关：ADR 0031（SSE2 逻辑/减法/相等比较）、ADR 0034（乘法与 lane mask）、
  ADR 0040（PSHUFLW / PSHUFHW）、AC-50

## 背景

0.41.0 的边界盘点（`exec_0f` 的 68 个分支逐条 grep）显示 SSE2 整数表仍缺 20 条指令，
其中 8 条属于**纯 lane 骨架可直接覆盖**的字节/字补齐：`PADDB`(66 0F FC)、`PSUBB`(F8)、
`PCMPEQB`(74)、`PCMPEQW`(75)、`PCMPGTB`(64)、`PCMPGTW`(65)、`PCMPGTD`(66)、
`PMULHUW`(E4)。这批不需要新骨架，因此先落地，把复杂度留给 0.43.0 的跨 lane 归约。

## 探针与期望值

Unicorn 2.1.4 对两组数据（含 `0x80`/`0x7f`/`0xff` 符号边界）× 8 条指令 = **16/16 OK**；
独立 Python 计算器逐位给出期望值，两者一致后才写入测试。

- 探针初版把 `PCMPEQB` 的相等 lane 写成 `0xffff`，8 位 lane 溢出污染相邻字节 ——
  Unicorn 结果与独立计算器不符而抓出，修正为 `0xff` 后 16/16 OK。
- `PCMPGTB/W/D` 必须按**有符号**解释；`PMULHUW` 必须按**无符号**取高 16 位，
  与已实现的 `PMULHW`（有符号高 16 位）在同组输入上给出**不同**结果，
  `opcode_coverage` 用两条相邻断言钉死这一差异。
- `PADDB`/`PSUBB` 逐字节回绕、不向相邻字节进/借位；`exec_xmm_lane_op` 的 mask 收口继续生效。

## 决策

8 个 opcode 全部复用 `exec_xmm_lane_op`，不加新骨架：

| opcode | 指令 | spec | 闭包 |
|---|---|---|---|
| `FC` | `PADDB` | `("PADDB", 16, 8)` | `a + b` |
| `F8` | `PSUBB` | `("PSUBB", 16, 8)` | `a.wrapping_sub(b)` |
| `74` | `PCMPEQB` | `("PCMPEQB", 16, 8)` | `if a == b { 0xff } else { 0 }` |
| `75` | `PCMPEQW` | `("PCMPEQW", 8, 16)` | `if a == b { 0xffff } else { 0 }` |
| `64` | `PCMPGTB` | `("PCMPGTB", 16, 8)` | `i8` 比较 |
| `65` | `PCMPGTW` | `("PCMPGTW", 8, 16)` | `i16` 比较 |
| `66` | `PCMPGTD` | `("PCMPGTD", 4, 32)` | `i32` 比较 |
| `E4` | `PMULHUW` | `("PMULHUW", 8, 16)` | `(a * b) >> 16`（u16 无符号） |

`0x64`/`0x65`/`0x66` 在主 opcode 流里是段前缀 FS/GS 或 opsize 前缀，但在 `0F` 二级表里
是合法 opcode；前缀循环只在第一字节吞前缀，因此不冲突。

## 反证与验证

- 新增 2 个差分 case（`sse2_addsub_bytes`、`sse2_cmp_eq_gt`），case **87 → 89**。
- `d16` 新增末态 xmm0/eax 逐位期望（来自独立计算器 + Unicorn）。
- **d27**：翻转 `sse2_addsub_bytes` 末态 XMM0 的 byte1（bit8），语义档必须指认 `xmm[0]`。
  与 d25（dword 粒度 bit96）、d26（word 粒度 bit32）构成 byte/word/dword 三级粒度反证。
- CI Gate 3h **第 15 条**篡改断言（`sse2_addsub_bytes` bit8 → `accepted:false`）。
- `opcode_coverage` **82 → 88**：8 条指令完整语义，含 `PMULHUW` vs `PMULHW` 差异。
- 全量测试 **532 → 539**（debug / release 双跑）；语义档 89/89 相等；
  严格档 2330 → **2426** 处全 `KnownNoise` / `accepted:true`。

## 后果

- 正面：SSE2 整数表缺位从 20 条降到 12 条；8 条零新骨架、风险最低。
- 负面/边界：差分 case 是**代表性覆盖**（4 条指令进 case，8 条进 `opcode_coverage`），
  不等于每条指令都有真后端轨迹；WP3.7 整体仍未达成；M3 仍停在 3/8；AC-11 仍 ⚠️。
