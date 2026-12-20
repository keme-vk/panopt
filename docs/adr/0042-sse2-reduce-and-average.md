# ADR 0042：SSE2 跨 lane 归约与平均（PMADDWD/PSADBW/PAVGB/PAVGW）

- 状态：Accepted
- 日期：2026-12-18
- 版本：0.43.0
- 相关：ADR 0041（SSE2 字节/字补齐）、ADR 0034（乘法与 lane mask）、
  ADR 0037（PMULUDQ 跨 lane 乘法）、AC-51

## 背景

0.42.0 收口后 SSE2 整数表缺位从 20 条降到 12 条，其中 4 条属于**输出 lane 比输入宽**
的归约类：`PMADDWD`(66 0F F5) 把 8×i16 两两相乘求和成 4×32 位，`PSADBW`(66 0F F6)
把 16×u8 绝对差分按每 8 个累加成 2×64 位。这两条塞不进等宽的 `exec_xmm_lane_op`
（它的闭包逐 lane 一对一、输出 lane 宽度等于输入），因此必须先加一个**分组归约骨架**。
`PAVGB`(E0)/`PAVGW`(E3) 是等宽平均，用 `(a+b+1)>>1`，可继续复用等宽骨架。

## 探针与期望值

Unicorn 2.1.4 对三组数据（含 `0x8000`/`0x7fff`/`0xff` 符号与无符号边界）×
4 条指令 = **12/12 OK**；独立 Python 计算器逐位给出期望值，两者一致后才写入测试。

- `PMADDWD` 的乘积按 **i16→i32 有符号**做，再对每对求和并**回绕、非饱和**；
  同组输入下若误用无符号或饱和语义，结果与 Unicorn 不符。
- `PSADBW` 先取每字节绝对差（`u8`，不借位），每 8 个累加成一个 64 位 lane；
  累加和不会溢出 64 位，但必须按 lane 隔离，低半的 8 字节不得混入高半。
- `PAVGB`/`PAVGW` 用 `(a+b+1)>>1` 的**向上取整**；`0xff+0xff+1` 仍为 `0xff`，
  不得因 8/16 位中间值溢出而回绕到 0 —— 用 u128 中间值规避。

## 决策

新增 `exec_xmm_reduce_op`：输入 lane 宽 `in_bits`、输出 lane 宽 `out_bits`，
每个输出 lane 聚合 `out_bits / in_bits` 个输入 lane：

```
for lane in 0..(128 / out_bits):
    acc = 0
    for k in 0..(out_bits / in_bits):
        a, b = 取 (lane*per+k) 位置的输入 lane
        acc = acc.wrapping_add(reduce(a, b))
    out |= (acc & lane_mask(out_bits)) << (lane * out_bits)
```

闭包只负责**单个输入 lane 对**的运算，骨架负责分组、累加、mask 与移位隔离。
两条归约指令的闭包：

| opcode | 指令 | spec | 闭包 |
|---|---|---|---|
| `F5` | `PMADDWD` | `("PMADDWD", 16, 32)` | `((i16)a * (i16)b) as u32 as u128` |
| `F6` | `PSADBW` | `("PSADBW", 8, 64)` | `a.abs_diff(b)`（u128 字节绝对差） |

> 实现注：初版写 `if a>b {a-b} else {b-a}`，在 clippy `-D warnings` 下触发
> `manual_abs_diff`；改用标准库 `u128::abs_diff` 后语义不变且告警清零。

`PAVGB`/`PAVGW` 不加骨架，复用 `exec_xmm_lane_op`：

| opcode | 指令 | spec | 闭包 |
|---|---|---|---|
| `E0` | `PAVGB` | `("PAVGB", 16, 8)` | `(a + b + 1) >> 1` |
| `E3` | `PAVGW` | `("PAVGW", 8, 16)` | `(a + b + 1) >> 1` |

## 反证与验证

- 新增 2 个差分 case（`sse2_pmaddwd_psadbw`、`sse2_pavg_bw`），case **89 → 91**。
- `d16` 新增两条 case 的末态 xmm0/eax 逐位期望。
- **d28**：翻转 `sse2_pmaddwd_psadbw` 末态 XMM0 的 PSADBW 64 位 lane1（bit64），
  语义档必须指认 `xmm[0]`。与 d25（dword bit96）、d26（word bit32）、
  d27（byte bit8）构成 byte/word/dword/64 位四级粒度反证。
- CI Gate 3h **第 16 条**篡改断言（`sse2_pmaddwd_psadbw` bit64 → `accepted:false`）。
- `opcode_coverage` **88 → 91**：3 条测试覆盖 4 个 opcode（`PAVGB`/`PAVGW`
  同测试对比），含 `0xff+0xff+1` 不回绕的反证。
- 全量测试 **539 → 543**（debug / release 双跑）；语义档 91/91 相等；
  严格档 2426 → **2522** 处全 `KnownNoise` / `accepted:true`。

## 后果

- 正面：SSE2 整数表缺位从 12 条降到 8 条；新增的 `exec_xmm_reduce_op`
  为 0.44.0 的 XMM↔GPR 形态提供参考，但仍不与等宽骨架混用。
- 负面/边界：差分 case 是**代表性覆盖**（4 条指令进 2 个 case），不等于每条
  指令都有真后端轨迹；WP3.7 整体仍未达成；M3 仍停在 3/8；AC-11 仍 ⚠️。
