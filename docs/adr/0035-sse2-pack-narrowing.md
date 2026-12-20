# ADR 0035：SSE2 打包窄化 lane 语义

- 状态：Accepted
- 日期：2026-12-15
- 版本：0.37.0
- 工作包：WP3.7 延续
- 相关：ADR 0013（PFBT v1）、ADR 0014（差异结论归档）、ADR 0030（SSE2 最小子集）、
  ADR 0033（SSE2 饱和整数加减）、ADR 0034（SSE2 整数乘法与 min/max）、AC-45

## 背景

0.36.0 覆盖了 SSE2 整数乘法与 min/max，但边界清单仍点名 **SSE2 打包窄化**
（`PACKSSWB`/`PACKUSWB`/`PACKSSDW`）未实现。字节/字图的量化、饱和下采样、
颜色通道压缩常用 PACK 把宽 lane 饱和成窄 lane；落到 Unsupported 会让这类样本
无法逐位复核。

与之前所有 SSE2 指令不同，PACK 的结果**不是**逐 lane 同宽二元运算：它把两个
128 位源各自窄化到半宽，再把目的 reg 的结果写进低 64 位、源 rm 的结果写进高
64 位。这是一个非对称骨架，不能塞进 `exec_xmm_lane_op`。

## 决策

### 1. 新增 3 条 SSE2 PACK 指令

| 指令 | 编码 | lane 语义 |
|---|---|---|
| PACKSSWB | `66 0F 63 /r` | 8×16 位有符号 lane 饱和到 8 位有符号 `[-128,127]` |
| PACKUSWB | `66 0F 67 /r` | 8×16 位按有符号解释后钳到无符号 `[0,255]`（负数归零） |
| PACKSSDW | `66 0F 6B /r` | 4×32 位有符号 lane 饱和到 16 位有符号 `[-32768,32767]` |

编码经 Unicorn 2.1.4 最小探针确认，与 `0F 63`（MOVSXD，主 opcode 表）、
`0F 6B`（IMUL imm8，主 opcode 表）不冲突——PACK 位于 `exec_0f` 的 0F 前缀表。

`PACKUSWB` 的关键语义：源按**有符号** 16 位解释后再钳到 `[0,255]`，不是对
16 位无符号取 `min(255)`。上一版探针正是错在这里，加上只算了低 4 lane，
误判 PACK FAIL。

### 2. 新增 `exec_xmm_pack_op` 专用骨架

```rust
fn exec_xmm_pack_op<F>(&mut self, c, rex, mem, start, spec, pack: F) -> Exec
where F: Fn(u128) -> u128
```

两源各自经 `pack` 闭包窄化并 mask 到 `out_bits`，目的 reg 结果写低 64 位、
源 rm 结果写高 64 位。闭包只负责单个 lane 的窄化值，骨架负责输入/输出 mask
与移位隔离，防止窄化结果串到相邻 lane。与等宽 `exec_xmm_lane_op` 分离，避免
把非对称语义塞进同宽骨架。

### 3. 探针、差分 case 与反证

- 探针 `/tmp/probe_pack_037.py`：3 条 opcode 的 `got` 与独立计算器逐字节一致；
  反证确认结果高半来自源 rm、低半来自目的 reg。
- differential 新增 2 个 case：`sse2_pack_wb`（PACKSSWB+PACKUSWB）、
  `sse2_pack_dw`（PACKSSDW×2）。沿用 `lane_case2!`：第一条结果物化到 EAX、
  第二条到 ECX，末态 XMM0 是第二条完整 128 位结果，同时覆盖低半与高半。
- opcode_coverage 68→71：逐条钉死 3 个 opcode 的完整 XMM0 语义。
- differential d16 扩到 23 个 SSE case，d20 逐位断言 2 个新 case 的 EAX/ECX；
  期望值由独立 Python 语义计算器（`/tmp/calc_037_expect.py` /
  `/tmp/calc_037_diff.py`）从差分字节常量推导，并与 Unicorn 真后端逐位印证，
  **不从解释器输出抄写**。
- differential d23 翻转 `sse2_pack_wb` 的高半 lane，语义档必须指认 `xmm[0]`。
- CI Gate 3h 加第 11 条篡改断言：翻转 PFBT 里该 case 的 XMM0 bit96，严格档归档
  必须 `accepted:false`。11 条断言各自从干净副本出发。

## 后果

- 正面：SSE2 打包窄化不再是 Unsupported；case 75→77，语义档 77/77 相等，
  严格档 1850 处差异全 KnownNoise，第 11 条篡改反证证明 PACK 结果高半（来自源
  rm）也进入逐位比较视野。首次引入非对称双源骨架，为后续 PUNPCK/SHUF 铺垫。
- 负面：PFBT 轨迹继续变长，严格档差异从 1754 增至 1850 处（仍全 KnownNoise）；
  `exec_0f` 的 match 分支继续增多。
- 边界：PACK 骨架只处理「两源各自窄化到半宽」；交错（PUNPCK）与洗牌（SHUF）
  是另一类非对称语义，仍未实现。

## 边界（如实登记）

- 仍不实现 x87 / AVX / FMA / SSE 浮点算术、SSE2 饱和乘、`PMULUDQ`、
  PUNPCK 交错、SHUF/PSHUFD，x86-64 之外模式、特权指令、分段前缀完整语义。
- 严格档 1850 处差异按 `DiffKind` / 字段规则归档，非逐条人工审阅。
- Unicorn 仍是离线桥、非实时接管；icicle-emu / WHP 适配层与真实样本差分仍未接入。
- **WP3.7 整体仍未达成**；**M3 仍停在 3/8**（保持零外部 crate 红线）；AC-11 ⚠️。

## 验证

- `cargo test --workspace --all-targets`：510 测试全绿（debug/release）。
- `panopt cpu-diff --foreign <unicorn.pfbt>`：77 case，语义档 `diffs:0` / `equal:true`。
- `panopt cpu-diff --foreign <unicorn.pfbt> --classify`：`needs_review:0` /
  `accepted:true`，1850 处全 KnownNoise。
- 11 条篡改断言各自 `accepted:false`，其中第 11 条针对 PACK 结果高半 lane。
- 12 条 golden 零变化，`golden_digest=0x34c07b816b4d3943`；规则指纹未变；
  `release --verify ok:true`。
