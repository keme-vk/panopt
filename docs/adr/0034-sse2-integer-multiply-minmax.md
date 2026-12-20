# ADR 0034：SSE2 整数乘法与 min/max lane 语义

- 状态：Accepted
- 日期：2026-12-15
- 版本：0.36.0
- 工作包：WP3.7 延续
- 相关：ADR 0013（PFBT v1）、ADR 0014（差异结论归档）、ADR 0030（SSE2 最小子集）、
  ADR 0031（SSE2 整数逻辑/减法/比较）、ADR 0032（SSE2 64 位整数与移位）、
  ADR 0033（SSE2 饱和整数加减）、AC-44

## 背景

0.35.0 覆盖了 SSE2 饱和整数加减，但边界清单仍点名 **SSE2 整数乘法与 min/max
比较**未实现。SIMD 里的字节/字缩放、极值归约常用 `PMULLW`/`PMULHW` 与
`PMINUB`/`PMAXUB`/`PMINSW`/`PMAXSW`；把它们落到 Unsupported 会使这类样本无法
逐位复核。

## 决策

### 1. 新增 6 条 SSE2 乘法/min-max 指令

| 指令 | 编码 | lane 语义 |
|---|---|---|
| PMULLW | `66 0F D5 /r` | 8×16 位有符号 lane 相乘，取低 16 位（wrap） |
| PMULHW | `66 0F E5 /r` | 8×16 位有符号 lane 相乘，取高 16 位（算术右移） |
| PMINUB | `66 0F DA /r` | 16×8 位无符号 lane 逐 lane 取最小值 |
| PMAXUB | `66 0F DE /r` | 16×8 位无符号 lane 逐 lane 取最大值 |
| PMINSW | `66 0F EA /r` | 8×16 位有符号 lane 逐 lane 取最小值 |
| PMAXSW | `66 0F EE /r` | 8×16 位有符号 lane 逐 lane 取最大值 |

编码经 Unicorn 2.1.4 逐条最小实验确认，与已实现 opcode 不冲突。`PMULUDQ`
（`66 0F F4`）本版**不纳入**：真后端高 64 位 lane 结果缺失，属桥 quirk，
宁可少做也不迁就桥缺陷改坏 x86 语义（同 0.34.0 移位 quirk 的处理原则）。

### 2. 复用并修复 `exec_xmm_lane_op` 骨架

每条指令走 `exec_xmm_lane_op`。真后端差分反证暴露一个公共骨架缺陷：原实现
`out |= op(a, b) << shift` 在写回前**未把闭包结果 mask 到 lane 宽度**。饱和加减
与 min/max 因闭包结果本就在 lane 宽内未暴露，但 16 位 lane 的乘法产生 32 位
乘积，左移会溢出污染相邻 lane——例如 `3 × 0xfffd` 的高位把相邻 lane 抬成
`0x0002`。修复为 `out |= (op(a, b) & mask) << shift`，让 lane 隔离对所有闭包
成立，这是本版的核心语义修复。

### 3. 泛化物化宏与差分 case

` sat_case!` 泛化为 `lane_case2!`（中性命名，不再暗示只能用于饱和运算），
仍把第一条 opcode 结果物化到 EAX、第二条到 ECX，各自从 data reload A 避免污染。
新增 3 个 case：`sse2_mul_low_high`、`sse2_minmax_unsigned`、`sse2_minmax_signed`。

- opcode_coverage 65→68：逐条钉死 6 个 opcode 语义，数据取自差分常量以便互相印证。
- differential d16 扩到 21 个 SSE case，d20 逐位断言 3 个新 case 的 EAX/ECX；
  期望值由独立 Python 语义计算器（`/tmp/calc_036_opcode.py`）推导，并与 d16
  末态 XMM 断言交叉印证，**不从解释器输出抄写**。
- differential d22 翻转 `sse2_mul_low_high` 的高位 lane，语义档必须指认 `xmm[0]`。
- CI Gate 3h 加第 10 条篡改断言：翻转 PFBT 里该 case 的 XMM0 bit96，严格档归档
  必须 `accepted:false`。10 条断言各自从干净副本出发。

## 后果

- 正面：SSE2 整数乘法与 min/max 不再是 Unsupported；case 72→75，语义档 75/75
  相等，严格档 1754 处差异全 KnownNoise，第 10 条篡改反证证明乘法高 lane 结果
  进入逐位比较视野；`exec_xmm_lane_op` 的 lane 隔离由「特定闭包成立」提升为
  「对所有闭包成立」。
- 负面：PFBT 轨迹继续变长，严格档差异从 1610 增至 1754 处（仍全 KnownNoise）；
  `exec_0f` 的 match 分支继续增多。
- 边界：闭包仍只处理寄存器/立即数无关的二元 lane 运算；饱和乘、打包仍未实现。

## 边界（如实登记）

- 仍不实现 x87 / AVX / FMA / SSE 浮点算术、SSE2 饱和乘 / 打包（`PACKSSWB`/
  `PACKUSWB`）、`PMULUDQ`，x86-64 之外模式、特权指令、分段前缀完整语义。
- 严格档 1754 处差异按 `DiffKind` / 字段规则归档，非逐条人工审阅。
- Unicorn 仍是离线桥、非实时接管；icicle-emu / WHP 适配层与真实样本差分仍未接入。
- **WP3.7 整体仍未达成**；**M3 仍停在 3/8**（保持零外部 crate 红线）；AC-11 ⚠️。

## 验证

- `cargo test --workspace --all-targets`：506 测试全绿（debug/release）。
- `panopt cpu-diff --foreign <unicorn.pfbt>`：75 case，语义档 `diffs:0` / `equal:true`。
- `panopt cpu-diff --foreign <unicorn.pfbt> --classify`：`needs_review:0` /
  `accepted:true`，1754 处全 KnownNoise。
- 10 条篡改断言各自 `accepted:false`，其中第 10 条针对乘法高位 lane。
- 12 条 golden 零变化，`golden_digest=0x34c07b816b4d3943`；规则指纹未变；
  `release --verify ok:true`。
