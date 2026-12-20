# ADR 0048：SSE 标量浮点（ADDSS/SUBSS/MULSS/DIVSS/SQRTSS 与双精度对应）

- 状态：Accepted
- 日期：2026-12-19
- 版本：0.48.0
- 相关：ADR 0047（浮点期望值表）、ADR 0040（浮点边界）、ADR 0013（PFBT v1）

## 背景

0.39.0 起 SSE2 整数表清表（0.44.0），但 WP3.7 点名的 SSE 浮点仍未做。
用户拍板走"Intel 语义 + 公开测试向量"路径（ADR 0047），本版据此实现
**SSE 标量浮点**——这是浮点阶段 ROI 最高的一批（复用 XMM 骨架，不需要新状态）。

## 决策

### 1. 实现范围（12 个 opcode 形态）

| 前缀 | 运算 | opcode | 说明 |
|---|---|---|---|
| F3 | MOVSS | 0F 10 | reg←reg 保留高 96 位；reg←mem 高位清零 |
| F3 | ADDSS/SUBSS/MULSS/DIVSS/SQRTSS | 0F 58/5C/59/5E/51 | 单精度标量四则 + 平方根 |
| F2 | MOVSD + ADDSD/SUBSD/MULSD/DIVSD/SQRTSD | 同上 | 双精度对应 |

- 依赖 `exec_0f` 已有的 `rep` 前缀分派机制（F2/F3 作为 mandatory prefix），
  与 0.41.0 的 PSHUFLW/PSHUFHW 分派同源。
- 无前缀时这些 opcode 落到未实现兜底，不静默当浮点执行（负例钉死）。
  > **0.49.0 更新**：无前缀 `0F 58/5C/59/5E/51` 已实现为打包浮点 ADDPS/SUBPS/MULPS/DIVPS/SQRTPS，
  > 66 前缀实现为 PD（见 ADR 0049）；无前缀 `0F 10`（MOVUPS）仍未实现、继续显式 Fault。
  > 另：本版的标量 SQRTSS/SQRTSD 误用目的旧值（非单源取源），0.49.0 已修复并登记 **REG-013**。

### 2. 语义来源（不读 GPL 源码）

- 语义按 Intel SDM + IEEE-754，期望值来自 ADR 0047 的 TestFloat 权威表。
- 用 `f32/f64::from_bits` / `to_bits` 做位模式运算，Rust 的 IEEE-754 RNE 语义
  与 TestFloat 逐位一致（208/208 f32_add 向量验证）。
- **完全不读 Unicorn/QEMU 源码**（GPL-2.0 衍生作品风险）。

### 3. 关键边界（探针实证）

| 语义点 | Unicorn 探针结果 | 实现 |
|---|---|---|
| MOVSS reg←reg | 高 96 位保留 | `write_scalar_fp_low` 保留高位 |
| MOVSS reg←mem | 高 96 位清零 | `exec_xmm_movscalar` 按 Operand 类型分派 |
| ADDSS 等 | 只改低 32 位，高位保留 | 同上 |
| -0 + +0 | = +0（IEEE-754 6.3） | Rust f32 语义天然正确 |

## 验证

1. **opcode_coverage**：98 → **102**（4 条新测试：SS 位模式、SD 位模式、MOV 高位语义、无前缀 Fault）。
2. **差分 case**：94 → **96**（`sse_scalar_float_ss` / `sse_scalar_float_sd`）。
3. **篡改断言**：d30（`sse_scalar_float_ss` 的 RAX 位翻转 → 语义档必须红）+ CI Gate 3h 第 18 条。
4. **语义档**：96/96 `diffs:0 equal:true`（解释器 vs Unicorn 真后端）。
5. **严格档**：**2802** 处差异全 KnownNoise（2646 → 2802，+156 来自 2 个新 case），`accepted:true`。
6. **golden**：12 条零漂移，摘要 `0x34c07b816b4d3943` 不变。

## 后果与边界

- 全量测试 **555 → 560**（opcode_coverage +4 / d30 +1；0.48.0 前置工具的 +2 已计入 555 基线）。
- 发布点三处一致 **0.48.0**；C ABI 仍 `0x000100`，事件 schema / 规则版本零改动。
- **WP3.7 整体仍未达成**：x87 / SSE 打包浮点 / AVX / FMA 未做。
- 边界不变：M3 3/8、AC-11 ⚠️、Unicorn 离线桥、零外部 crate（`Cargo.lock source =` 0 行）。

## 引用

- Intel SDM Vol.2：MOVSS / ADDSS / SUBSS / MULSS / DIVSS / SQRTSS 指令语义
- IEEE-754：RNE 舍入、-0 语义、NaN 传播
- ADR 0047：浮点期望值表（Berkeley TestFloat 3e，BSD-3-Clause）
