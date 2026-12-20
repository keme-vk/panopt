# ADR 0052：SSE 打包/格式转换（CVT* 无整数源组）+ FVECT2 cvt 扩展

- 状态：Accepted
- 日期：2026-12-20
- 版本：0.52.0
- 相关：ADR 0047（浮点期望值表）、ADR 0048（SSE 标量浮点）、ADR 0049（SSE 打包浮点）、
  ADR 0050（MIN/MAX + FVECT2）、ADR 0051（CMP/UCOMI + FVECT2 谓词）、ADR 0013（PFBT v1）

## 背景

0.48–0.51 已实现 SSE 浮点算术、位逻辑、极值与比较。剩下的转换族分两组：

- **打包/格式转换**（无 GPR 整数源）：`0F 5A`（PS↔PD、SS↔SD）、`0F 5B`（DQ→PS、
  PS→DQ 的 RNE/截断）、`0F E6`（DQ↔PD 的 RNE/截断）。
- **标量 ↔ GPR 整数转换**：`F3/F2 0F 2A/2C/2D`（留待 0.53.0）。

本 ADR 收第一组（0.52.0 / 10 个 opcode 形态）。

## 决策

### 1. 实现范围（10 个形态，3 条 opcode）

| opcode | 前缀 | 指令 | 源 → 目标 | 写宽 |
|---|---|---|---|---|
| `0F 5A` | 无前缀 | CVTPS2PD | m64 / xmm 低 64 的 2×f32 → 2×f64 | 写满 128 位 |
| `0F 5A` | 66 | CVTPD2PS | 2×f64 → 低 64 的 2×f32 | 低 64 写、高 64 清零 |
| `0F 5A` | F3 | CVTSS2SD | 低 f32 → f64 | 低 64 写、高 64 **保留** |
| `0F 5A` | F2 | CVTSD2SS | 低 f64 → f32 | 低 32 写、高 96 **保留** |
| `0F 5B` | 无前缀 | CVTDQ2PS | 4×i32 → 4×f32（RNE） | 写满 128 位 |
| `0F 5B` | 66 | CVTPS2DQ | 4×f32 → 4×i32（RNE） | 写满 128 位 |
| `0F 5B` | F3 | CVTTPS2DQ | 4×f32 → 4×i32（截断） | 写满 128 位 |
| `0F E6` | F3 | CVTDQ2PD | 低 64 的 2×i32 → 2×f64 | 写满 128 位 |
| `0F E6` | F2 | CVTPD2DQ | 2×f64 → 低 64 的 2×i32（RNE） | 低 64 写、高 64 清零 |
| `0F E6` | 66 | CVTTPD2DQ | 2×f64 → 低 64 的 2×i32（截断） | 低 64 写、高 64 清零 |

非法前缀（真机探针 2026-12-20 `SIGILL`）：`F2 0F 5B`（含 `66 F2` 叠加）与**无前缀 `0F E6`**
→ 显式 `Exec::Fault`（"真机 #UD"），不静默当别的指令。

### 2. 语义（真机探针 + Intel SDM，不建模 MXCSR，固定 RNE）

- 结果位模式全部由整数构造（不经宿主浮点），NaN 显式收口：
  - f32→f64：NaN → quiet（`|0x400000`），payload 左移 29（`0x7f800001 → 0x7ff8000020000000`）；
  - f64→f32：NaN → quiet，payload 右移 29；若低 23 位全 0 则只留 quiet 位（`0x7fc00000`）；
  - 次正规：f32→f64 正规化（`0x00000001 → 0x36a0000000000000`）；f64→f32 按
    `k × 2^-149` 舍入（半到位进位到最小正规）。
- f32↔i32 / f64↔i32：RNE（.5 向偶：2.5→2、3.5→4、-1.5→-2）与截断（3.5→3、-1.5→-1）；
  越界 / NaN / ±inf → `0x80000000`。±0 → 0。
- i32→f32 / i32→f64：`i32` 按有符号解释（`0xffffffff = -1`、`0x80000000 = -2^31`）；
  `-2^31` 精确为 `0xcf000000` / `0xc1e0000000000000`；`0x7fffffff → 0x4f000000`（2^31）。
- 写宽：CVTPS2PD/CVTDQ2PD 写满 128 位（高 64 是转换结果，不是目的旧值）；
  CVTPD2PS/CVTPS2DQ/CVTTPS2DQ/CVTDQ2PS 写满 128 位；CVTPD2DQ/CVTTPD2DQ 低 64 写、高 64 清零；
  CVTSS2SD/CVTSD2SS 标量保留高 64/96。
- 内存源：CVTPS2PD/CVTDQ2PD 读 m64；CVTPD2PS/CVTPS2DQ/CVTTPS2DQ/CVTDQ2PS/CVTPD2DQ/CVTTPD2DQ
  读 m128；CVTSS2SD 读 m32；CVTSD2SS 读 m64。

### 3. 实现

`crates/panopt-cpu/src/x86.rs` 新增：`cvt_f32_to_f64`、`cvt_f64_to_f32`、`cvt_f32_to_i32`、
`cvt_f64_to_i32`、`cvt_i32_to_f32`、`cvt_i32_to_f64`（全整数域实现，不依赖宿主浮点结果位）；
`exec_xmm_cvt_pd(kind)`、`exec_xmm_cvt_dq(kind)`、`exec_xmm_cvt_e6(kind)`；`exec_0f` 新增
`0x5a/0x5b/0xe6` 分派（`rep`/`opsize16` 四/三路）。

### 4. 期望值表（PANOPT-FVECT2 再扩展）

- `differential/float_vectors_ext.py` 新增 `cvt` 组：**8 个 op**（`f32_to_f64`、
  `f64_to_f32`、`f32_to_i32_rne`、`f32_to_i32_trunc`、`f64_to_i32_rne`、`f64_to_i32_trunc`、
  `i32_to_f32`、`i32_to_f64`），边界集 144 行。
- `--testfloat DIR` 并入 Berkeley TestFloat 3e 权威向量（`f32_to_f64` 600、`f64_to_f32` 768、
  `i32_to_f32` 372、`i32_to_f64` 372；逐条与 Python 复算交叉一致才接纳）。TestFloat 的
  `*_to_i32` 默认 round-to-minMag，与 SSE `cvt*2si` 的 RNE/截断语义不同口径 → **不入表**，
  仍以 SDM 参考实现 + 宿主 SSE 探针双源验证。
- 表规模 1168→**3341 行**，digest `0xf2b5281d2fd8c689` → **`0x82e0adafeda5ef94`**；
  `--host-probe`（宿主机 SSE 内联汇编）**3341/3341** 一致。
- `tests/float_vectors_ext.rs`：新增 `sse_cvt_matches_fvect2_table`（逐条驱动 reg 与 mem
  两种源形态）+ `sse_cvt_scalar_preserves_high_and_packed_zero_extend`（写宽断言），
  共 5 条测试。

### 5. 覆盖与门禁

- `opcode_coverage` 129→**138**（+9：ps2pd、pd2ps、标量高保留、NaN 传播、RNE vs 截断、
  DQ2PS/DQ2PD/PD2DQ 截断、非法前缀 Fault、内存源）。
- 差分 case 102→**104**（`sse_fp_cvt_ps_pd`、`sse_fp_cvt_dq`）；d34 两条篡改断言（EAX/ECX）；
  CI Gate 3h **第 22 条**（`sse_fp_cvt_ps_pd` 的 EAX 位翻转）。
- Unicorn 2.1.4 离线桥：语义档 **104/104** `diffs:0 equal:true`；严格档
  **3390→3550** 处全 KnownNoise，`needs_review:0 accepted:true`。
- 全量 **594→607**（opcode_coverage +9 / float_vectors_ext +2 / d34 +2）；debug/release 607
  均通过；fmt/clippy 干净；覆盖率未重跑（按计划 0.56.0）。
- 12 条 golden 零漂移，`release --verify` → `ok:true` / `golden_digest=0x34c07b816b4d3943`。

## 边界（不变）

- WP3.7 整体仍未达成（x87 / SSE 转换标量↔GPR 组（0.53）/ 搬移·重复（0.54–0.55）/ AVX / FMA 未做）；
  M3 3/8；AC-11 ⚠️；Unicorn 仍是离线桥；零外部 crate（`Cargo.lock source =` 0 行）。
- 无 MXCSR 建模：固定 RNE，`LDMXCSR/STMXCSR` 仍显式 Fault（后续阶段统一建模）。
