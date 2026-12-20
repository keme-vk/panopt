# ADR 0053：SSE 标量 ↔ GPR 整数转换（CVT*2SI / CVTSI2SS/SD，含 REX.W 64 位）+ REG-014

- 状态：Accepted
- 日期：2026-12-20
- 版本：0.53.0
- 相关：ADR 0047（浮点期望值表）、ADR 0048（SSE 标量浮点）、ADR 0052（打包/格式转换）、
  ADR 0013（PFBT v1）

## 背景

0.48–0.52 覆盖了 SSE 浮点的算术、位逻辑、极值、比较与打包/格式转换。剩余转换组是
**标量 ↔ GPR 整数转换**：`F3/F2 0F 2A`（整数 → 标量浮点）、`F3/F2 0F 2C/2D`
（标量浮点 → 整数，截断 / RNE），REX.W 形式操作 64 位。同时 0.52.0 的
`cvt_f32_to_i32` / `cvt_f64_to_i32` 在 `abs(x) ∈ [0.5, 1.0)` 区间存在缺陷（REG-014），
本版一并修复并登记。

## 决策

### 1. 实现范围（6 个 opcode 形态 + 3 条 MMX 显式 Fault）

| opcode | 前缀 | 指令 | 源 → 目标 | 写宽 |
|---|---|---|---|---|
| `0F 2A` | F3 | CVTSI2SS | r/m32（REX.W: r/m64）→ xmm 低 32 位 f32 | 低 32 写、高 96 **保留** |
| `0F 2A` | F2 | CVTSI2SD | r/m32（REX.W: r/m64）→ xmm 低 64 位 f64 | 低 64 写、高 64 **保留** |
| `0F 2C` | F3 | CVTTSS2SI | xmm/m32 f32 → GPR（REX.W: r64），**截断向零** | r32 写、高 32 清零 |
| `0F 2C` | F2 | CVTTSD2SI | xmm/m64 f64 → GPR（REX.W: r64），**截断向零** | r32 写、高 32 清零 |
| `0F 2D` | F3 | CVTSS2SI | xmm/m32 f32 → GPR（REX.W: r64），**RNE** | r32 写、高 32 清零 |
| `0F 2D` | F2 | CVTSD2SI | xmm/m64 f64 → GPR（REX.W: r64），**RNE** | r32 写、高 32 清零 |

真机探针（2026-12-20，`/tmp/cvt053/`，`SIGILL` 捕获）确认：

- 无 F3/F2 的 `0F 2A` 是 MMX `CVTPI2PS` / `CVTPI2PD`（`0F 2C/2D` 是 `CVTTPS2PI`/`CVTPS2PI` 等）：
  本子集不建模 MMX 状态 → 返回显式 `Exec::Fault`，不静默当作 SSE 指令。
- `66` 与 F3/F2 叠加时 `66` 被忽略（`66 F3 0F 2A` 仍是 CVTSI2SS）；F2/F3 同现时
  **最后一个生效**（与 0.41.0 `0F 70` 前缀分派口径一致，`rep` 取最后出现的 mandatory prefix）。
- ModRM 角色：`0F 2A` 的 `rm` 是 GPR/mem 源、`reg` 是 XMM 目的；`0F 2C/2D` 的 `reg`
  是 GPR 目的、`rm` 是 XMM/mem 源。两者方向相反（`sse_cvt_gpr_rm_and_reg_roles_not_swapped` 钉死）。
- REX.W 选 64 位源（2A）或 64 位目的（2C/2D）；r32 目的写 GPR 时**高 32 位清零**（x86-64 规则）。

### 2. 语义（全整数域，固定 RNE，不经宿主浮点）

- `f32/f64 → i32/i64`：RNE（`.5` 向偶：`2.5→2`、`3.5→4`、`-2.5→-2`、`0.5→0`、
  `0.625→1`、`0.75→1`、`-0.625→-1`、`2.75→2`、`-2.75→-2`）或截断向零
  （`3.5→3`、`-0.625→0`）；f64 大整数 `2^53+1→2^53`、`2^53+3→2^53+4`、
  `-(2^40+1.5)→-1099511627778`（RNE）/ `-1099511627777`（截断）。
- 越界 / NaN / ±inf → `0x8000_0000`（i32）或 `0x8000_0000_0000_0000`（i64）
  （Intel「integer indefinite」；`-2^63` 与 indefinite 位模式同值，仍按有效值返回）。
- `i32/i64 → f32/f64`：有符号整数域取绝对值后构造位模式再按需要加符号；`i64` 用
  `wrapping_neg` 避免 `i64::MIN` 溢出；`i64::MIN` / `i64::MAX` 上溢到 f32 时按 RNE
  舍入到 `-2^63` / `2^63` 对应位模式；`-2^63` 转 f64 精确（2 的幂）。
- 写宽：CVTSI2SS/SD 只写目的 XMM 低 32/64，高 96/64 保留旧值；
  CVT*2SI 写满 GPR（r32 高 32 清零、r64 全 64 位）。

### 3. 实现

`crates/panopt-cpu/src/x86.rs`：

- **修复 REG-014**：`cvt_f32_to_i32` / `cvt_f64_to_i32` 在 `e == -1`（`abs(x) ∈ [0.5, 1.0)`）
  分支原写成 `frac < 0x40_0000 / < 2^51 → 0`，导致 `0.625` RNE 得 `0` 而非 `1`。
  正确语义：仅恰为 ±0.5（`frac == 0`）时 ties-to-even 到 `0`，其余 `> 0.5` 的 RNE 到 ±1。
  同一逻辑同步修进 `differential/float_vectors_ext.py` 的 Python 参考。
- 新增 `cvt_f32_to_i64`、`cvt_f64_to_i64`（RNE/截断 + 越界/NaN indefinite）、
  `cvt_i64_to_f32`、`cvt_i64_to_f64`（整数域位模式构造）。
- 新增 `exec_xmm_cvt_int_to_fp(c, rex, mem, start, bits)`（`0F 2A`，`read_op` 读 GPR/mem，
  `write_scalar_fp_low` 只写低 lane）与 `exec_xmm_cvt_fp_to_int(c, rex, mem, start, src_bits, trunc)`
  （`0F 2C/2D`，`read_scalar_fp` 读 XMM 低/ mem，`set_reg(reg, dst_w, r)`）。
- `exec_0f` 新增 `0x2a/0x2c/0x2d` 分派（`rep` 三路：F3/F2/其它 → 显式 Fault）。

### 4. 期望值表（PANOPT-FVECT2 再扩展）

- `differential/float_vectors_ext.py` VERSION 0.53.0；`CVT_OPS`/`CVT_FUNCS` 扩展 6 个 op：
  `f32_to_i64_rne`、`f32_to_i64_trunc`、`f64_to_i64_rne`、`f64_to_i64_trunc`、
  `i64_to_f32`、`i64_to_f64`；新增 `CVT_F32_EXTRA`、`CVT_F64_EXTRA`、`CVT_I64_BOUNDARY`
  边界行。
- `--testfloat` 并入 14 个 Berkeley TestFloat 3e 文件（新增 `f32_to_i64` 600、
  `f64_to_i64` 768、`i64_to_f32` 756、`i64_to_f64` 756，以及四个 `*_minmag.txt` 截断口径
  文件作为浸泡用例），逐条与 Python 复算一致才接纳。
- 表规模 3341→**10315 行**（1024 min/max + 144 cmp + **9147 cvt**），
  digest `0x82e0adafeda5ef94` → **`0xe4e352533d0f6b7f`**；
  `--host-probe`（宿主机 SSE 内联汇编，新增 `cvt_f32_i64`/`cvtt_f32_i64`/`cvt_f64_i64`/
  `cvtt_f64_i64`/`cvt_i64_f32`/`cvt_i64_f64`）**10315/10315** 一致。
- `tests/float_vectors_ext.rs`：schema 行数 3341→10315、位宽规则支持 `i64_` 与
  `_to_i64_*`；新增 `sse_scalar_cvt_matches_fvect2_table`（全部 9147 cvt 行 × reg/mem
  两形态驱动标量 2A/2C/2D/5A；XMM 目的检查低 lane 且高位保留 `SCALAR_OLD_XMM0`，
  GPR 目的完整 64 位比较）、`sse_cvt_rne_half_to_one_range_reg_014`（REG-014 回归锚点）；
  打包组 `sse_cvt_matches_fvect2_table` 仅驱动 8 个打包 op（`checked == 4871`）；
  原 `sse_cvt_scalar_preserves_high_and_packed_zero_extend` 等保留，共 **7 条**。

### 5. 覆盖与门禁

- `opcode_coverage` 138→**152**（+14：R32 符号与高保留、REX.W 64 位舍入、RNE 平局与
  REG-014、R32 清零高 32 与边界、截断、SD 组、GPR 角色不互换、内存源宽度、
  无 F3/F2 MMX Fault、legacy 前缀交互）。
- 差分 case 104→**106**（`sse_cvt_gpr_ss`、`sse_cvt_gpr_sd`；新增 `SSE_CVT_GPR` 数据表
  覆盖 2.5 / -2.75 / 2^32 / 2^31 / 2^5+1 / 2^63 / 0.75 / -2.75 / 哨兵 / QNaN）；
  d35 两条篡改断言（RAX 与 RCX 位翻转）+ CI Gate 3h **第 23 条**（篡改
  `/tmp/unicorn.pfbt.clean` 中 `sse_cvt_gpr_ss` 的 RAX，断言 rc=1 / `accepted:false` /
  指认 `sse_cvt_gpr_ss`）。
- Unicorn 2.1.4 离线桥：语义档 **106/106** `diffs:0 equal:true`；严格档
  **3550→3758** 处全 KnownNoise（+208），`needs_review:0 accepted:true`。
- 全量 **607→625**（opcode_coverage +14 / float_vectors_ext +2 / d35 +2）；debug/release
  各 625 通过；fmt/clippy 干净；覆盖率未重跑（按计划 0.56.0）。
- 12 条 golden 零漂移，`release --verify` → `ok:true` / `golden_digest=0x34c07b816b4d3943`。

## REG-014

| 项 | 内容 |
|---|---|
| 引入 | 0.52.0（`cvt_f32_to_i32` / `cvt_f64_to_i32` 的 `e == -1` 分支） |
| 症状 | `CVTSS2SI` / `CVTSD2SI`（RNE）对 `abs(x) ∈ [0.5, 1.0)` 的值给出 0 而非 ±1（如 `0.625 → 0`，应为 1） |
| 根因 | `e == -1` 分支按 `frac < 0x40_0000` / `< 2^51` 返回 0，实际只有 `frac == 0`（恰 ±0.5）才 ties-to-even 到 0 |
| 修复 | 仅 `trunc || frac == 0` 返回 0，其余按符号返回 ±1；Rust 与 Python 参考同步修正 |
| 锚点测试 | `tests/float_vectors_ext.rs::sse_cvt_rne_half_to_one_range_reg_014`、`opcode_coverage.rs::sse_cvtss2si_rne_ties_and_reg014`、`reg_014_*` 别名（见 `docs/REGRESSIONS.md`） |

## 边界（不变）

- WP3.7 整体仍未达成（x87 / SSE 搬移·重复（0.54–0.55）/ AVX / FMA 未做）；M3 3/8；
  AC-11 ⚠️；Unicorn 仍是离线桥；零外部 crate（`Cargo.lock source =` 0 行）。
- 无 MXCSR 建模：固定 RNE；MXCSR 舍入模式控制未建模（`LDMXCSR`/`STMXCSR` 仍显式 Fault）。
- MMX 指令（无 F3/F2 的 `0F 2A/2C/2D`）不实现，只返回显式 Fault。
