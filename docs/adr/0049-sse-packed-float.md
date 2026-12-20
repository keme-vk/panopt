# ADR 0049：SSE 打包浮点（ADDPS/SUBPS/MULPS/DIVPS/SQRTPS 与 PD 对应）

- 状态：Accepted
- 日期：2026-12-19
- 版本：0.49.0
- 相关：ADR 0047（浮点期望值表）、ADR 0048（SSE 标量浮点 / REG-013）、ADR 0040（浮点边界）、ADR 0013（PFBT v1）

## 背景

0.48.0 已实现 SSE 标量浮点（12 个 opcode 形态）并建立了 TestFloat 3e（BSD-3-Clause）
期望值表（2016 条）。打包浮点是浮点阶段下一批 ROI 最高的指令：
与标量共用 XMM lane 骨架和 `f32/f64` 位模式语义，不需要新状态；
0.48.0 的期望值表已覆盖 f32/f64 的 add/sub/mul/div/sqrt，可直接逐条驱动验证。

同时，0.48.0 的标量 `SQRTSS/SQRTSD` 误把目的寄存器旧值当被开方数（`a.sqrt()`）——
因为当时的测试和差分 case 都用 `xmm1,xmm1` 同寄存器形式而未被发现。
本版在实现打包浮点前先按 Intel SDM 复核单源语义，登记并修复 **REG-013**。

## 决策

### 1. 实现范围（10 个 opcode 形态）

同一组 opcode 由 mandatory prefix 四路分派（`rep` 已在 `step()` 解析）：

| 前缀 | 形式 | 指令 | opcode | lane |
|---|---|---|---|---|
| 无 | 打包 PS | ADDPS / SUBPS / MULPS / DIVPS / SQRTPS | 0F 58 / 5C / 59 / 5E / 51 | 4 × f32 |
| 66 | 打包 PD | ADDPD / SUBPD / MULPD / DIVPD / SQRTPD | 66 0F 58 / 5C / 59 / 5E / 51 | 2 × f64 |
| F3 | 标量 SS（0.48.0） | ADDSS / SUBSS / MULSS / DIVSS / SQRTSS | 同上 | 低 32 位 |
| F2 | 标量 SD（0.48.0） | ADDSD / SUBSD / MULSD / DIVSD / SQRTSD | 同上 | 低 64 位 |

- 操作数：`reg, reg` 或 `reg, m128`（内存 16 字节小端读取，复用 `read_xmm`）。
- 打包结果写满 128 位；每个 lane 独立，NaN 不得污染相邻 lane。
- **单源语义**：`SQRTPS/SQRTPD` 与标量 SQRT 一样只取源 `rm`，忽略目的旧值。

### 2. 语义实现（与 0.48.0 共用核心）

- 新增 `fp_lane(bits, kind, a, b)`：kind 0..4 = ADD/SUB/MUL/DIV/SQRT，
  `f32/f64::from_bits` / `to_bits` 执行 IEEE-754 RNE；SQRT 只使用 `b`。
- 新增 `fp32_result` / `fp64_result` 显式收口 NaN（**不依赖宿主 NaN payload 平台差异**）：
  - 真机 SSE 探针（0.49.0，Linux x86-64 内联汇编）确认规则：
    **若源1是 NaN（无论 S/Q）返回 quiet(src1)；否则若源2是 NaN 返回 quiet(src2)**；
    两者都是 NaN 时源1胜（`qNaN1 + sNaN2 → qNaN1`）。
  - 源都非 NaN 而结果才是 NaN（无效运算，如 `0/0`、`inf-inf`、`sqrt(-1)`）→
    x86 indefinite `0xFFC00000`（f32）/ `0xFFF8000000000000`（f64）。
  - 与 TestFloat 3e 表的全部 NaN 条目逐位一致（2016/2016）。
- 标量路径 `exec_xmm_scalar_arith` 改用 `fp_lane` 并修正 SQRT 单源（REG-013）。
- 打包路径 `exec_xmm_packed_float` 逐 lane 循环调用 `fp_lane` 并拼回 128 位。
- **不读 Unicorn/QEMU 源码**（GPL-2.0 衍生作品风险）；语义来自 Intel SDM、IEEE-754 与公开向量。

### 3. 负例与边界

- 无前缀 `0F 10`（MOVUPS）仍未实现 → **Fault**，不得静默执行（原有测试保留）。
- 无前缀 `0F 58` 现在必须按 ADDPS 改满 4 个 lane；若只改低 lane 就是误当 ADDSS（测试钉死两者差异）。
- F2/F3 与 66 同时出现时沿用标量前缀优先的既有解析（未定义组合，不作为契约）。
- 内存操作数不额外要求 16 字节对齐（沿用 0.32.0 以来 `read_xmm` 的宽松语义）。

### 4. 验证

1. **期望值表驱动**（`tests/opcode_coverage.rs` 的 2 条新测试，不新增外部依赖）：
   - `sse_packed_float_matches_testfloat_vectors`：2016 条逐条用**打包指令**执行，
     `a/b` 填满所有 lane，逐位比对期望（SQRT 为单源、目的填垃圾值）。
   - `sse_scalar_float_matches_testfloat_vectors`：同 2016 条逐条用**标量指令**执行，
     比对低 lane 位模式并断言高位哨兵保留。
2. **opcode_coverage**：102 → **108**（+ packed PS/PD 位模式、m128 源与 NaN 规则、
   2 条向量驱动、REG-013 单源锚点）。
3. **差分 case**：96 → **98**（`sse_packed_float_ps` / `sse_packed_float_pd`）：
   ADDPS/ADD-PD 与 SQRTPS/SQRT-PD 结果逐 lane 经 `movd` + `psrldq` 物化到 GPR。
4. **篡改断言**：d31（翻转 `sse_packed_float_ps` 的 RBX = lane3 6.0f 最低位 → 语义档必须红）
   + CI Gate 3h 第 19 条（严格档 `accepted:false`、退出码 1、指认该 case）。
5. **真后端差分**（Unicorn 2.1.4 离线桥）：语义档 **98/98** `diffs:0 equal:true`；
   严格档 **2958** 处差异全 KnownNoise（2802 → 2958，+156 = PS 72 + PD 84），
   `needs_review:0, accepted:true`。
6. **golden**：12 条零漂移，摘要 `0x34c07b816b4d3943` 不变；发布清单 `ok:true`。

## 后果与边界

- 全量测试 **560 → 567**（opcode_coverage +6、d31 +1）；debug/release 双跑。
- 修复并登记 **REG-013**（0.48.0 标量 SQRT 单源缺陷），见 `docs/REGRESSIONS.md`。
- 发布点三处一致 **0.49.0**；C ABI 仍 `0x000100`，事件 schema / 规则版本零改动。
- **WP3.7 整体仍未达成**：x87、打包浮点比较/极值/逻辑（CMPPS/PD、MINPS/PD、MAXPS/PD、
  AND/OR/XORPS/PD 等）、AVX、FMA 未做。
- 边界不变：M3 3/8、AC-11 ⚠️、Unicorn 离线桥、零外部 crate（`Cargo.lock source =` 0 行）。

## 引用

- Intel SDM Vol.2：ADDPS/SUBPS/MULPS/DIVPS/SQRTPS、ADDPD/SUBPD/MULPD/DIVPD/SQRTPD、
  SQRTSS/SQRTSD（单源语义）
- IEEE-754：RNE 舍入、NaN 传播、无效运算 indefinite
- ADR 0047：浮点期望值表（Berkeley TestFloat 3e，BSD-3-Clause）
- ADR 0048：SSE 标量浮点
