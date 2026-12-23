# ADR 0057：VEX FMA3 内核 + 128 位 XMM 形态（VFMADD/VFMSUB/VFNMSUB/VFNMADD × 132/213/231 × SS/SD/PS/PD）

- 状态：Accepted
- 日期：2026-12-23
- 版本：0.57.0
- 相关：ADR 0056（阶段决策：先 FMA3）、ADR 0049（打包浮点）、ADR 0048（标量浮点）、ADR 0047（浮点期望值表）、ADR 0013（PFBT v1）

## 背景

ADR 0056 拍板：0.57.0 起先做 **FMA3**（单舍入乘加）——形态清楚、不动 `Cpu` 结构体
（`xmm: [u128;16]` 不变，只做 128 位 XMM 形态），核心难点只有一个：**精确单舍入内核**。
Unicorn 2.1.4 实测对 VEX FMA 一律 `UC_ERR_INSN_INVALID`（见 ADR 0056 §2），
所以 FMA3 不能靠 Unicorn 真后端差分，需要**独立期望值源**（`PANOPT-FVECT3`）。

## 决策

### 1. 实现范围（0.57.0：128 位 XMM 形态，72 形态中的前半）

| 维度 | 取值 |
|---|---|
| 编码 | 3 字节 VEX `C4 [R X B mmmmm] [W vvvv L pp]`，map=0F38（`mmmmm=2`）、pp=66（`pp=1`）、L=0（128 位） |
| W | W=0 → PS/SS（32 位），W=1 → PD/SD（64 位） |
| 运算 | 0x98/0x99 VFMADD、0x9A/0x9B VFMSUB、0x9C/0x9D VFNMADD、0x9E/0x9F VFNMSUB（偶=打包 PS/PD，奇=标量 SS/SD） |
| 顺序 | 高 nibble 0x9→132、0xA→213、0xB→231（0xA8..=0xB9 同理） |
| 未做 | VFMADDSUB/VFMSUBADD（0x96/0x97、0xA6/0xA7、0xB6/0xB7 明确 Fault + 进 `unsupported_opcodes`）；`L=1`（256 位 YMM）、其它 map/pp、2 字节 VEX C5（隐含 map=0F，非 0F38 → Fault） |

**操作数语义（真机/汇编器逐条确认）**：
- 132：`dst = dst × rm + vvvv`
- 213：`dst = vvvv × dst + rm`
- 231：`dst = vvvv × rm + dst`
- 四类运算：`VFNMADD = -(a×b) + c`、`VFNMSUB = -(a×b) - c`
- 标量（SS/SD）：只写低 32/64 位，高 96/64 位**保留**；打包（PS/PD）：写满 128 位，lane 独立
- **NaN 传播（真机实测）**：按 `dst → vvvv → rm` 顺序取第一个 NaN 并 quiet 化（保留 payload）；
  `0×inf`、`inf−inf` 等无效运算 → QNaN
- ±0 规则：乘积为零且 c 为零 → 符号 `psign & sc`；否则按 IEEE ±0 语义

### 2. 单舍入内核（为什么纯整数，不用 `f32::mul_add`）

- `f32::mul_add` / `f64::mul_add` 走宿主 libm/FMA 指令，跨平台（CI Linux/Windows/macOS）
  NaN 选择与舍入细节可能不同；项目红线是**确定性**（`#![forbid(unsafe_code)]`、零外部 crate）。
- 内核（`crates/panopt-cpu/src/x86.rs`，0.57.0 块）：`U256 { hi, lo }`（两个 u128 拼 256 位）、
  `u256_top54(mag) -> (w, sticky, bits)`（取顶 54 位窗口 + sticky 位 + 位宽）、
  `round_u256_to_f64/f32`（RNE）、`fma_f64_finite` / `fma_f32_finite`、
  `FmaKind { Add, Sub, NmAdd, NmSub }`、`fma_apply64/32`。
- 结构：解码 → inf/nan/zero 特例 → `eff`（有效位 m、指数 E）→ `prod = ma*mb`、`p = ea+eb-2*MB`、
  `q = ec-MB` → 按 `p >= q` 取 hi/lo → `d = hi_p - lo_q`；f64 `d < 150` / f32 `d < 100` 时
  做 U256 精确对齐加减后舍入；否则 lo 已落在舍入窗口之外，直接舍入 hi。
- **验证**：对宿主 glibc `fma`/`fmaf` 做 30 万随机 + 全部边界组合双精度/单精度各 0 不符。

### 3. FVECT3 期望值表（`PANOPT-FVECT3`，4624 行）

- 生成器 `differential/float_vectors_fma.py`：**双源独立复算**
  - 源 1：Python `fractions.Fraction` 精确有理数 + RNE + SDM FMA NaN 规则 → 位模式；
  - 源 2：宿主 libm `fma`/`fmaf`（glibc）交叉验证（非 NaN 行 2576/2576 匹配）。
- 17×17×8 边界组合 × 2 精度 = 4624 行（`f64_fma` 2312 + `f32_fma` 2312），
  字段 `op|a|b|c|expect`，digest `0xba43a1586b0d6993`。
- 消费：`crates/panopt-cpu/tests/float_vectors_fma.rs` 逐行驱动 VFMADD132PD / VFMADD132PS 两条
  打包 132 路径（a×b+c 单舍入；4624 行全匹配）；SS/SD 标量形态由 `opcode_coverage` 覆盖。

### 4. 解码实现（`exec_vex_fma3`）

- `exec_opcode`：`0xc5 | 0xc4 => if rex!=0 || opsize16 || rep!=0 { Fault("VEX 前不得有 REX/66/F2/F3（#UD）") } else { exec_vex_fma3(...) }`。
- VEX2（C5）：R、vvvv=~bits、L、pp；隐含 map=1（0F）、W=0。VEX3（C4）：byte1 R/X/B/mmmmm，byte2 W/vvvv/L/pp。
- `rex = ((!r)<<2)|((!x)<<1)|(!b)`（VEX 的 R/X/B 是反转位）。
- 拒绝：`mmmmm != 2 || pp != 1 || l` 或 op2 ∉ 0x96..=0xBF → `unsupported_opcodes.insert(0x0f00 | op2)` + Fault；
  `(op2 & 0x0f) in {6,7}`（FMADDSUB/FMSUBADD）→ 同上。
- 第三源（rm）读法：标量 `read_scalar_fp`（32/64，可来自内存），打包 `read_xmm`（128）。
- 写回：标量保留高位（`(xmm[dst] & !0xffff_ffff_ffff_ffff) | res`），打包写满。
- 每条指令 NaN 检查顺序 `dst → vvvv → rm`，逐 lane。

### 5. 测试

- `opcode_coverage` 181 → **193**（+12）：
  `vex_fma3_vfmadd132ss_single_rounding_and_high_preserved`、
  `vex_fma3_orders_213_231`、`vex_fma3_sub_nmadd_nmsub_semantics`、
  `vex_fma3_single_rounding_differs_from_mul_then_add`（a=b=1+2^-23 → FMA 2^-46 / MULSS+ADDSS 0）、
  `vex_fma3_packed_ps_pd_lanes`、`vex_fma3_sd_scalar_high64_preserved`、
  `vex_fma3_nan_quiet_propagation_order`、`vex_fma3_invalid_zero_times_inf_gives_qnan`、
  `vex_fma3_rejects_unsupported_vex_forms`、`vex_fma3_2byte_vex_c5_not_accepted_for_fma3_map`、
  `vex_fma3_memory_operand_rm`、`vex_fma3_unmapped_memory_operand_faults_without_partial_write`。
- `float_vectors_fma`（新测试文件，2 条）：schema/digest + `fma3_matches_fvect3_table`（4624 行）。
- `differential.rs`：2 个新 case `vex_fma3_scalar`（132/213/231 SS + 132 SD + NaN 传播 + GPR 物化）
  与 `vex_fma3_packed`（132/213/231 PS + 4 lane 物化）；数据 `SSE_FP_FMA_SCALAR`、`SSE_FP_FMA_PACKED`。
  case 110 → **112**；d38 三条断言（`vex_fma3_scalar` 的 RAX 篡改、`vex_fma3_packed` 的 RCX lane
  篡改、两 case 的期望值核对）。
- **Unicorn 2.1.4 不支持 VEX FMA3**（`UC_ERR_INSN_INVALID`，实测 vfmadd132ps/ss/pd/sd 全部）。
  桥 `differential/unicorn_bridge.py` 新增显式白名单 `UNICORN_UNSUPPORTED_CASES = {vex_fma3_scalar, vex_fma3_packed}`：
  跳过这 2 个 case（不写进 PFBT），stderr 打印 `skipped 2 unicorn-unsupported: ...`；
  因此真后端差分仍 **110 case** 语义档全相等（`diffs:0`）、严格档 3990 处全 KnownNoise、
  `needs_review:0 accepted:true`。
  CI Gate 3h 增加断言：`./unicorn.pfbt` 不得含 `CASE vex_fma3_`、桥 stderr 含 `skipped 2 unicorn-unsupported`。
  **FMA3 没有 Unicorn 真后端**——这是如实登记的能力缺口，不是绕过。
- `cargo test --workspace --all-targets`：660 → **677**（0 failed）。

### 6. 版本与发布

- 版本三处一致 0.57.0（`Cargo.toml`、`Cargo.lock`、`release/PANOPT-REL1.json`），
  `panopt version` → `panopt 0.57.0 · PANOPT/百眼`；`release --verify` → `ok:true`、
  `golden_digest=0x34c07b816b4d3943`（12 条 golden 零漂移）。
- `panopt cpu-diff --emit-cases` 110 → **112**（usage 文案同步）。

## 后果

- FMA3 的 128 位 XMM 形态全部落地（4 运算 × 3 顺序 × 4 宽度 = 48 形态）；
  `Cpu` 结构体未改、`xmm: [u128;16]` 未改、零外部 crate、`#![forbid(unsafe_code)]` 保持。
- **FMA3 没有 Unicorn 真后端**：期望值来自独立 Python 复算（FVECT3），
  与 0.48–0.55 的「Unicorn 真后端 + 期望值表」双轨不同，这条缺口必须在本 ADR 与
  ACCEPTANCE 里如实写明。
- 差分 case 112 个（Unicorn 可执行 110 个），严格档 3990 处 KnownNoise 不变（FMA3 case 被跳过）。
- **WP3.7 整体仍未达成**：x87、AVX（VEX/YMM）未做；M3 仍 3/8；AC-11 ⚠️。
- 后续：0.58.0 已补齐 `VFMADDSUB/VFMSUBADD`（12 个打包形态，ADR 0058），**未做** 256 位 YMM 形态
  （需动 `Cpu.xmm` 类型）；下一步按 ADR 0056 顺序做 x87 四则子集，AVX 最后。

## 0.58.0 更正（REG-015 / REG-016）

> 本节记录 0.57.0 文档与实现中两处已被真机探针推翻的口径，原文保留作历史记录：

- **NaN 传播顺序（REG-015）**：原文「`dst → vvvv → rm`」不准确。真机按**语义操作数** (a→b→c)
  取首个 NaN 并 quiet：132 = `dst→rm→vvvv`、213 = `vvvv→dst→rm`、231 = `vvvv→rm→dst`；
  0.58.0 起 `exec_vex_fma3` 与 FVECT3/FVECT4 参考均按该顺序。
- **无效运算结果（REG-016）**：原文「`0×inf`、`inf−inf` → QNaN」方向不对。x86 真机（FMA3 与 SSE
  `fp32_result/fp64_result`）给出 **indefinite 负 QNaN**：f32 `0xffc00000` /
  f64 `0xfff8000000000000`，不是正 QNaN `0x7fc00000` / `0x7ff8000000000000`。
- **FVECT3 重生成**：`differential/float_vectors_fma.py` 的 `ref_fma` 同步修正后重生成 4624 行，
  digest 由 `0xba43a1586b0d6993` 变为 **`0x4d3cee92f25f67c3`**（行数不变，仅无效运算行修正）。
- **`VFMADDSUB/VFMSUBADD`**：0.57.0 中为显式 Fault + `unsupported_opcodes`，0.58.0 已实现（ADR 0058）。

## 边界（不变）

- 无 MXCSR 建模（固定 RNE）；无异常/信号向量建模；无 AVX/YMM（L=1 一律 Fault）。
- 未实现 opcode 一律 `Step::Fault` + `unsupported_opcodes` 留痕，绝不静默跳过。
- 差分框架的语义档/严格档比较口径不变；Unicorn 仍是离线桥。

## 验证

- `cargo test --workspace --all-targets`（677 条，debug/release）。
- `cargo clippy --workspace --all-targets -- -D warnings` 零警告。
- `differential/float_vectors_fma.py --verify` → 4624 行 digest `0xba43a1586b0d6993`；
  `--host-probe` → 2576 非 NaN 行 0 不符。
- `panopt cpu-diff`（内置自比）`diffs:0`、`--foreign`（Unicorn）110 case 全相等；
  `--classify` → `needs_review:0 accepted:true`（3990 KnownNoise）。
- `panopt release --verify` → `ok:true`、`golden_digest=0x34c07b816b4d3943`。
