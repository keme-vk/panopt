# ADR 0058：VEX FMA3 addsub（VFMADDSUB/VFMSUBADD 128 位 XMM）+ REG-015/REG-016 修复 + FVECT4 期望值表

- 状态：Accepted
- 日期：2026-12-23
- 版本：0.58.0
- 相关：ADR 0056（阶段决策：先 FMA3 → x87 → AVX）、ADR 0057（FMA3 内核与 48 形态 + FVECT3）、ADR 0049（SSE 浮点）、ADR 0047（期望值表）

## 背景

ADR 0057 在 0.57.0 落地了 VEX FMA3 的 128 位 XMM 形态中 `VFMADD/VFMSUB/VFNMSUB/VFNMADD` 的
48 个形态，并显式把 `VFMADDSUB/VFMSUBADD`（0x96/0x97、0xA6/0xA7、0xB6/0xB7）列为
「未做 → Fault + `unsupported_opcodes`」。ADR 0056 的顺序要求 FMA3 先收口；
0.58.0 补齐剩余两个运算，并对 0.57.0 的真机探针缺口做修正。

真机探针（gcc 13.3.0 `-mavx2 -mfma`，AT&T 内联汇编，2026-12-23，x86-64 宿主）同时暴露两处缺陷：

1. **REG-015（NaN 优先级）**：0.57.0 `exec_vex_fma3` 固定按 `dst → vvvv → rm` 扫 NaN；
   真机按**语义操作数** (a→b→c，满足 `a×b±c`) 取首个 NaN。
2. **REG-016（无效运算结果）**：0.57.0 内核对 `0×inf`、`inf−inf` 返回正 QNaN
   `0x7fc00000`/`0x7ff8000000000000`；真机 FMA3 与 SSE `fp32_result/fp64_result` 为
   x86 indefinite（负 QNaN）`0xffc00000`/`0xfff8000000000000`。0.57.0 的 Python 参考同错。

## 决策

### 1. 实现范围（12 个打包形态）

| 维度 | 取值 |
|---|---|
| 编码 | 3 字节 VEX `C4`，map=0F38（`mmmmm=2`）、pp=66、L=0（128 位）；opcode 低 nibble 6=VFMADDSUB、7=VFMSUBADD，高 nibble 9/A/B = 132/213/231 |
| 宽度 | W=0 → PS（4×f32）；W=1 → PD（2×f64）；**addsub 仅打包**（SS/SD 不存在） |
| 运算语义 | 132：`dst×rm ± vvvv`；213：`vvvv×dst ± rm`；231：`vvvv×rm ± dst` |
| lane 符号 | **VFMADDSUB：偶 lane 减（a×b − c）、奇 lane 加（a×b + c）**；**VFMSUBADD 相反（偶加奇减）** |
| 写回 | 写满 128 位，lane 独立（每 lane 单舍入 RNE，复用 0.57.0 纯整数 FMA 内核） |
| 其它 | `L=1`（YMM）、非 0F38 map/pp、2 字节 `C5` 仍显式 Fault + `unsupported_opcodes`；前置 REX/66/F2/F3 → #UD Fault |

真机样本：A=[1,2,3,4]、B=[100,200,300,400]、C=[10,20,30,40]（xmm0=A, xmm1=B, xmm2=C）：
132 fmaddsub → [90,420,870,1640]、fmsubadd → [110,380,930,1560]；
213 fmaddsub → [-90,240,-210,560]、fmsubadd → [110,-160,390,-240]；
231 fmaddsub → [999,4002,8997,16004]、fmsubadd → [1001,3998,9003,15996]。
PD 132 [1,2]×[100,200]±[10,20] → fmaddsub [90,420]、fmsubadd [110,380]。

### 2. REG-015 修复：NaN 优先级按语义操作数

- 解码后先用 order 把 `(dst, rm, vvvv)` 映射为 `(a, b, c)`：
  132 `(dst, rm, vvvv)`、213 `(vvvv, dst, rm)`、231 `(vvvv, rm, dst)`；
- 标量与打包均按 `[a, b, c]` 取**第一个 NaN** 并 quiet（保留 payload：f32 `|0x0040_0000`、
  f64 `|0x0008_0000_0000_0000`）；打包逐 lane；
- 真机核对：132 `dst=qnan1, rm=qnan2, vvvv=1` → qnan2；213 `vvvv=qnan1, dst=qnan2` → qnan1；
  231 `dst=qnan1, rm=qnan2, vvvv=1` → qnan2（旧实现分别会选错 qnan1/qnan2/qnan1）；
- 原 `vex_fma3_nan_quiet_propagation_order` 注记更新，新增 `reg_015_*` 锚点（三顺序 × 多 NaN 冲突 + 标量 SS/SD）。

### 3. REG-016 修复：无效运算返回 x86 indefinite

- `fma_f64_finite` / `fma_f32_finite` 的 `0×inf`、`inf−inf` 分支返回
  `0xfff8_0000_0000_0000` / `0xffc0_0000`（负 QNaN / indefinite）；
- `differential/float_vectors_fma.py` 的 `ref_fma` 同步返回 `neg_indef`；
- 重生成 FVECT3（4624 行不变，digest `0xba43a1586b0d6993` → `0x4d3cee92f25f67c3`）；
- 新增 `reg_016_*` 锚点（SS `0×inf`、SD `0×inf`、SS `inf−inf`、打包 132 逐 lane 独立）；
  `float_vectors_fma_schema_and_digest` 增加表内容断言（含负 indefinite、不含正 QNaN）。

### 4. FVECT4 期望值表（`PANOPT-FVECT4`，5202 行）

- 生成器 `differential/float_vectors_fma_addsub.py`（`--gen`/`--verify`/`--host-probe`）与
  `differential/float_vectors_fma_addsub.json`：
  6 op（`{f64,f32}_{fmaddsub,fmsubadd}{132,213,231}`）× 17×17×4 三元组按 2/4 lane 打包 →
  f64 578 行/op、f32 289 行/op → 6×(578+289) = **5202** 行；字段 `op|a|b|c|expect` 32 位十六进制；
  digest `0x6ecd99640ce1d493`。
- 独立复算：复用 FVECT3 的 `fractions` 精确有理数 `ref_fma`（单舍入 RNE），
  NaN 按 a→b→c（REG-015），符号按 lane 奇偶翻转 c 的符号位（`sub = (variant=="fmaddsub") == (lane%2==0)`）。
- 验证：
  - `--verify` 自检锚点：f32 1×1±1→[0,2,0,2]；f64 fmsubadd132 1×1±1→[2,0]；
    f64 fmaddsub213 d=1/r=100/v=10→[-90,110]；f64 fmsubadd231→[1001,999]；
  - `--host-probe`（libm `fma`/`fmaf` 逐 lane）：rows checked **2770** / bad **0** / skipped 2432；
  - 真机 C 探针逐行执行 5202 行：**5202/5202 bad 0**（初版 272 行不符即 REG-016 暴露）。
- 消费：`crates/panopt-cpu/tests/float_vectors_fma_addsub.rs`（2 条）：
  `float_vectors_fma_addsub_schema_and_digest` + `fma3_addsub_matches_fvect4_table`
  （按 order/W 编码 VEX 指令，xmm0=a、xmm1=b、xmm2=c，逐行断言 5202/5202）。

### 5. 实现（`exec_vex_fma3`）

- 删除 0x96/97/A6/A7/B6/B7 的拒绝分支；按 `low = op2 & 0x0f`：
  `is_addsub = matches!(low, 0x6 | 0x7)`、`is_subadd = low == 0x7`；
  `is_scalar = !is_addsub && (op2 & 1) == 1`；
- 打包每 lane `lane_kind = if is_addsub { if (lane & 1 == 0) != is_subadd { FmaKind::Sub } else { FmaKind::Add } } else { kind }`；
- 标量分支（仅 4 运算形态）与打包分支共用 `fma_apply32/64` 单舍入内核；
- 0.57.0 的 `unsupported_opcodes` 语义不变：未实现形态一律 Fault 并留痕。

### 6. 测试与差分

- `opcode_coverage` 193 → **198**（+5：`vex_fma3_addsub_132_lane_pattern`、
  `vex_fma3_addsub_orders_213_231`、`vex_fma3_addsub_memory_operand_rm`、
  `reg_015_fma3_nan_priority_follows_operand_order`、`reg_016_fma3_invalid_operations_yield_x86_indefinite`）；
  `vex_fma3_rejects_unsupported_vex_forms` 的 0x96 拒绝改测 L=1 形态，仍 Fault + `0x0f96` 入报表。
- `float_vectors_fma.rs`：version 断言改 0.58.0；schema/digest 新增 REG-016 断言。
- `float_vectors_fma_addsub.rs`（新测试文件，2 条）。
- `differential.rs`：case 112 → **113**（`vex_fma3_addsub`，数据 `SSE_FP_FMA_ADDSUB`；
  132/132 subadd/213/231/231 subadd 结果物化到 eax/ecx/esi/edi/ebx/ebp/r8/r9/r10，
  并 `mov edx,r8d` 让 213 结果进入语义档比较的前 8 寄存器）；d39 三条断言
  （RAX 篡改、RDX 篡改、全部期望值核对）。
- **Unicorn 2.1.4 不支持 VEX FMA3**：桥 `unicorn_bridge.py` 白名单加入 `vex_fma3_addsub`（3 个跳过），
  stderr `skipped 3 unicorn-unsupported: vex_fma3_scalar, vex_fma3_packed, vex_fma3_addsub`；
  真后端差分仍 **110/110** 语义档 `diffs:0 equal:true`、严格档 **3990** 处全 KnownNoise
  `needs_review:0 accepted:true`；CI Gate 3h 断言 PFBT 无 `CASE vex_fma3_` 且 skipped 3。
- 全量 **677 → 687**（+10：opcode +5、FVECT4 +2、differential d39 +3）。

### 7. 版本与发布

- 版本三处一致 0.58.0（`Cargo.toml`、`Cargo.lock`、`release/PANOPT-REL1.json`），
  `panopt version` → `panopt 0.58.0 · PANOPT/百眼`；`release --verify` → `ok:true`、
  `golden_digest=0x34c07b816b4d3943`（12 条 golden 零漂移）。
- `panopt cpu-diff --emit-cases` 112 → **113**（usage 文案同步）。

## 后果

- FMA3 128 位 XMM 形态补齐（0.57.0 的 48 形态 + 本版 12 个 addsub 打包形态；addsub 没有标量形态）。
- **REG-015 / REG-016 修复**：NaN 优先级与 x86 无效运算结果与真机一致；FVECT3 表重生成、FVECT4 新建；
  0.57.0 的文档/实现旧口径在 ADR 0057 与本版 CHANGELOG 加更正注记。
- 差分 case 113 个（Unicorn 可执行 110 个），严格档 3990 处 KnownNoise 不变（FMA3 case 仍被跳过）。
- **WP3.7 整体仍未达成**：x87、AVX（含 YMM/AVX2）未做；M3 仍 3/8；AC-11 ⚠️；
  **FMA3 无 Unicorn 真后端**（FVECT3/FVECT4 独立期望值源）。
- 后续按 ADR 0056：**x87 四则子集 → AVX 最后**（256 位 YMM 形态需先改 `Cpu.xmm` 类型，未排期）。

## 边界（不变）

- 无 MXCSR 建模（固定 RNE）；无异常/信号向量建模；无 AVX/YMM（L=1 一律 Fault）。
- 未实现 opcode 一律 `Step::Fault` + `unsupported_opcodes` 留痕，绝不静默跳过。
- 零外部 crate、`#![forbid(unsafe_code)]`（Rust 侧）；差分框架语义档/严格档口径不变；Unicorn 仍是离线桥。

## 验证

- `cargo test --workspace --all-targets`（**687** 条，debug/release）。
- `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings` 零告警。
- `python3 differential/float_vectors_fma.py --verify` → 4624 行 digest `0x4d3cee92f25f67c3`；
  `--host-probe` → 2576 非 NaN 行 0 不符。
- `python3 differential/float_vectors_fma_addsub.py --verify` → 5202 行 digest `0x6ecd99640ce1d493`；
  `--host-probe` → 2770 checked / 0 bad / 2432 skipped；真机 C 探针 5202/5202 bad 0。
- `panopt cpu-diff`（内置自比）`cases:113 diffs:0 equal:true`；`--inject` → `equal:false`；
  `--foreign`（Unicorn 桥）110/110 语义档相等、`--classify` → `needs_review:0 accepted:true`（3990 KnownNoise）。
- `panopt release --verify` → `ok:true`、`golden_digest=0x34c07b816b4d3943`。
