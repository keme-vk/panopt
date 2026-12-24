# ADR 0063：FMA3 YMM（VEX.256 打包）+ PANOPT-FVECT8 期望值表

- 状态：Accepted
- 日期：2026-12-25
- 版本：0.63.0
- 相关：ADR 0062（AVX VEX.256 YMM 高半，本版直接前驱）、ADR 0061（AVX VEX.128）、
  ADR 0057/0058（VEX FMA3 XMM 形态与 addsub、REG-015/REG-016）、ADR 0056（阶段决策）

## 背景

0.57.0/0.58.0 落地了 VEX FMA3 的 XMM 形态（`L=0`，60 个形态），但 `exec_vex` 对 `L=1` 一刀切 Fault ——
FMA3 的 YMM 形态一直没做。0.62.0 把 `ymm_hi` 做成了真实 YMM 高 128 位之后，剩下的只是把 FMA3 的
打包形态扩展到 256 位（低/高两半各算一次 128 位 FMA，不改变任何 128 位语义），并用权威期望值表
（FVECT8）钉死这 36 个形态的正确性 —— 不再像 0.57–0.62 那样让 YMM 路径只靠少量差分锚点。

## 决策

### 1. 分派：只放开打包形态的 L=1

- `exec_vex`：删掉对 FMA3 的 `if vex.l { Fault }` 一刀切，直接 `exec_vex_fma3_parsed(vex, op2, c, mem, start)`。
- `exec_vex_fma3_parsed` 开头：
  - `low = op2 & 0x0f`，`is_addsub = matches!(low, 0x6 | 0x7)`；
  - **标量形态（low 为奇：9/B/D/F）+ `L=1` 是 #UD**（SDM：标量 VEX 指令要求 L=0）→
    `unsupported_opcodes.insert(0x0f00 | op2)` + Fault，且发生在触碰任何内存/寄存器之前（fail-closed）；
  - 打包形态（low 6/7/8/A/C/E）+ `L=0` 走原有 128 位路径（行为逐字不变）；`L=1` 走 256 位打包路径。
- 编码：`0xC4 E2 [W vvvv L=1 pp=1] op2 C1` → `[0xC4, 0xE2, 0x6D/0xED, op2, 0xC1]`
  （vvvv=2、W=0 → 0x6D、W=1 → 0xED）。
- 36 个打包形态：6 变体（`VFMADD / VFMSUB / VFNMADD / VFNMSUB / VFMADDSUB / VFMSUBADD`）×
  3 顺序（132/213/231）× PS/PD。
  opcode 低 nibble：6=addsub、7=subadd、8=fmadd、A=fmsub、C=fnmadd、E=fnmsub；高 nibble：9=132、A=213、B=231；
  PS/PD 由 W（0/1）选。

### 2. 状态与计算：抽出纯函数 `fma_packed_128`

- `fn fma_packed_128(op2: u8, a: u128, b: u128, c: u128, is_sd: bool) -> u128`（放在 `fma_apply32` 之后）：
  把 0.57/0.58 `exec_vex_fma3_parsed` 里的 lane 循环原样抽出 —— 5 个参数决定 variant/顺序，先按 a→b→c
  扫 NaN 并 quiet，再按 addsub/subadd 与 lane 奇偶决定 `FmaKind::Sub/Add`，逐 lane 调 `fma_apply64/32`。
- 256 位路径：dst、vvvv 两处读 `(xmm[i], ymm_hi[i])`；rm 走 `read_ymm`（寄存器取两半；内存 **32 字节小端、不要求对齐**，
  含 RipRel）；按语义顺序把三个操作数的低/高半配对（132 `(dst, rm, vvvv)`、213 `(vvvv, dst, rm)`、
  231 `(vvvv, rm, dst)`），`self.xmm[dst] = fma_packed_128(低半)`、`self.ymm_hi[dst] = fma_packed_128(高半)`。
- 128 位路径尾部改调 `fma_packed_128` 一次；标量分支的 `kind` 计算保持原样。
- 不引入 u256、不改 `BackendState`/PFBT 字段（`ymm=` 已在 0.61 定义）。

### 3. FVECT8 期望值表（`PANOPT-FVECT8`）

- `differential/float_vectors_fma256.py` → `float_vectors_fma256.json`：**2016 行**（36 形态 × 56 向量 =
  34 条步长旋转 + 9 条特殊 + 13 条全非 NaN 旋转），每行 `op|a|b|c|expect` 各 64 hex（256 位 = 8×f32 / 4×f64
  小端 lane；hex 末 32 位是低 128 位）。`version = 0.63.0`，digest `0x2fb2bfd835decafd`。
- 期望值复用 FVECT3 的 `ref_fma` / `_decode` / `_is_nan` / `fnv1a`：每半、每 lane 独立按 SDM 语义
  （variant 的符号翻转：fmsub 翻 c、fnmadd 翻 a、fnmsub 翻 a&c、fmaddsub 偶 lane 翻 c、fmsubadd 奇 lane 翻 c；
  先判 NaN 再变换）算出单舍入 RNE 位模式。
- `--verify` 通过；`--host-probe`（宿主 libm `fma/fmaf`）`checked 497 bad 0` —— 含 NaN 的行跳过，由真机复核覆盖。

### 4. 真机复核：独立 .s 汇编，不用 intrinsics 当准

- 沙箱 CPU 支持 `avx avx2 fma`。**教训**：不能拿 gcc intrinsics 直调当准 —— 编译器会改选等价但
  NaN 符号/参数优先级不同的 VEX 编码（`-O2` 只选 132、`-O0` 会改选 213/231），本沙箱 intrinsics 探针
  给出 **8 处假失配**（例如 `f32_fmsubadd213#192`、`f64_fmsubadd213#408`）。
- 改为**独立汇编** `/tmp/fmafuncs.s`：36 个符号 `hw_{ps,pd}_{variant}{order}`，各自一条精确编码
  `v{variant}{order}ps %ymm1,%ymm2,%ymm0; ret`（dst=ymm0 / rm=ymm1 / vvvv=ymm2），C 驱动逐行 2016 行比对 →
  **2016/2016 全等，bad 0**。
- 真机 NaN 规则补证：单 NaN 位置矩阵显示 `fmsubadd` 在 c 为 NaN 的 lane（奇 lane / 偶加减）符号为负 ——
  这是「c 被取反（−c）」导致的，与 FVECT3 `ref_fma`「先扫 NaN 再变换」的语义一致；FMA3 顺序参数 (a,b,c)
  优先级与 FVECT3/4 相同（132: dst→rm→vvvv；213: vvvv→dst→rm；231: vvvv→rm→dst）。

### 5. 差分 case 与篡改断言

- `fma3_ymm_packed`（`FMA256_DATA` 512 字节）：0x000 A f32=1..8；0x020 B f32=8..1；0x040 C f32=0.5×8；
  0x060 D f64=1..4；0x080 E f64=0.5/1.5/2.5/3.5；0x0A0 N f32=`0x7F800001`×8（SNaN）。
  输出：0x0C0 `vfmadd132ps`（A*B+C 打包 256）、0x0E0 `vfmaddsub213pd`（E*D±E）、
  0x100 `vfmadd132ps`（vvvv=SNaN → 全 quiet）；`vzeroall` 收尾。
- 指令字节经汇编器 + `objdump` 核对；`CASES` 119→**120**；`panopt.rs` 断言 120 / usage 文案「导出 120 个 case」。
- d44 两条（`differential::` 67→**69**）：
  - `d44_semantic_profile_detects_tampered_fma3_ymm_high_result`：篡改 `ymm_hi[0]` bit0 →
    语义档必抓 `DiffKind::Xmm` / field `ymm_hi[0]`；
  - `d44_fma3_ymm_case_has_expected_interpreter_results`：三块 u128 锚点（0xC0 低 `0x41a4_0000_4194_0000_4168_0000_4108_0000`
    高 `0x4108_0000_4168_0000_4194_0000_41a4_0000`；0xE0 低 `0x4012_0000_…_0000` 高 `0x4031_8000_…_4014_0000`；
    0x100 低/高 `0x7fc0_0001`×4）与 `vzeroall` 清空。
- `panopt cpu-diff --verbose` → `cases:120 steps:1133 diffs:0 equal:true`。

### 6. 测试

- 新 `crates/panopt-cpu/tests/float_vectors_fma256.rs` 6 条：
  `float_vectors_fma256_schema_and_digest`（schema/version 0.63.0/2016 行/digest/64 hex + 锚点：
  fmsub132(1,1,−1)=2、+0×−0+(−0)=−0、0×inf→负 indefinite、sNaN→`0x7fc00001`、max×max+1→+inf）、
  `fma3_ymm_matches_fvect8_table`（2016 行逐行驱动，断言 `(xmm[0], ymm_hi[0])` 与源寄存器两半不被踩，覆盖 36 形态）、
  `fma3_ymm_scalar_with_l1_faults_and_records_opcode`（0x99/9B/9D/9F/A9/AB/B9/BF）、
  `fma3_ymm_memory_operand_reads_32_bytes`（`vfmadd132ps ymm0, ymm1, [rdx]`，rdx=0x2020，低 `[1.5,2.5,3.5,4.5]`、
  高 `[10.5,12.5,14.5,16.5]`）、`fma3_ymm_memory_straddling_unmapped_page_faults`（rdx=0x2FF0 跨页 Fault）、
  `fma3_ymm_in_place_dst_equals_sources`。
- `opcode_coverage::vex_fma3_rejects_unsupported_vex_forms` 重写：0x99 标量+L=1 Fault 且报表 `0x0f99`；
  `0F38 0x08` 未实现；66 前缀 Fault；**0x96 L=1 现在可执行**（bcast 1/1/2 → 偶 lane −1.0、奇 lane 3.0）。
- 计数：全量 debug 748→**756**（+6 FVECT8 + 2 d44）；`opcode_coverage` 仍 **210**；`differential::` 67→**69**。

### 7. Unicorn 桥（白名单 9→10）

- Unicorn 2.1.4 对 VEX FMA3（`0xC4 …` FMA3 opcode）报 `UC_ERR_INSN_INVALID`，不能作为 FMA3 真后端 →
  `UNICORN_UNSUPPORTED_CASES` 加 `fma3_ymm_packed`，**10 个**：`avx_vex128_convert, avx_vex128_fp,
  avx_vex128_int, avx_vex256_fp, fma3_ymm_packed, vex_fma3_addsub, vex_fma3_packed, vex_fma3_scalar,
  x87_fpu_cmp, x87_fpu_subset`。
- 可运行 case = 120 − 10 = **110**（与 0.58–0.62 相同）：`--foreign` → `cases:110 steps:884 diffs:0 equal:true`；
  严格档 `total:3990 known_noise:3990 needs_review:0 accepted:true`。
- CI Gate 3h：增 `! grep -q '^CASE fma3_ymm_packed' ./unicorn.pfbt`，skipped 10 断言，`"cases":110` 不变；
  注释追加 0.63.0 段。

### 8. 版本与发布

- `Cargo.toml` 0.62.0→**0.63.0**、`Cargo.lock`；`release/PANOPT-REL1.json` 重生成（仅 version/generator 变化，
  `golden_digest=0x34c07b816b4d3943` 12 条 golden 零漂移）；`panopt version` → `panopt 0.63.0 · PANOPT/百眼`；
  `release --verify --manifest …` → `ok:true`。

## 后果

- FMA3 打包形态支持 XMM（`L=0`，60 形态）与 **YMM（`L=1`，36 形态）**；标量 VEX FMA3 的 `L=1` 仍按 SDM #UD。
- 仍**未做**：FMA3 标量 YMM（ISA 上不存在）、EVEX/AVX-512 FMA、AVX2 专属 256 位整数 / gather / permil / test /
  broadcast / extract / insert；AVX 仍为 VEX.128 + VEX.256 子集；x87 仍为子集；**FMA3 / x87 / AVX 无 Unicorn 真后端**
  （FVECT8/FVECT4/FVECT3 独立期望值源）。WP3.7 整体未达成；M3 3/8；AC-11 ⚠️；无新增 `REG-NNN`。

## 验证

- `cargo test --workspace --all-targets`（debug 756 / release 同）：全绿；`opcode_coverage` 210；`differential::` 69；
  `float_vectors_fma256` 6。
- `cargo fmt --all -- --check` 通过；`cargo clippy --workspace --all-targets -- -D warnings` 零告警。
- `panopt cpu-diff --verbose`：`cases:120 steps:1133 diffs:0 equal:true`；`--inject` `equal:false`；`--emit-cases` 120。
- 桥：`--foreign` `cases:110 steps:884 diffs:0 equal:true`；`--classify` `total:3990 known_noise:3990 needs_review:0 accepted:true`；
  stderr `skipped 10 unicorn-unsupported`。
- `panopt release --verify --manifest release/PANOPT-REL1.json` → `ok:true`、`golden_digest=0x34c07b816b4d3943`、`samples:12`。
- 真机：独立 .s 汇编 36 个精确编码函数对 FVECT8 **2016/2016 行**逐字节一致（见 §4）。
