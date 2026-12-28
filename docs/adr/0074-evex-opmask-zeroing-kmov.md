# ADR 0074：EVEX 写掩码 {k1..k7} / 归零 {z} + KMOVW/KMOVD/KMOVQ + PANOPT-FVECT19 期望值表

- **状态**：已接受（2026-12-28，0.74.0）
- **上下文**：0.72.0（ADR 0072）落地 EVEX 前缀解析与 128/256 位无掩码打包浮点算术（24 形态 / FVECT17 576 行），0.73.0（ADR 0073）补齐 EVEX 标量 SS/SD 与内存源广播 `{1toN}`（36 形态 / FVECT18 864 行）。本版在既有 60 个形态上落地 AVX-512 写掩码 `{k1..k7}` 与归零 `{z}`，并补齐初始化掩码所需的 `KMOVW`/`KMOVD`/`KMOVQ` 最小子集。Unicorn 2.1.4 不支持 EVEX/KMOV，语义继续由权威期望值表 + 真机精确编码探针锚定。

## 1. 形态族与状态

- **Cpu / BackendState**：新增 `kregs: [u64; 8]`（`k0..k7`），逐位纳入差分/见证状态；PFBT v1 `fmt_state` 增加可选 `k=` 字段，旧外部轨迹缺省全 0（向后兼容）；`diff_state` 与 `diff_state_semantic` 均逐位比较 `kregs`。
- **EVEX 写掩码与归零**：在 6 opcode（58/5C/59/5E/5D/5F）× PS/PD/SS/SD × L=0/1 × 打包/标量/广播上，接受 `EVEX.aaa=1..7` 与 `z=0/1`；`aaa=0` 表示全 lane 启用（`z=1 且 aaa=0` 真机 #UD）；`z=0` 合并（禁用 lane 保留目的旧值）、`z=1` 归零（禁用 lane 清零）；标量掩码仅作用于低 32/64 位，**XMM[127:bits] 恒取自 `EVEX.vvvv` 第一源**，L=0 清 YMM 高半；源向量、k 寄存器与内存源不变，不写 EFLAGS。
- **KMOVW/KMOVD/KMOVQ（VEX.L=0，map=0F，op=90..93）**：`0x90` `k←k/mem`、`0x91` `mem←k`、`0x92` `k←GPR`、`0x93` `GPR←k`；宽度矩阵 `(pp,W)`：`0x90/0x91` 为 `(0,0)→W(2B)`、`(1,1)→D(4B)`、`(0,1)→Q(8B)`；`0x92/0x93` 为 `(0,0)→W(2B)`、`(3,0)→D(4B)`、`(3,1)→Q(8B)`。要求 `VEX.vvvv` 编码 1111b（内部 `vvvv=0`）与 `L=0`，k 寄存器仅 k0..k7（`k0` 仍可由 KMOV 读写）；写入 k 或 16/32 位 GPR 零扩展到 64 位；#UD 形态显式 Fault + `unsupported_opcodes` 留痕。

## 2. 真机黑盒标定（AMD EPYC 9K65，AVX-512F/VL/BW/DQ/CD 等）

独立 `.s` mmap 执行器 + `PROT_NONE` 守卫页标定（见 ADR 0072/0073 探针基础设施），GNU as / objdump 逐条反汇编核准编码：

- 写掩码 `#UD`/合法扫描 **6144 项 bad=0**；打包合并/归零语义矩阵 **2400 项 bad=0**；标量合并/归零语义矩阵 **384 项 bad=0**；掩码广播语义矩阵 **672 项合法 bad=0**（`z=1,aaa=0` 96 项 #UD 另计）。
- KMOVW/KMOVD/KMOVQ 编码、`vvvv`/`L`/`pp/W`/`mod`/k 寄存器越界 #UD 与位宽零扩展语义全部真机逐项核准。
- **0.73.0 标定细化**：0.73.0 将标量 `pp=2/3 且 b=1` 一律标为 #UD；真机进一步表明 `b=1 且 mod=3`（寄存器源）时 b 位忽略、属合法超子集（内存源才是 #UD）。0.74.0 解释器保留 fail-closed `Fault + unsupported_opcodes` 行为不变，但将寄存器源 Fault 文案改为「合法超子集」、内存源保留「#UD」，避免误报真机非法。无执行语义错算，REG 仍 16 条。

## 3. FVECT19 期望值表（`differential/float_vectors_avx512_fp_mask.py|json`）

- `PANOPT-FVECT19` **2016 行**（36 形态 × `aaa=1..7` × `z=0/1` × 4 组 `kmask`），digest `0x8fb6da8749e8c062`，行格式 `op|l|kind|dst|reg|src|mem|aaa|kmask|z|expect|flags`；纯标准库离线工具。
- 独立 Python **精确有理数（Fraction）IEEE-754 RNE 语义模型**：`--verify bad=0`；`--host-probe` 真机独立 `.s` 精确编码 runner 逐行核对 **2016/2016 bad 0**（`PROT_NONE` 守卫页紧邻 64 字节数据区，断言 256 位目的/源向量、k0..k7、内存源与 EFLAGS 不变、L=0 YMM 高半清零）。

## 4. 解释器、差分与门禁

- `crates/panopt-cpu/src/x86.rs`：`exec_evex_fp_arith` 增加 k 掩码合并/归零与标量高位恒取第一源逻辑；新增 `exec_vex_kmov` 并在 `exec_vex_0f` 分派、`exec_vex_0f_256` 显式 #UD；`differential.rs` / `foreign.rs` 同步 `kregs` 状态与可选 `k=` 字段。
- `crates/panopt-cpu/tests/float_vectors_avx512_fp_mask.rs` 新增 4 条（schema/digest、2016 行逐行驱动、KMOV 全形态语义与非法 #UD、标量高位/归零/掩码合并边界）；`opcode_coverage` 230→**232**（+2）；既有 0.72.0/0.73.0 负例同步移除「写掩码未实现」过时断言；全量 836→**844**。
- 差分 case 130→**131**（`avx512_fp_mask_kmov`：1766 字节代码、24 个输出块覆盖 256 位 ymm0 + k1 + k2，复用 `AVX2_INTMUL_DATA` 2048 字节数据区，逐字节对齐真机同编码汇编，`vzeroall` 收尾）+ d48 两条（`differential::` 89→**91**）；`cpu-diff --verbose` `cases:131 steps:2779 diffs:0 equal:true`，`--inject` `cases:131 diffs:2233 equal:false`。
- Unicorn 2.1.4 不支持 EVEX/KMOV → `UNICORN_UNSUPPORTED_CASES` 20→**21**（`skipped 21 unicorn-unsupported`），可运行 case 仍 **110**，`--foreign` `cases:110 steps:884 diffs:0 equal:true`，严格档 `--classify` `total=3990 known_noise=3990 needs_review=0 accepted=true`；CI Gate 3h 同步（FVECT10..FVECT19、ADR 0057..0074），Gate 5e 增加 FVECT19 契约校验。
- fmt / clippy 零告警；19 张 FVECT JSON 全部 `--verify` 通过；`release --verify ok:true golden_digest=0x34c07b816b4d3943`。

## 5. 边界与结论

- **WP3.7 整体仍未达成**：EVEX/AVX-512 仅落地 128/256 位无掩码打包浮点算术、标量 SS/SD、内存源广播 `{1toN}` 与写掩码/归零 + KMOV；512 位 ZMM（`L'L=10`）、EVEX 标量 `L=1`、EVEX 扩展寄存器 xmm16..31/ymm16..31、EVEX 整数/洗牌/转换、KAND/KOR/KXOR/KNOT 等其它 opmask 指令、x87 超越函数/控制指令均未实现；AVX 仍是 VEX 子集；FMA3 仅 XMM 与 YMM 打包形态。
- 零外部 crate、零 `unsafe_code`、确定性、fail-closed（非法形态显式 Fault + 报表）、无 MXCSR 建模（固定 RNE / DAZ=0 / FTZ=0）、无异常向量/IDT 建模、M3 3/8、AC-11 ⚠️ 均延续；无新增已发布缺陷，REG 仍 16 条。
