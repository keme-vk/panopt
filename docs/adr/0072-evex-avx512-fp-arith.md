# ADR 0072：EVEX 前缀解析 + AVX-512 128/256 位打包浮点算术最小子集 + PANOPT-FVECT17 期望值表

- **状态**：已接受（2026-12-28，0.72.0）
- **上下文**：WP3.7 剩余项「EVEX/AVX-512」。此前所有向量指令均为 legacy SSE/SSE2 或 VEX 编码（0.61.0–0.71.0 逐步落地 AVX/AVX2 子集）；EVEX 前缀（`62`）在 `exec_opcode` 中落到未实现 opcode 分支。本版迈出 EVEX/AVX-512 第一步：解析 4 字节 EVEX 前缀，落地 128/256 位无写掩码、无广播、无归零的打包浮点算术最小子集。Unicorn 2.1.4 不支持 EVEX，语义必须由权威期望值表 + 真机精确编码探针锚定。

## 1. 形态族（6 opcode × PS/PD × L=0/1 = 24 个形态）

全部为 `map=0F（P0=0xF1）、V'=1、z=0、b=0、aaa=0`；双源第一源 `a` 取自 `EVEX.vvvv`，第二源 `b` 取自 `ModRM.rm`（`mod=3` 寄存器 xmm/ymm，或内存 `m{16|32}`）；`ModRM.reg` 为目的向量。

| 指令 | op | lane 宽 | EVEX.pp / W | 语义（L=0/1 决定 128/256 位） |
|---|---|---|---|---|
| `VADDPS` / `VADDPD` | 58 | 32 / 64 | 0/0 · 1/1 | 逐 lane IEEE-754 加法（RNE） |
| `VSUBPS` / `VSUBPD` | 5C | 32 / 64 | 0/0 · 1/1 | 逐 lane IEEE-754 减法 |
| `VMULPS` / `VMULPD` | 59 | 32 / 64 | 0/0 · 1/1 | 逐 lane IEEE-754 乘法 |
| `VDIVPS` / `VDIVPD` | 5E | 32 / 64 | 0/0 · 1/1 | 逐 lane IEEE-754 除法 |
| `VMINPS` / `VMINPD` | 5D | 32 / 64 | 0/0 · 1/1 | 逐 lane 极小值（NaN 返回源2 原样） |
| `VMAXPS` / `VMAXPD` | 5F | 32 / 64 | 0/0 · 1/1 | 逐 lane 极大值（NaN 返回源2 原样） |

EVEX.128/256.0F 精确编码：`62 F1 p1 p2 op modrm`，其中 `p1 = (w<<7)|((vvvv^0xF)<<3)|(1<<2)|pp`（PS: `0x74`，PD: `0xF5`），`p2 = (l<<5)|(1<<3)`（L=0: `0x08`，L=1: `0x28`）；本族 `vvvv=1`，`modrm=0xC2` 为寄存器源 xmm2/ymm2、`0x06` 为 `[rsi]` 内存源。GNU as / objdump 已逐条反汇编核准 48 条编码字节。

## 2. 真机黑盒标定（AMD EPYC 9K65，AVX-512F/VL/BW/DQ/CD 等）

用独立 `.s` 编写的 mmap 执行器 + `PROT_NONE` 守卫页标定编码合法性、控制位与逐 lane 语义：

- **真机 #UD**（解释器显式 `Fault` + `unsupported_opcodes.insert(0x0f00|op)`）：`pp/W` 错配（PS 必须 `pp=0,W=0`，PD 必须 `pp=1,W=1`）、`P1 bit2=0`、`L'L=11`、`z=1 且 aaa=0`、`map≠0F`。
- **真机合法但超出本子集**（同样 fail-closed `Fault` + 报表留痕，**不宣称 #UD**）：`P0≠0xF1`（R/X/B/R' 32 寄存器扩展）、`L'L=10`（512 位 ZMM）、`aaa≠0`（写掩码 `{k1}..{k7}`）、`b=1`（广播）、`V'=0`、`pp=2/3`（标量 SS/SD）；EVEX 前出现 REX/66/F2/F3 亦 Fault（#UD）。
- **语义矩阵**：12 形态 × L=0/1 × 寄存器/内存源 × 4 组向量（±0、次正规、±max finite、±inf、qNaN/SNaN、伪随机）共 **192 项真机核对 bad=0**；`L=0` 写 XMM 并清 YMM 高半；源向量与内存源不修改；不写 EFLAGS。NaN 传播与 x86 indefinite `0xFFC00000` / `0xFFF8000000000000` 均按真机收口，与 VEX/SSE 既有纯函数一致。

## 3. FVECT17 期望值表（`differential/float_vectors_avx512_fp_arith.py|json`）

- `PANOPT-FVECT17` **576 行**（24 个 op×L 形态 × 24 行，12 寄存器源 + 12 内存源），digest `0xd508369ba61d9d37`，行格式 `op|l|kind|reg|src|mem|expect|flags`（`reg`/`src`/`expect` 为 256 位小端整数 hex、`mem` 为 64 字节内存源、`kind=reg|mem`、`flags` 恒 `-`）；纯标准库离线工具。
- 独立 Python **精确有理数（Fraction）IEEE-754 RNE 语义模型**：无双舍入，覆盖次正规、±0 符号规则、溢出到 ±inf、无效运算 indefinite、SNaN quiet 与 min/max NaN 直通；`--verify` bad=0；`--host-probe` 真机独立 `.s` 精确编码 runner 逐行核对 **576/576 bad 0**（`PROT_NONE` 守卫页紧邻 64 字节数据区，断言源向量、内存源与 EFLAGS 不变、L=0 YMM 高半清零）。

## 4. 解释器、差分与门禁

- `crates/panopt-cpu/src/x86.rs`：新增 `EvexPrefix` 与 `parse_evex`（`62 P0 P1 P2` + opcode 解码），`exec_opcode` 新增 `0x62` 分派 → `exec_evex` 合法性收口 → `exec_evex_packed_fp_arith`；复用 `fp_lane` / `fp_minmax_lane` / `read_xmm` / `read_ymm` / `modrm`，保持纯整数/纯浮点确定性与 fail-closed。
- `crates/panopt-cpu/tests/float_vectors_avx512_fp_arith.rs` 新增 4 条（schema/digest、576 行逐行驱动、13 组非法/越界形态 Fault + 报表、边界 disp8/vvvv/目的别名/内存越界）；`opcode_coverage` 226→**228**（+2 条语义锚点与非法形态报表）。
- 差分 case 128→**129**（`avx512_fp_arith` + 复用 `AVX2_INTMUL_DATA` 2048 字节、1406 字节代码、48 个输出块覆盖 12 形态 × L=0/1 × 寄存器/内存源，逐字节对齐真机同编码汇编，`vzeroall` 收尾）+ d48 两条（`differential::` 85→**87**）；`cpu-diff --verbose` `cases:129 steps:2280 diffs:0 equal:true`，`--inject` `cases:129 diffs:1736 equal:false`。
- Unicorn 2.1.4 不支持 EVEX → `UNICORN_UNSUPPORTED_CASES` 18→**19**（`skipped 19 unicorn-unsupported`），可运行 case 仍 **110**，`--foreign` `cases:110 steps:884 diffs:0 equal:true`，严格档 `--classify` `total=3990 known_noise=3990 needs_review=0 accepted=true`；CI Gate 3h 同步更新（FVECT10..FVECT17、ADR 0057..0072）。
- 全量 debug / release 各 820→**828**；fmt / clippy 零告警；17 张 FVECT JSON 全部 `--verify` 通过；`release --verify ok:true golden_digest=0x34c07b816b4d3943`。

## 5. 边界与结论

- **WP3.7 整体仍未达成**：EVEX/AVX-512 仅落地 128/256 位无掩码打包浮点算术最小子集；512 位 ZMM、写掩码 `{k}`、归零 `{z}`、广播 `{1to{2,4,8,16}}`、EVEX 标量、EVEX 扩展寄存器（xmm16..31/ymm16..31）、EVEX 整数/洗牌/转换、x87 超越函数/控制指令均未实现；AVX 仍是 VEX 子集；FMA3 仅 XMM 与 YMM 打包形态。
- 零外部 crate、零 `unsafe_code`、确定性、fail-closed（非法形态显式 Fault + 报表）、无 MXCSR 建模（固定 RNE / DAZ=0 / FTZ=0）、无异常向量/IDT 建模、M3 3/8、AC-11 ⚠️ 均延续；无新增已发布缺陷，REG 仍 16 条。
