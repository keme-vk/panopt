# ADR 0073：EVEX 标量 SS/SD + 内存源广播 {1toN} + PANOPT-FVECT18 期望值表

- **状态**：已接受（2026-12-28，0.73.0）
- **上下文**：0.72.0（ADR 0072）落地 EVEX 前缀解析与 128/256 位无掩码打包浮点算术最小子集（24 形态 / FVECT17 576 行）。本版在既有 `parse_evex` / `exec_evex` 骨架上补齐 AVX-512 标量 `SS`/`SD` 与内存源广播 `{1to4}`/`{1to2}`，并显式收口真机 #UD 与合法超子集形态。Unicorn 2.1.4 不支持 EVEX，语义继续由权威期望值表 + 真机精确编码探针锚定。

## 1. 形态族（12 标量 + 24 广播 = 36 个形态）

全部为 `map=0F（P0=0xF1）、V'=1、z=0、aaa=0、L'L≠11`；6 opcode：`VADD`(58)、`VSUB`(5C)、`VMUL`(59)、`VDIV`(5E)、`VMIN`(5D)、`VMAX`(5F)。

| 类别 | 精度/宽度 | EVEX.pp / W | P2 | 源与语义 |
|---|---|---|---|---|
| 标量 SS/SD | 32 / 64 | 2/0 · 3/1 | `0x08`（L=0） | `EVEX.vvvv` 第一源、`ModRM.rm` 第二源（寄存器 `0xC2` 或 `[rsi]` 内存 `0x06`）；仅写低 32/64 位，`XMM[127:bits]` 取自 `EVEX.vvvv` 第一源原样，YMM 高半清零 |
| 内存源广播 `{1to4}`/`{1to2}` | 32 / 64 | 0/0 · 1/1 | `(L'L<<5)|(1<<4)|(1<<3)` | 从 `[rsi]` 读 4/8 字节并广播到全部 lane；`L=0` 写 XMM 并清 YMM 高半，`L=1` 写满 256 位 |

精确编码 `62 F1 p1 p2 op modrm`，其中 `p1 = (w<<7)|((vvvv^0xF)<<3)|(1<<2)|pp`（SS: `pp=2,W=0 → 0x76`；SD: `pp=3,W=1 → 0xF7`；PS: `0x74`；PD: `0xF5`）；本族 `vvvv=1`。GNU as / objdump 已逐条反汇编核准 36 条编码字节。

## 2. 真机黑盒标定（AMD EPYC 9K65，AVX-512F/VL/BW/DQ/CD 等）

独立 `.s` mmap 执行器 + `PROT_NONE` 守卫页标定，共 **340 项 bad=0**（148 项 #UD/合法扫描 + 96 项标量语义 + 96 项广播语义）：

- **真机 #UD**（显式 `Fault` + `unsupported_opcodes.insert(0x0f00|op)`）：`pp/W` 错配（四种组合仅 `(0,0)/(1,1)/(2,0)/(3,1)` 合法）、`P1 bit2=0`、`L'L=11`、`z=1 且 aaa=0`、`map≠0F`、EVEX 前叠加 REX/66/F2/F3、**标量 `pp=2/3` 且 `b=1`**（无论寄存器源或内存源）。
- **真机合法但超出本子集**（同样 fail-closed `Fault` + 报表留痕，**不宣称 #UD**）：`P0≠0xF1`（扩展寄存器 xmm16..31/ymm16..31）、`L'L=10`（512 位 ZMM）、`aaa≠0`（写掩码）、`z=1 且 aaa=1`（归零）、`V'=0`、**标量 `L'L=01`**（真机允许 256 位标量，本版先限定 `L=0`）。
- **关键边界**：`b=1` 且 `mod=3`（寄存器源）时真机忽略 `b` 位，按普通寄存器源打包执行；标量仅写低 32/64 位，高位来自 `EVEX.vvvv` 第一源而非目的旧值；源向量与内存源不修改；不写 EFLAGS。
- 语义复用 `fp_lane` / `fp_minmax_lane`（IEEE-754 RNE、显式 NaN 传播、x86 indefinite `0xFFC00000` / `0xFFF8000000000000`、min/max 遇 NaN 或双 ±0 返回源2 原样），新增 `read_evex_narrow` 读取 4/8 字节窄源、`exec_evex_fp_arith` 统一 scalar / broadcast / packed 三条路径。

## 3. FVECT18 期望值表（`differential/float_vectors_avx512_fp_scalar_bcast.py|json`）

- `PANOPT-FVECT18` **864 行**（36 形态 × 24 行），digest `0x680a686de5675a26`，行格式 `op|l|kind|dst|reg|src|mem|expect|flags`；纯标准库离线工具。较 FVECT17 新增 `dst` 字段以固定目的初值（验证标量高位来自 `vvvv` 而非目的旧值）。
- 独立 Python **精确有理数（Fraction）IEEE-754 RNE 语义模型**：`--verify bad=0`；`--host-probe` 真机独立 `.s` 精确编码 runner 逐行核对 **864/864 bad 0**（`PROT_NONE` 守卫页紧邻 64 字节数据区，断言 256 位目的/源向量、内存源与 EFLAGS 不变、L=0 YMM 高半清零）。

## 4. 解释器、差分与门禁

- `crates/panopt-cpu/src/x86.rs`：`exec_evex` 解码 `(pp,w)` 四路 PS/PD/SS/SD 并收口标量 `b=1` #UD 与 `L=1` 超子集；新增 `read_evex_narrow` 与 `exec_evex_fp_arith`（替代 0.72.0 的 `exec_evex_packed_fp_arith`），保持纯整数/纯浮点确定性与 fail-closed。
- `crates/panopt-cpu/tests/float_vectors_avx512_fp_scalar_bcast.rs` 新增 4 条（schema/digest、864 行逐行驱动、18 组非法/越界形态 Fault + 报表、边界 disp8 广播/标量高位/dest 别名/b=1 寄存器源）；`opcode_coverage` 228→**230**（+2 条语义锚点与非法形态报表），既有 0.72.0 负例从「广播/标量未实现」更新为「标量 b=1 #UD / pp=2 W=1 #UD」。
- 差分 case 129→**130**（`avx512_fp_scalar_bcast` + 复用 `AVX2_INTMUL_DATA` 2048 字节、1406 字节代码、48 个输出块覆盖 12 标量 × 寄存器/内存源 + 24 广播，逐字节对齐真机同编码汇编，`vzeroall` 收尾）+ d48 两条（`differential::` 87→**89**）；`cpu-diff --verbose` `cases:130 steps:2523 diffs:0 equal:true`，`--inject` `cases:130 diffs:1978 equal:false`。
- Unicorn 2.1.4 不支持 EVEX → `UNICORN_UNSUPPORTED_CASES` 19→**20**（`skipped 20 unicorn-unsupported`），可运行 case 仍 **110**，`--foreign` `cases:110 steps:884 diffs:0 equal:true`，严格档 `--classify` `total=3990 known_noise=3990 needs_review=0 accepted=true`；CI Gate 3h 同步更新（FVECT10..FVECT18、ADR 0057..0073），Gate 5e 增加 FVECT18 契约校验。
- 全量 debug / release 各 828→**836**；fmt / clippy 零告警；18 张 FVECT JSON 全部 `--verify` 通过；`release --verify ok:true golden_digest=0x34c07b816b4d3943`。

## 5. 边界与结论

- **WP3.7 整体仍未达成**：EVEX/AVX-512 仅落地 128/256 位无掩码打包浮点算术与标量/内存源广播；512 位 ZMM、写掩码 `{k}`、归零 `{z}`、EVEX 标量 `L=1`、EVEX 扩展寄存器（xmm16..31/ymm16..31）、EVEX 整数/洗牌/转换、x87 超越函数/控制指令均未实现；AVX 仍是 VEX 子集；FMA3 仅 XMM 与 YMM 打包形态。
- 零外部 crate、零 `unsafe_code`、确定性、fail-closed（非法形态显式 Fault + 报表）、无 MXCSR 建模（固定 RNE / DAZ=0 / FTZ=0）、无异常向量/IDT 建模、M3 3/8、AC-11 ⚠️ 均延续；无新增已发布缺陷，REG 仍 16 条。
