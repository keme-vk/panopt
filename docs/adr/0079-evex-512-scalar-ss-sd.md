# ADR 0079：EVEX.256/512 标量 SS/SD（L'L=01/10）+ PANOPT-FVECT24 期望值表

- **状态**：已接受（2026-12-29，0.79.0）
- **上下文**：0.73.0（ADR 0073）落地 EVEX 标量 SS/SD（仅 `L'L=00`）、0.74.0（ADR 0074）补齐写掩码/归零、0.78.0（ADR 0078）落地 512 位 ZMM 打包浮点算术与 `zmm_hi256` 建模。此前 `pp=2/3`（标量 SS/SD）在 `L'L=01/10` 为真机合法但超出子集的显式 Fault + `unsupported_opcodes` 留痕；本版补齐 **EVEX.256/512 标量**（24 形态：6 opcode × SS/SD × `L'L=01/10`），完成 EVEX 标量长度矩阵（00/01/10）。Unicorn 2.1.4 不支持 EVEX，语义继续由权威期望值表 + 真机精确编码探针锚定。

## 1. 形态族、编码与语义（objdump 与真机核准）

- **24 形态**：`VADD`(58)、`VSUB`(5C)、`VMUL`(59)、`VDIV`(5E)、`VMIN`(5D)、`VMAX`(5F) × `SS`（`pp=2,W=0`，32 位标量）/ `SD`（`pp=3,W=1`，64 位标量）× `L'L=01/10`（256/512 位向量长度）；连同 0.73.0 的 `L'L=00` 共 36 个 EVEX 标量形态。
- **精确编码** `62 F1 p1 p2 op modrm`：`p1=(w<<7)|((vvvv^0xF)<<3)|(1<<2)|pp`（SS=`0x76`、SD=`0xF7`，本族 `vvvv=1`）；`p2=(z<<7)|(ll<<5)|(1<<3)|aaa`（`ll=1/2`）；`modrm=0xC2`（寄存器源 zmm2）/ `0x06`（内存源 `[rsi]`，仅读低 4/8 字节，紧邻 `PROT_NONE` 守卫页）。
- **真机核准语义**：仅低 32/64 位受 `k[aaa]` bit0 控制，`aaa=0` 全开；`aaa=1..7` 时 enabled 写 `fp_lane`/`fp_minmax_lane` 结果，disabled 且 `z=0` 合并保留目的旧值、`z=1` 归零；**XMM[127:bits] 恒取自第一源（EVEX.vvvv）**，与 `z`/掩码无关；**ZMM[511:128] 清零**（YMM 高半与 ZMM 高两半），EFLAGS 保持，源向量与内存不改写，k0..k7 不改写。
- **真机 #UD**：`pp/W` 错配、`P1 bit2=0`、`L'L=11`、`z=1 且 aaa=0`、`map≠0F`、EVEX 前叠加 REX/66/F2/F3、标量 `pp=2/3` 且 `b=1` 内存源。
- **真机合法但超出本子集**（显式 `Fault` + `unsupported_opcodes` 留痕，**不宣称 #UD**）：`P0≠0xF1`（32 寄存器扩展）、`V'=0`、标量 `b=1` 寄存器源（真机忽略 b 位按普通标量执行）、EVEX 整数/洗牌/转换/map≠0F 形态。

## 2. 真机黑盒标定（AMD EPYC 9K65，AVX-512F/VL）

GNU as 2.42 / objdump 核准关键编码（注意 GAS 2.42 不接受 `vaddss zmm0` 助记符，须以 `.byte` 编码 + objdump 反汇编核准，且 EVEX.512 标量仍显示为 `xmm` 寄存器名）：

```text
62 f1 76 48 58 c2   vaddss xmm0,xmm1,xmm2        (L'L=10，无掩码)
62 f1 f7 48 58 c2   vaddsd xmm0,xmm1,xmm2        (L'L=10，无掩码)
62 f1 76 28 58 c2   vaddss xmm0,xmm1,xmm2        (L'L=01，无掩码)
62 f1 76 49 58 06   vaddss xmm0{k1},xmm1,DWORD PTR [rsi]
62 f1 76 c9 58 06   vaddss xmm0{k1}{z},xmm1,DWORD PTR [rsi]
62 f1 f7 c8 58 c2   vaddsd xmm0,zmm17,zmm2       (V'=0 → 扩展寄存器，超子集)
```

复用 0.78.0 的独立 `.s` mmap 执行器（`/tmp/k78_runner`，328 字节 state + 64 字节守卫页相邻数据区）完成 600 行逐行探针。

## 3. FVECT24 期望值表（`differential/float_vectors_avx512_scalar_512.py|json`）

- `PANOPT-FVECT24` **600 行**（24 形态 × 25 行），digest `0xc9a299d322ed81b3`，行格式 `op|ll|kind|dst|reg|src|mem|aaa|kmask|z|expect|flags`；纯标准库离线工具。
- 独立 Python 精确有理数语义模型（复用 FVECT23 的 `Fraction` + IEEE-754 RNE `ref_lane`）：`--verify bad=0`；`--host-probe` 真机精确编码 runner 逐行核对 **600/600 bad 0**（核对 zmm0..zmm3、k0..k7、64 字节内存与 EFLAGS）。

## 4. 解释器、差分与门禁

- `crates/panopt-cpu/src/x86.rs`：`exec_evex` 移除 `scalar && evex.ll != 0` 拒绝；复用 `exec_evex_fp_arith` 的标量分支（原已按真机语义写 XMM[127:bits] 取自第一源、清 `ymm_hi` 与 `zmm_hi256`），无需新增执行路径。
- `crates/panopt-cpu/tests/float_vectors_avx512_scalar_512.rs` 新增 4 条（schema/digest、600 行逐行驱动、非法/合法超子集矩阵、掩码合并/归零/高半清零与 b=1 边界）；`opcode_coverage` 240→**242**（+2）；同步替换 0.72.0/0.73.0/0.78.0 中旧「标量 L'L=01/10 合法超子集」负例为真正 #UD 形态（`z=1 且 aaa=0`）；全量 debug / release 各 876→**884**。
- 差分 case 135→**136**（`avx512_scalar_512`：2351 字节代码、24 个输出块覆盖 6 opcode × SS/SD × L'L=01/10 × 寄存器/内存源与写掩码/归零，`vzeroall` 收尾）+ d48 两条（`differential::` 99→**101**）；`cpu-diff --verbose` `cases:136 steps:4059 diffs:0 equal:true`；`--inject` `equal:false`。
- Unicorn 2.1.4 不支持 EVEX → `UNICORN_UNSUPPORTED_CASES` 25→**26**（`skipped 26 unicorn-unsupported`），可运行 case 仍 **110**；语义档 `--foreign` `cases:110 steps:884 diffs:0 equal:true`、严格档 `--classify` 3990 全 KnownNoise `accepted:true`；`release --verify` `ok:true golden_digest=0x34c07b816b4d3943`；CI Gate 3h/5e 同步（FVECT10..FVECT24、ADR 0057..0079），并修正 Gate 5e `py_compile` 末行续行符遗漏。

## 5. 边界与结论

- **WP3.7 整体仍未达成**：EVEX 整数/洗牌/转换（map=0F38/0F3A）、EVEX `VSQRT*`（`0x51`）、EVEX `{er}/{sae}` 与 x87 超越函数/控制指令均未实现（EVEX 扩展寄存器 xmm16..31/ymm16..31/zmm16..31 已在 0.80.0 落地，见 ADR 0080）；AVX 仍是 VEX 子集；FMA3 仅 XMM 与 YMM 打包形态。
- 零外部 crate、零 `unsafe_code`、确定性、fail-closed、无 MXCSR 建模（固定 RNE / DAZ=0 / FTZ=0）、无异常向量/IDT 建模、M3 3/8、AC-11 ⚠️ 均延续；无新增已发布缺陷，REG 仍 16 条。
