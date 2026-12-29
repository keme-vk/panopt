# ADR 0078：EVEX.512（512 位 ZMM）打包浮点算术 + PANOPT-FVECT23 期望值表

- **状态**：已接受（2026-12-29，0.78.0）
- **上下文**：0.72.0（ADR 0072）落地 EVEX 前缀解析与 128/256 位无掩码打包浮点算术，0.73.0（ADR 0073）补齐标量与内存源广播，0.74.0（ADR 0074）补齐写掩码/归零与 `KMOVW/KMOVD/KMOVQ`，0.75.0–0.77.0（ADR 0075–0077）落地 opmask 逻辑/测试/加/交错/移位与 AVX-512BW 字节形态。此前 `L'L=10`（512 位 ZMM）为真机合法但超出子集的显式 Fault；本版把 512 位 ZMM 寄存器建模与 **EVEX.512 打包浮点算术**（6 opcode × PS/PD = 12 形态，含写掩码/归零/广播）落地，是 WP3.7「512 位 ZMM」的第一块。Unicorn 2.1.4 不支持 EVEX，语义继续由权威期望值表 + 真机精确编码探针锚定。

## 1. 形态族、编码与语义（GNU as / objdump 与真机核准）

- **12 形态**：`VADD`(58)、`VSUB`(5C)、`VMUL`(59)、`VDIV`(5E)、`VMIN`(5D)、`VMAX`(5F) × `PS`（`pp=0,W=0`，16 个 32 位 lane）/ `PD`（`pp=1,W=1`，8 个 64 位 lane），`L'L=10`（512 位 ZMM）。
- **精确编码** `62 F1 p1 p2 op modrm`：`p1 = (w<<7)|((vvvv^0xF)<<3)|(1<<2)|pp`（PS=`0x74`、PD=`0xF5`，本族 `vvvv=1`）；`p2 = (z<<7)|(2<<5)|(b<<4)|(1<<3)|aaa`；`modrm = 0xC2`（寄存器源 zmm2）/ `0x06`（内存源 `[rsi]`，64 字节或广播 4/8 字节）。
- **掩码与归零**：`aaa=0` 无掩码（PS 16 位 / PD 8 位全开）；`aaa=1..7` 按 lane 位选 `k[aaa]`，`z=0` 合并（禁用 lane 保留目的旧值）、`z=1` 归零；`z=1 且 aaa=0` 真机 #UD。`b=1` 且内存源广播 `{1to16}`/`{1to8}`（只读 4/8 字节并广播至全部 lane），`b=1` 且 `mod=3` 时真机忽略 b 位按普通寄存器源执行。
- **寄存器与标志**：ZMM[i] = `xmm[i] || ymm_hi[i] || zmm_hi256[i][0] || zmm_hi256[i][1]`（小端四半）。真机核准：**`VZEROUPPER` 清 ZMM[511:128]（保留 XMM）**；**EVEX.128/256 写目的同步清 ZMM[511:256]**；EVEX.512 写满四半。全族保持 EFLAGS，源向量与内存源不改写，k0..k7 不改写。
- **`VMOVDQU64` 搬移**（`0x6F` 加载 / `0x7F` 存储，仅 `pp=2,W=1`，`P1=0xFE`）：用于 512 位寄存器/内存搬运；加载按 64 位 lane 的 k 位合并/归零并清更高位，存储仅写 enabled lane 的 8 字节（读改写，禁用 lane 内存不变）；`pp/W` 错配、`b=1`、`存储 z=1 且 aaa≠0`、`0x7F` 存储目的为寄存器在真机 #UD。
- **真机 #UD**：`pp/W` 错配、`P1 bit2=0`、`L'L=11`、`z=1 且 aaa=0`、`map≠0F`、EVEX 前叠加 REX/66/F2/F3、标量 `pp=2/3` 且 `b=1` 内存源。
- **真机合法但超出本子集**（同样显式 `Fault` + `unsupported_opcodes` 留痕，**不宣称 #UD**）：`P0≠0xF1`（xmm16..31/ymm16..31/zmm16..31）、`V'=0`、标量 `pp=2/3` 且 `L'L≠0`（含 256/512 位标量）、EVEX 整数/洗牌/转换/map≠0F 形态。

## 2. 真机黑盒标定（AMD EPYC 9K65，AVX-512F/VL/BW/DQ）

GNU as 2.42 / objdump 精确编码核准；独立 `.s` mmap 执行器（`/tmp/k78_probe.S` + `/tmp/k78_probe.c` → `/tmp/k78_runner`）统一 **328 字节 state**（`state[0..256]` zmm0..zmm3、`state[256..264]` flags、`state[264..328]` k0..k7）+ 64 字节数据区紧邻 `PROT_NONE` 守卫页，逐行核对 zmm0..zmm3、k0..k7、64 字节内存与 EFLAGS。关键核准编码：

```text
vaddps zmm0,zmm1,zmm2                   62 f1 74 48 58 c2
vaddpd zmm0,zmm1,zmm2                   62 f1 f5 48 58 c2
vaddps zmm0{k1}{z},zmm1,zmm2            62 f1 74 c9 58 c2
vaddps zmm0,zmm1,ZMMWORD PTR [rsi]      62 f1 74 48 58 06
vaddps zmm0{k1}{z},zmm1,DWORD BCST [rsi] 62 f1 74 d9 58 06
vaddpd zmm0{k2},zmm1,QWORD BCST [rsi]   62 f1 f5 5a 58 06
vmovdqu64 zmm0,ZMMWORD PTR [rsi]        62 f1 fe 48 6f 06
vmovdqu64 ZMMWORD PTR [rsi],zmm0        62 f1 fe 48 7f 06
```

## 3. FVECT23 期望值表（`differential/float_vectors_avx512_zmm_fp_arith.py|json`）

- `PANOPT-FVECT23` **600 行**（12 形态 × 50 行），digest `0x11036fe2f81b656f`，行格式 `op|kind|dst|reg|src|mem|aaa|kmask|z|expect|flags`；纯标准库离线工具。
- 独立 Python 精确有理数语义模型（`Fraction` + IEEE-754 RNE 收口，含 NaN 传播、±0、次正规、Inf/indefinite 与 MIN/MAX 比较）：`--verify bad=0`；`--host-probe` 真机精确编码 runner 逐行核对 **600/600 bad 0**（预置 `0x202|0x8d5`、64 字节守卫页相邻数据区，核对 zmm0..zmm3、k0..k7、内存与 EFLAGS）。
- 实现期在 FVECT23 与真机交叉核对中修正了模型的 ADD/SUB 单侧 Inf、DIV 有限/Inf、MIN/MAX 有限/Inf 三类边界（均为发布前抓出，未进入已发布表）。

## 4. 解释器、差分与门禁

- `crates/panopt-cpu/src/x86.rs`：`Cpu` 新增 `zmm_hi256: [[u128; 2]; 16]`，VEX.128/256 与 VEX.256 `VZEROALL` 路径同步清 ZMM[511:128]；`parse_evex` 原有 `L'L=10` 拒绝移除，`exec_evex_fp_arith` 泛化为四半 128 位 + 64 位 k 掩码；新增 `exec_evex_mov` 支持 `VMOVDQU64` 加载/存储；`read_zmm` 读 64 字节内存源。
- `crates/panopt-cpu/src/differential.rs`：`BackendState.zmm_hi256` 逐位纳入严格档与语义档比较（`diff_state` / `diff_state_semantic`），任何 512 位高半差异均不再逃出差分视野；`capture_backend_state` 同步。
- `crates/panopt-cpu/src/foreign.rs`：PFBT v1 新增可选 `zmm=` 字段（32 个 128 位 lane），旧后端/PFBT 缺省全 0 保持向后兼容。
- `crates/panopt-cpu/tests/float_vectors_avx512_zmm_fp_arith.rs` 新增 4 条（schema/digest、600 行逐行驱动、非法/合法超子集矩阵、EVEX.128/256 与 VZEROUPPER 清高半 + b=1 寄存器源）；`opcode_coverage` 238→**240**（+2）；同步更新 0.72.0/0.73.0 四处旧「L'L=10 未实现」负例为标量 L'L=10 合法超子集；全量 debug / release 各 868→**876**。
- 差分 case 134→**135**（`avx512_zmm_fp_arith`：2351 字节代码、24 个输出块覆盖 12 形态 × 寄存器/广播源，复用 `AVX2_INTMUL_DATA` 2048 字节数据区，`vzeroall` 收尾）+ d48 两条（`differential::` 97→**99**）；`cpu-diff --verbose` `cases:135 steps:3803 diffs:0 equal:true`；`--inject` `cases:135 steps:3803 diffs:3850 equal:false`（新增 case 检出 509 项）。
- Unicorn 2.1.4 不支持 EVEX/AVX-512 → `UNICORN_UNSUPPORTED_CASES` 24→**25**（`skipped 25 unicorn-unsupported`），可运行 case 仍 **110**；语义档 `--foreign` 相等、严格档 `--classify` 全 KnownNoise；CI Gate 3h/5e 同步（FVECT10..FVECT23、ADR 0057..0078）。

## 5. 边界与结论

- **WP3.7 整体仍未达成**：EVEX 标量 `L=1`（256/512 位标量）、EVEX 扩展寄存器 xmm16..31/ymm16..31/zmm16..31、EVEX 整数/洗牌/转换（map=0F38/0F3A）、x87 超越函数/控制指令均未实现；AVX 仍是 VEX 子集；FMA3 仅 XMM 与 YMM 打包形态。
- 零外部 crate、零 `unsafe_code`、确定性、fail-closed、无 MXCSR 建模（固定 RNE / DAZ=0 / FTZ=0）、无异常向量/IDT 建模、M3 3/8、AC-11 ⚠️ 均延续；无新增已发布缺陷，REG 仍 16 条。
