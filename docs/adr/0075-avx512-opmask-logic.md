# ADR 0075：AVX-512 opmask 逻辑/测试指令族 + PANOPT-FVECT20 期望值表

- **状态**：已接受（2026-12-28，0.75.0）
- **上下文**：0.74.0（ADR 0074）落地 EVEX 写掩码/归零与 `KMOVW/KMOVD/KMOVQ`，把 `kregs: [u64; 8]` 引入 `Cpu`/`BackendState` 与 PFBT v1。本版补齐 AVX-512 opmask 逻辑/测试指令族（VEX map=0F，W/D/Q 16/32/64 位）：`KAND`/`KANDN`/`KOR`/`KXOR`/`KNOT`/`KORTEST`/`KTEST`。Unicorn 2.1.4 不支持 VEX K 逻辑，语义继续由权威期望值表 + 真机精确编码探针锚定。

## 1. 形态族、编码与语义（GNU as / objdump 与真机核准）

- 三源逻辑 `KAND(0x41)` / `KANDN(0x42)` / `KOR(0x45)` / `KXOR(0x47)`：要求 `VEX.L=1`，`VEX.vvvv=k3`（第一源，内部 vvvv 取反编码）、`ModRM.reg=k1(目的)`、`ModRM.rm=k2`；`k1 = k3 & k2` / `(~k3) & k2` / `k3 | k2` / `k3 ^ k2`，结果截断到 16/32/64 位并零扩展；**不写 EFLAGS**。
- 单源/测试 `KNOT(0x44)` / `KORTEST(0x98)` / `KTEST(0x99)`：要求 `VEX.L=0`、`VEX.vvvv` 编码 1111b（内部 `vvvv=0`）；`KNOT`: `k1 = ~k2` 截断并零扩展，不写 EFLAGS；`KORTEST`: `ZF=(k1|k2)==0`、`CF=(k1|k2)==mask`；`KTEST`: `ZF=(k1&k2)==0`、`CF=((~k1)&k2)==0`，均不写 k。
- 真机核准的 EFLAGS 细节：**KTEST/KORTEST 清空全部 6 个 ALU 状态位（OF/SF/PF/AF/ZF/CF）后再按结果写 ZF/CF**，其余位（含 IF/DF）不变；KAND/KANDN/KOR/KXOR/KNOT 完全不改 EFLAGS。
- 宽度矩阵（R=1、X=1、B=0，map=0F，仅 `mod=3` 寄存器源；`f=((~vvvv)&0xf)<<3`）：
  - 三源 W/D/Q：`c5 (0x84|f)` / `c4 e1 (0x85|f)` / `c4 e1 (0x84|f)`；
  - 单源/测试 W/D/Q：`c5 f8` / `c4 e1 f9` / `c4 e1 f8`。
- **`k0` 语义（Intel SDM 2.5.1.1 + 真机核准）**：`k0` 是可读写的普通 opmask 寄存器，仅在 EVEX 谓词位 `aaa=0` 时表示「不掩码」，并非硬连线恒零；KMOV 与 KAND/KNOT 等均可正常读写 `k0`。`exec_vex_kl` 不特判 `k0`，FVECT20 的 `kvals` 与差分 case 均显式覆盖 `k0` 读写。
- 非法形态（L 错配、`pp/W` 错配、`map≠0F`、`vvvv≥8`、单源 `vvvv≠1111b`、`VEX.R/X/B=1` 扩展 k8..15、`mod≠3`）真机 #UD → 解释器显式 `Fault` + `unsupported_opcodes` 留痕。

## 2. 真机黑盒标定（AMD EPYC 9K65，AVX-512F/VL/BW/DQ）

独立 `.s` mmap 执行器 + `PROT_NONE` 守卫页 + 精确编码逐行标定（`/tmp/kl_sem.py`）：**checked=1881 bad=0**（7 opcode × W/D/Q × 多组初值/第一源，逐项核对 k0..k7、EFLAGS 的 ZF/CF 与内存不变）；补充探测确认 KTEST/KORTEST 清空全部 ALU 状态位（OF/SF/PF/AF/ZF/CF）而逻辑指令保持 EFLAGS 不变，以及 `k0` 作为显式操作数可读写（GNU as 反汇编 `kmovq k0,rax`、`kandw k0,k2,k3` 与真机执行一致）。

## 3. FVECT20 期望值表（`differential/float_vectors_avx512_opmask_logic.py|json`）

- `PANOPT-FVECT20` **672 行**（7 opcode × W/D/Q × 32 行），digest `0x23a3cb2af8073065`，行格式 `op|width|k1|k2|k3|kvals|expect|flags`；`k1/k2/k3` 为 0..7 寄存器编号（含 `k0`），`kvals` 为 k0..k7 的 8 个 64 位初值，`flags` 为 EFLAGS ZF/CF 位掩码 hex（ZF=`0x40`、CF=`0x01`）；纯标准库离线工具。
- 独立 Python 位运算语义模型：`--verify 672 bad=0`；`--host-probe` 真机精确编码 runner 逐行核对 **672/672 bad 0**（预置 `0x202|0x8d5` 全部 ALU 状态位，核对逻辑指令保留、KTEST/KORTEST 清空全部 ALU 位，并断言 64 字节守卫页相邻数据区不变）。

## 4. 解释器、差分与门禁

- `crates/panopt-cpu/src/x86.rs`：`exec_vex` 截获 map=0F 的 7 个 opcode 并新增 `exec_vex_kl`，按上述编码/位宽/EFLAGS 语义执行，非法形态 #UD 留痕。
- `crates/panopt-cpu/tests/float_vectors_avx512_opmask_logic.rs` 新增 4 条（schema/digest、672 行逐行驱动、非法 #UD 矩阵、宽度截断/`k0` 可读写/EFLAGS 边界）；`opcode_coverage` 232→**234**（+2）；全量 debug / release 各 844→**852**。
- 差分 case 131→**132**（`avx512_opmask_logic`：3271 字节代码、21 个输出块覆盖 7 opcode × W/D/Q，每块保存 k0..k4 与 EFLAGS 的 ALU 位，复用 `AVX2_INTMUL_DATA` 2048 字节数据区，逐字节对齐真机同编码汇编，`vzeroall` 收尾，首块 `KANDW` 目的取 `k0` 验证 `k0` 可写）+ d48 两条（`differential::` 91→**93**）；`cpu-diff --verbose` `cases:132 steps:3035 diffs:0 equal:true`，`--inject` `cases:132 diffs:2773 equal:false`。
- Unicorn 2.1.4 不支持 VEX K 逻辑 → `UNICORN_UNSUPPORTED_CASES` 21→**22**（`skipped 22 unicorn-unsupported`），可运行 case 仍 **110**，`--foreign` `cases:110 steps:884 diffs:0 equal:true`，严格档 `--classify` `total=3990 known_noise=3990 needs_review=0 accepted=true`；CI Gate 3h 同步（FVECT10..FVECT20、ADR 0057..0075），Gate 5e 增加 FVECT20 契约校验。
- fmt / clippy 零告警；20 张 FVECT JSON 全部 `--verify` 通过；`release --verify ok:true golden_digest=0x34c07b816b4d3943`。

## 5. 边界与结论

- **WP3.7 整体仍未达成**：EVEX/AVX-512 仅落地 128/256 位打包浮点算术、标量 SS/SD、内存源广播 `{1toN}`、写掩码/归零 + KMOV 与 opmask 逻辑/测试族；512 位 ZMM（`L'L=10`）、EVEX 标量 `L=1`、EVEX 扩展寄存器 xmm16..31/ymm16..31、EVEX 整数/洗牌/转换、其它 opmask 指令（如 KSHIFT/KUNPCK/KADD）、x87 超越函数/控制指令均未实现；AVX 仍是 VEX 子集；FMA3 仅 XMM 与 YMM 打包形态。
- 零外部 crate、零 `unsafe_code`、确定性、fail-closed、无 MXCSR 建模（固定 RNE / DAZ=0 / FTZ=0）、无异常向量/IDT 建模、M3 3/8、AC-11 ⚠️ 均延续；无新增已发布缺陷，REG 仍 16 条。
