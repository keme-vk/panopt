# ADR 0076：AVX-512 opmask 加/交错/移位指令族 + PANOPT-FVECT21 期望值表

- **状态**：已接受（2026-12-28，0.76.0）
- **上下文**：0.74.0（ADR 0074）落地 EVEX 写掩码/归零与 `KMOVW/KMOVD/KMOVQ`，0.75.0（ADR 0075）落地 opmask 逻辑/测试指令族与 `k0` 可读写真机语义。本版补齐 AVX-512 opmask 加/交错/移位指令族：`KADD(0x4A)`、`KUNPCK(0x4B)`、`KSHIFTR(0x30/0x31)`、`KSHIFTL(0x32/0x33)`，共 **12 个规范形态**（KADD W/D/Q、KUNPCK BW/WD/DQ、KSHIFTL/R W/D/Q）。Unicorn 2.1.4 不支持 VEX K 算术，语义继续由权威期望值表 + 真机精确编码探针锚定。

## 1. 形态族、编码与语义（GNU as / objdump 与真机核准）

- **KADD / KUNPCK**（`VEX.map=0F`）：要求 `VEX.L=1`、`VEX.vvvv=k2`（第一源，内部 vvvv 取反编码）、`ModRM.reg=k1(目的)`、`ModRM.rm=k3`（第二源），`mod=3` 寄存器源、`VEX.R/X/B=0`；`f=((~vvvv)&0xf)<<3`。
  - `KADD`：`k1 = (k2 + k3) & mask`，截断到 16/32/64 位；宽度矩阵 `(pp,W)` = `(0,0)→16`、`(1,1)→32`、`(0,1)→64`；`(1,0)` 是 16 位超子集别名，fail-closed 拒绝。
  - `KUNPCK`：`k1 = ((k2 & half_mask) << half) | (k3 & half_mask)`（高半取 `k2` 低 half、低半取 `k3` 低 half）；宽度矩阵 `(pp,W)` = `(1,0)→BW 8→16`、`(0,0)→WD 16→32`、`(0,1)→DQ 32→64`；`(1,1)` 真机 #UD。
- **KSHIFTL / KSHIFTR**（`VEX.map=0F3A`）：要求 `VEX.L=0`、`pp=1(0F)`、`VEX.vvvv` 编码 `1111b`（内部 `vvvv=0`）、`ModRM.reg=k1(目的)`、`ModRM.rm=k2` + `imm8`，`mod=3`、`VEX.R/X/B=0`。
  - `0x30/0x32` 且 `W=1` → 16 位（`W=0` 是 8 位超子集别名，拒绝）；`0x31/0x33` 且 `W=0` → 32 位；`0x31/0x33` 且 `W=1` → 64 位。
  - `imm >= bits` 时结果为 0；否则左移/右移后截断到 nbits 并零扩展，不写内存。
- **EFLAGS / k0**：全族完全不写 EFLAGS（预置 `0x202|0x8d5` 全部 ALU 状态位逐行核对保持）；`k0` 是可读写的普通 opmask 寄存器（Intel SDM 2.5.1.1），覆盖 `k0` 作为源与目的。
- 非法 / 超子集形态（L 错配、`pp/W` 错配、`map≠0F/0F3A`、`vvvv` 错配、`VEX.R/X/B=1`、`mod≠3`）→ 解释器显式 `Fault` + `unsupported_opcodes` 留痕；超子集别名不宣称真机 #UD。

## 2. 真机黑盒标定（AMD EPYC 9K65，AVX-512F/VL/BW/DQ）

GNU as / objdump 精确编码核准 12 个规范形态的 VEX 前缀与 ModRM，独立 `.s` mmap 执行器 + `PROT_NONE` 守卫页逐行核对结果、k0..k7、EFLAGS 与守卫页数据不变；非法形态与超子集别名按真机分类。前期编码/宽度/交错顺序/移位边界调试详见 `/tmp/k76_calib.py`、`/tmp/k76_sem.py`、`/tmp/k76_illegal.py`（不入仓）。

## 3. FVECT21 期望值表（`differential/float_vectors_avx512_opmask_arith.py|json`）

- `PANOPT-FVECT21` **576 行**（12 规范形态 × 48 行），digest `0xb0c39dab2ae86f32`，行格式 `op|width|k1|k2|k3|imm|kvals|expect|flags`；纯标准库离线工具。
- 独立 Python 位运算语义模型：`--verify bad=0`；`--host-probe` 真机精确编码 runner 逐行核对 **576/576 bad 0**（预置 `0x202|0x8d5` 全部 ALU 状态位，核对全族保持、k0..k7 与 64 字节守卫页数据不变）。
- 关键标定修正：`KSHIFTL/R W` 形态须 `W=1`（`c4 e3 f9`）；`W=0`（`c4 e3 79`）在真机执行 8 位超子集别名，规范 16 位形态拒绝该编码。

## 4. 解释器、差分与门禁

- `crates/panopt-cpu/src/x86.rs`：`exec_vex` 分派 map=0F 的 `0x4a/0x4b` 与 map=0F3A 的 `0x30..=0x33` 到新增 `exec_vex_ka`，按上述编码/位宽/EFLAGS 语义执行，非法/超子集形态 #UD 留痕。
- `crates/panopt-cpu/tests/float_vectors_avx512_opmask_arith.rs` 新增 4 条（schema/digest、576 行逐行驱动、非法 #UD 矩阵、宽度边界/`k0` 可读写/EFLAGS 保持）；`opcode_coverage` 234→**236**（+2）；全量 debug / release 各 852→**860**。
- 差分 case 132→**133**（`avx512_opmask_arith`：1994 字节代码、12 个输出块覆盖 12 规范形态的 k0..k4 + EFLAGS ALU 位，复用 `AVX2_INTMUL_DATA` 2048 字节数据区，逐字节对齐真机同编码汇编，`vzeroall` 收尾）+ d48 两条（`differential::` 93→**95**）。
- Unicorn 2.1.4 不支持 VEX K 算术 → `UNICORN_UNSUPPORTED_CASES` 22→**23**（`skipped 23 unicorn-unsupported`），可运行 case 仍 **110**；CI Gate 3h 同步（FVECT10..FVECT21、ADR 0057..0076），Gate 5e 增加 FVECT21 契约校验。

## 5. 边界与结论

- **WP3.7 整体仍未达成**：512 位 ZMM（`L'L=10`）、EVEX 标量 `L=1`、EVEX 扩展寄存器 xmm16..31/ymm16..31、EVEX 整数/洗牌/转换、x87 超越函数/控制指令均未实现；AVX-512BW 字节 opmask 形态（`KADDB`/`KANDB`/`KANDNB`/`KORB`/`KXORB`/`KNOTB`/`KTESTB`/`KORTESTB`/`KMOVB`/`KSHIFTLB`/`KSHIFTRB`）已在 0.77.0 实现（ADR 0077）；AVX 仍是 VEX 子集；FMA3 仅 XMM 与 YMM 打包形态。
- 零外部 crate、零 `unsafe_code`、确定性、fail-closed、无 MXCSR 建模（固定 RNE / DAZ=0 / FTZ=0）、无异常向量/IDT 建模、M3 3/8、AC-11 ⚠️ 均延续；无新增已发布缺陷，REG 仍 16 条。
