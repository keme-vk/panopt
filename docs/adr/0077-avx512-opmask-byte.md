# ADR 0077：AVX-512BW 字节 opmask 形态族 + PANOPT-FVECT22 期望值表

- **状态**：已接受（2026-12-28，0.77.0）
- **上下文**：0.74.0（ADR 0074）落地 EVEX 写掩码/归零与 `KMOVW/KMOVD/KMOVQ`，0.75.0（ADR 0075）落地 opmask 逻辑/测试指令族，0.76.0（ADR 0076）落地 opmask 加/交错/移位指令族；0.76.0 边界文档曾使用不存在的 `KMERGE` 助记符，已在提交 `46ad96a` 修正为真实的 AVX-512BW 字节 opmask 形态。本版把这批真实字节形态落地：**15 个规范形态**（`KANDB`/`KANDNB`/`KORB`/`KXORB`/`KADDB`/`KNOTB`/`KTESTB`/`KORTESTB`/`KSHIFTLB`/`KSHIFTRB`/`KMOVB` 的 5 种寻址形式）。Unicorn 2.1.4 不支持 VEX K 字节形态，语义继续由权威期望值表 + 真机精确编码探针锚定。

## 1. 形态族、编码与语义（GNU as / objdump 与真机核准）

- **三源逻辑/加**（`VEX.map=0F`、`L=1`、`pp=1(66)`、`W=0`、`VEX.vvvv=k2`、`ModRM.reg=k1(dst)`、`ModRM.rm=k3`，`mod=3`、`VEX.R/X/B=0`）：
  `KANDB(0x41)`、`KANDNB(0x42)`、`KORB(0x45)`、`KXORB(0x47)`、`KADDB(0x4A)`；
  编码 `c5 (0x85 | ((~k2&0xf)<<3)) op /r`。结果是 8 位运算并零扩展，**不写 EFLAGS**。
- **单源/测试**（`VEX.map=0F`、`L=0`、`pp=1(66)`、`W=0`、`vvvv=1111b`、`ModRM.reg=k1`、`ModRM.rm=k2`）：
  `KNOTB(0x44)`、`KTESTB(0x99)`、`KORTESTB(0x98)`；编码 `c5 f9 op /r`。
  `KNOTB` 写 `k1=(~k2)&0xff` 且不写 EFLAGS；`KTESTB`/`KORTESTB` **不写 k**，清空全部 6 个 ALU 状态位（OF/SF/PF/AF/ZF/CF）后写：
  `KTESTB`：`ZF=(k1&k2)==0`、`CF=((~k1)&k2)==0`；
  `KORTESTB`：`ZF=(k1|k2)==0`、`CF=(k1|k2)==0xff`。
- **移位**（`VEX.map=0F3A`、`pp=1(0F)`、`L=0`、`W=0`、`vvvv=1111b`、`ModRM.reg=k1`、`ModRM.rm=k2` + imm8）：
  `KSHIFTLB(0x32)`、`KSHIFTRB(0x30)`；编码 `c4 e3 79 op /r imm8`；`imm8 >= 8` → 0；不写 EFLAGS。
- **`KMOVB`**（`VEX.map=0F`、`L=0`、`pp=1(66)`、`W=0`、`vvvv=1111b`，统一 `c5 f9 op /r`）：
  `KMOVB_KK`/`KMOVB_M2K` = `0x90`，`KMOVB_K2M` = `0x91`，`KMOVB_G2K` = `0x92`，`KMOVB_K2G` = `0x93`。
  GPR 形式使用 **32 位 GPR 编码**并只取/写低 8 位零扩展（不支持 8 位 GPR `al/dil/bl`，真机 #UD）；内存形式为单字节（`[rsi]` 编码 `0x06 | (dst << 3)`）。
- **`k0` 与非法形态**：`k0` 是可读写的普通 opmask 寄存器（Intel SDM 2.5.1.1），本族覆盖 `k0` 作源与目的；PANOPT 当前仅 k0..k7，VEX.R/X/B 扩展（k8..15）及 L/pp/W/vvvv/map/mod 错配显式 `Fault` + `unsupported_opcodes` 留痕。

## 2. 真机黑盒标定（AMD EPYC 9K65，AVX-512F/VL/BW/DQ）

GNU as 2.42 / objdump 精确编码核准 15 个形态；独立 `.s` mmap 执行器（`/tmp/k77_probe.S` + `/tmp/k77_probe.c` → `/tmp/k77_runner`）统一 232 字节 state（`state[128]` flags、`state[136..192]` k0..k7、`state[200..224]` rax/rbx/rcx/rdx）+ 64 字节数据区紧邻 `PROT_NONE` 守卫页，逐行核对 k0..k7、GPR、内存与 EFLAGS。关键核准编码：

```text
kaddb k1,k2,k3         c5 ed 4a cb
kandb k1,k2,k3         c5 ed 41 cb
kandnb k1,k2,k3        c5 ed 42 cb
korb k1,k2,k3          c5 ed 45 cb
kxorb k1,k2,k3         c5 ed 47 cb
knotb k1,k2            c5 f9 44 ca
ktestb k1,k2           c5 f9 99 ca
kortestb k1,k2         c5 f9 98 ca
kshiftlb k1,k2,3       c4 e3 79 32 ca 03
kshiftrb k1,k2,3       c4 e3 79 30 ca 03
kmovb k1,eax           c5 f9 92 c8
kmovb eax,k1           c5 f9 93 c1
kmovb k1,byte ptr [rax]        c5 f9 90 08
kmovb byte ptr [rax],k1        c5 f9 91 08
kmovb k1,k2                    c5 f9 90 ca
kmovb k1,al / k1,dil / bl,k1  FAIL（真机 #UD）
```

0.76.0 曾标为「8 位超子集别名/非法」的 `c4 e1 6d 41/4a` 与 `c4 e3 79 30` 经本版真机核准分别为 `KANDB`/`KADDB`/`KSHIFTRB` 规范编码；对应负例已替换为真正 #UD 形态（`c4 e1 8b 99 cb`、`c4 e1 8f 4a cb`、`c4 e3 78 30 ca 03`）。

## 3. FVECT22 期望值表（`differential/float_vectors_avx512_opmask_byte.py|json`）

- `PANOPT-FVECT22` **600 行**（15 形态 × 40 行），digest `0x2c10c9652c2e555d`，行格式 `op|width|dst|src|imm|kvals|gprs|mem|expect_k|expect_gpr|expect_mem|flags`；纯标准库离线工具。
- 独立 Python 位运算语义模型：`--verify bad=0`；`--host-probe` 真机精确编码 runner 逐行核对 **600/600 bad 0**（预置 `0x202|0x8d5` 全部 ALU 状态位与 64 字节守卫页相邻数据区，核对 k0..k7、rax/rbx/rcx/rdx、内存 8 字节与 EFLAGS）。

## 4. 解释器、差分与门禁

- `crates/panopt-cpu/src/x86.rs`：复用既有 `exec_vex_kmov`/`exec_vex_kl`/`exec_vex_ka` 分派，扩展宽度矩阵纳入字节形态，而非新增分派路径；非法/超子集形态显式 `Fault` + `unsupported_opcodes`。
- `crates/panopt-cpu/tests/float_vectors_avx512_opmask_byte.rs` 新增 4 条（schema/digest、600 行逐行驱动、非法 #UD 矩阵、宽度边界/`k0` 与 EFLAGS 锚点）；`opcode_coverage` 236→**238**（+2）；同步替换 0.76.0 三处过时非法形态断言；全量 debug / release 各 860→**868**。
- 差分 case 133→**134**（`avx512_opmask_byte`：2515 字节代码、15 个输出块覆盖 k0..k7、GPR、内存与 EFLAGS，复用 `AVX2_INTMUL_DATA` 2048 字节数据区，`vzeroall` 收尾）+ d48 两条（`differential::` 95→**97**）；`cpu-diff --verbose` `cases:134 steps:3547 diffs:0 equal:true`；`--inject` `cases:134 steps:3547 diffs:3341 equal:false`。
- Unicorn 2.1.4 不支持 VEX K 字节形态 → `UNICORN_UNSUPPORTED_CASES` 23→**24**（`skipped 24 unicorn-unsupported`），可运行 case 仍 **110**；语义档 `--foreign` `cases:110 steps:884 diffs:0 equal:true`，严格档 `--classify` `3990` 全 KnownNoise；CI Gate 3h/5e 同步（FVECT10..FVECT22、ADR 0057..0077）。

## 5. 边界与结论

- **WP3.7 整体仍未达成**：EVEX 标量 `L=1`、EVEX 扩展寄存器 xmm16..31/ymm16..31/zmm16..31、EVEX 整数/洗牌/转换、x87 超越函数/控制指令均未实现（512 位 ZMM 打包浮点算术已在 0.78.0 落地，见 ADR 0078）；AVX 仍是 VEX 子集；FMA3 仅 XMM 与 YMM 打包形态。
- 零外部 crate、零 `unsafe_code`、确定性、fail-closed、无 MXCSR 建模（固定 RNE / DAZ=0 / FTZ=0）、无异常向量/IDT 建模、M3 3/8、AC-11 ⚠️ 均延续；无新增已发布缺陷，REG 仍 16 条。
