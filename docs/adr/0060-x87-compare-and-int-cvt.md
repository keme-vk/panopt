# ADR 0060：x87 比较/条件码 + 整数转换（FILD/FIST/FISTP/FISTTP）+ FVECT6 期望值表

- 状态：Accepted
- 日期：2026-12-24
- 版本：0.60.0
- 相关：ADR 0056（阶段决策：x87 四则 → x87 比较/条件码 + FILD/FISTP → AVX 最后）、
  ADR 0059（x87 最小子集与 FVECT5）、ADR 0047（期望值表方法）

## 背景

ADR 0056 / ADR 0059 留下的下一阶段是 **x87 比较/条件码 + 整数转换**，完成后才轮到 AVX
（需先改 `Cpu.xmm` 类型）。本版沿用 0.57–0.59 的固定流程：

1. 真机探针（gcc 13.3.0 / x86-64 临时内联 asm 程序，不提交）确认每条语义；
2. 纯函数内核（`x87.rs`）+ 解释器接线（`x86.rs`）；
3. 独立期望值表 **FVECT6**（Python `fractions` 模型）逐行生成、`--verify`、`--host-probe` 真机比对；
4. Rust 测试 + `opcode_coverage` + 差分 case + `d41` 篡改断言；
5. Unicorn 桥白名单 / CI 门禁 / 全套文档 / 三处版本 / 发布清单。

实现期 `fist` 内核先被 FVECT6 逐行驱动暴露 1 处缺陷（`exp < 0` 时无论余数是否为 0 都标 inexact），
在落地前修复；这是开发期实现缺陷（未发布），不构成已发布产品缺陷，故不登记 `REG-NNN`。

## 决策

### 1. 比较与条件码语义（真机探针定稿）

| 指令 | 对 C 位 | IE 规则 | 弹栈 |
|---|---|---|---|
| `FCOM` / `FCOMP`（`D8 D0+i`、`D8 D8+i`、`DC D0+i`、`DC D8+i`；m32 为 `D8 /2, /3`、m64 为 `DC /2, /3`） | 重写 C3/C2/C0（C1=0） | 任意 NaN（QNaN/SNaN）→ IE | `FCOMP` 弹 1 次 |
| `FUCOM` / `FUCOMP`（`DD E0+i` / `DD E8+i`） | 同上 | 仅 SNaN → IE（QNaN 静默） | `FUCOMP` 弹 1 次 |
| `FCOMPP`（`DE D9`）/ `FUCOMPP`（`DA E9`） | 比较 `ST(0)` 与 `ST(1)` 后弹 2 次 | 同 FCOM / FUCOM | 2 次 |
| `FTST`（`D9 E4`） | `ST(0)` 与 `+0.0` 的 FCOM 语义 | 任意 NaN → IE；空栈 Fault + IE\|SF | 无 |
| `FXAM`（`D9 E5`） | 重写 C3/C2/C0 + C1=符号位 | **不置 IE/DE**；空栈合法（编码 0101=`C3\|C0`，不 Fault） | 无 |
| `FCOMI` / `FCOMIP`（`DB F0+i` / `DF F0+i`） | **不改 x87 C 位**；写 EFLAGS 的 ZF/PF/CF 并清 AF/SF/OF | 任意 NaN 或无效编码 → IE | I 版本弹 1 次 |
| `FUCOMI` / `FUCOMIP`（`DB E8+i` / `DF E8+i`） | 同上 | 仅 SNaN（或无效编码）→ IE；QNaN 静默 | I 版本弹 1 次 |
| `FCMOVB/E/BE/U`（`DA C0+i` / `C8+i` / `D0+i` / `D8+i`） | 条件读 EFLAGS 的 CF/ZF/PF | 读空 `ST(i)` **无论条件真伪** → Fault + IE\|SF | 无 |
| `FCMOVNB/NE/NBE/NU`（`DB C0+i` / `C8+i` / `D0+i` / `D8+i`） | 条件取反 | 同上 | 无 |

- 结果编码：小于=`C0`（0x100）、等于=`C3`（0x4000）、大于=0、无序=`C3|C2|C0`（0x4500）；
  `FCOMI` 系 EFLAGS：小于=`CF`、等于=`ZF`、大于=0、无序=`CF|PF|ZF`（0x45），并清 AF/SF/OF。
- 无效编码操作数（`exp≠0 且 j=0` 的 unnormal；`exp=7FFF 且 j=0` 的「不支持格式」）→ 无序 + IE（优先于 NaN）；
  比较中参与运算的次正规/伪次正规操作数 → DE（不改变结果编码）。
- ±0 互比相等（`-0 == +0` → C3）；比较量值键用效指数 `((e if e != 0 else 1) << 64) | mant`，
  次正规/伪次正规按 `exp=1` 量级参与。
- `FCMOVcc` 不修改状态字（C1 保持）；条件真 `ST(0) ← ST(i)`，假不动。

### 2. 整数转换语义（真机探针定稿）

| 指令 | 形态 | 语义 |
|---|---|---|
| `FILD` | `DF /0` m16、`DB /0` m32、`DF /5` m64 | 有符号整数 → 80 位精确值；只清 C1；压栈 |
| `FIST` | `DF /2` m16、`DB /2` m32 | 按控制字 RC 舍入到整数；不弹栈 |
| `FISTP` | `DF /3` m16、`DB /3` m32、`DF /7` m64 | 同上；弹栈 |
| `FISTTP` | `DF /1` m16、`DB /1` m32、`DD /1` m64 | 恒向零截断（忽略 RC）；弹栈（SSE3 语义） |

- 舍入：`FIST/FISTP` 用控制字 RC（00 RNE、01 向 −∞、10 向 +∞、11 向零）；不精确只置 PE；
  **C1 = 本次舍入是否使 |结果| 增大**（重写 C1；溢出到 indefinite 时 C1=0）；其它 C 位保留。
- **越界在舍入后判定**：越界 → 整数 indefinite（16→`0x8000`、32→`0x80000000`、64→`0x8000000000000000`）+ IE，
  不置 PE、C1=0；NaN / ±Inf / unnormal / 7FFF j=0 同样 indefinite + IE；次正规与伪次正规按有限值参与（**不置 DE**）。
- ±0 → 0 无标志；`FISTTP` 截断不精确只置 PE、C1=0；无 `FIST m64`（真机不存在该编码）。

### 3. 实现（`crates/panopt-cpu/src/x87.rs` + `x86.rs`）

- `x87.rs` 新增常量 `C0=0x0100`、`C2=0x0400`、`C3=0x4000`；函数：
  `CmpKind::{Fcom, Fucom}`、`compare(a, b, kind) -> u16`、`ftst(a) -> u16`、`FXAM_EMPTY = C3 | C0`、
  `fxam(a) -> u16`、`comi(a, b, quiet) -> (u16, u16)`、`fild(v: i64) -> u128`、
  `fist(a, bits, cw, truncate) -> (u64, u16)`。
- `x86.rs` 新增辅助：`x87_set_c1(fl)`（只重写 C1 并把 fl 的粘滞位并入状态字）、`x87_fild_mem`、
  `x87_fist_mem`、`x87_fcmov`、`x87_fcom_mem`（m32/m64 先经 `fld32/fld64` 转换）、`x87_fcom_reg`、`x87_fcompp`。
- `exec_x87` 内存分支：`D8 /2, /3` 与 `DC /2, /3` 在原有通用算术臂开头分流到 `x87_fcom_mem`；
  新增 `DB /0`、`DF /0`、`DF /5`（FILD），`DB /1, /2, /3`、`DF /1, /2, /3, /7`、`DD /1`（FIST/FISTP/FISTTP）。
- `exec_x87` 寄存器分支：`D8/DC /2,/3` FCOM/FCOMP ST(i)；`DD /4,/5` FUCOM/FUCOMP；`DE D9` FCOMPP；
  `DA E9` FUCOMPP；`D9 E4` FTST；`D9 E5` FXAM（空栈判 tag 返回 `FXAM_EMPTY`）；
  `DB /6,/5`、`DF /6,/5` FCOMI/FUCOMI/FCOMIP/FUCOMIP；`DA /0..3`、`DB /0..3` FCMOVcc 八条件。
- 未实现形态仍一律显式 `Step::Fault` 并写入 `unsupported_opcodes`
  （`((op as u16) << 8) | ModRM`）；0.60.0 起仍未实现：`D9 E0` FCHS、`D9 E8` FLD1、`DB /6 m32`、
  `DE` 内存 m16 整数算术、`DF /0 mod3` 等。

### 4. FVECT6 期望值表（`PANOPT-FVECT6`，6483 行）

- 生成器 `differential/float_vectors_x87_cmp.py` 与 `differential/float_vectors_x87_cmp.json`：
  schema `PANOPT-FVECT6`、version `0.60.0`；行 7 字段 **`op|a|b|cw|expect|flags|extra`**；
  **6483 行**，digest **`0x2a3faabae70f9d9d`**；`--verify` 自检通过。
- 构成：`fcom/fucom/fcomi/fucomi/fcomip/fucomip` 各 729 行（27 值池全组合）、`ftst` 30、`fxam` 31（含空栈）、
  `fild16` 12、`fild32` 10、`fild64` 10、`fist16/fist32/fistp16/fistp32/fistp64/fisttp16/fisttp32/fisttp64` 各 228
  （57 值 × 4 RC）、`fcmovb/e/be/u/nb/ne/nbe/nu` 各 24（8 EFLAGS × 3 对）。
- 口径：`flags = x87_sw & 0x47FF`（屏蔽 TOP 0x3800）；`extra` = FCMOV 行的 EFLAGS 十六进制（其余 `-`）；
  `fcomi` 系 `expect = EFLAGS & 0x8D5`（CF|PF|AF|ZF|SF|OF），其余 `expect` 为结果位模式或 `-`。
- 独立复算：Python `fractions.Fraction` 精确有理数 → 80 位编码/比较/舍入；与解释器实现相互独立。
- 真机逐行比对：`--host-probe` 编译临时 C 探针（内联 asm 逐行执行同序列）→ **6483/6483 一致**
  （探针纠正了 1 处模型口径：SNaN 必须是 `j|payload` 形态、`0x8000000000000000` 是 unnormal）。
- 消费：`crates/panopt-cpu/tests/float_vectors_x87_cmp.rs`（9 条）：schema/digest、逐行 6483 驱动
  （比较状态字 `&0x47FF`、FCOMI EFLAGS `&0x8D5`、FILD/FIST 结果、FCMOV 结果 + EFLAGS + 状态字不含 TOP）、
  内存形态、寄存器形态与双弹栈、COMI 变体与弹栈、FXAM 空栈与 FTST 空栈 Fault、FCMOV 条件与空栈 Fault、
  FILD/FIST 各宽度与弹栈、未实现形态扩展编码（`D9 E0`/`D9 E8`）。

### 5. 测试与差分

- `x87.rs` 内置单测 3→**5**（+`cmp_and_fxam_anchors`、`fild_fist_anchors`）。
- 新测试文件 `float_vectors_x87_cmp.rs`（9 条，见 §4）。
- `opcode_coverage` 206→**210**（+4：比较内存/寄存器形态；FTST/FXAM/COMI 家族；FCMOV 条件与空栈；FILD/FIST/FISTP/FISTTP 形态）；
  未实现形态清单同步移除已实现项，保留 `D9 E0` FCHS、`D9 E8` FLD1、`DB FNCLEX`、`DB /6 m32`、`DE m16 FIADD`、`DF C1`。
- `differential.rs` case 114→**115**（`x87_fpu_cmp`，数据 `X87_CMP_DATA` 0x80 字节）：Part A `FINIT; FLDCW; FLD 1.5;
  FCOM m32 2.5 → ECX=0x3900`；Part B `FCOMI/FUCOMI; LAHF; ESI=0x02; FCMOVNB CF=0 → R10=0xC000…; R11=0x3FFF`；
  Part C `FXAM → EDI=0x3C00; FTST → EBX=0x3800; FISTTP m32 → R8=1`（用 `FNSTSW m16` 写内存避免覆盖 EAX）；
  Part D `FCOMPP → R9=0x0100`；Part E（放在 LAHF 之后，因 `LAHF` 写 AH）`FILD m32 -12345 → FISTP m32 → EAX=0xFFFFCFC7`。
  新增 `d41` 三条：`d41_semantic_profile_detects_tampered_x87_compare_flags`（RCX^=0x100）、
  `d41_semantic_profile_detects_tampered_x87_fist_result`（RAX^=1）、`d41_x87_fpu_cmp_case_has_expected_interpreter_results`。
- **Unicorn 桥**：`x87_fpu_cmp` 同属 x87 子集（Unicorn 控制字不生效、PFBT v1 无 x87 状态字段）→ 白名单加该 case
  （现 **5** 个跳过：`vex_fma3_scalar, vex_fma3_packed, vex_fma3_addsub, x87_fpu_subset, x87_fpu_cmp`）；
  桥写出 110 case；语义档 `cases=110 diffs=0 equal=true`、严格档 `3990/3990 KnownNoise accepted:true`。
- 全量 710→**728**（+18：x87 单测 2、FVECT6 9、opcode_coverage 4、differential d41 3）；golden 零漂移。
- CI：Gate 3h 增 `! grep -q '^CASE x87_fpu_cmp'`、skipped 4→5；Gate 5e 增 `float_vectors_x87_cmp.py`
  py_compile/`--verify` 与 `cargo test --test float_vectors_x87_cmp`。

### 6. 版本与发布

- 版本三处一致 **0.60.0**（`Cargo.toml`、`Cargo.lock` 6 个包、`release/PANOPT-REL1.json`），
  `panopt version` → `panopt 0.60.0 · PANOPT/百眼`；`release --generate` 与旧清单仅 `version`/`generator` 两处不同，
  `release --verify` → `ok:true`、`golden_digest=0x34c07b816b4d3943`（12 条 golden 零漂移）。
- `panopt cpu-diff` 内置自比 `cases:115 steps:1033 diffs:0 equal:true`；`--inject` → `equal:false`（diffs 507）；
  `--emit-cases` 115（usage 文案同步）。

## 后果

- x87 子集扩到「**四则 + 加载/存储 + 控制字读写 + 栈操作 + 比较/条件码（FCOM/FUCOM/FCOMI/FUCOMI/FTST/FXAM/FCMOVcc）
  + 整数转换（FILD/FIST/FISTP/FISTTP）**」。仍未做：超越函数（FSIN/FCOS/FPATAN/FYL2X/F2XM1）、
  控制指令（FCHS/FABS/FSQRT/FRNDINT/FSCALE/FPREM/FLD1/FLDPI 等）、`FSTSW AX` 之外的 `FSTSW/FSTCW` 组合、
  `DE` 内存 m16 整数算术、x87 异常向量（#IS/#IA/#XM/#ZF 等）。
- **FVECT6 是 x87 比较/条件码/整数转换的权威期望值源**（真机探针 6483/6483）；
  **x87 仍无 Unicorn 真后端**（ADR 0056/0059/0060）。
- **WP3.7 整体仍未达成**（x87 仍为子集、AVX 未做）；M3 仍 3/8；AC-11 ⚠️；Unicorn 仍是离线桥。
- **下一步按 ADR 0056：AVX 最后**（需先改 `Cpu.xmm` 类型；Unicorn 不支持 AVX → 期望值源用真机探针 + 权威表）。

## 边界（不变）

- 零外部 crate（`Cargo.lock source =` 0 行）；`#![forbid(unsafe_code)]`；确定性；fail-closed；
  未实现 opcode 显式 Fault 留痕（`((op as u16) << 8) | ModRM`）。
- 无 MXCSR 建模（固定 RNE）；无异常向量/IDT；无 `#IS`/`#IA` 建模（空栈/栈溢出 fail-closed 为 Fault + IE|SF）。
- 不新增 PFBT v1 字段；不修改 `BackendState`；Unicorn 仍是离线桥。

## 验证

- `cargo test --workspace --all-targets`（**728** 条，debug/release 各 728）。
- `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings` 零告警。
- `python3 differential/float_vectors_x87_cmp.py --verify differential/float_vectors_x87_cmp.json` → 6483 行 digest
  `0x2a3faabae70f9d9d`；`--host-probe` → 6483/6483 rows match real x87。
- `panopt cpu-diff --verbose`: `cases=115 steps=1033 diffs=0 equal=true`；`--inject` `equal:false`（diffs 507）。
- `--foreign`（Unicorn 桥）：110/110 语义档 `diffs:0 equal:true`；`--classify` 3990 KnownNoise / `accepted:true`。
- `panopt release --verify --manifest release/PANOPT-REL1.json` → `ok:true`、`golden_digest=0x34c07b816b4d3943`。
