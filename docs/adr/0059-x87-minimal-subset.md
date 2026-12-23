# ADR 0059：x87 最小子集（四则 + 加载/存储 + 控制字读写 + 栈操作）+ FVECT5 期望值表

- 状态：Accepted
- 日期：2026-12-23
- 版本：0.59.0
- 相关：ADR 0056（阶段决策：先 FMA3 → x87 四则子集 → AVX 最后）、ADR 0057 / 0058（FMA3 内核与 FVECT3/FVECT4）、
  ADR 0047（期望值表方法）、ADR 0054/0055（SSE 浮点加载/存储/搬移）

## 背景

ADR 0056 把 x87 列为下一个落地点：**先做「四则 + 加载/存储 + 控制字读写」最小子集**，不先做超越函数。
0.57.0 / 0.58.0 已把 FMA3（XMM）收口。本版按该顺序落地 x87 FPU 最小可用子集，并沿用
「真机探针定语义 → 实现 → 独立期望值表（FVECT5）逐行真机比对 → Rust 测试 + 差分 case + d40 篡改断言」
的固定流程。

真机探针（gcc 13.3.0 / x86-64，2026-12-23，本机 `/tmp/x87_*.c` 临时程序，不提交）确认/否定了一批
容易想当然的语义（详见决策 §2）：

- **舍入后 tininess**（四则与 FSTP m32/m64 均如此），最初设想的「舍入前 tininess」被探针否定；
- **除零只置 ZE 不置 DE**（即便分子为次正规）；
- **无效编码操作数**（`exp≠0 且 j=0` 的 unnormal、`exp=7FFF 且 j=0` 的「不支持格式」）按无效运算处理，
  **优先于 NaN 传播**；
- **PC 的效果** = 舍入到 p 位精度但**指数范围保持 [−16382, 16383]**（不是 f32/f64 的指数范围）；
- **FLDCW 写入掩码** = `(v & 0x1F7F) | 0x0040`（`0xFFFF → 0x1F7F`、`0x1234 → 0x1274` 等）。

## 决策

### 1. 状态模型（`Cpu` 扩展）

`crates/panopt-cpu/src/x86.rs` 的 `Cpu` 新增公开字段（全部有 `Default` 初值，`Cpu::new()` 不变）：

| 字段 | 类型 | 初值 | 语义 |
|---|---|---|---|
| `x87_st` | `[u128; 8]` | `[0; 8]` | 8 个物理槽（只低 80 位有效，`MASK80`）；`ST(i) = x87_st[(top+i)&7]` |
| `x87_top` | `u8` | `0` | TOP（0..7），同步镜像到状态字 bits13..11 |
| `x87_cw` | `u16` | `0x037F` | 控制字（`DEFAULT_CW`）；写入口一律过 `sanitize_cw` |
| `x87_sw` | `u16` | `0` | 状态字：IE=0x01、DE=0x02、ZE=0x04、OE=0x08、UE=0x10、PE=0x20、SF=0x40、C1=0x200；TOP 在 bits13..11 |
| `x87_tag` | `u16` | `0xFFFF` | 每槽 2 位 tag：0=valid、1=zero、2=special、3=empty |

- `FINIT`/`FNINIT`（`DB E3`）复位：`cw=0x037F`、`sw=0`、`top=0`、`st=[0;8]`、`tag=0xFFFF`。
- 栈操作：`FLD` 先 `top=(top+7)&7` 再写槽；`FSTP` 弹栈 `top=(top+1)&7` 并把旧槽 tag 置 3。
- **空栈读取 / 栈溢出 → 置 `IE|SF` 并返回 `Step::Fault`**（`#IS` 异常向量未建模，fail-closed）。
- 不新增 PFBT v1 状态字段（`BackendState` 不变，避免破坏协议兼容）；x87 结果通过 GPR（ECX/EAX/RDI/RSI/RAX/RBX）
  物化进入差分语义档比较。

### 2. 数值语义（`crates/panopt-cpu/src/x87.rs`，纯函数、无 unsafe、无外部 crate）

- **80 位扩展格式**：sign=bit79、exp=bits78..64（偏置 16383）、mant=bits63..0（bit63 为显式整数位 j）。
  `classify` → `Zero / Denorm / Normal / Inf / Qnan / Snan / Unnormal / Invalid`。
- **精度控制（PC）**：PC=0→24 位、PC=2→53 位、PC=3→64 位、PC=1（保留）实测按 64 位；
  **指数范围不按 f32/f64 截断**（实测 PC=53 的 2^2000 仍有限）。
- **舍入控制（RC）**：0=RNE、1=向 −inf、2=向 +inf、3=向零。
- **Tininess**：四则与 FSTP m32/m64 均为**舍入后 tininess**——舍入后结果仍 ≥ 2^-16382 不置 UE；
  结果为次正规/零且不精确 → UE+PE。
- **无效编码操作数优先**：`Unnormal`（exp≠0 且 j=0）与 `Invalid`（exp=0x7FFF 且 j=0，含 quiet 位=1）
  先于 NaN 传播 → 四则返回负 indefinite `0xFFF8C0000000000000` + IE；`FSTP m32/m64` 返回负规范 QNaN
  `0xFFC00000` / `0xFFF8000000000000` + IE；`FSTP m80` 原样保留位模式。
- **NaN 传播**：quiet 位（bit62）置位后按 mantissa 取大者，相等取符号 0 者；任一 SNaN（j=1 且 quiet=0）→ IE；
  转换 `FSTP m32/m64` 时安静 NaN 保留高位 payload，SNaN 静默化并置 IE。
- **伪次正规**（exp=0 且 j=1）按次正规参与并置 DE。
- **DE / 除零**：参与运算的次正规操作数置 DE；**除零路径只置 ZE（不置 DE）**。
- **C1**：算术舍入类按「本次舍入是否增大 |结果|」（向 inf 溢出也置）更新 C1；`FLD`/`FXCH`/`FSTP ST(i)`/
  `FLDCW` 等清 C1；`FNSTSW` 只读不改变状态字。
- 实现：`arith(op, a, b, cw)` 归约到 add / mul / div（`Fsub/Fsubr` 以符号翻转归约，`Fdivr` 交换操作数）；
  加法 `add_magnitudes`（差 <64 用 `u128` 精确，差 ≥64 用 guard 位 + sticky）；除法用长除法生成 126 位商与余数 sticky；
  `round_core` 统一做 p 位舍入 + 指数/上溢/下溢 + C1；`fld32/fld64` 转换入 80 位；`fst32/fst64` 转换出 IEEE 32/64 位。

### 3. 指令形态（`crates/panopt-cpu/src/x86.rs::exec_x87`）

| opcode | 形态 | 说明 |
|---|---|---|
| `D8` | `/0 FADD /1 FMUL /4 FSUB /5 FSUBR /6 FDIV /7 FDIVR` m32 与 ST(i) | `mod!=3`：`ST(0) op m32`；`mod=3`：`ST(0) op ST(i) → ST(0)` |
| `D9` | `/0 FLD m32`、`/3 FSTP m32`、`/5 FLDCW m16`、`/7 FNSTCW m16`；`mod=3`：`/0 FLD ST(i)`、`/1 FXCH ST(i)` | — |
| `DA` | 全部未实现 → 显式 Fault + `unsupported_opcodes` | — |
| `DB` | `/5 FLD m80`、`/7 FSTP m80`、`DB E3 FINIT/FNINIT` | 其余未实现 |
| `DC` | `/0 FADD /1 FMUL /4 FSUBR /5 FSUB /6 FDIVR /7 FDIV` m64 与 ST(i) | `mod=3` 写 `ST(i)` 不弹栈 |
| `DD` | `/0 FLD m64`、`/3 FSTP m64`、`/7 FNSTSW m16`；`mod=3`：`/3 FSTP ST(i)` | — |
| `DE` | `/0 FADD /1 FMUL /4 FSUBR /5 FSUB /6 FDIVR /7 FDIV`，写 `ST(i)` 后弹栈 | 仅 `mod=3` 子集（内存 `DE /r` 为 m16 整数，未实现） |
| `DF` | `DF E0 FNSTSW AX` | 其余未实现 |

- 方向经真机探针确认：`DC/DE` 的 `reg` 字段方向与 `D8` 相反（`4=FSUBR、5=FSUB、6=FDIVR、7=FDIV`）。
- 未实现形态一律 `Step::Fault` 并写入 `unsupported_opcodes`，编码约定 **`((op as u16) << 8) | ModRM`**
  （如 `0xD813`、`0xD8D1`）；已支持形态不进报表。
- `FNSTSW AX` 只改 AX（保留 RAX 高 48 位）；`FNSTWS m16` 写 2 字节。

### 4. FVECT5 期望值表（`PANOPT-FVECT5`，5331 行）

- 生成器 `differential/float_vectors_x87.py`（`--gen` / `--verify` / `--host-probe`）与
  `differential/float_vectors_x87.json`：schema `PANOPT-FVECT5`、version `0.59.0`；
  行格式 `op|a|b|cw|expect|flags`，**5331 行**，digest **`0x0a65c9365ef157c0`**；
  构成：6 个算术 op × 849（27×27 默认对 + 5 控制字 × 24 对）+ `fld32` 15 + `fld64` 14 + `fst32` 104 + `fst64` 104。
- 独立复算：Python `fractions.Fraction` 精确有理数 + 自写 80 位舍入/打包；覆盖 NaN/SNaN、invalid 编码操作数、
  unnormal、伪次正规、tininess-after、除零 DE/ZE、PC/RC、转换截断/静默化。
- 真机逐行比对：`--host-probe` 编译临时 C 探针（内联 asm 的 x87 指令）在真 x87 上逐行执行
  → `host-probe: rows checked 5331 bad 0`（初版 14 处不符全部由探针纠正：tininess 时机、除零 DE、
  FSTP m32/m64 对无效编码操作数的处理等）。
- 消费：`crates/panopt-cpu/tests/float_vectors_x87.rs`（9 条）：
  `float_vectors_x87_schema_and_digest`、`x87_matches_fvect5_table`（逐行构造 `FINIT; FLDCW; ...; FNSTSW AX; FSTP m80; HLT`，
  比较结果与状态字 `captured & 0x47FF`），以及控制字/栈/Fault/未实现形态/内存算术/DC-DE 方向/ST(i)。
- **Unicorn 2.1.4 的 x87 不能作真后端**：可执行但控制字 PC/RC 不生效；PFBT v1 无 x87 状态字段
  （ST/TOP/控制字/状态字）。因此桥白名单跳过 `x87_fpu_subset`，x87 正确性由 FVECT5 + 真机探针锚定（同 FMA3）。

### 5. 测试与差分

- `x87.rs` 内置 3 条单测：`cw_mask_matches_host_probe`、`fld32_anchors`、`arith_anchors`。
- `tests/float_vectors_x87.rs`（新文件，9 条，见 §4）。
- `opcode_coverage` 198 → **206**（+8）：控制字掩码与 FNSTCW/FNSTSW、FINIT 复位（控制字/状态字/栈/tag）、
  m32/m64/m80 往返与栈序、FLD/FXCH/FSTP ST(i)、D8/DC/DE 寄存器算术 18 组、D8 m32 / DC m64 内存算术 12 组、
  未实现形态登记约定（8 种，含 `D8 /2`、`D9 /5 mod3`、`DA`、`DB E2`、`DE m16`、`DF`）、空栈与栈溢出 fail-closed。
- `differential.rs`：case 113 → **114**（`x87_fpu_subset`，数据 `X87_FPU_DATA`；Part1 `FINIT; FLDCW 0x0A7F;
  FLD 3.0; FLD 2.0; FDIV; FNSTSW AX; FSTP m80`、Part2 `FADD m32 1.5; FXCH; FDIVR; FSTP ST(0)` 丢弃；
  结果物化到 RAX/RBX/RDI/RSI/RCX 进入语义档）；d40 三条：`d40_semantic_profile_detects_tampered_x87_status_word`、
  `d40_semantic_profile_detects_tampered_x87_mantissa`、`d40_x87_fpu_subset_case_has_expected_interpreter_results`。
- **Unicorn 桥**：`unicorn_bridge.py` 白名单加 `x87_fpu_subset`（现 4 个跳过），stderr
  `skipped 4 unicorn-unsupported: vex_fma3_scalar, vex_fma3_packed, vex_fma3_addsub, x87_fpu_subset`；
  离线桥写出 **110** case，语义档 `cases=110 diffs=0 equal=true`、严格档 `total=3990 known_noise=3990
  needs_review=0 accepted=true`；CI Gate 3h 断言 PFBT 无 `CASE x87_fpu_subset` 且 skipped 4。
- 全量 **687 → 710**（+23：x87 单测 3、FVECT5 9、opcode_coverage 8、differential d40 3）。

### 6. 版本与发布

- 版本三处一致 **0.59.0**（`Cargo.toml`、`Cargo.lock` 6 个包、`release/PANOPT-REL1.json`），
  `panopt version` → `panopt 0.59.0 · PANOPT/百眼`；`release --generate` 与旧清单仅 `version`/`generator` 两处不同，
  `release --verify` → `ok:true`、`golden_digest=0x34c07b816b4d3943`（12 条 golden 零漂移）。
- `panopt cpu-diff` 内置自比 `cases:114 steps:994 diffs:0 equal:true`；`--inject` → `equal:false`（diffs 503）；
  `--emit-cases` 114（usage 文案同步）。

## 后果

- x87 从「未做」变成「**最小子集已交付**」：四则 + 加载/存储（m32/m64/m80）+ 控制字读写 + 状态字读取 +
  栈操作（FLD/FXCH/FSTP ST(i)）+ FINIT。**不含**：比较/条件码（FCOM/FUCOM/FCOMI/FUCOMI）、整数转换
  （FILD/FIST/FISTP）、超越函数（FSIN/FCOS/FPATAN/FYL2X/F2XM1）、`FCMOV/FSTSW AX` 以外的控制指令、
  x87 异常向量（#IS/#IA 等）。
- **VECT5 是 x87 的权威期望值源**（真机探针逐行 5331/5331）；**x87 无 Unicorn 真后端**（ADR 0056/0059）。
- **WP3.7 整体仍未达成**（x87 仅子集、AVX 未做）；M3 仍 3/8；AC-11 ⚠️；Unicorn 仍是离线桥。
- 后续按 ADR 0056：x87 比较/条件码 + FILD/FISTP（建议 0.60.0）→ AVX 最后。

## 边界（不变）

- 零外部 crate（`Cargo.lock source =` 0 行）；`#![forbid(unsafe_code)]`；确定性；fail-closed；未实现 opcode 显式 Fault 留痕。
- 无 MXCSR 建模（固定 RNE）；无异常向量/IDT；无 `#IS`/`#IA` 建模（栈异常 fail-closed 为 Fault）。
- 不新增 PFBT v1 字段；不修改 `BackendState`；Unicorn 仍是离线桥。

## 验证

- `cargo test --workspace --all-targets`（**710** 条，debug/release）。
- `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings` 零告警。
- `python3 differential/float_vectors_x87.py --verify differential/float_vectors_x87.json` → 5331 行 digest `0x0a65c9365ef157c0`；
  `--host-probe` → 5331 checked / 0 bad。
- `panopt cpu-diff` `cases:114 diffs:0 equal:true`；`--inject` `equal:false`；
  `--foreign`（Unicorn 桥）110/110 语义档相等、`--classify` 3990 KnownNoise / `accepted:true`。
- `panopt release --verify` → `ok:true`、`golden_digest=0x34c07b816b4d3943`。

## 0.60.0 注记（2026-12-24）

- 本 ADR「后果」列的后续项 **x87 比较/条件码 + 整数转换** 已按序落地（0.60.0，ADR 0060）；
  x87 仍未做的只剩超越函数与控制指令（FCHS/FABS/FSQRT/FRNDINT/FSCALE/FPREM/FLD1/FLDPI 等）与 `DE` 内存 m16 算术。
- 本 ADR 的各条语义未被改写；FVECT5 5331 行与 `float_vectors_x87` 9 条保持原样，FVECT6 新增 6483 行（ADR 0060）。
- 下一阶段按 ADR 0056：AVX 最后。
