# ADR 0056：0.56.0 阶段决策 —— x87 / AVX / FMA 评估与下一阶段拍板（只评估不落地）

- 状态：Accepted
- 日期：2026-12-22
- 版本：0.56.0
- 相关：ADR 0055（SSE 浮点搬移/解包/重复）、ADR 0044（0.45.0 确定性与 fail-closed 审计）、
  ADR 0054/0053/0052/0051/0050（SSE 浮点系列）、长期计划 §13.50、下一阶段计划 0.56.0

## 背景

0.48.0–0.55.0 把 SSE/SSE2 浮点（标量、打包、比较、转换、加载/存储、搬移/解包/重复）
逐个清表后，WP3.7 的点名清单里只剩下三块没碰过：**x87**、**AVX（VEX/YMM）**、
**FMA（单舍入乘加）**。本版按计划**不开任何新指令**，只做两件事：
（1）把 0.50–0.55 新增路径按 0.45.0 的口径再审一遍（确定性 / fail-closed / fuel / 覆盖率）；
（2）对 x87 / AVX / FMA 各自给出**指令数、状态需求、差分可行性、工作量估算**，
供下一阶段（0.57.0 起）拍板。**本 ADR 不改任何行为**，只写决策与理由。

## 一、三项审计（无新指令；口径同 0.45.0 / ADR 0044）

### (a) 确定性

- 新增代码**没有**引入 `HashMap`/`HashSet` 迭代进输出（`panopt-cpu` 里容器仍只有 `BTreeSet`
  的 `unsupported_opcodes`；`panopt-sdk` 的 `Engine.cache: Mutex<HashMap<…>>` 只 `get/insert`，
  不迭代，与 0.45.0 结论一致）。
- 0.50–0.55 的 SSE 浮点路径全部是纯函数式位运算 + IEEE-754 默认 RNE，**不读任何
  宿主浮点环境**（NaN 收口走 `fp32_result`/`fp64_result` 显式位级逻辑，不依赖宿主 NaN payload）；
  期望值来自 FVECT1/FVECT2（TestFloat 3e BSD + Python 独立复算双源），FVECT1 2016 条
  digest `0xcb37d378f7ac57d7`、FVECT2 10315 条 digest `0xe4e352533d0f6b7f` 均未变。
- 结论：**零缺陷**。已有 `real_emulation_is_deterministic` 等 9 处双跑断言常绿。

### (b) 失败路径（fail-closed）

- 0.55.0 新增的 `pending_exception: Option<String>` 只在 `step()` 开头清空、只在
  对齐违例（`F3 0F 12/16` 的 mem 非 16 字节对齐）置 `Some("#GP")` 并返回 `Exec::Fault`；
  不模拟 IDT/异常向量（研究子集边界，已在 ADR 0055 写明）。
- 0.55.0 的非法前缀/寻址组合（`66+reg`、`F2 0F 16`、`F2/F3 0F 13/17`、reg-reg 的
  `0F 13/17`、`F2/F3 0F 14/15`）全部 `Exec::Fault`，**不写 `unsupported_opcodes`**。
- 本版补 2 条锚点断言把「行为正确但没被断言」的边界钉死：
  - `audit_sse_fp_shuffle_negative_branches_fail_closed`：6 个 opcode 的 **ModRM 截断**、
    MOVSLDUP/MOVSHDUP 源未映射、0F 13 目未映射、UNPCK 源未映射 → 全部 Fault，
    且 **Fault 时目的 XMM 不得被部分改写**（不 half-apply）、截断不置 `pending_exception`。
  - `audit_sse_fp_shuffle_illegal_forms_do_not_pollute_unsupported_report`：10 种非法形式
    Fault 且 `unsupported_opcodes` 为空；对照 `0xD4`（AAM，真正未实现）仍进报表。
- 结论：**零缺陷，补 2 条锚点**。

### (c) fuel 记账

- `run()` 每 step 前 `meter.tick(1)` 的单一循环未改；0.55.0 的搬移/解包/重复与
  0.48–0.54 的浮点运算一样走同一循环，**不因 128 位操作数多扣**；对齐违例/非法前缀
  在 `tick` 之后 `step()` 内返回 `Exec::Fault` → `Step::Fault`，即**扣 1 fuel 后 fail-closed**。
- 已有 `audit_every_sse_step_charges_exactly_one_fuel` 常绿；fuel 耗尽返回
  `Step::Fault("budget_exhausted")`，不静默放行。
- 结论：**零缺陷**。

### (d) 覆盖率重跑（0.47.0 后首次）

口径：`cargo llvm-cov --workspace --all-targets --summary-only`（**先清 `target/llvm-cov-target`**，
否则旧二进制会被复用 —— 本轮踩到过，见下「工具坑」）。

| 口径 | 0.47.0 记录 | 0.55.0 基线（审计前） | 0.56.0 本版（补 2 锚点后） |
|---|---|---|---|
| 全工作区 区域 | 91.04% | 90.86% | **90.92%** |
| 全工作区 函数 | 92.56% | 92.61% | **92.77%** |
| 全工作区 行 | 90.91% | 90.79% | **90.87%**（18692 行中 1710 未覆盖） |
| `panopt-cpu/src/x86.rs` 行 | — | 89.75%（3062 行中 362 未覆盖） | **90.06%**（351 未覆盖） |
| `panopt-core` 行 | 100% | 100% | **100%** |

- 门禁：G6 全工作区行 ≥80% ✅（90.87%）、G6b `panopt-core` ≥90% ✅（100%）。
- 新代码略微拉低全工作区行覆盖（0.47.0 的 90.91% → 90.87%，−0.04 个百分点），
  原因如实登记：0.48–0.55 的 SSE 浮点实现面积增大（x86.rs 增约 1500 行），而错误分支
  （未映射/截断/对齐违例）只在少数负例里被驱动；本版 2 条锚点把 x86.rs 拉回 90.06%。
  **不粉饰成「覆盖率更高」**。
- **工具坑（登记）**：`cargo llvm-cov` 复用 `target/llvm-cov-target` 里时间戳旧的
  测试二进制，会给出 59.85% 这种假低值（x86.rs 出现「覆盖面积 8421 行 > 文件 4565 行」）。
  正确做法：`rm -rf target/llvm-cov-target` 后重跑（0.56.0 已按此执行）。

## 二、x87 / AVX / FMA 评估（只评估，不落地）

### 2.1 指令规模与状态需求

| 家族 | 编码入口 | 指令形态数（公开口径） | 额外状态（超出当前 `Cpu`） |
|---|---|---|---|
| **x87** | `D8–DF` 共 8 个主 opcode；ModRM 的 reg 字段当 opcode 扩展、mod/rm 当寻址（`mod=3` 时 rm 也是 opcode 扩展） | **约 45–95 条助记符**（x87 FPU 45 + P6+ 9 = 54 条按扩展计；含别名/无操作数约 95 条）；按「opcode × ModRM.mod × reg × rm」组合可达 **数百个形态**（`D8–DF` 8×8 组 × 各自子表） | 8 个 **80 位**数据寄存器（`ST(0)–ST(7)`，环形栈）、`TOP`/tag word、**FPU 控制字**（PC 精度 / RC 舍入 / 异常掩码）、**状态字**（C0–C3 条件码、异常标志）、`FIP/FDP/FOP`（可只占位不做精确） |
| **AVX**（VEX 编码） | `C4`(3 字节 VEX) / `C5`(2 字节 VEX) 前缀 + 既有 `0F` / `0F 38` / `0F 3A` map | **AVX 新增 86 条 + AVX2 137 条 = 223 条**（StackOverflow 按 Intel Intrinsics Guide 去重口径）；其中大部分是把既有 SSE 指令换成 VEX 三操作数/256 位形态 | `YMM0–15` 高 128 位（`xmm[i]` 扩为 256 位，或另开 `[u128;16]` 高半）；VEX 解析（`vvvv` 源寄存器、`L` 位 128/256、`W` 位、~`R/X/B` 反转）；**上限清零语义**（128 位 VEX 清零 YMM 上限） |
| **FMA3**（VEX.FMA） | VEX.66.0F38 / VEX.66.0F3A/W 位 的 `96–9F` / `A6–AF` / `B6–BF` 若干 | **6 个运算 × 3 种操作数顺序 × 4 种宽度（PS/PD/SS/SD）= 72 条**（`VFMADD/VFMSUB/VFNMADD/VFNMSUB/VFMADDSUB/VFMSUBADD` 的 132/213/231；FMA4 为 AMD 四操作数变体，不采纳） | 无新寄存器（复用 XMM/YMM），但要求**单次舍入**（乘加中间结果不提前舍入到 f32/f64）—— 需要 80/106 位以上的中间积，等于在 Rust 里自己写一个「精确乘加后再 RNE」的小内核（std 的 `f32::mul_add` 依赖宿主 FMA 指令，平台间可能不同，必须自实现以保确定性） |

### 2.2 差分可行性（关键：真后端 Unicorn 2.1.4 实测）

本机实测（Unicorn 2.1.4，独立进程探针）：

| 家族 | Unicorn 2.1.4 实测 | 作为 PFBT 真后端差分？ |
|---|---|---|
| **x87** | **可执行**：`fld/fstp` 64 位、`fld tbyte`（80 位）往返一致；`faddp` 得到 1+2^-60 的 **80 位扩展精度**结果（tbyte `0x3fff8000000000000008`），与真机一致；`fsin(1.0)=0.8414709848078965` 正确；控制字 **RC（舍入）未生效**（PC=24/53/64 三档结果相同——未模拟精度控制，疑为 QEMU softfloat 默认配置）；状态字条件码部分可用 | **部分可行**：仅能作「默认控制字（PC=64/RNE）+ 基础四则/根/比较」子集的参考；涉及 **PC 舍入控制**、异常标志、`FSIN/FPATAN` 等超越函数的位级细节**不能**以 Unicorn 为准（需 FVECT 期望值表以真机/TestFloat 为权威源） |
| **AVX (VEX/YMM)** | **不支持**：`vpaddd ymm`、`vaddps xmm`（VEX）→ `UC_ERR_INSN_INVALID`；`vzeroupper` 可解码（不报错） | **不可行**：不能作为真后端；若要做 AVX 只能以 FVECT 扩展期望值表（TestFloat/MathLib 级独立复算）当权威 |
| **FMA** | **不支持**：`vfmadd132ss/sd/ps/pd`（VEX）→ `UC_ERR_INSN_INVALID` | **不可行**：同上，需自建期望值（精确单舍入计算器：大整数/有理数复算，Python 独立实现） |

补充：**我们的离线桥 `differential/unicorn_bridge.py` 目前只导出 GPR + XMM0–15**，
没有 x87 状态（ST/tag/status/control）也没有 YMM 高半；即使 Unicorn 能执行 x87，
要让桥支持 x87 需扩展 `STATE` 行格式（PFBT 协议加字段 → 破坏 PFBT v1 兼容，或开 v2）。
**这是一个实质的协议成本**，必须在拍板时计入。

### 2.3 工作量估算（沿用 0.50–0.55 的实测节奏：每个 opcode 形态约 1–2 天含测试/差分/文档）

| 家族 | 形态数 | 估算工作量 | 主要阻塞/风险 |
|---|---|---|---|
| **FMA3**（6 运算 ×3 顺序 ×PS/PD/SS/SD = 72 条） | 72 | 约 **3–4 版**（每版 15–20 条） | 真正难点只有一个：**单舍入内核**（精确乘加），一个版本专门做内核 + 验证（用 Python `fractions` 独立复算做期望值）；差分靠自建 FVECT3（Unicorn 不能作真后端） |
| **AVX（VEX/YMM）** | 223（含 VEX 化的 SSE 指令） | 若只做「VEX 化的已实现 SSE 子集 + 256 位整数基本运算」约 **6–10 版**；全量 223 条不现实 | `Cpu.xmm` 从 `[u128;16]` 改 `[__m256;16]` 会**改公共结构体**（大改，影响差分/FVECT/所有 SSE 测试与 golden）；`L=1` 语义（高半清零）与 `0F 38/3A` 三字节 map、`vperm` 类复杂指令 |
| **x87** | ~45–95 记（模块）/ 数百形态 | 全量（四则 + 超越 + 控制字 + 异常 + 状态字 + 80 位格式）约 **4–6 版**（每版 8–12 记） | 状态空间（ST/tag/TOP/PC/RC/C0–C3）；**控制字 PC/RC 必须建模**（真机探针确认它会改变结果）；超越函数 `FSIN/FCOS/FPATAN/FYL2X/F2XM1` 的位级结果需真机探针逐条采（不能用 Unicorn，Unicorn 控制字不生效）；实现 80 位 float 的软件运算（mantissa 64 exp 15，Rust 无 `f80`） |

**结论（建议）**：三者都**可以**做，但按「边际价值 / 成本」排序不是按代码行数，而是按
*反分析实务里出现的频率* 与 *差分可验证性*：

1. **先 FMA3**（0.57.0 起）：72 条形态清楚、1 个核心难点（单舍入内核）、增幅小（不动 `Cpu` 结构体，
   YMM 高半只在 PS/PD 的 256 位形态里需要 → 可先做 **128 位 XMM 形态（SS/SD/PS/PD xmm）**，
   完全不动 `xmm: [u128;16]`）。差分用自建 FVECT3 期望值表（Python `fractions` 单舍入复算），
   不走 Unicorn 真后端（如实登记「FMA 无 Unicorn 真后端，只有独立期望值源」）。
2. **再做 x87 的「四则 + 加载/存储 + 控制字读写」子集**（不先做超越函数）：覆盖大量旧编译器
   生成的 x87 代码（32 位程序大量用 x87），状态可以最小建模（8×80 位 + TOP + control/status），
   差分用真机探针采期望值（Unicorn 只能参考默认控制字子集）。
3. **AVX 放最后**：需要动 `Cpu.xmm` 的存储类型（`[u128;16]` → 256 位），影响面最大；
   先做 VEX 前缀解码与「VEX 化标量/128 位 SSE」的过渡版本（不引 YMM 256 位），再把 YMM 高半加上。
   注意 M3 的 ①（真 CPU 后端差分）在任何一版都不会因这些而达成——Unicorn 对 AVX/FMA 不支持。

**关于 WP3.7 与 M3 的口径（如实写，不改写）**：
- 长期计划工作包表（§5，WP3.7 行）的验收描述原文把 **「x87/SSE/AVX」列为缺失项**；0.48–0.55
  把其中的 SSE 浮点族清完之后，**x87 与 AVX（含 FMA）仍是 WP3.7 行里明文点名的缺口** ——
  所以 WP3.7 仍记「整体未达成」，这是**口径照旧**，不是措辞松动。
- **M3 的 ①–⑧ 门槛与 x87/AVX/FMA 无关**（① 真 CPU 后端差分、② API/syscall 计数、③ 真实样本集、
  ④ cargo-fuzz 24h、⑤ 覆盖率、⑥ OS 沙箱、⑦ PyO3、⑧ 三平台流水线）。因此做或不做 x87/AVX/FMA
  **都不改变 M3 的 3/8**。本版不修改 WP3.7 / M3 的任何判定。
- 推论：下一阶段先做 FMA3 还是 x87，是「覆盖广度 vs 成本」的取舍，**不是 M3 的前置条件**；
  真正卡 M3 的是 ④（真 cargo-fuzz 24h 缺失）与 ⑦（PyO3 字面缺失）以及 ①（无第二个真 CPU 后端
  对 AVX/FMA 可用）。

## 三、下一阶段（0.57.0 起）建议进入顺序

| 版本 | 内容（建议） | 规模 |
|---|---|---|
| 0.57.0 | FMA3 内核（精确单舍入）+ 标量 `VFMADD132SS/SD` `VFMSUB` `VFNMADD` `VFNMSUB`（132 顺序，先 1 个 W 宽度）+ FVECT3 骨架 | ~12 形态 |
| 0.58.0 | FMA3 其余顺序（213/231）+ `VFMADDSUB`/`VFMSUBADD` + PS/PD 128 位（XMM）形态 | ~24 形态 |
| 0.59.0 | x87 最小子集：`FLD/FSTP`（m32/m64/m80）、`FADD/FSUB/FMUL/FDIV` 的 m32/m64 与 ST(i) 形式、`FLDCW/FNSTCW`、`FXCH`、`FINIT` | ~20 形态 |
| 0.60.0 | x87 比较/条件码 + `FCOMI/FUCOMI` + `FILD/FISTP`（整数↔x87） | ~12 形态 |
| 之后 | AVX 过渡段：VEX 前缀解码 + VEX 化的 SSE 标量/128 位（不改 `Cpu.xmm` 类型）+ YMM 高半的独立 `[u128;16]` + 128 位 VEX 清零语义 | 视拍板 |

**本版不改任何代码行为、不新增指令、不动 golden/case 数。** 下一版从哪里起步由你拍板。

## 0.59.0 进度注记（2026-12-23）

- FMA3 已收口：0.57.0（48 形态 + FVECT3，ADR 0057）+ 0.58.0（12 addsub 形态 + REG-015/016 + FVECT4，ADR 0058）。
- **x87 四则子集已落地**（0.59.0，ADR 0059）：FLD/FSTP（m32/m64/m80）、FADD/FSUB/FSUBR/FMUL/FDIV/FDIVR
  （D8/DC/DE 的 ST(i) 与 D8/DC 的 m32/m64）、FLDCW/FNSTCW/FNSTSW、FINIT/FNINIT、FXCH、FLD/FSTP ST(i)；
  8×80 位槽 + TOP + 控制字 + 状态字 + tag；FVECT5 5331 行（Python 独立复算 + 真机探针 5331/5331 一致）。
  **x87 无 Unicorn 真后端**（控制字 PC/RC 不生效、PFBT v1 无 x87 状态字段），与 FMA3 同口径。
- 下一步按本 ADR 的顺序：x87 比较/条件码 + FILD/FISTP（建议 0.60.0）→ AVX 最后（需先改 `Cpu.xmm` 类型）。

## 0.60.0 进度注记（2026-12-24）

- **x87 比较/条件码 + 整数转换已落地**（0.60.0，ADR 0060）：`FCOM/FCOMP`（D8/DC /2,/3 与 D8/DC ST(i)）、
  `FUCOM/FUCOMP`（DD E0+i/E8+i）、`FCOMPP`（DE D9）/`FUCOMPP`（DA E9）、`FTST`（D9 E4）、`FXAM`（D9 E5，空栈合法 0101）、
  `FCOMI/FUCOMI/FCOMIP/FUCOMIP`（DB/DF F0+i/E8+i）、`FCMOVB/E/BE/U` 与 `FCMOVNB/NE/NBE/NU`（空 ST(i) 无论条件真伪 Fault + IE|SF）；
  `FILD` m16/m32/m64、`FIST` m16/m32、`FISTP` m16/m32/m64、`FISTTP` m16/m32/m64；
  FVECT6 6483 行（Python 独立复算 + 真机探针 6483/6483 一致）。
  **x87 仍无 Unicorn 真后端**（控制字 PC/RC 不生效、PFBT v1 无 x87 状态字段），与 FMA3 同口径。
- 下一步按本 ADR 的顺序：**AVX 最后**（需先改 `Cpu.xmm` 类型；Unicorn 不支持 AVX → 期望值源用真机探针 + 权威表）。

## 0.61.0 进度注记（2026-12-24）

- **AVX 过渡段首拍落地**（0.61.0，ADR 0061）：VEX 前缀补齐 `C5` 2 字节 + `C4` 3 字节（R/X/B/vvvv 反转位、W、L、pp、map 1/2/3；`L=1` 显式 Fault）；
  `Cpu` 新增 `ymm_hi: [u128; 16]` 与 `vex_vvvv`；`BackendState`/PFBT 可选 `ymm=`/`vvvv=`；约 57 个 VEX.128 形态：
  `VMOVAPS/UPS/DQA/DQU/D/DQ/SS/SD/Q`、`VADD/VSUB/VMUL/VDIV/VSQRT` × PS/PD/SS/SD、`VAND/VANDN/VOR/VXOR` × PS/PD、
  `VMIN/VMAX` × PS/PD/SS/SD、`VCMP` × PS/PD/SS/SD、`VUCOMI/VCOMI`、`VCVT*`（5A/5B/E6/2A/2C/2D）、`VPSHUF*`/`VSHUFPS/PD`、
  `VPEXTRW/VPINSRW/VMOVMSK*`、`VZEROUPPER` 与全部 66 前缀整数 XMM 指令（复用 legacy `_with_lhs` 骨架，第一源=vvvv）。
- `PANOPT-FVECT7` 510 行 digest `0x16352a86567c884c`（Python 独立复算 + 传统 SSE 真机探针 510/510；
  沙箱 CPU 有 `avx` 无 `osxsave` → AVX 指令 SIGILL，故探针改用同语义旧式 SSE 形态）。
- **Unicorn 2.1.4 的 VEX.128 译码有大量缺陷**（VADDSS 高半丢 vvvv、VMULPS/VDIVPS 误 0、VANDPS/VCMPPS/VPSHUFB/VSHUFPS 错、
  VZEROUPPER 对 XMM 无效）→ 桥白名单 5→8（`skipped 8 unicorn-unsupported`）；真后端差分仍 110/110 语义档相等、严格档 3990 全 KnownNoise。
- 差分 case 115→**118** + d42 四条；`opcode_coverage` 仍 210；全量 728→**734**；12 条 golden 零漂移；发布点 0.61.0。
- 下一步（仍未做）：VEX.256/YMM 高半的读写语义、AVX2、`VPERMILPS/PD`/`VTESTPS/PD`/`VBROADCAST*`/`VEXTRACTF128` 等；
  **WP3.7 整体仍未达成**，M3 仍 3/8，AC-11 ⚠️。
