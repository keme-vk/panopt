# ADR 0051：SSE 浮点比较（CMPPS/PD/SS/SD、UCOMISS/D、COMISS/D）+ FVECT2 谓词扩展

- 状态：Accepted
- 日期：2026-12-20
- 版本：0.51.0
- 相关：ADR 0047（浮点期望值表）、ADR 0048（SSE 标量浮点）、ADR 0049（SSE 打包浮点）、ADR 0050（MIN/MAX + FVECT2）、ADR 0013（PFBT v1）

## 背景

0.48–0.50 已实现 SSE 浮点算术、位逻辑与极值（共 38 个 opcode 形态）。
SSE/SSE2 浮点族剩余的常见指令中，**浮点比较**（写 XMM 掩码的 CMP* 与写 EFLAGS 的
UCOMI/COMI）最常出现在编译器生成的循环与条件分支里。它们与算术不同：CMP 是
"全 1/全 0"掩码 lane，UCOMI/COMI 只写 ZF/PF/CF。

## 决策

### 1. 实现范围（8 个 opcode 形态）

| 组 | 指令 | opcode | 合法前缀 | 形态数 |
|---|---|---|---|---|
| CMP | `CMPPS/PD/SS/SD`（imm8 低 3 位 8 谓词） | 0F C2 | 无前缀 PS / 66 PD / F3 SS / F2 SD | 4 |
| UCOMI | `UCOMISS`(0F 2E) / `UCOMISD`(66 0F 2E) | 0F 2E | 无前缀 SS / 66 SD | 2 |
| COMI | `COMISS`(0F 2F) / `COMISD`(66 0F 2F) | 0F 2F | 无前缀 SS / 66 SD | 2 |

- 复用现有 `modrm` / `read_xmm` / `read_scalar_fp` / `write_scalar_fp_low` 骨架。
- `exec_xmm_cmp(spec: (bits, scalar))`：打包写满 4×f32 / 2×f64（每 lane 全 1 或全 0）；
  标量只写低 32/64 位、高 96/64 位保留；reg,reg 与 reg,m128/m32/m64 均支持。
- `exec_xmm_ucomi(bits)`：只写 ZF/PF/CF（并清 OF/SF/AF），不写任何 XMM/GPR，保留 DF 等已建模位。
- `fp_cmp_pred(pred & 7, ...)`：谓词 0 EQ、1 LT、2 LE、3 UNORD、4 NEQ、5 NLT、6 NLE、7 ORD；
  1/2 在任一源 NaN 时为假，4/5/6 是 0/1/2 的逻辑非。

### 2. 真机探针结论（2026-12-20，Linux x86-64 内联汇编）

| 探针项 | 实测结果 |
|---|---|
| `F3/F2 0F 2E/2F`（含 `66+F3`/`66+F2`） | **#UD**（SIGILL）→ 解释器显式 Fault |
| `0F 2E/2F` 无前缀与 66 | 合法：UCOMISS/COMISS、UCOMISD/COMISD |
| `0F C2` 四路前缀（含 `66+F3`、`66+F2`） | 均合法，按 F3/F2/66/无前缀 分派 SS/SD/PD/PS |
| CMP imm8 bit3..7 | 真机**忽略**（0xf8–0xff 不 #UD，结果只由低 3 位决定）→ 实现 `imm & 7` |
| 谓词真值表（1<2、2>1、1==1、±0、QNaN/SNaN 源1/源2） | 72 条 f32 + 72 条 f64 全与 Python IEEE-754 compareQuiet 一致 |
| CMP 写 lane | 真 → lane 全 1（0xFFFFFFFF / 0xFFFF…FFFF），假 → 全 0 |
| CMPSS/CMPSD 标量 | 低 lane 写入、高 96/64 位保留（探针 pshufd 确认上限为 0） |
| `UCOMI/COMI` flags | 无序 ZF=PF=CF=1；大于全 0；小于 CF=1；等于 ZF=1；OF=SF=AF=0 |
| `COMISS` vs `UCOMISS` | 行为相同（差别仅在 SNaN 是否触发 `#IA` 异常；本解释器无异常模型） |
| `UCOMI/COMI` 目标 | XMM/GPR 不被写（只写 EFLAGS） |

### 3. 实现

- `exec_xmm_cmp`（打包/标量共用）+ `fp_cmp_lane32`/`fp_cmp_lane64` + `fp_cmp_pred`。
- `exec_xmm_ucomi`：`bits`=32/64，按真机探针规则写 ZF/PF/CF 并清 OF/SF/AF。
- 分派：`0F C2` 四路 mandatory-prefix；`0F 2E/2F` 遇 `rep != 0`（F2/F3）显式 Fault。

### 4. 期望值表（PANOPT-FVECT2 再扩展）

- `differential/float_vectors_ext.py` + `float_vectors_ext.json`：
  **1152 → 1168 行**（1024 min/max + 144 cmp），digest `0x419637d32497ae69` → **`0xf2b5281d2fd8c689`**。
  新增 `f32_cmp_*`/`f64_cmp_*` 8 谓词 × 9 对边界值（1<2、2>1、等值、±0、QNaN/SNaN 源1/源2）。
- 双源校验：Python IEEE-754 compareQuiet 独立计算 + 宿主机 SSE 内联汇编探针逐条比对
  （**1168/1168 匹配**，临时编译不进仓库）。
- FVECT1（2016 条，digest `0xcb37d378f7ac57d7`）不动。
- `tests/float_vectors_ext.rs`：契约（schema/digest/行数/谓词边界）+ 1024 min/max 双路径 +
  **144 条 CMP 谓词**逐条驱动（打包写满 + 标量高位保留），新增 `sse_cmp_matches_fvect2_table`。

### 5. 覆盖与门禁

- `opcode_coverage` **116 → 129**（+13）：8 谓词全表、NaN 使有序谓词为假、±0 判等、打包满 lane、
  标量 SS/SD 高位保留、PD 与 imm 高位忽略、内存源 m128/m32/m64、UCOMISS 四种 flags、
  UCOMISD/COMISS/COMISD、UCOMI 清 OF/SF/AF 并保留 DF、UCOMI 不写 XMM/GPR、非法前缀 Fault。
- 差分 case **100 → 102**：`sse_cmp_imm_predicates`（8 谓词结果物化到 GPR）与
  `sse_fp_compare_flags`（UCOMI/COMI → SETcc 物化到 GPR；语义档忽略 flags，故必须经 SETcc 进 GPR）。
- 篡改断言：d33（CMP 结果位 ECX + UCOMI→SETcc 物化位 RSI 两条）+ CI Gate 3h 第 21 条
  （严格档 `accepted:false`、退出码 1、指认 `sse_cmp_imm_predicates` / `sse_fp_compare_flags`）。
- 真后端差分（Unicorn 2.1.4 离线桥）：语义档 **102/102** `diffs:0 equal:true`；
  严格档 **3162 → 3390** 处全 KnownNoise（+228），`needs_review:0, accepted:true`。
- 桥的 `UC_ERR_INSN_INVALID` 归一化为 `fault:UD`（原因：Unicorn 对非法编码统一报
  `Invalid_instruction_(UC_ERR_INSN_INVALID)`，PFBT 语义档需要它和解释器显式 Fault 对齐）。
- golden：12 条零漂移，摘要 `0x34c07b816b4d3943` 不变；发布清单 `ok:true`。

## 后果与边界

- 全量测试 **578 → 594**（opcode_coverage +13、`float_vectors_ext` +1、d33 +2）。
- 仍不做：MXCSR 建模（`LDMXCSR/STMXCSR` 仍 Fault，固定默认 RNE）；`COMI/UCOMI` 的 `#IA`
  异常；真实样本集接入；默认沙箱隔离（AC-11 仍 ⚠️）。
- WP3.7 整体仍未达成（x87 / AVX / FMA 未做）；M3 仍 3/8；零外部 crate；Unicorn 仍是离线桥。
