# ADR 0050：SSE 浮点位逻辑与极值（AND/ANDN/OR/XOR、MIN/MAX）+ FVECT2 期望值表

- 状态：Accepted
- 日期：2026-12-19
- 版本：0.50.0
- 相关：ADR 0047（浮点期望值表）、ADR 0048（SSE 标量浮点）、ADR 0049（SSE 打包浮点）、ADR 0040（浮点边界）、ADR 0013（PFBT v1）

## 背景

0.48.0 / 0.49.0 已实现 SSE 浮点算术（ADD/SUB/MUL/DIV/SQRT 的 PS/PD/SS/SD，共 22 个
opcode 形态）。WP3.7 的 SSE 浮点族剩余部分中，**位逻辑**与 **MIN/MAX** 是下一批
ROI 最高、又最容易写错的指令：它们都不服从算术路径的 NaN 传播规则。

## 决策

### 1. 实现范围（16 个 opcode 形态）

| 组 | 指令 | opcode | 合法前缀 | 形态数 |
|---|---|---|---|---|
| 位逻辑 | `ANDPS/ANDPD`、`ANDNPS/ANDNPD`、`ORPS/ORPD`、`XORPS/XORPD` | 0F 54 / 55 / 56 / 57 | 无前缀（PS）/ 66（PD） | 8 |
| 极值 | `MINPS/PD/SS/SD`、`MAXPS/PD/SS/SD` | 0F 5D / 5F | 无前缀 PS / 66 PD / F3 SS / F2 SD | 8 |

- 位逻辑：整 128 位**按位**运算，不区分数值/NaN；`ANDN = ~dest & src`（源是 `rm`）。
- 极值：四路 mandatory-prefix 分派（与 0F 58 相同的 `rep`/`opsize16` 机制），
  标量只写低 32/64 位、高 96/64 位保留；打包写满 4×f32 / 2×f64，lane 互相独立。
  `reg,reg` 与 `reg,m128`（标量 `m32`/`m64`）均支持。

### 2. 真机探针结论（2026-12-19，Linux x86-64 内联汇编）

| 探针项 | 实测结果 |
|---|---|
| `F2/F3 0F 54–57`（含 `66+F3`） | **#UD**（SIGILL）→ 解释器必须显式 Fault |
| 逻辑运算与 SNaN | 纯按位；SNaN 位模式原样保留（不 quiet） |
| `MIN/MAX` 任一源 NaN | 返回**源2（rm）原样位模式**（SNaN 也不 quiet），不沿用 `fp_lane` 的源1优先/quiet |
| `MIN/MAX` 两源均为 ±0 | 返回源2：`min(-0,+0)=+0`、`max(+0,-0)=-0`、同号保持 |
| `MIN/MAX` 等值 | 返回源2 |
| 标量 `MINSS/MAXSS/MINSD/MAXSD` | 只写低 32/64 位，高 96/64 位保留 |
| `66+F3 0F 5D` | F3 胜出（按 MINSS 执行，与 0F 58 既有分派一致） |

### 3. 实现

- `exec_xmm_fp_logic`：读 `rm`（XMM 或 m128）→ 按位运算 → 写 `dest`；
  `rep != 0`（F2/F3 前缀）在分派处直接 Fault。
- `fp_minmax_lane(bits, a, b, is_max)`：显式先判 NaN / 同零 → 返回 **b 原样位模式**，
  否则 `f32/f64` 比较取小/大（等值返回 b）。
- `exec_xmm_minmax(spec: (bits, is_max, scalar))`：标量走
  `read_scalar_fp` + `write_scalar_fp_low`；打包逐 lane 循环拼接回 128 位。
- 不依赖宿主 NaN payload 行为：NaN 分支只做整数位模式判断与位操作。
- 不读 Unicorn/QEMU 源码（GPL-2.0 边界不变）。

### 4. 期望值表（PANOPT-FVECT2）

- 新增 `differential/float_vectors_ext.py`（纯 stdlib）与
  `differential/float_vectors_ext.json`（**PANOPT-FVECT2**，1024 条，digest `0x419637d32497ae69`）：
  `f32_min/f32_max/f64_min/f64_max` × 16 个边界位模式两两组合
  （±0、±1、2/3/0.5、±inf、QNaN×2、SNaN×2、最小次正规、最大有限）。
- 双源校验：Python 按 Intel SDM 规则独立计算 + `--host-probe` 用真机 SSE 内联汇编
  逐条比对（**1024/1024 匹配**，临时编译不进仓库）。
- **FVECT1 不动**：`float_vectors.json`（2016 条，digest `0xcb37d378f7ac57d7`）与
  既有 Gate 5e 校验继续生效；新增 Gate 5e 对 FVECT2 的校验与 Rust 消费测试。
- 新增 `crates/panopt-cpu/tests/float_vectors_ext.rs`：契约（schema/digest/位宽/边界）
  + 1024 条逐条驱动**打包**与**标量**两条路径（2048 次执行全匹配）。

### 5. 覆盖与门禁

- `opcode_coverage` **108 → 116**（+8：逻辑按位与 NaN 不 quiet、ANDN 方向、
  F2/F3 前缀负例、MINPS/MAXPS 规则、MINPD/MAXPD 规则、MINSS/MAXSS 标量高位保留、
  MINSD/MAXSD 标量高位保留、内存源 m128/m32 读取）。
- 差分 case **98 → 100**：`sse_fp_logic_minmax`（minps/maxps/andps/andnps 结果物化到
  RAX/RCX/RSI/RBX/RDI/RBP/RDX）与 `sse_fp_minmax_scalar`（minss/maxss/minsd/maxsd，
  高位保留与 NaN 源2 原样）。
- 篡改断言：d32（翻转 `sse_fp_logic_minmax` 的 RBX = maxps lane0 结果 2.0f 最低位）
  + CI Gate 3h 第 20 条（严格档 `accepted:false`、退出码 1、指认该 case）。
- 真后端差分（Unicorn 2.1.4 离线桥）：语义档 **100/100** `diffs:0 equal:true`；
  严格档 **3162** 处全 KnownNoise（2958 → 3162，+204），`needs_review:0, accepted:true`。
- golden：12 条零漂移，摘要 `0x34c07b816b4d3943` 不变；发布清单 `ok:true`。

## 后果与边界

- 全量测试 **567 → 578**（opcode_coverage +8、`float_vectors_ext` +2、d32 +1）。
- 发布点三处一致 **0.50.0**；C ABI 仍 `0x000100`；事件 schema / 规则版本零改动。
- 仍不做：x87、AVX、FMA、SSE 浮点比较/转换/打包 MOV/解包、MXCSR 建模；
  `LDMXCSR/STMXCSR`、无对齐检查等边界不变。WP3.7 整体仍未达成（点名 x87/AVX/FMA）；
  M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate。
