# ADR 0066：AVX2 256 位变量移位 + PANOPT-FVECT11 期望值表

- **状态**：已接受（2026-12-25，0.66.0）
- **上下文**：WP3.7 剩余项「AVX2 专属 256 位变量移位 / gather / EVEX」。0.62.0 已落地 VEX.256 高半读写与 0F map 的 256 位整数/移位（立即数形态），0.65.0 已落地 AVX2 256 位整数洗牌/广播/混合；AVX2 变量移位（`VPSLLVD/Q`、`VPSRLVD/Q`、`VPSRAVD`）仍未实现。Unicorn 2.1.4 对 AVX2 不适用，语义必须靠权威表 + 真机精确编码探针锚定。
- **决策**：

## 1. 形态族（5 个 opcode × L=0/1，pp=66，map=2 / 0F38）

| 指令 | map / op | W | L | vvvv / rm | 语义 |
|---|---|---|---|---|---|
| `VPSLLVD` | 0F38 47 | 0 | 0/1 | data=vvvv、count=rm | 32 位 lane 逻辑左移；count ≥ 32 → 0 |
| `VPSLLVQ` | 0F38 47 | 1 | 0/1 | data=vvvv、count=rm | 64 位 lane 逻辑左移；count ≥ 64 → 0 |
| `VPSRLVD` | 0F38 45 | 0 | 0/1 | data=vvvv、count=rm | 32 位 lane 逻辑右移；count ≥ 32 → 0 |
| `VPSRLVQ` | 0F38 45 | 1 | 0/1 | data=vvvv、count=rm | 64 位 lane 逻辑右移；count ≥ 64 → 0 |
| `VPSRAVD` | 0F38 46 | 0 | 0/1 | data=vvvv、count=rm | 32 位 lane 算术右移；等效 count=`min(count, 31)`（负数符号位填满、正数归 0） |

编码由 GNU as 精确汇编反汇编核对（如 `c4 e2 75 47 c2` = `vpsllvd ymm0,ymm1,ymm2`、`c4 e2 f5 45 c2` = `vpsrlvq ymm0,ymm1,ymm2`）；语义由宿主 mmap 执行器 + 独立 `.s` 真机黑盒枚举标定（含 count 饱和/折顶、L=0 清 YMM 高半、寄存器与内存 count 源、非法形态 #UD）。随机模型核准 `random checked 400 bad 0`。

非法形态（pp≠66、`VPSRAVD` W=1）全部显式 `Fault` 并写 `unsupported_opcodes`（`0x0f00|op`），fail-closed。

## 2. 实现骨架

- `exec_vex_0f38` 扩展 `(1, 0x45..=0x47)` 进入 `exec_vex_avx2_varshift`；统一校验 pp=66 与 `VPSRAVD` W=0，按 W 决定 32/64 位 lane，按 L 调 `read_src_vex` 读 128/256 位 count（寄存器或内存源）。
- 新增纯函数 `avx2_varshift_128(data, count, op, bits)` 处理单个 128 位半；L=0 时目的 YMM 高半清零；不写 EFLAGS。

## 3. 期望值表与测试

- `PANOPT-FVECT11`：`differential/float_vectors_avx2_varshift.py` 生成 `float_vectors_avx2_varshift.json`，**480 行**（10 个 op×L 变体 × 48 行，覆盖 count 0/1/bits−1/bits/bits+1/0x7FFFFFFF/0x80000000/0xFFFFFFFF 与负数 data 定向边界），digest `0x27d966d6404e6624`；行格式 `op|a|b|imm|expect|flags`（`a`=vvvv=data、`b`=rm=count、imm/flags 恒 `-`）。独立 Python 逐 lane 语义模型 + `--host-probe` 真机逐行核对 **480/480 bad 0**（同时断言源寄存器未变与 EFLAGS 不变）。
- 新增 `tests/float_vectors_avx2_varshift.rs` 4 条（schema/digest、480 行全量消费并断言算术标志不变、7 种非法形态 Fault + 报表、内存源跨页 Fault 与 L=0 清高半）；`opcode_coverage` 214→**216**（+2 条语义锚点与非法形态报表）。
- 差分 case 122→**123**（`avx2_varshift` + `AVX2_VSHIFT_DATA` 0x260 字节；10 个输出块覆盖 5 个 opcode × L=0/1 含内存 count 源，由真机同编码汇编逐字节核准，`vzeroall` 收尾）+ d47 两条（`differential::` 73→**75**）；`cpu-diff --verbose` `cases:123 steps:1217 diffs:0 equal:true`、`--inject` `equal:false`（diffs=679）。
- Unicorn 2.1.4 执行 2 步即停 → 桥白名单 12→**13**（`skipped 13 unicorn-unsupported`），CI Gate 3h 同步；真后端差分仍 110/110 语义档相等、严格档 3990 处全 `KnownNoise`。

## 4. 版本与发布

- `Cargo.toml`/`Cargo.lock`/`release/PANOPT-REL1.json` 0.65.0→**0.66.0**；12 条 golden 零漂移；全量 debug / release 各 **780** 测试通过。
- AC-74；本版实现期无新增已发布缺陷（不编号 `REG-NNN`）。

- **后果与验证**：AVX2 变量移位可用且由真机表锚定；AVX2 gather、EVEX/AVX-512 仍未做，WP3.7 整体未达成；M3 3/8、AC-11 ⚠️、Unicorn 离线桥、零外部 crate、无 MXCSR 建模等边界不变。
