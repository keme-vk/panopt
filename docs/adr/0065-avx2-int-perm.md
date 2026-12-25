# ADR 0065：AVX2 256 位整数洗牌/广播/混合 + PANOPT-FVECT10 期望值表

- **状态**：已接受（2026-12-25，0.65.0）
- **上下文**：WP3.7 剩余项「AVX2 专属 256 位整数」。0.62.0 已落地 VEX.256 高半读写与 0F map 的 256 位整数/移位，0.64.0 已打通 VEX map=3 与 0F38/0F3A 浮点洗牌/广播/混合/测试；AVX2 专属的整数洗牌、广播与混合仍在未实现清单。Unicorn 2.1.4 对 AVX/AVX2 不适用，语义必须靠权威表 + 真机精确编码探针锚定。
- **决策**：

## 1. 形态族（10 个 opcode，pp=66）

| 指令 | map / op | W | L | vvvv | 语义 |
|---|---|---|---|---|---|
| `VPERMD` | 0F38 36 | 0 | 1 | 任意 | data=rm（全 256 位 8 选 1）、idx=vvvv，每 dword 取 `idx&7` |
| `VPERMQ` | 0F3A 00 | 任意 | 1 | 0 | 源=rm 全 256 位 4 个 qword；低半 `imm[3:0]`、高半 `imm[7:4]`，半内 q0=sel(`imm[1:0]`)、q1=sel(`imm[3:2]`) |
| `VPERM2I128` | 0F3A 46 | 0 | 1 | 任意 | `[vvvv.lo,vvvv.hi,rm.lo,rm.hi]`，lo=`imm[3]?0:表[imm[1:0]]`，hi=`imm[7]?0:表[imm[5:4]]`，`imm[2]/[6]` 忽略 |
| `VPBLENDD` | 0F3A 02 | 0 | 0/1 | 任意 | lane i 取 rm 当 `imm8[i]=1`，否则 vvvv；高半传 `imm>>4`；L=0 清 YMM 高半 |
| `VPBROADCASTB/W/D/Q` | 0F38 78/79/58/59 | 0 | 0/1 | 0 | 取 rm 低 1/2/4/8 字节或等宽内存源广播；L=0 清 YMM 高半 |
| `VBROADCASTI128` | 0F38 5A | 0 | 1 | 0 | 仅内存 m128，低 128 复制到高 128 |

编码由 GNU as 精确汇编反汇编核对；语义由宿主 mmap 执行器 + 独立 .s 代码逐族黑盒枚举标定（含全部 imm 位映射、操作数角色、非法形态 #UD）。特别标定：`VPERMD` 与 0.64.0 的 `VPERMILPS` 寄存器形式**操作数角色相反**（前者 data=rm、idx=vvvv，后者 data=vvvv、idx=rm）；`VPERMQ` 从整个 256 位源 4 个 qword 选择而非每半独立；`VPERMQ` 的 W 位真机允许 0/1 且语义一致。

非法形态（pp≠66、W/L/vvvv 越界、`VBROADCASTI128` 寄存器源或 L=0）全部显式 `Fault` 并写 `unsupported_opcodes`（`0x0f00|op`），fail-closed。

## 2. 实现骨架

- `exec_vex_0f38` 扩展 `(1, 0x36 | 0x58 | 0x59 | 0x5a | 0x78 | 0x79)`；`exec_vex_0f3a` 扩展 `(1, 0x00 | 0x02 | 0x46)`，统一进 `exec_vex_avx2_perm`。
- `read_vex_bytes` 扩展支持 1/2/4/8/16 字节（寄存器源取 `xmm` 低 n 字节，内存源不要求对齐）。
- 新增 5 个纯函数：`avx2_vpermd`、`avx2_vpermq`、`avx2_vperm2i128`、`avx2_vpblendd_128`、`avx2_broadcast`。

## 3. 期望值表与测试

- `PANOPT-FVECT10`：`differential/float_vectors_avx2_perm.py` 生成 `float_vectors_avx2_perm.json`，**552 行**（22 个 op×L 变体 × 24 行），digest `0x0c2dd092820303f5`；行格式 `op|a|b|imm|expect|flags`（`a`=vvvv、`b`=rm 或内存源、flags 恒为 `-`）。独立 Python 逐 lane 语义模型 + `--host-probe` 真机逐行核对 **552/552 bad 0**。
- 新增 `tests/float_vectors_avx2_perm.rs` 4 条（schema/digest、552 行全量消费并断言算术标志不变、12 种非法形态 Fault + 报表、内存源跨页 Fault 与 `VPERMQ` W=0 等价）；`opcode_coverage` 212→**214**（+2 条语义锚点与非法形态报表）。
- 差分 case 121→**122**（`avx2_int_perm` + `AVX2_INT_DATA` 0x200 字节；10 个输出块覆盖全部 10 个形态族，由真机同编码汇编逐字节核准）+ d46 两条（`differential::` 71→**73**）；`cpu-diff --verbose` `cases:122 steps:1191 diffs:0 equal:true`、`--inject` `equal:false`（diffs=654）。
- Unicorn 2.1.4 执行 2 步即停（6 处差异）→ 桥白名单 11→**12**（`skipped 12 unicorn-unsupported`），CI Gate 3h 同步；真后端差分仍 110/110 语义档相等、严格档 3990 处全 `KnownNoise`。

## 4. 版本与发布

- `Cargo.toml`/`Cargo.lock`/`release/PANOPT-REL1.json` 0.64.0→**0.65.0**；12 条 golden 零漂移；全量 debug / release 各 **772** 测试通过。
- AC-73；本版实现期无新增已发布缺陷（不编号 `REG-NNN`）。

- **后果与验证**：AVX2 整数洗牌/广播/混合可用且由真机表锚定；AVX2 专属 256 位变量移位（`VPSLLV*/VPSRLV*/VPSRAV*`）、gather、EVEX/AVX-512 仍未做，WP3.7 整体未达成；M3 3/8、AC-11 ⚠️、Unicorn 离线桥、零外部 crate、无 MXCSR 建模等边界不变。
