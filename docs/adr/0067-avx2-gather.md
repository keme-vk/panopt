# ADR 0067：AVX2 256 位 gather + PANOPT-FVECT12 期望值表

- **状态**：已接受（2026-12-25，0.67.0）
- **上下文**：WP3.7 剩余项「AVX2 专属 256 位 gather / EVEX」。0.62.0 已落地 VEX.256 高半读写，0.63.0 落地 FMA3 YMM，0.64.0 落地 VEX 0F38/0F3A 浮点扩展，0.65.0 落地 AVX2 整数洗牌/广播/混合，0.66.0 落地 AVX2 变量移位；AVX2 gather 仍未实现。Unicorn 2.1.4 不支持 VSIB gather，语义必须靠权威表 + 真机精确编码探针锚定。

## 1. 形态族（8 个 VSIB 变体 × L=0/1，pp=66，map=2 / 0F38）

| 指令 | map / op | W | scale | L | 数据 lane / mask 位 |
|---|---|---|---|---|---|
| `VPGATHERDD` | 0F38 90 | 0 | 4 | 0/1 | 32 位 / bit31 |
| `VPGATHERQD` | 0F38 90 | 0 | 8 | 0/1 | 32 位 / bit31 |
| `VPGATHERDQ` | 0F38 90 | 1 | 4 | 0/1 | 64 位 / bit63 |
| `VPGATHERQQ` | 0F38 90 | 1 | 8 | 0/1 | 64 位 / bit63 |
| `VGATHERDPS` | 0F38 92 | 0 | 4 | 0/1 | 32 位 / bit31 |
| `VGATHERQPS` | 0F38 92 | 0 | 8 | 0/1 | 32 位 / bit31 |
| `VGATHERDPD` | 0F38 92 | 1 | 4 | 0/1 | 64 位 / bit63 |
| `VGATHERQPD` | 0F38 92 | 1 | 8 | 0/1 | 64 位 / bit63 |

GNU as 精确编码反汇编核对（基址 `rsi`、索引向量 `xmm2/ymm2`、mask 源 `xmm3/ymm3`、dst `xmm0/ymm0`、disp8=0、ModRM=0x04）：

```text
c4 e2 65 90 0c 96    vpgatherdd ymm1,DWORD PTR [rsi+ymm2*4],ymm3
c4 e2 61 91 0c d6    vpgatherqd xmm1,DWORD PTR [rsi+ymm2*8],xmm3
c4 e2 e1 90 0c 96    vpgatherdq xmm1,QWORD PTR [rsi+xmm2*4],xmm3
c4 e2 e1 91 0c d6    vpgatherqq xmm1,QWORD PTR [rsi+xmm2*8],xmm3
c4 e2 65 92 0c 96    vgatherdps ymm1,DWORD PTR [rsi+ymm2*4],ymm3
c4 e2 61 93 0c d6    vgatherqps xmm1,DWORD PTR [rsi+xmm2*8],xmm3
c4 e2 e1 92 0c 96    vgatherdpd xmm1,QWORD PTR [rsi+xmm2*4],ymm3
c4 e2 e1 93 0c d6    vgatherqpd xmm1,QWORD PTR [rsi+xmm2*8],ymm3
```

宿主 AMD EPYC 9K65 真机黑盒标定要点（mmap 执行器 + 独立 `.s` 逐 lane 探针）：

- **操作数角色**：`ModRM.reg` = dst/mask-dest，`VEX.vvvv` = mask 源，`VSIB.index` = 索引向量，`base` = GPR，`SIB.scale` = 4/8；
- **真机可执行 op**：`0x90` 与 `0x92` 在 W=0/1、L=0/1、scale=4/8 全矩阵 OK 且纯搬移等价（浮点 NaN 不 quiet）；`0x91` 与 `0x93` 在宿主真机 #UD → 解释器显式 `Fault` + `unsupported_opcodes` 留痕；
- **索引 lane 恒 32 位零扩展**，第 i 个数据 lane 使用第 i 个 32 位索引 lane（与数据 lane 宽度 32/64 无关），地址 = `base + disp + scale * index_lane`；`SIB.scale` 只决定地址缩放；全矩阵 8 种 (L,W,scale) 组合 0 失配；
- 仅 mask 符号位为 1 的 lane 读内存；禁用 lane 保留 dst 原值且越界索引被抑制（不触发内存故障）；启用 lane 越界则 `Fault`；
- **gather 后 `VEX.vvvv` 指定的 mask 向量被清零**（含禁用 lane 与 L=0 的高 128 位；dst 与 mask 同寄存器时 mask 清零覆盖 dst，真机探针核准）；
- L=0 写 XMM 并清零 YMM 高 128 位；所有形态不写 EFLAGS。

非法形态（`op=0x91/0x93`、pp≠66、ModRM.mod=3、rm≠4、scale∉{4,8}）全部显式 `Fault` 并写 `unsupported_opcodes`（`0x0f00|op`），fail-closed。

## 2. 实现骨架

- `exec_vex_0f38` 扩展 `(1, 0x90 | 0x92)` 进入 `exec_vex_avx2_gather`；新增专用 VSIB 解码（读取 ModRM + SIB + disp8/disp32，提取 scale/index/base，不从 `ea_operand` 复用 GPR 索引）。
- 按 32/64 位数据 lane 与 32 位索引 lane 独立定位（跨 XMM/YMM 半区按位号定位，而非把两半当成与数据 lane 同宽的索引块），逐启用 lane 调有界 `mem.read`；写回 dst 并清零 mask 向量；不写 EFLAGS。

## 3. 期望值表与测试

- `PANOPT-FVECT12`：`differential/float_vectors_avx2_gather.py` 生成 `float_vectors_avx2_gather.json`，**384 行**（16 个 op×L 变体 × 24 行，覆盖全启用/全禁用/交替 mask/仅最高 lane 启用与禁用 lane 越界索引），digest `0xe03c6c5ca49e7113`；行格式 `op|dst|idx|mask|mem|expect|expect_mask|flags`（`mem` 为 64 字节内存源的小端整数 hex，`flags` 恒 `-`）。独立 Python 逐 lane 语义模型 + `--host-probe` 真机逐行核对 **384/384 bad 0**（同时断言索引向量不变、mask 向量清零、EFLAGS 不变）。
- 新增 `tests/float_vectors_avx2_gather.rs` 4 条（schema/digest、384 行全量消费、10 种非法形态 Fault + 报表、越界索引/disp8/mask 别名边界）；`opcode_coverage` 216→**218**（+2 条语义锚点与非法形态报表）。
- 差分 case 123→**124**（`avx2_gather` + `AVX2_GATHER_DATA` 800 字节；16 个输出块覆盖 8 个形态族 × L=0/1 含交替 mask，由真机同编码汇编逐字节核准，`vzeroall` 收尾）+ d48 两条（`differential::` 75→**77**）；`cpu-diff --verbose` `cases:124 steps:1300 diffs:0 equal:true`、`--inject` `equal:false`（diffs=761）。
- Unicorn 2.1.4 不支持 VSIB gather → 桥白名单 13→**14**（`skipped 14 unicorn-unsupported`），CI Gate 3h 同步；真后端差分仍 110/110 语义档相等、严格档 3990 处全 `KnownNoise`。

## 4. 版本与发布

- `Cargo.toml`/`Cargo.lock`/`release/PANOPT-REL1.json` 0.66.0→**0.67.0**；12 条 golden 零漂移；全量 debug / release 各 **788** 测试通过。
- AC-75；本版实现期无新增已发布缺陷（不编号 `REG-NNN`）。

- **后果与验证**：AVX2 gather 可用且由真机表锚定；EVEX/AVX-512 仍未做，WP3.7 整体未达成；M3 3/8、AC-11 ⚠️、Unicorn 离线桥、零外部 crate、无 MXCSR 建模等边界不变。
