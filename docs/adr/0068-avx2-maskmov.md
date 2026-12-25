# ADR 0068：AVX2 256 位掩码加载/存储 + PANOPT-FVECT13 期望值表

- **状态**：已接受（2026-12-25，0.68.0）
- **上下文**：WP3.7 剩余项「AVX2 专属掩码加载/存储 / EVEX」。0.62.0 已落地 VEX.256 高半读写，0.63.0 落地 FMA3 YMM，0.64.0 落地 VEX 0F38/0F3A 浮点扩展，0.65.0 落地 AVX2 整数洗牌/广播/混合，0.66.0 落地 AVX2 变量移位，0.67.0 落地 AVX2 gather；AVX2 掩码加载/存储仍未实现。Unicorn 2.1.4 不支持 AVX2 掩码移动，语义必须靠权威表 + 真机精确编码探针锚定。

## 1. 形态族（12 个合法形态，pp=66，map=2 / 0F38）

| 指令 | op | W | L | 方向 | lane / mask 位 |
|---|---|---|---|---|---|
| `VPMASKMOVD` | 0F38 8C | 0 | 0/1 | load | 32 位 / bit31 |
| `VPMASKMOVD` | 0F38 8C | 1 | 0/1 | load | 64 位 / bit63 |
| `VMASKMOVPS` | 0F38 2C | 0 | 0/1 | load | 32 位 / bit31 |
| `VMASKMOVPD` | 0F38 2D | 0 | 0/1 | load | 64 位 / bit63 |
| `VMASKMOVPS` | 0F38 2E | 0 | 0/1 | store | 32 位 / bit31 |
| `VMASKMOVPD` | 0F38 2F | 0 | 0/1 | store | 64 位 / bit63 |

GNU as 精确编码反汇编核对（基址 `rsi`、ModRM=0x06/0x0E 对应 `[rsi]`，`VEX.vvvv` 与 `ModRM.reg` 独立指定掩码与目的/源向量）：

```text
c4 e2 69 8c 0e    vpmaskmovd xmm1,xmm2,[rsi]
c4 e2 6d 8c 0e    vpmaskmovd ymm1,ymm2,[rsi]
c4 e2 e9 8c 0e    vpmaskmovq xmm1,xmm2,[rsi]
c4 e2 ed 8c 0e    vpmaskmovq ymm1,ymm2,[rsi]
c4 e2 69 2c 0e    vmaskmovps xmm1,xmm2,[rsi]
c4 e2 6d 2c 0e    vmaskmovps ymm1,ymm2,[rsi]
c4 e2 69 2d 0e    vmaskmovpd xmm1,xmm2,[rsi]
c4 e2 6d 2d 0e    vmaskmovpd ymm1,ymm2,[rsi]
c4 e2 69 2e 0e    vmaskmovps [rsi],xmm1,xmm2
c4 e2 6d 2e 0e    vmaskmovps [rsi],ymm1,ymm2
c4 e2 69 2f 0e    vmaskmovpd [rsi],xmm1,xmm2
c4 e2 6d 2f 0e    vmaskmovpd [rsi],ymm1,ymm2
```

宿主 AMD EPYC 9K65 真机黑盒标定要点（mmap 执行器 + 数据紧邻 `PROT_NONE` 守卫页 + 独立 `.s` lane 级探针）：

- **可执行矩阵**：0x8C 在 W=0/1 × L=0/1 全合法；0x2C/0x2D/0x2E/0x2F 仅 W=0 合法，**W=1 在宿主真机 #UD**；pp≠66 与寄存器形式（mod=3）同样 #UD → 解释器显式 `Fault` + `unsupported_opcodes` 留痕；
- **掩码语义**：32 位 lane 用 bit31、64 位 lane 用 bit63；`VEX.vvvv` 指定掩码向量，`ModRM.reg` 指定目的（load）或源（store）向量；
- **load 禁用 lane 清零目的对应 lane**（与 gather「禁用 lane 保留 dst 原值」**相反**，真机标定抓出并纠正），且禁用 lane 不访存（守卫页验证）；
- **store 禁用 lane 保留内存原值**且不访存；源/掩码向量均不被修改；L=0 load 写 XMM 并清零 YMM 高 128 位；所有形态不写 EFLAGS。

非法形态（浮点形态 W=1、pp≠66、mod=3）全部显式 `Fault` 并写 `unsupported_opcodes`（`0x0f00|op`），fail-closed。

## 2. 实现骨架

- `exec_vex_0f38` 扩展 `(1, 0x2c|0x2d|0x2e|0x2f|0x8c)` 进入 `exec_vex_avx2_maskmov`，复用 `self.modrm` + `self.op_addr` 解码内存源（支持 disp8/disp32/RIP 相对），寄存器形式拒绝。
- 按 lane 宽度（32/64）与 L（128/256）逐 lane 判定 mask 符号位；仅启用 lane 调有界 `mem.read` / `mem.write`；load 以 0 为初值组装目的（禁用 lane 自然清零），store 不修改任何向量寄存器；不写 EFLAGS。

## 3. 期望值表与测试

- `PANOPT-FVECT13`：`differential/float_vectors_avx2_maskmov.py` 生成 `float_vectors_avx2_maskmov.json`，**288 行**（12 个合法形态 × 24 行，覆盖全启用/全禁用/交替/仅最高 lane 与噪声低 mask 位），digest `0x355b5c1a47e80e8d`；行格式 `op|kind|reg|mask|mem|expect|expect_mem|flags`（`mem`/`expect_mem` 为 64 字节内存的小端整数 hex，`kind` 为 `load`/`store`，`flags` 恒 `-`）。独立 Python 逐 lane 语义模型 + `--host-probe` 真机逐行核对 **288/288 bad 0**（同时断言掩码向量不变、内存精确一致、EFLAGS 不变，并以内联 `PROT_NONE` 守卫页确认禁用 lane 无访存）。
- 新增 `tests/float_vectors_avx2_maskmov.rs` 4 条（schema/digest、288 行全量消费、7 种非法形态 Fault + 报表、越界/disp8/mask 别名边界）；`opcode_coverage` 218→**220**（+2 条语义锚点与非法形态报表）。
- 差分 case 124→**125**（`avx2_maskmov` + `AVX2_MASKMOV_DATA` 1280 字节；24 个输出块覆盖 12 个合法形态 × 全启用/交替 mask，由真机同编码汇编逐字节核准，`vzeroall` 收尾）+ d48 两条（`differential::` 77→**79**）；`cpu-diff --verbose` `cases:125 steps:1423 diffs:0 equal:true`、`--inject` `equal:false`。
- Unicorn 2.1.4 不支持 AVX2 掩码移动 → 桥白名单 14→**15**（`skipped 15 unicorn-unsupported`），CI Gate 3h 同步；真后端差分仍 110/110 语义档相等、严格档 3990 处全 `KnownNoise`。

## 4. 版本与发布

- `Cargo.toml`/`Cargo.lock`/`release/PANOPT-REL1.json` 0.67.0→**0.68.0**；12 条 golden 零漂移；全量 debug / release 各 **796** 测试通过。
- AC-76；本版实现期无新增已发布缺陷（不编号 `REG-NNN`）。

- **后果与验证**：AVX2 掩码加载/存储可用且由真机表锚定；EVEX/AVX-512 仍未做，WP3.7 整体未达成；M3 3/8、AC-11 ⚠️、Unicorn 离线桥、零外部 crate、无 MXCSR 建模等边界不变。
