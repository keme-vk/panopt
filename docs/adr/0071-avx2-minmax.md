# ADR 0071：AVX2/SSE4.1 有符号/无符号整数极值族 + PANOPT-FVECT16 期望值表

- **状态**：已接受（2026-12-28，0.71.0）
- **上下文**：WP3.7 剩余项「EVEX/AVX-512」。0.62.0 已落地 VEX.256 高半读写，0.63.0 落地 FMA3 YMM，0.64.0 落地 VEX 0F38/0F3A 浮点扩展，0.65.0 落地 AVX2 整数洗牌/广播/混合，0.66.0 落地 AVX2 变量移位，0.67.0 落地 AVX2 gather，0.68.0 落地 AVX2 掩码加载/存储，0.69.0 落地 AVX2 窄到宽扩展搬移，0.70.0 落地 AVX2 整数乘加/水平减法/符号/绝对值/舍入乘法；SSE4.1 整数极值族在 AVX2 VEX.128/256 编码下的 8 个 opcode 仍未实现。Unicorn 2.1.4 不支持该族，语义必须由权威期望值表 + 真机精确编码探针锚定。

## 1. 形态族（8 个 opcode × L=0/1 = 16 个形态）

全部为 `map=2（0F38）、pp=66、VEX.W 忽略、无 imm8`；双源第一源 `a` 取自 `VEX.vvvv`，第二源 `b` 取自 `ModRM.rm`（`mod=3` 寄存器 xmm/ymm，或内存 `m{16|32}`）；`ModRM.reg` 为目的向量。

| 指令 | op | 源数 | lane 宽 | 语义（L 决定 128/256 位） |
|---|---|---|---|---|
| `VPMINSB` | 0F38 38 | 双源 | 8 | 有符号字节逐 lane 取 min |
| `VPMINSD` | 0F38 39 | 双源 | 32 | 有符号 dword 逐 lane 取 min |
| `VPMINUW` | 0F38 3A | 双源 | 16 | 无符号 word 逐 lane 取 min |
| `VPMINUD` | 0F38 3B | 双源 | 32 | 无符号 dword 逐 lane 取 min |
| `VPMAXSB` | 0F38 3C | 双源 | 8 | 有符号字节逐 lane 取 max |
| `VPMAXSD` | 0F38 3D | 双源 | 32 | 有符号 dword 逐 lane 取 max |
| `VPMAXUW` | 0F38 3E | 双源 | 16 | 无符号 word 逐 lane 取 max |
| `VPMAXUD` | 0F38 3F | 双源 | 32 | 无符号 dword 逐 lane 取 max |

VEX.128/256.66.0F38 精确编码：`C4 E2 b2 op modrm`，其中 `b2 = ((vvvv ^ 0xF) << 3) | (w << 7) | (l << 2) | 1`；本族 `vvvv=1`（第一源 xmm1/ymm1，对应 `b2=0x71` / `0x75`），`modrm=0xC2` 为寄存器源 xmm2/ymm2、`0x06` 为 `[rsi]` 内存源。`pp≠66` 在宿主真机 #UD → 解释器显式 `Fault` + `unsupported_opcodes.insert(0x0f00 | op)`。

## 2. 真机黑盒标定（AMD EPYC 9K65）

用独立 `.s` 编写的 mmap 执行器 + `PROT_NONE` 守卫页逐矩阵标定 8 opcode × L=0/1 × 寄存器/内存源 × W=0/1，以及 `pp≠66` 的 #UD。最终结果 16 形态全部 `OK`、`CALIB illegal bad = 0`。

- `VEX.W` 忽略（W=0/1 语义等价）；`L=0` 写 XMM 并清 YMM 高半；源向量与内存源不修改（内存源不要求对齐，只读 `dst_bits/8` 字节）；所有形态不写 EFLAGS。
- 有符号形态先按 lane 宽符号扩展到 `i128` 后比较，无符号形态按无符号值比较；结果按 lane 宽掩码写回，不做饱和或截断例外。
- 本族一次标定即与独立 Python 语义模型一致，无发布前误判，故不编号 `REG-NNN`。

## 3. FVECT16 期望值表（`differential/float_vectors_avx2_minmax.py|json`）

- `PANOPT-FVECT16` **384 行**（16 个 op×L 形态 × 24 行，12 寄存器源 + 12 内存源），digest `0x849c6fe2464c982b`，行格式 `op|l|kind|reg|src|mem|expect|flags`（`src`/`mem`/`expect` 为 256 位小端整数 hex，`kind=reg|mem`，`flags` 恒 `-`）；纯标准库离线工具。
- 独立 Python 逐 lane 语义模型生成，定向覆盖全 0x00、全 0xFF、符号位极值、最小负值、交替符号、递增与伪随机；`--verify` 通过，`--host-probe` 真机独立 `.s` 精确编码 runner 逐行核对 **384/384 bad 0**（同时断言源向量、64 字节内存和 EFLAGS 不变，内联 `PROT_NONE` 守卫页）。
- `encode_row` 按 `b2 = ((1 ^ 0xF) << 3) | (l << 2) | 1` 生成精确 5 字节编码，避免汇编器改选等价编码导致假失配。

## 4. 解释器、差分与门禁

- `crates/panopt-cpu/src/x86.rs`：`exec_vex_0f38` 扩展 `(1, 0x38..=0x3f)` → `exec_vex_avx2_minmax`，复用 `self.modrm` 与 `self.op_addr`（支持 disp8/disp32/RIP 相对），非法形态 fail-closed；辅助闭包 `mask`/`sext`/`get_lane`/`put_lane` 保持纯整数确定性。
- `crates/panopt-cpu/tests/float_vectors_avx2_minmax.rs` 新增 4 条（schema/digest、384 行逐行驱动、非法形态 Fault + `unsupported_opcodes` + W 忽略、边界 disp/目的源别名）；`opcode_coverage` 224→**226**（+2 条语义锚点与非法形态报表）。
- 差分 case 127→**128**（`avx2_minmax` + 复用 `AVX2_INTMUL_DATA` 2048 字节、926 字节代码、32 个输出块覆盖 8 opcode × L=0/1 × 寄存器/内存源，逐字节对齐真机同编码汇编，`vzeroall` 收尾）+ d48 两条（`differential::` 83→**85**）；`cpu-diff --verbose` `cases:128 steps:2037 diffs:0 equal:true`，`--inject` `cases:128 diffs:1494 equal:false`。
- Unicorn 2.1.4 不支持 AVX2 整数极值族 → `UNICORN_UNSUPPORTED_CASES` 17→**18**（`skipped 18 unicorn-unsupported`），可运行 case 仍 **110**，`--foreign` `cases:110 steps:884 diffs:0 equal:true`，严格档 `--classify` `total=3990 known_noise=3990 needs_review=0 accepted=true`；CI Gate 3h 同步更新（FVECT10..FVECT16、ADR 0057..0071）。
- 全量 debug / release 各 812→**820**；fmt / clippy 零告警；`release --verify ok:true golden_digest=0x34c07b816b4d3943`。

## 5. 边界与结论

- **WP3.7 整体仍未达成**：EVEX/AVX-512 未做；x87 超越函数/控制指令未做；AVX 仍是 VEX 子集；FMA3 仅 XMM 与 YMM 打包形态。
- 零外部 crate、零 `unsafe_code`、fail-closed（非法形态显式 Fault + 报表）、无 MXCSR 建模、无异常向量/IDT 建模、M3 3/8、AC-11 ⚠️ 均延续；无新增已发布缺陷，REG 仍 16 条。
