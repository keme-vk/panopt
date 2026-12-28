# ADR 0070：AVX2 整数乘加/水平减法/符号/绝对值/舍入乘法 + PANOPT-FVECT15 期望值表

- **状态**：已接受（2026-12-28，0.70.0）
- **上下文**：WP3.7 剩余项「EVEX/AVX-512」。0.62.0 已落地 VEX.256 高半读写，0.63.0 落地 FMA3 YMM，0.64.0 落地 VEX 0F38/0F3A 浮点扩展，0.65.0 落地 AVX2 整数洗牌/广播/混合，0.66.0 落地 AVX2 变量移位，0.67.0 落地 AVX2 gather，0.68.0 落地 AVX2 掩码加载/存储，0.69.0 落地 AVX2 窄到宽扩展搬移；AVX2 整数乘加、水平减法、符号、绝对值与舍入乘法族仍未实现。Unicorn 2.1.4 不支持该族，语义必须由权威期望值表 + 真机精确编码探针锚定。

## 1. 形态族（13 个 opcode × L=0/1 = 26 个形态）

全部为 `map=2（0F38）、pp=66、VEX.W 忽略、无 imm8`；`ModRM.reg`=目的向量，`ModRM.rm`=源（`mod=3` 寄存器 xmm/ymm，或内存 `m{16|32}`）。双源族第一源 `a` 取自 `VEX.vvvv`、第二源 `b` 取自 `ModRM.rm`；单源族 `VEX.vvvv=0`、唯一源取自 `ModRM.rm`。

| 指令 | op | 源数 | lane 宽 | 语义（L 决定 128/256 位） |
|---|---|---|---|---|
| `VPMADDUBSW` | 0F38 04 | 双源 | 8→16 | `a` 无符号字节 × `b` 有符号字节，两两相加后饱和有符号 16 位 |
| `VPHSUBW` | 0F38 05 | 双源 | 16 | 每 128 位半内相邻字水平差回绕；`a` 的差放低半、`b` 的差放高半 |
| `VPHSUBD` | 0F38 06 | 双源 | 32 | 每 128 位半内相邻 dword 水平差回绕；布局同上 |
| `VPHSUBSW` | 0F38 07 | 双源 | 16 | 相邻字水平差饱和有符号 16 位；布局同上 |
| `VPSIGNB` | 0F38 08 | 双源 | 8 | `b` 符号<0 取 `-a`、>0 取 `a`、=0 取 0（最低值取负回绕） |
| `VPSIGNW` | 0F38 09 | 双源 | 16 | 同上，16 位 |
| `VPSIGND` | 0F38 0A | 双源 | 32 | 同上，32 位 |
| `VPMULHRSW` | 0F38 0B | 双源 | 16 | `((a*b + 0x4000) >> 15) & 0xffff`（有符号乘、四舍五入右移 15 位，**不饱和**） |
| `VPABSB` | 0F38 1C | 单源 | 8 | 有符号绝对值；`0x80` 回绕为 `0x80` |
| `VPABSW` | 0F38 1D | 单源 | 16 | 有符号绝对值；`0x8000` 回绕为 `0x8000` |
| `VPABSD` | 0F38 1E | 单源 | 32 | 有符号绝对值；`0x80000000` 回绕为 `0x80000000` |
| `VPMULDQ` | 0F38 28 | 双源 | 32→64 | 偶数 32 位 lane（0,2,4,6）有符号相乘 → 64 位结果 |
| `VPMULLD` | 0F38 40 | 双源 | 32 | 32 位无符号相乘取低 32 位 |

VEX.128/256.66.0F38 精确编码：`C4 E2 b2 op modrm`，其中 `b2 = ((vvvv ^ 0xF) << 3) | (w << 7) | (l << 2) | 1`；双源 `vvvv=1`（第一源 xmm1/ymm1，对应 `0x71`），单源 `vvvv=0`（对应 `0x79`）；`modrm=0xC2` 为寄存器源 xmm2/ymm2、`0x06` 为 `[rsi]` 内存源。`pp≠66` 或单源 `vvvv≠0` 在宿主真机 #UD → 解释器显式 `Fault` + `unsupported_opcodes.insert(0x0f00 | op)`。

## 2. 真机黑盒标定（AMD EPYC 9K65）

用独立 `.s` 编写的 mmap 执行器 + `PROT_NONE` 守卫页逐矩阵标定 13 opcode × L=0/1 × 寄存器/内存源 × W=0/1，以及 `pp≠66`、单源 `vvvv≠0` 的 #UD。最终结果 `OK` 覆盖全部 26 形态、`CALIB illegal bad = 0`。

- `VEX.W` 忽略（W=0/1 语义等价）；`L=0` 写 XMM 并清 YMM 高半；源向量与内存源不修改（内存源不要求对齐，只读 `dst_bits/8` 字节）；所有形态不写 EFLAGS。
- `VPHSUBSW` 输入为 **16 位有符号字**相邻水平差（与 `VPHSUBW` 同输入布局，差别仅在饱和），不是 8 位字节输入；用 GCC intrinsics `_mm256_hsub_epi16` / `_mm256_hsubs_epi16` 交叉验证。
- `VPMULHRSW` 舍入常量为 `0x4000`（非 `0x2000`），且结果**不饱和**，只取低 16 位 `((a*b + 0x4000) >> 15) & 0xffff`。
- `VPABS*` 对最低负值按无符号位模式回绕为自身（如 `VPABSB 0x80 → 0x80`），不能按有符号取负溢出处理。
- `VPMULDQ` 仅取偶数 32 位 lane 的有符号值并乘到 64 位；`VPMULLD` 32 位无符号乘取低 32 位。
- 上述误判均在落地前由真机探针与 FVECT15 抓出并修正，未发布故不编号 `REG-NNN`。

## 3. FVECT15 期望值表（`differential/float_vectors_avx2_intmul.py|json`）

- `PANOPT-FVECT15` **624 行**（26 个 op×L 形态 × 24 行，12 寄存器源 + 12 内存源），digest `0x2c27a1e0c4ce2fb7`，行格式 `op|l|kind|reg|src|mem|expect|flags`（`src`/`mem`/`expect` 为 256 位小端整数 hex，`kind=reg|mem`，`flags` 恒 `-`）；纯标准库离线工具。
- 独立 Python 逐 lane 语义模型生成，定向覆盖全 0x00、全 0xFF、符号位极值、最小负值、交替符号、递增与伪随机；`--verify` 通过，`--host-probe` 真机独立 `.s` 精确编码 runner 逐行核对 **624/624 bad 0**（同时断言源向量、64 字节内存和 EFLAGS 不变，内联 `PROT_NONE` 守卫页）。
- `encode_row` 按 `b2 = ((vvvv ^ 0xF) << 3) | (l << 2) | 1`、`vvvv = 0 if unary else 1` 生成精确 5 字节编码，避免汇编器改选等价编码导致假失配。

## 4. 解释器、差分与门禁

- `crates/panopt-cpu/src/x86.rs`：`exec_vex_0f38` 扩展 `(1, 0x04..=0x0b | 0x1c..=0x1e | 0x28 | 0x40)` → `exec_vex_avx2_intmul`，复用 `self.modrm` 与 `self.op_addr`（支持 disp8/disp32/RIP 相对），非法形态 fail-closed；辅助闭包 `mask`/`sext`/`sat_s`/`get_lane`/`put_lane` 保持纯整数确定性。
- `crates/panopt-cpu/tests/float_vectors_avx2_intmul.rs` 新增 4 条（schema/digest、624 行逐行驱动、非法形态 Fault + `unsupported_opcodes` + W 忽略、边界 disp/目的源别名）；`opcode_coverage` 222→**224**（+2 条语义锚点与非法形态报表，并修正旧测试中被 0.70.0 占用的 `0x08`/`0x06` 负例，改用 `0x2B`/`0x0f2b`）。
- 差分 case 126→**127**（`avx2_intmul` + `AVX2_INTMUL_DATA` 2048 字节、1496 字节代码、52 个输出块覆盖 13 opcode × L=0/1 × 寄存器/内存源，逐字节对齐真机同编码汇编，`vzeroall` 收尾）+ d48 两条（`differential::` 81→**83**）；`cpu-diff --verbose` `cases:127 steps:1874 diffs:0 equal:true`，`--inject` `cases:127 diffs:1332 equal:false`。
- Unicorn 2.1.4 不支持 AVX2 整数乘加族 → `UNICORN_UNSUPPORTED_CASES` 16→**17**（`skipped 17 unicorn-unsupported`），可运行 case 仍 **110**，`--foreign` `cases:110 steps:884 diffs:0 equal:true`，严格档 `--classify` `total=3990 known_noise=3990 needs_review=0 accepted=true`；CI Gate 3h 同步更新（FVECT10..FVECT15、ADR 0057..0070）。
- 全量 debug / release 各 804→**812**；fmt / clippy 零告警；`release --verify ok:true golden_digest=0x34c07b816b4d3943`。

## 5. 边界与结论

- **WP3.7 整体仍未达成**：EVEX/AVX-512 未做；x87 超越函数/控制指令未做；AVX 仍是 VEX 子集；FMA3 仅 XMM 与 YMM 打包形态。
- 零外部 crate、零 `unsafe_code`、fail-closed（非法形态显式 Fault + 报表）、无 MXCSR 建模、无异常向量/IDT 建模、M3 3/8、AC-11 ⚠️ 均延续；无新增已发布缺陷，REG 仍 16 条。
