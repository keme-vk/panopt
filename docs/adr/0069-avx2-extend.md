# ADR 0069：AVX2 窄到宽符号/零扩展搬移 + PANOPT-FVECT14 期望值表

- **状态**：已接受（2026-12-25，0.69.0）
- **上下文**：WP3.7 剩余项「EVEX/AVX-512」。0.62.0 已落地 VEX.256 高半读写，0.63.0 落地 FMA3 YMM，0.64.0 落地 VEX 0F38/0F3A 浮点扩展，0.65.0 落地 AVX2 整数洗牌/广播/混合，0.66.0 落地 AVX2 变量移位，0.67.0 落地 AVX2 gather，0.68.0 落地 AVX2 掩码加载/存储；AVX2 窄到宽符号/零扩展搬移（VPMOVSX/VPMOVZX）仍未实现。Unicorn 2.1.4 不支持该族，语义必须由权威期望值表 + 真机精确编码探针锚定。

## 1. 形态族（12 个 opcode × L=0/1 = 24 个形态）

全部为 `map=2（0F38）、pp=66、VEX.W 忽略、VEX.vvvv=0、无 imm8`；`ModRM.reg`=目的向量，`ModRM.rm`=源（`mod=3` 寄存器 xmm，或内存 `m{src_bytes}`）。

| 指令 | op | in_bits | src_bytes L=0 | src_bytes L=1 | 输出 lane 宽 L=0 / L=1 |
|---|---|---|---|---|---|
| `VPMOVSXBW` | 0F38 20 | 8 | 8 | 16 | 16 / 16 |
| `VPMOVSXBD` | 0F38 21 | 8 | 4 | 8 | 32 / 32 |
| `VPMOVSXBQ` | 0F38 22 | 8 | 2 | 4 | 64 / 64 |
| `VPMOVSXWD` | 0F38 23 | 16 | 8 | 16 | 32 / 32 |
| `VPMOVSXWQ` | 0F38 24 | 16 | 4 | 8 | 64 / 64 |
| `VPMOVSXDQ` | 0F38 25 | 32 | 8 | 16 | 64 / 64 |
| `VPMOVZXBW` | 0F38 30 | 8 | 8 | 16 | 16 / 16 |
| `VPMOVZXBD` | 0F38 31 | 8 | 4 | 8 | 32 / 32 |
| `VPMOVZXBQ` | 0F38 32 | 8 | 2 | 4 | 64 / 64 |
| `VPMOVZXWD` | 0F38 33 | 16 | 8 | 16 | 32 / 32 |
| `VPMOVZXWQ` | 0F38 34 | 16 | 4 | 8 | 64 / 64 |
| `VPMOVZXDQ` | 0F38 35 | 32 | 8 | 16 | 64 / 64 |

GNU as 精确编码反汇编核对（基址 `rsi`、ModRM=0xC2 为寄存器源 xmm2、0x06 为 `[rsi]` 内存源）：

```text
c4 e2 79 20 ca    vpmovsxbw %xmm2,%xmm1     c4 e2 7d 20 ca    vpmovsxbw %xmm2,%ymm1
c4 e2 79 20 0e    vpmovsxbw (%rsi),%xmm1     c4 e2 7d 20 0e    vpmovsxbw (%rsi),%ymm1
c4 e2 79 21 0e    vpmovsxbd (%rsi),%xmm1     c4 e2 7d 21 0e    vpmovsxbd (%rsi),%ymm1
c4 e2 79 22 0e    vpmovsxbq (%rsi),%xmm1     c4 e2 7d 22 0e    vpmovsxbq (%rsi),%ymm1
c4 e2 79 23 0e    vpmovsxwd (%rsi),%xmm1     c4 e2 7d 23 0e    vpmovsxwd (%rsi),%ymm1
c4 e2 79 24 0e    vpmovsxwq (%rsi),%xmm1     c4 e2 7d 24 0e    vpmovsxwq (%rsi),%ymm1
c4 e2 79 25 0e    vpmovsxdq (%rsi),%xmm1     c4 e2 7d 25 0e    vpmovsxdq (%rsi),%ymm1
c4 e2 79 30 0e    vpmovzxbw (%rsi),%xmm1     c4 e2 7d 30 0e    vpmovzxbw (%rsi),%ymm1
c4 e2 79 31 0e    vpmovzxbd (%rsi),%xmm1     c4 e2 7d 31 0e    vpmovzxbd (%rsi),%ymm1
c4 e2 79 32 0e    vpmovzxbq (%rsi),%xmm1     c4 e2 7d 32 0e    vpmovzxbq (%rsi),%ymm1
c4 e2 79 33 0e    vpmovzxwd (%rsi),%xmm1     c4 e2 7d 33 0e    vpmovzxwd (%rsi),%ymm1
c4 e2 79 34 0e    vpmovzxwq (%rsi),%xmm1     c4 e2 7d 34 0e    vpmovzxwq (%rsi),%ymm1
c4 e2 79 35 0e    vpmovzxdq (%rsi),%xmm1     c4 e2 7d 35 0e    vpmovzxdq (%rsi),%ymm1
```

## 2. 真机黑盒标定（AMD EPYC 9K65）

用独立 `.s` 编写的 mmap 执行器 + `PROT_NONE` 守卫页（数据紧邻不可访问页）逐矩阵标定：

- **源字节数由 opcode 与 L 决定**，L=1 恰为 L=0 的两倍；寄存器源仅取 `xmm` 低 `src_bytes` 字节，高 128 位忽略；内存源不要求对齐，只读 `src_bytes` 字节。
- `VPMOVSX` 按 `in_bits` 符号位扩展，`VPMOVZX` 零扩展；结果 lane 从低到高连续编号，L=1 可跨 128 位半区边界（如 `VPMOVSXBQ` 的 4 个 64 位 lane 中 lane2/3 落入 YMM 高半）。
- **L=0 写 XMM 并清零 YMM 高 128 位**；源向量与内存源均不被修改；所有形态不写 EFLAGS。
- **VEX.W 忽略**（W=0/1 语义与编码均合法且等价，objdump 反汇编与真机执行双重确认）；`pp≠66` 或 `VEX.vvvv≠0` 在宿主真机 #UD → 解释器显式 `Fault` + `unsupported_opcodes` 留痕。
- 标定期曾误以为 SSE4.1 的内存源-only 编码 0F38 2A/2B/38/39 适用于 VEX，以及误判 `VPMOVSXBW` 128 位目的源宽度为 4 字节；均由 GNU as / objdump 与真机逐 lane 探针在落地前纠正（2A=VMOVNTDQA、2B=VPACKUSDW、38/39=VPMINSB/D；VPMOVSXBW 128 位读 8 字节），未发布故不编号 `REG-NNN`。

## 3. FVECT14 期望值表（`differential/float_vectors_avx2_extend.py|json`）

- `PANOPT-FVECT14` **576 行**（24 个 op×L 形态 × 24 行，其中每行前 12 为寄存器源、后 12 为内存源），digest `0xfa9e45823f84c05f`，行格式 `op|l|kind|reg|src|mem|expect|flags`（`reg`/`src`/`expect` 256 位 hex，`mem` 64 字节小端整数 hex，`kind=reg|mem`，`flags` 恒 `-`）；纯标准库离线工具。
- 独立 Python 逐 lane 语义模型生成；定向覆盖全 0x00、全 0xFF、仅最高 lane 符号位、交替符号位、递增含符号和伪随机；`--verify` 通过，`--host-probe` 真机逐行核对 **576/576 bad 0**（同时断言源向量、64 字节内存和 EFLAGS 不变，内联守卫页确认源读不越界）。

## 4. 解释器、差分与门禁

- `crates/panopt-cpu/src/x86.rs`：`exec_vex_0f38` 扩展 `(1, 0x20..=0x25 | 0x30..=0x35)` → `exec_vex_avx2_extend`，复用 `self.modrm` 与 `self.op_addr`（支持 disp8/disp32/RIP 相对），非法形态 fail-closed。
- `crates/panopt-cpu/tests/float_vectors_avx2_extend.rs` 新增 4 条（schema/digest、576 行逐行驱动、非法形态 Fault + `unsupported_opcodes` + W 忽略、越界/disp8/目的源别名边界）。
- `opcode_coverage` 220→**222**（+2 条语义锚点与非法形态报表）；差分 case 125→**126**（`avx2_extend` + `AVX2_EXTEND_DATA` 2048 字节，48 个输出块覆盖 24 形态 × 寄存器/内存源，逐字节对齐真机同编码汇编，`vzeroall` 收尾）+ d48 两条（`differential::` 79→**81**）；`cpu-diff --verbose` `cases:126 steps:1618 diffs:0 equal:true`，`--inject` `equal:false diffs:1077`。
- Unicorn 2.1.4 不支持 AVX2 窄到宽扩展搬移 → `UNICORN_UNSUPPORTED_CASES` 15→**16**（`skipped 16 unicorn-unsupported`），可运行 case 仍 **110**，`--foreign` `110 884 0 True`，严格档 `--classify` `3990 3990 0 True`；CI Gate 3h 同步更新。
- 全量 debug / release 各 796→**804**；fmt / clippy 零告警；`release --verify ok:true golden_digest=0x34c07b816b4d3943`。

## 5. 边界与结论

- **WP3.7 整体仍未达成**：EVEX/AVX-512 未做；x87 超越函数/控制指令未做；AVX 仍是 VEX 子集；FMA3 仅 XMM 与 YMM 打包形态。
- 零外部 crate、零 `unsafe_code`、fail-closed（非法形态显式 Fault + 报表）、无 MXCSR 建模、无异常向量/IDT 建模、M3 3/8、AC-11 ⚠️ 均延续；无新增已发布缺陷，REG 仍 16 条。
