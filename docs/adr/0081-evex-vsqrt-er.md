# ADR 0081：EVEX `VSQRT*`（`0x51`）+ `{er}/{sae}` 静态舍入模式 + PANOPT-FVECT26 期望值表

- **状态**：已接受（2026-12-29，0.81.0）
- **上下文**：0.72.0–0.80.0（ADR 0072..0080）已落地 EVEX 前缀解析、打包/标量浮点算术、内存源广播、写掩码/归零、KMOV、opmask 族、512 位 ZMM 与 32 个扩展寄存器 xmm/ymm/zmm16..31，但 `VSQRT*`（`0x51`）与 `{er}/{sae}` 静态舍入仍是合法超子集，一律显式 Fault + `unsupported_opcodes` 留痕。本版补齐 **EVEX `VSQRTPS/VSQRTPD/VSQRTSS/VSQRTSD` 与 `{er}/{sae}` 四种静态舍入模式（RNE/RD/RU/RZ）**，以精确有理数整数平方根内核实现，不引入动态 MXCSR 建模。Unicorn 2.1.4 不支持 EVEX，语义继续由权威期望值表 + 真机精确编码探针锚定。

## 1. 编码映射与语义（真机 AMD EPYC 9K65 / GAS·objdump 2.42 核准）

`62 P0 P1 P2 51 modrm [disp32]`：

- `pp/W` = `PS(0,0)` / `PD(1,1)` / `SS(2,0)` / `SD(3,1)`，`map=0F`；
- 打包单源要求 `V'=1` 且 `vvvv=1111b`（`EvexPrefix.vp == true`、`EvexPrefix::vvvv_full() == 31`），否则 #UD；
- `EVEX.b=1` 且寄存器源 → `{er}/{sae}`：`L'L` 重解释为舍入模式（`00=RNE/sae`、`01=RD`、`10=RU`、`11=RZ`），打包形态**强制 512 位 ZMM**，`aaa` 仍为写掩码；
- `b=0`：`L'L=00/01/10` 为向量长度 128/256/512，固定 RNE；`b=1` 内存源：打包广播 `{1to16}/{1to8}`（`L'L` 为长度），标量 #UD；
- 非法形态：`L'L=11` 且非 `{er}`（#UD）、`z=1 且 aaa=0`（#UD）、`P1 bit2=0`、EVEX 前叠加 REX/66/F2/F3、`pp/W` 错配、map≠0F；
- 打包逐 lane 按 `k[aaa]` 合并/归零（长度按 `eff_ll`：128/256/512，其中 `{er}` 强制 512）；标量仅低 32/64 位受 `k[aaa]` bit0 控制，XMM[127:bits] 恒取自第一源（EVEX.vvvv），ZMM[511:128] 清零；全部形态保持 EFLAGS，源向量/内存/k0..k7 不改写。
- 合法超子集（EVEX 整数/洗牌/转换 map=0F38/0F3A、其余 `{er}/{sae}` 指令、x87 超越/控制指令）仍显式 Fault + `unsupported_opcodes` 留痕，不宣称 #UD。

关键 objdump 核准编码：

```text
62 f1 7c 08 51 c2   vsqrtps zmm0,zmm2
62 f1 fd 38 51 c2   vsqrtpd zmm0{k1},zmm2{rd-sae}
62 f1 7c 29 51 cb   vsqrtps zmm1{k1}{z},zmm3{ru-sae}
62 f1 fd 7a 51 c0   vsqrtpd zmm0,zmm1{rz-sae}
```

## 2. FVECT26 期望值表（`differential/float_vectors_avx512_sqrt_er.py|json`）

- `PANOPT-FVECT26` **600 行**（24 形态 × 25 行，`digest=0x8d566bd02dc5d70e`），形态为 4 种精度/类型（`PS`/`PD`/`SS`/`SD`）× 6 种编码形态（`b=0 reg`、`b=0 mem`、`b=1 mem` 广播，以及 `b=1 reg` 的 `L'L=01/10/11` 即 RD/RU/RZ；RNE 由 `b=0` 与标量 `L'L=00,b=1` 覆盖）。
- 行格式 `op|mode|ll|b|dst|vvvv|rm|src|dst_in|vvvv_in|rm_in|mem|aaa|kmask|z|expect|flags`：每行自带完整 512 位输入状态，可独立复算；`expect` 为目的 512 位精确期望值，`flags` 恒为 `-`（EFLAGS 保持）。
- 独立 Python 精确有理数整数平方根 + 四种静态舍入模型（`--verify bad=0`）；独立真机 `.s` 精确编码探针逐行核对 zmm0..31、k0..k7、64 字节内存与 EFLAGS（`--host-probe checked 600 bad 0`）。

## 3. 解释器、契约、差分与门禁

- `crates/panopt-cpu/src/x86.rs`：新增 `bit_length_u128`、`isqrt_u128`（牛顿迭代 + 精确收敛校正）与 `fp_sqrt_rounded(bits: u8, src: u64, rc: u8) -> u64`（整数精确平方根 + RNE/RD/RU/RZ 四态舍入，含 NaN 静默化、±0、负数/负无穷 → 指示 NaN、正无穷、次正规与溢出按舍入模式边界处理）；`exec_evex` 把 `op2 == 0x51` 分派到新增 `exec_evex_sqrt`，`exec_evex_mov` 与 `exec_evex_fp_arith` 各自保留 `ll == 3` 拒绝。
- `crates/panopt-cpu/tests/float_vectors_avx512_sqrt_er.rs` 新增 4 条（schema/digest、600 行全量逐行驱动解释器、非法形态 Fault + `unsupported_opcodes` 留痕、`{er}` 四种舍入与标量高位/高半/写掩码边界）；同步移除 5 个旧测试文件与 `opcode_coverage` 中的旧「`op=0x51 未实现`」负例；`opcode_coverage` 244→**246**（+2）；全量 debug / release 各 892→**900**（48 suites）。
- 差分 case 137→**138**（`avx512_sqrt_er`：1761 字节代码、24 个输出块覆盖 `VSQRT*` 四形态 × `L'L`/`b`/reg/mem/写掩码/归零，`{er}` 四种舍入与内存广播）+ d48 两条（`differential::` 103→**105**）。
- Unicorn 2.1.4 不支持 EVEX → `UNICORN_UNSUPPORTED_CASES` 27→**28**（`skipped 28 unicorn-unsupported`），可运行 case 仍 **110**；语义档 `--foreign` 相等、严格档 `--classify` 全 KnownNoise；CI Gate 3h/5e 同步（FVECT10..FVECT26、ADR 0057..0081）。

## 4. 边界与结论

- **WP3.7 整体仍未达成**：EVEX 整数/洗牌/转换（map=0F38/0F3A）、EVEX `{er}/{sae}` 其它指令、x87 超越函数/控制指令仍未实现；AVX 仍是 VEX 子集；FMA3 仅 XMM 与 YMM 打包形态。
- 零外部 crate、零 `unsafe_code`、确定性、fail-closed、无 MXCSR 动态建模（0.81.0 仅通过 `{er}` 静态舍入显式覆盖 RNE/RD/RU/RZ）、无异常向量/IDT 建模、M3 3/8、AC-11 ⚠️ 均延续；无新增已发布缺陷，REG 仍 16 条。

## 5. 门禁实测补记（2026-12-29）

- `cargo fmt --all -- --check` 与 `cargo clippy --workspace --all-targets -- -D warnings` 零告警；debug / release 各 **900 passed / 0 failed / 0 ignored**（48 suites），`opcode_coverage` **246**、`differential::` **105**、`float_vectors_avx512_sqrt_er` **4**；26 张 FVECT 表 `--verify` 全通过；Python Gate 5d 19 条契约 + 10 示例通过。
- `panopt version` = `panopt 0.81.0 · PANOPT/百眼`；`release --verify --manifest release/PANOPT-REL1.json` → `ok:true golden_digest=0x34c07b816b4d3943 samples=12 abi_version=0x000100`。
- `cpu-diff --verbose` → `cases:138 steps:4571 diffs:0 equal:true`；`--inject` → `cases:138 steps:4571 diffs:5619 equal:false`；`--emit-foreign` → 138 `CASE ` 行。
- Unicorn 离线桥写出 `110 cases, 1059400 bytes`（`skipped 28 unicorn-unsupported`）；语义档 `--foreign` → `cases:110 steps:884 diffs:0 equal:true`；严格档 `--classify` → `total=3990 known_noise=3990 needs_review=0 accepted=true`；YAML `jobs=7`。
- 首次 CI run `52451921163`（`3d301fa`）：8/10 job success，`发布构建与 golden 回放（macos-latest）` 排队约 15m 后 cancelled、`三平台发布清单交叉核对` skipped；PAT 无 `actions:write`，定向 rerun 返回 403，故以本补记提交触发新 run 复核 macOS runner 终态。
