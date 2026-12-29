# ADR 0080：EVEX 扩展寄存器 xmm/ymm/zmm16..31 + PANOPT-FVECT25 期望值表

- **状态**：已接受（2026-12-29，0.80.0）
- **上下文**：0.72.0–0.79.0（ADR 0072..0079）已落地 EVEX 前缀解析、打包/标量浮点算术、内存源广播、写掩码/归零、KMOV、opmask 族、512 位 ZMM 打包浮点与 EVEX.256/512 标量 SS/SD，但一直把 `P0≠0xF1`（扩展寄存器）与 `V'=0` 作为真机合法超子集显式 Fault + `unsupported_opcodes` 留痕。本版补齐 **32 个 EVEX 向量寄存器 xmm/ymm/zmm16..31 的编码与语义**，使上述全部 EVEX 形态族自然扩展到 32 寄存器，是后续 EVEX 整数/洗牌/转换的前置基础。Unicorn 2.1.4 不支持 EVEX，语义继续由权威期望值表 + 真机精确编码探针锚定。

## 1. 编码映射与语义（objdump 与真机核准）

真机 AMD EPYC 9K65 / GNU as 2.42 / objdump 2.42 核准（`62 P0 P1 P2 op modrm`）：

- `ModRM.reg = R̄' R̄ reg3`（P0 bit4 = R̄'、bit7 = R̄）→ 目的寄存器 0..31；
- `ModRM.rm(mod=3) = X̄ B̄ rm3`（P0 bit6 = X̄、bit5 = B̄）→ 寄存器源 0..31；
- `EVEX.vvvv = V̄' vvvv4`（P2 bit3 = V'、P1 bits 7:3 反转）→ 第一源 0..31；
- 内存寻址仍按 GPR 0..15 解析：P0.B̄ 扩 SIB/base +8、P0.X̄ 扩 SIB index +8；内存源 `[rsi]` 形态须保持 X̄=1、B̄=1（真机核准：若 B̄=0 则 base 变 r8 导致地址访问失效）。
- `VZEROUPPER`（`C5 F8 77`）清全部 32 个 ZMM 的 ZMM[511:128]，保留全部 XMM[127:0]；**`VZEROALL`（`C5 FC 77`）清全部 ZMM[511:128] 与 xmm0..15 全 512 位，但保留 xmm16..31 的低 128 位**（AMD EPYC 9K65 实测，非直觉行为，已固定为契约）。
- 浮点运算语义与 0..15 完全一致：打包按 lane 的 k[aaa] 位合并/归零；标量仅低 32/64 位受 k[aaa] bit0 控制、XMM[127:bits] 取自第一源、ZMM[511:128] 清零；EFLAGS 保持，源向量/内存/k0..k7 不改写。
- 真机 #UD 维持：`P1 bit2=0`、`map≠0F`、`L'L=11`、`z=1 且 aaa=0`、`pp/W` 错配、标量 `b=1` 内存源、EVEX 前叠加 REX/66/F2/F3。合法超子集（EVEX 整数/洗牌/转换 map=0F38/0F3A、标量 `{ru-sae}`、EVEX `VSQRT*` `0x51`）仍显式 Fault + `unsupported_opcodes` 留痕，不宣称 #UD。

关键 objdump 核准编码：

```text
62 a1 76 40 58 c2   vaddss xmm16,xmm17,xmm18        (L'L=10，V'=0，X̄=0)
62 e1 74 50 58 06   vaddps zmm16,zmm17,DWORD BCST [rsi]
62 71 74 59 58 06   vaddps zmm8{k1},zmm1,DWORD BCST [rsi]
62 61 fe 48 6f 06   vmovdqu64 zmm24,ZMMWORD PTR [rsi]
62 61 fe 48 7f 06   vmovdqu64 ZMMWORD PTR [rsi],zmm24
```

## 2. FVECT25 期望值表（`differential/float_vectors_avx512_ext_regs.py|json`）

- `PANOPT-FVECT25` **600 行**（24 形态 × 25 行，`digest=0x5bfaf32923dac7f4`），形态为 6 opcode（`VADD`/`VSUB`/`VMUL`/`VDIV`/`VMIN`/`VMAX`）× 2 精度（32/64）× 2 类型（打包 PS/PD、标量 SS/SD），固定 `L'L=10`。
- 行格式 `op|mode|dst|vvvv|rm|kind|dst_in|vvvv_in|rm_in|mem|aaa|kmask|z|expect|flags`：每行自带完整 512 位输入状态，可独立复算；`expect` 为目的 512 位精确期望值。
- 独立 Python 精确有理数语义模型（复用 FVECT23/FVECT24 `Fraction` + IEEE-754 RNE `ref_lane`）：`--verify bad=0`；独立 32 寄存器 `.s` 精确编码真机 runner（2176 字节 state + 64 字节守卫页相邻数据区）`--host-probe checked 600 bad 0`，逐行核对 zmm0..31、k0..k7、内存与 EFLAGS。

## 3. 解释器、状态、差分与门禁

- `crates/panopt-cpu/src/x86.rs`：`Cpu.xmm`/`ymm_hi`/`zmm_hi256` 从 16 扩到 32；`EvexPrefix::vvvv_full()` 与 `Cpu::modrm_evex()` 解析 0..31 寄存器号（内存寻址复用 `rex()` + `ea_operand`）；`exec_evex` 移除 `P0≠0xF1` 与 `V'=0` 拒绝；`exec_evex_fp_arith` 与 `exec_evex_mov` 改用 `modrm_evex`/`vvvv_full`；`VZEROUPPER`/`VZEROALL` 按真机语义清 32 项高半与 `xmm[..16]`。
- `BackendState` 新增 `xmm_ext`/`ymm_ext`/`zmm_ext`（对应 16..31），严格档与语义档逐位比较；PFBT v1 新增可选 `xmm16=`/`ymm16=`/`zmm16=`（缺失视为全 0，全 0 时序列化省略，保持旧轨迹字节级兼容）。
- `crates/panopt-cpu/tests/float_vectors_avx512_ext_regs.rs` 新增 4 条（schema/digest、600 行全量消费、非法/超子集矩阵、扩展标量边界与 VZERO 高半清除）；`opcode_coverage` 242→**244**（+2）；同步移除 0.72.0/0.73.0/0.78.0/0.79.0 中旧「`P0≠0xF1`/`V'=0` 合法超子集」负例；全量 debug / release 各 884→**892**。
- 差分 case 136→**137**（`avx512_ext_regs`：1991 字节代码、24 个输出块覆盖 6 opcode × PS/PD/SS/SD × 扩展目的/第一源/第二源与写掩码/归零/广播）+ d48 两条（`differential::` 101→**103**）；`cpu-diff --verbose` `cases:137 steps:4315 diffs:0 equal:true`；`--inject` `diffs:5096 equal:false`。
- Unicorn 2.1.4 不支持 EVEX → `UNICORN_UNSUPPORTED_CASES` 26→**27**（`skipped 27 unicorn-unsupported`），可运行 case 仍 **110**；语义档 `--foreign` 相等、严格档 `--classify` 全 KnownNoise；CI Gate 3h/5e 同步（FVECT10..FVECT25、ADR 0057..0080）。

## 4. 边界与结论

- **WP3.7 整体仍未达成**：EVEX 整数/洗牌/转换（map=0F38/0F3A）、EVEX `VSQRT*`（`0x51`）、EVEX `{er}/{sae}` 舍入/异常语义与 x87 超越函数/控制指令均未实现；AVX 仍是 VEX 子集；FMA3 仅 XMM 与 YMM 打包形态。
- 零外部 crate、零 `unsafe_code`、确定性、fail-closed、无 MXCSR 建模（固定 RNE / DAZ=0 / FTZ=0）、无异常向量/IDT 建模、M3 3/8、AC-11 ⚠️ 均延续；无新增已发布缺陷，REG 仍 16 条。

## 5. 门禁实测补记（2026-12-29）

- `cargo fmt --all -- --check` 与 `cargo clippy --workspace --all-targets -- -D warnings` 零告警；debug / release 各 **892 passed / 0 failed / 0 ignored**（47 suites），`opcode_coverage` **244**、`differential::` **103**、`float_vectors_avx512_ext_regs` **4**；25 张 FVECT 表 `--verify` 全通过；Python Gate 5d 19 条契约 + 10 示例通过。
- `panopt version` = `panopt 0.80.0 · PANOPT/百眼`；`release --verify --manifest release/PANOPT-REL1.json` → `ok:true golden_digest=0x34c07b816b4d3943 samples=12 abi_version=0x000100`。
- `cpu-diff --verbose` → `cases:137 steps:4315 diffs:0 equal:true`；`--inject` → `cases:137 steps:4315 diffs:5096 equal:false`；`--emit-foreign` → 137 `CASE ` 行。
- Unicorn 离线桥写出 `110 cases, 1059400 bytes`（`skipped 27 unicorn-unsupported`）；语义档 `--foreign` → `cases:110 steps:884 diffs:0 equal:true`；严格档 `--classify` → `total=3990 known_noise=3990 needs_review=0 accepted=true`。
- 首次 CI run `52446205440`：8/10 job success，`发布构建与 golden 回放（macos-latest）` 排队约 15m 后 cancelled、`三平台发布清单交叉核对` skipped；PAT 无 `actions:write`，定向 rerun 返回 403，故以本补记提交触发新 run 复核 macOS runner 终态。
