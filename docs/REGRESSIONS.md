# PANOPT · 缺陷回归编号索引（REG-NNN）

> 配套：[第五篇《长期工作计划与验收标准》](../../panopt-longterm-plan.html) §6「缺陷回归」与
> [验收 Checklist](./ACCEPTANCE.md)。本文件把 0.1.0～0.53.0 已修掉的 **14 条真实缺陷**编号入库，
> 让「修过」变成可复核、可关联 PR、可被 CI 点名的资产。0.16.0 新增 **REG-010**（8 位高字节寄存器，
> 由 Unicorn 差分 case `mov_al_bh` 抓到）；0.36.0 新增 **REG-011**（`exec_xmm_lane_op` 写回未
> mask 到 lane 宽度，由 PMULLW 真后端差分发现，0.38.0 补登锚点测试）；0.47.0 新增 **REG-012**
> （`release`/`audit` 的 JSON 子集解析器递归无深度上限，深层 `[[[…]]]` 直接栈溢出 SIGABRT）；0.49.0 新增 **REG-013**
（0.48.0 的 `SQRTSS`/`SQRTSD` 误用目的寄存器旧值，未按单源语义取源操作数）；0.53.0 新增 **REG-014**
（0.52.0 的 `cvt_f32_to_i32` / `cvt_f64_to_i32` 在 `e == -1`（`abs(x) ∈ [0.5,1.0)`）区间误判为 0）；0.58.0 新增 **REG-015**
（0.57.0 的 FMA3 NaN 传播固定扫 `dst→vvvv→rm`，与真机按语义操作数顺序不符）与 **REG-016**
（0.57.0 的 FMA3 无效运算返正 QNaN，真机为负 indefinite），共 **16 条**。0.59.0 的 x87 最小子集实现与真机探针比对期间**无新增缺陷**（FVECT5 初版 14 处不符是期望值模型口径错误、由探针修正后 5331/5331 一致，不是产品缺陷，故不编号）。0.60.0 的 x87 比较/条件码与整数转换实现期间**无新增已发布缺陷**（实现期 FVECT6 逐行驱动先暴露 1 处新内核 `fist` inexact 判定缺陷，落地前修复，未发布故不编号）。0.61.0 的 AVX VEX.128 子集实现期间**无新增已发布缺陷**（实现期 FVECT7 初版 1 处 `vcvtdq2ps` 负整数源值与 1 处 `vcmp_ss` 高半期望口径错误由真机 SSE 探针纠正，属期望值模型口径而非内核缺陷，落地前修正后 510/510 一致；Unicorn 2.1.4 的 VEX.128 译码缺陷是上游第三方缺陷，桥显式白名单跳过 3 个 AVX case，不属本项目产品缺陷、不编号）。 0.62.0 的 AVX VEX.256（YMM 高半）实现期间**无新增已发布缺陷**（实现期在 0.62.0 未发布前自发现并修正两处缺陷：`parse_vex` 的 rex 计算回归与 `exec_vex_imm_shift_256` 借 0 号寄存器未恢复 `xmm[0]`，均落地前修复，未发布故不编号；Unicorn 2.1.4 的 `reg_read(YMMn)` 返回垃圾是上游第三方缺陷，桥显式白名单跳过 `avx_vex256_fp`，不属本项目产品缺陷、不编号）。 0.63.0 的 FMA3 YMM（VEX.256 打包）与 FVECT8 实现期间**无新增已发布缺陷**（FVECT8 2016 行与独立 .s 精确编码真机汇编 2016/2016 全等；首版 intrinsics 探针的 8 处不符是编译器改选等价 VEX 编码/NaN 优先级导致，属探针口径问题，非解释器缺陷；Unicorn 2.1.4 不支持 VEX FMA3 是上游限制，桥白名单跳过 `fma3_ymm_packed`，不属本项目产品缺陷、不编号）。
 0.64.0 的 AVX VEX 0F38/0F3A 浮点扩展与 FVECT9 实现期间**无新增已发布缺陷**（FVECT9 448 行与独立 .s 精确编码真机探针 448/448 全等；实现期 Rust 高半 imm8 传参（VPERMILPD 高半 `imm>>2`、VBLENDPS/PD 高半 `imm>>(128/bits)`）由 448 行表在落地前逐行抓出并修正，未发布故不编号；Unicorn 2.1.4 执行 2 步即停是上游第三方能力限制，桥白名单跳过 `avx_vex_perm_ext`，不属本项目产品缺陷、不编号）。
 0.65.0 的 AVX2 256 位整数洗牌/广播/混合与 FVECT10 实现期间**无新增已发布缺陷**（FVECT10 552 行与独立 .s 精确编码真机探针 552/552 全等；实现期 VPERMQ 半内 imm 映射与 VPBLENDD 高半传参由 552 行表在落地前抓出并修正，未发布故不编号；Unicorn 2.1.4 执行 2 步即停是上游第三方能力限制，桥白名单跳过 `avx2_int_perm`，不属本项目产品缺陷、不编号）。
 0.66.0 的 AVX2 256 位变量移位与 FVECT11 实现期间**无新增已发布缺陷**（FVECT11 480 行与独立 .s 精确编码真机探针 480/480 全等；实现期 `VPSRAVD` count 饱和折顶与差分 case 结尾 `ret`/`vzeroupper` 口径问题在落地前由随机模型与真机探针抓出并修正，未发布故不编号；Unicorn 2.1.4 执行 2 步即停是上游第三方能力限制，桥白名单跳过 `avx2_varshift`，不属本项目产品缺陷、不编号）。
 0.67.0 的 AVX2 256 位 gather 与 FVECT12 实现期间**无新增已发布缺陷**（FVECT12 384 行与独立 .s 精确编码真机探针 384/384 全等；实现期 W=1 索引 lane 跨 32 位连续编号与 mask 向量清零口径由 384 行表在落地前抓出并修正，未发布故不编号；Unicorn 2.1.4 不支持 VSIB gather 是上游第三方能力限制，桥白名单跳过 `avx2_gather`，不属本项目产品缺陷、不编号）。
 0.68.0 的 AVX2 256 位掩码加载/存储与 FVECT13 实现期间**无新增已发布缺陷**（FVECT13 288 行与独立 .s 精确编码真机探针 288/288 全等；实现期 load 禁用 lane 清零目的而非保留 dst 的语义口径由真机守卫页探针在落地前抓出并修正，未发布故不编号；Unicorn 2.1.4 不支持 AVX2 掩码移动是上游第三方能力限制，桥白名单跳过 `avx2_maskmov`，不属本项目产品缺陷、不编号）。
 0.69.0 的 AVX2 窄到宽符号/零扩展搬移与 FVECT14 实现期间**无新增已发布缺陷**（FVECT14 576 行与独立 .s 精确编码真机探针 576/576 全等；实现期 0x2A/0x2B/0x38/0x39 误探、VPMOVSXBW L=0 源宽、W=1 合法性及多处理处断言口径均在落地前由真机探针/FVECT14 抓出并修正，未发布故不编号；Unicorn 2.1.4 不支持 AVX2 扩展搬移是上游第三方能力限制，桥白名单跳过 `avx2_extend`，不属本项目产品缺陷、不编号）。
 0.70.0 的 AVX2 整数乘加/水平减法/符号/绝对值/舍入乘法与 FVECT15 实现期间**无新增已发布缺陷**（FVECT15 624 行与独立 .s 精确编码真机探针 624/624 全等；实现期 `VPHSUBSW` 输入宽度、`VPMULHRSW` 舍入常量与饱和假设、`VPABS*` 最小负值回绕、`VPMULDQ` 位运算优先级、clippy 范围模式、`opcode_coverage` 旧负例与差分 case 断言口径均在落地前由真机探针/FVECT15/全量门禁抓出并修正，未发布故不编号；Unicorn 2.1.4 不支持 AVX2 整数乘加族是上游第三方能力限制，桥白名单跳过 `avx2_intmul`，不属本项目产品缺陷、不编号）。
 0.71.0 的 AVX2/SSE4.1 有符号/无符号整数极值族与 FVECT16 实现期间**无新增已发布缺陷**（FVECT16 384 行与独立 .s 精确编码真机探针 384/384 全等；实现期 `exec_vex_avx2_minmax` 有符号比较表达式括号优先级与 FVECT16 锚点行选取均在落地前由 `cargo test` 抓出并修正，未发布故不编号；Unicorn 2.1.4 不支持 AVX2 整数极值族是上游第三方能力限制，桥白名单跳过 `avx2_minmax`，不属本项目产品缺陷、不编号）。
 0.72.0 的 EVEX 前缀解析与 AVX-512 打包浮点算术最小子集及 FVECT17 实现期间**无新增已发布缺陷**（FVECT17 576 行与独立 .s 精确编码真机探针 576/576 全等、192 项语义矩阵 bad=0；实现期 `EvexPrefix` 缺 `p0` 字段、EVEX `map` 掩码 0x1f/0x0f 误用、FVECT17 `Fraction` 参考模型参数解包与负号位/quiet bit 错误、disp8 与 opcode_coverage 测试向量 lane 污染及 clippy 范围循环告警均在落地前由 `cargo test`/`cargo clippy`/`--host-probe` 抓出并修正，未发布故不编号；Unicorn 2.1.4 不支持 EVEX 前缀是上游第三方能力限制，桥白名单跳过 `avx512_fp_arith`，不属本项目产品缺陷、不编号）。
 0.73.0 的 EVEX 标量与内存源广播及 FVECT18 实现期间**无新增已发布缺陷**（FVECT18 864 行与独立 .s 精确编码真机探针 864/864 全等、340 项真机标定 bad=0、2026-12-28 交付前全量 836 测试与 48 个差分输出块逐字节核对通过；实现期 `1u128 << 128` 编译溢出、FVECT18 契约测试 L=1 高半断言误用、变体名 opcode 子串索引与 0.72.0 旧负例「广播/标量未实现」过时均在落地前由 `cargo build`/`cargo test`/`--host-probe` 抓出并修正，未发布故不编号；Unicorn 2.1.4 不支持 EVEX 前缀是上游第三方能力限制，桥白名单跳过 `avx512_fp_scalar_bcast`，不属本项目产品缺陷、不编号）。
 0.74.0 的 EVEX 写掩码/归零与 KMOVW/KMOVD/KMOVQ 及 FVECT19 实现期间**无新增已发布缺陷**（FVECT19 2016 行与独立 .s 精确编码真机探针 2016/2016 全等、6144+2400+384+672 项真机标定 bad=0、2026-12-28 交付前全量 844 测试与 24 个差分输出块逐字节核对通过；实现期 `kmovq` 掩码 `1u64<<64` 编译溢出、KMOV `1u64<<64` 与测试 L=0 高半/k 位/ModRM 断言口径、旧 0.72.0/0.73.0 负例「写掩码未实现」过时断言与差分 case 结束 `hlt` 探针崩溃均在落地前由 `cargo build`/`cargo test`/`--host-probe`/真机探针抓出并修正，未发布故不编号；0.73.0 标量 `b=1` 寄存器源 #UD 文案细化属合法超子集分类修正、fail-closed 行为不变、无执行语义错算；Unicorn 2.1.4 不支持 EVEX/KMOV 是上游第三方能力限制，桥白名单跳过 `avx512_fp_mask_kmov`，不属本项目产品缺陷、不编号）。
 0.75.0 的 AVX-512 opmask 逻辑/测试指令族及 FVECT20 实现期间**无新增已发布缺陷**（FVECT20 672 行与独立 .s 精确编码真机探针 672/672 全等、1881 项编码/宽度/非法形态标定 bad=0、2026-12-28 交付前全量 852 测试与 21 个差分输出块逐字节核对通过；实现期 `k0` 恒零误判（真机与 Intel SDM 2.5.1.1 核准 `k0` 为普通可读写 opmask 寄存器）、KTEST/KORTEST 仅清 ZF/CF 遗漏其余 ALU 状态位、C harness 宿主 libc 遗留 PF 噪声、`k0` 未初始化导致真机差分块失配、步进上限与 clippy 告警均在落地前由真机探针/`cargo test`/`cargo clippy` 抓出并修正，未发布故不编号；Unicorn 2.1.4 不支持 VEX K 逻辑是上游第三方能力限制，桥白名单跳过 `avx512_opmask_logic`，不属本项目产品缺陷、不编号）。
 0.76.0 的 AVX-512 opmask 加/交错/移位指令族及 FVECT21 实现期间**无新增已发布缺陷**（FVECT21 576 行与独立 .s 精确编码真机探针 576/576 全等、2026-12-28 交付前全量 860 测试与 12 个差分输出块逐字节核对通过；实现期 `KSHIFT W` 形态误用 `W=0` 的 8 位超子集别名（真机核准规范 16 位须 `W=1`）、KUNPCK BW/WD 前缀矩阵误用、`vex_ka` 编码函数漏写 opcode 字节、测试 helper 参数顺序混乱、KSHIFT/KADD 的 `ModRM.rm` 源选择与锚点默认 flags 口径、C harness 宿主 libc EFLAGS 遗留 PF 噪声及 clippy 告警均在落地前由真机探针/`cargo test`/`cargo clippy` 抓出并修正，未发布故不编号；Unicorn 2.1.4 不支持 VEX K 算术是上游第三方能力限制，桥白名单跳过 `avx512_opmask_arith`，不属本项目产品缺陷、不编号）。
 0.77.0 的 AVX-512BW 字节 opmask 形态族及 FVECT22 实现期间**无新增已发布缺陷**（FVECT22 600 行与独立 .s 精确编码真机探针 600/600 全等、2026-12-28 交付前全量 868 测试与 15 个差分输出块逐字节核对通过；实现期 0.76.0 旧非法形态断言在新字节形态下变为合法规范编码、GPR 编码顺序与 FVECT22 逻辑索引不一致、KTESTB/KORTESTB 探针矩阵 k2/k3 覆盖错误、KMOVB 内存 ModRM 编码错误、`bytes` 切片赋值、clippy `manual_range_patterns`/未使用变量、opcode_coverage 内存写期望值口径与 Rust 测试移位类型优先级均在落地前由真机探针/`cargo test`/`cargo clippy` 抓出并修正，未发布故不编号；Unicorn 2.1.4 不支持 VEX K 字节形态是上游第三方能力限制，桥白名单跳过 `avx512_opmask_byte`，不属本项目产品缺陷、不编号）。
 0.80.0 的 EVEX 扩展寄存器 xmm/ymm/zmm16..31（P0 各扩展位 / V'=0）及 FVECT25 实现期间**无新增已发布缺陷**（FVECT25 600 行与独立 32 寄存器 .s 精确编码真机探针 600/600 全等、24 个差分输出块逐字节核对通过、全量 892 测试与 `cpu-diff --verbose` `cases:137 steps:4315 diffs:0` 通过；实现期在落地前由真机探针/FVECT 逐行比对/objdump/`cargo test`/`cargo clippy` 抓出并修正：`EvexPrefix::vvvv_full` bool 位异或、`BackendState` 与 `Cpu` 32 项数组容量同步、内存源行 P0 X̄/B̄ 与 ModRM.reg3 编码、VZEROALL 保留 xmm16..31 低 128 位的真机语义、case 137 生成器 P0 基础值误写 0xFE、广播位 P2 bit4 与 opcode 锚点断言口径、CI Gate 5e `py_compile` 续行符，均未发布故不编号；Unicorn 2.1.4 不支持 EVEX/AVX-512 是上游第三方能力限制，桥白名单跳过 `avx512_ext_regs`，不属本项目产品缺陷、不编号）。
0.79.0 的 EVEX.256/512 标量 SS/SD（L'L=01/10）及 FVECT24 实现期间**无新增已发布缺陷**（FVECT24 600 行与独立 .s 精确编码真机探针 600/600 全等、24 个差分输出块逐字节核对通过、全量 884 测试与 `cpu-diff --verbose` `cases:136 steps:4059 diffs:0` 通过；实现期在落地前由真机探针/FVECT 逐行比对/`cargo test`/`cargo clippy` 抓出并修正：Rust 契约测试形态名 `l1` 解析与 b=1 寄存器源超子集断言口径、0.72.0/0.73.0/0.78.0 旧「标量 L'L=01/10 合法超子集」负例在新标量实现下失效、FVECT23 契约测试中两条旧标量负例，均未发布故不编号；Unicorn 2.1.4 不支持 EVEX/AVX-512 是上游第三方能力限制，桥白名单跳过 `avx512_scalar_512`，不属本项目产品缺陷、不编号）。
0.81.0 的 EVEX `VSQRT*`（`0x51`）+ `{er}/{sae}` 静态舍入及 FVECT26 实现期间**无新增已发布缺陷**（FVECT26 600 行与真机精确编码探针 600/600 全等、24 个差分输出块逐字节核对通过、全量 900 测试与 `cpu-diff --verbose` `cases:138 steps:4571 diffs:0` 通过；实现期在落地前由真机编码/语义标定、FVECT 逐行比对/objdump/`cargo test`/`cargo clippy` 抓出并修正：初版打包单源 `vvvv` 与 `{er}` 下 `L'L` 舍入模式重解释的编码误判、FVECT26 生成器精确平方根指数/向量长度单位/标量 V' 位/内存源 ModRM.reg/z=1 且 aaa=0 #UD、Rust `bit_length_u128` 与 u64/u128 位宽及字节序、case 138 disp8 溢出改 disp32、d48 测试 `data_addr + off` 类型、clippy `manual_div_ceil`/`needless_range_loop`、5 个旧测试文件与 `opcode_coverage` 中旧「`op=0x51 未实现`」过时负例，均未发布故不编号；Unicorn 2.1.4 不支持 EVEX/AVX-512 是上游第三方能力限制，桥白名单跳过 `avx512_sqrt_er`，不属本项目产品缺陷、不编号）。
0.82.0 的 EVEX map=0F38 `VSCALEF*`（`0x2C`/`0x2D`）+ `{er}/{sae}` 静态舍入及 FVECT27 实现期间**无新增已发布缺陷**（FVECT27 600 行与真机精确编码探针 600/600 全等、额外 4096 lane 与 400 格特殊值矩阵真机逐位 0 差异、24 个差分输出块逐字节核对通过、全量 908 测试与 `cpu-diff --verbose` `cases:139 steps:4827 diffs:0` 通过；实现期在落地前由真机 SIGILL/objdump/语义矩阵标定、FVECT 逐行比对与 `cargo test`/`cargo clippy`/`cargo fmt` 抓出并修正：倒数近似族 `VRCP14*`/`VRSQRT14*` 选型放弃、`V'` 位误放 `P0 bit6`（应为 `P2 bit3`）、指数源取整方向（应为 floor 向 -∞）、10×10 特殊值优先级与 `b=NaN` 分支、RNE `rem=0` 误进位、`floor_fp_exp` 移位溢出与标量 `b` 未掩码、三源寄存器重合导致 host-probe 写入顺序冲突、`mem` 扩展寄存器 `vmovdqu64` 编码、d49 格式串 `{er}` 误解析与 case 139 字节数组 rustfmt 排列，均未发布故不编号；Unicorn 2.1.4 不支持 EVEX/AVX-512 是上游第三方能力限制，桥白名单跳过 `avx512_scalef_er`，不属本项目产品缺陷、不编号）。
## 编号规则

1. `REG-NNN` 三位数字，**只增不复用**；缺陷一旦编号，后续版本即使行为变化也不改号。
2. 每个编号必须有：一条最小复现/钉死断言的测试、一个稳定的源码锚点、一段「为什么当时没发现」的简述。
3. **测试名带编号**：保留历史测试名以稳定既有文档命令，同时新增同名语义的 `reg_NNN_*` 锚点测试；
   两者都进 `cargo test --workspace --all-targets`，不靠人工记忆。
4. PR 描述必须包含 `REG-NNN`；若缺陷改动了公开契约或 golden，还要同时关联 ADR 编号或 golden diff 理由。
5. 新缺陷按 `REG-010` 起顺延（当前最新 **REG-016**）；测试名、本表与 CHANGELOG 同批更新，不允许只改代码不入库。

## 索引

| 编号 | 引入/修复版本 | 缺陷与后果 | 修复要点 | 主锚点（测试名） | REG 编号锚点 |
|---|---|---|---|---|---|
| **REG-001** | 0.1.0 | loader 初始化写入污染「写后执行」判据，正常加载被误报成脱壳 | `write_init` 独立通路，不进 `wx_hits` / `smc_hits` / 行为日志 | `crates/panopt-cpu/src/memory.rs::write_init_works_on_rx_pages_without_faking_unpacking` | `reg_001_write_init_does_not_fake_unpacking` |
| **REG-002** | 0.1.0 | 执行不完整却仍报 `clean`，等价于拿预算耗尽当无恶意 | `Incomplete` fail-closed + `incomplete_reason` 必填 | `crates/panopt-sdk/tests/integration.rs::incomplete_analysis_never_reports_clean_for_any_fixture` | `reg_002_incomplete_analysis_never_reports_clean` |
| **REG-003** | 0.1.0 | CAPE JSON 导出丢 `tags`，trace → replay 后能力标签消失 | 导出/解析 `tags`，保留 `norm:` 与原始 `api` 名 | `crates/panopt-core/src/lib.rs::cape_json_exports_tags_for_replay` | `reg_003_cape_json_exports_tags` |
| **REG-004** | 0.1.0 | 畸形头 4 字节 `VirtualSize` 可声明约 4 GiB，宿主内存被打爆 | 页表/节大小上限 + `OutOfHeap` 熔断，不按声明值分配 | `crates/panopt-cpu/src/memory.rs::hostile_section_size_cannot_exhaust_host_memory` | `reg_004_hostile_section_size_is_bounded` |
| **REG-005** | 0.2.0 | `rlib + cdylib` 同 target 在 release 同名输出冲突（cargo#6313），thin LTO 下丢符号 | 拆出纯 `cdylib` 门面 `panopt-capi`，C ABI 零变化 | `crates/panopt-capi/src/lib.rs::version_matches_sdk_abi` | `reg_005_version_matches_sdk_abi` |
| **REG-006** | 0.3.0 | 手抄 `CLONE_NEWNET=0x00040000`（实为 `CLONE_SYSVSEM`），`unshare()` 返回 0 但 netns 从未生效 | 改 `0x4000_0000`，真实 `unshare(0)` 探测 + inode 比对 + 常量单测 | `crates/panopt-sdk/src/isolation.rs::handwritten_kernel_constants_are_correct` | `reg_006_handwritten_kernel_constants_are_correct` |
| **REG-007** | 0.4.0 | 「错误码一样」被误判成措施生效；`EACCES` 可能只是目录权限 | `fs_write_blocked` 只认 `EPERM(1)`，默认探针逐项实测并 fail-closed | `crates/panopt-sdk/tests/isolation.rs::default_probe_never_fakes_isolation` | `reg_007_default_probe_never_fakes_isolation` |
| **REG-008** | 0.5.0 | `MS_REC\|MS_PRIVATE` 失败未短路，只读 remount 可沿 shared propagation 反噬宿主 | `ro_ok = private_ok && mount(...) == 0`；CI 校验宿主根仍可写 | `crates/panopt-sdk/tests/isolation.rs::readonly_root_probe_reports_both_evidences` | `reg_008_readonly_root_probe_reports_both_evidences` |
| **REG-009** | 0.6.0 | write-fd JEQ 段放在默认 `RET ALLOW` 之后，数组形状全对但控制流不可达 | 第三段前移到默认 ALLOW 之前，控制流顺序单测钉死 | `crates/panopt-sdk/src/isolation.rs::bpf_tests::write_fd_checks_precede_default_allow` | `bpf_tests::reg_009_write_fd_checks_precede_default_allow` |
| **REG-010** | 0.16.0 | 8 位高字节寄存器 `AH/CH/DH/BH`（opcode `0xb4..=0xb7` 与 ModRM 编码 4..7）被当作低字节：`mov bh,0x22` 写到 RDI 低字节，污染跨平台轨迹 | `get_reg`/`set_reg` 无 REX 时把编码 4..7 读写 bits 8..15；由 Unicorn 差分 case `mov_al_bh` 抓到 | `crates/panopt-cpu/src/x86.rs::reg_010_high_byte_registers_are_bits_8_to_15` | `reg_010_high_byte_registers_are_bits_8_to_15` |
| **REG-011** | 0.36.0 | `exec_xmm_lane_op` 写回 `out \|= op(a, b) << shift` 未 mask 到 lane 宽度：PMULLW 的 16 位 lane 乘积 `0x8000*0x0002=0x10000` 多出 bit16，左移后落进 lane1 的 bit0，相邻 lane 被污染 | 写回收口为 `out \|= (op(a, b) & mask) << shift`；由 0.36.0 的 Unicorn 真后端差分与独立语义计算器发现，0.38.0 补登编号锚点测试 | `crates/panopt-cpu/src/x86.rs::reg_011_xmm_lane_op_masks_result_to_lane_width` | `reg_011_xmm_lane_op_masks_result_to_lane_width` |
| **REG-012** | 0.47.0 | `release::ReleaseManifest::parse` 与 `audit::AuditChain::parse` 的 JSON 子集解析器 `value()` 递归无深度上限：50000 层 `[[[…]]]` 或 `{"a":…}` 打穿调用栈 → SIGABRT（rc=134），一个文件即可打崩 `release --verify` / `audit --verify` / `--replay` / `--cross-check`（0.45.0 三项审计只覆盖确定性 / Fault / fuel，未覆盖输入面） | 两个解析器加 `depth: usize` + `MAX_JSON_DEPTH=64`：`[`/`{` 先 `enter()` 超限返回 `Err(Parse("JSON 嵌套深度超过上限 64"))`，退出容器 `depth -= 1`；合法 schema 最深 4 层、64 层不误伤 | `crates/panopt-sdk/src/release.rs::reg_012_release_parse_rejects_excessive_json_nesting_without_stack_overflow`、`crates/panopt-sdk/src/audit.rs::reg_012_audit_parse_rejects_excessive_json_nesting_without_stack_overflow` | 同名 `reg_012_*`（两条） |
| **REG-014** | 0.52.0 / 0.53.0 | `cvt_f32_to_i32` / `cvt_f64_to_i32` 的 `e == -1` 分支（`abs(x) ∈ [0.5, 1.0)`）误写成 `frac < 0x40_0000 / < 2^51 → 0`：RNE 下 `CVTSS2SI`/`CVTSD2SI` 对 `0.625`、`0.75` 等给出 0 而非 1；0.52.0 的测试只用整数/±0.5/越界值，未覆盖该区间 | 仅 `trunc` 为真或 `frac == 0`（恰 ±0.5，ties-to-even）返回 0，其余 `> 0.5` 按符号返回 ±1；Rust 与 `differential/float_vectors_ext.py` 同步修正；0.53.0 全量 10315 行期望值表驱动标量 2A/2C/2D/5A 逐条复核 | `crates/panopt-cpu/tests/opcode_coverage.rs::reg_014_rne_half_to_one_range_is_one_for_both_f32_and_f64`、`sse_cvt_rne_half_to_one_range_reg_014` | 同名 `reg_014_rne_half_to_one_range_is_one_for_both_f32_and_f64` |
| **REG-015** | 0.57.0 / 0.58.0 | `exec_vex_fma3` 对三条顺序统一按 `dst → vvvv → rm` 扫 NaN，与真机按**语义操作数** (a×b±c) 顺序不符：真机 132 = `dst→rm→vvvv`、213 = `vvvv→dst→rm`、231 = `vvvv→rm→dst`；多源含 NaN 冲突时选错 NaN（符号/payload 不同，例：132 `dst=qnan1, rm=qnan2, vvvv=1` 真机 qnan2，0.57.0 选 dst qnan1；213 `vvvv=qnan1, dst=qnan2` 真机 qnan1，0.57.0 选 dst qnan2） | 先用 order 把 `(dst, rm, vvvv)` 映射成 `(a, b, c)`（`a×b±c`），标量与打包均按 `[a, b, c]` 扫首个 NaN 并 quiet（保留 payload）；打包逐 lane。`opcode_coverage` 新增 `reg_015_fma3_nan_priority_follows_operand_order`（132/213/231 PS + 132SS/231SS + 132SD 多 NaN 冲突），FVECT3/FVECT4 参考按同序 | `crates/panopt-cpu/tests/opcode_coverage.rs::reg_015_fma3_nan_priority_follows_operand_order` | 同名 `reg_015_*` |
| **REG-016** | 0.57.0 / 0.58.0 | FMA3 内核把 `0×inf`、`inf−inf` 等无效运算返回**正 QNaN**（f32 `0x7fc00000` / f64 `0x7ff8000000000000`）；真机 FMA3 与 SSE `fp32_result/fp64_result` 按 x86 语义返回 indefinite（**负 QNaN**）：f32 `0xffc00000` / f64 `0xfff8000000000000`。0.57.0 的 Python 参考 `ref_fma` 同样写错，导致表与实现「互相印证」错值；`float_vectors_fma` 4624 行全部通过也没发现 | `fma_f64_finite` / `fma_f32_finite` 的无效运算分支返回 `0xfff8_0000_0000_0000` / `0xffc0_0000`；`differential/float_vectors_fma.py` 的 `ref_fma` 返回 `neg_indef`（`(1<<(ebits+mbits)) \| (maxexp<<mbits) \| qbit`）；重生成 FVECT3 4624 行（digest `0xba43a1586b0d6993` → `0x4d3cee92f25f67c3`）；新增 FVECT4（5202 行）按负 indefinite 校验；`float_vectors_fma.rs` 增加「表含 `ffc00000`/`fff8000000000000` 且不再含正 QNaN」断言 | `crates/panopt-cpu/tests/opcode_coverage.rs::reg_016_fma3_invalid_operations_yield_x86_indefinite`、`crates/panopt-cpu/tests/float_vectors_fma.rs::float_vectors_fma_schema_and_digest` | 同名 `reg_016_*` |
| **REG-013** | 0.48.0 / 0.49.0 | `SQRTSS`/`SQRTSD` 误把目的寄存器旧值当被开方数（`a.sqrt()` 而非 `b.sqrt()`）：Intel SDM 规定 `SQRTSS xmm1, xmm2/m32` 是**单源**运算，结果只取源 `xmm2/m32`；0.48.0 的测试与差分 case 都用 `xmm1,xmm1` 同寄存器形式，恰好掩盖了该缺陷 | 标量/打包共用 `fp_lane`：`kind=4` 时只读源 `rm`（`y.sqrt()`），不读目的旧值；并显式按真机 SSE 规则收口 NaN（源1优先、SNaN quiet、无效运算 indefinite）；0.49.0 由打包浮点实现复核单源语义时发现，补 `reg_013_*` 锚点（目的 9.0 ≠ 源 4.0） | `crates/panopt-cpu/src/x86.rs::fp_lane` | `crates/panopt-cpu/tests/opcode_coverage.rs::reg_013_scalar_sqrt_is_single_source` |

### 补充锚点

- **REG-004 解析侧**：`crates/panopt-analysis/src/format.rs::parse_limits_bound_section_count_and_size`
  把节数量与节大小上限钉在 `FormatLimits`，与内存侧 `GuestMemory::with_max_pages` 形成双层护栏。
- **REG-007 严格验证侧**：`crates/panopt-sdk/tests/isolation.rs::strict_probe_reports_every_measured_effect`
  断言六项实测逐项成立，且 `mount_ns_changed=false` —— 没做只读根就不许日志看起来像做了。
- **REG-008 宿主回归**：CI Gate S6.4 在隔离冒烟后执行 `touch` 并复核 `mountinfo` 仍为 `rw`。
- **REG-011 反证**：把 `out |= (op(a, b) & mask) << shift` 改回 `out |= op(a, b) << shift`，
  `reg_011_xmm_lane_op_masks_result_to_lane_width` 会在 `c.xmm[0] & 0x0001_0000` 处断言失败
  （lane1 的 bit0 被置 1）；恢复后通过。同批覆盖 `exec_xmm_lane_op` 的全部派生指令
  （PADD*/PSUB*/PCMPEQ*/PMULLW/16 位 lane 系列）的 lane 隔离。

- **REG-013 反证**：把 `fp_lane` 的 `kind=4` 改回读 `a.sqrt()`，`reg_013_scalar_sqrt_is_single_source`
  会立即在「dest 旧值 9.0 而非源 4.0」处失败；恢复为 `y.sqrt()` 后通过。0.49.0 同时用 2016 条
  TestFloat 期望值表驱动标量与打包指令，任何单源/双源错位都会被逐条比对抓住。

- **REG-012 反证**：把 `enter()` 里的深度比较去掉后，`reg_012_release_parse_…` 立即失败
  （500 层不再被拒，落到「顶层非对象」校验前已通过解析）；恢复后通过。断言同时钉死
  「64 层不触发上限」防止把上限设得过小而误伤合法清单。


- **REG-014 反证**：把 `cvt_f32_to_i32` / `cvt_f64_to_i32` 的 `e == -1` 分支改回
  `if frac < 0x40_0000 { return 0; }`，`reg_014_rne_half_to_one_range_is_one_for_both_f32_and_f64`
  会立即在 `0.625f → 0`（期望 1）处失败；恢复后通过。`float_vectors_ext.rs` 的 9147 条
  cvt 期望值表（含 0.625 / 0.75 / -0.625 / -2.75 等边界）逐条驱动，防止同类区间再被漏掉。

- **REG-015 反证**：把 NaN 扫描改回固定 `dest→vvvv→rm`（先按旧顺序取源），
  `reg_015_fma3_nan_priority_follows_operand_order` 会在 132「dst=qnan1、rm=qnan2」处
  断言失败（期望 qnan2 却得 qnan1）；恢复为按 `(a,b,c)` 后通过。0.57.0 的旧探针只用单 NaN，
  没覆盖多 NaN 冲突；0.58.0 用 gcc 13.3.0 真机汇编对 132/213/231 三顺序逐一取不同 NaN
  才暴露（探针文件 `/tmp/probe_nan_orders*.c`）。
- **REG-016 反证**：把 `fma_f32_finite`/`fma_f64_finite` 的无效分支改回 `0x7fc0_0000` /
  `0x7ff8_0000_0000_0000`，`reg_016_fma3_invalid_operations_yield_x86_indefinite` 立即失败；
  `float_vectors_fma_schema_and_digest` 同时检查 FVECT3 表里不得再出现正 QNaN 期望值。
  0.57.0 没抓到的原因是**实现与参考都写错**：Python `ref_fma` 与 Rust 内核来自同一处假设
  「IEEE invalid → 正 QNaN」，没有对真机做 `0×inf`/`inf−inf` 位模式探针；0.58.0 用 C 探针
  逐行跑 FVECT4 5202 行时 272 行不符（全为 `0×inf` / `inf−inf`：期望正 QNaN 而真机负 indefinite）才暴露。

## 逐条复现命令

```bash
cd panopt-sdk
cargo test -p panopt-cpu reg_001 -- --nocapture
cargo test --test integration reg_002 -- --nocapture
cargo test -p panopt-core reg_003 -- --nocapture
cargo test -p panopt-cpu reg_004 -- --nocapture
cargo test -p panopt-capi reg_005 -- --nocapture
cargo test -p panopt-sdk --lib reg_006 -- --nocapture
cargo test --test isolation reg_007 -- --nocapture
cargo test --test isolation reg_008 -- --nocapture
cargo test -p panopt-sdk --lib reg_009 -- --nocapture
cargo test -p panopt-cpu reg_010 -- --nocapture
cargo test -p panopt-cpu reg_011 -- --nocapture
cargo test -p panopt-sdk --lib reg_012 -- --nocapture
cargo test -p panopt-cpu reg_013 -- --nocapture
cargo test -p panopt-cpu reg_014 -- --nocapture
cargo test -p panopt-cpu reg_015 -- --nocapture
cargo test -p panopt-cpu reg_016 -- --nocapture
# 一次性跑全部编号锚点
cargo test --workspace --all-targets reg_ -- --nocapture
```

> `reg_008` 在宿主无 `CAP_SYS_ADMIN` 时走 fail-closed 分支并返回，不制造环境相关 flaky；
> 它验证的是「绝不假装做了只读根」，而不是「本机一定有 mount namespace 权限」。

## 为什么这些缺陷值得单独编号

- **REG-001 / REG-003 / REG-007** 都是「看起来有信号，其实是假信号」：加载写入、丢标签、`EACCES`。
  与产品红线「能力 ≠ 恶意 / 模拟事件一律 `attempted` / 预检通过 ≠ 措施生效」直接对应。
- **REG-002 / REG-004** 是 fail-closed 与资源上限红线：预算耗尽不能报 clean，声明值不能直接分配。
- **REG-005 / REG-006 / REG-009** 说明「构建配置正确」「API 返回成功」「数组形状正确」都不等于机制生效。
  它们共同催生了现在的「验证探针 + 控制流单测 + 端到端证据」三层门禁。

## PR 关联模板

```text
REG-NNN · <一句话缺陷摘要>

- 根因：
- 修复：
- 最小复现测试：<测试路径::测试名>（含 reg_NNN 锚点）
- 影响范围：公开契约 / 内部实现 / 治理文档 / golden（勾选）
- 验证命令：<具体 cargo 命令>
- 是否需要同步：CHANGELOG / ACCEPTANCE / REGRESSIONS / ADR-NNN
```

新增缺陷时先在本文件登记编号，再写测试，最后写代码；顺序反了就很容易又得到一个「只修了表象」的补丁。
