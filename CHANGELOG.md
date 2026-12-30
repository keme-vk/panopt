# CHANGELOG

> 版本策略：Rust API 走 semver；C ABI 独立 `PANOPT_ABI_VERSION`；事件/CAPE JSON 带
> `schema_version`；规则集独立版本。破坏性变更升主版本。详见实施计划 §3.4。
>
> 当前 workspace 版本 **0.82.0**（`panopt version` 可见）；**C ABI 版本仍为 1.0.0**
> （`panopt_version() == 0x000100`）—— 0.11.0 把高价值 ABI 调用从 `Observed` 升级为
> `Emulated`，0.12.0 新增覆盖率缺口 Top-N 报表，0.13.0 扩展 ABI 识别面到
> Windows 150 / Linux 105，0.14.0 新增 CPU 后端差分骨架，0.15.0 接入 PFBT v1 外部真后端
> 轨迹协议并完成 Unicorn 首次差分，0.16.0 把差分 case 扩到 24、修复 REG-010 并新增严格档
> 差异人工结论归档，0.17.0 新增合成语料集与哈希清单（WP2.3 底座），0.18.0 新增样本准入
> 与判定账本（WP2.3 第二层），0.19.0 新增 PFBT 外部轨迹见证主执行路径（WP2.1），
> 0.20.0 新增三平台发布流水线与 golden 回放（WP2.7），0.21.0 新增单次判定可复核审计链
> `PANOPT-AUDIT1`（与账本互补），0.22.0 修复 PE 导出入口点假地址缺陷（WP3.5），0.23.0 落地规则 Detection as Code
> `PANOPT-RULES1`（WP3.3），0.24.0 收口全入口点（WP3.5：TLS 回调 VA / 转发器 / 纯序号导出），
> 0.25.0 落地环境欺骗可观测性并修掉静态 triage 快路径的绕过（WP3.5），
> 0.26.0 建模入口点调用约定（参数语义 / 返回地址哨兵 / 移除伪 PEB）（WP3.5），
> 0.27.0 补齐 x86 指令覆盖与未实现 opcode 报表（WP3.7），0.28.0 把其中 17 个新 opcode
> 接入 PFBT v1 真后端差分（case 24→41、归一化前缀指令 step 粒度、严格档 685 处差异全归档），
> 0.29.0 修复 ALU 标志语义（OF 从未置位 / SBB 借位漏 CF / 建模 PF·AF）并把 5 个标志 case
> 接入差分（case 41→46），0.30.0 用 LAHF/SAHF 物化 AF 并把 PUSHF/POPF 纳入差分
> （case 46→50，严格档 902 处全归档），0.31.0 实现 `ENTER` 栈帧指令并接入差分
> （case 50→54、严格档 954 处全归档、5 条篡改断言），0.32.0 落地 SSE2 最小可用子集
> `MOVDQU`/`PXOR`/`PADDD`/`PADDW`/`MOVD` 并把 XMM 逐位纳入 PFBT 真后端差分
> （case 54→58、严格档 1058 处全归档、6 条篡改断言，真后端差分纠正了 PADDD opcode
> 误用 0xFD 的语义缺陷），0.33.0 补齐 SSE2 整数逻辑/减法/相等比较
> `PAND`/`PANDN`/`POR`/`PSUBW`/`PSUBD`/`PCMPEQD`（case 58→62、严格档 1194 处全归档、
> 7 条篡改断言），0.34.0 补齐 `PADDQ`/`PSUBQ` 与 SSE2 16/32/64 位移位
> （case 62→67、严格档 1370 处全归档、8 条篡改断言；真后端差分抓到 Unicorn 2.1.4
> 对寄存器计数形式移位的 quirk，差分改用立即数形式而解释器保留两种形式），
> 0.35.0 补齐 SSE2 饱和整数加减 `PADDSB/W`、`PADDUSB/W`、`PSUBSB/W`、`PSUBUSB/W`
> （case 67→72、严格档 1610 处全归档、9 条篡改断言），0.36.0 补齐 SSE2 整数乘法
> `PMULLW`/`PMULHW` 与无符号/有符号 min/max `PMINUB`/`PMAXUB`/`PMINSW`/`PMAXSW`
> （case 72→75、严格档 1754 处全归档、10 条篡改断言；真后端差分反证发现并修复
> `exec_xmm_lane_op` 写回未 mask 到 lane 宽度的缺陷）；0.37.0 补齐 SSE2 打包窄化
> `PACKSSWB`/`PACKUSWB`/`PACKSSDW`（case 75→77、严格档 1850 处全归档、11 条篡改断言）；
> 0.38.0 补齐 SSE2 交错 `PUNPCKLBW/WD/DQ/QDQ` 与 `PUNPCKHBW/WD/DQ/QDQ`
> （case 77→81、严格档 2042 处全归档、12 条篡改断言）；0.39.0 补齐 SSE2 洗牌
> `PSHUFD`/`SHUFPS`/`PSHUFB` 与 `PMULUDQ`（case 81→85、严格档 2234 处全归档、
> 13 条篡改断言）；0.41.0 补齐 SSE2 16 位洗牌 `PSHUFLW`/`PSHUFHW`（`F2/F3 0F 70`，按前缀分派，
> case 85→87、严格档差异全归档、14 条篡改断言；`0F 70` 无前缀是 MMX `PSHUFW`，显式 Fault 不静默当 PSHUFD；0.42.0 补齐 SSE2 字节/字 8 个 opcode（`PADDB`/`PSUBB`/`PCMPEQB/W`/`PCMPGTB/W/D`/`PMULHUW`，case 87→89、严格档 2426 处全归档、15 条篡改断言）；0.43.0 补齐 SSE2 跨 lane 归约 `PMADDWD`/`PSADBW` 与平均 `PAVGB`/`PAVGW`（新增 `exec_xmm_reduce_op` 骨架，case 89→91、严格档 2522 处全归档、16 条篡改断言，见 ADR 0042）；0.44.0 **SSE2 XMM↔GPR / 字节移位 / SHUFPD 整数表清表**（case 91→94、严格档 2646 处全归档、17 条篡改断言，见 ADR 0043）；0.45.0 **确定性 / fail-closed / fuel 审计**（三项零缺陷、补 2 条锚点断言，见 ADR 0044）；0.46.0 **常驻批级接口候选 ADR**（零代码改动、批级契约草案 + 六条准入门槛、不接入默认路径，见 ADR 0045）；0.47.0 **CLI 安全与质量收口**（修复 REG-012：`release`/`audit` 的 JSON 子集解析器递归无深度上限，深层 `[[[…]]]` 触发栈溢出 SIGABRT；两解析器加 `MAX_JSON_DEPTH=64`、超限 fail-closed 返回 Err；顺带修错误信息双前缀与 usage case 数，见 ADR 0046）。0.48.0 **SSE 标量浮点**（F3/F2 的 MOVSS/MOVSD + ADD/SUB/MUL/DIV/SQRT 共 12 opcode 形态；TestFloat 3e 权威期望值表 2016 条 `PANOPT-FVECT1`；case 94→96、严格档 2646→2802 全 KnownNoise，见 ADR 0047 / 0048）；0.49.0 **SSE 打包浮点 + REG-013 修复**（无前缀 PS / 66 前缀 PD 的 ADD/SUB/MUL/DIV/SQRT 共 10 opcode 形态，四路 mandatory-prefix 分派；2016 条期望值表逐条驱动标量与打包两端；修复并登记 REG-013：0.48.0 标量 SQRT 误用目的旧值、未按单源语义取源；显式 NaN 收口（源1优先/SNaN quiet/indefinite）；case 96→98、严格档 2802→2958 全 KnownNoise、d31 + CI 第 19 条，见 ADR 0049）；0.50.0 补齐 SSE 浮点位逻辑（`AND/ANDN/OR/XOR` PS/PD）与极值（`MIN/MAX` PS/PD/SS/SD）共 16 个 opcode 形态，新增 `PANOPT-FVECT2` 期望值表 1024 条（Python SDM 规则 + 真机 SSE 探针 1024/1024 交叉验证，FVECT1 不动），case 98→100、严格档 2958→3162 全 KnownNoise、d32 + CI 第 20 条（F2/F3 前缀 #UD 显式 Fault、NaN/±0 返回源2 原样不 quiet），见 ADR 0050。0.53.0 **SSE 标量↔GPR 整数转换 + REG-014 修复**（`F3/F2 0F 2A/2C/2D` 的 CVTSI2SS/SD、CVTTSS2SI/SD2SI、CVTSS2SI/SD2SI 共 6 个 opcode 形态，含 REX.W 64 位；无 F3/F2 为 MMX 形态显式 Fault；修复并登记 REG-014：0.52.0 的 `cvt_*_to_i32` 在 `abs(x) ∈ [0.5,1.0)` 误判为 0；FVECT2 3341→10315 行 digest `0xe4e352533d0f6b7f`；case 106、严格档 3758 全 KnownNoise、d35 两条 + CI 第 23 条，见 ADR 0053）。0.54.0 **SSE 浮点加载/存储**（`0F 10/11` 四路 MOVUPS/MOVUPD/MOVSS/MOVSD + `0F 28/29` MOVAPS/MOVAPD，F2/F3 优先于 66、F2/F3 同现最后一个生效，`0F 28/29` 带 F2/F3 → #UD 显式 Fault；MOVSS/MOVSD mem load 高位清零、reg-reg 高保留、store 只写 4/8 字节不越界；首版无前缀 0F 10 不再是 Fault；判别式 641 测试、case 108、严格档 3862 全 KnownNoise、d36 两条 + CI 第 24 条，见 ADR 0054）。0.55.0 **SSE 浮点搬移/解包/重复**（`0F 12/13/14/15/16/17`：MOVLPS/MOVLPD/MOVHLPS/MOVDDUP/MOVSLDUP、MOVHPS/MOVHPD/MOVLHPS/MOVSHDUP、0F 13/17 仅 mem 8 字节 store、UNPCKL/H PS/PD；前缀矩阵 F2/F3 优先于 66、66+reg 0F 12/16 → #UD、F2 0F 16 → #UD；DUP 家族单源；`F3 0F 12/16` mem 需 16 字节对齐（`pending_exception=#GP`）；658 测试、case 110、严格档 3990 全 KnownNoise、d37 两条 + CI 第 25 条，见 ADR 0055）。**0.56.0 审计 + 阶段决策 + 覆盖率重跑**（无新指令；确定性/fail-closed/fuel 三项审计零缺陷，补 2 条锚点断言、全量 658→**660** 测试；覆盖率重跑 **90.92% 区域 / 92.77% 函数 / 90.87% 行**、`panopt-core` 100%；新增 ADR 0056 评估 x87/AVX/FMA 并给出建议顺序，不改行为、case 110 不变，见 ADR 0056）。**0.57.0 VEX FMA3（128 位 XMM 形态）**（`C4` 3 字节 VEX 前缀：map=0F38、pp=66、L=0；VFMADD/VFMSUB/VFNMSUB/VFNMADD 的 132/213/231 × SS/SD/PS/PD 共 48 形态；纯整数单舍入内核（U256 + 顶 54 位窗口 + RNE，不走宿主 `mul_add`），对 glibc `fma`/`fmaf` 30 万随机 + 边界双精度/单精度 0 不符；NaN 传播 `dst → vvvv → rm` 首个 quiet；标量保留高 96/64 位；`PANOPT-FVECT3` 期望值表 4624 行 digest `0xba43a1586b0d6993`（Python `fractions` 独立复算 + libm 交叉验证），`float_vectors_fma` 2 条逐行驱动 4624/4624 匹配；`opcode_coverage` 181→**193**、differential case 110→**112**（`vex_fma3_scalar`/`vex_fma3_packed`）+ d38 三条；**Unicorn 2.1.4 不支持 VEX FMA3**（`UC_ERR_INSN_INVALID`），桥显式跳过这 2 个 case（stderr `skipped 2 unicorn-unsupported`），真后端差分仍 110/110 语义档相等、严格档 3990 处全 KnownNoise；全量 660→**677**；12 条 golden 零漂移；发布点 0.57.0，见 ADR 0057）。 **0.58.0 VEX FMA3 addsub（VFMADDSUB/VFMSUBADD）+ REG-015/REG-016 修复**（`C4` 3 字节 VEX map=0F38/pp=66/L=0 的 `VFMADDSUB/VFMSUBADD` × 132/213/231 × PS/PD 共 12 形态，addsub 仅打包；VFMADDSUB 偶 lane 减 / 奇 lane 加、VFMSUBADD 偶加奇减；修复 REG-015：NaN 按语义操作数 a→b→c（132 dst→rm→vvvv、213 vvvv→dst→rm、231 vvvv→rm→dst）；修复 REG-016：`0×inf`/`inf−inf` → x86 负 indefinite `0xffc00000`/`0xfff8000000000000`（不再正 QNaN），FVECT3 重生成 digest `0x4d3cee92f25f67c3`；新增 `PANOPT-FVECT4` 5202 行 digest `0x6ecd99640ce1d493` + `float_vectors_fma_addsub` 5202/5202；`opcode_coverage` 193→**198**、case 112→**113**（`vex_fma3_addsub`）+ d39 三条；Unicorn 不支持 FMA3 → 桥跳过 3 个 case，真后端差分仍 110/110、严格档 3990 全 KnownNoise；全量 677→**687**；发布点 0.58.0，见 ADR 0058）。 **0.59.0 x87 FPU 最小子集 + FVECT5 期望值表**（`D8–DF` 子集：FLD/FSTP m32/m64/m80、FADD/FSUB/FSUBR/FMUL/FDIV/FDIVR 的 ST(i) 与 m32/m64 形式、DC/DE 写 ST(i) 并弹栈（FADDP 等）、FLDCW/FNSTCW/FNSTSW、FINIT/FNINIT、FXCH、FLD/FSTP ST(i)；`Cpu` 新增 `x87_st[8]/x87_top/x87_cw/x87_sw/x87_tag`；纯整数 80 位语义内核（`x87.rs`：PC/RC、舍入后 tininess、除零仅 ZE、无效编码操作数优先、NaN/mantissa 取大、伪次正规 DE）；`PANOPT-FVECT5` 5331 行 digest `0x0a65c9365ef157c0`（Python `fractions` 独立复算 + 真机 x87 探针 5331/5331 一致），`float_vectors_x87` 9 条；`opcode_coverage` 198→**206**（+8）、case 113→**114**（`x87_fpu_subset`）+ d40 三条；Unicorn 的 x87 控制字不生效且 PFBT v1 无 x87 状态 → 桥白名单跳过 `x87_fpu_subset`（skipped 4），真后端差分仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 687→**710**；golden 零漂移；发布点 0.59.0，见 ADR 0059）。 **0.60.0 x87 比较/条件码 + 整数转换（FILD/FIST/FISTP/FISTTP）+ FVECT6 期望值表**（`FCOM/FCOMP`（D8/DC /2,/3 与 ST(i)）、`FUCOM/FUCOMP`（DD E0+i/E8+i）、`FCOMPP`（DE D9）/`FUCOMPP`（DA E9）、`FTST`（D9 E4）、`FXAM`（D9 E5，空栈合法 0101）、`FCOMI/FUCOMI/FCOMIP/FUCOMIP`（DB/DF /6,/5，写 EFLAGS CF/PF/ZF 并清 AF/SF/OF、不改 x87 C 位、I 版弹栈）、`FCMOVB/E/BE/U` 与 `FCMOVNB/NE/NBE/NU`（空 ST(i) 无论条件真伪 Fault + IE|SF）、`FILD` m16/m32/m64、`FIST` m16/m32、`FISTP` m16/m32/m64、`FISTTP` m16/m32/m64（恒向零截断）；真机探针定稿：小于=`C0`/等于=`C3`/大于=0/无序=`C3|C2|C0`、FCOM 任意 NaN 置 IE 而 FUCOM 仅 SNaN、unnormal/7FFF j=0 无序+IE、次正规 DE、±0 相等、FIST 按 RC 舍入且越界在舍入后判定（整数 indefinite + IE、不置 PE、C1=0）、C1=本次舍入是否增大 |结果|；`PANOPT-FVECT6` 6483 行 digest `0x2a3faabae70f9d9d`（Python `fractions` 独立复算 + 真机 x87 探针 6483/6483 一致），`float_vectors_x87_cmp` 9 条；`opcode_coverage` 206→**210**（+4）、case 114→**115**（`x87_fpu_cmp`）+ d41 三条；Unicorn 的 x87 不能作真后端 → 桥白名单跳过 5 个 case（skipped 5），真后端差分仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 710→**728**；golden 零漂移；发布点 0.60.0，见 ADR 0060）。 **0.61.0 AVX VEX.128 子集 + FVECT7 期望值表**（`C5` 2 字节 + `C4` 3 字节 VEX 前缀补齐（R/X/B/vvvv 反转位、W、L、pp、map 1/2/3；L=1 显式 Fault + `unsupported_opcodes`）；`Cpu` 新增 `ymm_hi: [u128;16]`（VEX.128 写满 XMM 时清零、`VZEROUPPER` 清空）与 `vex_vvvv`；`BackendState`/PFBT 增可选 `ymm=`/`vvvv=`；约 57 个 VEX.128 形态：`VMOVAPS/UPS/DQA/DQU/D/DQ/SS/SD/Q`、`VADD/VSUB/VMUL/VDIV/VSQRT` × PS/PD/SS/SD、`VAND/VANDN/VOR/VXOR` × PS/PD、`VMIN/VMAX` × PS/PD/SS/SD、`VCMP` × PS/PD/SS/SD、`VUCOMI/VCOMI`、`VCVT*`（5A/5B/E6/2A/2C/2D）、`VPSHUF*`/`VSHUFPS/PD`、`VPEXTRW/VPINSRW/VMOVMSK*` 与全部 66 前缀整数 XMM 指令（复用 legacy `_with_lhs` 骨架，第一源=vvvv）；`PANOPT-FVECT7` 510 行 digest `0x16352a86567c884c`（Python 独立复算 + 传统 SSE 真机探针 510/510；沙箱 CPU 缺 `osxsave` 致 AVX 指令 SIGILL，探针改用同语义旧式 SSE 形态），`float_vectors_avx` 2 条；`opcode_coverage` 仍 210（旧负例更新）；差分 case 115→**118**（`avx_vex128_fp/int/convert`）+ d42 四条；Unicorn 2.1.4 VEX.128 译码缺陷 → 桥白名单 8 个（stderr `skipped 8 unicorn-unsupported`），真后端差分仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 728→**734**；12 条 golden 零漂移；发布点 0.61.0，见 ADR 0061）。

> 真桩 46 / 35 不变。
> C ABI / `PanoptResult` / 事件 schema 布局零变化，ABI 不跟随 crate 版本递增
> （ADR 0001 / 0009 / 0010 / 0011 / 0012 / 0013 / 0014 / 0015 / 0016 / 0017 / 0018 / 0019 / 0020 / 0021 / 0022 / 0023 / 0024 / 0025 / 0026 / 0027 / 0028 / 0029 / 0030 / 0031 / 0032 / 0033 / 0034 / 0035 / 0036 / 0037 / 0038 / 0039 / 0040 / 0041 / 0042 / 0043 / 0044 / 0045 / 0046 / 0047 / 0048 / 0049 / 0050 / 0051 / 0052 / 0053 / 0054 / 0055 / 0056 / 0057 / 0058 / 0059 / 0060 / 0061 / 0062 / 0063 / 0064）。




## [0.82.0] · 2026-12-30 · EVEX map=0F38 `VSCALEF*`（`0x2C`/`0x2D`）+ `{er}/{sae}` 静态舍入 + FVECT27 期望值表

### 1. 指令与语义（ADR 0082）
- 先评估 `VRCP14*`/`VRSQRT14*` 倒数近似族：GAS/objdump 2.42 可汇编，但真机 SIGILL 矩阵不支持 `{sae}` 且结果为硬件特定近似值，放弃；改选 map=0F38 位精确可锚定族 `VSCALEFPS/PD/SS/SD`（`op=0x2C` 打包 / `0x2D` 标量）。
- 真机 AMD EPYC 9K65 / GAS·objdump 核准：`map=0F38`（`P0=0xF2` 起）、`pp=1 (66)`、`P1 bit2=1`；三源为目的=`ModRM.reg`、第一源（被缩放值）=`vvvv_full()`（**`V'` 位在 `P2 bit3`**，不是 `P0 bit6`）、第二源（指数）=`ModRM.rm`；`b=1` 寄存器源 → `{er}/{sae}`，`L'L` 重解释为 RNE/RD/RU/RZ 且打包强制 512 位 ZMM，标量 LLIG；`b=0` 为 128/256/512 位固定 RNE；`b=1` 内存源打包广播、标量 #UD；`L'L=3` 非 `{er}` 与 `z=1 且 aaa=0` 均 #UD。
- 新增 `decode_fp`、`floor_fp_exp`、`pack_scaled`、`scale_rounded(bits, a, b, rc) -> u64`：指数源按 **floor（向 -∞ 取整）** 转整数 `e`，对 `a * 2^e` 做纯整数精确有理数单次舍入（不依赖宿主浮点模式、不引入 MXCSR 动态建模）；特殊值优先级按 10×10 真机矩阵核准（`sNaN(a)` > `b=±Inf` > `a=qNaN` > `sNaN(b)` > `b=qNaN`）；标量高位 `[127:bits]` 恒取自第一源、ZMM[511:128] 清零、EFLAGS 保持。

### 2. FVECT27 期望值表（`PANOPT-FVECT27`）
- `differential/float_vectors_avx512_scalef_er.py|json` **600 行**（24 形态 × 25 行，4 精度/类型 × 6 编码形态覆盖 reg/mem/广播/RD/RU/RZ，RNE 由普通形态覆盖），digest **`0x308a74642f121eeb`**，行格式 `op|mode|ll|b|dst|vvvv|rm|src|dst_in|vvvv_in|rm_in|mem|aaa|kmask|z|expect|flags`；独立 Python 精确有理数模型 `--verify bad=0`，真机 `.s` 精确编码探针 `--host-probe checked 600 bad 0`；额外 4096 lane 随机/边界真机比对与 400 格特殊值矩阵逐位 0 差异。

### 3. 测试与差分
- 新增 `crates/panopt-cpu/tests/float_vectors_avx512_scalef_er.rs` 4 条 + `opcode_coverage` 246→**248**（+2）；全量 debug / release 各 900→**908**（54 suites）。
- 差分 case 138→**139**（`avx512_scalef_er`：1931 字节代码、24 个输出块）+ d49 两条（`differential::` 105→**107**）；`cpu-diff --verbose` `cases:139 steps:4827 diffs:0 equal:true`；`--inject` `diffs:7151 equal:false`。
- Unicorn 2.1.4 不支持 EVEX → 桥白名单 28→**29**（`skipped 29 unicorn-unsupported`），可运行 case 仍 110；语义档 `--foreign` `cases:110 steps:884 diffs:0 equal:true`，严格档 3990 全 KnownNoise；CI Gate 3h/5e 同步（FVECT10..FVECT27、ADR 0057..0082）。

### 4. 发布
- `Cargo.toml`/`Cargo.lock`/`release/PANOPT-REL1.json` 0.81.0→**0.82.0**；12 条 golden 零漂移；`panopt release --verify` → `ok:true`（`golden_digest=0x34c07b816b4d3943`，ABI `0x000100`）。

## [0.81.0] · 2026-12-29 · EVEX `VSQRT*`（`0x51`）+ `{er}/{sae}` 静态舍入 + FVECT26 期望值表

### 1. 指令与语义（ADR 0081）
- `exec_evex` 将 `op2=0x51` 分派到新增 `exec_evex_sqrt`，真机核准 `pp/W` = PS(0,0)/PD(1,1)/SS(2,0)/SD(3,1)；打包单源要求 `V'=1` 且 `vvvv=1111b`，否则 #UD。
- `EVEX.b=1` 且寄存器源 → `{er}/{sae}`：`L'L` 重解释为舍入模式（00=RNE/sae、01=RD、10=RU、11=RZ），打包形态强制 512 位 ZMM；`b=0` 的 `L'L=0/1/2` 为 128/256/512 位 RNE；`b=1` 内存源打包广播、标量 #UD；`L'L=3` 非 `{er}` 与 `z=1 且 aaa=0` 均 #UD。
- 新增 `bit_length_u128`、`isqrt_u128`（牛顿迭代 + 精确收敛校正）与 `fp_sqrt_rounded(bits, src, rc)`：纯整数精确平方根 + 四种静态舍入，不依赖宿主浮点舍入模式、不引入 MXCSR 建模；标量仅低 32/64 位受 `k[aaa]` bit0 控制、XMM[127:bits] 取自第一源、ZMM[511:128] 清零，EFLAGS 保持。

### 2. FVECT26 期望值表（`PANOPT-FVECT26`）
- 600 行（24 形态 × 25 行，`PS`/`PD`/`SS`/`SD` 各 6 形态覆盖 `b=0 reg`/`b=0 mem`/`b=1 mem` 广播与 `{er}` RD/RU/RZ / RNE），digest **`0x8d566bd02dc5d70e`**，行格式 `op|mode|ll|b|dst|vvvv|rm|src|dst_in|vvvv_in|rm_in|mem|aaa|kmask|z|expect|flags`；独立 Python 精确有理数整数平方根 + 四种静态舍入模型 `--verify bad=0`；真机 `.s` 精确编码探针 `--host-probe checked 600 bad 0`（逐行核对 zmm0..31、k0..k7、64 字节内存与 EFLAGS）。

### 3. 测试与差分
- 新增 `crates/panopt-cpu/tests/float_vectors_avx512_sqrt_er.rs` 4 条 + `opcode_coverage` 244→**246**（+2），同步移除 5 个旧测试文件与 `opcode_coverage` 中的旧「`op=0x51 未实现`」负例；全量 debug / release 各 892→**900**（48 suites）。
- 差分 case 137→**138**（`avx512_sqrt_er`：1761 字节代码、24 个输出块）+ d48 两条（`differential::` 103→**105**）；`cpu-diff --verbose` `cases:138 steps:4571 diffs:0 equal:true`；`--inject` `diffs:5619 equal:false`。
- Unicorn 2.1.4 不支持 EVEX → 桥白名单 27→**28**（`skipped 28 unicorn-unsupported`），可运行 case 仍 110；语义档 `--foreign` `cases:110 steps:884 diffs:0 equal:true`，严格档 3990 全 KnownNoise；CI Gate 3h/5e 同步（FVECT10..FVECT26、ADR 0057..0081）。

### 4. 发布
- `Cargo.toml`/`Cargo.lock`/`release/PANOPT-REL1.json` 0.80.0→**0.81.0**；12 条 golden 零漂移；`panopt release --verify` → `ok:true`。

## [0.80.0] · 2026-12-29 · EVEX 扩展寄存器 xmm/ymm/zmm16..31 + FVECT25 期望值表

### 1. 指令与语义（ADR 0080）
- `Cpu.xmm`/`ymm_hi`/`zmm_hi256` 扩到 **32 项**；`EvexPrefix::vvvv_full()` 与 `Cpu::modrm_evex()` 真机核准映射：`ModRM.reg=R̄' R̄ reg3`、`ModRM.rm(mod=3)=X̄ B̄ rm3`、`vvvv=V̄' vvvv4`，覆盖 0..31；内存寻址仍按 GPR 0..15，`exec_evex` 移除 `P0≠0xF1` 与 `V'=0` 拒绝。
- 真机核准 `VZEROUPPER` 清全部 32 个 ZMM[511:128] 保留全部 XMM[127:0]；`VZEROALL` 清全部 ZMM[511:128] 与 xmm0..15，但**保留 xmm16..31 低 128 位**。
- `BackendState` 新增 `xmm_ext`/`ymm_ext`/`zmm_ext` 逐位纳入严格档/语义档比较；PFBT v1 新增可选 `xmm16=`/`ymm16=`/`zmm16=`（缺省全 0、全 0 时省略，向后兼容）。

### 2. FVECT25 期望值表（`PANOPT-FVECT25`）
- 600 行（24 形态 × 25 行，6 opcode × 32/64 × 打包/标量，`L'L=10`），digest **`0x5bfaf32923dac7f4`**，行格式 `op|mode|dst|vvvv|rm|kind|dst_in|vvvv_in|rm_in|mem|aaa|kmask|z|expect|flags`；独立 Python 精确有理数语义模型 `--verify bad=0`；32 寄存器独立 `.s` 精确编码真机探针 `--host-probe checked 600 bad 0`（2176 字节 state + 64 字节守卫页数据区，逐行核对 zmm0..31、k0..k7、内存与 EFLAGS）。

### 3. 测试与差分
- 新增 `crates/panopt-cpu/tests/float_vectors_avx512_ext_regs.rs` 4 条 + `opcode_coverage` 242→**244**（+2），同步移除旧「`P0≠0xF1`/`V'=0` 合法超子集」负例；全量 debug / release 各 884→**892**。
- 差分 case 136→**137**（`avx512_ext_regs`：1991 字节代码、24 个输出块）+ d48 两条（`differential::` 101→**103**）；`cpu-diff --verbose` `cases:137 steps:4315 diffs:0 equal:true`；`--inject` `diffs:5096 equal:false`。
- Unicorn 2.1.4 不支持 EVEX → 桥白名单 26→**27**（`skipped 27 unicorn-unsupported`），可运行 case 仍 110；语义档 `--foreign` `cases:110 steps:884 diffs:0 equal:true`，严格档 3990 全 KnownNoise；CI Gate 3h/5e 同步（FVECT10..FVECT25、ADR 0057..0080）。

### 4. 发布
- `Cargo.toml`/`Cargo.lock`/`release/PANOPT-REL1.json` 0.79.0→**0.80.0**；12 条 golden 零漂移；`panopt release --verify` → `ok:true`。

## [0.79.0] · 2026-12-29 · EVEX.256/512 标量 SS/SD（L'L=01/10）+ FVECT24 期望值表

### 1. 指令与语义（ADR 0079）

- `exec_evex` 移除 `scalar && evex.ll != 0` 拒绝，落地 **24 个 EVEX.256/512 标量形态**：6 opcode（`VADD 58`/`VSUB 5C`/`VMUL 59`/`VDIV 5E`/`VMIN 5D`/`VMAX 5F`）× SS（`pp=2,W=0`，32 位）/ SD（`pp=3,W=1`，64 位）× `L'L=01/10`；连同 0.73.0 的 `L'L=00` 共 36 个 EVEX 标量形态。
- 精确编码 `62 F1 (0x76|0xF7) p2 op modrm`，`p2=(z<<7)|(ll<<5)|(1<<3)|aaa`；真机核准：仅低 32/64 位受 `k[aaa]` bit0 合并/归零控制，XMM[127:bits] 恒取自第一源（EVEX.vvvv），ZMM[511:128] 清零、EFLAGS 保持；源与内存不改写。
- 真机 #UD：`pp/W` 错配、`z=1 且 aaa=0`、标量 `b=1` 内存源等；真机合法但超出本子集（`P0≠0xF1`、`V'=0`、标量 `b=1` 寄存器源）显式 Fault + `unsupported_opcodes` 留痕，不宣称 #UD。

### 2. FVECT24 期望值表（`PANOPT-FVECT24`）

- `differential/float_vectors_avx512_scalar_512.py` → `.json`：**600 行**（24 形态 × 25 行），digest `0xc9a299d322ed81b3`，行格式 `op|ll|kind|dst|reg|src|mem|aaa|kmask|z|expect|flags`；纯标准库离线工具。
- 独立 Python 精确有理数语义模型（复用 FVECT23 `Fraction` + IEEE-754 RNE `ref_lane`）：`--verify bad=0`；`--host-probe` 真机精确编码 runner 逐行核对 **600/600 bad 0**（328 字节 state + 64 字节守卫页数据区）。

### 3. 测试、差分与门禁

- 新增 `crates/panopt-cpu/tests/float_vectors_avx512_scalar_512.rs` 4 条 + `opcode_coverage` 240→**242**（+2），同步替换 0.72.0/0.73.0/0.78.0 旧「标量 L'L=01/10 合法超子集」负例为真正 #UD；全量 debug / release 各 876→**884**。
- 差分 case 135→**136**（`avx512_scalar_512`：2351 字节代码、24 个输出块覆盖 6 opcode × SS/SD × L'L=01/10 × 寄存器/内存源与写掩码/归零，`vzeroall` 收尾）+ d48 两条（`differential::` 99→**101**）；`cpu-diff --verbose` `cases:136 steps:4059 diffs:0 equal:true`；`--inject` `diffs:4359 equal:false`。
- Unicorn 2.1.4 不支持 EVEX → 桥白名单 25→**26**（`skipped 26 unicorn-unsupported`），可运行 case 仍 110；语义档 `--foreign` `cases:110 steps:884 diffs:0 equal:true`，严格档 3990 全 KnownNoise；CI Gate 3h/5e 同步（FVECT10..FVECT24、ADR 0057..0079）。

### 4. 版本与发布

- `Cargo.toml`/`Cargo.lock`/`release/PANOPT-REL1.json` 0.78.0→**0.79.0**；12 条 golden 零漂移；`panopt release --verify` → `ok:true`。

## [0.78.0] · 2026-12-29 · EVEX.512（512 位 ZMM）打包浮点算术 + FVECT23 期望值表

### 1. 指令与语义（ADR 0078）

- `Cpu` 与 `BackendState` 新增 `zmm_hi256: [[u128; 2]; 16]`，完整建模 ZMM0..15 全 512 位（四半 128 位）；真机核准 `VZEROUPPER` 清 ZMM[511:128]、EVEX.128/256 写目的清 ZMM[511:256]，VEX.128/256 与 VEX.256 `VZEROALL` 路径同步。
- 落地 **12 个 EVEX.512 打包浮点形态**：6 opcode（`VADD 58`/`VSUB 5C`/`VMUL 59`/`VDIV 5E`/`VMIN 5D`/`VMAX 5F`）× PS（`pp=0,W=0`，16 个 32 位 lane）/ PD（`pp=1,W=1`，8 个 64 位 lane），`L'L=10`；精确编码 `62 F1 (0x74|0xF5) p2 op modrm`，`p2=(z<<7)|(2<<5)|(b<<4)|(1<<3)|aaa`，支持写掩码合并/归零与内存源广播 `{1to16}`/`{1to8}`（`b=1` 且寄存器源忽略 b 位），全族保持 EFLAGS。
- 同步落地 EVEX `VMOVDQU64` 加载/存储（`0x6F`/`0x7F`，仅 `pp=2,W=1`、`P1=0xFE`，按 64 位 lane 的 k 位合并/归零与读改写存储）作为 512 位搬运子集；`pp/W` 错配、`b=1`、存储 `z=1 且 aaa≠0` 显式 #UD。
- 真机合法但超出本子集（标量 `pp=2/3` 且 `L'L≠0`、`P0≠0xF1` 扩展寄存器、`V'=0`、EVEX 整数/洗牌/转换）显式 Fault + `unsupported_opcodes` 留痕，不宣称 #UD。

### 2. FVECT23 期望值表（`PANOPT-FVECT23`）

- `differential/float_vectors_avx512_zmm_fp_arith.py` → `.json`：**600 行**（12 形态 × 50 行），digest `0x11036fe2f81b656f`，行格式 `op|kind|dst|reg|src|mem|aaa|kmask|z|expect|flags`；纯标准库离线工具。
- 独立 Python 精确有理数语义模型（`Fraction` + IEEE-754 RNE，含 NaN/±0/次正规/Inf/indefinite 与 MIN/MAX 比较）：`--verify bad=0`；独立 `.s` 精确编码真机 runner（328 字节 state + 64 字节守卫页数据区）逐行核对 **600/600 bad 0**。

### 3. 测试、差分与门禁

- `BackendState.zmm_hi256` 逐位纳入严格档与语义档差分比较；PFBT v1 新增可选 `zmm=` 字段（旧 PFBT 缺省全 0 向后兼容）。
- 新增 `crates/panopt-cpu/tests/float_vectors_avx512_zmm_fp_arith.rs` 4 条 + `opcode_coverage` 238→**240**（+2），同步更新 0.72.0/0.73.0 四处旧「`L'L=10` 未实现」负例为标量 L=10 合法超子集；全量 debug / release 各 868→**876**。
- 差分 case 134→**135**（`avx512_zmm_fp_arith`：2351 字节代码、24 个输出块覆盖 12 形态 × 寄存器/广播源，`vzeroall` 收尾）+ d48 两条（`differential::` 97→**99**）；`cpu-diff --verbose` `cases:135 steps:3803 diffs:0 equal:true`；`--inject` `diffs:3850 equal:false`。
- Unicorn 2.1.4 不支持 EVEX → 桥白名单 24→**25**（`skipped 25 unicorn-unsupported`），可运行 case 仍 110；语义档 `--foreign` `cases:110 steps:884 diffs:0 equal:true`，严格档 3990 全 KnownNoise；CI Gate 3h/5e 同步（FVECT10..FVECT23、ADR 0057..0078）。

### 4. 版本与发布

- `Cargo.toml`/`Cargo.lock`/`release/PANOPT-REL1.json` 0.77.0→**0.78.0**；12 条 golden 零漂移；`panopt release --verify` → `ok:true`。

## [0.77.0] · 2026-12-28 · AVX-512BW 字节 opmask 形态族 + FVECT22 期望值表

### 1. 指令与语义（ADR 0077）

- 落地 **15 个规范字节形态**：三源逻辑/加 `KANDB(0x41)`/`KANDNB(0x42)`/`KORB(0x45)`/`KXORB(0x47)`/`KADDB(0x4A)`（map=0F、`L=1`、`pp=1(66)`、`W=0`、`vvvv=k2`、`ModRM.reg=k1(dst)`、`ModRM.rm=k3`，`c5 (0x85 | ((~k2&0xf)<<3)) op /r`）；单源/测试 `KNOTB(0x44)`/`KTESTB(0x99)`/`KORTESTB(0x98)`（map=0F、`L=0`、`pp=1`、`W=0`、`vvvv=1111b`，`c5 f9 op /r`）；移位 `KSHIFTLB(0x32)`/`KSHIFTRB(0x30)`（map=0F3A、`pp=1(0F)`、`L=0`、`W=0`、`vvvv=1111b` + imm8，`c4 e3 79 op /r imm8`，imm8 ≥ 8 → 0）；`KMOVB`（`0x90` KK/M2K、`0x91` K2M、`0x92` G2K、`0x93` K2G，`c5 f9 op /r`，GPR 形式用 32 位 GPR 编码只取/写低 8 位零扩展，内存形式单字节）。
- 8 位结果零扩展；除 `KTESTB`/`KORTESTB` 外全族保持 EFLAGS。`KTESTB` 清空全部 ALU 位后 `ZF=(k1&k2)==0`、`CF=((~k1)&k2)==0`；`KORTESTB` 清空全部 ALU 位后 `ZF=(k1|k2)==0`、`CF=(k1|k2)==0xff`。`k0` 可读写；VEX.R/X/B 扩展（k8..15）及 L/pp/W/vvvv/map/mod 错配显式 Fault + `unsupported_opcodes` 留痕。
- 真机核准修正 0.76.0 旧断言：`c4 e1 6d 41/4a` 与 `c4 e3 79 30` 分别是 `KANDB`/`KADDB`/`KSHIFTRB` 规范编码，过时负例替换为真正 #UD 形态（`c4 e1 8b 99 cb`、`c4 e1 8f 4a cb`、`c4 e3 78 30 ca 03`）。

### 2. FVECT22 期望值表（`PANOPT-FVECT22`）

- `differential/float_vectors_avx512_opmask_byte.py` → `float_vectors_avx512_opmask_byte.json`：**600 行**（15 形态 × 40 行），digest `0x2c10c9652c2e555d`，行格式 `op|width|dst|src|imm|kvals|gprs|mem|expect_k|expect_gpr|expect_mem|flags`；纯标准库离线工具。
- 独立 Python 位运算语义模型：`--verify bad=0`；独立 `.s` 精确编码真机 runner（232 字节 state + 64 字节守卫页数据区）逐行核对 **600/600 bad 0**（k0..k7、rax/rbx/rcx/rdx、内存 8 字节与 EFLAGS）。

### 3. 测试、差分与门禁

- 复用并扩展 `exec_vex_kmov`/`exec_vex_kl`/`exec_vex_ka` 宽度矩阵；新增 `crates/panopt-cpu/tests/float_vectors_avx512_opmask_byte.rs` 4 条 + `opcode_coverage` 236→**238**（+2）；全量 debug / release 各 860→**868**。
- 差分 case 133→**134**（`avx512_opmask_byte`：2515 字节代码、15 个输出块，`vzeroall` 收尾）+ d48 两条（`differential::` 95→**97**）；`cpu-diff --verbose` `cases:134 steps:3547 diffs:0 equal:true`；`--inject` `diffs:3341 equal:false`。
- Unicorn 2.1.4 不支持 VEX K 字节形态 → 桥白名单 23→**24**（`skipped 24 unicorn-unsupported`），可运行 case 仍 110；语义档 `--foreign` `cases:110 steps:884 diffs:0 equal:true`，严格档 3990 全 KnownNoise；CI Gate 3h/5e 同步（FVECT10..FVECT22、ADR 0057..0077）。

### 4. 版本与发布

- `Cargo.toml`/`Cargo.lock`/`release/PANOPT-REL1.json` 0.76.0→**0.77.0**；12 条 golden 零漂移；`panopt release --verify` → `ok:true`。

## [0.76.0] · 2026-12-28 · AVX-512 opmask 加/交错/移位指令族 + FVECT21 期望值表

### 1. 指令与语义（ADR 0076）

- `exec_vex_ka` 覆盖 12 个规范形态：`KADD(0x4A)` W/D/Q、`KUNPCK(0x4B)` BW/WD/DQ（VEX map=0F，`L=1`，`vvvv=k2`，`ModRM.reg=k1(dst)`，`ModRM.rm=k3`），`KSHIFTR(0x30/0x31)` / `KSHIFTL(0x32/0x33)` W/D/Q（VEX map=0F3A，`pp=1`，`L=0`，`vvvv=1111b`，`ModRM.reg=k1(dst)`，`ModRM.rm=k2` + imm8）。
- `KADD` 模 nbits 加法；`KUNPCK` 高半取 `k2` 低 half、低半取 `k3` 低 half；`KSHIFT` 移位量 ≥ 位宽归零。全族截断到 nbits 并零扩展，**不写 EFLAGS**（预置全 ALU 状态位逐行核对保持），`k0` 可读写。真机核准编码：`KADD` 16/32/64 = `(pp,W)=(0,0)/(1,1)/(0,1)`；`KUNPCK` BW/WD/DQ = `(1,0)/(0,0)/(0,1)`；`KSHIFT` W 须 `W=1`（`W=0` 是 8 位超子集别名，拒绝），D/Q 为 `0x31/0x33` 且 `W=0/1`。非法/超子集形态显式 Fault + `unsupported_opcodes` 留痕（超子集不宣称 #UD）。

### 2. FVECT21 期望值表（`PANOPT-FVECT21`）

- `differential/float_vectors_avx512_opmask_arith.py` → `float_vectors_avx512_opmask_arith.json`：**576 行**（12 形态 × 48 行），digest `0xb0c39dab2ae86f32`，行格式 `op|width|k1|k2|k3|imm|kvals|expect|flags`；纯标准库离线工具。
- 独立 Python 位运算语义模型：`--verify bad=0`；`--host-probe` 真机精确编码 runner 逐行核对 **576/576 bad 0**（预置 `0x202|0x8d5` 全部 ALU 状态位，核对全族保持、k0..k7 与 64 字节守卫页数据不变）。

### 3. 测试、差分与门禁

- 新增 `crates/panopt-cpu/tests/float_vectors_avx512_opmask_arith.rs` 4 条（schema/digest、576 行逐行驱动、非法 #UD 矩阵、宽度边界/`k0` 可读写/EFLAGS 保持）；`opcode_coverage` 234→**236**（+2）；全量 debug / release 各 852→**860**。
- 差分 case 132→**133**（`avx512_opmask_arith`：1994 字节代码、12 个输出块覆盖 12 规范形态的 k0..k4 + EFLAGS ALU 位，复用 `AVX2_INTMUL_DATA` 2048 字节数据区，逐字节对齐真机同编码汇编，`vzeroall` 收尾）+ d48 两条（`differential::` 93→**95**）。
- Unicorn 2.1.4 不支持 VEX K 算术 → 桥白名单 22→**23**（`skipped 23 unicorn-unsupported`），可运行 case 仍 110；CI Gate 3h 同步（FVECT10..FVECT21、ADR 0057..0076），Gate 5e 增加 FVECT21 契约校验。

### 4. 版本与发布

- `Cargo.toml`/`Cargo.lock`/`release/PANOPT-REL1.json` 0.75.0→**0.76.0**；12 条 golden 零漂移；`panopt release --verify` → `ok:true`。

## [0.75.0] · 2026-12-28 · AVX-512 opmask 逻辑/测试指令族 + FVECT20 期望值表

### 1. 指令与语义（ADR 0075）

- `exec_vex_kl` 覆盖 VEX map=0F 的 7 个 opmask 逻辑/测试 opcode：三源 `KAND(0x41)` / `KANDN(0x42)` / `KOR(0x45)` / `KXOR(0x47)`（`L=1`，`VEX.vvvv=k3`、`ModRM.reg=k1(dst)`、`ModRM.rm=k2`）；单源/测试 `KNOT(0x44)` / `KORTEST(0x98)` / `KTEST(0x99)`（`L=0`、`vvvv=1111b`）；W/D/Q 16/32/64 位宽度矩阵按 GNU as / 真机核准。逻辑结果截断到 nbits 并零扩展，不写 EFLAGS；`KTEST`: `ZF=(k1&k2)==0`、`CF=((~k1)&k2)==0`；`KORTEST`: `ZF=(k1|k2)==0`、`CF=(k1|k2)==mask`。
- 真机核准 EFLAGS 细节：`KTEST`/`KORTEST` 清空全部 6 个 ALU 状态位（OF/SF/PF/AF/ZF/CF）后再写 ZF/CF，逻辑指令完全不改 EFLAGS；**`k0` 并非硬连线恒零**（Intel SDM 2.5.1.1：仅 EVEX 谓词位 `aaa=0` 表示「不掩码」，显式操作数可正常读写 `k0`），`exec_vex_kl` 与 FVECT20 / 差分 case 均覆盖 `k0` 读写。非法形态（L 错配、`pp/W` 错配、`map≠0F`、`vvvv≥8`、R/X/B 扩展、`mod≠3`）真机 #UD → 显式 Fault + `unsupported_opcodes` 留痕。

### 2. FVECT20 期望值表（`PANOPT-FVECT20`）

- `differential/float_vectors_avx512_opmask_logic.py` → `float_vectors_avx512_opmask_logic.json`：**672 行**（7 opcode × W/D/Q × 32 行），digest `0x23a3cb2af8073065`，行格式 `op|width|k1|k2|k3|kvals|expect|flags`（`k1/k2/k3` 含 k0，`kvals` 为 k0..k7 初值，`flags` 为 ZF/CF 位掩码 hex）；纯标准库离线工具。
- 独立 Python 位运算语义模型：`--verify bad=0`；`--host-probe` 真机精确编码 runner 逐行核对 **672/672 bad 0**（预置 `0x202|0x8d5` 全部 ALU 状态位，核对逻辑指令保留、KTEST/KORTEST 清空全部 ALU 位与 64 字节守卫页数据不变）；前期编码/宽度/非法形态扫描 1881 项 bad=0。

### 3. 测试、差分与门禁

- 新增 `crates/panopt-cpu/tests/float_vectors_avx512_opmask_logic.rs` 4 条（schema/digest、672 行逐行驱动、非法 #UD 矩阵、宽度截断/`k0` 可读写/EFLAGS 边界）；`opcode_coverage` 232→**234**（+2）；全量 debug / release 各 844→**852**。
- 差分 case 131→**132**（`avx512_opmask_logic`：3271 字节代码、21 个输出块覆盖 7 opcode × W/D/Q 的 k0..k4 + EFLAGS ALU 位，复用 `AVX2_INTMUL_DATA` 2048 字节数据区，逐字节对齐真机同编码汇编，首块 `KANDW` 目的取 `k0`，`vzeroall` 收尾）+ d48 两条（`differential::` 91→**93**）；`cpu-diff --verbose` `cases:132 steps:3035 diffs:0 equal:true`；`--inject` `cases:132 diffs:2773 equal:false`。
- Unicorn 2.1.4 不支持 VEX K 逻辑 → 桥白名单 21→**22**（`skipped 22 unicorn-unsupported`），可运行 case 仍 110，`--foreign` `cases:110 steps:884 diffs:0 equal:true`，严格档 3990 全 KnownNoise；CI Gate 3h 同步（FVECT10..FVECT20、ADR 0057..0075），Gate 5e 增加 FVECT20 契约校验。

### 4. 版本与发布

- `Cargo.toml`/`Cargo.lock`/`release/PANOPT-REL1.json` 0.74.0→**0.75.0**；12 条 golden 零漂移；`panopt release --verify` → `ok:true`。

## [0.74.0] · 2026-12-28 · EVEX 写掩码 {k1..k7} / 归零 {z} + KMOVW/KMOVD/KMOVQ + FVECT19 期望值表

### 1. 指令与状态（ADR 0074）

- `Cpu` / `BackendState` 新增 `kregs: [u64; 8]`（`k0..k7`），逐位纳入差分/见证；PFBT v1 可选 `k=` 字段向后兼容（旧轨迹缺省全 0）；`diff_state` 与 `diff_state_semantic` 均逐位比较 `kregs`。
- `exec_evex_fp_arith` 在既有 60 形态（24 打包 + 36 标量/广播）上接受 `EVEX.aaa=1..7` 与 `z=0/1`：`z=0` 合并（禁用 lane 保留目的旧值）、`z=1` 归零（禁用 lane 清零）；`aaa=0` 全 lane 启用，`z=1 且 aaa=0` 真机 #UD；标量掩码仅作用于低 32/64 位，`XMM[127:bits]` 恒取自 `EVEX.vvvv` 第一源；L=0 清 YMM 高半；k 寄存器与源向量、内存源不变，不写 EFLAGS。
- 新增 `exec_vex_kmov` 覆盖 `KMOVW/KMOVD/KMOVQ`（VEX.L=0，map=0F，op=90..93）：`0x90` `k←k/mem`、`0x91` `mem←k`、`0x92` `k←GPR`、`0x93` `GPR←k`，宽度矩阵 `(pp,W)` 与 `vvvv=1111b/L=0` 要求按真机逐项核准；写入 k 或 16/32 位 GPR 零扩展到 64 位；非法形态 #UD → 显式 Fault + `unsupported_opcodes` 留痕。
- **0.73.0 标定细化**：标量 `pp=2/3 且 b=1` 时仅内存源为真机 #UD，`b=1 且 mod=3` 寄存器源真机忽略 b 位（合法超子集）；解释器保留 fail-closed Fault + 报表行为不变，仅将寄存器源 Fault 文案改为「合法超子集」，避免误报真机非法。无执行语义错算，REG 仍 16 条。
- 真机黑盒标定（AMD EPYC 9K65）：`#UD`/合法扫描 6144 项 + 打包合并/归零 2400 项 + 标量合并/归零 384 项 + 广播合并/归零 672 项合法（另 96 项 `z=1,aaa=0` #UD）全部 **bad=0**；KMOV 编码/#UD/位宽语义逐项核准。

### 2. FVECT19 期望值表（`PANOPT-FVECT19`）

- `differential/float_vectors_avx512_fp_mask.py` → `float_vectors_avx512_fp_mask.json`：**2016 行**（36 形态 × `aaa=1..7` × `z=0/1` × 4 组 `kmask`），digest `0x8fb6da8749e8c062`，行格式 `op|l|kind|dst|reg|src|mem|aaa|kmask|z|expect|flags`；纯标准库离线工具。
- 独立 Python 精确有理数（`Fraction`）IEEE-754 RNE 语义模型：`--verify bad=0`；`--host-probe` 真机独立 `.s` 精确编码 runner 逐行核对 **2016/2016 bad 0**（断言 256 位目的/源向量、k0..k7、内存源与 EFLAGS 不变、L=0 YMM 高半清零）。

### 3. 测试、差分与门禁

- 新增 `crates/panopt-cpu/tests/float_vectors_avx512_fp_mask.rs` 4 条（2016 行逐行驱动、KMOV 全形态语义与非法 #UD、标量高位/归零/掩码合并边界）；`opcode_coverage.rs` +2 条（230→**232**），既有 0.72.0/0.73.0 负例移除「写掩码未实现」过时断言；全量 debug / release 各 836→**844**。
- 差分 case 130→**131**（`avx512_fp_mask_kmov`：1766 字节代码、24 个输出块覆盖 256 位 ymm0 + k1 + k2，复用 `AVX2_INTMUL_DATA` 2048 字节数据区，逐字节对齐真机同编码汇编，`vzeroall` 收尾）+ d48 两条（`differential::` 89→**91**）；`cpu-diff --verbose` `cases:131 steps:2779 diffs:0 equal:true`；`--inject` `cases:131 diffs:2233 equal:false`。
- Unicorn 2.1.4 不支持 EVEX/KMOV → 桥白名单 20→**21**（`skipped 21 unicorn-unsupported`），可运行 case 仍 110，`--foreign` `cases:110 steps:884 diffs:0 equal:true`，严格档 3990 全 KnownNoise；CI Gate 3h 同步（FVECT10..FVECT19、ADR 0057..0074），Gate 5e 增加 FVECT19 契约校验。

### 4. 版本与发布

- `Cargo.toml`/`Cargo.lock`/`release/PANOPT-REL1.json` 0.73.0→**0.74.0**；12 条 golden 零漂移；`panopt release --verify` → `ok:true`。

## [0.73.0] · 2026-12-28 · EVEX 标量 SS/SD + 内存源广播 {1toN} + FVECT18 期望值表

### 1. 指令（12 标量 + 24 广播 = 36 个形态，ADR 0073）

- `crates/panopt-cpu/src/x86.rs`：`exec_evex` 解码 `(pp,w)` 四路 PS/PD/SS/SD 并收口标量 `b=1`（#UD）与标量 `L=1`（合法超子集）；新增 `read_evex_narrow` 读取 4/8 字节窄源、`exec_evex_fp_arith` 统一 scalar / broadcast / packed 三条路径（替代 0.72.0 的 `exec_evex_packed_fp_arith`）。
- 标量 `SS`/`SD`（`pp=2,W=0 → p1=0x76`；`pp=3,W=1 → p1=0xF7`；`P2=0x08`，L=0）：6 opcode × 2 精度 = 12 形态，寄存器源 `0xC2` 或 `[rsi]` 内存源 `0x06`；仅写低 32/64 位，`XMM[127:bits]` 取自 `EVEX.vvvv` 第一源原样，YMM 高半清零。
- 内存源广播 `{1to4}`/`{1to2}`（PS `pp=0,W=0 → p1=0x74`；PD `pp=1,W=1 → p1=0xF5`；`P2=(L'L<<5)|0x18`）：6 opcode × 2 精度 × L=0/1 = 24 形态，从 `[rsi]` 读 4/8 字节广播至全部 lane；`L=0` 写 XMM 并清 YMM 高半；`b=1` 且 `mod=3` 寄存器源时真机忽略 b 位，按普通寄存器源打包执行。
- 真机黑盒标定（AMD EPYC 9K65，AVX-512F/VL/BW/DQ/CD 等）：148 项 #UD/合法扫描 + 96 项标量语义 + 96 项广播语义 = **340 项 bad=0**；`pp/W` 错配、`P1 bit2=0`、`L'L=11`、`z=1 且 aaa=0`、`map≠0F`、标量 `b=1`（寄存器或内存源）为真机 #UD → 显式 Fault + `unsupported_opcodes` 留痕；`P0≠0xF1`、`L'L=10`（ZMM）、`aaa≠0`、`z=1 且 aaa=1`、`V'=0`、标量 `L=1` 为真机合法但超子集 → 同样 fail-closed Fault + 报表留痕，不宣称 #UD；源向量与内存源不变、不写 EFLAGS。

### 2. FVECT18 期望值表（`PANOPT-FVECT18`）

- `differential/float_vectors_avx512_fp_scalar_bcast.py` → `float_vectors_avx512_fp_scalar_bcast.json`：**864 行**（36 形态 × 24 行），digest `0x680a686de5675a26`，行格式 `op|l|kind|dst|reg|src|mem|expect|flags`（较 FVECT17 新增 `dst` 固定目的初值以核验标量高位来自 `vvvv`）；纯标准库离线工具。
- 独立 Python 精确有理数（`Fraction`）IEEE-754 RNE 模型：`--verify bad=0`；`--host-probe` 真机独立 `.s` 精确编码 runner 逐行核对 **864/864 bad 0**（`PROT_NONE` 守卫页紧邻 64 字节数据区，断言源向量、内存源与 EFLAGS 不变、L=0 YMM 高半清零）。

### 3. 测试、差分与门禁

- 新增 `crates/panopt-cpu/tests/float_vectors_avx512_fp_scalar_bcast.rs` 4 条（864 行逐行驱动、18 组非法/越界形态 Fault + 报表、边界 disp8 广播/标量高位/dest 别名/b=1 寄存器源）；`opcode_coverage.rs` +2 条（228→**230**），既有 0.72.0 负例从「广播/标量未实现」更新为「标量 b=1 #UD / pp=2 W=1 #UD」；全量 debug / release 各 828→**836**。
- 差分 case 129→**130**（`avx512_fp_scalar_bcast` + 复用 `AVX2_INTMUL_DATA` 2048 字节、1406 字节代码、48 个输出块覆盖 12 标量 × 寄存器/内存源 + 24 广播，逐字节对齐真机同编码汇编，`vzeroall` 收尾）+ d48 两条（`differential::` 87→**89**）；`cpu-diff --verbose` `cases:130 steps:2523 diffs:0 equal:true`；`--inject` `cases:130 diffs:1978 equal:false`。
- Unicorn 2.1.4 不支持 EVEX → 桥白名单 19→**20**（`skipped 20 unicorn-unsupported`），可运行 case 仍 110，`--foreign` `cases:110 steps:884 diffs:0 equal:true`，严格档 3990 全 KnownNoise；CI Gate 3h 同步更新（FVECT10..FVECT18、ADR 0057..0073），Gate 5e 增加 FVECT18 契约校验。

### 4. 版本与发布

- `Cargo.toml`/`Cargo.lock`/`release/PANOPT-REL1.json` 0.72.0→**0.73.0**；12 条 golden 零漂移；`panopt release --verify` → `ok:true`。

## [0.72.0] · 2026-12-28 · EVEX 前缀解析 + AVX-512 128/256 位打包浮点算术 + FVECT17 期望值表

### 1. 指令（6 opcode × PS/PD × L=0/1 = 24 个形态，ADR 0072）

- `crates/panopt-cpu/src/x86.rs` 新增 `EvexPrefix`、`parse_evex`（`62 P0 P1 P2 op modrm`）、`exec_evex` 合法性收口与 `exec_evex_packed_fp_arith`；`exec_opcode` 新增 `0x62` 分派（EVEX 前叠加 REX/66/F2/F3 显式 Fault）。
- 精确编码 `62 F1 p1 p2 op modrm`：`map=0F（P0=0xF1）`、`p1=(w<<7)|((vvvv^0xF)<<3)|(1<<2)|pp`、`p2=(l<<5)|(1<<3)`（PS: `pp=0,W=0, p1=0x74`；PD: `pp=1,W=1, p1=0xF5`；L=0: `p2=0x08`，L=1: `p2=0x28`）；双源第一源 `EVEX.vvvv`、第二源 `ModRM.rm`（寄存器或内存源），复用 `fp_lane`/`fp_minmax_lane`/`read_xmm`/`read_ymm`。
- 覆盖 `VADDPS/PD`(58)、`VSUBPS/PD`(5C)、`VMULPS/PD`(59)、`VDIVPS/PD`(5E)、`VMINPS/PD`(5D)、`VMAXPS/PD`(5F)；IEEE-754 RNE、显式 NaN 传播与 x86 indefinite `0xFFC00000`/`0xFFF8000000000000`、min/max 遇 NaN 或双 ±0 返回源2 原样；`L=0` 写 XMM 并清 YMM 高半；源向量与内存源不变；不写 EFLAGS。
- 真机黑盒标定（AMD EPYC 9K65，AVX-512F/VL/BW/DQ/CD 等）：`pp/W` 错配、`P1 bit2=0`、`L'L=11`、`z=1 且 aaa=0`、`map≠0F` 为真机 #UD → 显式 Fault + `unsupported_opcodes` 留痕；`P0≠0xF1`、`L'L=10`（ZMM）、`aaa≠0`（写掩码）、`b=1`（广播）、`V'=0`、`pp=2/3`（标量）为真机合法但超出本子集 → 同样 fail-closed Fault + 报表留痕，不宣称 #UD；24 形态 × 寄存器/内存源 × 4 组向量共 **192 项语义矩阵 bad=0**。

### 2. FVECT17 期望值表（`PANOPT-FVECT17`）

- `differential/float_vectors_avx512_fp_arith.py` → `float_vectors_avx512_fp_arith.json`：**576 行**（24 形态 × 24 行，12 寄存器源 + 12 内存源），digest `0xd508369ba61d9d37`，行格式 `op|l|kind|reg|src|mem|expect|flags`；纯标准库离线工具。
- 独立 Python 精确有理数（`Fraction`）IEEE-754 RNE 模型生成（无双舍入，覆盖次正规、±0 符号、溢出到 ±inf、无效运算 indefinite、SNaN quiet、min/max NaN 直通）；`--verify bad=0`；`--host-probe` 真机独立 `.s` 精确编码 runner 逐行核对 **576/576 bad 0**（`PROT_NONE` 守卫页紧邻 64 字节数据区，断言源向量、内存源与 EFLAGS 不变、L=0 YMM 高半清零）。

### 3. 测试、差分与门禁

- 新增 `crates/panopt-cpu/tests/float_vectors_avx512_fp_arith.rs` 4 条（576 行逐行驱动、13 组非法/越界形态 Fault + 报表、边界 disp8/vvvv/目的别名/内存越界）；`opcode_coverage.rs` +2 条（226→**228**）；全量 debug / release 各 820→**828**。
- 差分 case 128→**129**（`avx512_fp_arith` + 复用 `AVX2_INTMUL_DATA` 2048 字节、1406 字节代码、48 个输出块覆盖 12 形态 × L=0/1 × 寄存器/内存源，逐字节对齐真机同编码汇编，`vzeroall` 收尾）+ d48 两条（`differential::` 85→**87**）；`cpu-diff --verbose` `cases:129 steps:2280 diffs:0 equal:true`；`--inject` `cases:129 diffs:1736 equal:false`。
- Unicorn 2.1.4 不支持 EVEX → 桥白名单 18→**19**（`skipped 19 unicorn-unsupported`），可运行 case 仍 110，`--foreign` `cases:110 steps:884 diffs:0 equal:true`，严格档 3990 全 KnownNoise；CI Gate 3h 同步更新（FVECT10..FVECT17、ADR 0057..0072）。

### 4. 版本与发布

- `Cargo.toml`/`Cargo.lock`/`release/PANOPT-REL1.json` 0.71.0→**0.72.0**；12 条 golden 零漂移；`panopt release --verify` → `ok:true`。

## [0.71.0] · 2026-12-28 · AVX2/SSE4.1 有符号/无符号整数极值族 + FVECT16 期望值表

### 1. 指令（8 opcode × L=0/1 = 16 个形态，ADR 0071）

- `exec_vex_0f38` 扩展 `(1, 0x38..=0x3f)` 进入 `exec_vex_avx2_minmax`，复用 `self.modrm` + `self.op_addr` 解码寄存器/内存源（disp8/disp32/RIP 相对内存源与 XMM/YMM 寄存器源）；`pp≠66` 显式 Fault + `unsupported_opcodes` 留痕。
- 双源第一源 `VEX.vvvv`、第二源 `ModRM.rm`。覆盖 `VPMINSB`(38)、`VPMINSD`(39)、`VPMINUW`(3A)、`VPMINUD`(3B)、`VPMAXSB`(3C)、`VPMAXSD`(3D)、`VPMAXUW`(3E)、`VPMAXUD`(3F)；逐 lane 有符号/无符号取最小/最大。`VEX.W` 忽略；`L=0` 写 XMM 并清 YMM 高半；源向量与内存源不变；不写 EFLAGS。

### 2. FVECT16 期望值表（`PANOPT-FVECT16`）

- `differential/float_vectors_avx2_minmax.py` → `float_vectors_avx2_minmax.json`：**384 行**（16 形态 × 24 行，12 寄存器源 + 12 内存源），digest `0x849c6fe2464c982b`，行格式 `op|l|kind|reg|src|mem|expect|flags`（`src`/`mem`/`expect` 为 256 位小端整数 hex，`flags` 恒 `-`）；纯标准库离线工具。
- 独立 Python 逐 lane 语义模型生成；`--verify` 通过；`--host-probe` 真机独立 `.s` 精确编码 runner 逐行核对 **384/384 bad 0**（`PROT_NONE` 守卫页紧邻 64 字节数据区，断言源向量、内存源与 EFLAGS 不变、L=0 YMM 高半清零）。

### 3. 测试、差分与门禁

- 新增 `crates/panopt-cpu/tests/float_vectors_avx2_minmax.rs` 4 条（384 行逐行驱动 + 非法形态 Fault + 报表 + 边界 disp/目的别名）；`opcode_coverage.rs` +2 条（224→**226**）；全量 debug / release 各 812→**820**。
- 差分 case 127→**128**（`avx2_minmax` + 复用 `AVX2_INTMUL_DATA` 2048 字节、926 字节代码、32 个输出块覆盖 8 opcode × L=0/1 × 寄存器/内存源，逐字节对齐真机同编码汇编，`vzeroall` 收尾）+ d48 两条（`differential::` 83→**85**）；`cpu-diff --verbose` `cases:128 steps:2037 diffs:0 equal:true`；`--inject` `cases:128 diffs:1494 equal:false`。
- Unicorn 2.1.4 不支持 AVX2 整数极值族 → 桥白名单 17→**18**（`skipped 18 unicorn-unsupported`），可运行 case 仍 110，`--foreign` `110/110` 语义档相等、严格档 3990 全 KnownNoise；CI Gate 3h 同步更新（FVECT10..FVECT16、ADR 0057..0071）。

### 4. 版本与发布

- `Cargo.toml`/`Cargo.lock`/`release/PANOPT-REL1.json` 0.70.0→**0.71.0**；12 条 golden 零漂移；`panopt release --verify` → `ok:true`。

## [0.70.0] · 2026-12-28 · AVX2 整数乘加/水平减法/符号/绝对值/舍入乘法 + FVECT15 期望值表

### 1. 指令（13 opcode × L=0/1 = 26 个形态，ADR 0070）

- `exec_vex_0f38` 扩展 `(1, 0x04..=0x0b | 0x1c..=0x1e | 0x28 | 0x40)` 进入 `exec_vex_avx2_intmul`，复用 `self.modrm` + `self.op_addr` 解码寄存器/内存源（disp8/disp32/RIP 相对内存源与 XMM/YMM 寄存器源）；`pp≠66` 与单源 `VEX.vvvv≠0` 显式 Fault + `unsupported_opcodes` 留痕。
- 双源第一源 `VEX.vvvv`、第二源 `ModRM.rm`；单源 `VEX.vvvv=0`、唯一源 `ModRM.rm`。覆盖 `VPMADDUBSW`(04)、`VPHSUBW`(05)、`VPHSUBD`(06)、`VPHSUBSW`(07)、`VPSIGNB`(08)、`VPSIGNW`(09)、`VPSIGND`(0A)、`VPMULHRSW`(0B)、`VPABSB`(1C)、`VPABSW`(1D)、`VPABSD`(1E)、`VPMULDQ`(28)、`VPMULLD`(40)。`VEX.W` 忽略；`L=0` 写 XMM 并清 YMM 高半；源向量与内存源不变；不写 EFLAGS。
- 真机精确编码标定纠正四处误区：`VPHSUBSW` 输入为 16 位有符号字相邻水平差（非 8 位字节，GCC intrinsics `_mm256_hsub_epi16`/`_mm256_hsubs_epi16` 交叉确认）；`VPMULHRSW` 舍入常量 `0x4000` 且结果取低 16 位**不饱和**；`VPABS*` 最低负值回绕为自身；`VPMULDQ` 仅取偶数 32 位 lane 有符号相乘到 64 位。

### 2. FVECT15 期望值表（`PANOPT-FVECT15`）

- `differential/float_vectors_avx2_intmul.py` → `float_vectors_avx2_intmul.json`：**624 行**（26 形态 × 24 行，12 寄存器源 + 12 内存源），digest `0x2c27a1e0c4ce2fb7`，行格式 `op|l|kind|reg|src|mem|expect|flags`（`src`/`mem`/`expect` 为 256 位小端整数 hex，`flags` 恒 `-`）；纯标准库离线工具。
- 独立 Python 逐 lane 语义模型生成；`--verify` 通过；`--host-probe` 真机独立 `.s` 精确编码 runner 逐行核对 **624/624 bad 0**（`PROT_NONE` 守卫页紧邻 64 字节数据区，断言源向量、内存源与 EFLAGS 不变、L=0 YMM 高半清零）。

### 3. 测试、差分与门禁

- 新增 `crates/panopt-cpu/tests/float_vectors_avx2_intmul.rs` 4 条（624 行逐行驱动 + 非法形态 Fault + 报表 + 边界 disp/目的别名）；`opcode_coverage.rs` +2 条（222→**224**，同步修正旧负例中被本版占用的 `0x08`/`0x06`，改用 `0x2B`/`0x0f2b`）；全量 debug / release 各 804→**812**。
- 差分 case 126→**127**（`avx2_intmul` + `AVX2_INTMUL_DATA` 2048 字节、1496 字节代码、52 个输出块覆盖 13 opcode × L=0/1 × 寄存器/内存源，逐字节对齐真机同编码汇编，`vzeroall` 收尾）+ d48 两条（`differential::` 81→**83**）；`cpu-diff --verbose` `cases:127 steps:1874 diffs:0 equal:true`；`--inject` `cases:127 diffs:1332 equal:false`。
- Unicorn 2.1.4 不支持 AVX2 整数乘加族 → 桥白名单 16→**17**（`skipped 17 unicorn-unsupported`），可运行 case 仍 110，`--foreign` `110/110` 语义档相等、严格档 3990 全 KnownNoise；CI Gate 3h 同步更新（FVECT10..FVECT15、ADR 0057..0070）。

### 4. 版本与发布

- `Cargo.toml`/`Cargo.lock`/`release/PANOPT-REL1.json` 0.69.0→**0.70.0**；12 条 golden 零漂移；`panopt release --verify` → `ok:true`。

## [0.69.0] · 2026-12-25 · AVX2 窄到宽符号/零扩展搬移 + FVECT14 期望值表

### 1. 指令（12 opcode × L=0/1 = 24 个合法形态，ADR 0069）

- `exec_vex_0f38` 扩展 `(1, 0x20..=0x25 | 0x30..=0x35)` 进入 `exec_vex_avx2_extend`，复用 `self.modrm` + `self.op_addr` 解码源操作数（disp8/disp32/RIP 相对内存源与 XMM 寄存器源）；`pp≠66` 与 `VEX.vvvv≠0` 显式 Fault + `unsupported_opcodes` 留痕。
- `VPMOVSXBW/BD/BQ/WD/WQ/DQ`（`0F38 20..25`）与 `VPMOVZXBW/BD/BQ/WD/WQ/DQ`（`0F38 30..35`）；VEX.W 忽略（W=0/1 语义等价）；`VEX.L` 决定目的 128/256 位与源字节数，符号扩展按 `in_bits` 符号位、零扩展高位清零；L=0 写 XMM 并清 YMM 高半；源向量与内存源不修改；不写 EFLAGS。
- 真机精确编码标定纠正三处误区：`0x2A/0x2B/0x38/0x39` 在 VEX map=2/pp=66 下分别是 `VMOVNTDQA`/`VPACKUSDW`/`VPMINSB`/`VPMINSd`，不是本族；`VPMOVSXBW` L=0 源宽为 8 字节（非 4 字节）；`VEX.W=1` 合法且语义不变。

### 2. FVECT14 期望值表（`PANOPT-FVECT14`）

- `differential/float_vectors_avx2_extend.py` → `float_vectors_avx2_extend.json`：**576 行**（24 形态 × 24 行，12 寄存器源 + 12 内存源），digest `0xfa9e45823f84c05f`，行格式 `op|l|kind|reg|src|mem|expect|flags`（`src`/`mem`/`expect` 为 256 位小端整数 hex，`flags` 恒 `-`）。
- 独立 Python 逐 lane 语义模型生成；`--verify` 通过；`--host-probe` 真机逐行核对 **576/576 bad 0**（`PROT_NONE` 守卫页紧邻 64 字节数据区，断言源向量与内存源不变、EFLAGS 不变、L=0 YMM 高半清零）。

### 3. 测试、差分与门禁

- 新增 `crates/panopt-cpu/tests/float_vectors_avx2_extend.rs` 4 条（576 行逐行驱动 + 非法形态 Fault + 报表 + 边界 disp/目的别名）；`opcode_coverage.rs` +2 条（220→**222**）；全量 debug / release 各 796→**804**。
- 差分 case 125→**126**（`avx2_extend` + `AVX2_EXTEND_DATA` 2048 字节、1142 字节代码、48 个输出块覆盖 12 opcode × L=0/1 × 寄存器/内存源，逐字节对齐真机同编码汇编，`vzeroall` 收尾）+ d48 两条（`differential::` 79→**81**）；`cpu-diff --verbose` `cases:126 steps:1618 diffs:0 equal:true`；`--inject` `cases:126 diffs:1077 equal:false`。
- Unicorn 2.1.4 不支持 AVX2 窄到宽扩展搬移 → 桥白名单 15→**16**（`skipped 16 unicorn-unsupported`），可运行 case 仍 110，`--foreign` 110/110 语义档相等、严格档 3990 全 KnownNoise；CI Gate 3h 同步更新。

### 4. 版本与发布

- `Cargo.toml`/`Cargo.lock`/`release/PANOPT-REL1.json` 0.68.0→**0.69.0**；12 条 golden 零漂移；`panopt release --verify` → `ok:true`。

## [0.68.0] · 2026-12-25 · AVX2 256 位掩码加载/存储 + FVECT13 期望值表

### 1. 指令（12 个合法形态，ADR 0068）

- `exec_vex_0f38` 扩展 `(1, 0x2c|0x2d|0x2e|0x2f|0x8c)` 进入 `exec_vex_avx2_maskmov`，复用 `self.modrm` + `self.op_addr` 解码内存源（disp8/disp32/RIP 相对），寄存器形式（mod=3）显式 Fault + `unsupported_opcodes` 留痕。
- `VPMASKMOVD/Q`（0F38 8C W=0/1 × L=0/1）与 `VMASKMOVPS/PD` load/store（0F38 2C/2D/2E/2F W=0 × L=0/1）；32 位 lane 掩码位 bit31、64 位 lane 掩码位 bit63；L=0 load 写 XMM 并清 YMM 高半，不写 EFLAGS。
- 真机黑盒标定（`PROT_NONE` 守卫页验证禁用 lane 无访存）：**load 禁用 lane 清零目的对应 lane**（与 gather 保留 dst 原值相反），store 禁用 lane 保留内存；源/掩码向量不变；浮点形态 W=1 与 pp≠66 真机 #UD → 显式 Fault + 报表。

### 2. FVECT13 期望值表（`PANOPT-FVECT13`）

- `differential/float_vectors_avx2_maskmov.py` → `float_vectors_avx2_maskmov.json`：**288 行**（12 个合法形态 × 24 行，定向覆盖全启用/全禁用锚点/交替/仅最高 lane 与噪声低 mask 位），digest `0x355b5c1a47e80e8d`，行格式 `op|kind|reg|mask|mem|expect|expect_mem|flags`（`mem`/`expect_mem` 为 64 字节内存小端整数 hex，`kind` 为 `load`/`store`，`flags` 恒 `-`）。
- 独立 Python 逐 lane 语义模型生成；`--verify` 通过；`--host-probe` 真机逐行核对 **288/288 bad 0**（同时断言掩码向量不变、64 字节内存精确一致、EFLAGS 不变，内联守卫页确认禁用 lane 无访存）。

### 3. 测试、差分与门禁

- 新增 `crates/panopt-cpu/tests/float_vectors_avx2_maskmov.rs` 4 条（288 行逐行驱动 + 7 种非法形态 Fault + 报表 + 越界/disp8/mask 别名边界）；`opcode_coverage.rs` +2 条（218→**220**）；全量 debug / release 各 788→**796**。
- 差分 case 124→**125**（`avx2_maskmov` + `AVX2_MASKMOV_DATA` 1280 字节，24 个输出块覆盖 12 个合法形态 × 全启用/交替 mask，逐字节对齐真机同编码汇编，`vzeroall` 收尾）+ d48 两条（`differential::` 77→**79**）；`cpu-diff --verbose` `cases:125 steps:1423 diffs:0 equal:true`；`--inject` `equal:false`。
- Unicorn 2.1.4 不支持 AVX2 掩码移动 → 桥白名单 14→**15**（`skipped 15 unicorn-unsupported`），可运行 case 仍 110，`--foreign` 110/110 语义档相等、严格档 3990 全 KnownNoise；CI Gate 3h 同步更新。

### 4. 版本与发布

- `Cargo.toml`/`Cargo.lock`/`release/PANOPT-REL1.json` 0.67.0→**0.68.0**；12 条 golden 零漂移；`panopt release --verify` → `ok:true`。

## [0.67.0] · 2026-12-25 · AVX2 256 位 gather + FVECT12 期望值表

### 1. 指令（8 个 VSIB 变体 × L=0/1，ADR 0067）

- `exec_vex_0f38` 扩展 `(1, 0x90 | 0x92)` 进入 `exec_vex_avx2_gather`，新增专用 VSIB 解码（ModRM + SIB + disp8/disp32，scale=4/8）；非法形态显式 Fault + `unsupported_opcodes` 留痕。
- `VPGATHERDD/QD/DQ/QQ`（0F38 90 W=0/1 scale=4/8）与 `VGATHERDPS/QPS/DPD/QDPD`（0F38 92 W=0/1 scale=4/8）；W 决定 32/64 位数据 lane 与 mask 位（bit31/bit63），L=0 写 XMM 并清 YMM 高半，不写 EFLAGS。
- 真机黑盒标定：`ModRM.reg`=dst/mask-dest、`VEX.vvvv`=mask 源、VSIB.index=索引向量；索引 lane 恒 32 位零扩展（第 i 个数据 lane 取第 i 个 32 位索引 lane），地址=`base+disp+scale*index`；仅 mask 符号位为 1 的 lane 读内存，禁用 lane 保留 dst 且抑制越界索引；gather 后 mask 向量清零（含 dst 与 mask 同寄存器情形）；`0x91/0x93` 真机 #UD → fail-closed。

### 2. FVECT12 期望值表（`PANOPT-FVECT12`）

- `differential/float_vectors_avx2_gather.py` → `float_vectors_avx2_gather.json`：**384 行**（16 个 op×L 变体 × 24 行，定向覆盖全启用/全禁用/交替 mask/仅最高 lane 与禁用 lane 越界索引），digest `0xe03c6c5ca49e7113`，行格式 `op|dst|idx|mask|mem|expect|expect_mask|flags`（`mem` 为 64 字节内存源小端整数 hex，`expect_mask` 恒全 0，`flags` 恒 `-`）。
- 独立 Python 逐 lane 语义模型生成；`--verify` 通过；`--host-probe` 真机逐行核对 **384/384 bad 0**（同时断言索引向量不变、mask 向量清零、EFLAGS 不变）。

### 3. 测试、差分与门禁

- 新增 `crates/panopt-cpu/tests/float_vectors_avx2_gather.rs` 4 条（384 行逐行驱动 + 10 种非法形态 Fault + 报表 + 越界/disp8/mask 别名边界）；`opcode_coverage.rs` +2 条（216→**218**）；全量 debug / release 各 780→**788**。
- 差分 case 123→**124**（`avx2_gather` + `AVX2_GATHER_DATA` 800 字节，16 个输出块覆盖 8 个形态族 × L=0/1 含交替 mask，逐字节对齐真机同编码汇编，`vzeroall` 收尾）+ d48 两条（`differential::` 75→**77**）；`cpu-diff --verbose` `cases:124 steps:1300 diffs:0 equal:true`；`--inject` `equal:false`（diffs=761）。
- Unicorn 2.1.4 不支持 VSIB gather → 桥白名单 13→**14**（`skipped 14 unicorn-unsupported`），可运行 case 仍 110，`--foreign` 110/110 语义档相等、严格档 3990 全 KnownNoise；CI Gate 3h 同步更新。

### 4. 版本与发布

- `Cargo.toml`/`Cargo.lock` 0.66.0→**0.67.0**；`release/PANOPT-REL1.json` 重生成（仅 version/generator 变化，`golden_digest=0x34c07b816b4d3943` 12 条 golden 零漂移）；`panopt release --verify` → `ok:true`。

## [0.66.0] · 2026-12-25 · AVX2 256 位变量移位 + FVECT11 期望值表

### 1. 指令（5 个 opcode × L=0/1，ADR 0066）

- `exec_vex_0f38` 扩展 `(1, 0x45..=0x47)` 进入 `exec_vex_avx2_varshift`，统一校验 `pp=66` 与
  `VPSRAVD W=0`（非法形态 Fault + `unsupported_opcodes` 留痕）；新增纯函数 `avx2_varshift_128`。
- `vvvv=data`、`rm=count`（寄存器或内存源），W 决定 32/64 位 lane，L=0 写 XMM 并清 YMM 高半，
  所有形态不写 EFLAGS。覆盖 `VPSLLVD/Q`（0F38 47 W=0/1）、`VPSRLVD/Q`（0F38 45 W=0/1）、
  `VPSRAVD`（0F38 46 W=0）。
- 真机黑盒标定：左移/逻辑右移 count ≥ lane bits 结果为 0（不做硬件 count 截断）；
  算术右移等效 count = `min(count, bits-1)`（负数符号位填满、正数归 0）；400 组随机模型核准 0 失配。

### 2. FVECT11 期望值表（`PANOPT-FVECT11`）

- `differential/float_vectors_avx2_varshift.py` → `float_vectors_avx2_varshift.json`：**480 行**
  （10 个 op×L 变体 × 48 行，定向覆盖 count 0/1/bits−1/bits/bits+1 与负数 data），
  digest `0x27d966d6404e6624`，行格式 `op|a|b|imm|expect|flags`（`imm`/`flags` 恒为 `-`）。
- 独立 Python 逐 lane 模型生成；`--verify` 通过；`--host-probe` 真机逐行核对 **480/480 bad 0**
  （并断言源寄存器未变与 EFLAGS 不变）。

### 3. 测试、差分与门禁

- 新增 `crates/panopt-cpu/tests/float_vectors_avx2_varshift.rs` 4 条（480 行逐行驱动 + 7 种非法形态
  Fault + 报表 + 内存源跨页 Fault 与 L=0 清高半）；`opcode_coverage.rs` +2 条（214→**216**）；
  全量 debug / release 各 772→**780**。
- 差分 case 122→**123**（`avx2_varshift` + `AVX2_VSHIFT_DATA` 0x260 字节，10 个输出块覆盖全部
  5 个 opcode × L=0/1 含内存 count 源，逐字节对齐真机同编码汇编）+ d47 两条（`differential::` 73→**75**）；
  `cpu-diff --verbose` `cases:123 steps:1217 diffs:0 equal:true`；`--inject` `equal:false`（diffs=679）。
- Unicorn 2.1.4 执行 2 步即停 → 桥白名单 12→**13**（`skipped 13 unicorn-unsupported`），
  可运行 case 仍 110，`--foreign` 110/110 语义档相等、严格档 3990 全 KnownNoise；CI Gate 3h 同步更新。

### 4. 版本与发布

- `Cargo.toml`/`Cargo.lock` 0.65.0→**0.66.0**；`release/PANOPT-REL1.json` 重生成（仅 version/generator
  变化，`golden_digest=0x34c07b816b4d3943` 12 条 golden 零漂移）；`panopt release --verify` → `ok:true`。

## [0.65.0] · 2026-12-25 · AVX2 256 位整数洗牌/广播/混合 + FVECT10 期望值表

### 1. 指令（10 个形态族，ADR 0065）

- `exec_vex_0f38` 扩展 `(1, 0x36 | 0x58 | 0x59 | 0x5a | 0x78 | 0x79)`，`exec_vex_0f3a` 扩展
  `(1, 0x00 | 0x02 | 0x46)`，统一进 `exec_vex_avx2_perm`（pp=66，L/W/vvvv 与来源强校验，
  非法形态 Fault + `unsupported_opcodes` 留痕）；`read_vex_bytes` 扩到 1/2/4/8/16 字节，
  新增 `avx2_vpermd`/`avx2_vpermq`/`avx2_vperm2i128`/`avx2_vpblendd_128`/`avx2_broadcast` 五个纯函数。
- 覆盖 `VPERMD`（0F38 36，data=rm、idx=vvvv、每 dword 取 `idx&7`）、`VPERMQ`（0F3A 00，
  vvvv=0、W 任意、源=rm 全 256 位 4 个 qword、低半 `imm[3:0]` 高半 `imm[7:4]`）、
  `VPERM2I128`（0F3A 46，`imm[3]`/`[7]` 清零、`imm[1:0]`/`[5:4]` 选择）、
  `VPBLENDD`（0F3A 02，逐 dword `imm8[i]=1` 取 rm、高半 `imm>>4`）、
  `VPBROADCASTB/W/D/Q`（0F38 78/79/58/59，寄存器或等宽内存源）、
  `VBROADCASTI128`（0F38 5A，仅 L=1 内存 m128）共 10 个形态族。
- 编码由 GNU as 精确汇编反汇编核准；语义由宿主 mmap 执行器 + 独立 `.s` 逐族黑盒枚举标定。
  特别标定：`VPERMD` 与 0.64.0 `VPERMILPS` 寄存器形式**操作数角色相反**；`VPERMQ` 从整个
  256 位源选择而非每半独立；`VPERMQ` W=0/1 真机等价。

### 2. FVECT10 期望值表（`PANOPT-FVECT10`）

- `differential/float_vectors_avx2_perm.py` → `float_vectors_avx2_perm.json`：**552 行**，
  digest `0x0c2dd092820303f5`，行格式 `op|a|b|imm|expect|flags`（`a`=vvvv、`b`=rm 或内存源、flags 恒 `-`）。
- 独立 Python 逐 lane 模型生成；`--verify` 通过；`--host-probe` 真机逐行核对 **552/552 bad 0**。

### 3. 测试、差分与门禁

- 新增 `crates/panopt-cpu/tests/float_vectors_avx2_perm.rs` 4 条（552 行逐行驱动 + 12 种非法形态
  Fault + 报表 + 内存源跨页 Fault + `VPERMQ` W=0 等价）；`opcode_coverage.rs` +2 条
  （212→**214**）；全量 debug 764→**772**。
- 差分 case 121→**122**（`avx2_int_perm` + `AVX2_INT_DATA` 0x200 字节，10 个形态族全入链、
  10 个输出块逐字节对齐真机同编码汇编）+ d46 两条（`differential::` 71→**73**）；
  `cpu-diff --verbose` `cases:122 steps:1191 diffs:0 equal:true`；`--inject` `equal:false`（diffs=654）。
- Unicorn 2.1.4 执行 2 步即停（6 处差异）→ 桥白名单 11→**12**（`skipped 12 unicorn-unsupported`），
  可运行 case 仍 110，`--foreign` 110/110 语义档相等、严格档 3990 全 KnownNoise；CI Gate 3h 同步更新。

### 4. 版本与发布

- `Cargo.toml`/`Cargo.lock` 0.64.0→**0.65.0**；`release/PANOPT-REL1.json` 重生成（仅 version/generator
  变化，`golden_digest=0x34c07b816b4d3943` 12 条 golden 零漂移）；`panopt release --verify` → `ok:true`。

## [0.64.0] · 2026-12-25 · AVX VEX 0F38/0F3A 浮点洗牌/广播/混合/测试 + FVECT9 期望值表

### 1. 指令（14 个形态族，ADR 0064）

- `exec_vex_avx` 打通 VEX map=3（0F3A）；`exec_vex_0f38` 扩展 `0x0c/0x0d/0x0e/0x0f/0x18..=0x1a`，
  新增 `exec_vex_0f3a` 覆盖 `0x04/0x05/0x06/0x0c/0x0d/0x18/0x19`，两 map 统一进
  `exec_vex_perm_ext`（pp=66、W=0；非法形态 Fault + `unsupported_opcodes` 留痕）。
- 覆盖 `VPERMILPS/PD` 寄存器与 imm8 形式、`VTESTPS/PD`、`VBROADCASTSS/SD/F128`、
  `VPERM2F128`、`VBLENDPS/PD`、`VINSERTF128/VEXTRACTF128` 共 14 个形态族（XMM 与 YMM 两档）。
- 语义全部经 GNU as 精确编码 + 真机黑盒探针标定：VPERMILPS/PD reg 的 `data=vvvv, idx=rm`
  （PS 取 `idx&3`、PD 取 `(idx>>1)&1`）；VTEST 的 `vvvv=0` 与 CF/ZF 公式且不写目的；
  VPERMILPS ymm 每半复用 imm8 的 4 个 2-bit 选择子，VPERMILPD ymm 的 4 个 64 位 lane 用
  `imm8[3:0]`（高半传 `imm>>2`）；VBLENDPS/PD 高半用紧接的 `128/bits` 位；VEXTRACTF128
  源=`ModRM.reg`、目的=`ModRM.rm`。840 组随机样本独立模型 `checked 840 bad 0`。
- 新增 `read_src_vex`、`read_vex_bytes` 与 6 个 128 位单半纯函数，256 位形态对低/高两半各调一次；
  不改 `BackendState`/PFBT 字段，不引入 u256。

### 2. FVECT9 期望值表（`PANOPT-FVECT9`）

- `differential/float_vectors_avx_perm.py` → `float_vectors_avx_perm.json`：**448 行**，
  digest `0x6ece76cdb27d6218`，行格式 `op|a|b|imm|expect|flags`（`CF,ZF` 或 `-`）。
- 独立 Python 逐 lane 模型生成；`--verify` 通过；`--host-probe` 独立 `.s` 精确编码 mmap 执行器
  逐行核对 256 位结果、CF/ZF 与 OF/SF/AF/PF 清零，`checked 448 bad 0`。

### 3. 测试、差分与门禁

- 新增 `crates/panopt-cpu/tests/float_vectors_avx_perm.rs` 4 条（448 行逐行驱动 + 锚点 +
  9 种非法形态 + 内存源/跨页）；`opcode_coverage.rs` +2 条；全量 debug 756→**764**。
- 差分 case 120→**121**（`avx_vex_perm_ext` + `PERM_EXT_DATA` 0x260 字节，14 个形态族全入链，
  12 个输出块 + CF/ZF 逐字节对齐真机汇编）；d45 两条（`differential::` 69→**71**）；
  `cpu-diff --verbose` `cases:121 steps:1165 diffs:0 equal:true`；`--inject` `equal:false`。
- Unicorn 2.1.4 实测执行 2 步即停（与解释器 6 处差异）→ 桥白名单 10→**11**
  （`skipped 11 unicorn-unsupported`），可运行 case 仍 110，`--foreign` 110/110 语义档相等、
  严格档 3990 全 KnownNoise；CI Gate 3h 同步更新。

### 4. 版本与发布

- `Cargo.toml`/`Cargo.lock` 0.63.0→**0.64.0**；`release/PANOPT-REL1.json` 重生成（仅 version/generator
  变化，`golden_digest=0x34c07b816b4d3943` 12 条 golden 零漂移）；`panopt release --verify` → `ok:true`。


## [0.63.0] · 2026-12-25 · FMA3 YMM（VEX.256 打包）+ FVECT8 期望值表

### 1. 指令（FMA3 的 256 位形态，ADR 0063）

- `exec_vex` 不再对 FMA3 的 `L=1` 一刀切 Fault；`exec_vex_fma3_parsed` 支持打包形态的 YMM（VEX.256）：
  dst/vvvv 读 `(xmm, ymm_hi)`、rm 走 32 字节 `read_ymm`（寄存器/内存，不要求对齐），低/高两半各调一次
  纯函数 `fma_packed_128`（0.57.0/0.58.0 的 128 位行为逐字不变，只是把 lane 循环抽出复用）。
- 覆盖 36 个打包形态：`VFMADD/VFMSUB/VFNMADD/VFNMSUB/VFMADDSUB/VFMSUBADD` × 132/213/231 × PS/PD（W=0/1）。
- **标量形态 + L=1 是 #UD**（SDM：标量 VEX 指令要求 L=0）→ 显式 Fault + `unsupported_opcodes` 记 `0x0f00|op`，
  且在触碰任何内存/寄存器之前拒绝（fail-closed）。
- 语义口径不变（0.57.0/0.58.0 已定稿）：单舍入 RNE（纯整数 FMA 内核）、NaN 按语义操作数 (a→b→c) 取第一个并 quiet、
  0×inf / inf−inf → x86 负 indefinite、VFMADDSUB 偶 lane 减/奇 lane 加、VFMSUBADD 反之。

### 2. 期望值表 PANOPT-FVECT8

- 新增 `differential/float_vectors_fma256.py` → `differential/float_vectors_fma256.json`：**2016 行**
  （36 形态 × 56 向量 = 34 条步长旋转 + 9 条特殊 + 13 条全非 NaN 旋转），行 `op|a|b|c|expect` 各 64 hex
  （256 位 = 8×f32 / 4×f64 小端 lane），digest `0x2fb2bfd835decafd`；期望值复用 FVECT3 的 Python `fractions`
  精确有理数单舍入 + SDM NaN/无效规则，逐 lane 独立算。
- 宿主 libm `fma/fmaf` 交叉验证：`--host-probe` checked **497** / bad 0（其余含 NaN 的行由真机复核）。
- **真机复核**：gcc `-mfma` 汇编（独立 .s：`dst=ymm0 / rm=ymm1 / vvvv=ymm2`，编码与解释器逐字节相同）对
  **2016/2016 行**逐字节一致。注意：**不能拿 intrinsics 直调当准** —— 编译器可自行改选 132/213/231 编码
  （数学等价但 NaN 符号/优先级随编码而变），本沙箱实测会给出 8 处假失配。
- 新增 `crates/panopt-cpu/tests/float_vectors_fma256.rs` 6 条：schema/digest/锚点（fmsub 符号、零符号、0×inf、
  sNaN→qNaN、max×max 溢出）、全量 2016 行驱动（并验源寄存器两半不被踩）、标量+L=1 Fault 与报表、
  内存操作数 32 字节读（两半取不同值）、跨页 32 字节读 Fault、in-place（dst=rm=vvvv）。

### 3. 差分与 CI

- 差分 case 119→**120**（`fma3_ymm_packed`，新 `FMA256_DATA` 512 字节 = 6 个输入块 + 3 个输出块：
  `vfmadd132ps` A*B+C、`vfmaddsub213pd` E*D±E、`vfmadd132ps`（vvvv=SNaN → quiet）+ `vzeroall`）；
  `CASES` 120、`panopt.rs` 断言 120 与 usage 文案；d44 两条（篡改 `ymm_hi[0]` 必抓 / 三个输出块 u128 锚点）；
  `differential::` 67→**69**；`cpu-diff --verbose` `cases:120 steps:1133 diffs:0 equal:true`。
- Unicorn 2.1.4 对 VEX FMA3 报 `UC_ERR_INSN_INVALID` → 桥白名单 9→**10**（+ `fma3_ymm_packed`），
  stderr `skipped 10 unicorn-unsupported`；真后端差分仍 **110/110** 语义档相等（120−10=110）、
  严格档 3990 全 KnownNoise；CI Gate 3h 增 `! grep '^CASE fma3_ymm_packed'`、skipped 10 文案与注释 0.63.0 段。
- `opcode_coverage` 仍 **210**（旧负例「L=1 一律 Fault」更新为「标量+L=1 Fault、打包 L=1 可执行」）；全量 748→**756**。

### 4. 边界（如实登记）

- WP3.7 整体未达成：AVX 仍为 VEX.128 + VEX.256 子集（AVX2 专属 256 位整数 / gather / permil / test / broadcast /
  extract 未做）、FMA3 仅有 XMM 与 YMM 的打包形态（无标量 YMM，EVEX/AVX-512 未做）、x87 仍为子集；
  M3 3/8；AC-11 ⚠️；**FMA3 / x87 / AVX 无 Unicorn 真后端**（FVECT3/FVECT4/FVECT8 独立期望值源）。
- 无新增 `REG-NNN`（0.63.0 未发现实现缺陷；FVECT8 与真机同编码汇编 2016/2016 一致，含 NaN 符号与优先级边界）。

## [0.62.0] · 2026-12-25 · AVX VEX.256（YMM 高半读写）

### 1. 指令（VEX.256 / L=1，ADR 0062）

- **不再一刀切拒绝 L=1**：`exec_vex` 去掉「L=1 一律 Fault」；FMA3（map=2, pp=66, 0x96..=0xBF）的 L=1
  形态仍 Fault + `unsupported_opcodes`；其余进 `exec_vex_avx` → `exec_vex_0f` 开头 `if vex.l` 转
  `exec_vex_0f_256`（新）。YMM 语义：YMM =（低 128 = `xmm[i]`，高 128 = `ymm_hi[i]`）两个 u128，
  不引入 u256 新类型。
- **0F map 256 位形态**：`VZEROALL`（`C5 FC 77`，清 `xmm` 与 `ymm_hi` 两组 16 个）；
  `VMOVDQU/DQA/APS/UPS`（6F/7F、28/29，整 256 位搬移，`read_ymm`/`write_ymm` 读 32 字节含 RipRel）；
  `VADD/VSUB/VMUL/VDIV/VSQRT` × PS/PD（58/5C/59/5E/51，pp 0/1；pp 2/3 标量 → Fault）；
  `VAND/VANDN/VOR/VXOR`（54..57）；`VMIN/VMAX`（5D/5F）；`VCMP`（C2 imm8）；`VCVT*` 5A/5B/E6；
  `VPSHUFD/PSHUFHW/PSHUFLW`（70，pp=66/F3/F2）；`VSHUFPS/PD`（C6）；其余 → `exec_vex_int_op_256`。
- **0F38 map**：`VPSHUFB ymm`（pp=66, 0x00, L=1）——每 128 位半独立查自己半的表。
- **整数 256 位（前缀 66 的整数 XMM 全部）**：`exec_vex_int_op_256` 与纯值函数 `vex_int_eval_128`
  （覆盖 0.61.0 的约 66 个整数 opcode：饱和加减、加减、位逻辑、乘/平均、归约、极值/比较、寄存器计数移位、
  PACK/UNPACK）；`exec_vex_imm_shift_256`（71/72/73 每半独立，借 128 位 body 临时写 0 号寄存器后读回）。
- 未实现的 256 位 opcode：`unsupported_opcodes.insert(0x0f00 | op)` + Fault。
- **修复 0.62.0 内两处自发现缺陷**：
  (a) `parse_vex` 的 rex 计算 `((!r & 1) << 2) | …` 回归（0.61.0 clippy 清理误改），改为
      `((r ^ 1) << 2) | ((x ^ 1) << 1) | (b ^ 1)`；
  (b) `exec_vex_imm_shift_256` 借 0 号寄存器做 128 位 body 时未恢复 `xmm[0]`，会把 YMM0 低半写坏 —
      改为进入前 `saved0`、结束（含 Fault 路径）恢复。

### 2. 语义与验证

- **真机锚点**（本沙箱 CPU 支持 AVX）：`gcc -mavx2` 汇编器录入 16 条 VEX.256 编码并与 `objdump` 核对；
  真机 intrinsics（C）复核 `avx_vex256_fp` 六个结果块（vaddps/vsubps/vminps/vmaxps/vpsllw/vandnps）逐字节一致。
- **差分 case 118→119**：`avx_vex256_fp`（新 `AVX256_DATA` 512 字节：A/B/P/Q 四个 32 字节输入 +
  6 个 32 字节输出区，互不重叠）；`CASES` 119、`panopt.rs` 断言 119 与 usage 文案；
  d43 三条（篡改 `ymm_hi[2]` 必抓 / 篡改 `xmm[0]` 必抓 / 六个结果块 u128 锚点 + vzeroall 清空）；
  `differential::` 64→**67**。
- **Unicorn**：2.1.4 的 `reg_read(YMM0..15)` 返回 256 位垃圾（实测 `sse2_pshufb` 的 `ymm_hi[0]` 读出堆地址
  0x55b5…，VEX.128 清零 YMM 高半的语义读不出来）→ 桥白名单 8→**9**（+ `avx_vex256_fp`），
  stderr `skipped 9 unicorn-unsupported`；真后端差分仍 **110/110** 语义档相等、严格档 3990 全 KnownNoise
  （runnable = 119 − 9 = 110 不变）；CI Gate 3h 增 `! grep '^CASE avx_vex256_fp'` 与 skipped 9 文案。
- 新增 `crates/panopt-cpu/tests/vex256.rs` 11 条（vmovdqu 往返、vaddps/vaddpd、vpmaddwd、vpshufd、vcmpps、
  vpsllw imm、vpshufb、vzeroupper/vzeroall、vzeroupper 只清高半、标量 L=1 非法 Fault）。
- **边界（如实登记）**：WP3.7 整体未达成（VEX.256 只覆盖 0.61.0 的 128 位 opcode 集合的 256 位形态，
  `VCVT*` 256 位形态仅在 `exec_vex_0f_256` 内的 5A/5B/E6 三类；EVEX/AVX-512、FMA3 256、VEX.256 标量
  （本来不存在）后向兼容）；M3 3/8；AC-11 ⚠️；**AVX 无 Unicorn 真后端**（AVX/FMA3/x87 与 0.61.0 相同）；
  **无 FVECT8 期望值表**（VEX.256 的正确性由 `vex256.rs` 11 条 + `avx_vex256_fp` case 的 d43 锚点
  + 真机 gcc 复核保证；FVECT7 510 行仅覆盖 VEX.128）；无新增 `REG-NNN`。

## [0.61.0] · 2026-12-24 · AVX VEX.128 子集 + FVECT7 期望值表

### 1. 指令（VEX 前缀 + AVX VEX.128 子集，ADR 0061）

- **VEX 前缀**：`C5 [R vvvv L pp]`（隐含 map=1、W=0、X/B=1）；`C4 [R X B mmmmm] [W vvvv L pp]`（map 1/2/3）；
  R/X/B/vvvv 为反转位；`L=1`（256 位）一律 Fault + `unsupported_opcodes` 记 `0x0f00|op`（含 VZEROALL `C5 FC 77`）；
  VEX 前有 REX/66/F2/F3 → Fault；map=2 本版仅 `0F38 00` VPSHUFB，map=3 → Fault；FMA3 走 0.57/0.58 既有路径。
- **状态**：`Cpu` 新增 `ymm_hi: [u128; 16]`（VEX.128 写满 XMM 时清零、`VZEROUPPER` 清空）与 `vex_vvvv: u8`；
  `BackendState` 增 `ymm_hi`（语义/严格都比）与 `vex_vvvv`（仅严格档）；PFBT v1 `STATE` 增可选 `ymm=`、`vvvv=`（缺省 0，向后兼容）。
- **搬移**：`VMOVAPS/UPS`（28/29）、`VMOVDQA/DQU`（6F/7F pp=66/F3）、`VMOVD/VQ`（6E/7E）、`VMOVQ`（F3 7E）、
  `VMOVSS/SD`（10/11 F3/F2，reg-reg 高半取 vvvv、mem 高半清零）。
- **浮点**：`VADD/VSUB/VMUL/VDIV/VSQRT` × PS/PD/SS/SD（58/5C/59/5E/51，pp 0/1/2/3；标量高 96/64 位取 vvvv、SQRT 单源 rm）；
  `VAND/VANDN/VOR/VXOR` × PS/PD（54..57，`VANDN = ~vvvv & rm`）；`VMIN/VMAX` × PS/PD/SS/SD（5D/5F，任一源 NaN 或同为零 → rm）；
  `VCMP` × PS/PD/SS/SD（C2 + imm8，低 3 位谓词，lane 全 1/全 0，标量高半取 vvvv）；`VUCOMISS/SD`、`VCOMISS/SD`（2E/2F）。
- **转换**：`VCVTPS2PD/PD2PS/SS2SD/SD2SS`（5A）、`VCVTDQ2PS/PS2DQ/TTPS2DQ`（5B）、`VCVTDQ2PD/PD2DQ/TTPD2DQ`（E6）；
  `VCVTSI2SS/SD`（2A，vvvv 高半）、`VCVTSS2SI/SD`（2D RNE）、`VCVTSS2SI/SD`（2C 截断）；越界/NaN → `0x8000_0000`。
- **洗牌/交错/位选择**：`VPSHUFD`（70 pp=66）、`VPSHUFHW/LW`（70 pp=F3/F2；被洗半边取 rm、另半边取 vvvv）、
  `VSHUFPS`（C6 pp=0：低 2 dword 取 vvvv、高 2 取 rm）、`VSHUFPD`（C6 pp=66：低 64 取 vvvv、高 64 取 rm）；
  `VPEXTRW`（C5）、`VPINSRW`（C4，高半取 vvvv）、`VMOVMSKPS/PD`（50）。
- **清零**：`VZEROUPPER`（`C5 F8 77`）→ `ymm_hi = [0; 16]`；VZEROALL 因 L=1 → Fault。
- **整数 XMM（66 前缀，约 50 个）**：`VPADDB/W/D/Q`、`VPSUB*`、`VPAND/ANDN/OR/XOR`、`VPADDS*/PSUBS*`、
  `VPMULLW/PMULHW/PMULHUW/PMULUDQ`、`VPMADDWD/VPSADBW`、`VPAVGB/W`、`VPACKSSWB/USWB/SSDW`、`VPUNPCK*`、
  `VPCMPEQB/W/D`、`VPCMPGTB/W/D`、`VPMIN/MAXUB/SW/UD/SD`、`VPSLL/SRL/SRA`（imm 71/72/73 与 reg D1/D2/D3/F1/F2/F3/E1/E2）、
  `VPSLLDQ/PSRLDQ`（73）、`VPSHUFB`（0F38 00）—— 复用 legacy 两源骨架（新增 `_with_lhs`：第一源 = vvvv，第二源 = rm）。
- 未落到已知 opcode 的形态：Fault + `unsupported_opcodes`（`0x0f00|op`）。

### 2. 语义

- VEX.128 语义 `dest(ModRM.reg) = vvvv(op1) op rm(op2)`；标量高半取 **vvvv 寄存器**；
  `VPINSRW` 高半取 vvvv、`VPSHUFB` 表源=vvvv/mask=rm；单源 CVT/VSQRT 取 rm。
- `VEX.128` 写满 128 位时同步清 `ymm_hi[reg]`；legacy SSE 行为不变（仍用 `_body(reg, self.xmm[reg], rm, …)`）。

### 3. FVECT7 期望值表（`PANOPT-FVECT7`，510 行）

- `differential/float_vectors_avx.py` / `.json`：schema `PANOPT-FVECT7`、version `0.61.0`；行 5 字段 `op|a|b|expect|imm`；
  **510 行**，digest **`0x16352a86567c884c`**；构成：打包/标量算术与逻辑 22 op×5 + 标量 14 op×5 + 比较 4 op×8 谓词×5 +
  转换 10 op×4~5 + GPR 转换 6 op。
- Python 标准库独立复算；`--verify` 通过；`--host-probe` 510/510（**传统 SSE 等价形式**；本沙箱 CPU 有 `avx` 无 `osxsave`
  → 任何 AVX 指令 SIGILL（gdb si_code=2、指令字节与汇编器一致），故探针用同语义旧式 SSE 编码逐行验证）。
- 消费：`crates/panopt-cpu/tests/float_vectors_avx.rs`（2 条，逐行 VEX 编码驱动 510/510）。

### 4. 测试与差分

- `opcode_coverage` 仍 **210**（旧负例 `0F38 00` 改为 `0F38 08` 未实现并断言 `0x0f08` 留痕；删 `0F map 0x98` 旧断言）；
  差分 case 115→**118**（`avx_vex128_fp`/`avx_vex128_int`/`avx_vex128_convert`，数据 `AVX_DATA` 256 字节）+ d42 四条；
  `panopt.rs` case 计数断言 115→118、usage 文案更新。
- Unicorn 2.1.4 VEX.128 译码大量缺陷（VADDSS 高半丢 vvvv、VMULPS/VDIVPS 误 0、VANDPS/VCMPPS/VPSHUFB/VSHUFPS 错、
  VZEROUPPER 对 XMM 无效）→ 3 个 case 加入桥白名单（**8 个**，`skipped 8 unicorn-unsupported`）；真后端差分仍
  110/110 语义档相等、严格档 3990 全 KnownNoise；CI Gate 3h/5e 同步（`float_vectors_avx.py --verify`/`--test float_vectors_avx`）。
- 全量 728→**734**（+2 FVECT7 + 4 d42）；golden 零漂移；发布点 0.61.0。


## [0.60.0] · 2026-12-24 · x87 比较/条件码 + 整数转换 + FVECT6 期望值表

### 1. 指令（`D8–DF` 扩展，ADR 0060）

- **比较/条件码**：`FCOM/FCOMP`（`D8 /2, /3`、`DC /2, /3` m32/m64 与 `D8/DC D0+i`、`D8/DC D8+i` ST(i)）、
  `FUCOM/FUCOMP`（`DD E0+i` / `DD E8+i`）、`FCOMPP`（`DE D9`）/ `FUCOMPP`（`DA E9`）、
  `FTST`（`D9 E4`）、`FXAM`（`D9 E5`，空栈合法编码 0101 `C3|C0` 不 Fault）；
  `FCOMI/FUCOMI/FCOMIP/FUCOMIP`（`DB F0+i/E8+i`、`DF F0+i/E8+i`）写 EFLAGS 的 CF/PF/ZF 并清 AF/SF/OF、
  **不改 x87 C 位**、I 版本弹栈；`FCMOVB/E/BE/U`（`DA C0+C8+D0+D8+i`）与
  `FCMOVNB/NE/NBE/NU`（`DB C0+C8+D0+D8+i`）按 EFLAGS 的 CF/ZF/PF 条件取 `ST(i)`，**读空 ST(i) 无论条件真伪都
  Fault + IE|SF**，且不改状态字（C1 保持）。
- **整数转换**：`FILD` m16（`DF /0`）/ m32（`DB /0`）/ m64（`DF /5`）有符号整数 → 80 位精确，只清 C1；
  `FIST` m16/m32（`DF /2`、`DB /2`，不弹栈）、`FISTP` m16/m32/m64（`DF /3`、`DB /3`、`DF /7`，弹栈）、
  `FISTTP` m16/m32/m64（`DF /1`、`DB /1`、`DD /1`，恒向零截断、忽略 RC、弹栈）；无 `FIST m64`。

### 2. 语义（真机探针 2026-12-24 定稿）

- 比较 C 位：小于=`C0`（0x100）、等于=`C3`（0x4000）、大于=0、无序=`C3|C2|C0`（0x4500）；重写 C 位时 C1 清 0；
  FCOM 对任意 NaN（QNaN/SNaN）置 IE，FUCOM 仅 SNaN 置 IE；unnormal 与 exp=7FFF j=0 → 无序 + IE（优先于 NaN）；
  次正规/伪次正规参与 → DE；±0 互比相等；比较量值键 `((e.max(1)) << 64) | mant`。
- `FCOMI` 系：小于 CF、等于 ZF、大于 0、无序 `CF|PF|ZF`（0x45），清 AF/SF/OF；不改 x87 C 位；
  `FCOMI/FCOMIP` 对任意 NaN（及无效编码）置 IE，`FUCOMI/FUCOMIP` 仅 SNaN（及无效编码）；次正规 → DE。
- `FXAM`：Zero→C3、Denorm→C3|C2、Normal→C2、Inf→C2|C0、QNaN/SNaN→C0、Unnormal/Invalid→0；
  C1=符号位（空栈 C1=0）；不置 IE/DE；空栈返回 `FXAM_EMPTY = C3|C0`。
- `FTST` 为 `ST(0)` 与 `+0.0` 的 FCOM 语义（QNaN 也置 IE；空栈 Fault + IE|SF）。
- `FIST/FISTP`：按控制字 RC 舍入（00 RNE / 01 向 −∞ / 10 向 +∞ / 11 向零）；不精确只置 PE；
  **C1=本次舍入是否使 |结果| 增大**（其它 C 位保留）；**越界在舍入后判定** → 整数 indefinite
  （16→0x8000、32→0x80000000、64→0x8000000000000000）+ IE，不置 PE、C1=0；NaN/Inf/unnormal/7FFF j=0 同样
  indefinite + IE；次正规/伪次正规按有限值参与（不置 DE）；±0 → 0 无标志；`FISTTP` 不精确只置 PE、C1=0。

### 3. FVECT6 期望值表（`PANOPT-FVECT6`，6483 行）

- `differential/float_vectors_x87_cmp.py` / `.json`：schema `PANOPT-FVECT6`、version `0.60.0`；
  行 7 字段 `op|a|b|cw|expect|flags|extra`；**6483 行**，digest **`0x2a3faabae70f9d9d`**；
  构成：6 比较 op × 729（27 值池全组合）+ `ftst` 30 + `fxam` 31（含空栈）+ `fild16` 12 + `fild32` 10 + `fild64` 10 +
  8 个 `fist*`/`fisttp*` × 228（57 值 × 4 RC）+ 8 个 `fcmov*` × 24（8 EFLAGS × 3 对）；
  `flags = x87_sw & 0x47FF`（屏蔽 TOP）；`extra`=FCMOV 行 EFLAGS；`fcomi` 系 `expect = EFLAGS & 0x8D5`。
- Python `fractions` 独立复算；`--verify` 通过；`--host-probe` 真机 x87 探针 **6483/6483 一致**。
- 消费：`crates/panopt-cpu/tests/float_vectors_x87_cmp.rs`（9 条，逐行驱动 6483/6483 + 内存/寄存器形态、
  双弹栈、COMI 变体、FXAM/FTST 空栈、FCMOV 条件与空栈 Fault、FILD/FIST 形态、未实现形态扩展编码）。

### 4. 测试与差分

- `x87.rs` 单测 3→**5**（+`cmp_and_fxam_anchors`、`fild_fist_anchors`）；`opcode_coverage` 206→**210**（+4）；
  差分 case 114→**115**（`x87_fpu_cmp`，数据 `X87_CMP_DATA`；Part A `FCOM m32` → ECX=0x3900、Part B `FCOMI/FUCOMI/LAHF`
  → ESI=0x02、`FCMOVNB` → R10=0xC000…、R11=0x3FFF、Part C `FXAM/FTST/FISTTP` → EDI=0x3C00、EBX=0x3800、R8=1、
  Part D `FCOMPP` → R9=0x0100、Part E `FILD -12345 → FISTP m32` → EAX=0xFFFFCFC7）；
  d41 三条：篡改比较标志（RCX^=0x100）、篡改 FIST 结果（RAX^=1）、期望值核对。
- Unicorn 桥白名单加 `x87_fpu_cmp`（5 个跳过，stderr `skipped 5 unicorn-unsupported`）；真后端差分仍 110/110
  语义档相等、严格档 3990 处全 KnownNoise；CI Gate 3h/5e 同步。
- 全量 710→**728**（+18）；golden 零漂移；发布点 0.60.0。


## [0.59.0] · 2026-12-23 · x87 FPU 最小子集 + FVECT5 期望值表

### 1. 指令（`D8–DF` 子集，ADR 0059）

- **加载/存储**：`D9 /0 FLD m32`、`/3 FSTP m32`、`DD /0 FLD m64`、`/3 FSTP m64`、`DB /5 FLD m80`、`/7 FSTP m80`；
  `D9 C0+i FLD ST(i)`、`DD D8+i FSTP ST(i)`（`rm=0` 仅弹栈），`D9 C8+i FXCH ST(i)`。
- **四则**：`D8 /r`（`ST(0) op m32` 与 `ST(0) op ST(i)`，写 `ST(0)` 不弹栈）、`DC /r`（`op m64` 与 `ST(i) op ST(0)` 写 `ST(i)` 不弹栈）、
  `DE /r`（`ST(i) op ST(0)` 写 `ST(i)` 后弹栈）；`reg` 映射 D8 为 `0 FADD/1 FMUL/4 FSUB/5 FSUBR/6 FDIV/7 FDIVR`，
  DC/DE 方向相反（`4 FSUBR/5 FSUB/6 FDIVR/7 FDIV`，真机探针确认）。
- **控制/状态字**：`D9 /5 FLDCW m16`（写入掩码 `(v & 0x1F7F) | 0x0040`）、`D9 /7 FNSTCW m16`、`DD /7 FNSTSW m16`、
  `DF E0 FNSTSW AX`（只改 AX 低 16 位）、`DB E3 FINIT/FNINIT`（控制字 0x037F、状态字 0、TOP=0、8 槽清空、tag=0xFFFF）。
- **未实现形态**一律显式 `Step::Fault` 并按 **`((op as u16) << 8) | ModRM`** 登记 `unsupported_opcodes`（如 `0xD813`）；已支持形态不进报表。

### 2. 状态与语义（真机探针 2026-12-23 定稿）

- `Cpu` 新增 `x87_st: [u128; 8]`（低 80 位有效）、`x87_top: u8`（镜像状态字 bits13..11）、`x87_cw: u16`（初值 0x037F）、
  `x87_sw: u16`、`x87_tag: u16`（每槽 2 位：0 valid / 1 zero / 2 special / 3 empty）；不新增 PFBT/`BackendState` 字段。
- 空栈读取/栈溢出 → 置 `IE|SF` 并 Fault（`#IS` 向量未建模，fail-closed）。
- **tininess 为舍入后**（四则与 FSTP m32/m64）；**除零只置 ZE 不置 DE**；参与运算的次正规操作数（含伪次正规）置 DE；
  **无效编码操作数**（`exp≠0 且 j=0` 的 unnormal；`exp=7FFF 且 j=0` 的「不支持格式」）**优先于 NaN 传播** →
  四则负 indefinite `0xFFF8C0000000000000` + IE，FSTP m32/m64 负规范 QNaN + IE，FSTP m80 原样保留；
  NaN 传播先 quiet 再按 mantissa 取大（相等取符号 0）；PC=24/53/64（保留值 1 实测同 64）且指数范围不按 f32/f64 截断；RC 四档齐备；
  算术舍入类更新 C1（本次舍入增大 |结果|），FLD/FXCH/FSTP ST(i)/FLDCW 清 C1。
- 实现：`crates/panopt-cpu/src/x87.rs`（纯函数、无 unsafe、无外部 crate）+ `x86.rs::exec_x87`（含 ModRM 寻址复用 `ea_operand`）。

### 3. FVECT5 期望值表（`PANOPT-FVECT5`，5331 行）

- `differential/float_vectors_x87.py` / `.json`：schema `PANOPT-FVECT5`、version `0.59.0`；行 `op|a|b|cw|expect|flags`；
  **5331 行**（6 算术 op × 849 + `fld32` 15 + `fld64` 14 + `fst32` 104 + `fst64` 104），digest **`0x0a65c9365ef157c0`**；
  Python `fractions` 独立复算 + `--host-probe` 真机 x87 探针逐行 5331/5331 一致（0 bad）。
- 消费：`crates/panopt-cpu/tests/float_vectors_x87.rs`（9 条，含 `x87_matches_fvect5_table` 逐行驱动 5331/5331）。

### 4. 测试与差分

- `opcode_coverage` 198 → **206**（+8：控制字掩码、FINIT 复位、m32/m64/m80 往返、FLD/FXCH/FSTP ST(i)、D8/DC/DE 寄存器算术、
  D8 m32 / DC m64 内存算术、未实现形态登记约定、空栈/栈溢出 fail-closed）。
- 差分 case 113 → **114**（`x87_fpu_subset`）+ d40 三条（篡改状态字、篡改尾数、期望值核对）。
- Unicorn 2.1.4 x87 控制字 PC/RC 不生效、PFBT v1 无 x87 状态字段 → 桥白名单跳过 `x87_fpu_subset`（skipped 4，
  `vex_fma3_scalar, vex_fma3_packed, vex_fma3_addsub, x87_fpu_subset`），真后端差分仍 110/110 语义档 `diffs:0 equal:true`、
  严格档 3990 处全 KnownNoise；CI Gate 3h/5e 同步。
- 全量 687 → **710**（+23）；golden 零漂移；发布点 0.59.0。


## [0.58.0] · 2026-12-23 · VEX FMA3 addsub（VFMADDSUB/VFMSUBADD）+ REG-015/REG-016 修复

### 1. 指令

- **`VFMADDSUB` / `VFMSUBADD`（128 位 XMM 打包 PS/PD）**：3 字节 VEX `C4`（map=0F38、pp=66、L=0）；
  opcode 低 nibble `6` = `VFMADDSUB`、`7` = `VFMSUBADD`，高 nibble `9/A/B` = 132/213/231 →
  `0x96/0x97`、`0xA6/0xA7`、`0xB6/0xB7`；W=0→PS（4×f32）、W=1→PD（2×f64）共 **12 形态**（addsub 仅打包）。
- **语义**：132 `dst×rm ± vvvv`；213 `vvvv×dst ± rm`；231 `vvvv×rm ± dst`。
  `VFMADDSUB` **偶 lane 减（a×b−c）、奇 lane 加（a×b+c）**；`VFMSUBADD` **偶 lane 加、奇 lane 减**；
  lane 独立、写满 128 位。不再列入 `unsupported_opcodes`；`L=1`、其它 map/pp、`C5` 仍显式 Fault。
- **修复 REG-015（NaN 传播顺序）**：按语义操作数 (a→b→c) 取首个 NaN 并 quiet（保留 payload）——
  132 = `dst→rm→vvvv`、213 = `vvvv→dst→rm`、231 = `vvvv→rm→dst`；0.57.0 固定 `dst→vvvv→rm`
  在多 NaN 冲突时选错。标量与打包同修、打包逐 lane。
- **修复 REG-016（无效运算结果）**：`0×inf`、`inf−inf` 等无效运算返回 x86 indefinite（**负 QNaN**）：
  f32 `0xffc00000`、f64 `0xfff8000000000000`；0.57.0 内核与 Python 参考同错给正 QNaN
  `0x7fc00000`/`0x7ff8000000000000`。逐 lane 独立（如打包 lane0/2 无效而 lane1/3 正常 = 5.0）。

### 2. 期望值表与真机探针

- **`PANOPT-FVECT4`**（`differential/float_vectors_fma_addsub.py` / `.json`，5202 行，digest `0x6ecd99640ce1d493`）：
  6 个 FVECT4 op（`{f64,f32}_{fmaddsub,fmsubadd}{132,213,231}`）× 17×17×4 边界三元组按 2/4 lane 打包 →
  f64 578 行/op + f32 289 行/op（6×578 + 6×289 = 5202）；字段 `op|a|b|c|expect`（a=xmm0/dst、b=xmm1/rm、c=xmm2/vvvv，128 位小端 lane）。
  Python 独立复算（复用 FVECT3 `fractions` 单舍入 `ref_fma`，NaN 按 a→b→c、符号按奇偶 lane 翻转）+ libm 逐 lane
  交叉验证（rows checked 2770 / bad 0 / skipped 2432，跳过 NaN 输入/结果行）；`--verify` 自检锚点
  （f32 1×1±1→[0,2,0,2]、f64 132 1×1±1→[2,0]、f64 213 d=1/r=100/v=10→[-90,110]、f64 231→[1001,999]）。
- **真机 C 探针**（gcc 13.3.0 `-mavx2 -mfma`，2026-12-23）：对 FVECT4 5202 行全量执行 **5202/5202 bad 0**
  （初版 272 行不符即 REG-016 暴露点）；另探针确认 132/213/231 addsub 结果、偶/奇 lane 规律、PD 形态、
  NaN 优先级与 `0×inf` 负 indefinite。
- **FVECT3 重生成**：`differential/float_vectors_fma.py` 修 `ref_fma` 的无效运算为 `neg_indef`，
  4624 行不变、digest `0xba43a1586b0d6993` → `0x4d3cee92f25f67c3`；`--host-probe` 2576 非 NaN 行 0 不符。

### 3. 测试与差分

- `opcode_coverage` 193→**198**（+5）：`vex_fma3_addsub_132_lane_pattern`、`vex_fma3_addsub_orders_213_231`、
  `vex_fma3_addsub_memory_operand_rm`、`reg_015_fma3_nan_priority_follows_operand_order`、
  `reg_016_fma3_invalid_operations_yield_x86_indefinite`；`vex_fma3_rejects_unsupported_vex_forms`
  的 `0x96` 拒绝改测 `L=1` 形态（仍 Fault + 入 `unsupported_opcodes`）；旧 NaN 顺序注释更新。
- `float_vectors_fma_addsub.rs`（新测试文件，2 条）：`float_vectors_fma_addsub_schema_and_digest`
  （schema/version/5202 行/各 op 行数/digest）+ `fma3_addsub_matches_fvect4_table`（5202/5202 逐行驱动）。
- `float_vectors_fma.rs`：version 断言改 `"0.58.0"`；schema/digest 新增 REG-016 断言——表内含
  `ffc00000` / `fff8000000000000` 且不再含 f32 `7fc00000` / f64 `7ff8000000000000`。
- `differential.rs`：case 112→**113**（`vex_fma3_addsub`，数据 `SSE_FP_FMA_ADDSUB` = A[1,2,3,4]/B[100,200,300,400]/C[10,20,30,40]，
  132 addsub → 90/420/870/1640、subadd → 110/380/930/1560；213 addsub lane0 → −90（r8d 再 `mov edx,r8d` 入语义档前 8 寄存器）；
  231 addsub/subadd lane0 → 999/1001）；d39 三条（RAX 篡改、213 RDX 篡改、期望值核对）。
- **Unicorn 2.1.4 不支持 VEX FMA3**：桥 `UNICORN_UNSUPPORTED_CASES` 加入 `vex_fma3_addsub`（3 个白名单），
  stderr `skipped 3 unicorn-unsupported: vex_fma3_scalar, vex_fma3_packed, vex_fma3_addsub`；
  真后端差分仍 **110/110** 语义档 `diffs:0 equal:true`、严格档 **3990** 处全 KnownNoise `needs_review:0 accepted:true`；
  CI Gate 3h 同步 `! grep -q '^CASE vex_fma3_'` + `skipped 3 …` 断言。
- 全量 **687**（677→687，debug/release 0 failed）。

### 4. 版本与发布

- 版本三处一致 **0.58.0**；`panopt version` → `panopt 0.58.0 · PANOPT/百眼`；
  `release --verify` → `ok:true`、`golden_digest=0x34c07b816b4d3943`（12 条 golden 零漂移）。
- `panopt cpu-diff --emit-cases` 112→**113**（usage 文案同步）。

### 5. 边界（不变）

- WP3.7 整体仍未达成（x87 / AVX 未做）；M3 仍 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；
  无 MXCSR 建模（固定 RNE）；无异常向量建模；**FMA3 无 Unicorn 真后端**（FVECT3/FVECT4 独立期望值源）。

## [0.57.0] · 2026-12-23 · VEX FMA3（128 位 XMM 形态）+ FVECT3 期望值表

### 1. 指令

- **VEX 3 字节前缀** `C4 [R X B mmmmm] [W vvvv L pp]`：FMA3 = map 0F38（`mmmmm=2`）、pp=66、L=0（128 位）。
  W=0→PS/SS（32 位）、W=1→PD/SD（64 位）；偶 opcode=打包、奇 opcode=标量。
- **48 形态**：`VFMADD/VFMSUB/VFNMSUB/VFNMADD` × 顺序 132/213/231 × SS/SD/PS/PD。
  - 132：`dst = dst×rm + vvvv`；213：`dst = vvvv×dst + rm`；231：`dst = vvvv×rm + dst`；
    `VFNMADD = -(a×b)+c`、`VFNMSUB = -(a×b)-c`。
  - 标量只写低 32/64 位、高 96/64 保留；打包写满 128 位、lane 独立。
- **不做的形态显式 Fault 并进 `unsupported_opcodes`**：`VFMADDSUB/VFMSUBADD`（0x96/97/A6/A7/B6/B7）、
  `L=1`（256 位 YMM）、其它 map/pp；2 字节 VEX `C5`（隐含 map=0F）也不通 FMA3 路径。
- **NaN**：按 `dst → vvvv → rm` 取第一个 NaN 并 quiet；`0×inf`、`inf−inf` → QNaN。
- 前面带 REX/66/F2/F3 → #UD Fault（真机行为）。

### 2. 单舍入内核（`x86.rs`）

- 纯整数：`U256 { hi, lo }`、`u256_top54`、`round_u256_to_f64/f32`（RNE）、
  `fma_f64_finite`/`fma_f32_finite`、`FmaKind { Add, Sub, NmAdd, NmSub }`、`fma_apply64/32`。
- 不用 `f32::mul_add`（宿主 libm；跨平台 NaN/舍入差异，且 CI 可能无 FMA）——保确定性红线。
- 对 glibc `fma`/`fmaf`：30 万随机 + 全部边界组合，f64/f32 各 0 不符。

### 3. 期望值表 `PANOPT-FVECT3`（4624 行）

- `differential/float_vectors_fma.py`：源 1 = Python `fractions.Fraction` 精确有理数（RNE + SDM NaN 规则）；
  源 2 = 宿主 libm `fma`/`fmaf` 交叉验证（2576 非 NaN 行 0 不符）。
- 17×17×8 边界 × 2 精度 = 4624 行（`f64_fma` 2312 + `f32_fma` 2312），digest `0xba43a1586b0d6993`。
- `crates/panopt-cpu/tests/float_vectors_fma.rs`（2 条）：schema/digest + 4624 行逐行驱动 VFMADD132PD / VFMADD132PS 两条打包 132 路径（a×b+c 单舍入；SS/SD 标量形态由 `opcode_coverage` 覆盖）。

### 4. 测试与差分

- `opcode_coverage` 181→**193**（+12 FMA3 形态测试：单舍入、213/231 顺序、SUB/NMADD/NMSUB、
  单舍入判别（a=b=1+2^-23 → FMA 2^-46 / MULSS+ADDSS 0）、打包 PS/PD、SD 高 64 保留、
  NaN 传播顺序、0×inf、拒绝不支持的 VEX 形态、C5 不通、内存 rm、未映射内存不留半写）。
- differential case 110→**112**：`vex_fma3_scalar`、`vex_fma3_packed`（数据 `SSE_FP_FMA_SCALAR`/`SSE_FP_FMA_PACKED`）；
  d38 三条（RAX 篡改、RCX lane 篡改、两 case 期望值核对）。
- **Unicorn 2.1.4 不支持 VEX FMA3**（`UC_ERR_INSN_INVALID`）：桥 `unicorn_bridge.py` 新增
  `UNICORN_UNSUPPORTED_CASES` 白名单显式跳过这两个 case（stderr `skipped 2 unicorn-unsupported`），
  真后端差分仍 **110/110** 语义档 `diffs:0 equal:true`、严格档 **3990** 处全 KnownNoise
  `needs_review:0 accepted:true`；CI Gate 3h 增加 `! grep CASE vex_fma3_` 与 skipped 断言。
- 全量 **677**（debug/release 0 failed）。

### 5. 版本与发布

- 版本三处一致 0.57.0；`panopt version` → `panopt 0.57.0 · PANOPT/百眼`；
  `release --verify` → `ok:true`、`golden_digest=0x34c07b816b4d3943`（12 条 golden 零漂移）。
- `cpu-diff --emit-cases` 110→**112**（usage 文案同步）。

### 6. 边界（不变）

- WP3.7 整体仍未达成（x87 / AVX 未做）；M3 仍 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；
  无 MXCSR 建模（固定 RNE）；无异常向量建模；FMA3 **无 Unicorn 真后端**（FVECT3 独立期望值源）。

> **0.58.0 更正（REG-015 / REG-016）**：本节「NaN `dst→vvvv→rm`」与「`0×inf`/`inf−inf` → QNaN」已被真机复测推翻——
> 实际 NaN 按语义操作数 (a→b→c)（132 dst→rm→vvvv、213 vvvv→dst→rm、231 vvvv→rm→dst）；无效运算为 x86 负 indefinite
> （f32 `0xffc00000` / f64 `0xfff8000000000000`）。FVECT3 已重生成，digest 由 `0xba43a1586b0d6993` 变为 `0x4d3cee92f25f67c3`；
> `VFMADDSUB/VFMSUBADD` 已于 0.58.0 落地（ADR 0058）。

## [0.56.0] · 2026-12-22 · 审计 + 阶段决策 + 覆盖率重跑（无新指令）

### 1. 审计（口径同 0.45.0 / ADR 0044）

- **确定性**：0.50–0.55 新增路径未引入 `HashMap`/`HashSet` 迭代进输出；`panopt-cpu` 容器仍只有
  `BTreeSet` 的 `unsupported_opcodes`；SSE 浮点全为位运算 + 默认 RNE，不读宿主浮点环境；
  FVECT1 2016 条 / FVECT2 10315 条摘要未变 → **零缺陷**。
- **fail-closed**：0.55.0 的非法前缀/寻址组合全部 `Exec::Fault` 且**不写 `unsupported_opcodes`**；
  本版补 2 条锚点断言（`audit_sse_fp_shuffle_negative_branches_fail_closed`、
  `audit_sse_fp_shuffle_illegal_forms_do_not_pollute_unsupported_report`）：覆盖 6 个 opcode 的
  ModRM 截断、源/目未映射、Fault 时目的 XMM 不得被部分改写、10 种非法形式不污染未实现报表
  （对照 `0xD4` 仍进报表）→ **零缺陷，补 2 锚点**。
- **fuel**：`run()` 每 step `tick(1)` 单一路径未变，0.55.0 新路径同样 **1 fuel/步**、不因 128 位多扣，
  fuel 耗尽仍 `Step::Fault("budget_exhausted")` → **零缺陷**。

### 2. 覆盖率重跑（0.47.0 后首次）

- `cargo llvm-cov --workspace --all-targets --summary-only`（**先 `rm -rf target/llvm-cov-target`**；
  不清会复用旧二进制得到 59.85% 的假低值 —— 工具坑已登记在 ADR 0056）。
- 结果：全工作区 **90.92% 区域 / 92.77% 函数 / 90.87% 行**（18692 行中 1710 未覆盖）；
  `x86.rs` 行 90.06%；`panopt-core` 行 **100%**。G6（≥80%）✅、G6b（≥90%）✅。
- 与 0.47.0（91.04% / 90.91% 行）相比，**行覆盖 −0.04 个百分点**：0.48–0.55 的 SSE 浮点实现
  面积增大且错误分支只在少数负例驱动，如实登记，不粉饰成提升。

### 3. 阶段决策 ADR（只评估不落地，ADR 0056）

- 新增 `docs/adr/0056-stage-decision-x87-avx-fma.md`：对 **x87 / AVX / FMA** 给出指令数、
  状态需求、差分可行性（Unicorn 2.1.4 实测：x87 可执行但**控制字 PC/RC 不生效**、AVX/FMA
  **不支持** `UC_ERR_INSN_INVALID`）、工作量估算与建议顺序（先 FMA3 → 再 x87 四则子集 →
  AVX 放最后），以及 WP3.7/M3 口径（x87/AVX 仍是 WP3.7 明文缺口；M3 ①–⑧ 与三者无关，仍 3/8）。
- **不改任何行为、不动 golden/case 数**；下一版从哪起步由拍板。
- 边界不变：WP3.7 整体未达成；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；
  无 MXCSR 建模；无异常向量建模。

## [0.55.0] · 2026-12-20 · SSE 浮点搬移 / 解包 / 重复（0F 12/13/14/15/16/17）

### 1. 实现范围（13 个形态）

- `0F 12`：mem 无前缀/66 → MOVLPS / MOVLPD（低 64 ← m64、高保留）；mem 或 reg 的 F2 → MOVDDUP
  （m64 两份）；mem 或 reg 的 F3 → MOVSLDUP（4×f32 lane 0,0,2,2，mem 需 16 字节对齐）；
  reg 无前缀 → MOVHLPS（低 64 ← 源高 64）；`66 + reg` → **#UD**。
- `0F 16`：mem 无前缀/66 → MOVHPS / MOVHPD（高 64 ← m64、低保留）；F3 → MOVSHDUP
  （lane 1,1,3,3，mem 需 16 字节对齐）；reg 无前缀 → MOVLHPS（高 64 ← 源低 64）；
  `F2`（任意形式）与 `66 + reg` → **#UD**。
- `0F 13 / 0F 17`：仅 mem + 无前缀/66 合法（只写 8 字节）；F2/F3 或 reg-reg → **#UD**。
- `0F 14 / 0F 15`：无前缀 UNPCKLPS / UNPCKHPS（32 位 lane）；66 UNPCKLPD / UNPCKHPD（64 位 lane）；
  F2/F3 → **#UD**。
- 前缀优先级（真机探针 2026-12-20）：F2/F3 优先于 66、与顺序无关；F2/F3 同现最后一个生效。
- `F3 0F 12/16` 的 mem 形式地址须 16 字节对齐：非对齐 → `Exec::Fault` 并置
  `Cpu::pending_exception = Some("#GP")`（真机 SIGSEGV/#GP）；其余指令不做对齐检查。
- DUP 家族单源：不读目的旧值（目的全 F 哨兵验证）。
- 实现：`exec_xmm_mov12` / `exec_xmm_mov16` / `exec_xmm_mov13_17` / `exec_xmm_unpck_fp`；
  辅助 `read_u64_mem` / `write_u64_mem` / `xmm_lo64` / `xmm_hi64` / `set_xmm_lo64` /
  `set_xmm_hi64` / `half_op_kind` / `gp_fault`；`Cpu` 新增 `pending_exception`。

### 2. 覆盖与门禁

- `opcode_coverage` 165→**179**（+14 条覆盖前缀矩阵、非法形式 #UD、半写保留、store 宽度、
  单源陷阱、对齐 #GP）。
- 差分 case 108→**110**（`sse_fp_movlps_movhps`、`sse_fp_dup_unpck`，新增 `SSE_FP_SHUFFLE`）；
  d37 两条篡改断言 + `sse_fp_shuffle_cases_halt_with_probe_values` + CI Gate 3h **第 25 条**。
- Unicorn 2.1.4 离线桥：语义档 **110/110** `diffs:0 equal:true`；严格档 **3862→3990**
  处全 KnownNoise（+128）；桥写出 `110 cases, 1059400 bytes`。
- 全量 641→**658**（debug/release 各 658 通过，0 failed）；12 条 golden 零漂移；
  `release --verify` → `ok:true`、`golden_digest=0x34c07b816b4d3943`。
- 边界不变：WP3.7 整体未达成（x87 / AVX / FMA 未做）；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；
  零外部 crate；无 MXCSR 建模；无异常向量建模；覆盖率未重跑（按计划 0.56.0）。


## [0.54.0] · 2026-12-20 · SSE 浮点加载 / 存储（0F 10/11 四路 + 0F 28/29 两路）

### 1. 实现范围（10 个 opcode 形态）

- `0F 10`（load）：无前缀 MOVUPS、66 MOVUPD（16 字节）；F3 MOVSS、F2 MOVSD
  （reg-reg 低 32/64 写、高 96/64 保留；mem→reg 低 32/64、高位清零——0.48.0 已有）。
- `0F 11`（store，本版新增）：无前缀 MOVUPS、66 MOVUPD 整 16 字节；F3 MOVSS 只写 4 字节、
  F2 MOVSD 只写 8 字节（**不写**相邻内存）；reg-reg 只改目的低 32/64、高保留。
- `0F 28/29`（本版新增）：无前缀 MOVAPS、66 MOVAPD 整 16 字节 load/store；
  带 F2/F3（单独或与 66 叠加、任意顺序）→ **#UD**，按 `Exec::Fault` 显式报告。
- 前缀优先级（真机探针 2026-12-20）：**F2/F3 优先于 66**（`66 F3 0F 10` 与 `F3 66 0F 10`
  都走 MOVSS），与顺序无关；`F2/F3` 同现时**最后一个生效**。
- 研究子集**不做对齐检查**（与 MOVDQA 一致），MOVAPS/MOVAPD 按线性内存读写。
- 实现：`exec_xmm_mov_full`（16 字节 load/store）、`exec_xmm_movscalar_store`（F3/F2 store）；
  `exec_0f` 的 `0x10` 扩为四路，新增 `0x11` 四路与 `0x28 | 0x29` 两路（`rep != 0` → Fault）。
- 旧测试 `sse_scalar_float_no_prefix_faults_not_silently_executed` 中「无前缀 0F 10 Fault」
  的过期断言改为「无前缀 0F 10 是 MOVUPS（整 16 字节拷贝）」。

### 2. 覆盖与门禁

- `opcode_coverage` 153→**165**（+12 条新测，含 store 宽度哨兵、前缀负例 8×2、
  前缀优先级与 F2/F3 同现、16 字节 reg-reg 拷贝）。
- 差分 case 106→**108**（`sse_fp_movups_aps`、`sse_fp_movss_store`，新增 `SSE_FP_MOV` 数据表）；
  d36 两条篡改断言（RAX）+ `sse_fp_mov_cases_halt_with_probe_values` + CI Gate 3h **第 24 条**。
- Unicorn 2.1.4 离线桥：语义档 **108/108** `diffs:0 equal:true`；严格档 **3758→3862**
  处全 KnownNoise（+104）；桥写出 `108 cases, 1025364 bytes`。
- 全量 626→**641**（debug/release 各 641 通过，0 failed）；12 条 golden 零漂移；
  `release --verify` → `ok:true`、`golden_digest=0x34c07b816b4d3943`。
- 边界不变：WP3.7 整体未达成（x87 / 搬移·重复 / AVX / FMA 未做）；M3 3/8；AC-11 ⚠️；
  Unicorn 离线桥；零外部 crate；无 MXCSR 建模；覆盖率未重跑（按计划 0.56.0）。


## [0.53.0] · 2026-12-20 · SSE 标量↔GPR 整数转换（CVT*2SI / CVTSI2SS/SD）+ REG-014 修复 + FVECT2 扩展

### 1. 实现范围（6 个 opcode 形态 + 3 条 MMX 显式 Fault）

- `F3/F2 0F 2A`：`CVTSI2SS` / `CVTSI2SD`（GPR/m32（REX.W: r/m64）→ XMM 低 32 f32 / 低 64 f64，
  高位 96/64 **保留**）。
- `F3/F2 0F 2C`：`CVTTSS2SI` / `CVTTSD2SI`（XMM/m32·m64 → GPR，**截断向零**）。
- `F3/F2 0F 2D`：`CVTSS2SI` / `CVTSD2SI`（同样源形态，**RNE 向偶**）。
- REX.W 选 64 位源（2A）或 64 位目的（2C/2D）；r32 目的写 GPR 时高 32 清零。
- 真机探针 2026-12-20：无 F3/F2 的 `0F 2A/2C/2D` 是 MMX `CVTPI2PS/PD`、`CVTTPS2PI/PD2PI`
  等 → 显式 `Exec::Fault`（本子集无 MMX 状态，不静默当 SSE）；`66` 与 F3/F2 叠加时 66 被忽略；
  F2/F3 同现最后一个生效。
- 语义：全整数域实现，不经宿主浮点；越界/NaN/±inf → `0x80000000`（i32）/
  `0x8000000000000000`（i64）；RNE .5 向偶（`2.5→2`、`3.5→4`、`0.625→1`、`-0.625→-1`）/
  截断向零（`3.5→3`、`-0.625→0`）；`i64→f32/f64` 用 `wrapping_neg` 避免 `i64::MIN` 溢出。
- 实现：`cvt_f32_to_i64` / `cvt_f64_to_i64` / `cvt_i64_to_f32` / `cvt_i64_to_f64`；
  `exec_xmm_cvt_int_to_fp`（2A）与 `exec_xmm_cvt_fp_to_int`（2C/2D）；`exec_0f` 新增
  `0x2a/0x2c/0x2d` 分派。

### 2. 修复 REG-014

- 0.52.0 的 `cvt_f32_to_i32` / `cvt_f64_to_i32` 在 `e == -1`（`abs(x) ∈ [0.5, 1.0)`）分支
  误写成 `frac < 0x40_0000 / < 2^51 → 0`：RNE 下 `0.625 → 0`（应为 1），`CVTSS2SI`/`CVTSD2SI`
  在该区间整体出错。改为仅 `trunc || frac == 0`（恰 ±0.5 ties-to-even）返回 0、其余 ±1；
  Rust 与 `float_vectors_ext.py` 同步修正；`reg_014_rne_half_to_one_range_is_one_for_both_f32_and_f64`
  锚点 + `docs/REGRESSIONS.md` 登记（13→14 条）。

### 3. 期望值表（PANOPT-FVECT2 再扩展）

- `float_vectors_ext.json` 3341→**10315 行**（1024 min/max + 144 cmp + **9147 cvt**），
  digest `0x82e0adafeda5ef94` → **`0xe4e352533d0f6b7f`**；
  `--testfloat` 并入 14 个 TestFloat 3e 文件（新增 `f32_to_i64` 600、`f64_to_i64` 768、
  `i64_to_f32` 756、`i64_to_f64` 756 及四个 `*_minmag.txt`）；逐条与 Python 复算一致才接纳。
- 双源：Python SDM 规则 + 宿主机 SSE 内联汇编探针 **10315/10315**；FVECT1 2016 条不动。
- `tests/float_vectors_ext.rs` 5→**7 条**：`sse_scalar_cvt_matches_fvect2_table`
  （9147 cvt 行 × reg/mem 两形态驱动标量 2A/2C/2D/5A，XMM 目的查低 lane + 高位保留，
  GPR 目的完整 64 位比较）、`sse_cvt_rne_half_to_one_range_reg_014`。

### 4. 覆盖与门禁

- `opcode_coverage` 138→**153**（+15，含 REG-014 锚点）；差分 case 104→**106**
  （`sse_cvt_gpr_ss`、`sse_cvt_gpr_sd`）；d35 两条篡改断言 + CI Gate 3h 第 **23** 条
  （篡改 `/tmp/unicorn.pfbt.clean` 中 `sse_cvt_gpr_ss` 的 RAX 位，断言 rc=1 /
  `accepted:false` / 指认该 case）。
- Unicorn 2.1.4 离线桥：语义档 **106/106** `diffs:0 equal:true`；严格档 **3550→3758**
  处全 KnownNoise（+208），`needs_review:0 accepted:true`。
- 全量 607→**626**（debug/release 各 626，0 failed）；12 条 golden 零漂移，
  `release --verify` → `ok:true`；发布点三处一致 **0.53.0**。
- 边界不变：WP3.7 整体未达成（x87 / 搬移·重复 / AVX / FMA 未做）；M3 3/8；AC-11 ⚠️；
  Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）。


## [0.52.0] · 2026-12-20 · SSE 打包/格式转换（CVT* 无整数源组）+ FVECT2 cvt 扩展

### 1. 实现范围（10 个 opcode 形态）

- `0F 5A` 四路：`CVTPS2PD`（无前缀，m64→2×f64 写满 128 位）、`CVTPD2PS`（66，2×f64→低 64
  两位 f32、高 64 清零）、`CVTSS2SD`（F3，高 64 保留）、`CVTSD2SS`（F2，高 96 保留）。
- `0F 5B` 三路：`CVTDQ2PS`（无前缀）、`CVTPS2DQ`（66，RNE）、`CVTTPS2DQ`（F3，截断）。
- `0F E6` 三路：`CVTDQ2PD`（F3，低 2×i32→2×f64）、`CVTPD2DQ`（F2，RNE，高 64 清零）、
  `CVTTPD2DQ`（66，截断）。
- 非法前缀真机 #UD → 显式 Fault：`F2 0F 5B`（含 `66 F2` 叠加）、无前缀 `0F E6`。
- 语义：全整数域实现，不经宿主浮点；NaN quiet + payload 左/右移 29；越界/NaN →
  `0x80000000`；RNE .5 向偶 / 截断向零；i32 按有符号解释（`0x80000000` = -2^31 精确）。
  写宽：CVTPS2PD/CVTDQ2PD 写满 128 位（高 64 来自转换，不是目的旧值）。
- 实现：`cvt_f32_to_f64` / `cvt_f64_to_f32` / `cvt_f32_to_i32` / `cvt_f64_to_i32` /
  `cvt_i32_to_f32` / `cvt_i32_to_f64`；`exec_xmm_cvt_pd` / `exec_xmm_cvt_dq` / `exec_xmm_cvt_e6`；
  `exec_0f` 新增 `0x5a/0x5b/0xe6` 分派。

### 2. 期望值表（PANOPT-FVECT2 再扩展）

- `float_vectors_ext.json` 1168→**3341 行**（+1536 cvt 边界行 + TestFloat 3e 向量并入），
  digest `0xf2b5281d2fd8c689` → **`0x82e0adafeda5ef94`**；
  `--testfloat` 并入 `f32_to_f64`/`f64_to_f32`/`i32_to_f32`/`i32_to_f64` 共 2112 条
  （逐条与 Python 复算一致才接纳；TestFloat 的 `*_to_i32` 是 minMag 口径，不入表）。
- 双源：Python SDM 规则复算 + 宿主机 SSE 内联汇编探针 **3341/3341**。FVECT1 2016 条不动。
- `tests/float_vectors_ext.rs`：新增 `sse_cvt_matches_fvect2_table`（reg/mem 两种源形态）、
  `sse_cvt_scalar_preserves_high_and_packed_zero_extend`；测试 3→**5** 条。

### 3. 覆盖与门禁

- `opcode_coverage` 129→**138**（+9）；差分 case 102→**104**（`sse_fp_cvt_ps_pd`、`sse_fp_cvt_dq`）；
  d34 两条篡改断言 + CI Gate 3h 第 **22** 条。语义档 **104/104** `diffs:0 equal:true`
  （Unicorn 2.1.4 离线桥）；严格档 **3390→3550** 处全 KnownNoise（+160），
  `needs_review:0 accepted:true`。
- 全量 594→**607**（debug/release 各 607，0 failed）；12 条 golden 零漂移，
  `release --verify` → `ok:true`；发布点三处一致 **0.52.0**。
- 边界不变：WP3.7 整体未达成（x87 / SSE 标量↔GPR 转换 / 搬移·重复 / AVX / FMA 未做）；
  M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）。


## [0.51.0] · 2026-12-20 · SSE 浮点比较（CMP 8 谓词 + UCOMI/COMI 写 EFLAGS）+ FVECT2 谓词扩展

### 1. 实现范围（8 个 opcode 形态）

- `CMPPS/PD/SS/SD`（`0F C2` + imm8，四路 mandatory-prefix：无前缀 PS / 66 PD / F3 SS / F2 SD）：
  8 谓词（EQ/LT/LE/UNORD/NEQ/NLT/NLE/ORD）按 IEEE-754 compareQuiet 写 lane 全 1/全 0；
  imm8 高位真机忽略（实现 `imm & 7`）；标量只写低 32/64 位、高 96/64 保留；
  reg,reg 与 reg,m128/m32/m64 均支持。
- `UCOMISS/UCOMISD`（`0F 2E`）、`COMISS/COMISD`（`0F 2F`）：只写 ZF/PF/CF 并清 OF/SF/AF，
  不写 XMM/GPR；无序 ZF=PF=CF=1、大于全 0、小于 CF=1、等于 ZF=1；COMI 与 UCOMI 同行为
  （无异常模型，ADR 0051 明示）。`F3/F2 0F 2E/2F`（含 66 叠加）真机 #UD → 显式 Fault。
- 实现：`exec_xmm_cmp(spec:(bits,scalar))`、`fp_cmp_pred`、`fp_cmp_lane32/64`、`exec_xmm_ucomi`。

### 2. 期望值表（PANOPT-FVECT2 再扩展）

- `float_vectors_ext.json` 1152→**1168 行**（1024 min/max + 144 cmp），digest
  `0x419637d32497ae69` → **`0xf2b5281d2fd8c689`**；新增 `f32_cmp_*`/`f64_cmp_*`
  8 谓词 × 9 对边界值（1<2、2>1、等值、±0、QNaN/SNaN 源1/源2）。
- 双源：Python IEEE-754 compareQuiet 独立计算 + 宿主机 SSE 内联汇编探针
  （**1168/1168 匹配**）。FVECT1 2016 条 digest 不动。
- `tests/float_vectors_ext.rs`：契约 + 1024 min/max 双路径 + **144 条 CMP 谓词**逐条驱动
  （打包写满 + 标量高位保留），新增第 3 条测试。

### 3. 覆盖与门禁

- `opcode_coverage` 116→**129**（+13）；差分 case 100→**102**
  （`sse_cmp_imm_predicates`、`sse_fp_compare_flags`）；d33 两条篡改断言 + CI Gate 3h 第 21 条。
- 语义档 **102/102** `diffs:0 equal:true`（Unicorn 2.1.4 离线桥）；严格档
  **3162→3390** 处全 KnownNoise（+228），`needs_review:0, accepted:true`。
- Unicorn 桥 `UC_ERR_INSN_INVALID` 归一化为 `fault:UD`（非法编码的语义档对齐）。
- 全量 578→**594**（opcode_coverage +13 / float_vectors_ext +1 / d33 +2）；
  12 条 golden 零漂移，摘要 `0x34c07b816b4d3943` 不变；发布点三处一致 **0.51.0**。
- 边界不变：WP3.7 整体未达成（x87 / SSE 浮点转换搬移剩余 / AVX / FMA 未做）；
  M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate。


## [0.50.0] · 2026-12-19 · SSE 浮点位逻辑 + 极值（MIN/MAX）+ FVECT2 期望值表

### 1. 实现范围（16 个 opcode 形态）

- **位逻辑**：`0F 54/55/56/57` 的 `ANDPS/PD`、`ANDNPS/PD`、`ORPS/PD`、`XORPS/PD`
  （无前缀 PS / 66 PD；整 128 位按位，`ANDN = ~dest & src`，源是 `rm`）。
  真机探针：这组 opcode 带 F2/F3 前缀（含 `66+F3`）是 **#UD**，解释器显式 Fault。
- **极值**：`0F 5D/5F` 的 `MINPS/PD/SS/SD`、`MAXPS/PD/SS/SD`（四路 mandatory-prefix
  分派：无前缀 PS / 66 PD / F3 SS / F2 SD；标量写低 lane 保留高位）。
  真机探针：任一源 NaN（含 SNaN）或两源均为 ±0 → 返回**源2（rm）原样位模式，不 quiet**；
  等值也返回源2；`min(-0,+0)=+0`、`max(+0,-0)=-0`。
- 新增 `exec_xmm_fp_logic`、`fp_minmax_lane`、`exec_xmm_minmax`（复用 `read_scalar_fp` /
  `write_scalar_fp_low` / `read_xmm`）；不依赖宿主 NaN payload 行为，不读 Unicorn/QEMU 源码。

### 2. 期望值表（PANOPT-FVECT2）

- 新增 `differential/float_vectors_ext.py`（纯 stdlib）+ `differential/float_vectors_ext.json`：
  `f32_min/f32_max/f64_min/f64_max` × 16 边界位模式两两组合 = **1024 条**，
  digest `0x419637d32497ae69`。Python 按 Intel SDM 规则独立计算，`--host-probe`
  用宿主 x86-64 内联汇编逐条比对（**1024/1024 匹配**）。
- **FVECT1 不动**（`float_vectors.json` 2016 条，digest `0xcb37d378f7ac57d7`）；
  Gate 5e 同时校验 FVECT1 + FVECT2 并运行 `--test float_vectors --test float_vectors_ext`。
- 新增 `crates/panopt-cpu/tests/float_vectors_ext.rs`：契约（schema/digest/位宽/边界）
  + 1024 条逐条驱动打包与标量两条路径（2048 次执行全匹配）。

### 3. 覆盖与门禁

- `opcode_coverage` 108→**116**（+8）；差分 case 98→**100**（`sse_fp_logic_minmax`、
  `sse_fp_minmax_scalar`）；d32 篡改断言（RBX = maxps lane0 结果位）+ CI Gate 3h 第 20 条。
- 语义档 **100/100** `diffs:0 equal:true`（解释器 vs Unicorn 2.1.4 真后端）；
  严格档 **2958→3162** 处全 KnownNoise（+204），`needs_review:0, accepted:true`。
- 全量 567→**578**（opcode_coverage +8 / float_vectors_ext +2 / d32 +1）；
  12 条 golden 零漂移，摘要 `0x34c07b816b4d3943` 不变；发布点三处一致 **0.50.0**。
- 边界不变：WP3.7 整体未达成（x87 / SSE 浮点剩余比较转换搬移 / AVX / FMA 未做）；
  M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate。


## [0.49.0] · 2026-12-19 · SSE 打包浮点（10 opcode）+ 修复 REG-013 标量 SQRT 单源缺陷

### 1. 实现范围

同一组 opcode 按 mandatory prefix 四路分派：无前缀打包 PS（4×f32）/ 66 打包 PD（2×f64）/
F3 标量 SS / F2 标量 SD，覆盖 ADD/SUB/MUL/DIV/SQRT（0F 58/5C/59/5E/51），本版新增 10 个打包形态。
打包结果写满 128 位、lane 互相隔离；支持 reg,reg 与 reg,m128（16 字节小端）。

### 2. 语义与缺陷修复（REG-013）

- `SQRTPS/SQRTPD`（以及 SQRTSS/SQRTSD）是**单源**运算：只取源 `rm`，忽略目的旧值。
- 0.48.0 的标量 SQRT 误用目的寄存器旧值（`a.sqrt()`），因测试/差分都用 `xmm1,xmm1` 同寄存器
  形式而未被发现；0.49.0 在实现打包浮点时按 Intel SDM 复核单源语义发现并修复，登记 **REG-013**。
- 新增共用 `fp_lane` 与 `fp32_result` / `fp64_result`：IEEE-754 RNE 位模式运算；
  显式 NaN 收口（真机 SSE 探针：源1为 NaN 优先并 quiet；仅源2为 NaN 取源2；无效运算 →
  x86 indefinite `0xFFC00000` / `0xFFF8000000000000`），不依赖宿主 NaN payload 差异。
- 无前缀 `0F 10`（MOVUPS）仍未实现 → Fault；无前缀 `0F 58` 必须按 ADDPS 改满 4 lane（测试钉死与 ADDSS 差异）。

### 3. 覆盖与门禁

- 期望值表 2016 条逐条驱动**打包**指令与**标量**指令两端（`sse_packed_float_matches_testfloat_vectors`、
  `sse_scalar_float_matches_testfloat_vectors`），位模式 2016/2016 全匹配；REG-013 锚点
  `reg_013_scalar_sqrt_is_single_source`（目的旧值 9.0 ≠ 源 4.0）。
- `opcode_coverage` 102→**108**；差分 case 96→**98**（`sse_packed_float_ps/pd`）；
  d31 篡改断言（RBX = lane3 结果位）+ CI Gate 3h 第 19 条。
- 语义档 **98/98** `diffs:0 equal:true`（解释器 vs Unicorn 2.1.4 真后端）；
  严格档 **2802→2958** 处全 KnownNoise（+156 = PS 72 + PD 84），`needs_review:0, accepted:true`。
- 全量 560→**567**（opcode_coverage +6 / d31 +1）；12 条 golden 零漂移，摘要不变；
  发布点三处一致 **0.49.0**。
- 边界不变：WP3.7 整体未达成（x87 / 浮点比较极值与逻辑 / AVX / FMA 未做）、M3 3/8、
  AC-11 ⚠️、Unicorn 离线桥、零外部 crate。


## [0.48.0] · 2026-12-19 · SSE 标量浮点实现（期望值表 + 12 opcode）

本版实现 SSE 标量浮点（F3 单精度 / F2 双精度），并交付驱动它的期望值表生成器。
全程走"Intel 语义 + 公开测试向量"路径，不读 Unicorn/QEMU 源码（GPL 风险）。

### 1. 期望值表生成器（ADR 0047）

- 用户拍板路径：权威源 Berkeley TestFloat 3e（**BSD-3-Clause**），便携源 Python 纯 std 复算，双源交叉验证；
  纯数据交付，不进 Cargo workspace、不链接主产物。
- 生成 `differential/float_vectors.json`：**PANOPT-FVECT1** / 2016 条 /
  digest `0xcb37d378f7ac57d7`；10 类运算（f32/f64 × add/sub/mul/div/sqrt）+ 显式边界。
- Unicorn 交叉验证 1616/1616 全匹配；过程中抓出并修正手工边界错误
  `-0 + +0 = +0`（IEEE-754 6.3），证明双源验证有效。

### 2. SSE 标量浮点实现（ADR 0048）

- 12 个 opcode 形态：MOVSS/MOVSD + ADD/SUB/MUL/DIV/SQRT 的 SS/SD 形式。
- 关键边界（Unicorn 探针实证）：MOVSS reg←reg 保留高 96 位、reg←mem 高位清零；
  标量运算只改低 lane；无前缀时 Fault，不静默当浮点执行。
- 期望值来自 TestFloat 表，用 `f32/f64::from_bits` 做位模式运算，RNE 语义逐位一致。

### 3. 覆盖与门禁

- `opcode_coverage` 98→**102**（4 条）；差分 case 94→**96**（`sse_scalar_float_ss/sd`）。
- 篡改断言 d30 + CI Gate 3h 第 18 条；语义档 96/96 `diffs:0`；
  严格档 **2802** 处全 KnownNoise（2646→2802），`accepted:true`。
- 全量 555→**560**（opcode_coverage +4 / d30 +1）；12 条 golden 零漂移，摘要不变；发布点三处一致 **0.48.0**。
- 边界不变：WP3.7 整体未达成（x87 / 打包浮点 / AVX / FMA 未做）、M3 3/8、AC-11 ⚠️、
  Unicorn 离线桥、零外部 crate。
- 另新增 Rust 契约门禁 `crates/panopt-cpu/tests/float_vectors.rs`（表 schema/digest/位宽/边界）与
  CI Gate 5e（不重跑生成器），守护期望值表不被篡改。


## [0.47.0] · 2026-12-19 · CLI 安全与质量收口（修复 REG-012 深层 JSON 栈溢出）

### 1. 真实缺陷（REG-012）

`release::ReleaseManifest::parse` 与 `audit::AuditChain::parse` 各自实现了零依赖 JSON 子集
解析器，`JsonParser::value()` 对 `[` / `{` 递归调用自身且**没有深度上限**。
实测 50000 层 `[[[…]]]`（或 `{"a":…}` 嵌套）直接打穿默认 8 MB 调用栈 → **SIGABRT（rc=134）**，
一个文件即可打崩 `panopt release --verify` / `audit --verify` / `audit --replay` /
`release --cross-check`。0.45.0 的三项审计（确定性 / Fault 分类 / fuel 记账）**不覆盖输入面**，
所以此前未暴露。

**修复**：两解析器加 `depth: usize` 字段与 `MAX_JSON_DEPTH = 64`。`value()` 遇容器先
`enter()`（超限返回 `Err(Parse("JSON 嵌套深度超过上限 64"))`），退出容器 `depth -= 1`。
合法 schema 最深 4 层（`steps` → 对象 → `report` → `verdict` → `evidence`），
64 对合法输入宽松到不可能误伤、对恶意构造足以 fail-closed；**不是 panic/abort，是返回 Err**，
CLI 按既有约定 `fail()` 退出 64。
新增 2 条回归锚点：`reg_012_release_parse_…`、`reg_012_audit_parse_…`（500 层必拒且含
「嵌套深度」、64 层不触发上限）；反证：去掉深度比较后测试立即失败，恢复后通过。

### 2. 顺带修复

- `release` / `audit` 解析失败的**双重前缀**（`清单解析失败: 清单解析失败: …`）：
  `ReleaseError`/`AuditError` 的 `Display` 已自带前缀，CLI 不再重复包一层。
- usage 文案 `cpu-diff --emit-cases` 写「85 个 case」→ 同步为 **94**。

### 3. 边界抽样（已确认无缺陷）

截断 PE（0x40–0xa0）、1–64 字节极小输入、空文件 / `{}` / `garbage` 喂给
audit/release/corpus/ledger/cpu-diff、非 UTF-8 与截断的 PFBT、100000 条 STATE 的 PFBT（100 MB，
0.45 s / 270 MB 峰值）、20000 个 CASE（80 MB）——全部有界，无 panic。

### 4. 覆盖与门禁

全量 **551 → 553**（2 条 REG-012 锚点）；94 case 不变；严格档 **2646** 处全 KnownNoise；
12 条 golden 零变化；`release --verify ok:true`；发布点三处一致 **0.47.0**；
新增 **CI Gate 3t**（CLI 端深层 JSON 必须 rc=64 且带「嵌套深度」、不得 SIGABRT）；
新增 AC-55 / ADR 0046 / §13.42；`docs/REGRESSIONS.md` 登记 REG-012（共 12 条）。
边界不变：WP3.7 整体未达成、M3 停在 3/8、AC-11 ⚠️、Unicorn 仍是离线桥。

### 5. 合规修正（2026-12-19）

核对 Unicorn 官方仓库 `COPYING` / README，许可为 **GPL-2.0**；此前 `THIRD_PARTY.md`
与 ADR 0013 误记为 BSD-3-Clause，本轮已更正并重签 `PANOPT-REL1.json` 的
`third_party_sha256`（golden 摘要 `0x34c07b816b4d3943` 不变）。现有「独立进程 +
文本协议 + 分离分发」边界不变，不链接进主产物、C ABI 零改动。详见
`/workspace/panopt-unicorn-license-and-perf.md`。

## [0.46.0] · 2026-12-19 · 常驻批级接口候选 ADR（零代码改动）

本版**零代码改动**：依据 ADR 0039 实测（case 级 6181 µs/次可行、step 级 2053 µs/往返
不可行、85/85 语义一致），收敛成 ADR 0045 **批级契约草案**（`run_case`/`run_batch`
一次跑完整 case 轨迹、`step` 零改动、六条准入门槛、失败自动回退离线桥），并明确
**为何仍不接入默认路径**（常驻整批 525 ms vs 一次性桥 562 ms 收益有限）。
是否实施由用户另行决定。测试数 / case 数 / 严格档数字全部不变（551 / 94 / 2646）；
新增 AC-54 / ADR 0045 / §13.41。边界不变：WP3.7 未达成、M3 3/8、AC-11 ⚠️。


## [0.45.0] · 2026-12-18 · 确定性 / fail-closed / fuel 审计（零新指令，WP2.7 延续）

### 1. 三项审计结论（ADR 0044）

- **确定性**：全仓 9 处 `HashMap`/`HashSet` 逐处判定，无一处迭代进入 JSON 字段顺序
  （`score::per_objective` 只累加不迭代、`attck_navigator_layer` 仅测试调用、
  `Engine.cache` 只 get/insert）→ **零缺陷**。
- **fail-closed**：142 处 `Exec::Fault` 抽样五类，未实现进报表、非法/MMX 形式不进，
  分类正确 → **零缺陷**；补 1 条负例断言守住「未实现 ≠ 非法」。
- **fuel**：`run()` 每 step `tick(1)` 统一扣减，SSE/REP 不漏不重 → **零缺陷**；
  补 1 条锚点断言钉死逐 step 扣 1 与 fuel 耗尽 fail-closed。
- **如实写零缺陷，不虚构 REG-012。**

### 2. 覆盖与门禁

`opcode_coverage` 96→**98**（2 条审计锚点）；全量 549→**551**（debug / release）。
无新指令、无新 case（仍 **94**）、严格档仍 **2646** 全 `KnownNoise`；
12 条 golden 零漂移；`release --verify ok:true`；发布点三处一致 **0.45.0**。
新增长期计划 §13.40 审计结论表，从此三条隐忧有书面结论而非口头。
## [0.44.0] · 2026-12-18 · SSE2 XMM↔GPR / 字节移位 / SHUFPD（整数表清表，WP3.7 延续）

### 1. 新骨架（ADR 0043）

`PMOVMSKB`/`MOVMSKPS`/`MOVMSKPD`/`PEXTRW` 第一次让指令**只写 GPR 不写 XMM**：
新增 `exec_xmm_msk`（按 lane 宽 8/32/64 参数化提取符号位）与 `exec_xmm_pextrw`；
`PINSRW` 反向 `GPR→XMM` 插字用 `exec_xmm_pinsrw`；`SHUFPD` 用独立 `exec_xmm_shufpd`
（imm[0] 选目的 qword、imm[1] 选源 qword，与 SHUFPS 规则完全不同）。
`PSLLDQ`/`PSRLDQ` 是整寄存器字节移位，内联在 `exec_xmm_imm_shift` 的 `/7` `/3` 分支。
- **清表**：SSE2 整数表 20 条指令全落地（除明确排除项）。

### 2. 探针与覆盖

Unicorn 2.1.4 三组数据 × 全指令 = **23/23 OK**；独立 Python 计算器逐位印证。
三个坑由探针抓出：SHUFPD 高半源写反、PMOVMSKB 漏 `>>7` 且源寄存器选错、
`0F 50` 无前缀是合法 MOVMSKPS（不是 MMX）。`0F C4/C5` 无前缀（MMX）显式 Fault。
新增 3 case（91→**94**）、d29（RAX bit7，首次 GPR 侧篡改）、CI 第 17 条。
`opcode_coverage` 91→**96**；全量 543→**549**（debug / release）。

### 3. 实测

语义档 **94/94 相等**；严格档 2522→**2646** 处全 `KnownNoise` / `accepted:true`；
12 条 golden 零漂移；`release --verify ok:true`；发布点三处一致 **0.44.0**。
新增长期计划 §13.39 **SSE2 整数覆盖表**（从此「还剩什么」可查表，不靠 grep）。

## [0.43.0] · 2026-12-18 · SSE2 跨 lane 归约与平均（WP3.7 延续）

### 1. 新骨架（ADR 0042）

`PMADDWD`(66 0F F5) 把 8 个 i16 两两相乘求和成 4×32 位（回绕、非饱和）；
`PSADBW`(66 0F F6) 把 16 个 u8 绝对差分按每 8 个累加成 2×64 位。两者输出 lane
比输入宽，不能塞进 `exec_xmm_lane_op` → 新增 `exec_xmm_reduce_op`，负责分组、
累加、mask 与移位隔离。`PAVGB`(E0)/`PAVGW`(E3) 用 `(a+b+1)>>1`，仍在等宽骨架内
用 u128 中间值避免进位丢失。

### 2. 探针与覆盖

Unicorn 2.1.4 三组数据 × 4 指令 = **12/12 OK**；独立 Python 计算器逐位印证。
新增 2 case（`sse2_pmaddwd_psadbw`、`sse2_pavg_bw`），case **89→91**；d16 加逐位期望；
d28 翻 PSADBW 的 64 位 lane1（bit64）；CI 第 16 条。`opcode_coverage` 88→**91**；
全量 **539→543**（debug / release）。

### 3. 实测

语义档 **91/91 相等**；严格档 2426→**2522** 处全 `KnownNoise` / `accepted:true`；
12 条 golden 零漂移；`release --verify ok:true`；发布点三处一致 **0.43.0**。

## [0.42.0] · 2026-12-18 · SSE2 字节/字补齐（WP3.7 延续）

0.41.0 的边界盘点在 `exec_0f` 的 68 个分支里逐条 grep，确认 SSE2 整数表仍缺 20 条指令，
其中 8 条属于**纯 lane 骨架可直接覆盖**的字节/字补齐：`PADDB`(66 0F FC)、`PSUBB`(F8)、
`PCMPEQB`(74)、`PCMPEQW`(75)、`PCMPGTB`(64)、`PCMPGTW`(65)、`PCMPGTD`(66)、`PMULHUW`(E4)。

### 1. 探针与独立期望值（ADR 0041）

- Unicorn 2.1.4 用两组含 `0x80`/`0x7f`/`0xff` 符号边界的数据 × 8 条指令 = **16/16 OK**；
  独立 Python 计算器逐位给期望，两者一致后才写入测试。
- 探针初版把 `PCMPEQB` 相等 lane 写成 `0xffff`，8 位 lane 溢出污染相邻字节 —— 被
  Unicorn 与独立计算器交叉抓出，修正为 `0xff`。
- `PCMPGTB/W/D` 有符号；`PMULHUW` 无符号高 16 位，与 `PMULHW` 在同组输入上结果不同，
  `opcode_coverage` 用相邻两条断言钉死。

### 2. 实现与覆盖

- 8 个 opcode 全部复用 `exec_xmm_lane_op`，**不加新骨架**；`0x64/65/66` 在 `0F` 二级表合法，
  不与主表段前缀/opsize 前缀冲突。
- 新增 2 个差分 case（`sse2_addsub_bytes`、`sse2_cmp_eq_gt`），case **87→89**；`d16` 加逐位期望。
- **d27**：翻 `sse2_addsub_bytes` XMM0 byte1（bit8），语义档指认 `xmm[0]` —— 与 d25（dword/
  bit96）、d26（word/bit32）构成 byte/word/dword 三级粒度反证；CI Gate 3h **第 15 条**。
- `opcode_coverage` **82→88**；全量测试 **532→539**（debug / release 双跑）。

### 3. 实测

语义档 **89/89 相等**（`diffs:0`/`equal:true`）；严格档 `--classify` **2426 处全 KnownNoise**
（2330→2426）、`needs_review:0` / `accepted:true`；12 条 golden 零漂移；
`release --verify ok:true`；发布点版本三处一致 **0.42.0**。

## [0.41.0] · 2026-12-17 · SSE2 16 位洗牌 PSHUFLW / PSHUFHW（WP3.7 延续）

0.39.0 之后边界清单仍点名 `PSHUFLW` / `PSHUFHW` / `PSHUFW` 未实现。这三条与 PSHUFD
**共用同一个 `0F 70`**，只能靠前缀区分（`F2` = PSHUFLW、`F3` = PSHUFHW、`66` = PSHUFD、
无前缀 = MMX PSHUFW）。0.40.0 的 `exec_0f` 拿不到 `rep`，`F2/F3 0F 70` 会被**静默当成
PSHUFD 执行** —— 是真实语义缺口，本版修掉。

### 1. 前缀分派 + 新骨架（ADR 0040）

`exec_0f` 增加 `rep: u8` 参数（`exec_opcode` 早已有 `rep`），`0x70` 分支按
`0xf2 → PSHUFLW`、`0xf3 → PSHUFHW`、`_ if opsize16 → PSHUFD`、其余 → Fault 分派。
新增 `exec_xmm_pshuf_w(..., high: bool)` 专用骨架：16 位 word 粒度、源 = rm、
**未洗的那一半也取源 rm 的原位**。

| 指令 | 编码 | 粒度 | 语义 |
|---|---|---|---|
| `PSHUFLW` | `F2 0F 70 /r ib8` | 低 4 word 洗、高 4 word 取源 | imm 每 2 位选源 word 0..3 |
| `PSHUFHW` | `F3 0F 70 /r ib8` | 高 4 word 洗、低 4 word 取源 | imm 每 2 位选源 word 4..7 |
| `PSHUFW`（MMX） | `0F 70 /r ib8` 无前缀 | 作用于 MM0..MM7 | 本 XMM 子集**不做** → 显式 Fault |

### 2. 探针与期望值（双重印证）

- 探针（Unicorn 2.1.4）实测 6 组 imm 的 PSHUFLW/PSHUFHW 语义 **12/12 OK** 后锁定
  「保留半取源 rm」；初版按「保留半 = 目的 reg 原值」写公式被 Unicorn 全数否掉。
- 探针确认无前缀 `0F 70` 对 XMM 无效（XMM0 输出未变）→ PSHUFW 本轮不做，显式 Fault。

### 3. 差分 case 与反证

- `SSE_PSHUF_W_AB`（A = word 0x1000..0x1007、B = word 0x2000..0x2007）；
  新增 2 case：`sse2_pshuflw`、`sse2_pshufhw`（**case 85→87**）。
- d16 新增 2 条断言（末态 xmm0 与 eax 逐位相符，期望值来自独立 Python 计算器 + Unicorn 印证）。
- differential **d26**：翻转 `sse2_pshuflw`/`sse2_pshufhw` 末态 XMM0 的 **word2（bit32）**，
  语义档必须指认 `xmm[0]`（word 粒度与 dword 粒度分开印证）。
- CI Gate 3h 加 **第 14 条篡改断言**（`sse2_pshuflw` 的 bit32 → `accepted:false`）。
- opcode_coverage **79→82**：PSHUFLW 3 组 imm、PSHUFHW 3 组 imm、无前缀 0F 70 必 Fault。
- 测试总数 **528→532**（debug 532 / release 532）。

### 4. 一条被自己抓到的抄写错误

d16 的 `sse2_pshuflw` 期望值初稿把 word 排列写错（`b3 b2 b1 b0` 写成了 `b0 b1 b2 b3`）；
单测以 `left/right` 差值抓到后按 Unicorn 一致值改正 —— 与 0.39.0 的 PSHUFD 同一类教训。

## [0.40.0] · 2026-12-16 · CLI 覆盖率收口 + 常驻后端可行性探测（A–E 收尾）

0.39.0 的测试与审核把 0.38.0 遗留的 A–E 五项收口排上了日程：A（REG-011 补登）、
E（0.38.0 发布点治理）随 0.39.0 一起落地，本版完成 B（SSE2 洗牌与 PMULUDQ，
已随 0.39.0 发布）、C、D 的收尾。**本版不改任何指令语义、不改公开契约**。

### C · CLI 覆盖收口（ADR 0038）

| 项目 | 做法 |
|---|---|
| 缺口 | `src/bin/panopt.rs` 行覆盖 **61.79%**（575/1571 未覆盖），全工作区最低 |
| 做法 | 不加 `--test` 开关、不拆模块；新增 `args_of` / `tmp_dir` / `fixture_dir` 三个 `#[cfg(test)]` 辅助 + 7 条分族测试 |
| 新测试 | `run_dispatch_help_version_and_usage_exit_codes`、`scan_commands_cover_windows_linux_and_compat_path`、`trace_dump_report_coverage_fixtures_and_bench_commands`、`corpus_ledger_and_audit_cli_full_matrix`、`release_and_backend_verify_cli_error_paths`、`cpu_diff_subcommand_matches_pure_helpers`、`fuzz_and_isolate_commands_cover_cli_paths` |
| 结果 | `bin/panopt.rs` **61.79% → 89.49% 区域 / 91.25% 行**；全工作区 **87.94% → 90.85% 区域 / 90.74% 行**（CI G6 ≥80% 门禁有富余） |

三条写测试时踩到的边界（均已在测试里钉死）：

- `persistence_windows.exe` 的 `cmd_report` 是 **1（suspicious）** 不是 0；改正后另加
  `clean_windows.exe → 0` 作对照，避免「两个样本都判 1」也过。
- `corpus --generate 4 --seed 2` 会覆盖同一 `man` 路径成 4 条，与 8 条 samples 不匹配
  必 exit 3；改用独立 `man2`，并**显式断言「man2 + 8 条 samples → 3」**作为负例。
- `cmd_isolate` 在 `cargo test` 下取到的是测试二进制（子进程把 `scan` 当过滤词），
  故只断言 `--readonly-root` / `--harden-writes` 单独出现返回 **64**；
  真子进程路径留给 `tests/sandbox.rs` / `tests/isolation.rs` —— 不为好测改隔离语义。

### D · 真后端「离线桥 → 可选常驻后端」可行性探测（ADR 0039，只探测不接入）

| 项 | 实测 |
|---|---|
| 一次性桥整批（85 case，含起进程 + `import unicorn`） | **562 ms** |
| 单 case 子进程（外推 85 个） | ≈ **51 ms/个 → 4.4 s** |
| 常驻进程：首请求（含首次 `import`） | **5 ms** |
| 常驻进程：其余 84 次 case 级请求 | 平均 **6181 µs/次**，P50 **4933 µs** |
| 常驻整批（不含首次 import） | ≈ **525 ms** |
| **step 级往返**（200 次 ping-pong） | **2053 µs / 往返** |
| 语义一致性 | **85/85 逐字节相等**（`rdtsc_cpuid` 为已知噪声，见下） |

- **结论**：**case 级 / 批级常驻可行**（6.2 ms/次，收益在批量：省掉每 case 起进程的 51 ms）；
  **step 级 RPC 不可行**（2.05 ms/往返 → 单 case 40~80 ms、85 case 光通信 3.4~6.8 s，
  比解释器单步慢 4~5 个数量级）。`CpuBackend::step` 的「每步同步回 `Cpu`/`GuestMemory`」
  契约决定了它原生就是 step 级形状 —— 要接常驻后端必须**新增批级契约**，另立 ADR。
- **不接入默认路径**：默认仍是解释器 `Interpreted`，真后端仍是离线桥 + 见证
  （`PfbtWitnessBackend`，ADR 0017）。理由：step 级不可行 + 收益只在批量 + 常驻引入
  「长连接状态」新失效模式（半截响应、超时、崩溃）。
- **两条归一化如实登记**：① 一次性桥只把 `PFBT1/BACKEND` 头放首块（`BACKEND` 行在末尾），
  常驻进程每块自带完整头 → 比较前两边归一化到「从 `CASE 行` 起」并剥 `BACKEND` 行；
  ② `rdtsc_cpuid` 的 RAX 取自真实时钟（同一桥跑两次也不相等），列入
  `KNOWN_NOISE = {"rdtsc_cpuid"}` 后 85/85 相等 —— 与既有
  `semantic_volatile_regs("rdtsc_cpuid")` / `DiffKind::Rdtsc` 归类一致，**不是新缺陷**。
- **保留方向（未排期）**：批级常驻接口 + 换行 JSON 分帧协议；若想降 step 级成本，
  唯一有量级希望的是同进程 `ctypes` 调 libunicorn，但那会把 C 依赖带进 SDK 主产物，
  与「零外部 crate」红线冲突，**不推荐**。

### 实测与门禁

- 全量 **521 → 528**（bin `panopt` 21 → 28），debug / release 双跑各 **528**、0 failed。
- `cargo fmt --all -- --check` / `cargo clippy --workspace --all-targets -- -D warnings` 绿。
- 12 条 golden 判定逐字段零变化，`golden_digest=0x34c07b816b4d3943`；
  规则集指纹未变；`release --verify` → `ok:true`、`samples:12`、`abi_version:0x000100`。
- 发布点版本三处一致：`Cargo.toml` **0.40.0** / `panopt version` **0.40.0** /
  新生成 `PANOPT-REL1` `version` **0.40.0**（Gate R0）；重新生成的清单与固化清单
  逐字段一致（仅 `version` / `generator` 两字段随版本升级）。
- Python 19 条契约镜像测试 + 10 个示例全过。

### 仍然的边界

不实现 x87 / AVX / FMA / SSE 浮点、SSE2 饱和乘、`PSHUFLW`/`PSHUFHW`/`PSHUFW`；
`0F 38` 只实现 `00`；Unicorn 仍是离线桥、**未接入常驻后端**；严格档归档是规则分类、
非逐条人工审阅；`CpuBackend` / `PFBT v1` 公开契约零改动；**WP3.7 整体仍未达成**；
**M3 仍停在 3/8**；AC-11 ⚠️；零外部 crate 红线不变。新增 **AC-48**、ADR 0038 / 0039。

## [0.39.0] · 2026-12-16 · SSE2 洗牌与 PMULUDQ 语义（WP3.7 延续）

0.38.0 补齐 PUNPCK 交错后，边界清单仍点名 SHUF/PSHUFD 洗牌与 `PMULUDQ` 未实现。
本版补 `PSHUFD` / `SHUFPS` / `PSHUFB` / `PMULUDQ`，四个 opcode 形态各异
（`66 0F 70 imm8` / `0F C6 imm8` / `66 0F 38 00` 二级转义 / `66 0F F4`），
各自新增专用骨架并接入 PFBT v1 真后端逐位差分。

### 实现要点

| 项目 | 做法 |
|---|---|
| `PMULUDQ` | `66 0F F4 /r`：2×64 位 lane，每 lane 取两源**低 32 位**无符号乘得 64 位（不是 64 位等宽 lane 闭包，否则高 32 位也被乘进去） |
| `PSHUFD` | `66 0F 70 /r ib8`：单源洗牌；imm8 每 2 位选**源 rm**的 1 个 dword（源是 rm 不是 reg —— 探针反证，初版弄反） |
| `SHUFPS` | `0F C6 /r ib8`：低 2 dword 取自**目的 reg**、高 2 dword 取自**源 rm**（与 PSHUFD 正好相反） |
| `PSHUFB` | `66 0F 38 00 /r`：逐字节查表；mask 在源 rm，bit7 置位 → 清零，否则 `(mask[i]&0x0F)` 取目的 reg 字节 |
| 4 个专用骨架 | `exec_xmm_pmuludq` / `exec_xmm_pshufd` / `exec_xmm_shufps` / `exec_xmm_pshufb`，与等宽/打包/交错骨架分离 |
| `0F 38` 二级转义 | `exec_0f` 新增 `0x38 => { let op3 = c.u8()?; match op3 { 0x00 => pshufb, _ => Fault } }`，未实现二级 opcode 显式 Fault |
| 探针与反证 | Unicorn 2.1.4 四条指令逐条确认；PSHUFD 初版把源写成目的 reg 被 Unicorn 立刻暴露，改正「源 = rm」后 4 条全 OK |

### 实测

全量 **516 → 521**（opcode_coverage +4、differential lib +1）；
`panopt cpu-diff --emit-cases` 输出 **85** 个 case、4 个新 case 全部在册；
语义档 **85/85 相等**（`diffs:0`）；严格档 `--classify` **2234 处全 KnownNoise**、
`needs_review:0` / `accepted:true`；13 条篡改断言各自 `accepted:false`，第 13 条针对
洗牌结果的高 dword lane（`sse2_pshufd` bit96，来自源 rm 的 lane1）。期望值由独立 Python
语义计算器从差分字节常量推导并与 Unicorn 真后端逐位印证，不从解释器输出抄写。
12 条 golden 判定逐字段零变化，`golden_digest=0x34c07b816b4d3943`、规则集指纹未变，
`release --verify ok:true`。新增 **AC-47**、ADR 0037。

### 仍然的边界

x87 / AVX / FMA / SSE 浮点算术、SSE2 饱和乘、`PSHUFLW`/`PSHUFHW`/`PSHUFW` 仍未实现；
`0F 38` 只实现 `00`（PSHUFB）；严格档归档是规则分类、非逐条人工审阅；Unicorn 仍是离线桥。

## [0.38.0] · 2026-12-15 · SSE2 PUNPCK 交错 lane 语义（WP3.7 延续）

0.37.0 补齐打包窄化，但边界清单仍点名 PUNPCK 交错未实现。本版补
`PUNPCKLBW/WD/DQ/QDQ` 与 `PUNPCKHBW/WD/DQ/QDQ` 共 8 个 opcode：
L 形式取两源的低 64 位、H 形式取高 64 位，按 8/16/32/64 位 lane 交错，
目的 reg 元素在前、源 rm 元素在后，并把双源交错结果接入 PFBT v1 真后端
逐位差分。

### 实现要点

| 项目 | 做法 |
|---|---|
| `PUNPCKLBW/WD/DQ/QDQ` | `66 0F 60/61/62/6C`，取两源低半按 8/16/32/64 位 lane 交错 |
| `PUNPCKHBW/WD/DQ/QDQ` | `66 0F 68/69/6A/6D`，取两源高半按 8/16/32/64 位 lane 交错 |
| PUNPCK 专用骨架 | `exec_xmm_unpack_op`：目的 reg 元素写偶数 lane、源 rm 元素写奇数 lane；与等宽 / 打包骨架分离 |
| 探针与反证 | Unicorn 2.1.4 逐字节确认 8 个 opcode 全部 OK；反证确认交错顺序颠倒与 L/H 半边混淆可区分 |

### 实测

全量 **510 → 515**（opcode_coverage +4、differential lib +1）；
`panopt cpu-diff --emit-cases` 输出 **81** 个 case、4 个新 case 全部在册；
语义档 **81/81 相等**（`diffs:0`）；严格档 `--classify` **2042 处全 KnownNoise**、
`needs_review:0` / `accepted:true`；12 条篡改断言各自 `accepted:false`，第 12 条针对
交错结果中来自源 rm 的奇数 lane（`sse2_punpck_high_bw_wd` bit8）。期望值由独立 Python
语义计算器从差分字节常量推导并与 Unicorn 真后端逐位印证，不从解释器输出抄写。
12 条 golden 判定逐字段零变化，`golden_digest=0x34c07b816b4d3943`、规则集指纹未变，
`release --verify ok:true`。新增 **AC-46**、ADR 0036。

### 缺陷入库

- **REG-011（`exec_xmm_lane_op` 写回未 mask 到 lane 宽度）**：0.36.0 修复，但当时只有
  差分 case 与语义计算器印证，没进 REGRESSIONS 编号索引。本版补 `reg_011_xmm_lane_op_masks_result_to_lane_width`
  锚点测试：`0x8000*0x0002=0x10000` 的 bit16 若不 mask 会落进 lane1 的 bit0；反证已做
  （改回无 mask 写法测试立刻失败）。`docs/REGRESSIONS.md` 索引/补充锚点/复现命令同批更新，
  合计 **11 条**。

### 发布点治理

- **Gate R0 · 发布点版本一致性**（`ci.yml` 的 `release-smoke` 首步）：`Cargo.toml`
  workspace 版本 = `panopt version` 输出 = 新生成 `PANOPT-REL1` 的 `version` 字段，
  三处必须相等，否则失败。解决的是「同一 tag 三处版本可能不同步」这一类静默漂移。
- 核对结果：`Cargo.toml` 0.38.0 / CLI 0.38.0 / `release/PANOPT-REL1.json` 0.38.0；
  `release --verify --manifest release/PANOPT-REL1.json` → `ok:true`，
  `golden_digest=0x34c07b816b4d3943`，`samples:12`，`abi_version:0x000100`；
  「重新生成的清单」与「已固化清单」逐字段一致（`diff` 为空）。
- 同步清理过时计数：README 测试数 515→516（含 x86 14→15、REG 锚点 9→11 的表述）、
  ACCEPTANCE 0.38.0 条 515→516、CI Gate 3b 标题 `REG-001~009`→`REG-001~011`。

### 仍然的边界

x87 / AVX / FMA / SSE 浮点算术、SSE2 饱和乘、`PMULUDQ`、SHUF/PSHUFD 洗牌
仍未实现；严格档归档是规则分类、非逐条人工审阅；Unicorn 仍是离线桥。

## [0.37.0] · 2026-12-15 · SSE2 打包窄化 lane 语义（WP3.7 延续）

0.36.0 补齐整数乘法与 min/max，但边界清单仍点名 SSE2 打包窄化未实现。
本版补 `PACKSSWB` / `PACKUSWB` / `PACKSSDW`，把 16/32 位源 lane 饱和到 8/16
位并打包，首次引入「结果低半来自目的 reg、高半来自源 rm」的非对称骨架，
并把高半也接入 PFBT v1 真后端逐位差分。

### 实现要点

| 项目 | 做法 |
|---|---|
| `PACKSSWB` | `66 0F 63`，8×16 位有符号 lane 饱和到 8 位有符号 `[-128,127]` |
| `PACKUSWB` | `66 0F 67`，8×16 位按有符号解释后钳到无符号 `[0,255]`（负数归零） |
| `PACKSSDW` | `66 0F 6B`，4×32 位有符号 lane 饱和到 16 位有符号 `[-32768,32767]` |
| PACK 专用骨架 | `exec_xmm_pack_op`：两源各自窄化，目的 reg 结果写低 64 位、源 rm 结果写高 64 位；与等宽 `exec_xmm_lane_op` 分离 |
| 探针反证 | 上一版探针误判 PACK FAIL（只算低 4 lane、且 PACKUSWB 错用无符号输入）；修正探针后 Unicorn 2.1.4 三条 opcode 全部 OK |

### 实测

全量 **506 → 510**（opcode_coverage +3、differential lib +1），debug / release 双跑；
`panopt cpu-diff --emit-cases` 输出 **77** 个 case、2 个新 case 全部在册；
语义档 **77/77 相等**（`diffs:0`）；严格档 `--classify` **1850 处全 KnownNoise**、
`needs_review:0` / `accepted:true`；11 条篡改断言各自 `accepted:false`，第 11 条针对
PACK 结果高半（`sse2_pack_wb` bit96，来自源 rm）。期望值由独立 Python 语义计算器
从差分字节常量推导并与 Unicorn 真后端逐位印证，不从解释器输出抄写。12 条 golden
判定逐字段零变化，`golden_digest=0x34c07b816b4d3943`、规则集指纹未变，
`release --verify ok:true`。新增 **AC-45**、ADR 0035。

### 仍然的边界

x87 / AVX / FMA / SSE 浮点算术、SSE2 饱和乘、`PMULUDQ`、SHUF/PSHUFD
仍未实现；严格档归档是规则分类、非逐条人工审阅；Unicorn 仍是离线桥。
WP3.7 **整体仍未达成**；M3 停在 3/8；AC-11 ⚠️ 结论不变。

## [0.36.0] · 2026-12-15 · SSE2 整数乘法与 min/max lane 语义（WP3.7 延续）

0.35.0 补齐饱和整数加减，但边界清单仍点名 SSE2 整数乘法与 min/max 比较未实现。
本版补 `PMULLW`/`PMULHW`（16 位有符号乘取低/高半）与 `PMINUB`/`PMAXUB`/
`PMINSW`/`PMAXSW`（8 位无符号 / 16 位有符号逐 lane 取极值），并修复了一个由
真后端差分反证暴露的公共骨架缺陷。

### 实现要点

| 项目 | 做法 |
|---|---|
| `PMULLW` / `PMULHW` | `66 0F D5/E5`，8×16 位有符号 lane 相乘，分别取低 16 / 高 16 位（高 16 位按算术右移） |
| `PMINUB` / `PMAXUB` | `66 0F DA/DE`，16×8 位无符号 lane 逐 lane 取最小 / 最大 |
| `PMINSW` / `PMAXSW` | `66 0F EA/EE`，8×16 位有符号 lane 逐 lane 取最小 / 最大 |
| lane 骨架修复 | `exec_xmm_lane_op` 结果写回前统一 `& mask` 收口到 lane 宽度；否则乘法的 32 位乘积左移会溢出污染相邻 lane（饱和加减因结果本就在 lane 宽内才未暴露） |
| 物化通道 | `sat_case!` 泛化为 `lane_case2!`，中性命名，仍把第一条 opcode 结果物化到 EAX、第二条到 ECX |

### 实测

全量 **502 → 506**（opcode_coverage +3、differential lib +1），debug / release 双跑；
`panopt cpu-diff --emit-cases` 输出 **75** 个 case、3 个新 case 全部在册；
语义档 **75/75 相等**（`diffs:0`）；严格档 `--classify` **1754 处全 KnownNoise**、
`needs_review:0` / `accepted:true`；10 条篡改断言各自 `accepted:false`，第 10 条针对
整数乘法高 16 位 lane（`sse2_mul_low_high` lane6 bit96）。opcode 编码经 Unicorn 2.1.4
逐条最小实验确认；PMULUDQ `0F F4` 因真后端高 lane quirk 本版不纳入。12 条 golden
判定逐字段零变化，`golden_digest=0x34c07b816b4d3943`、规则集指纹未变，
`release --verify ok:true`。新增 **AC-44**、ADR 0034。

### 仍然的边界

x87 / AVX / FMA / SSE 浮点算术、SSE2 饱和乘 / 打包（`PACKSSWB`/`PACKUSWB`）、
`PMULUDQ` 仍未实现；严格档归档是规则分类、非逐条人工审阅；Unicorn 仍是离线桥。
WP3.7 **整体仍未达成**；M3 停在 3/8；AC-11 ⚠️ 结论不变。

## [0.35.0] · 2026-12-14 · SSE2 饱和整数加减 lane 语义（WP3.7 延续）

0.34.0 补齐 64 位整数与移位，但边界清单仍点名 SSE2 饱和整数运算未实现。
本版在 `Cpu.xmm: [u128;16]` 上补 `PADDSB/W`、`PADDUSB/W`、`PSUBSB/W`、
`PSUBUSB/W`，复用 `exec_xmm_lane_op` 骨架完成有符号/无符号各自上下界钳制，
并把 lane 隔离与高低 lane 结果全部接入 PFBT v1 真后端差分。

### 实现要点

| 项目 | 做法 |
|---|---|
| `PADDSB` / `PADDSW` | `66 0F EC/ED`，16×8 / 8×16 位**有符号**饱和加，钳制到补码上下界 |
| `PADDUSB` / `PADDUSW` | `66 0F DC/DD`，16×8 / 8×16 位**无符号**饱和加，钳制到 `0xff`/`0xffff` |
| `PSUBSB` / `PSUBSW` | `66 0F E8/E9`，16×8 / 8×16 位有符号饱和减 |
| `PSUBUSB` / `PSUBUSW` | `66 0F D8/D9`，16×8 / 8×16 位无符号饱和减 |
| lane 骨架 | 复用 `exec_xmm_lane_op`，回调用 Rust `saturating_add/sub`，钳制不跨 lane |
| 物化通道 | `sat_case!` 宏把 8 位结果物化到 EAX、16 位结果物化到 ECX 便于逐位断言 |

### 实测

全量 **495 → 502**（opcode_coverage +5、differential lib +2），debug / release 双跑；
`panopt cpu-diff --emit-cases` 输出 **72** 个 case、5 个新饱和 case 全部在册；
语义档 **72/72 相等**（`diffs:0`）；严格档 `--classify` **1610 处全 KnownNoise**、
`needs_review:0` / `accepted:true`；9 条篡改断言各自 `accepted:false`，第 9 条针对
高位 16 位 lane 的饱和结果（`sse2_saturate_high_lanes` lane6）。opcode 编码经
Unicorn 2.1.4 逐条最小实验确认，不与已实现的逻辑 opcode 冲突。12 条 golden
判定逐字段零变化，`golden_digest=0x34c07b816b4d3943`、规则集指纹
`ec73e75f…dd98` 未变，`release --verify ok:true`。新增 **AC-43**、ADR 0033。

### 仍然的边界

x87 / AVX / FMA / SSE 浮点算术与 SSE2 饱和乘/打包仍未实现；严格档归档是规则
分类、非逐条人工审阅；Unicorn 仍是离线桥。WP3.7 **整体仍未达成**；M3 停在 3/8；
AC-11 ⚠️ 结论不变。

## [0.34.0] · 2026-12-14 · SSE2 64 位整数与移位 lane 语义（WP3.7 延续）

0.33.0 补齐 16/32 位整数逻辑、减法与比较，但 64 位 lane 加减与移位仍落到
Unsupported。本版在 `Cpu.xmm: [u128;16]` 上补 `PADDQ`/`PSUBQ` 与
`PSLLW/D/Q`、`PSRLW/D/Q`、`PSRAW/D`，并把 lane 隔离、count 超界与算术右移
符号位饱和全部接入 PFBT v1 真后端差分。

### 实现要点

| 项目 | 做法 |
|---|---|
| `PADDQ` | `66 0F D4`，2×64 位 lane wrapping 加，进位不跨 lane |
| `PSUBQ` | `66 0F FB`，2×64 位 lane wrapping 减，借位不跨 lane |
| `PSLLW/D/Q` | `66 0F F1/F2/F3 /r` 与 `66 0F 71/72/73 /6 ib` 两种形式 |
| `PSRLW/D/Q` | `66 0F D1/D2/D3 /r` 与 `66 0F 71/72/73 /2 ib` 两种形式 |
| `PSRAW/D` | `66 0F E1/E2 /r` 与 `66 0F 71/72 /4 ib` 两种形式 |
| lane 骨架 | `xmm_lane_add/sub/shl/shr/sar` 先 mask，结果不得污染相邻 lane |
| 差分 case | 新增 `sse2_paddq_lanes` / `sse2_psubq_lanes` / `sse2_word_shifts` / `sse2_dword_shifts` / `sse2_qword_shifts` |
| 反证 | 第 8 条篡改翻转 `sse2_qword_shifts` 的 XMM0 lane1，严格档必须 `accepted:false` |

真后端差分抓到一处**桥侧 quirk**：Unicorn 2.1.4 `emu_start` 对寄存器计数形式
`66 0F F1..F3 /r` 的高 64 位 lane 复用 lane0 的 count，16/32 位形式甚至不提交
结果。没有为了迁就桥缺陷而改坏 x86 语义；差分 case 改用立即数形式
`66 0F 71/72/73 /sub ib`（Unicorn 实测正确），解释器两种形式都保留。

### 实测

| 项目 | 0.33.0 | 0.34.0 |
|---|---|---|
| PFBT v1 差分 case | 62 | **67** |
| 语义档 | 62/62 | **67/67 相等**（`diffs:0` / `equal:true`） |
| 严格档 `--classify` | 1194 全 KnownNoise | **1370 全 KnownNoise**（`needs_review:0` / `accepted:true`） |
| 篡改断言 | 7 条 | **8 条** |
| opcode_coverage | 52 | **60** |
| 全量测试 | 486 | **495** |

- 8 条篡改断言本地逐条重跑，全部 `accepted:false` 且各自命中目标 case。
- 12 条 golden 判定零变化，`golden_digest` 保持 `0x34c07b816b4d3943`，
  规则集指纹保持 `ec73e75f…dd98`，C ABI 保持 `0x000100`。
- 新增 **AC-42**、ADR 0032；红线仍 30 条。

### 边界（如实登记）

- **仍不实现**：x87 浮点、AVX、FMA、SSE 浮点算术、SSE2 饱和整数运算、
  x86-64 之外模式、特权指令、分段前缀完整语义。
- 立即数形式只覆盖 count ≤ 255 的常规场景；寄存器计数形式虽已实现，但
  Unicorn 2.1.4 桥不可作为其真后端证据。
- 严格档 1370 处差异按 `DiffKind` / 字段规则归档，非逐条人工审阅。
- Unicorn 仍是**离线桥**、非实时接管；icicle-emu / WHP 适配层与真实样本差分仍未接入。
- **WP3.7 整体仍未达成**；**M3 仍停在 3/8**（保持零外部 crate 红线）；AC-11 ⚠️。

## [0.33.0] · 2026-12-13 · SSE2 整数逻辑、减法与相等比较（WP3.7 延续）

0.32.0 只覆盖「加载 / 异或 / 整数加 / 物化」，真实样本常见的掩码、清零、相等
比较与减法仍落到 Unsupported。本版在既有 `Cpu.xmm: [u128;16]` 上补齐 SSE2 整数
逻辑与算术面，并把每条 lane 语义接入 PFBT v1 真后端差分。公共骨架
`exec_xmm_lane_op` 先把每个 lane mask 成独立无符号值，杜绝 128 位整体运算把
进位/借位从一个 lane 传播到相邻 lane。

### 实现要点

| 项目 | 做法 |
|---|---|
| `PAND` | `66 0F DB`，128 位逐位与 |
| `PANDN` | `66 0F DF`，先按位取反目标再与源逐位与 |
| `POR` | `66 0F EB`，128 位逐位或 |
| `PSUBW` | `66 0F F9`，8×16 位 lane 各自 wrapping 减 |
| `PSUBD` | `66 0F FA`，4×32 位 lane 各自 wrapping 减 |
| `PCMPEQD` | `66 0F 76`，4×32 位 lane 相等写全 1，不等写全 0 |
| 公共骨架 | `exec_xmm_lane_op`：按 lane 抽取 → 回调 → 写回，避免跨 lane 污染 |
| 差分 case | 新增 `sse2_logic_lanes` / `sse2_psubd_lanes` / `sse2_psubw_lanes` / `sse2_pcmpeqd_lanes` |
| 反证 | 第 7 条篡改翻转 `sse2_psubd_lanes` 的 XMM0 lane1，严格档必须 `accepted:false` |
| CI 修复 | Gate 3h 旧 regs 篡改脚本用 `' rip='` 收口，0.32.0 新增 `xmm=` 后会把 XMM 值混进 regs 列表；改为 `' xmm='` 收口，七条断言本地全部重跑命中 |

### 实测

| 项目 | 0.32.0 | 0.33.0 |
|---|---|---|
| PFBT v1 差分 case | 58 | **62** |
| 语义档 | 58/58 | **62/62 相等**（`diffs:0` / `equal:true`） |
| 严格档 `--classify` | 1058 全 KnownNoise | **1194 全 KnownNoise**（`needs_review:0` / `accepted:true`） |
| 篡改断言 | 6 条 | **7 条** |
| opcode_coverage | 48 | **52** |
| 全量测试 | 481 | **486**（debug 实测） |

- 4 个新 case 经 Unicorn 2.1.4 独立进程执行后 XMM0 与 EAX 逐位一致；带 `66` 前缀
  规避该版本 `emu_start` 的无前缀 XMM 提交 quirk。
- 12 条 golden 判定逐字段零变化，`golden_digest` 保持 `0x34c07b816b4d3943`，
  规则集指纹保持 `ec73e75f…dd98`，C ABI 保持 `0x000100`。
- 新增 **AC-41**、ADR 0031；红线仍 30 条。

### 边界（如实登记）

- **仍不实现**：x87 浮点、AVX、FMA、SSE 浮点算术（`ADDPS`/`MULPS` 等）、
  `PADDQ`/`PSUBQ`、SSE2 饱和整数运算、x86-64 之外模式、特权指令、
  分段前缀完整语义；`PANDN` 按 x86 语义取 `~dest & src`，不是 `dest & ~src`。
- 严格档 1194 处差异按 `DiffKind` / 字段规则归档，非逐条人工审阅。
- Unicorn 仍是**离线桥**、非实时接管；icicle-emu / WHP 适配层与真实样本差分仍未接入。
- **WP3.7 整体仍未达成**；**M3 仍停在 3/8**（保持零外部 crate 红线）；AC-11 ⚠️。

## [0.32.0] · 2026-12-12 · SSE2 最小可用子集与 XMM 逐位差分（WP3.7 延续）

0.31.0 的边界清单仍点名「x87 / SSE / AVX 浮点」。本版落地 SSE2 的**整数**
最小可用子集（`MOVDQU`/`MOVDQA` 加载、`PXOR`、`PADDD`、`PADDW`、`MOVD`），
把 `Cpu.xmm: [u128; 16]` 接入 `BackendState` 与 PFBT v1 协议，首次让 SIMD 寄存器
逐位进入真后端差分。真后端对照当场抓到一处真实语义缺陷：初版把 32 位 lane 加
挂在 `0F FD`（实为 `PADDW`），Unicorn 给出 `ffff0000` 而非期望的 `00000000`；
修正为规范 `PADDD = 0F FE`，并把 `0F FD` 补成 16 位 `PADDW`。这正是差分门禁
「能证伪自己」的价值所在。

### 实现要点

| 项目 | 做法 |
|---|---|
| CPU 状态 | `Cpu.xmm: [u128; 16]`，小端与内存布局一致；`Cpu::new()` 全 0 |
| 加载 | `0F 6F`（MOVDQA/MOVDQU）按小端读 16 字节或 reg-reg 复制，研究子集不做对齐检查 |
| PXOR | `0F EF`，128 位逐位异或 |
| PADDD | `0F FE`，4×32 位 lane 各自 wrapping 加，互不进位 |
| PADDW | `0F FD`，8×16 位 lane 各自 wrapping 加（真后端差分纠正后新增） |
| MOVD | `66 0F 7E`，XMM 低 32 位物化到 GPR/内存，零扩展高半部 |
| 前缀 | 解释器忽略 SSE 前缀；差分 case 用 `F3`/`66` 前缀规避 Unicorn 2.1.4 `emu_start` 的无前缀 quirk |
| PFBT | `STATE` 增 `xmm=<16×32hex>` 字段，缺省全 0 向后兼容；`BackendState.xmm` 纳入严格档与语义档逐位比较 |
| 归档 | 新增 `DiffKind::Xmm`，归 `NeedsReview`（客户机可见 SIMD 语义，无 volatile 例外） |

### 实测

| 项目 | 0.31.0 | 0.32.0 |
|---|---|---|
| PFBT v1 差分 case | 54 | **58** |
| 语义档 | 54/54 | **58/58 相等**（`diffs:0` / `equal:true`） |
| 严格档 `--classify` | 954 全 KnownNoise | **1058 全 KnownNoise**（`needs_review:0` / `accepted:true`） |
| 篡改断言 | 5 条 | **6 条**（新增 `sse2_paddd_lanes` 的 XMM0 结果） |
| opcode_coverage | 43 | **48** |
| 全量测试 | 474 | **481**（debug/release 各 481） |

- 4 个 SSE case 经 Unicorn 2.1.4 独立进程执行后 XMM0 与 EAX 逐位一致：
  `paddd` lane0 `ffffffff+1→00000000`、lane2 `7fffffff+1→80000000`；
  `pxor` lane0 `ffffffff^1→fffffffe`；`movd` 低 32 位物化正确。
- 12 条 golden 判定逐字段零变化，`golden_digest` 保持 `0x34c07b816b4d3943`，
  `release --verify ok:true`。
- 新增 **AC-40**、ADR 0030；红线仍 30 条。

### 边界（如实登记）

- **仍不实现**：x87 浮点、AVX、FMA、SSE 浮点算术（`ADDPS`/`MULPS` 等）、
  x86-64 之外模式、特权指令、分段前缀完整语义；`MOVDQA` 的实际差分用 `MOVDQU`
  编码等价验证（研究子集都不检查对齐）。
- 严格档 1058 处差异按 `DiffKind` / 字段规则归档，非逐条人工审阅。
- Unicorn 仍是**离线桥**、非实时接管；icicle-emu / WHP 适配层与真实样本差分仍未接入。
- **WP3.7 整体仍未达成**；**M3 仍停在 3/8**（保持零外部 crate 红线）；AC-11 ⚠️。

## [0.31.0] · 2026-12-11 · ENTER 栈帧指令与真后端差分（WP3.7 延续）

0.30.0 的边界清单里仍点名 `ENTER`。本版实现单字节 `0xC8`，并按 Intel 伪代码
区分 nesting level：0 层等价于 `push rbp; mov rbp,rsp; sub rsp,imm16`（**不压
frameTemp**），n>0 时逐层复制 `[RBP-8]` 外层帧并压入 frameTemp。4 个 case 接入
PFBT v1 真后端差分，原有的「函数序言只能靠 LEAVE 反向覆盖」缺口消掉。

### 实现要点

| 项目 | 做法 |
|---|---|
| 编码 | 单字节 `0xC8`；与 `0F C8..CF`（BSWAP）是不同路径，不冲突 |
| nesting=0 | `push RBP` → `RBP=RSP` → `RSP-=frameSize`；不压 frameTemp |
| nesting>0 | `push RBP` → 对 `i=1..n-1`：`RBP-=8; push([RBP])` → `push(frameTemp)` → `RBP=frameTemp` → `RSP-=frameSize` |
| 掩码 | `imm8 & 0x1f`，高 3 位忽略；`frameSize` 为零扩展 imm16 |
| fail-closed | 外层帧读取或任一次压栈失败即 `Step::Fault`，不静默跳过 |

### 实测

| 项目 | 0.30.0 | 0.31.0 |
|---|---|---|
| PFBT v1 差分 case | 50 | **54** |
| 语义档 | 50/50 | **54/54 相等**（`diffs:0` / `equal:true`） |
| 严格档 `--classify` | 902 全 KnownNoise | **954 全 KnownNoise**（`needs_review:0` / `accepted:true`） |
| 篡改断言 | 4 条 | **5 条**（新增 `enter_level0_frame` 的 RBP 帧指针） |
| opcode_coverage | 39 | **43** |
| 全量测试 | 468 | **474**（debug/release 各 474） |

- 12 条 golden 判定逐字段零变化，`golden_digest` 保持 `0x34c07b816b4d3943`，
  规则集指纹 `ec73e75f…dd98` 未变，`release --verify ok:true`。
- `ENTER` 的 4 个 case 经 Unicorn 2.1.4 独立进程执行后语义档全相等：
  帧指针、栈内容与 RIP 均逐位一致，说明 64 位 PushSize=8 的建模与真 CPU 对齐。
- 新增 **AC-39**、ADR 0029；红线仍 30 条。

### 边界（如实登记）

- **仍不实现**：x87 / SSE / AVX 浮点、x86-64 之外模式、特权指令、分段前缀完整语义。
- 严格档 954 处差异按 `DiffKind` / 字段规则归档，非逐条人工审阅。
- Unicorn 仍是**离线桥**、非实时接管；icicle-emu / WHP 适配层与真实样本差分仍未接入。
- **WP3.7 整体仍未达成**；**M3 仍停在 3/8**（保持零外部 crate 红线）；AC-11 ⚠️。

## [0.30.0] · 2026-12-10 · LAHF/SAHF 物化 AF 与 PUSHF/POPF 接入真后端差分（WP3.7 延续）

0.29.0 修好了 PF/AF 语义，却如实登记了两条没消掉的差分边界：**AF 没有对应的
`SETcc`**（只能靠单测覆盖），以及 **PUSHF/POPF 写入的 RFLAGS 镜像含真 CPU 恒 1 位、
IF 位**，栈页摘要必然不同。本版用单字节 `LAHF`(0x9f) / `SAHF`(0x9e) 把 AF 装进 AH
（与 `0F 90..9f` 的 SETcc 是不同编码空间，不冲突），并让语义档按 case 归一化 PUSHF
栈镜像，两条边界一起消掉。

### 实现要点

| 项目 | 做法 |
|---|---|
| LAHF | `AH ← SF:ZF:0:AF:0:PF:1:CF`；bit1 恒 1、bit3/5 恒 0，与真 CPU 一致（不是噪声） |
| SAHF | 按 AH 写回 CF/PF/AF/ZF/SF，不动 OF/DF；支持「改写 AH 再 SAHF」的反向验证 |
| AF 物化 | `ADD` 低 4 位进位 → `LAHF` 后 `AH=0x12`；`SUB` 半借位 → `AH=0x97`，直接进 GPR 比较 |
| PUSHF 归一化 | 语义档按 case 跳过栈页摘要；严格档逐位保留并归档为 `KnownNoise` |
| 归档对齐 | `conclusions::classify_for_case` 复用 `semantic_ignores_memory`，语义档忽略的字段严格档同样放行 |

这不是「放宽门禁」：语义档只跳过 PUSHF 镜像里的**未建模位**，客户机可见的
AH/AL 仍逐位比较；严格档 902 处差异全部有稳定结论，普通 case 的页内容差异仍归
`NeedsReview`。第 4 条篡改断言翻转 `af_carry_lahf` 的 AH bit4，证明 AF 确实进了比较链路。

### 实测

| 项目 | 0.29.0 | 0.30.0 |
|---|---|---|
| PFBT v1 差分 case | 46 | **50** |
| 语义档 | 46/46 | **50/50 相等**（`diffs:0` / `equal:true`） |
| 严格档 `--classify` | 793 全 KnownNoise | **902 全 KnownNoise**（`needs_review:0` / `accepted:true`） |
| 篡改断言 | 3 条 | **4 条**（RIP + bswap RAX + ALU RDX + LAHF AH） |
| opcode_coverage | 35 | **39** |
| 全量测试 | 460 | **468**（debug/release 各 468） |

- 12 条 golden 判定逐字段零变化，`golden_digest` 保持 `0x34c07b816b4d3943`，
  规则集指纹 `ec73e75f…dd98` 未变，`release --verify ok:true`。
- 新增 **AC-38**、ADR 0028；红线仍 30 条。

### 边界（如实登记）

- **仍不实现**：x87 / SSE / AVX 浮点、x86-64 之外模式、特权指令、`ENTER`、
  分段前缀完整语义。AF/PF 现已既能单测也能差分；但严格档归档仍是规则分类、
  非逐条人工审阅。
- Unicorn 仍是**离线桥**、非实时接管；icicle-emu / WHP 适配层与真实样本差分仍未接入。
- **WP3.7 整体仍未达成**；**M3 仍停在 3/8**（保持零外部 crate 红线）；AC-11 ⚠️。

## [0.29.0] · 2026-12-10 · ALU 标志语义修复与真后端差分（WP3.7 延续）

本版从一次「补 0x00–0x3f ALU」的探查开始，结论却相反：`alu_apply` 与 r/m,r、
r,r/m、imm 形式**早已完整实现**（`x86.rs` 的 `op<0x40` 前置路径）。真正的问题是
`alu_apply` 的**标志语义有缺陷**——而 0.28.0 的 41 个差分 case 恰好没有覆盖到，
因为标志在语义档被忽略、必须用 `SETcc` 物化才能被比较。

### 探针实证

三个确凿缺陷，都能用合成字节复现：

| 缺陷 | 复现 | 后果 |
|---|---|---|
| **OF 从未置位** | `mov al,0x7f; add al,1` → `0x80`，`JO`/`SETO` 恒按未溢出走 | 有符号溢出分支走错；`condition()` cc=0/1 永远同值 |
| **SBB 借位漏 CF** | 先造 `CF=1`，`sbb al,5`（`al==5`）→ `5-5-1=0xff`，但旧判 `a<b` 得 `5<5=false` | 算出 `-1` 却说没借位，后续 `ADC`/`SBB` 链断裂 |
| **PF/AF 未建模** | `JP`/`JNP` 在 `condition()` 里硬编码 `false`/`true`；`PUSHF` 只存 5 位 | 条件跳转恒真/恒假；`PUSHF/POPF` 无法纳入真后端差分 |

这些不是边角：`ADC`/`SBB` 的多精度运算、`JO`/`JNO` 的溢出检查、`JP` 的校验和分支
都是编译器与恶意代码的常见形态。0.28.0 的差分 41/41 全绿却漏掉它们，正说明
**「case 多」不等于「语义对」**——必须有针对性物化 flags 的 case。

### 修复

- **`OF` 按有符号溢出置位**：加法同号相加得异号、减法异号相减得与被减数异号时置位；
  逻辑运算（OR/AND/XOR）保持清零。
- **`SBB` 借位判定改为 `a < b + CF`**（用 u128 避免 64 位回绕），AF 半借位同样计入
  borrow-in；ADC 的低 4 位进位计入 carry-in。
- **补齐 `PF`（bit2，结果低 8 位偶校验）与 `AF`（bit4，低 4 位进位/借位）**：
  新增 `PF`/`AF` 常量与 `ALU_FLAGS`/`MODELED_FLAGS` 掩码；`condition()` cc=0xa/0xb
  接上真实 PF（不再是恒 false/true）；`PUSHF`/`POPF` 掩码扩到 7 位建模标志。
- **5 个差分 case 接入 PFBT v1**（41→46）：`add_overflow_seto` /
  `sub_overflow_seto` / `sbb_carry_in_setb` / `parity_even_setp` / `parity_odd_setnp`。
  统一用 `SETcc` 把 OF/PF/CF 物化到 RDX（语义档实际比较字段），因为 flags 本身被忽略。
- **反证链 d9/d10 + 源级退回验证**：d9 验证 5 个 case 在册/非空 step/正常 Halt；
  d10 篡改 `add_overflow_seto` 的 RDX 物化值，语义档必须报 `Registers`/`regs[2]`。
  退回验证：临时把 OF 修复改回旧行为、SBB 判据改回 `a<b`，`add_signed_overflow_*`
  与 `sbb_with_carry_in_borrows_extra_one` 两条精准变红，恢复后全绿。

### 实测

| 项目 | 0.28.0 | 0.29.0 |
|---|---|---|
| PFBT v1 差分 case | 41 | **46** |
| 语义档 | 41/41 | **46/46 相等**（`diffs:0` / `equal:true`） |
| 严格档 `--classify` | 685 全 KnownNoise | **793 全 KnownNoise**（`needs_review:0` / `accepted:true`） |
| 篡改断言 | 2 条（RIP + bswap RAX） | **3 条**（RIP + bswap RAX + ALU RDX） |
| 全量测试 | 450 | **460**（opcode_coverage +8、differential lib +2） |

- **12 条 golden 判定逐字段零变化**，`golden_digest` 保持 `0x34c07b816b4d3943`，
  规则集指纹 `ec73e75f…dd98` 未变，`release --verify ok:true`。
- 新增 **AC-37**、ADR 0027；红线仍 30 条。

### 边界（如实登记）

- **仍不实现**：x87 / SSE / AVX 浮点、x86-64 之外模式、特权指令、`ENTER`、
  分段前缀完整语义。PF/AF 本版已建模，但 `AF` 无直接 `SETcc`，**未纳入 PFBT 差分**
  （仅由 `opcode_coverage.rs` 单测覆盖）；`PUSHF/POPF` 因真 CPU RFLAGS 还有恒 1 位、
  IF 位等差异，仍未纳入差分。
- 严格档 793 处差异按 `DiffKind` / 字段规则归档，非逐条人工审阅。
- Unicorn 仍是**离线桥**、非实时接管；icicle-emu / WHP 适配层与真实样本差分仍未接入。
- **WP3.7 整体仍未达成**；**M3 仍停在 3/8**（保持零外部 crate 红线）；AC-11 ⚠️。

## [0.28.0] · 2026-12-09 · 新 opcode 接入真后端差分（WP3.7 延续）

0.27.0 全量补齐 20+ opcode，但如实登记了一条边界：**新 opcode 未接入 CPU 后端差分，
PFBT v1 的 24 case 仍基于旧子集**。后果是这 17 类指令的语义正确性只有
`tests/opcode_coverage.rs` 的**内置解释器自证**，没有独立真后端交叉验证 ——
恰好是前三次同类盲区（合成语料只覆盖已实现子集）的翻版。本版消掉这条边界。

### 修复

- **17 个新 opcode case 接入 `CASES`**（24→41）：`LEAVE` / `LOOP` / `SETcc` /
  `CMOVcc` / `XCHG` / `MOVSXD` / `BSWAP` / `IMUL imm8` / `MUL` / `DIV` / `IDIV` /
  `BSF` / `BSR` / `BTS` / `TEST r8,imm8` / `REP MOVSB` / `REPE CMPSB`。
  设计原则：flags 敏感指令用 `SETcc` / 条件跳转 / `CMOVcc` 把结果物化到**前 8 个
  通用寄存器**（语义档实际比较字段），避免真 CPU 未建模 flags 位污染比较；
  `REP` 用 `RCX=1` 单元素，绕开解释器逐元素 step 与 Unicorn 宏指令 step 的分叉；
  `PUSHF`/`POPF` 因真 CPU RFLAGS 栈内容与解释器建模 flags 子集不同，**继续由
  `opcode_coverage.rs` 单测覆盖，不纳入 PFBT 差分**。
- **归一化 Unicorn 前缀指令 step 粒度**：实测 `f3 a4`（`rep movsb`）在
  `emu_start(count=1)` 后数据已搬移但 RIP 不前进，第二次才推进 RIP；内置解释器
  把「前缀 + opcode」当一条 step。桥接层对 `0xF2`/`0xF3`/`0x66`/`REX` 前缀继续喂
  `emu_start` 直到 RIP 前进（上限 8 次防死循环）。**这是驱动层 step 边界归一化，
  不改变 CPU 执行的寄存器/内存结果**，也不放宽语义档比较字段。
- **反证链 d7 / d8 / f7**：`d7` 验证 17 个新 case 全部在册、非空 step、正常
  `Halt`；`d8` 以 `bswap_rax` 为例篡改 RAX，确认语义档报 `Registers`/`regs[0]`；
  `f7` 让 17 个新 case 走 PFBT 往返 + 宿主噪声注入（RFLAGS 未用位、RDTSC、
  R8–R15），语义档全等而严格档差异全部可归档为 `KnownNoise`。三者共同证明
  新 case 不是「恒绿摆设」。
- **CI Gate 3h 升级**：case 数断言 24→41、新增 17 个 case 名在册断言；新增
  `bswap_rax` 结果寄存器篡改断言，且**两条篡改断言各自从干净副本出发**，避免
  第二条继承第一条的篡改而失去单独证明力。

### 实测

| 项目 | 0.27.0 | 0.28.0 |
|---|---|---|
| PFBT v1 差分 case | 24 | **41** |
| 语义档 | 24/24 | **41/41 相等**（`diffs:0` / `equal:true`） |
| 严格档 `--classify` | 441 处全 KnownNoise | **685 处全 KnownNoise**（`needs_review:0` / `accepted:true`） |
| 新 opcode 真后端覆盖 | 无 | **17 case** |
| 篡改断言 | 仅 RIP | **RIP + `bswap_rax` RAX**（各自 `accepted:false`，退出 1） |

- `panopt-cpu`：lib **56** + 集成 **27** 全绿；gate 3h 完整流程本地实跑，干净档全绿、
  两条篡改断言各自独立变红。
- **12 条 golden 判定逐字段零变化**，`golden_digest` 保持 `0x34c07b816b4d3943`，
  规则集指纹 `ec73e75f…dd98` 未变，`release --verify ok:true`。
- 新增 **AC-36**、ADR 0026；红线仍 30 条。

### 边界（如实登记）

- **仍不实现**：x87 / SSE / AVX 浮点、x86-64 之外模式、特权指令、`ENTER`、
  分段前缀完整语义、PF/AF 标志位。
- `PUSHF`/`POPF` 仍未纳入 PFBT 真后端差分（真 CPU RFLAGS 栈与建模 flags 子集
  不同），仅由 `opcode_coverage.rs` 单测覆盖。
- 严格档 685 处差异按 `DiffKind` / 字段规则归档为 `KnownNoise`，**不是逐条人工
  审阅**；规则本身见 ADR 0014，误归档风险由两条篡改断言反证。
- Unicorn 仍是**离线桥**，并非实时接管主执行路径；icicle-emu / WHP 适配层与
  真实样本差分仍未接入。
- **WP3.7 整体仍未达成**；**M3 仍停在 3/8**（保持零外部 crate 红线）；AC-11 ⚠️。

## [0.27.0] · 2026-12-09 · x86 指令覆盖补齐与未实现 opcode 报表（WP3.7）

**第三次同类盲区**：0.25.0 修 triage 绕过、0.26.0 修 `ret` 结尾降级，
0.27.0 修的是同一个根因 —— **合成语料只用了解释器已实现的指令子集**。

### 探针实证

0.26.0 的 `ret` 修复在真实样本上仍不成立：真实函数尾声是 `leave; ret`，
而 `leave`(0xc9) 直接 `FAULT: 未实现 opcode 0xc9`。实测 20+ 个编译器日常产物
全部 fault：`LOOP*` / `PUSHF`/`POPF` / `MOVS`/`STOS`/`LODS`/`CMPS`/`SCAS` +
`REP` / `XCHG` / `MOVSXD` / `MOVSX` / `BSWAP` / `IMUL` / `MUL` / `DIV` /
`IDIV` / `SETcc` / `CMOVcc` / `BT` 组 / `BSF`/`BSR` / `TEST r8,imm8`。

后果链路与 0.26.0 完全同构：`未实现 opcode` → `cpu_fault` → `complete=false`
→ **已拿到的证据被降级成 `incomplete`**。`rep movsb` 拷 shellcode、
`leave; ret` 收尾、`setcc` 物化布尔 —— 这三样是恶意代码的主流形态，不是边角。

### 修复

- **全量补齐 20+ opcode 的语义**（不是只让它们「不 fault」）：每条指令按
  x86-64 规范实现寄存器 / 内存 / flags / RIP，并由 `tests/opcode_coverage.rs`
  （27 条）逐条钉死。`DIV`/`IDIV` 除零 fail-closed；`SETcc`/`CMOVcc` 复用
  `condition(cc)` 与 `Jcc` 语义一致；`CMOVcc` 条件不成立时完全不动。
- **REP 必须跨 step、逐元素扣 fuel**：`Exec::Repeat(start)` 把 RIP 拨回指令
  起点，上层每次 `step()` 扣一次 fuel —— `RCX=u64::MAX` 的 `rep stosb`
  不绕过 WP1.2 复杂度护栏。`REPE`/`REPNE` 只对 `CMPS`/`SCAS` 生效，
  且本轮比较先执行、再按 ZF 决定退出（do-while 语义）。
- **未实现 opcode 报表**：`Cpu::unsupported_opcodes` 只在两个主 fault 点
  记录，贯穿 `EmulationDetail` → `SimOutput` → `Report` → `to_json` 与
  `PANOPT-AUDIT1`；已实现 opcode 绝不进报表。**刻意不写 `notes`** ——
  `report_fingerprint` 覆盖 notes，写入会把观测性增强伪装成判定变化。

### 实测

| 项目 | 0.26.0 | 0.27.0 |
|---|---|---|
| `leave; ret` | `cpu_fault` / `incomplete` | `halted` / 正常返回 |
| `setcc` 布尔物化 | `cpu_fault` | 正确物化 0/1 |
| `rep movsb` 内存搬运 | `cpu_fault` | 逐元素复制、RSI/RDI/RCX 正确 |

- `tests/opcode_coverage.rs`：27 条全绿（含确定性、超预算 REP、报表反证）。
- 退回验证：`LEAVE` 改回 fault → 2 条红，恢复后 27 条全绿。
- 全量 **420 → 447**（opcode +27），debug / release 双跑全绿；fmt 零 diff、clippy 零告警。
- **12 条 golden 判定逐字段零变化**，`golden_digest` 保持 `0x34c07b816b4d3943`，
  规则集指纹 `ec73e75f…dd98` 未变，`release --verify ok:true`。
- 新增 **AC-35**、红线 30、Gate 3s、ADR 0025。

### 边界（如实登记）

- **仍不实现**：x87 / SSE / AVX 浮点、x86-64 之外模式、特权指令、`ENTER`、
  分段前缀完整语义、PF/AF 标志位。
- `REP` 的预算语义与真实硬件不等价（真实硬件可被中断）。
- 新 opcode 未接入 CPU 后端差分 case（PFBT v1 的 24 case 仍基于旧子集）。
- **WP3.7 整体仍未达成**；**M3 仍停在 3/8**（保持零外部 crate 红线）；AC-11 ⚠️。

## [0.26.0] · 2026-12-08 · 入口点调用约定：参数语义、返回地址哨兵、伪 PEB 移除（WP3.5）

**三条主张全部不成立：一条真实漏报、一条系统性降级、一处编造。**

0.22.0 / 0.24.0 修的都是「哪些地址该被当作入口点执行」；0.26.0 修的是紧接着的下一个问题
—— **入口点被调用时，调用约定对不对**。

### 修复

- **TLS 回调按规范签名传参**（ADR 0024）：0.25.0 及之前 loader 只设 `RIP` / `RSP`，
  **RCX / RDX / R8 恒为 0**。规范签名是 `TlsCallback(PVOID DllHandle, DWORD Reason, PVOID Reserved)`，
  其中 `Reason` 在进程附加时**必须是 `DLL_PROCESS_ATTACH`(1)** —— 恒为 0 意味着任何
  `if (Reason == DLL_PROCESS_ATTACH)` 的分支都走错。探针实测：把注入链藏在 `Reason`
  成立的分支里，0.25.0 判 **Clean**（evidence 0），规范语义下判 **Malicious**（evidence 3）。
  **这是真实漏报**，与 0.25.0 修的 triage 绕过同级。`DllHandle` 必须是映像基址，同步修正。
- **返回地址哨兵**（影响面最大）：0.25.0 及之前入口点 `RSP` 指向**零初始化**栈顶，而真实
  样本的 TLS 回调 / `DllMain` / 导出函数几乎**全部以 `ret` 结尾** —— `ret` 弹出 0 跳进零页。
  探针实测 `stop_reason=cpu_fault` / `complete=false` / `label=incomplete` /
  `notes=["CPU fault @0x0: 取指失败 @0x0"]`，而 `score=810 / evidence=3` **已经拿到证据**，
  判定却因 `complete=false` 被降级。现在 `loader::install_return_sentinel` 映射一页单条
  `hlt`，Windows 入口点栈顶压入该地址 —— `ret` 到这里等价于「函数正常返回」。
  **前 25 版都没发现的原因**：合成语料一律用 `hlt` 收尾，从未执行到 `ret`。这条缺陷落在
  「合成语料与真实样本的形态差异」上，与 0.25.0 的 triage 绕过同一类盲区。
- **移除主入口点编造的伪 PEB**：0.25.0 及之前 `cpu.regs[RDX] = 0x7ffd_0000`，注释称
  「模拟 Windows 加载器：入口时 rdx 指向 PEB」。它同时错三处：系统调用 EXE 入口点时 RDX
  **不保证**指向 PEB；该地址**从未映射任何内容**（样本读它会 fault）；多入口点执行时
  `Cpu::new()` 会清零它，与 TLS / 导出入口点**行为自相矛盾**。现在按规范「无参数」调用。
- **`Entrypoint::args` 按「规范是否明确规定取值」二分**：TLS 回调填真值；主入口点规范无参数；
  导出函数实参由调用方决定、**模拟时未知** —— 按零传递并在 `notes` 披露，**绝不猜一个
  「看起来合理」的值**。
- **`emulation` 逐入口点写 RCX / RDX / R8**：切换入口点不再只写 `RIP` / `RSP`。
- **`panopt_cpu::x86` 补齐 `R8`–`R15` 命名常量**：此前只有 RAX–RDI，x64 调用约定的第 3–6
  个整型参数只能写魔法数字 `regs[8]`。
- **Linux 侧刻意不压返回地址**：`RSP` 必须指向 `argc`，压栈会破坏 ABI 初始栈布局；
  `_start` 规范上不返回。差异在 `notes` 里明确披露。
- **顺手修掉一个既有 CI 缺陷**：用 pyyaml 校验 `ci.yml` 时发现**整个 workflow 解析失败** ——
  `run: cargo test -p panopt-sdk --lib isolation:: -- --nocapture` 里普通标量值的 `:: `
  （冒号 + 空格）被 YAML 当成第二个 key。这行自 **0.4.0** 起就存在，意味着**所有门禁都无法
  被 GitHub Actions 加载**。已加引号；全文件扫描确认仅此一处，`ci.yml`（7 jobs）与
  `release.yml`（2 jobs）现在都能解析。

### 实测

| 探针 | 0.25.0 | 0.26.0 |
|---|---|---|
| TLS 回调按 `Reason` 分支 | `clean` / evidence 0 | `malicious` / evidence 3 |
| TLS 回调按 `DllHandle` 分支 | `clean` | `malicious` |
| 入口点以 `ret` 结尾 | `cpu_fault` / `incomplete` | `halted` / `malicious` |

退回验证 `zeroing_the_reason_argument_changes_the_verdict`：把 TLS 回调 `args` 清零后，
注入链三步**全部不发生**（只剩 1 个 entrypoint 事件）—— 证明上面的 `malicious` 是参数生效
的结果，而不是样本无论如何都恶意。

### golden 与规则

- **12 条判定逐字段零变化**：`label` / `score` / `evidence` / `instructions` / `stop_reason` /
  `complete` / `event_count` 全部与 0.25.0 一致。
- **9 条指纹漂移，只来自新增的 notes 披露行**（返回地址哨兵 / `_start` 约定）；`ins` 与 `ev`
  零变化证明哨兵**没有改变执行路径**（合成样本 `hlt` 收尾，走不到 `ret`）。3 条未漂移
  （`fast_path` / `parse_error` / `no_executable_layout`）都没进 loader。
- 规则集指纹 `ec73e75f…dd98` **未变**（本版不加规则），`rules --replay` `drifted:0`。
- 发布基线 `golden_digest` `0xbc6effec798fd0c0` → `0x34c07b816b4d3943`，`verify ok:true`。

### 边界（如实登记）

- **导出函数实参仍未知**。按零传递 + 披露是诚实解，不是正确解；根治需按调用点上下文推断（WP3.2）。
- **`DllMain` 未与导出区分**：导出表里的 `DllMain` 目前按「导出函数」处理（参数全零），
  而规范上它应收到 `hModule` / `DLL_PROCESS_ATTACH`。
- **Windows 主入口点未建模 PEB / TEB**：真实样本大量遍历 PEB 做环境检测，现在读
  `0x7ffd_0000` 会 fault。这是「不编造」与「不漏报」之间的已知缺口。
- **WP3.5 整体仍未达成**；**M3 仍停在 3/8**（保持零外部 crate 红线）。

## [0.25.0] · 2026-12-08 · 环境欺骗可观测性与 triage 绕过修复（WP3.5）

**两条主张都不成立，另有一个比 0.22.0 / 0.24.0 都更严重的真实漏报。**

### 修复

- **编造的环境值必须被披露**（ADR 0023）：0.24.0 及之前 `IsDebuggerPresent` 返回 `SpoofConfig.debugger_present`、`GetSystemTime` 写入 `system_time`、`GetComputerNameW` 写入 `computer_name` —— 这些**本身就是编造的环境值**，却与「真实桩返回值」在轨迹上完全无法区分；`Trace::spoofed_events` 只统计 `return_override`，`EmulationDetail` / `Report` **根本没有这个字段**。现在：事件打 `spoofed:builtin` / `spoofed:override` 标签，三处计数贯穿到 `Report` 与 `to_json`，`notes` 主动声明「判定依据的不是真实环境观测」。`PANOPT-AUDIT1` 扩展三个字段（旧归档因缺字段被明确拒绝，而非静默按 0 复核）。
- **`return_override` 按「是否显式指定」计数**：0.24.0 用 `overridden != retval` 判断，覆盖值恰好等于原值时**完全无痕** —— 分析师设了覆盖，报告看不到痕迹。新增 `SpoofConfig::has_override`。
- **环境欺骗的有效性首次被端到端证明**：新增条件性样本 `build_conditional_anti_analysis_pe`（真实 `TEST`/`JNZ` 条件跳转）。**同一份字节**在两种 spoof 下给出两种判定：`debugger_present=false` → `Malicious`；`=true` → `Clean`。0.24.0 及之前 `SpoofConfig` 文档承诺的「可强制触发条件性恶意行为」从未被验证过。
- **`low_imports` 阈值 3 → 8**（`parse::LOW_IMPORT_THRESHOLD`）：0.24.0 的阈值 3 让「4 个导入的注入链」被 `likely_clean` 判为干净并**跳过模拟** —— 同一段注入链代码，3 导入判 `Malicious`，加一个 `IsDebuggerPresent` 变 4 导入就判 `Clean`。**攻击者多用一个 API 导入即可完全绕过模拟**，这是迄今发现的最严重漏报（前几版修的都是「模拟内部的错误」，这个是**根本没进模拟**）。
- **`ScanOptions::force_emulate` + CLI `panopt scan --force-emulate`**：阈值修正只是把门槛从 4 抬到 9，**静态特征永远可被攻击者满足**。研究场景要真正保证「一定模拟」必须显式打开；批量初筛应保持默认，否则失去「快」的意义。

### 刻意不做：反模拟探测不定罪

`cap::ANTI_ANALYSIS` 覆盖 8 个 Windows API + 5 个 Linux syscall，0.25.0 之前**没有任何规则消费它**。本版**决定不加规则**：`Sleep` / `GetTickCount` / `OutputDebugStringW` 在良性程序里极常见，「≥2 个探测 API」的组合规则会**系统性误报**。环境探测本身不是恶意行为，它是**条件性行为的开关** —— 价值在于配合 spoof 逼出后续行为，不在于给探测本身定罪。门禁 `anti_analysis_probing_alone_never_convicts` 钉死这条决策。

### 实测（逐条退回，确认门禁真的会红）

| 退回项 | 结果 |
|---|---|
| `LOW_IMPORT_THRESHOLD` 回到 3 | **6 条测试红**，`spoof_config_changes_the_verdict` 从 `malicious` 掉到 `clean` |
| `has_override` 恒返回 false | `override_and_builtin_spoof_are_counted_separately` 红 |

- debug / release 各 **408** 测试（393 → 408：集成 +11、golden +1、`panopt-os` lib +3）；fmt 零 diff、clippy 零告警。
- 覆盖率 workspace **86.77%**（↑ 86.63%）、`panopt-core` 行 **100%**。
- golden：**11 条逐条零漂移**；`anti_analysis_windows.exe` 一条因披露增强漂移（`0x3b835e2c474b8aef` → `0xf0a45523bfa3b60a`），**判定零变化**（`incomplete` / score 0 / evidence 0 / `virtual_time_exhausted` 全部不变），门禁 `disclosure_change_did_not_alter_the_verdict` 逐字段钉死 —— 否则「加披露」就成了「改结论」。
- 规则集指纹 `ec73e75f…dd98` **未变**（本版不加规则）；12 条回放基线同步更新同一条，标签同样未变。
- 发布基线重生成后 `release --verify` 得 `ok:true`（golden 摘要 `0xbc6effec798fd0c0`）；ABI 150/105、真桩 46/35、C ABI `0x000100` 零漂移；Cargo.lock 仍 **0 个外部 crate**。

### 边界

`is_builtin_spoofed` 是**白名单**，新增取自 `SpoofConfig` 的桩必须同步加入，否则退回「编造却不披露」。`force_emulate` 会显著变慢，是研究开关而非默认值。阈值 8 仍是魔法数字 —— 真正的根治是「静态 triage 永不作为不模拟的充分条件」，但那等于取消快路径，与「足够快」的定位冲突。条件性样本只覆盖「检测到调试器就退出」一种分支。**AC-11 ⚠️、M3 停在 3/8 的结论不变**。

## [0.24.0] · 2026-12-08 · 全入口点收口（WP3.5）

**三条路径在 0.23.0 及之前都是真实缺陷** —— 先用探针逐条实证，再修。0.22.0 修掉了「导出入口点复用 `entry_rva`」，但 WP3.5 的「只跑 DllMain 漏报」门槛还剩三条路径从未被验证；现有测试只断言「入口点列表非空」，所以一直没被门禁抓到 —— 与 0.22.0 完全相同的模式。

### 修复

- **TLS 回调按 VA 解析**（ADR 0022）：`IMAGE_TLS_DIRECTORY64.AddressOfCallBacks` 与回调数组元素按规范都是 **VA**，0.23.0 及之前当 RVA 查节表 —— **规范写法的 PE 一个回调都解析不出来**（探针实测 `tls_callbacks=[]`）。现在减 `image_base` 归一化为 RVA；非规范 RVA 写法仍兼容但**必须留 note**。loader 侧删除 `cb >= ib` 启发式（低地址映像上会编造地址），只做 `ib + rva`。
- **转发器识别**：`Export` 新增 `forwarder: Option<String>` 与 `is_executable()`。0.22.0 把 `rva == 0` 称作「转发器或空槽」是错的 —— 真转发器 `rva != 0`，落在导出目录 `[dir.rva, dir.rva+dir.size)` 内、指向 `DLL.Func` 字符串。探针实测 `rva=0x2560` 被当普通函数，loader 会**把 ASCII 当指令跑**（编造行为）。现在识别 + 记录目标 + 绝不执行，空槽与转发器分开计数。
- **纯序号导出**：0.23.0 只遍历 `NumberOfNames`，`NumberOfFunctions` 更大时无名导出被整条丢弃（实测 `n_funcs=2 / n_names=1` 只产出 1 条）。现在按 `AddressOfFunctions` 全量枚举，名字缺失用 `ordinal#<Base+idx>` 占位。
- **三条负样本 + 六条反证**：`build_tls_hidden_pe` / `build_forwarder_export_pe` / `build_ordinal_export_pe`，**刻意不进 `all()`**，12 条 golden 零变动。CI 新增 **Gate 3p**。

### 实测（逐条退回 0.23.0 写法，确认门禁真的会红）

| 退回项 | 结果 |
|---|---|
| TLS 字段当 RVA | 样本判 **`Clean`（证据为空）** —— 真实漏报，3 条测试红 |
| 不识别转发器 | 2 条测试红（转发器进入口点列表） |
| 只遍历 `NumberOfNames` | 2 条测试红（无名导出消失） |

- debug / release 各 **393** 测试（375 → 393：analysis 单测 +3、loader 单测 +3、集成 +12）；fmt 零 diff、clippy 零告警。
- 覆盖率 workspace **86.63%**（↑ 86.15%）、`panopt-core` 行 **100%**。
- golden 摘要 `0x4edaaa145dc55759` **零漂移**；发布基线重生成后 `release --verify` 得 `ok:true`。
- ABI 150/105、真桩 46/35、C ABI `0x000100` 全零漂移；Cargo.lock 仍 **0 个外部 crate**。

### 边界

入口点遍历仍受 `entrypoint_limit`（默认 4）约束，是**有界遍历**而非全量。**转发器链不追到目标 DLL**（本工具不加载真实 DLL，转发目标只作字符串记录，追链属 WP3.2）。TLS 目录的其它字段未用于模拟，回调参数语义未建模；序号导出的 `ordinal_base` 只用于占位名字，不做反查。**AC-11 ⚠️、M3 停在 3/8 的结论不变**。

## [0.23.0] · 2026-12-08 · 规则 Detection as Code（WP3.3 / R12）

**这次把规则从「代码」变成「数据」。** R12 登记的风险是「规则改动静默失效」，对策写的是「lint、正负样本、历史回放、ATT&CK 覆盖度」—— 0.22.0 及以前这四样一件都不存在，根因是一个类型决定：`Rule` 的字段是 `&'static str`，规则只能是 `builtin_rules()` 里的 6 条编译期字面量。改规则 = 改代码 + 重新发版，既无法版本化，也无法指纹绑定。

### 新增

- **`Rule` / `Match` 字段改为 owned `String`**（ADR 0021）：规则终于能从外部文本加载。**判定语义、证据顺序、封顶行为、分数与标签逐位不变** —— golden 摘要仍是 `0x4edaaa145dc55759`，12 条样本指纹逐条未动。
- **`panopt_sdk::ruleset` · `PANOPT-RULES1`**：一行一条规则的纯文本 schema（`name|objective|severity|confidence|weight|required|attack|mbc`），`to_text(parse(t)) == t` 逐字节往返；空行与 `#` 注释被跳过，因此 `panopt rules --fingerprint` 的输出可原样回灌给 `--from`。
- **规则指纹**：规范化文本的纯 std SHA-256，绑定内容**与顺序**（顺序影响 `eval` 输出顺序 → 证据顺序 → 封顶后分数）。内置基线 `ec73e75f4382e84b5dc8d5d144039dea59201b85ecdd8d3ec26041241bc3dd98`，固化在 `tests/ruleset.rs`。
- **lint**：12 个 code、error/warning 分级。`R-UNKNOWN-NAME` 判据是 `known_names()` = Windows API 识别面 ∪ norm 归一化锚点 ∪ Linux syscall，与 `names_of(e)` 同源 —— 不在其中的名字**永远不可能命中**，故为 error。识别面 254 个名字，内置规则引用 11 个。
- **历史回放**：`replay(rules)` 用给定规则集回放 12 条合成样本，`compare_with_builtin()` 逐条比对指纹与标签，漂移即 `ok:false`。
- **ATT&CK / MBC 覆盖度报表**：按 technique / MBC id / objective 统计引用它的规则数，JSON 自带诚实 note。
- **`Engine::with_rules` / `with_ruleset` / `rules()`**：判定路径、缓存、报告布局与 `Engine::new()` 完全一致，只换规则来源；编译期校验失败返回 `Err` 而非 panic。
- **CLI `panopt rules [--from <file>] [--lint] [--fingerprint] [--coverage] [--replay] [--out <file>]`**：`--lint` 有 error 或 `--replay` 有漂移一律**退出 3**；非法 schema 退出 64。`rules` 进入 `release::CLI_SMOKE`（18 → 19）。
- **CI Gate 3o**：含三条反证 —— 单事件规则必须 exit 3、非法 schema 必须 exit 64、删规则必须 exit 3 且报表点名 `injection_windows.exe`。

### 实测（静默失效确实会被抓住）

删掉 `process_injection_chain` 一条规则后：

```
injection_windows.exe  malicious -> clean   a271949c9af15a27 -> b753baf32aa909ed
injection_linux.elf    malicious -> clean   1ca1055e5f932ac7 -> 103f02f873280021
```

两条样本**从 malicious 掉到 clean**，回放门禁标红、`panopt rules --replay` 退出码 3。这正是 R12 要防的静默漏报的真实样子。

- debug / release 各 **375** 测试（345 → 375：ruleset lib +19、集成 +10、CLI +1）；fmt 零 diff、clippy 零告警。
- 覆盖率 workspace **86.15%**（↑ 85.62%）、`panopt-core` 行 **100%**；`ruleset.rs` 行 94.36%、函数 100%。
- golden 摘要 `0x4edaaa145dc55759` **零漂移**；发布基线重生成后 `release --verify` 得 `ok:true`（`cli_smoke` 19 项）。
- ABI 150/105、真桩 46/35、C ABI `0x000100` 全零漂移；Cargo.lock 仍 **0 个外部 crate**。

### 边界

`PANOPT-RULES1` **不是** SIGMA / YARA 方言，也不承诺与任何外部规则集互转。规则指纹是完整性校验，**不是**密码学安全承诺。回放基线是 12 条**合成**样本 —— 它证明「规则改动不会静默改变既有判定」，**不证明检出率**。规则集的常态运营（外部规则仓库、评审流程、灰度发布）属 M4，本版只交付技术底座。**AC-11 ⚠️、M3 停在 3/8 的结论不变**（用户决定保持零外部 crate 依赖红线）。

## [0.22.0] · 2026-12-08 · 修复 PE 导出入口点假地址缺陷（WP3.5）

**这是一次缺陷修复，不是新功能。** 0.21.0 及之前 `parse_pe_exports` 只读 `AddressOfNames` 取导出名字，从不读 `AddressOfFunctions`，于是 loader 把每个导出入口点都填成 `entry_rva`：一个有 N 个导出的 PE 会「跑 N+1 个入口点」，其中 N 次重复跑主入口，`entrypoints_run` 计数虚高，而**导出函数里的逻辑零覆盖** —— 正是 WP3.5 要防的「只跑 DllMain 漏报」。原有测试只断言 `!is_empty()`，所以这个洞一直没被门禁抓到。

### 修复

- **`Image.exports` 带真实 RVA**（ADR 0020）：`Vec<String>` → `Vec<Export { name, rva }>`，按 PE 规范做 name → ordinal → function RVA 映射（`+20` NumberOfFunctions / `+28` AddressOfFunctions / `+36` AddressOfNameOrdinals）。
- **三条诚实规则**：`ordinal >= NumberOfFunctions` 丢弃并记 note；`rva == 0` 是转发器或空槽，**不作为入口点执行**（执行 0 地址等于编造行为）；`rva >= SizeOfImage` 视为越界丢弃并记 note。被丢弃的导出一律体现在 `notes`，不静默消失。
- **负样本与反证**：`fixtures::build_export_hidden_pe()` —— 主入口只有一个 `hlt`（零事件），进程注入链藏在导出函数 `RunPayload` 里。**刻意不进 `all()`**，12 条 golden 基线零变动。三条断言：导出地址 ≠ 主入口、全入口点遍历必须捕获、只跑主入口时进程事件必须为 0。

### 实测（缺陷可被抓住）

把 loader 回退成 0.21.0 写法后：导出地址断言失败（两侧同为 `5368713216`），且该样本判定为 **`Clean`（证据为空）** —— 真实漏报。修复后判定 `Malicious`、3 条 `process_injection_chain` 证据。

- debug / release 各 **345** 测试（337 → 345：loader 单测 +3、集成 +5）；fmt 零 diff、clippy 零告警；覆盖率 workspace **85.62% ≥80%**、`panopt-core` 行 **100%**（区域 99.02%、函数 100%）。
- golden 摘要 `0x4edaaa145dc55759` **零漂移**（12 条样本均无导出表）；发布基线 `release --verify` 得 `ok:true`。
- ABI 150/105、真桩 46/35、C ABI `0x000100` 全零漂移。

### 边界

导出入口点仍受 `entrypoint_limit`（默认 4）约束，是**有界遍历**而非全量，超限不执行也不谎称覆盖；转发器不追到目标 DLL（本工具不加载真实 DLL）。WP3.5 整体未达成 —— TLS 回调地址归一化、序号导出、转发器链仍是后续项。**AC-11 ⚠️、M3 未达成结论不变**（真实样本集、真 CPU 后端、真 cargo-fuzz、PyO3 仍按原样阻塞，零外部 crate 依赖红线保持）。

## [0.21.0] · 2026-12-08 · 单次判定可复核审计链（研究侧可复核性）

账本回答「能不能评分」，发布清单回答「三平台是否一致」，但日常扫描结论仍缺一件可归档产物：输入、预算、证据、轨迹与判定是否被绑定，事后有没有被改过。0.21.0 新增 `PANOPT-AUDIT1`，把一次扫描串成 SHA-256 哈希链，并把 `verify()`（包内自洽）与 `replay()`（原始样本重扫）明确分开。

### 新增

- **`panopt_sdk::audit`（ADR 0019）**：`PANOPT-AUDIT1` stable schema、canonical JSON、严格子集解析 + round-trip、`BudgetRecord` / `ReportRecord` / `VerdictRecord` 全字段快照；纯 std SHA-256 链绑定生成器、C ABI、输入哈希/长度、三重预算、每条证据、CAPE 轨迹、判定全字段、报告全字段与 `report_fingerprint`。
- **两类验证语义**：`verify()` 只查包内自洽（无密钥，**不抵抗敌手伪造**）；`replay()` 要求原始样本字节，在全新 `Engine` 上按链中预算重扫并比对输入哈希、报告全字段与公共指纹。
- **缓存拒绝**：`Engine::scan()` 命中 verdict 缓存时返回 `stop_reason:"cached"`，`AuditChain::from_scan()` 直接拒绝；`--export` 必须用新 Engine，避免把旧结论当本次分析。
- **CLI `panopt audit`**：`--export <file> [--budget quick|research] [--out <file>]` / `--verify --audit <file>` / `--replay --audit <file> <sample>`；复核失败退出码 3，用法错误 64。
- **CI Gate 3m**：单测（6 条）+ CLI 单测（1 条）+ 端到端（1 条）+ 真 CLI 冒烟；强制「篡改证据字段 → exit 3」与「换原始样本 → exit 3」，防止门禁恒真。
- **发布契约增量**：`PANOPT-REL1` 的 CLI 冒烟清单加入 `audit`；三平台 release smoke 增加 audit export/verify/replay 闭环并先导出 fixtures，修复原先引用 `samples/` 却未生成的问题。

### 实测

- debug/release 各 **337** 测试；`cargo fmt --check` 零 diff、`clippy -D warnings` 零告警；覆盖率 workspace **85.24% ≥80%**、`panopt-core` 行 **100%**（区域 99.02%、函数 100%）。
- 注入样本审计链 10 步，证据篡改后 `verify` 报 7 处链摘要漂移 + `chain_digest` 漂移，退出码 3；换干净样本回放后输入 SHA-256 与指纹均不符，退出码 3。
- 原始样本回放 `recorded_fingerprint == live_fingerprint == 0xa271949c9af15a27`；G8 / ABI 150/105 / 真桩 46/35 / C ABI `0x000100` 全零漂移。

### 边界

审计链不是数字签名，不证明来源可信；掌握全部字段的攻击者可重算整条链。真实取证仍需外部签名、只读归档或 WORM 存储。本版本不引入真实样本、不改变 AC-11 ⚠️ 与 M3 未达成的结论。

## [0.20.0] · 2026-12-07 · 三平台发布流水线与 golden 回放（H2 / WP2.7）

0.2.0 起 golden 指纹是 `tests/golden.rs` 的测试私有函数，发布侧无法在三个宿主上回放同一把尺子。0.20.0 把指纹提升为公共 API，并补齐 WP2.7 的构建 / 冒烟 / 回放 / 许可复核闭环。

### 新增

- **`panopt_sdk::release`（ADR 0018）**：`report_fingerprint` 公共 API（G8 测试与发布回放共用，杜绝算法双份）、`PANOPT-REL1` 稳定清单、严格子集 JSON 解析 + canonical round-trip、版本 / ABI / 许可 / 三平台目标矩阵 / CLI 符号契约绑定、golden 摘要与篡改检测。
- **`panopt release` CLI**：`--generate` / `--verify` / `--cross-check` 三模式；复核失败退出码 3（发布门禁），用法错误 64。固化基线在 `release/PANOPT-REL1.json`。
- **行尾规范化**：`THIRD_PARTY.md` 哈希先归一化 CRLF/CR，消除 Windows `core.autocrlf` 导致的发布假失败。
- **CI**：`ci.yml` 新增 `release-smoke`（ubuntu / windows / macos 三平台构建 + CLI 冒烟 + 基线回放 + 生成清单）与 `release-crosscheck`（Gate R1–R5）；新增 `release.yml`（`v*` tag 触发，产物打包 + GitHub Release）。

### 实测

- debug/release 各 **329** 测试；`cargo fmt --check` 零 diff、`clippy -D warnings` 零告警。
- golden 摘要稳定 `0x4edaaa145dc55759`，版本 0.19.0 → 0.20.0 零漂移；G8 / ABI 150/105 / 真桩 46/35 / C ABI `0x000100` 全零漂移。
- `panopt release --verify` 固化基线 `ok:true`；三份相同清单 `--cross-check` 为 `manifests:3 / ok:true`；篡改任一 golden 指纹后退出码 3。
- 两份新增 CI YAML 的新增 job 段语法校验通过（原文件 `isolation:: --` 的 `::` 是 pyyaml 严格模式差异，GitHub Actions 解析器接受）。

## [0.19.0] · 2026-12-07 · PFBT 外部轨迹见证主执行路径（H2 / WP2.1）

0.15.0–0.16.0 让外部真后端轨迹能进入差分框架，但那条路径不经过 `panopt-os::Emulator`
的 ABI 桩、事件轨迹与判定输入。0.19.0 把 PFBT v1 轨迹包装成可插入 `CpuBackend`，
使外部证据能约束同一条主执行闭环；任何状态分叉都 fail-closed。

### 新增

- **`panopt_cpu::replay::PfbtWitnessBackend`（ADR 0017）**：内置解释器逐步执行，
  每步执行前后状态与 PFBT 记录逐字段对照；语义档忽略已论证噪声，严格档逐字段。
- **`panopt_os::Emulator::run_loaded_with_backend`**：泛型后端入口；默认 `run_loaded` /
  `run_bytes` 仍是内置解释器，公开契约与 C ABI 零变化。
- **CLI `panopt backend-verify --trace <PFBT> --case <name> [--strict]`**：
  输出稳定 `PANOPT-BV1` JSON；见证失败退出码 3，`complete:false`。
- **CI Gate 3k**：参考轨迹必须 `witness_ok:true` / `complete:true`；篡改 RIP 必须
  `witness_ok:false` / `complete:false` / 退出码 3，防止门禁恒真。

### 实测

- debug/release 各 **319** 测试；`cargo fmt --check` 零 diff、`clippy -D warnings` 零告警；
  覆盖率 workspace **85.76% ≥80%**、`panopt-core` 行 **100%**（区域 98.63%、函数 100%）。
- 内置参考 PFBT：`mov_add_halt` 见证 3/3 步通过，`complete:true`，退出码 0；
  篡改第 1 步 RIP 后 `consumed:0`、`witness_ok:false`、退出码 3。
- G8 / ABI 150/105 / 真桩 46/35 / C ABI `0x000100` 全零漂移。

### 边界

这是**外部轨迹见证主执行路径**，不是外部后端实时接管执行。PFBT v1 只有页内容摘要，
不携带整页字节；见证后端不伪造「真后端已执行」的结论。Unicorn 仍是离线桥，
icicle-emu / WHP 适配层、真实样本差分、AC-11 与 M3 状态不变。

## [0.18.0] · 2026-12-04 · 样本准入与判定账本（H2 / WP2.3 第二层）

0.17.0 给出了合成语料与哈希清单，但 WP2.3 还要求「检出率 / 误报率有逐条可复核记录」。
0.18.0 在**不引入任何真实样本字节**的前提下，把准入与判定拆成两个可校验的动作：
未批准、隔离证据不足、哈希不符、执行不完整的样本一律不能进入统计。

### 新增

- **`panopt_sdk::ledger`（ADR 0016）**：`PANOL1` 账本 schema、`PANOR1` 报告 schema、
  `SafetyTier` / `GroundTruth`、`IsolationEvidence`、`SampleRecord` / `VerdictRecord`。
  真实样本必须 `vm_isolated && network_denied && hash_verified` 且 `approved=true`；
  威胁判定必须带 `evidence_seqs`；判定哈希必须与准入哈希一致。
- **合成语料永不评分**：`from_synthetic_corpus()` 只接受 `synthetic_only=true` 的
  `PANOC1` 清单，固定写 `SyntheticPoc`，报告强制 `scored:0` /
  `metrics_available:false`；形态标签不会被当 ground truth。
- **逐条可复核统计**：仅 `AnalystReviewed` / `ThreatIntelVerified` 且 `complete=true`
  计入 TP/FP/FN/TN，比率用 ppm 整数输出；`incomplete` 永不并入结论。
- **CLI `panopt ledger --manifest <PANOC1.json> [--out <file>]`**：从合成清单构建账本
  并输出稳定统计 JSON；只读清单、不读样本字节。
- **CI Gate 3j**：账本单测 8 条 + 端到端 6 条 + CLI 冒烟；校验
  `synthetic_samples:1000` / `scored:0` / `metrics_available:false`。

### 实测

- debug/release 各 **312** 测试；`cargo fmt --check` 零 diff、`clippy -D warnings` 零告警；
  覆盖率 workspace **85.71% ≥80%**、`panopt-core` 行 **100%**（区域 98.63%、函数 100%）。
- 1000 条合成清单生成账本后 `unscored_synthetic:1000`、`scored:0`、
  `metrics_available:false`；人工复核样本的混淆矩阵可稳定复现（ppm 整数）。
- G8 / ABI 150/105 / 真桩 46/35 / C ABI `0x000100` 全零漂移。

### 边界

**没有产生任何真实检出率 / 误报率**：账本只是准入与判定的可复核载体，真实样本仍需
隔离 VM + 来源授权 + 人工真值复核。WP2.3 仍 ⚠️ 部分达成，AC-11 仍 ⚠️，M3 未达成结论不变。

## [0.17.0] · 2026-12-04 · 合成语料集与哈希清单（H2 / WP2.3 底座）

WP2.3 终局是隔离 VM 内 ≥1000 真实样本的来源/哈希/标签成表，但安全红线不允许在没有
OS 级隔离前碰真实样本。0.17.0 先落地必须先有的可复现底座：合成语料 + 哈希清单 + 篡改检测。

### 新增

- **`panopt_sdk::corpus`**：纯 std SHA-256（NIST 测试向量钉死）、`CorpusManifest` /
  `CorpusEntry`、`PANOC1` 稳定清单 JSON、`generate(seed, count)` 确定性重建、
  `verify()` 区分 mismatched/missing/extra、`stats()` 分层统计。
- **CLI `panopt corpus`**：`--generate N [--seed S] [--manifest <file>] [--out-dir <dir>]` /
  `--verify --manifest <file> [--dir <dir>]` / `--stats --count N`；清单解析对
  `synthetic_only:false` / 错误 schema / 条数不符 fail-closed。
- **CI Gate 3i**：1000 条确定性重建、清单逐字节一致、落盘后全匹配、篡改一字节退出码 3。
- **ADR 0015**：明确合成语料 ≠ 真实样本、形态标签不是 ground truth、SHA-256 是完整性校验。

### 实测

- debug/release 各 **297** 测试；覆盖率 workspace **85.97%**、core 行覆盖 **98.63%**
  （函数/区域 100%）；G8 / ABI 150/105 / 真桩 46/35 / C ABI `0x000100` 全零漂移。
- 1000 条语料：6 形态 × 2 OS 全覆盖，两次重建清单逐字节一致，落盘 1000/1000 全匹配，
  篡改 1 字节得 `mismatched:1` + 退出码 3。

### 边界

**不是真实恶意样本集**，不计算检出率 / 误报率；CI 只存清单不存字节。WP2.3 仍 ⚠️ 部分达成，
AC-11 仍 ⚠️，M3 未达成结论不变。

## [0.16.0] · 2026-12-03 · 差分 case 扩展到 24 与严格档差异人工结论归档（H2 / WP2.1）

WP2.1 验收门槛「轨迹一致或有人工结论」的后半句落地：严格档差异首次有了可审计的归档，
且 24 case 的覆盖面足以让差分抓到真实解释器缺陷（REG-010），而不只是采样偏差。

### 新增

- **差分 case 12 → 24**：新增 `xor_sub_cmp` / `test_jnz_not_taken` / `push_imm8_pop` /
  `movzx_al` / `shl_eax` / `imul_eax_ecx` / `lea_rip_relative` / `sub64_regs` /
  `je_near_taken` / `and_or_xor` / `mov_al_bh` / `multi_push_pop`，每条钉死解释器期望结果。
- **`panopt_cpu::conclusions`（ADR 0014）**：`Disposition::{KnownNoise, NeedsReview}`、
  按 case 分类、`ConclusionReport::accepted()` 与稳定 JSON。分类规则与语义档忽略清单严格对齐，
  由单测钉死「语义档相等 ⇒ 严格档差异全可归档」不变量。
- **CLI `panopt cpu-diff --foreign <file> --classify [--verbose]`**：严格档差异归档为人工结论；
  有 NeedsReview 退出码 1，`--verbose` 输出逐条 reason；不带 `--foreign` 时退化为注入自检。

### 修复

- **REG-010（AH/CH/DH/BH 高字节寄存器）**：无 REX 时编码 4..=7 是 `AH/CH/DH/BH`，读写
  bits 8..15，此前误当低字节并污染跨平台轨迹；由 Unicorn 差分 case `mov_al_bh` 抓到，
  锚点 `reg_010_high_byte_registers_are_bits_8_to_15`（见 `docs/REGRESSIONS.md`）。
- **严格档 `pages` 差异拆分**：拆为 `pages`（页身份/内容，语义相关）与 `page_research_flags`
  （written/executed/wx_reported，研究信号），使结论分类精确、不把研究信号误判为语义分叉。
- **归档分类补两类**：`halted` 布尔位（解释器内部状态机，停机语义由 `EndReason=Halt` 兜底）
  与 step 的 `Fault(...)` 诊断文本（裸故障码相同）归 KnownNoise；故障码本身不同仍 NeedsReview。

### 实测

- 24 case 语义档 24/24 相等（`diffs:0` / `equal:true`）；严格档 `--classify` 441 处差异全部
  KnownNoise（`needs_review:0` / `accepted:true` / 退出码 0）；篡改 RIP 得 4 处 NeedsReview
  （`accepted:false` / 退出码 1）。
- debug/release 各 **289** 测试通过；覆盖率 workspace **85.70%**、core **100%**；
  C ABI 仍 `0x000100`，零外部 crate 依赖。

## [0.15.0] · 2026-11-30 · PFBT v1 外部后端轨迹协议与首次真后端差分（H2 / WP2.1）

WP2.1 的关键一步：不把 emulator 链进 Cargo workspace，让独立进程里的真 CPU 模拟器
把逐指令轨迹交给差分框架，首次实现"内置解释器 vs 真后端"的可执行对照。

### 新增

- **`panopt_cpu::foreign`（PFBT v1）**：行协议 `PFBT1`，白名单记录 `BACKEND` / `CASE` /
  `INIT` / `STATE` / `END`；未知行/字段/错误 schema 一律 fail-closed。`INIT` 还原指令前
  状态，`STATE` 用上一条 after 重建 before；`wx`/`smc` 外部必须留空。
- **`ComparisonProfile::{Strict, Semantic}`**：严格档逐字段（0.14.0 语义不变），语义档
  忽略真 CPU 必然不同的宿主相关字段；`rdtsc_cpuid` 的输出寄存器按 case 声明跳过，
  UD2 只比故障码。严格档仍逐位比较，防止语义档变成恒真门禁。
- **CLI `panopt cpu-diff --emit-cases / --foreign <file> [--strict]`**：导出 case 定义、
  导入外部轨迹并对照；未登记 case 产出 `unknown_case` 差异，不静默跳过。
- **`differential/unicorn_bridge.py`**：Unicorn 2.1.4 离线桥，独立进程执行 12 个 case 输出
  PFBT v1。不进 Cargo workspace、不进 C ABI、不进 Python 主包；仅 CI/研究对照用。
- **CI Gate 3h + ADR 0013**：语义档必须 12/12 相等；篡改 RIP 必须 `equal:false`。

### 实测

```
cargo test --workspace --all-targets              → 281 passed（271 → 281：differential d7/d8/d9 + foreign f1~f6 + CLI 1）
cargo test --workspace --all-targets --release    → 281 passed
cargo test -p panopt-cpu --lib foreign::          → 6 passed
cargo test -p panopt-cpu --lib differential::     → 9 passed
differential/unicorn_bridge.py                    → 12 cases / 26456 bytes PFBT v1
panopt cpu-diff --foreign unicorn.pfbt            → diffs:0 / equal:true / 12 cases（语义档）
panopt cpu-diff --foreign unicorn.pfbt --strict   → diffs:205 / equal:false（真 CPU 差异，符合预期）
篡改 rip 后 --foreign                             → equal:false（语义档门禁非恒真）
cargo llvm-cov --workspace --all-targets          → 覆盖率待 verify_150.sh 实测
C ABI panopt_version()                            → 0x000100（零漂移）
```

### 边界

- 这是"外部真后端轨迹成功接入差分"，**不是** Unicorn 进入 SDK 主执行路径；SDK 本身零外部
  crate 依赖，`Cargo.lock` 的 `source =` 行仍为 0 条。
- 语义档跳过的是经过论证的宿主相关字段；换其它后端时需复核 volatile 寄存器表。

## [0.14.0] · 2026-11-29 · CPU 后端差分骨架（H2 / WP2.1）

WP2.1 的第一步落地：不引入外部 emulator crate，先把「两个 CPU 后端是否等价」变成
可运行、可点名、可门禁的判据，为未来接 icicle-emu / Unicorn / WHP 预留同一把尺子。

### 新增

- **`panopt_cpu::differential`**：`BackendState` 逐指令快照（16 寄存器 / RIP / flags /
  halted / 固定 RDTSC+CPUID / 页表摘要 / wx+SMC），`StepRecord` 记录每条指令前后状态；
  页内容用稳定 FNV-1a 摘要，不把整页字节塞进 JSON。
- **12 个确定性 `ProgramCase`**：空转、算术、标志跳转、栈、内存读写、跳转、调用返回、
  ABI 桩、syscall、RDTSC+CPUID、UD2 故障、进位；静态字节，不含宿主时间/路径依赖。
- **`FaultInjector` 自检**：第 2 步故意改寄存器或内存；每个 case 从克隆后端起跑，
  避免计数串扰。注入模式下 12 个 case 全部出现差异（顶层 `equal:false`，36 处 diff）。
- **CLI `panopt cpu-diff [--inject] [--verbose] [--max-steps N]`**：单行稳定 JSON；
  `--inject` 是门禁自检，不进入 `Engine::scan()` 运行时路径。
- **CI Gate 3g + ADR 0012**：同后端必须零差异，注入必须被抓到；真后端接入时只换右侧实现。

### 实测

```
cargo test --workspace --all-targets              → 271 passed（264 → 271：differential 6 + CLI 1）
cargo test --workspace --all-targets --release    → 271 passed
cargo test -p panopt-cpu --lib differential::     → 6 passed
cargo test --bin panopt cpu_diff                  → 1 passed
./target/debug/panopt cpu-diff                    → diffs:0 / equal:true / 12 cases
./target/debug/panopt cpu-diff --inject           → diffs:36 / equal:false / fault-injected-x86_64
cargo llvm-cov --workspace --all-targets          → 83.89% lines（G6 PASS，原 83.92%）
cargo llvm-cov -p panopt-core --all-targets       → 100.00% lines（G6b PASS）
```

### 边界

- **不是真 CPU 后端已接入**。左右两侧仍是内置解释器；`CpuBackend` trait 零改动。
- 12 个 case 只覆盖已实现子集，不代表完整 x86-64 语义一致性；未实现 opcode 仍 `Step::Fault`。
- G8 轨迹、ABI 表 150/105、真桩 46/35、`Report::to_json()` 与 C ABI 全零漂移。

## [0.13.0] · 2026-11-28 · ABI 识别面 150/100（H2 / WP2.2）

WP2.2 的最后一项明确门槛落地：识别面达到 Windows ≥150 / Linux ≥100。本轮刻意只扩
「认识名字与能力归因」的元数据面，不扩大「真桩模拟副作用」的面。

### 新增

- **Windows 识别面 64 → 150**：新增 86 个 API 元数据项，覆盖内存/映射、进程线程、
  注册表服务与计划任务、文件枚举等常见能力面；全部不进入 `EMULATED_WINDOWS_API_IDS`。
- **Linux 识别面 65 → 105**：新增 40 个 x86-64 syscall 元数据项，覆盖信号、IPC、
  网络选项、权限/命名空间、seccomp / memfd / bpf / userfaultfd 等高价值锚点；全部
  不进入 `EMULATED_LINUX_SYSCALL_NRS`。
- **诚实分层复验**：`windows_tier()` / `linux_tier()` 对新增项必须返回 `Observed`；
  事件必须带 `observed_only` 且不得带 `unimplemented`；G8 样本仍全真桩，轨迹零漂移。
- **CI Gate 3f + ADR 0011**：表规模、tier 分布与边界调用语义进入门禁；ADR 明确
  「识别面达标 ≠ 模拟面终局」。

### 实测

```
cargo test --workspace --all-targets              → 264 passed（262 → 264：abi 1 + emulation 1）
cargo test --workspace --all-targets --release    → 264 passed
cargo test -p panopt-os --lib abi::tests          → 11 passed（含 013 里程碑）
cargo test -p panopt-os --lib emulation::tests::recognition_only_entries_emit_observed_events → 1 passed
cargo test --test golden                          → 12 个样本指纹零漂移
cargo llvm-cov --workspace --all-targets          → 83.92% lines（G6 PASS，原 83.85%）
cargo llvm-cov -p panopt-core --all-targets       → 100.00% lines（G6b PASS）
```

### 边界

- 真桩仍是 Windows 46 / Linux 35；新增 126 项全部没有副作用桩，不能拿来做行为定罪。
- 不新增 `cap:` 词汇、不新增 `norm:` 映射，`Report::to_json()` 与 C ABI 零变化。
- 真 CPU 后端、真实样本集、真 libFuzzer、PyO3 与三平台发布仍未达成。

## [0.12.0] · 2026-11-27 · ABI 覆盖率缺口 Top-N 报表（H2 / WP2.2）

WP2.2 的剩余明确交付项落地：把 0.8.0 的覆盖分层与 0.11.0 的真桩升级接成可度量闭环。
此前缺口只在 `notes` 与事件标签中零散出现；现在可按文件、批量聚合，并区分 Unknown 与
Observed 两类缺口。

### 新增

- **`panopt_sdk::coverage`**：`CoverageGap` / `GapKind` / `CoverageReport`，稳定 JSON，
  支持 `merge()` 批量合并与 `top(n)` Top-N 排序；`complete` 合并取 AND，绝不洗白不完整样本。
- **`Engine::coverage_report()`**：独立跑一次模拟生成缺口报表，不读 verdict 缓存；
  `Report::to_json()` 与 `PanoptResult` 保持零变化（ADR 0001 / 0010）。
- **`panopt coverage <file> [--top N]`**：输出固定 schema JSON；未知格式走 `unknown_format`
  + `complete:false` 的 fail-closed 视图，不伪造覆盖率。
- **精确 Unknown 编号**：未知事件追加 `abi_unknown:api#N` / `abi_unknown:syscall#N`，
  Top-N 不再把未知调用塌缩成 `UnknownApi`；G8 样本全真桩，轨迹指纹零漂移。
- **CI Gate 3e + Gate 5b CLI 冒烟**：分类、合并、Top-N、JSON 稳定性、真实后端零浅层缺口。

### 实测

```
cargo test --workspace --all-targets              → 262 passed（253 → 262：coverage 3 + CLI 1 + 集成 4 + OS 标签 1）
cargo test --workspace --all-targets --release    → 262 passed
cargo test --test golden                          → 12 个样本指纹零漂移
cargo llvm-cov --workspace --all-targets          → 83.85% lines（G6 PASS，原 83.57%）
cargo llvm-cov -p panopt-core --all-targets       → 100.00% lines（G6b PASS）
panopt coverage injection_windows.exe --top 5     → total_calls=3 / unknown_calls=0 / observed_calls=0
```

### 边界

Top-N 只覆盖本次输入实际走到的调用；Unknown 多不代表恶意，Observed 多不代表安全。
Windows ≥150 / Linux ≥100 终局目标与真实样本集闸门仍未打开，M3 未达成、AC-11 ⚠️ 不变。

## [0.11.0] · 2026-11-27 · 高价值 ABI 真桩升级（H2 / WP2.2）

继续推进第五篇 H2 **WP2.2「ABI 覆盖扩展」**。0.8.0 修掉了「表里登记 = 已实现」的假象，
0.11.0 则把其中语义清晰、能在纯内存伪环境落地的调用真正实现，提升行为链可信度。

### 新增

- **Windows 真桩 27 → 46**：升级 19 个 API（15、29–35、37–40、43–45、47、48、58、60），
  覆盖读文件、模块加载 / 关闭、进程句柄、远程内存读、页保护 / 解除映射、节创建 / 映射、
  下载落盘、创建进程、注册表值删除、用户名发现、文件复制。
- **Linux 真桩 20 → 35**：升级 15 个 syscall（0、5、17、18、20、22、43、45、57、59、83、
  94、228、269、322），覆盖读 / 写 / 向量写、`stat`/`pipe`、网络接收 / 发送、`fork` /
  `execveat`、目录创建 / 删除、当前目录与虚拟时钟。
- **纯内存状态支撑**：`Vfs::remove`、`Registry::delete`、确定性句柄表
  `intern_handle` / `handle` / `close_handle`；无宿主文件、无真实网络、无真实注册表。
- **诚实边界继续成立**：没有可定义副作用的调用仍保留 `Observed` + `observed_only`；
  `GetProcAddress` 返回稳定伪地址而非真实 DLL 导出地址（ADR 0009）。
- **CI Gate 3d**：升级项逐项核对、状态副作用测试、全 Emulated 集合无浅层标签、G8 零漂移。

### 实测

```
ABI 表规模：Windows 64 / Linux 65（未变）；真桩 46 / 35（原 27 / 20）
cargo test --workspace --all-targets              → 253 passed（247 → 253：ABI 1 + 状态 2 + 语义 3）
cargo test --workspace --all-targets --release    → 253 passed
cargo test --test golden                          → 12 个样本指纹零漂移
cargo llvm-cov --workspace --all-targets          → 83.57% lines（G6 PASS，原 82.57%）
cargo llvm-cov -p panopt-core --all-targets       → 100.00% lines（G6b PASS）
cargo fmt --all -- --check                        → 零 diff
cargo clippy --workspace --all-targets -- -D warnings → 零告警
```

### 边界

识别面仍是 64 / 65，H2 终局 Windows ≥150 / Linux ≥100 **未达成**；真实样本集闸门未打开，
M3 未达成、AC-11 ⚠️ 的结论不变。C ABI 仍 `0x000100`，Python 研究层与 fuzz 契约不受影响。

## [0.10.0] · 2026-11-26 · 确定性 fuzz 内核（H1 / WP1.6 收口）

H1 唯一剩余项收口。长期计划 M3 门槛④要求「真 cargo-fuzz 24h 0 panic」，
但直接上 libFuzzer 会引入 nightly + `libfuzzer-sys`、破坏「零外部 crate 依赖」
门槛，且 24h 盲跑不可进 CI、不可复盘。按 ADR 0008 实现**纯 std 的确定性 fuzz 内核**：

### 新增

- **`panopt_sdk::fuzz` 模块**：xorshift64* 种子 PRNG（同种子 ⇒ 同输入序列，可复现）、
  五种变异算子（位翻转 / 字节替换 / 块复制 / 区间删除 / 区间插入）、长度硬上限
  `MAX_INPUT=64KiB`（先防自身 OOM）、最小种子语料（伪装 PE/ELF 极值头、全 0xff）。
- **五入口 fuzz**：`parse` / `reader` / `mem` / `cpu` / `engine`，逐条
  `catch_unwind` 捕获 panic 并统计；畸形输入不报「干净」假结论。
- **CLI `panopt fuzz`**：`--seed N --iters N --target all|parse|reader|mem|cpu|engine`，
  输出 JSON 汇总，种子可复现。
- **CI Gate 9**：多入口 × 多种子 0 panic + CLI 5000×5 冒烟。
- **ADR 0008**：记录「纯 std 确定性 fuzz 替代 libFuzzer」的决策与诚实边界。

### 实测

```
cargo test --workspace --all-targets              → 247 passed（236 → 247：fuzz 单测 6 + 集成 5）
cargo test --workspace --all-targets --release    → 247 passed
cargo test --test fuzz                            → 5 passed（5 种子 × 5 入口 × 1000 轮 0 panic）
panopt fuzz --seed 42 --iters 5000 --target all   → total_panics 0，同种子逐字节一致
cargo llvm-cov --workspace                        → workspace 82.57% ≥ 80%
cargo llvm-cov -p panopt-core                     → 100% ≥ 90%
```

### 边界

`catch_unwind` 只在 **debug 测试构建**有效；release `panic=abort` 下捕获不到，
fuzz 只作测试/CI 门禁、**不是运行时防线**（运行时靠 worker 进程隔离）。
fuzz 0 panic 不证明无 bug。M3 门槛④的「真 cargo-fuzz 24h」字面仍未达成；
M3 未达成、AC-11 ⚠️、真实样本集闸门未打开，结论不变。

## [0.9.0] · 2026-11-25 · Python 研究层落地（H2 / WP2.5）

冻结了九个版本的 Python 接口（`panopt-plan.md` §3.3）首次可用。核心仍是 Rust；
这里是**纯标准库、零 pip 依赖**的薄研究层，双后端分工，未实现能力显式拒绝。

### 新增

- **Python 包 `python/panopt/`**：`Engine` / `Budget` / `Report` / `Evidence` /
  `Verdict` / `Label` 数据类镜像 Rust 契约；`Budget` 数值逐字段对齐
  `panopt_core::budget::Budget`；`Report.from_json()` 消费 `to_json()`，
  `evidence_count != len(evidence)` 时 fail-closed 到 `incomplete`。
- **双后端**（ADR 0007）：默认 CLI（完整报告 + budget 两档 + evidence 明细 +
  trace）；ffi 快路径用 `ctypes` 绑定 `libpanopt_capi.so`，只回阈值、硬编码
  quick、无 evidence。库/CLI 自动发现，支持 `PANOPT_LIB` / `PANOPT_BIN`。
- **诚实边界**：`hooks=` 是轨迹**后处理只读回调**（不改轨迹/分数/标签、不制造
  observed）；`spoof=` 抛 `UnsupportedFeature`；自定义 `Budget` 抛 `ValueError`
  不伪装成 quick；`rules=` 接受但告警（外部规则热加载未实现）。
- **Rust 侧增量**：`Report::to_json()` 末尾追加 `"evidence":[{"seq","api","detail"}]`，
  既有字段位置不变（§3.4 兼容策略）；C ABI `PanoptResult` 零变化。
- **Gate 5d**：CI 独立 ubuntu job，构建 CLI + cdylib 后跑 19 条契约镜像测试与
  10 个可运行示例。

### 实测

```
cargo test --workspace --all-targets              → 236 passed（235 → 236，+1 evidence 单测）
cargo test --workspace --all-targets --release    → 236 passed
python3 -m unittest discover -s tests -v          → 19 passed
10 个示例                                          → 10/10 OK
cargo llvm-cov --workspace                        → workspace 82.15% ≥ 80%
cargo llvm-cov -p panopt-core                     → 100% ≥ 90%
G8 黄金轨迹                                        → 12 样本零漂移
C ABI                                              → 0x000100（零变化）
```

### 边界

ffi 后端无证据链、预算固定 quick；`hooks` 非执行时注入、`spoof` 不可用——
均为诚实代价。真执行时 hook / 环境欺骗须另起 Rust 稳定 ABI 并升主版本。
M3 未达成、AC-11 ⚠️、真实样本集闸门未打开，结论不变。

## [0.8.0] · 2026-11-23 · ABI 覆盖分层与 API/syscall 扩展（H2 / WP2.2）

继续推进第五篇 H2 **WP2.2「ABI 覆盖扩展」**。先修一个真实技术债，再扩大覆盖：
0.7.0 里 `implemented = def.is_some()` 把「表里登记」等同于「已实现」，
而 `ReadFile` / `GetProcAddress` / `CloseHandle` / `VirtualFree` 等表内条目其实落在
`_ => retval = 0`。照此扩表会制造「假实现」，与「能力 ≠ 恶意」「未实现不得静默给高置信」冲突。

### 新增

- **`EmulationTier` 三档覆盖分层**（ADR 0006）：`Emulated`（显式行为桩）/
  `Observed`（已登记、有事件与能力标签，但只有中性返回值）/ `Unknown`（表外）。
  `EMULATED_WINDOWS_API_IDS` / `EMULATED_LINUX_SYSCALL_NRS` 固化真桩集合；
  `tags_for` 给 `Observed` 打 `observed_only`、给 `Unknown` 打 `unimplemented`，
  覆盖率按「认识调用」统计，模拟深度由标签诚实表达。**不改 `ApiDef` / `SyscallDef` 结构**。
- **ABI 表扩展**：Windows API **32 → 64**、Linux syscall **27 → 65**，按凭据访问、
  进程镂空、下载执行、反分析、发现、文件、网络分组；新增 `credential` / `download_exec` /
  `exec` / `hollowing` 四个能力标签及其 `norm:` 锚点，原有 5 个映射一字未改。
  真桩分别仅 **27 / 20**，测试显式断言「真桩 < 表规模」，防止把识别面误读成模拟面。
- **内置规则 2 → 6**：新增 `credential_dump_chain`、`download_and_execute_chain`、
  `process_hollowing_chain`、`persist_and_execute_chain`；每条 ≥2 事件、走 `norm:` 跨平台、
  带 ATT&CK / MBC 与 seq 证据链。规则设计避开现有样本事件序列，G8 指纹零漂移。
- **Gate 3c**：CI 常驻 ABI 表完整性、tier 一致性、`Observed` 诚实标签、
  G8 样本全真桩，以及 6 条规则的命中 / 顺序 / 不误命中测试。

### 实测

```
ABI 表规模：Windows 64 / Linux 65；真桩 27 / 20
cargo test --workspace --all-targets              → 235 passed / 0 failed / 0 ignored（222 → 235）
cargo test --workspace --all-targets --release    → 235 passed（panic=abort + thin LTO）
cargo test --test golden                          → 12 个样本指纹零漂移
cargo llvm-cov --workspace --all-targets --summary-only → 82.08% lines（G6 PASS，原 81.03%）
cargo llvm-cov -p panopt-core --all-targets --summary-only → 100.00% lines（G6b PASS）
cargo fmt --all -- --check                        → 零 diff
cargo clippy --workspace --all-targets -- -D warnings → 零告警
```

### 变更

- workspace `0.7.0 → 0.8.0`；**C ABI 仍 `0x000100`**，符号与 `PanoptResult` 布局零变化。
- 测试数 **222 → 235**（5 条 ABI 完整性 + 6 条规则 + 2 条分层语义）；零外部 crate 依赖不变。
- 治理：新增 ADR 0006；`ACCEPTANCE.md`、`README.md`、`THIRD_PARTY.md`、
  第四 / 第五篇文档与五篇 HTML 同步。

### 仍然的边界

- **识别面 ≠ 模拟面**：64/65 是元数据覆盖，真桩仅 27/20；大量 API 只做能力归因，不模拟副作用。
- H2 长期目标 Windows ≥150 / Linux ≥100 **未达成**；0.8.0 是中期里程碑，不是终局。
- AC-11 **仍 ⚠️ 部分达成**；M2 达成 / M3 未达成的结论不变；真实样本集闸门未打开。
- 真 `cargo-fuzz` 24h、PyO3、三平台发布仍在 H2/H3 原计划内。

---

## [0.7.0] · 2026-11-23 · 缺陷回归编号入库与覆盖率门禁转正

继续推进第五篇 H1 剩余项 **WP1.7 / WP1.6**。**不改公开契约、不碰真实恶意样本**；
新增的都只是可点名的回归测试与 CI 门禁。

### 新增

- **REG-001～REG-009 缺陷回归索引**：`docs/REGRESSIONS.md` 把 0.1.0～0.6.0 的 9 条真实缺陷
  按编号入库，逐条给出根因、修复、主测试锚点与 PR 关联模板。
- **9 条 `reg_NNN_*` 锚点测试**：保留历史测试名稳定既有文档命令，同时让测试名本身带编号；
  `cargo test --workspace --all-targets reg_ -- --nocapture` 一次跑完，作为 CI **Gate 3b** 常驻。
- **G6 覆盖率门禁转正**：CI `coverage` job 去掉 `continue-on-error`，
  `--fail-under-lines 80` 全工作区 + `-p panopt-core --fail-under-lines 90` 双门禁；
  `llvm-tools-preview` 显式声明，避免「工具装了但 profdata 版本不匹配」的假成功。
- **core 公共访问面补齐测试**：`public_accessor_and_reader_edge_surfaces_are_exercised`
  覆盖 `Error` Display、`Arch` / `GuestOs` / `EventKind` / `Label` / `Prot` 八组合、
  `Reader` 边界读与转义分支，`panopt-core` 行覆盖率 **88.32% → 100%**。

### 实测

```
cargo test --workspace --all-targets              → 222 passed / 0 failed / 0 ignored（212 → 222）
cargo test --workspace --all-targets --release    → 222 passed（panic=abort + thin LTO）
cargo test --workspace --all-targets reg_ -- --nocapture → 9 passed（REG-001~009）
cargo llvm-cov --workspace --all-targets --summary-only  → 81.03% lines / 81.41% regions
cargo llvm-cov -p panopt-core --all-targets --summary-only → 100.00% lines / 98.63% regions
cargo llvm-cov --workspace --all-targets --fail-under-lines 80 → PASS
cargo llvm-cov -p panopt-core --all-targets --fail-under-lines 90 → PASS
```

### 变更

- workspace `0.6.0 → 0.7.0`；**C ABI 仍 `0x000100`**，符号与 `PanoptResult` 布局零变化。
- 测试数 **212 → 222**（9 条 REG 锚点 + 1 条 core 覆盖率补齐）；零外部 crate 依赖不变。
- 治理：`ACCEPTANCE.md`、`THIRD_PARTY.md`、ADR 0001 注记、第四 / 第五篇文档与五篇 HTML 同步。

### 仍然的边界

AC-11 **仍为 ⚠️ 部分达成**：默认基线未启用只读根与写家族收口，`fd 0/1/2` 仍受控可写，
AppContainer / Job Object、外层 VM / gVisor、真实样本集闸门仍未完成。
WP1.7 与 G6 完成不等于 M3 达成；真 `cargo-fuzz` 24h、Windows/Linux 大 API 覆盖与三平台发布仍在 H2/H3。

---

## [0.6.0] · 2026-11-23 · 写家族 fd 收口：classic-BPF 第三段与控制流顺序

继续推进第五篇 WP2.6，处理 `KNOWN_GAPS` 第 1 条里仍挂着的「`write` 本身与已打开的可写 fd」。
**仍不碰任何真实恶意样本**；`--harden-writes` 是显式开关，不进默认 `strict()`。

### 新增

- **内核机制探针先行**：一次性 C 探针确认 `write(1/2)` 成功、`write(pipe fd=4)` 与
  `writev(pipe fd=4)` 返回 `EPERM(1)`、非阻塞 `read` 不受影响。按 `seccomp_data.args[0]`
  的 fd 号判定是可行路径，不需要新增 crate。
- **写家族策略**：`IsolationPolicy::deny_fd_writes` / `strict_hardened()` /
  `strict_hardened_with_readonly_root()`；`Measure::WriteFdDeny`；`APPLIED_FD_WRITE_DENY`。
  启用即必需措施，宿主不支持 seccomp 时闸门 `Unavailable`、拒绝 spawn。
- **参数化 BPF 第四套数组**：`HARDENED = build(true, true, true)`，新增 7 个 syscall
  （`write` / `pwrite64` / `writev` / `sendfile` / `writev2` / `pwritev` / `pwritev2`）；
  `fd>2` 返回 `ERRNO|EPERM`，`fd 0/1/2` 放行保证报告输出。老三套数组靠 `jt=0` NOP
  保持语义零漂移。
- **独立证据**：`fd_write_probe()` 真实 `pipe()` 后写 fd≥3；`IsolationStatus` 新增
  `fd_write_errno` / `fd_write_blocked`（含 JSON 往返），`satisfies_strict` 追加第九项，
  CLI 日志新增 `fd_write_errno=`。它与 `fs_write_errno`（新建写打开）和
  `root_write_errno`（只读挂载）**互不合并**。
- **CLI**：`isolate <file> --strict-isolation --harden-writes`；单独使用报用法错误 64，
  可与 `--readonly-root` 叠加。
- **CI Gate S6.5**：BPF 控制流顺序单测 + `tests/isolation.rs` 的 `harden` 专项 +
  Linux isolation job 端到端冒烟。
- **ADR 0005**《写家族 fd 收口》：记录探针结果、四套 BPF 新布局、`KNOWN_GAPS` 与
  `active_gaps` 的分离，以及下面这个真实缺陷。

### 修复（真实缺陷）

**write-fd JEQ 段放在默认 `RET ALLOW` 之后，控制流不可达。** 初版数组形状、syscall 号、
跳转偏移全对，但 `write` 在默认 ALLOW 处提前返回，第三段永远走不到；CLI 实测
`fd_write_errno=0`、高 fd 写成功。临时把 fd 编码进 errno 得到 `1004`，dump BPF 尾部后
确认根因。现在 write-fd 表固定在默认 ALLOW 之前（`6+D..5+D+W`），默认 ALLOW 移到
`6+D+W`，`WRITE_FD_ARGS = 16+D+W`、`RET_DENY = 19+D+W`；新增
`write_fd_checks_precede_default_allow()` 把顺序钉死。

### 实测

```
cargo test --workspace --all-targets              → 212 passed / 0 failed / 0 ignored（203 → 212）
cargo test --workspace --all-targets --release    → 212 passed
cargo test -p panopt-sdk --lib isolation::tests::bpf_tests → 10 passed（控制流顺序 / 偏移 / 前向跳转）
cargo test --test isolation harden                → 3 passed（Gate S6.5）
默认 strict        → fd_write_errno=0 已知缺口=4 → malicious / exit 2
--harden-writes    → fd_write_errno=1 已知缺口=4 → malicious / exit 2
--readonly-root --harden-writes
                   → root_write_errno=30 fd_write_errno=1 已知缺口=3 → malicious / exit 2
单独 --harden-writes → 用法错误 64（不执行扫描）
```

### 仍然的边界

AC-11 **仍为 ⚠️ 部分达成**：`fd 0/1/2` 仍可写（父进程把它们指向受控 sink），
Windows AppContainer / Job Object、外层 VM / gVisor 未接入；真实样本集 WP2.3 闸门**不开**；
M2 达成 / M3 未达成的结论不变。`KNOWN_GAPS` 常量仍是 4 条，C ABI 仍 `0x000100`。

---

## [0.5.0] · 2026-11-13 · 可选只读根：mount namespace + bind-remount ro

> 0.6.0 注记：本节是 0.5.0 时点快照。第「仍然的边界」里「`write` 本身不设限」已被
> `ADR 0005` / `--harden-writes` 部分收口，但 `fd 0/1/2` 仍可写，AC-11 结论不变。

继续推进第五篇 WP2.6，处理 `KNOWN_GAPS` 第 1 条。**仍不碰任何真实恶意样本**；
只读根是显式开关，不进默认 `strict()`，默认行为与 0.4.0 逐字段一致。

### 新增

- **环境探针先行**：一次性 ctypes 探针确认 `CAP_SYS_ADMIN` / `unshare(CLONE_NEWNS)` 可用；
  发现**直接** remount 根只读返回 `EPERM`（overlayfs 常见限制），而
  `MS_REC|MS_PRIVATE` → `MS_REMOUNT|MS_BIND|MS_RDONLY` 路径可行，
  `/dev/shm` 作为独立 tmpfs 在根只读后仍可写。先探明再动手，避免 0.3.0 那种
  「调用成功 ≠ 措施生效」。
- **只读根策略**：`IsolationPolicy::readonly_root` / `strict_with_readonly_root()`；
  `Probe::mount_namespace_supported`；`Measure::ReadonlyRoot`；`APPLIED_READONLY_ROOT`。
  启用即**必需措施**，宿主做不到时闸门 `Unavailable`、拒绝 spawn。
- **应用顺序**：seccomp 之前（`FS_DENY` 含 `mount(165)`）、降权之前（需 `CAP_SYS_ADMIN`）、
  且必须先 `MS_REC|MS_PRIVATE` 切断挂载传播。
- **输出通路**：`sandbox::sink_dir()` 在只读根模式把 worker 的 stdout/stderr 临时文件放到
  `/dev/shm`，父进程预先打开再 `dup2`；不存在则回退 `temp_dir()`，由 strict 验证
  fail-closed 拒绝，不静默降级。
- **三条独立证据**：`mountinfo` 根挂载选项含 `ro`、`access("/tmp", W_OK) == EROFS(30)`、
  父子 `mount ns` inode 不同。`IsolationStatus` 新增 `root_write_errno` / `root_readonly`
  （含 JSON 往返），`satisfies_strict` 追加第八项（仅策略显式要求时生效），
  `active_gaps()` 只在双证据齐备时把**本次**差距从 4 减到 3；**`KNOWN_GAPS` 常量仍是 4 条**，
  第 1 条文案改为「默认未启用」。
- **CLI**：`isolate <file> --strict-isolation --readonly-root`；单独使用 `--readonly-root`
  报用法错误 64。strict 日志新增 `root_readonly=` / `root_write_errno=` / `mount_ns_changed=`。
- **CI Gate S6.4**：只读根专项测试 + Linux isolation job 冒烟，校验
  `mount_ns_changed=true` / `root_readonly=true` / `root_write_errno=30` /
  `fs_write_errno=1` / `已知缺口=3`，并用 `touch` 钉死「宿主根仍可写」。
- **ADR 0004**《可选只读根》：记录能力探测、应用顺序、`MS_PRIVATE` 短路、双证据与
  「常量 vs 本次执行」的分离；ADR 0002 / 0003 补 0.5.0 注记。

### 修复（真实缺陷）

1. **`MS_REC|MS_PRIVATE` 失败时未短路**：初版两个 `mount` 调用并列执行，私有化失败仍会
   remount ro，只读属性可沿 shared propagation **反噬宿主挂载命名空间**。改为
   `ro_ok = private_ok && mount(...) == 0`，宁可 fail-closed 也不改宿主。
2. **测试并发写同一路径的 flaky**：`tests/isolation.rs` 所有测试共用一个固定样本路径，
   `fs::write` 的 truncate-then-write 有竞争窗口；新增只读根测试提高并发度后暴露为偶发
   `parse_error: 输入在 offset 0 处截断`。改为每次调用写独立文件，连跑三次全量回归无复现。

### 实测

```
cargo test --workspace --all-targets              → 203 passed / 0 failed / 0 ignored（193 → 203）
cargo test --workspace --all-targets --release    → 203 passed
cargo test --test isolation readonly_root         → 3 passed（Gate S6.4）
默认 strict        → mount_ns_changed=false root_readonly=false root_write_errno=0 已知缺口=4
--readonly-root    → mount_ns_changed=true  root_readonly=true  root_write_errno=30 已知缺口=3
                     fs_write_errno=1 uid=65534 gid=65534 open_fds=4 → malicious / exit 2
宿主根             → touch 成功，mountinfo 仍为 rw
```

### 仍然的边界

AC-11 **仍为 ⚠️ 部分达成**：只读根只挡新建写打开，`write` 本身与已打开的可写 fd 不设限；
Windows AppContainer / Job Object、外层 VM / gVisor 未接入；真实样本集 WP2.3 闸门**不开**；
M2 达成 / M3 未达成的结论不变。C ABI 仍 `0x000100`，公开契约零改动。

---

## [0.4.0] · 2026-11-13 · 隔离扩展：写拦截 / 降权 / 继承 fd 收口

本轮继续推进第五篇 §5「不可交换顺序」的 WP2.6：0.3.0 的断网基线之后，补齐 Linux 侧
还能实测的三项 AC-11 差距。**仍不碰任何真实恶意样本**，只读根 / Windows AppContainer /
外层 VM 继续登记为 H2 差距。

### 新增

- **参数化 classic-BPF**：`build(deny_network, deny_writes)` 编译期产出
  `NETWORK_ONLY` / `FS_ONLY` / `FULL` 三套静态数组，不启用的跳转置 0 当 NOP。
  `NETWORK_ONLY` 与 0.3.0 行为严格一致（有端到端测试锁定）。网络侧补上
  `socketpair(53)` —— AF_UNIX 的 `socket()` 放行但 connect 被拦，不补会留一条 IPC 旁路。
- **文件系统写拦截**：40 个写类 / 宿主级 syscall 直接拒绝；`open` / `openat` 按
  `flags` 位判定（`O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND|__O_TMPFILE`），
  只读打开照常放行。**刻意不拦** `write` / `execve` / `getdents64` / `readlink` /
  `clone` —— 这些是 worker 输出、exec 与探针读 `/proc/self/fd` 所必需的。
- **`setgid` + `setuid(65534)` 降权**与 **`close_range(3, .., CLOSE_RANGE_CLOEXEC)`**：
  两者分别放在 `pre_exec` 的最后两步。降权必须最后，否则失去 `CAP_SYS_ADMIN` 后
  `unshare(CLONE_NEWNET)` 会失败；fd 用「exec 时关闭」而非立即关闭，避免误伤标准库
  用于报告 exec 失败的 CLOEXEC 管道。
- **`inspect_self()` 六项实测**：新增 `uid` / `gid` / `fs_write_errno` /
  `fs_write_blocked` / `open_fds` / `mount_ns`。写探针真的 `open(O_CREAT)`，成功即
  close+unlink；`mount_ns` 只报告不变更，用来坐实「没做只读根」这条差距。
- **`IsolationStatus::satisfies_strict`**：把六项验证条件集中成单一函数，
  CLI 与 `tests/isolation.rs` 共用，避免两处标准漂移。
- **`KNOWN_GAPS` 6 → 4 条**：删掉已落地实测的「未降级 UID」「已继承 fd 未收口」，
  其余四条改为更精确的表述（第一条明确「seccomp 写拦截 ≠ 只读文件系统」）。
- **CI Gate S6.3** 与 `isolation` job 扩展：默认探针必须报
  `fs_write_blocked=false` / `fs_write_errno=0`；strict 通过后日志必须出现
  `uid=65534` / `fs_write_errno=1` / `mount_ns_changed=false` / `已知缺口=4`。
- 治理：`docs/adr/0003-fs-write-and-drop-privileges.md`、`ACCEPTANCE.md`、
  `THIRD_PARTY.md`、`README.md`、第四 / 第五篇文档同步。

### 设计取舍与防假成功

- **`fs_write_blocked` 只认 EPERM**：`EACCES` 也可能来自目录权限而不是 seccomp，
  认了就是又一次「调用成功 ≠ 措施生效」。0.3.0 的 `CLONE_NEWNET` 教训延续到这里。
- **内核常量先核对再手写**：所有 syscall 号对照 `asm/unistd_64.h`、`close_range` /
  `CLOSE_RANGE_CLOEXEC` / open flags 对照内核头，并用
  `handwritten_kernel_constants_are_correct`、`syscall_numbers_match_the_kernel_header`
  两个单测钉死。
- **不变量断言而非环境期望**：netns / close_range 是可选增强，宿主不具备时闸门降级
  `Partial` 仍允许执行，测试不会因此 flaky；但六项实测缺一即判 incomplete。

### 变更

- workspace `0.3.0 → 0.4.0`；**C ABI 仍 `0x000100`**，符号与结构体布局零变化。
- 测试数 **181 → 193**（`isolation` 单测 13 → 21，`tests/isolation.rs` 6 → 10）；
  debug / release 双跑全绿，fmt 零 diff、clippy `-D warnings` 零告警，零外部 crate 依赖不变。

### 刻意不变（诚实边界）

- **AC-11 仍只标 ⚠️ 部分达成**：mount namespace / 只读根文件系统、
  Windows AppContainer / Job Object、外层 VM / gVisor 均未做；
  seccomp 写拦截**不等于**只读 FS（已打开的可写 fd 与 `write` 本身不设限）。
- **真实样本集（WP2.3）闸门未打开**，M3 门槛保持未勾选；默认 `isolate` 仍只是
  进程边界 + 超时熔断。

## [0.3.0] · 2026-11-11 · OS 级隔离基线（AC-11 部分达成）

本轮接续仍在进行的 P6/P7，推进第五篇 §5 的**关键路径 WP2.6**：沙箱先于真实样本集。
只新增隔离能力与验收，**不重跑 0.2.0 已交付内容**，全程只用无害合成 PoC 与自检探针，
不接触任何真实恶意样本。

### 新增

- **`panopt_sdk::isolation`**：`IsolationPolicy` 策略、`Probe` 能力探测、`evaluate`
  三态闸门（`Enforced` / `Partial` / `Unavailable`）、`KNOWN_GAPS` 6 条剩余差距。
  预检判定不可用时**根本不 spawn worker**，把「没有 OS 级隔离就不碰样本」写成代码硬约束。
- **const 构造的 seccomp-BPF 过滤器**：`socket()` 除 `AF_UNIX` 外一律返回 `EPERM`，
  并拦 11 个网络 syscall；静态数组零分配，可在 `fork` 后的 `pre_exec` 里安全安装。
- **`unshare(CLONE_NEWNET)` 可选增强 + `setrlimit`（AS / CPU / FSIZE / NOFILE / CORE）
  + `PR_SET_NO_NEW_PRIVS`**，全部在 worker `execve` 之前应用。
- **`inspect_self()` 验证探针**：在 worker 内实测 `socket(AF_INET)` errno、`NoNewPrivs`、
  `Seccomp`、rlimit 与 `netns` inode，输出可解析 JSON —— **验证，不是预检**。
- **`run_isolated_with_policy` / `IsolationGate`**：`run_isolated` 原签名与行为零变化，
  `IsolationPolicy::none()` 与原路径逐字节一致（有单测锁定）。
- **CLI**：`isolate --strict-isolation`（预检 → 验证探针 → 才 spawn 扫描）、
  `isolation-probe`、`drill-crash --mode abort|panic`。任一验证不过输出
  `incomplete` / exit 3，绝不静默跑未隔离的扫描。
- **`tests/isolation.rs` 6 条端到端测试**：用不变量断言（「绝不出现闸门放行但没断网」、
  「验证不过绝不启动 worker」）替代环境相关期望，避免异构 CI flaky。
- **CI Gate S6.2** 与独立 Linux `isolation` job（Windows 无 seccomp，strict 必须诚实报
  incomplete）。
- 治理：`docs/adr/0002-os-isolation.md`、`ACCEPTANCE.md` AC-11 更新、
  `THIRD_PARTY.md`、`README.md`、第四 / 第五篇文档同步。

### 修复

- **`CLONE_NEWNET` 手抄常量错误**：写成 `0x00040000`（实际是 `CLONE_SYSVSEM`），
  `unshare()` 返回 0 却没建立 netns；预检又只凭 `CAP_SYS_ADMIN` 判定「可用」，
  导致日志报 `Enforced` 而措施未生效。修正为 `0x40000000`，能力探测改为真实
  `unshare(0)` 空操作探测，补 `handwritten_kernel_constants_are_correct` 单测，
  并由 `netns` inode 比对实测。修复后 `netns_changed=true` / `socket_errno=1`。

### 变更

- workspace `0.2.0 → 0.3.0`；**C ABI 仍 `0x000100`**，符号与结构体布局零变化。
- 测试数 **158 → 181**（新增 23 条），细分模块 **28 → 30**；debug / release 双跑全绿，
  fmt 零 diff、clippy `-D warnings` 零告警。

### 刻意不变（诚实边界）

- **AC-11 只标 ⚠️ 部分达成，不标 ✅**：mount/FS 只读白名单、UID 降级、
  Windows AppContainer / Job Object、外层 VM / gVisor、已继承 fd 收口均未做。
- **默认 `isolate` 仍是进程边界 + 超时熔断**，`isolation-probe` 如实报
  `network_blocked=false`；`default_worker_is_honestly_not_a_sandbox` 单测锁死这点。
- **真实样本集（WP2.3）闸门未打开**，M3 门槛保持未勾选；零外部 crate 依赖不变。

## [0.2.0] · 2026-11-11 · 长期工作计划与验收标准 / 工程化迭代

本轮对应文档《PANOPT · 长期工作计划与验收标准》的 H1 首批交付，把三处「只写在计划里、
没有变成门禁」的承诺落成可自动判定的代码。

### 新增

- **独立 C ABI 门面 `panopt-capi`**（修复 release 构建缺陷）：原 `panopt-sdk` 的
  `crate-type = ["rlib", "cdylib"]` 在 `cargo test --workspace --all-targets --release`
  下触发 cargo#6313 同名输出冲突 —— 两份 `libpanopt_sdk.rlib` 互相覆盖，把
  `panopt_core` 链接成两个 crate 实例，并在 thin LTO 下丢失 `Engine::new` 等符号。
  拆成「`panopt-sdk` 纯 rlib + `panopt-capi` 纯 cdylib」后，debug 与 release 各
  **158 测试全绿**。`nm -D` 验证 `.so` 仍导出 `panopt_scan` / `panopt_version`，
  C 侧名字、参数、`PanoptResult` 布局**零变化**（ADR 0001 契约未破）。
- **外层 worker 进程隔离**（实施计划 S6.1）：新增 `panopt_sdk::sandbox` 模块，
  `run_isolated()` 用独立子进程执行扫描，带可钳位的硬超时、`kill` 熔断、退出码归一与
  临时文件收输出（避开管道死锁）。子进程崩溃/死循环不带崩调用方。
- **`isolate` CLI 子命令**：`panopt isolate <file> [--timeout-ms N]`，超时按红线输出
  `incomplete` + `isolated_worker_timeout` + exit 3，绝不伪装成 clean。
- **G8 黄金轨迹门禁**：新增 `tests/golden.rs`，把 12 个合成样本的规范化报告与 CAPE 轨迹
  固化为指纹基线；并加入确定性复杂度上界回归（指令数/虚拟时间/内存/轨迹体积/dump 数/事件数）
  与「同输入逐字节一致」断言。G8 从 CI 占位变成真门禁。
- **CI Gate S6.1**：显式跑隔离测试与 `isolate` 冒烟，验证超时路径与父进程存活。
- 治理文件：`THIRD_PARTY.md`（依赖许可与 GPL 边界）、`CHANGELOG.md`（本文件）、
  `docs/adr/0001-contracts.md`（S0.6 契约冻结 ADR）、`docs/ACCEPTANCE.md`（验收 checklist）。
- 第五篇文档《PANOPT · 长期工作计划与验收标准》（MD + HTML），纳入四篇互链体系。

### 变更

- CI：覆盖率/性能门禁改为「可自动判定部分强制、环境相关部分显式标注」；
  perf 增加宽松的 `us_per_sample` 上限断言，避免只有打印没有阈值。
- `README.md` / `panopt-plan.md` 更新状态、CLI 子命令、模块表、门禁表与诚实边界。
- 修复 `panopt-plan.md` §9 遗留的过时数字（45 测试 / 3 crate / 14 模块 → 当期实测值）。

### 不变（刻意）

- 公开契约（`Engine` / `Emulator` / `Report` / C ABI）零改动，P1 老测试原样复用；
- 三条红线（单 API 不定罪、执行不完整绝不报 clean、模拟事件一律 `attempted`）不变；
- 零外部 crate 依赖不变，`cargo test` 仍可离线秒级完成。

## [0.1.0] · 2026-11-10 · 首个可运行闭环

- 5 个 crate / 26 个细分模块 / 143 个单测与集成测试，debug 与 release 双跑全绿。
- 真实 PE32/64、ELF32/64（含大端）有界解析；稀疏页虚拟内存；x86-64 子集解释器；
  PE/ELF 纯用户态加载（节映射 / IAT 重定位 / 初始栈 / ABI 桩）；Windows API / Linux syscall
  分发；统一事件流；组合规则（`norm:` 能力归一化）；分组封顶打分；CAPE JSON 导出与回放；
  内存 dump；多子命令 CLI；C ABI；CI 流水线。
- 双向跨平台：同一宿主进程里 PE 与 ELF 都走完加载 → 执行 → 判定，宿主 OS 不参与。
- 修掉四个真实缺陷：加载写入污染写后执行、执行不完整却报 clean、轨迹导出丢 `tags`、
  4 字节 `VirtualSize` 可申请约 4 GiB 内存。
- release 参考吞吐约 48k samples/s（20.8 µs/样本，单线程、含完整加载与解释执行）。
