# PANOPT · 百眼

> **让每一面都看得见。** 面向终端恶意代码研究的隔离模拟执行工具与 SDK。
> 同一份样本：看到静态表象，也看到动态真实；Windows 宿主看得见 ELF，Linux 宿主看得见 PE。

配套文档：[主篇《可执行文件隔离模拟执行》](../binary-emulation-research.html) · [补充篇《恶意行为发现》](../malicious-behavior-detection-research.html) · [工程篇《需求与 C/Rust 选型》](../research-tool-requirements-language-choice.html) · [实施篇](../panopt-plan.html) · **[长期计划与验收标准](../panopt-longterm-plan.html)**

## 这是什么

一个**可编译、可跑测试、可跑真实模拟闭环**的 Rust 工作区。零外部 crate 依赖，`cargo test` 秒级完成。
当前 workspace **0.82.0**；C ABI 仍独立为 1.0.0（`panopt_version() == 0x000100`），契约零改动。
0.9.0 新增**纯标准库 Python 研究层**（`python/`，零 pip 依赖，双后端）；0.10.0 新增**确定性 fuzz 内核**（`fuzz` 模块 + `panopt fuzz` 子命令）；0.11.0 把 19 个 Windows API + 15 个 Linux syscall 从 `Observed` 升级为 `Emulated`（见 ADR 0009）；0.12.0 增加 **ABI 覆盖率缺口 Top-N 报表**（见 ADR 0010）；0.13.0 把 ABI **识别面**扩展到 Windows 150 / Linux 105，全部诚实标为 `Observed`，真桩集合不变（见 ADR 0011）；0.14.0 新增 **CPU 后端差分骨架**（12 个确定性 case、逐指令状态快照、故障注入自检、`panopt cpu-diff`，见 ADR 0012）；0.15.0 新增 **PFBT v1 外部后端轨迹协议**与 Unicorn 2.1.4 首次真后端差分（12/12 case 语义档相等，见 ADR 0013）；0.16.0 把差分 case 扩到 **24 个**、修复 Unicorn 差分抓到的 REG-010（高字节寄存器），并新增 **严格档差异人工结论归档**（`panopt_cpu::conclusions` + `panopt cpu-diff --classify`，441 处差异全部 KnownNoise、`accepted:true`，见 ADR 0014）；0.17.0 新增 **合成语料集与哈希清单**（`corpus` 模块 + `panopt corpus`，纯 std SHA-256、1000 条确定性重建、CI 只存清单、篡改检测，见 ADR 0015）——这是 WP2.3 真实样本集接入前的底座，**不是真实恶意样本**；0.18.0 新增 **样本准入与判定账本**（`ledger` 模块 + `panopt ledger`，真实样本必须三重隔离证据 + 人工审批，合成语料永不评分，见 ADR 0016）；0.19.0 新增 **PFBT 外部轨迹见证主执行路径**（`replay` 模块 + `panopt backend-verify`，外部轨迹逐指令约束主闭环，分叉即 fail-closed，见 ADR 0017）；0.20.0 新增 **三平台发布流水线与 golden 回放**（`release` 模块 + `panopt release`，把 golden 指纹提升为公共 API 供测试与发布共用，三平台构建 + CLI 冒烟 + 许可复核 + golden 摘要交叉核对，见 ADR 0018）；0.21.0 新增 **单次判定可复核审计链**（`audit` 模块 + `panopt audit`，SHA-256 链绑定输入/预算/证据/轨迹/判定与指纹，`verify` 查包内自洽、`replay` 用原始样本重扫，见 ADR 0019）；0.22.0 **修复 PE 导出入口点假地址缺陷**（`Image.exports` 带真实 RVA，导出函数不再复用 `entry_rva`；补「只跑 DllMain 漏报」负样本与反证，见 ADR 0020）；0.23.0 落地 **规则 Detection as Code**（`ruleset` 模块 + `panopt rules`：`PANOPT-RULES1` 文本 schema、内容与顺序绑定的 SHA-256 指纹、12 项 lint、12 样本历史回放防静默失效、ATT&CK/MBC 覆盖度报表，见 ADR 0021）；0.24.0 **收口全入口点**（WP3.5：TLS 回调按规范 VA 解析并归一化为 RVA、转发器识别且绝不执行、纯序号导出按函数表全量枚举，三条路径在 0.23.0 及之前都是真实缺陷，见 ADR 0022）；0.25.0 **落地环境欺骗可观测性并修掉静态 triage 快路径的绕过**（WP3.5：编造的环境值必须打标/计数/披露、环境欺骗有效性首次端到端证明、`low_imports` 阈值 3→8 修掉「多用一个导入即绕过模拟」的真实漏报、`ScanOptions::force_emulate` + `panopt scan --force-emulate`，见 ADR 0023）；0.26.0 **建模入口点调用约定**（WP3.5：TLS 回调按规范签名传 `DllHandle`/`Reason`/`Reserved`、返回地址哨兵让以 `ret` 结尾的入口点不再 `cpu_fault`、移除主入口点编造的伪 PEB、导出函数未知实参按零传递并披露，顺带修掉自 0.4.0 起让整个 CI workflow 无法解析的 YAML 缺陷，见 ADR 0024）；0.27.0 **补齐 x86 指令覆盖**（WP3.7：`LEAVE` / `LOOP*` / `PUSHF`/`POPF` / 串操作 + `REP` / `XCHG` / `MOVSXD` / `MOVSX` / `BSWAP` / `IMUL` / `MUL` / `DIV` / `IDIV` / `SETcc` / `CMOVcc` / `BT` 组 / `BSF`/`BSR` / `TEST r8,imm8`，`REP` 逐元素扣 fuel，未实现 opcode 结构化报表，见 ADR 0025）；0.28.0 **把 17 个新 opcode 接入 PFBT v1 真后端差分**（case 24→41、Unicorn 前缀指令 step 粒度归一化、严格档 685 处差异全归档、RIP 与 `bswap_rax` RAX 双篡改断言，见 ADR 0026）；0.29.0 **修复 ALU 标志语义**（OF 从未置位 / SBB 借位漏 CF / 建模 PF·AF，5 个标志 case 接入差分 case 41→46，见 ADR 0027）；0.30.0 **用 LAHF/SAHF 物化 AF 并把 PUSHF/POPF 纳入真后端差分**（case 46→50、严格档 902 处全归档、4 条篡改断言，见 ADR 0028）；0.31.0 **实现 `ENTER` 栈帧指令并接入真后端差分**（case 50→54、严格档 954 处全归档、5 条篡改断言，见 ADR 0029）；0.32.0 **落地 SSE2 整数最小子集并把 XMM 逐位纳入真后端差分**（`MOVDQU`/`PXOR`/`PADDD`/`PADDW`/`MOVD`，case 54→58、严格档 1058 处全归档、6 条篡改断言，真后端差分纠正 PADDD opcode 误用 0xFD 的语义缺陷，见 ADR 0030）；0.33.0 **补齐 SSE2 整数逻辑/减法/相等比较**（`PAND`/`PANDN`/`POR`/`PSUBW`/`PSUBD`/`PCMPEQD`，case 58→62、严格档 1194 处全归档、7 条篡改断言，新增 lane 隔离公共骨架，见 ADR 0031）；0.34.0 **补齐 SSE2 64 位整数与移位 lane 语义**（`PADDQ`/`PSUBQ` 与 `PSLL`/`PSRL`/`PSRA` 的 16/32/64 位形式，case 62→67、严格档 1370 处全归档、8 条篡改断言；真后端差分抓到 Unicorn 2.1.4 寄存器计数移位 quirk，差分改用立即数形式而解释器保留两种形式，见 ADR 0032）；0.35.0 **补齐 SSE2 饱和整数加减**（`PADDSB/W`、`PADDUSB/W`、`PSUBSB/W`、`PSUBUSB/W`，case 67→72、严格档 1610 处全归档、9 条篡改断言，复用 `exec_xmm_lane_op` 完成有符号/无符号上下界钳制，见 ADR 0033）；0.36.0 **补齐 SSE2 整数乘法与 min/max**（`PMULLW`/`PMULHW`/`PMINUB`/`PMAXUB`/`PMINSW`/`PMAXSW`，case 72→75、严格档 1754 处全归档、10 条篡改断言；真后端差分反证发现并修复 `exec_xmm_lane_op` 写回未 mask 到 lane 宽度的缺陷，见 ADR 0034）；0.37.0 **补齐 SSE2 打包窄化**（`PACKSSWB`/`PACKUSWB`/`PACKSSDW`，case 75→77、严格档 1850 处全归档、11 条篡改断言；新增非对称 `exec_xmm_pack_op` 骨架，低半来自目的 reg、高半来自源 rm，见 ADR 0035）；0.38.0 **补齐 SSE2 PUNPCK 交错**（`PUNPCKLBW/WD/DQ/QDQ` 与 `PUNPCKHBW/WD/DQ/QDQ` 共 8 个 opcode，case 77→81、严格档 2042 处全归档、12 条篡改断言；新增 `exec_xmm_unpack_op` 骨架，L 取低半、H 取高半，目的 reg 元素在前、源 rm 在后，见 ADR 0036）；0.39.0 **补齐 SSE2 洗牌与 PMULUDQ**（`PSHUFD`/`SHUFPS`/`PSHUFB`/`PMULUDQ` 共 4 个 opcode 形态，case 81→85、严格档 2234 处全归档、13 条篡改断言；新增 4 个专用骨架与 `0F 38` 二级转义，见 ADR 0037）。0.40.0 **CLI 覆盖率收口 + 常驻后端可行性探测**（`src/bin/panopt.rs` 行覆盖 61.79% → **91.25%**、全工作区 **90.85% 区域 / 90.74% 行**；新增 7 条 CLI 分族测试；常驻 Unicorn 探测：case 级 6181 µs/次、step 级 2053 µs/往返 → **case 级可行、step 级不可行**，**不接入默认路径**，`CpuBackend::step` 契约不变，见 ADR 0038 / 0039）。0.41.0 **补齐 SSE2 16 位洗牌 `PSHUFLW`/`PSHUFHW`**（`F2/F3 0F 70` 按前缀分派，`exec_0f` 新增 `rep` 参数；未洗的那一半也取源 rm 原位；`0F 70` 无前缀是 MMX `PSHUFW`，显式 Fault 不静默当 PSHUFD；case 85→87、严格档 2330 处全归档、14 条篡改断言，见 ADR 0040）。0.42.0 **补齐 SSE2 字节/字 8 个 opcode**（`PADDB`/`PSUBB`/`PCMPEQB/W`/`PCMPGTB/W/D`/`PMULHUW`，case 87→89、严格档 2426 处全归档、15 条篡改断言，见 ADR 0041）。0.43.0 **补齐 SSE2 跨 lane 归约与平均**（`PMADDWD`/`PSADBW`/`PAVGB`/`PAVGW`，新增 `exec_xmm_reduce_op` 骨架，case 89→91、严格档 2522 处全归档、16 条篡改断言，见 ADR 0042）。0.44.0 **SSE2 XMM↔GPR / 字节移位 / SHUFPD 整数表清表**（`PMOVMSKB`/`MOVMSK*`/`PEXTRW`/`PINSRW`/`SHUFPD`/`PSLLDQ`/`PSRLDQ`，case 91→94、严格档 2646 全归档、17 条篡改断言，见 ADR 0043 / §13.39 覆盖表）。0.45.0 **确定性 / fail-closed / fuel 审计**（9 处 HashMap/142 处 Fault/fuel 三项零缺陷、补 2 条锚点断言，见 ADR 0044 / §13.40）。0.46.0 **常驻批级接口候选 ADR**（零代码改动、ADR 0045 批级契约草案 + 六条准入门槛、不接入默认路径，见 §13.41）；0.47.0 **CLI 安全与质量收口**（修复 REG-012：`release`/`audit` 的 JSON 子集解析器递归无深度上限，深层 `[[[…]]]` 触发栈溢出 SIGABRT；两解析器加 `MAX_JSON_DEPTH=64` 超限 fail-closed，见 ADR 0046）。0.48.0 **SSE 标量浮点**（F3/F2 的 MOVSS/MOVSD + ADD/SUB/MUL/DIV/SQRT 共 12 opcode 形态；TestFloat 3e 权威期望值表 2016 条，case 94→96、严格档 2802 全 KnownNoise，见 ADR 0047 / 0048）；0.49.0 **SSE 打包浮点 + REG-013 修复**（无前缀 PS / 66 前缀 PD 的 ADD/SUB/MUL/DIV/SQRT 共 10 opcode 形态、四路前缀分派；2016 条期望值表逐条驱动标量与打包两条路径；修复 REG-013 标量 SQRT 误用目的旧值的单源缺陷；显式 NaN 收口；case 96→98、严格档 2958 全 KnownNoise、d31 + CI 第 19 条，见 ADR 0049）；0.50.0 **SSE 浮点位逻辑 + 极值（MIN/MAX）+ FVECT2 期望值表**（AND/ANDN/OR/XOR 的 PS/PD 与 MIN/MAX 的 PS/PD/SS/SD 共 16 opcode 形态；F2/F3 前缀逻辑 opcode 真机 #UD → 显式 Fault；NaN/±0 返回源2 原样不 quiet；新增 PANOPT-FVECT2 1024 条，Python SDM 规则 + 真机 SSE 探针 1024/1024 双源验证；case 98→100、严格档 3162 全 KnownNoise、d32 + CI 第 20 条，见 ADR 0050）。0.51.0 **SSE 浮点比较 + UCOMI/COMI 写 EFLAGS + FVECT2 谓词扩展**（`0F C2` 的 PS/PD/SS/SD 四路 8 谓词 compareQuiet 写 lane 全 1/全 0，imm8 高位真机忽略；`0F 2E/2F` 的无前缀 SS / 66 SD 写 ZF/PF/CF 并清 OF/SF/AF，F2/F3 前缀真机 #UD → 显式 Fault；COMI 与 UCOMI 同行为；FVECT2 1024→1168 条 digest `0xf2b5281d2fd8c689`，144 条 CMP 谓词逐条驱动打包与标量两条路径；case 100→102、严格档 3162→3390 全 KnownNoise、d33 + CI 第 21 条，见 ADR 0051）。0.52.0 **SSE 打包/格式转换（CVT*）**（`0F 5A` 四路 CVTPS2PD/CVTPD2PS/CVTSS2SD/CVTSD2SS、`0F 5B` 三路 CVTDQ2PS/CVTPS2DQ/CVTTPS2DQ、`0F E6` 三路 CVTDQ2PD/CVTPD2DQ/CVTTPD2DQ；F2 0F 5B 与无前缀 0F E6 真机 #UD → 显式 Fault；NaN quiet + payload 移位、越界→`0x80000000`、RNE 向偶/截断向零；FVECT2 1168→3341 条（TestFloat 3e 向量并入，digest `0x82e0adafeda5ef94`）；case 102→104、严格档 3390→3550 全 KnownNoise、d34 + CI 第 22 条，见 ADR 0052）。0.53.0 **SSE 标量↔GPR 整数转换（CVT*2SI / CVTSI2SS/SD）**（`F3/F2 0F 2A/2C/2D` 的 CVTSI2SS/SD、CVTTSS2SI/SD2SI、CVTSS2SI/SD2SI 6 个 opcode 形态，含 REX.W 64 位；无 F3/F2 为 MMX 形态显式 Fault；66 叠加被忽略、F2/F3 最后一个生效；越界/NaN/±inf → `0x80000000`/`0x8000000000000000`；**修复并登记 REG-014**：0.52.0 的 `cvt_*_to_i32` 在 `abs(x) ∈ [0.5,1.0)` 误判为 0；FVECT2 3341→10315 条（TestFloat 3e 14 文件 + 宿主机探针 10315/10315，digest `0xe4e352533d0f6b7f`）；case 104→106、严格档 3550→3758 全 KnownNoise、d35 + CI 第 23 条，见 ADR 0053）。0.54.0 **SSE 浮点加载/存储（0F 10/11 四路 + 0F 28/29 两路）**（MOVUPS/UPD/APS/APD + MOVSS/MOVSD store；F2/F3 优先于 66、F2/F3 同现最后一个生效；`0F 28/29` 带 F2/F3 → #UD 显式 Fault；MOVSS/MOVSD mem load 高位清零、reg-reg 高保留、store 只写 4/8 字节；不做对齐检查；`opcode_coverage` 153→165；case 106→108、严格档 3758→3862 全 KnownNoise、d36 两条 + CI 第 24 条，见 ADR 0054）；0.55.0 **SSE 浮点搬移/解包/重复（0F 12/13/14/15/16/17）**（MOVLPS/HPS/LPD/HPD、MOVHLPS/LHPS、MOVDDUP/SLDUP/SHDUP、UNPCKL/H PS/PD；F2/F3 优先于 66、66+reg 与 F2 0F 16 → #UD、F3 0F 12/16 mem 需 16 字节对齐 `pending_exception=#GP`；`opcode_coverage` 165→179；case 108→110、严格档 3862→3990 全 KnownNoise、d37 两条 + CI 第 25 条，见 ADR 0055）。0.56.0 **审计 + 阶段决策 + 覆盖率重跑**（无新指令；确定性 / fail-closed / fuel 三项审计零缺陷，补 2 条锚点断言、全量 658→**660** 测试；覆盖率重跑 **90.92% 区域 / 92.77% 函数 / 90.87% 行**、`panopt-core` 100%；新增 ADR 0056 评估 x87/AVX/FMA 并给出建议顺序，不改行为、case 110 不变，见 ADR 0056）。**0.57.0 VEX FMA3（128 位 XMM 形态）**（`C4` 3 字节 VEX：map=0F38、pp=66、L=0；VFMADD/VFMSUB/VFNMSUB/VFNMADD × 132/213/231 × SS/SD/PS/PD 共 48 形态；纯整数单舍入内核（U256 + 顶 54 位窗口 + RNE，不走宿主 `mul_add`），对 glibc `fma`/`fmaf` 30 万随机 + 边界 0 不符；NaN 传播 `dst→vvvv→rm` 首个 quiet；标量保留高 96/64 位；`PANOPT-FVECT3` 4624 行 digest `0xba43a1586b0d6993`，`float_vectors_fma` 4624/4624 匹配；`opcode_coverage` 181→**193**、case 110→**112**（`vex_fma3_scalar`/`vex_fma3_packed`）+ d38 三条；**Unicorn 2.1.4 不支持 VEX FMA3**（`UC_ERR_INSN_INVALID`），桥显式跳过 2 个 case，真后端差分仍 110/110、严格档 3990 处全 KnownNoise；全量 660→**677**；golden 零漂移，见 ADR 0057）。**0.58.0 VEX FMA3 addsub（VFMADDSUB/VFMSUBADD）+ REG-015/REG-016 修复**（`C4` map=0F38/pp=66/L=0 的 `VFMADDSUB/VFMSUBADD` × 132/213/231 × PS/PD 共 12 形态，addsub 仅打包；VFMADDSUB 偶 lane 减 / 奇 lane 加、VFMSUBADD 偶加奇减；修复 REG-015：NaN 按语义操作数 a→b→c（132 dst→rm→vvvv、213 vvvv→dst→rm、231 vvvv→rm→dst），修复 REG-016：`0×inf`/`inf−inf` → x86 负 indefinite `0xffc00000`/`0xfff8000000000000`（不再正 QNaN），FVECT3 重生成 digest `0x4d3cee92f25f67c3`；新增 `PANOPT-FVECT4` 5202 行 digest `0x6ecd99640ce1d493` + `float_vectors_fma_addsub` 5202/5202；`opcode_coverage` 193→**198**、case 112→**113**（`vex_fma3_addsub`）+ d39 三条；**Unicorn 2.1.4 不支持 VEX FMA3** → 桥跳过 3 个 case（stderr `skipped 3 unicorn-unsupported`），真后端差分仍 110/110 语义档相等、严格档 3990 处全 KnownNoise；全量 677→**687**；golden 零漂移；发布点 0.58.0，见 ADR 0058）。**0.59.0 x87 FPU 最小子集 + FVECT5 期望值表**（`D8–DF` 子集：`FLD/FSTP` m32/m64/m80、`FADD/FSUB/FSUBR/FMUL/FDIV/FDIVR` 的 ST(i) 与 m32/m64、`DC/DE` 写 ST(i) 并弹栈（`FADDP` 等）、`FLDCW/FNSTCW/FNSTSW`、`FINIT/FNINIT`、`FXCH`、`FLD/FSTP ST(i)`；`Cpu` 新增 `x87_st[8]/x87_top/x87_cw/x87_sw/x87_tag`；纯整数 80 位语义内核（`x87.rs`：PC=24/53/64、RC 四档、舍入后 tininess、除零仅 ZE、无效编码操作数优先、伪次正规 DE、NaN 按 quiet+mantissa 取大）；`PANOPT-FVECT5` 5331 行 digest `0x0a65c9365ef157c0`（Python `fractions` 独立复算 + 真机 x87 探针 5331/5331 一致），`float_vectors_x87` 9 条；`opcode_coverage` 198→**206**（+8）、case 113→**114**（`x87_fpu_subset`）+ d40 三条；Unicorn 的 x87 控制字不生效且 PFBT v1 无 x87 状态 → 桥白名单跳过（skipped 4），真后端差分仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 687→**710**；golden 零漂移；发布点 0.59.0，见 ADR 0059）。**0.60.0 x87 比较/条件码 + 整数转换（FILD/FIST/FISTP/FISTTP）+ FVECT6 期望值表**（`FCOM/FCOMP`（D8/DC /2,/3 与 ST(i)）、`FUCOM/FUCOMP`（DD E0+i/E8+i）、`FCOMPP`/`FUCOMPP`、`FTST`（D9 E4）、`FXAM`（D9 E5，空栈合法 0101）、`FCOMI/FUCOMI/FCOMIP/FUCOMIP`（写 EFLAGS CF/PF/ZF、不改 x87 C 位、I 版弹栈）、`FCMOVB/E/BE/U` 与 `FCMOVNB/NE/NBE/NU`（空 ST(i) 无论条件真伪 Fault + IE|SF）；`FILD` m16/m32/m64、`FIST/FISTP/FISTTP` m16/m32/m64（RC 舍入、越界在舍入后判定、`FISTTP` 恒向零）；`PANOPT-FVECT6` 6483 行 digest `0x2a3faabae70f9d9d`（Python `fractions` 独立复算 + 真机 x87 探针 6483/6483 一致），`float_vectors_x87_cmp` 9 条；`opcode_coverage` 206→**210**（+4）、case 114→**115**（`x87_fpu_cmp`）+ d41 三条；Unicorn 的 x87 不能作真后端 → 桥白名单跳过（skipped 5），真后端差分仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 710→**728**；golden 零漂移；发布点 0.60.0，见 ADR 0060）。**0.61.0 AVX VEX.128 子集 + FVECT7 期望值表**（`C5` 2 字节 + `C4` 3 字节 VEX 前缀补齐（R/X/B/vvvv 反转位、W、L、pp、map 1/2/3；L=1 显式 Fault）；`Cpu` 新增 `ymm_hi: [u128;16]` 与 `vex_vvvv`；`BackendState`/PFBT 可选 `ymm=`/`vvvv=`；约 57 个 VEX.128 形态（`VMOVAPS/UPS/DQA/DQU/D/DQ/SS/SD/Q`、`VADD/VSUB/VMUL/VDIV/VSQRT` × PS/PD/SS/SD、`VAND/VANDN/VOR/VXOR`、`VMIN/VMAX`、`VCMP`、`VUCOMI/VCOMI`、`VCVT*`、`VPSHUF*`/`VSHUFPS/PD`、`VPEXTRW/VPINSRW/VMOVMSK*`、`VZEROUPPER` 与 66 前缀整数 XMM 指令，复用 legacy `_with_lhs` 骨架、第一源=vvvv）；`PANOPT-FVECT7` 510 行 digest `0x16352a86567c884c`（Python 独立复算 + 传统 SSE 真机探针 510/510；沙箱 CPU 有 `avx` 无 `osxsave` 致 AVX 指令 SIGILL → 探针改用同语义旧式 SSE 形态），`float_vectors_avx` 2 条；`opcode_coverage` 仍 210（旧负例更新）；差分 case 115→**118**（`avx_vex128_fp/int/convert`）+ d42 四条；Unicorn 2.1.4 VEX.128 译码大量缺陷 → 桥白名单 8 个（`skipped 8 unicorn-unsupported`），真后端差分仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 728→**734**；golden 零漂移；发布点 0.61.0，见 ADR 0061）。**0.62.0 AVX VEX.256（YMM 高半读写）**（`ymm_hi` 从占位改为真实 YMM 高 128 位（YMM = `(xmm, ymm_hi)` 两个 u128，不引入 u256）；`exec_vex` 去掉 L=1 一刀切拒绝（FMA3 的 L=1 仍 Fault），`exec_vex_0f` 转 `exec_vex_0f_256`：`VZEROALL`、`VMOVDQU/DQA/APS/UPS`、`VADD/VSUB/VMUL/VDIV/VSQRT` × PS/PD、`VAND/VANDN/VOR/VXOR`、`VMIN/VMAX`、`VCMP`、`VCVT*` 5A/5B/E6、`VPSHUF*`、`VSHUFPS/PD`、`VPSHUFB` 与 0.61.0 的约 66 个 66 前缀整数 opcode 的 256 位形态（`vex_int_eval_128` 纯值函数 + 每半调用一次）；`read_ymm/write_ymm` 32 字节小端（含 RipRel）；修复 `parse_vex` rex 计算回归与 `exec_vex_imm_shift_256` 未恢复 `xmm[0]` 两处自发现缺陷；真机 `gcc -mavx2` intrinsics 复核 `avx_vex256_fp` 六个结果块逐字节一致；差分 case 118→**119**（`avx_vex256_fp`）+ d43 三条（篡改 `ymm_hi[2]`/`xmm[0]`、六块 u128 锚点 + vzeroall 清空）；新增 `tests/vex256.rs` 11 条；**Unicorn 2.1.4 的 `reg_read(YMMn)` 返回垃圾** → 桥白名单 8→**9**（`skipped 9 unicorn-unsupported`），真后端差分仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 734→**748**；golden 零漂移；发布点 0.62.0，见 ADR 0062）；0.63.0 FMA3 YMM（VEX.256 打包）+ FVECT8 期望值表**（`exec_vex` 去掉 FMA3 的 `L=1` 一刀切拒绝；`exec_vex_fma3_parsed` 打包形态读 `(xmm, ymm_hi)`、rm 走 32 字节 `read_ymm`（含内存、不要求对齐），低/高两半各调纯函数 `fma_packed_128`（0.57/0.58 的 128 位行为逐字不变）；6 变体（fmadd/fmsub/fnmadd/fnmsub/fmaddsub/fmsubadd）× 132/213/231 × PS/PD 共 **36 个打包形态**，标量形态 + `L=1` 按 SDM #UD → 显式 Fault + `unsupported_opcodes`；`PANOPT-FVECT8` **2016 行**（digest `0x2fb2bfd835decafd`，复用 FVECT3 参考实现，`--host-probe` checked 497 bad 0），独立 .s 精确编码汇编真机复核 **2016/2016** 全等（intrinsics 直调会因编译器改选等价编码产生 8 处假失配，不能当准）；新增 `tests/float_vectors_fma256.rs` 6 条；差分 case 119→**120**（`fma3_ymm_packed`）+ d44 两条；**Unicorn 2.1.4 不支持 VEX FMA3** → 桥白名单 9→**10**（`skipped 10 unicorn-unsupported`），真后端差分仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 748→**756**；golden 零漂移；发布点 0.63.0，见 ADR 0063）；**0.64.0 AVX VEX 0F38/0F3A 浮点洗牌/广播/混合/测试 + FVECT9 期望值表**（14 个形态族、448 行表 digest `0x6ece76cdb27d6218` 真机逐行 448/448、差分 case 120→121、桥白名单 10→11，见 ADR 0064）；**0.65.0 AVX2 256 位整数洗牌/广播/混合 + FVECT10 期望值表**（10 个形态族：VPERMD/VPERMQ/VPERM2I128/VPBLENDD/VPBROADCASTB/W/D/Q/VBROADCASTI128，552 行表 digest `0x0c2dd092820303f5` 真机逐行 552/552，差分 case 121→122、桥白名单 11→12，见 ADR 0065）；**0.66.0 AVX2 256 位变量移位 + FVECT11 期望值表**（5 个 opcode × L=0/1：VPSLLVD/Q、VPSRLVD/Q、VPSRAVD，480 行表 digest `0x27d966d6404e6624` 真机逐行 480/480，差分 case 122→123、桥白名单 12→13，见 ADR 0066）；**0.67.0 AVX2 256 位 gather + FVECT12 期望值表**（8 个 VSIB 变体 × L=0/1，384 行表 digest `0xe03c6c5ca49e7113` 真机逐行 384/384，差分 case 123→124、桥白名单 13→14，见 ADR 0067）；**0.68.0 AVX2 256 位掩码加载/存储 + FVECT13 期望值表**（12 个合法形态，288 行表 digest `0x355b5c1a47e80e8d` 真机逐行 288/288，差分 case 124→125、桥白名单 14→15，见 ADR 0068）；**0.69.0 AVX2 窄到宽符号/零扩展搬移 + FVECT14 期望值表**（12 opcode × L=0/1 共 24 形态，576 行表 digest `0xfa9e45823f84c05f` 真机逐行 576/576，差分 case 125→126、桥白名单 15→16，见 ADR 0069）；**0.70.0 AVX2 整数乘加/水平减法/符号/绝对值/舍入乘法 + FVECT15 期望值表**（13 opcode × L=0/1 共 26 形态，624 行表 digest `0x2c27a1e0c4ce2fb7` 真机逐行 624/624，差分 case 126→127、桥白名单 16→17，见 ADR 0070）；**0.71.0 AVX2/SSE4.1 有符号/无符号整数极值族 + FVECT16 期望值表**（8 opcode × L=0/1 共 16 形态，384 行表 digest `0x849c6fe2464c982b` 真机逐行 384/384，差分 case 127→128、桥白名单 17→18，见 ADR 0071）；**0.72.0 EVEX 前缀解析 + AVX-512 128/256 位打包浮点算术最小子集 + FVECT17 期望值表**（6 opcode × PS/PD × L=0/1 共 24 形态，576 行表 digest `0xd508369ba61d9d37` 真机逐行 576/576，差分 case 128→129、桥白名单 18→19，见 ADR 0072）；**0.73.0 EVEX 标量 SS/SD + 内存源广播 {1toN} + FVECT18 期望值表**（12 标量 + 24 广播共 36 形态，864 行表 digest `0x680a686de5675a26` 真机逐行 864/864，差分 case 129→130、桥白名单 19→20，见 ADR 0073）；**0.74.0 EVEX 写掩码 {k1..k7} / 归零 {z} + KMOVW/KMOVD/KMOVQ + FVECT19 期望值表**（2016 行表 digest `0x8fb6da8749e8c062` 真机逐行 2016/2016，新增 `kregs` 状态与 PFBT 可选 `k=` 字段，差分 case 130→131、桥白名单 20→21，见 ADR 0074）；**0.75.0 AVX-512 opmask 逻辑/测试指令族 + FVECT20 期望值表**（672 行表 digest `0x23a3cb2af8073065` 真机逐行 672/672，差分 case 131→132、桥白名单 21→22，见 ADR 0075）；**0.76.0 AVX-512 opmask 加/交错/移位指令族 + FVECT21 期望值表**（576 行表 digest `0xb0c39dab2ae86f32` 真机逐行 576/576，差分 case 132→133、桥白名单 22→23，见 ADR 0076）；**0.77.0 AVX-512BW 字节 opmask 形态族 + FVECT22 期望值表**（600 行表 digest `0x2c10c9652c2e555d` 真机逐行 600/600，差分 case 133→134、桥白名单 23→24，见 ADR 0077）；**0.78.0 EVEX.512（512 位 ZMM）打包浮点算术 + FVECT23 期望值表**（600 行表 digest `0x11036fe2f81b656f` 真机逐行 600/600，差分 case 134→135、桥白名单 24→25，见 ADR 0078）；**0.79.0 EVEX.256/512 标量 SS/SD（L'L=01/10）+ FVECT24 期望值表**（24 形态，600 行表 digest 0xc9a299d322ed81b3 真机逐行 600/600，差分 case 135→136、桥白名单 25→26，见 ADR 0079 / AC-87）；**0.80.0 EVEX 扩展寄存器 xmm/ymm/zmm16..31 + FVECT25 期望值表**（600 行表 digest 0x5bfaf32923dac7f4 真机逐行 600/600，差分 case 136→137、桥白名单 26→27，见 ADR 0080 / AC-88）。

它不是骨架：`Engine::scan()` 会走完整链路 —— 有界解析 PE/ELF → 快路径分流 → 纯用户态加载（节映射 / IAT 重定位 / 初始栈 / ABI 桩）→ x86-64 子集解释执行 → Windows API / Linux syscall 分发 → 统一事件流 → 组合规则 → 打分与证据链 → JSON 报告 / CAPE 轨迹 / 内存 dump。

**宿主 OS 完全不参与加载与执行**，这是「双向跨平台」成立的原因，也是它与 Wine / WSL1 / QEMU user mode 的区别。

## 快速开始

```bash
cd panopt-sdk

cargo test --workspace --all-targets                 # 908 个测试（debug，含 REG 锚点、fuzz 11 条、0.11.0 真桩升级 6 条、0.12.0 缺口报表 9 条、0.13.0 识别面 2 条、0.14.0 差分 7 条、0.15.0 PFBT/语义档 10 条、0.16.0 差异归档 8 条、0.17.0 合成语料/清单 8 条、0.18.0 账本 15 条、0.19.0 见证 7 条、0.20.0 发布清单 10 条、0.21.0 审计链 8 条、0.22.0 导出入口点 8 条、0.23.0 规则 DaC 30 条、0.24.0 全入口点 18 条、0.25.0 环境欺骗 15 条与 0.26.0 入口点调用约定 10 条、0.27.0 x86 指令覆盖 27 条、0.28.0 真后端差分反证 3 条、0.29.0 ALU 标志修复与差分 10 条、0.30.0 LAHF/SAHF 与 PUSHF 差分 8 条、0.31.0 ENTER 栈帧 6 条、0.32.0 SSE2 子集与 XMM 差分 9 条、0.33.0 SSE2 整数逻辑/减法/比较 5 条、0.34.0 SSE2 64 位整数与移位 9 条、0.35.0 SSE2 饱和整数加减 7 条、0.36.0 SSE2 整数乘法与 min/max 4 条、0.37.0 SSE2 打包窄化 4 条、0.38.0 SSE2 PUNPCK 交错 4 条、0.39.0 SSE2 洗牌与 PMULUDQ 5 条、0.40.0 CLI 覆盖率收口 7 条、0.41.0 SSE2 16 位洗牌 3 条、0.48.0 SSE 标量浮点 6 条、0.49.0 SSE 打包浮点与 REG-013 7 条、0.50.0 SSE 浮点逻辑/极值 11 条、0.51.0 SSE 浮点比较 15 条、0.52.0 SSE 浮点转换 9 条、0.53.0 SSE 标量↔GPR 整数转换 19 条、0.57.0 VEX FMA3 与 FVECT3 17 条、0.58.0 VEX FMA3 addsub 与 REG-015/016 10 条、0.59.0 x87 子集与 FVECT5 15 条、0.60.0 x87 比较/条件码与 FILD/FIST/FISTTP 18 条、0.61.0 AVX VEX.128 与 FVECT7 6 条、0.62.0 AVX VEX.256 17 条、0.63.0 FMA3 YMM 与 FVECT8 8 条、0.64.0 VEX 0F38/0F3A 与 FVECT9 8 条、0.65.0 AVX2 整数洗牌/广播/混合与 FVECT10 4 条、0.66.0 AVX2 变量移位与 FVECT11 4 条、0.67.0 AVX2 gather 与 FVECT12 4 条、0.68.0 AVX2 掩码加载/存储与 FVECT13 4 条、0.69.0 AVX2 窄到宽扩展搬移与 FVECT14 4 条、0.70.0 AVX2 整数乘加/水平减法/符号/绝对值/舍入乘法与 FVECT15 4 条、0.71.0 AVX2/SSE4.1 有符号/无符号整数极值与 FVECT16 4 条、0.72.0 EVEX 前缀与 AVX-512 打包浮点算术及 FVECT17 4 条、0.73.0 EVEX 标量与广播及 FVECT18 4 条、0.74.0 EVEX 写掩码/归零/KMOV 与 FVECT19 4 条、0.75.0 opmask 逻辑/测试与 FVECT20 4 条、0.76.0 opmask 加/交错/移位与 FVECT21 4 条、0.77.0 AVX-512BW 字节 opmask 形态与 FVECT22 4 条、0.78.0 EVEX.512 ZMM 打包浮点算术与 FVECT23 8 条、0.79.0 EVEX.256/512 标量 SS/SD 与 FVECT24 8 条、0.80.0 EVEX 扩展寄存器与 FVECT25 8 条、0.81.0 EVEX VSQRT* {er}/{sae} 与 FVECT26 4 条、0.82.0 EVEX map=0F38 VSCALEF* {er}/{sae} 与 FVECT27 4 条）
cargo test --workspace --all-targets --release       # 892 个测试（release，panic=abort + LTO）
panopt release --generate --third-party THIRD_PARTY.md --out /tmp/rel.json  # 生成 PANOPT-REL1 基线
panopt release --verify --manifest release/PANOPT-REL1.json              # 回放固化基线，失败退出 3
panopt release --cross-check --manifests f1.json,f2.json,f3.json        # 三平台交叉核对，不一致退出 3
panopt audit --export samples/injection_windows.exe --out /tmp/audit.json  # 导出 PANOPT-AUDIT1 审计链
panopt audit --verify --audit /tmp/audit.json        # 包内自洽校验；篡改任一绑定字段退出 3
panopt audit --replay --audit /tmp/audit.json samples/injection_windows.exe  # 原始样本重扫复核
panopt fuzz --seed 42 --iters 5000 --target all      # 确定性 fuzz 冒烟（5 入口 0 panic）
cd python && python3 -m unittest discover -s tests   # 19 条 Python 契约镜像测试
cd python && for f in examples/*.py; do python3 "$f"; done  # 10 个可运行示例
cargo test --test isolation                          # AC-11 隔离端到端（18 个，含 REG-007/008）
cargo test -p panopt-sdk --lib isolation::           # 隔离策略 / BPF / 探针单测（35 个，含 REG-006/009）
cargo test --test isolation readonly_root            # Gate S6.4：只读根专项（3 个）
cargo test --test isolation harden                   # Gate S6.5：写家族 fd 收口端到端（3 个）
cargo test --workspace --all-targets reg_ -- --nocapture  # REG-001~014 编号锚点（17 个）
cargo llvm-cov --workspace --all-targets --fail-under-lines 80           # G6（需 llvm-tools-preview）
cargo llvm-cov -p panopt-core --all-targets --fail-under-lines 90        # G6b
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check

cargo run -q -p panopt-sdk --bin panopt -- fixtures --out-dir ./samples
cargo run -q -p panopt-sdk --bin panopt -- scan samples/injection_windows.exe
cargo run -q -p panopt-sdk --bin panopt -- report samples/packed_windows.exe
cargo run -q -p panopt-sdk --bin panopt -- coverage samples/injection_windows.exe --top 5
cargo run -q -p panopt-sdk --bin panopt -- cpu-diff                              # 46 个 case 零差异
cargo run -q -p panopt-sdk --bin panopt -- cpu-diff --inject                    # 故意注入偏差，顶层 equal=false
cargo run -q -p panopt-sdk --bin panopt -- cpu-diff --emit-cases                # 导出 case 定义 JSON（给外部后端）
PANOPT_BIN=$PWD/target/debug/panopt python3 differential/unicorn_bridge.py --out /tmp/unicorn.pfbt  # Unicorn 真后端 → PFBT v1
cargo run -q -p panopt-sdk --bin panopt -- cpu-diff --foreign /tmp/unicorn.pfbt  # 语义档：24/24 相等
cargo run -q -p panopt-sdk --bin panopt -- cpu-diff --foreign /tmp/unicorn.pfbt --classify  # 严格档差异归档：accepted:true
cargo run -q -p panopt-sdk --bin panopt -- cpu-diff --foreign /tmp/unicorn.pfbt --strict  # 严格档：显示真 CPU 差异
cargo run -q -p panopt-sdk --bin panopt -- trace samples/injection_linux.elf --format cape --out trace.json
cargo run -q -p panopt-sdk --bin panopt -- replay trace.json
cargo run -q -p panopt-sdk --bin panopt -- isolate samples/injection_windows.exe
cargo run -q -p panopt-sdk --bin panopt -- isolate samples/injection_windows.exe --strict-isolation
cargo run -q -p panopt-sdk --bin panopt -- isolate samples/injection_windows.exe --strict-isolation --readonly-root
cargo run -q -p panopt-sdk --bin panopt -- isolate samples/injection_windows.exe --strict-isolation --harden-writes
cargo run -q -p panopt-sdk --bin panopt -- isolation-probe
cargo run -q --release -p panopt-sdk --bin panopt -- bench samples/injection_windows.exe --iters 500
cargo build --release -p panopt-capi                 # 产出 C ABI 动态库 libpanopt_capi.so
```

`scan` 退出码：`0` clean / `1` suspicious / `2` malicious / `3` incomplete；用法或 IO 错误 `64`。

## CLI 子命令

| 命令 | 作用 |
|---|---|
| `scan <file> [--budget quick\|research]` | 单次扫描，输出单行 JSON 报告 |
| `trace <file> [--format cape\|jsonl] [--out <file>]` | 导出 CAPE JSON / JSONL 轨迹（含 `tags`、`status=attempted`） |
| `dump <file> [--out-dir <dir>]` | 把写后执行触发的内存 dump 落盘（疑似脱壳产物） |
| `report <file>` | 人类可读报告：判定、ATT&CK/MBC、证据链、覆盖率、预算、说明 |
| `coverage <file> [--top N] [--budget quick\|research]` | **0.12.0**：输出 ABI 覆盖率缺口 Top-N JSON，Unknown / Observed 分开统计 |
| `cpu-diff [--inject] [--verbose] [--max-steps N]` | **0.14.0**：CPU 后端差分骨架，72 个 case 逐指令状态对照（0.16.0 扩到 24、0.28.0 扩到 41、0.29.0 扩到 46、0.30.0 扩到 50、0.31.0 扩到 54、0.32.0 扩到 58 并把 XMM 逐位纳入比较、0.33.0 扩到 62 覆盖整数逻辑/减法/比较、0.34.0 扩到 67 覆盖 64 位整数与移位、0.35.0 扩到 72 覆盖饱和加减、0.36.0 扩到 75 覆盖乘法与 min/max、0.37.0 扩到 77 覆盖打包窄化、0.38.0 扩到 81 覆盖 PUNPCK 交错、0.39.0 扩到 85 覆盖洗牌与 PMULUDQ、0.41.0 扩到 87 覆盖 16 位洗牌、0.42.0 扩到 89 覆盖字节/字、0.43.0 扩到 91 覆盖跨 lane 归约/平均、0.44.0 扩到 94 覆盖 XMM↔GPR/字节移位/SHUFPD、0.48.0 扩到 96 覆盖标量浮点、0.49.0 扩到 98 覆盖打包浮点、0.50.0 扩到 100 覆盖浮点逻辑与极值、0.51.0 扩到 102 覆盖浮点比较、0.52.0 扩到 104 覆盖打包/格式转换、0.53.0 扩到 106 覆盖标量↔GPR 整数转换、0.54.0 扩到 108 覆盖浮点加载/存储、0.55.0 扩到 110 覆盖搬移/解包/重复、0.57.0 扩到 112 覆盖 VEX FMA3、0.58.0 扩到 113 覆盖 VFMADDSUB/VFMSUBADD、0.59.0 扩到 114 覆盖 x87 子集、0.60.0 扩到 115 覆盖 x87 比较/条件码与 FILD/FIST、0.61.0 扩到 118 覆盖 AVX VEX.128、0.62.0 扩到 119 覆盖 AVX VEX.256、0.63.0 扩到 **120** 覆盖 FMA3 YMM 打包形态、0.64.0 扩到 **121** 覆盖 VEX 0F38/0F3A 浮点扩展、0.65.0 扩到 **122** 覆盖 AVX2 256 位整数洗牌/广播/混合、0.66.0 扩到 **123** 覆盖 AVX2 256 位变量移位、0.67.0 扩到 **124** 覆盖 AVX2 256 位 gather、0.68.0 扩到 **125** 覆盖 AVX2 256 位掩码加载/存储、0.69.0 扩到 **126** 覆盖 AVX2 窄到宽符号/零扩展搬移、0.70.0 扩到 **127** 覆盖 AVX2 整数乘加/水平减法/符号/绝对值/舍入乘法、0.71.0 扩到 **128** 覆盖 AVX2/SSE4.1 有符号/无符号整数极值、0.72.0 扩到 **129** 覆盖 EVEX AVX-512 128/256 位打包浮点算术、0.73.0 扩到 **130** 覆盖 EVEX 标量 SS/SD 与内存源广播、0.74.0 扩到 **131** 覆盖 EVEX 写掩码/归零与 KMOV、0.75.0 扩到 **132** 覆盖 AVX-512 opmask 逻辑/测试族、0.76.0 扩到 **133** 覆盖 AVX-512 opmask 加/交错/移位族、0.77.0 扩到 **134** 覆盖 AVX-512BW 字节 opmask 形态族、0.78.0 扩到 **135** 覆盖 EVEX.512（512 位 ZMM）打包浮点算术、0.79.0 扩到 **136** 覆盖 EVEX.256/512 标量 SS/SD、0.80.0 扩到 **137** 覆盖 EVEX 扩展寄存器 xmm/ymm/zmm16..31、0.81.0 扩到 **138** 覆盖 EVEX VSQRT* {er}/{sae} 静态舍入、0.82.0 扩到 **139** 覆盖 EVEX map=0F38 VSCALEF* {er}/{sae} 静态舍入）；`--inject` 故意制造偏差验证门禁不是恒真 |
| `cpu-diff --emit-cases` | **0.15.0**：导出 87 个 case 定义 JSON（紧凑单行、字段稳定），供独立进程外部后端读取 | 
| `cpu-diff --foreign <file> [--strict]` | **0.15.0**：导入 PFBT v1 外部真后端轨迹并对照；默认语义档，`--strict` 走逐字段严格档 |
| `cpu-diff --foreign <file> --classify [--verbose]` | **0.16.0**：严格档差异归档为人工结论 JSON；有 NeedsReview 退出码 1，`--verbose` 输出逐条 reason |
| `backend-verify --trace <PFBT> --case <name> [--strict]` | **0.19.0**：PFBT 外部轨迹见证主执行路径，逐指令检查客户机可见状态；分叉退出码 3，`complete:false` |
| `audit --export <file> [--budget quick\|research] [--out <file>]` | **0.21.0**：导出 `PANOPT-AUDIT1` 审计链；新 Engine 扫描，缓存报告直接拒绝 |
| `audit --verify --audit <file>` | **0.21.0**：包内自洽校验（哈希链 + 判定全字段 + 公共指纹）；无密钥，不抵抗敌手伪造，失败退出码 3 |
| `audit --replay --audit <file> <file>` | **0.21.0**：用原始样本按链中预算重扫；输入哈希 / 报告全字段 / 指纹不一致退出码 3 |
| `release --generate [--third-party <file>] [--out <file>]` | **0.20.0**：生成 `PANOPT-REL1` 发布清单（golden 回放 + 版本/ABI/许可/目标矩阵绑定）；不读样本字节 |
| `release --verify --manifest <file> [--third-party <file>]` | **0.20.0**：复核发布清单，三平台 golden 回放一致则 `ok:true`；失败退出码 3 |
| `release --cross-check --manifests <f1,f2,f3> [--out <file>]` | **0.20.0**：三平台清单交叉核对，golden 摘要/版本/ABI/目标矩阵不一致退出码 3 |
| `corpus --generate N [--seed S] [--manifest <file>] [--out-dir <dir>]` | **0.17.0**：确定性重建 N 条合成语料与哈希清单；不落盘字节时清单打到 stdout，CI 只存清单 |
| `corpus --verify --manifest <file> [--dir <dir>]` | **0.17.0**：按清单逐条校验哈希/长度，区分 mismatched/missing/extra，全匹配退出 0、否则 3 |
| `corpus --stats --count N [--seed S]` | **0.17.0**：按来源/形态/OS 分层统计 JSON；`seed_kind` 不是 ground truth，不据此算检出率 |
| `ledger --manifest <PANOC1.json> [--out <file>]` | **0.18.0**：从合成清单构建准入账本并输出统计 JSON；真实样本必须隔离证据 + 审批，合成语料 `metrics_available:false` |
| `replay <cape.json\|trace.jsonl> [--coverage N]` | 从轨迹重新跑规则与打分，验证「轨迹 → 判定」可复现 |
| `isolate <file> [--timeout-ms N]` | **把扫描放进独立 worker 子进程**，超时 kill + 退出码归一（默认**不**做 OS 级隔离） |
| `isolate <file> --strict-isolation` | **S6.2 / S6.3**：预检 → 验证探针（默认七项实测，只读根时追加第八项）→ 才 spawn 扫描；断网 + 写拦截 + `setuid` 降权 + fd 收口 + rlimit + 禁提权，验证不过输出 `incomplete`/exit 3 |
| `isolate <file> --strict-isolation --readonly-root` | **S6.4 · 0.5.0 显式开关**：在 strict 之上叠加独立 mount namespace + bind-remount 只读根；三条独立证据（mountinfo `ro` / `EROFS` / mnt ns inode）齐备才放行，报告走 `/dev/shm`；单独使用报用法错误 64 |
| `isolate <file> --strict-isolation --harden-writes` | **S6.5 · 0.6.0 显式开关**：在 strict 之上把 `write` / `writev` / `pwrite64` / `sendfile` 等写家族按 fd 判定，`fd≥3` 返回 `EPERM`，`fd 0/1/2` 放行保证报告输出；单独使用报用法错误 64，可与 `--readonly-root` 叠加 |
| `isolation-probe` | 打印当前进程隔离自检 JSON（真的调用 `socket()`、`open(O_CREAT)`、`pipe()` + 向 fd≥3 写、`access(W_OK)`，读 `getuid()` / `mountinfo` / `/proc/self/fd`） |
| `drill-crash --mode abort\|panic` | 崩溃注入演练入口，验证 worker 崩溃不带崩调用方 |
| `fixtures [--list] [--out-dir <dir>]` | 导出 12 个无害合成 PoC（PE/ELF × 6 类） |
| `bench <file> [--iters N]` | 绕过缓存压测真实热路径，输出 µs/样本与 samples/s |
| `version` / `help` | 版本与用法 |

`panopt <file> [quick|research]` 保留为 `scan` 的兼容写法。

## 模块与单测对照

| Crate | 模块（文件） | 职责 | 单测 |
|---|---|---|---|
| `panopt-core` | `error` `budget` `event` `verdict` `util`（`lib.rs`） | 错误、三重预算、事件流、判定、熵/hash（含 REG-003 锚点与 G6 覆盖率补齐） | 16 |
| | `reader` | 有界读取器：失败读不推进游标、`checked_add` 防溢出 | 6 |
| | `memprot` | PE/ELF/PAGE_*/客户机页表共用的权限位 | 3 |
| `panopt-cpu` | `memory` | 4 KiB 稀疏页、权限检查、写后执行、SMC、快照、`write_init`、页表硬上限（含 REG-001/004 锚点） | 12 |
| | `x86` | x86-64 子集解释器、ABI 桩、虚拟时钟、未实现 opcode 报 Fault；0.16.0 修复 REG-010（`AH/CH/DH/BH` 高字节寄存器）、0.38.0 补 REG-011（`exec_xmm_lane_op` lane 掩码） | 15 |
| | `backend` | `CpuBackend` trait，预留接 icicle-emu / Unicorn / WHP | 1 |
| | `differential` | **0.14.0 CPU 后端差分骨架**：24 个静态 case、逐指令 `BackendState`、页摘要、稳定 JSON、`FaultInjector` 自检；0.15.0 新增 `ComparisonProfile` 语义档与 case 导出；0.16.0 扩到 24 case、拆分 `pages`/`page_research_flags`；0.28.0 接入 0.27.0 新 opcode 共 17 case 扩到 41、归一化前缀指令 step 粒度；新增 d7/d8 反证；0.29.0 接入 5 个 ALU 标志 case 扩到 46、新增 d9/d10；0.30.0 接入 4 个 LAHF/SAHF/PUSHF case 扩到 50、语义档按 case 归一化 PUSHF 栈镜像、新增 d11/d12/d13；0.31.0 接入 4 个 ENTER case 扩到 54、新增 d14/d15；0.32.0 接入 4 个 SSE2 case 扩到 58、`BackendState` 增 `xmm:[u128;16]` 并纳入两档逐位比较、新增 `DiffKind::Xmm`、新增 d16/d17；0.33.0 接入 4 个整数逻辑/减法/比较 case 扩到 62、新增 lane 隔离公共骨架与 d18；0.34.0 接入 5 个 64 位整数/移位 case 扩到 67、新增 d19；0.35.0 接入 5 个饱和加减 case 扩到 72、新增 d20/d21；0.36.0 接入 3 个乘法/min-max case 扩到 75、新增 d22，并修复 `exec_xmm_lane_op` 写回未 mask 到 lane 宽度的缺陷；0.37.0 接入 2 个 PACK 窄化 case 扩到 77、新增 d23；0.38.0 接入 4 个 PUNPCK 交错 case 扩到 81、新增 d24；0.39.0 接入 4 个洗牌/PMULUDQ case 扩到 85、新增 d25；0.41.0 接入 2 个 16 位洗牌 case 扩到 87、新增 d26；0.42.0 接入 2 个字节/字 case 扩到 89、新增 d27；0.43.0 接入 2 个归约/平均 case 扩到 91、新增 d28；0.44.0 接入 3 个 XMM↔GPR/字节移位 case 扩到 94、新增 d29（见 ADR 0012 / 0013 / 0014 / 0026 / 0027 / 0028 / 0029 / 0030 / 0031 / 0032 / 0033 / 0034 / 0035 / 0036 / 0037 / 0040 / 0041 / 0042 / 0043 / 0044 / 0045） | 31 |
| | `foreign` | **0.15.0 PFBT v1 外部后端轨迹协议**：白名单行解析、`INIT`/`STATE` 前后状态重建、严格/语义档对照、fail-closed；0.28.0 新增 f7（新 opcode PFBT 往返 + 宿主噪声容忍，见 ADR 0013 / 0026） | 7 |
| | `conclusions` | **0.16.0 严格档差异人工结论归档**：`Disposition`（KnownNoise/NeedsReview）、按 case 分类、`ConclusionReport::accepted()`、稳定 JSON；与语义档忽略清单对齐（见 ADR 0014） | 5 |
| | `replay` | **0.19.0 PFBT 轨迹见证后端**：包装内置解释器，逐指令对照外部状态；语义档忽略已论证噪声、严格档逐字段，分叉即 `Step::Fault` fail-closed（见 ADR 0017） | 5 |
| `panopt-analysis` | `format` | 真实 PE32/64、ELF32/64（含大端）、节表/导入/导出/TLS/目录，畸形不 panic | 8 |
| | `parse` `mem` `unpack` `rules` `score` `behavior`（`lib.rs`） | triage 漏斗、内存 tag、OEP、**6 条组合规则**（`norm:` 归一化）、分组封顶打分、能力映射 | 26 |
| `panopt-os` | `abi` | **0.8.0 覆盖分层 + 0.11.0 真桩升级 + 0.13.0 识别面扩展**：150 个 Windows API + 105 个 Linux syscall 元数据与能力标签；`EmulationTier` 三档（真桩仍 **46 / 35**，新增项全部 `Observed`）；4 个新增能力标签与 `norm:` 锚点（见 ADR 0011） | 11 |
| | `trace` | 统一 `seq`/`tid`、CAPE JSON、API 覆盖率 | 5 |
| | `environment` | 驻留内存的伪 VFS / 注册表 / 网络 / 进程表 / **确定性句柄表**与环境欺骗；0.11.0 新增删除能力 | 7 |
| | `loader` | PE/ELF 加载、IAT 重定位、初始栈、ABI 桩、单节大小上限 | 7 |
| | `fixtures` | 12 个含真实可解释执行代码的无害 PoC | 6 |
| | `emulation` | 执行闭环：分发、轨迹、写后执行 dump、完整性判定；0.8.0 起 `observed_only` 诚实标签与 G8 样本全真桩复验，0.11.0 升级 34 个高价值真桩并验证状态副作用，0.12.0 为 Unknown 事件携带精确编号，0.13.0 验证识别面新增项仍为 `observed_only`，0.19.0 新增 `run_loaded_with_backend` 泛型入口 | 19 |
| `panopt-sdk` | `report` `engine` `capi`（`lib.rs`） | 门面、快路径、缓存、批量并行、C ABI 实现层；0.12.0 新增 `Engine::coverage_report()` | 15 |
| | `coverage` | **0.12.0 ABI 缺口聚合**：`GapKind` / `CoverageGap` / `CoverageReport`、批量合并、Top-N 排序、稳定 JSON（见 ADR 0010） | 3 |
| | `sandbox` | **外层 worker 进程隔离**：超时熔断、退出码归一、临时文件收输出（只读根模式走 `/dev/shm`）、`run_isolated_with_policy` / `IsolationGate` | 5 |
| | `isolation` | **0.6.0 OS 级隔离**：策略 / 三态闸门 / 参数化 const seccomp-BPF 四套静态数组（断网 + 写拦截 + **写家族 fd≥3 收口**）/ netns / **可选 mount ns + bind-remount 只读根** / rlimit / 禁提权 / `setuid` 降权 / `close_range` / 默认验证 + 只读根第八项 + 写家族第九项 / `KNOWN_GAPS` 与 `active_gaps`（含 REG-006/009 锚点） | 35 |
| | `fuzz` | **0.10.0 确定性 fuzz 内核**：xorshift64* 种子 PRNG、五种变异算子、长度硬上限 64KiB、五入口（parse/reader/mem/cpu/engine）、`catch_unwind` panic 统计（见 ADR 0008） | 6 |
| | `corpus` | **0.17.0 合成语料集与哈希清单**：纯 std SHA-256（NIST 向量钉死）、1000 条确定性重建、`PANOC1` 稳定清单、篡改/缺失/多余检测、`synthetic_only` fail-closed（见 ADR 0015）；**不是真实恶意样本** | 6 |
| | `ledger` | **0.18.0 样本准入与判定账本**：`PANOL1` / `PANOR1`、真实样本三重隔离证据 + 审批、哈希绑定判定、威胁判定必须有证据序号、合成语料永不评分、仅人工复核样本计入 TP/FP/FN/TN（见 ADR 0016） | 8 |
| | `audit` | **0.21.0 单次判定审计链**：`PANOPT-AUDIT1` canonical JSON、SHA-256 链绑定输入/预算/每条证据/CAPE/判定全字段/报告全字段/公共指纹、`verify()` 包内自洽、`replay()` 原始样本重扫、缓存报告 fail-closed（见 ADR 0019） | 6 |
| | `ruleset` | **0.23.0 规则 Detection as Code**：`PANOPT-RULES1` 文本 schema（`to_text(parse(t))` 逐字节往返、跳过 `#` 注释以便指纹输出回灌）、内容与顺序绑定的纯 std SHA-256 指纹、12 项 lint（`R-UNKNOWN-NAME` 与 `names_of(e)` 同源）、12 样本历史回放防静默失效、ATT&CK/MBC 声明式覆盖度报表（见 ADR 0021） | 19 |
| `release` | **0.20.0 三平台发布清单与 golden 回放**：`report_fingerprint` 公共 API（G8 与发布共用）、`PANOPT-REL1` 稳定清单、严格 JSON 解析 + canonical round-trip、版本/ABI/许可/目标矩阵/符号契约绑定、CRLF 行尾规范化、篡改检测（见 ADR 0018） | 9 |
| | `src/bin/panopt.rs` | 多子命令 CLI、轨迹回放解析、`isolate` / `--strict-isolation` / `--readonly-root` / `--harden-writes` / `isolation-probe` / `drill-crash` / `fuzz` / `coverage` / `cpu-diff`（含 `--emit-cases` / `--foreign` / `--strict` / `--classify`）/ `backend-verify` / `corpus`（generate/verify/stats）/ `ledger`（准入账本报告）/ `audit`（export/verify/replay）/ `release`（generate/verify/cross-check）/ `rules`（lint/fingerprint/coverage/replay） | 28 |
| | `tests/fuzz.rs` | **G9 确定性 fuzz 端到端**：5 种子 × 5 入口 0 panic、种子可复现、入口可点名、长度有界 | 5 |
| | `tests/coverage.rs` | **0.12.0 缺口报表端到端**：Unknown/Observed 区分、批量合并、Top-N 确定性、真实后端零浅层缺口、unknown_format fail-closed | 4 |
| | `tests/integration.rs` | 跨 crate 端到端（12 样本全量、双向 guest OS、批量一致性、畸形输入回归，含 REG-002 锚点） | 11 |
| | `tests/ledger.rs` | **0.18.0 账本端到端**：合成语料永不评分、真实样本隔离/审批/哈希 fail-closed、不完整不计分、可复现混淆矩阵 | 6 |
| | `tests/audit.rs` | **0.21.0 审计链端到端**：CLI export/verify/replay 闭环、证据篡改与错样本回放必须退出 3 | 1 |
| | `tests/ruleset.rs` | **0.23.0 规则 DaC 门禁**：规则集指纹与 12 条回放指纹双基线固化、文本往返、lint 零发现、删规则必须判为漂移（两条 injection 样本 `malicious → clean`）、单事件规则三道防线结论一致、字段与顺序任一改动必改指纹 | 10 |
| `tests/full_entrypoints.rs` | **0.24.0 全入口点收口**：规范 VA 的 TLS 回调必须解析并归一化为 RVA、转发器绝不进入口点列表、纯序号导出必须被枚举；六条反证（含「只跑主入口必然漏报」）+ 0.22.0 修复不回退 | 12 |
| `tests/environment_spoof.rs` | **0.25.0 环境欺骗与 triage 绕过**：同一份字节两种 spoof 必须两种判定（真实 `TEST`/`JNZ` 条件跳转）、固有编造必须打标+计数+披露、override 与 builtin 分开计数、非编造事件不得打标、3 与 4 导入必须判定一致、`force_emulate` 必须绕过静态 triage、单纯环境探测不得定罪 | 11 |
| `tests/opcode_coverage.rs` | **0.27.0 x86 指令覆盖**：`LEAVE`/`LOOP*`/`PUSHF`/`POPF` 语义、串操作 + `REP`/`REPE`/`REPNE` 逐元素扣 fuel、`XCHG`/`MOVSXD`/`MOVSX`/`BSWAP`、`IMUL`/`MUL`/`DIV`/`IDIV`（除零 fail-closed）、`SETcc`/`CMOVcc` 复用 `condition(cc)`、`BT` 组/`BSF`/`BSR`、未实现 opcode 报表（已实现不得进）、`RCX=u64::MAX` 受预算收口；0.32.0 SSE2 加载/异或/加/物化；0.33.0 SSE2 `PAND`/`PANDN`/`POR`/`PSUBW`/`PSUBD`/`PCMPEQD` lane 语义与跨 lane 借位反证；0.34.0 `PADDQ`/`PSUBQ` 与 16/32/64 位移位（含立即数形式）lane 反证；0.35.0 SSE2 饱和加减 8 个 opcode 的上下界钳制与跨 lane 反证；0.36.0 SSE2 乘法 `PMULLW`/`PMULHW` 与 min/max `PMINUB`/`PMAXUB`/`PMINSW`/`PMAXSW` 的 lane 语义；0.37.0 PACK 窄化 `PACKSSWB`/`PACKUSWB`/`PACKSSDW` 的双源饱和与高低半物化；0.38.0 PUNPCK 交错 8 个 opcode 的 L/H 半边、8/16/32/64 位 lane 顺序与双源前后关系；0.39.0 洗牌 `PSHUFD`/`SHUFPS`/`PSHUFB` 与 `PMULUDQ` 的立即数位段、源/目的方向与查表语义；0.41.0 `PSHUFLW`/`PSHUFHW` 的 16 位 word 粒度与未洗半取源 rm 的原位语义、无前缀 0F 70（MMX PSHUFW）必 Fault；0.42.0 `PADDB`/`PSUBB` 逐字节回绕、`PCMPEQB/W` 相等 lane、`PCMPGTB/W/D` 有符号比较、`PMULHUW` 无符号高 16 位（与 `PMULHW` 并排反证）；0.43.0 `PMADDWD`/`PSADBW` 跨 lane 归约与 `PAVGB`/`PAVGW` 平均 3 条；0.44.0 XMM↔GPR/字节移位/SHUFPD 5 条；0.45.0 审计锚点 2 条 | 98 |
| `tests/entrypoint_abi.rs` | **0.26.0 入口点调用约定**：TLS 回调 `Reason` 必须为 `DLL_PROCESS_ATTACH`（真实 `CMP`/`JNE` 条件分支）、`DllHandle` 必须是映像基址、以 `ret` 结尾的入口点必须 `halted` 而非 `cpu_fault`、主入口点无参数且不得残留伪 PEB、导出未知实参按零传递并披露、Linux `RSP` 必须仍指向 `argc`、把 `Reason` 清零必须让注入链消失（退回验证） | 10 |
| `tests/entrypoints.rs` | **0.22.0 导出入口点真实 RVA**：导出地址 ≠ 主入口、全入口点遍历必须捕获导出里的注入链、只跑主入口时进程事件必须为 0（反证不恒真）、`rva=0` 转发器不执行、golden 保持 12 条 | 5 |
| | `tests/golden.rs` | **G8 黄金轨迹门禁**：12 条基线、确定性、复杂度上界、篡改敏感；0.25.0 / 0.26.0 两次披露增强各钉死一条「判定零变化」；0.27.0 指令补齐指纹零漂移 | 6 |
| | `tests/sandbox.rs` | **S6.1 端到端**：子进程扫描、超时 kill 后父进程存活、退出码归一 | 3 |
| | `tests/isolation.rs` | **S6.2 / S6.3 / S6.4 / S6.5 端到端**：闸门不假成功、默认实测 + 只读根第八项 + 写家族第九项、老策略零漂移、strict 三段式、只读根三条证据、`fd_write_errno=1` 独立证据、崩溃注入后父进程存活（含 REG-007/008 锚点） | 18 |
| `panopt-capi` | `lib.rs`（`cdylib`） | **C ABI 动态库门面**：`panopt_scan` / `panopt_version` 符号转发（含 REG-005 锚点） | 4 |
| **合计** | **6 crate / 42 个细分模块** | | **734** |

> Python 研究层另计：19 条契约镜像测试 + 10 个可运行示例（纯标准库，CI Gate 5d）。

## 端到端示例

```
$ panopt scan samples/injection_windows.exe
{"label":"malicious","confidence":100,"score":810,"attack":["T1055"],"mbc":["E1055"],
 "evidence_count":3,"api_coverage":100,"incomplete_reason":null,"emulated":true,
 "event_count":3,"fuel_used":20,"virtual_ms":0,"complete":true,"stop_reason":"halted",
 "dumps":0,"instructions":20,"notes":[]}                       # exit 2

$ panopt dump samples/packed_windows.exe --out-dir ./dumps
{"dumps":1,"wx_hits":1,"complete":true,"stop_reason":"halted",
 "files":["./dumps/dump0_20000000_mz_header.bin"]}            # dump 里真有 MZ

$ panopt replay trace.json
{"replayed_events":4,"matches":1,"label":"malicious","confidence":100,
 "score":810,"api_coverage":100,"attack":["T1055"],"evidence":3}

$ panopt isolate samples/injection_windows.exe
{"label":"malicious",...}                                     # 在独立子进程里跑，exit 2

$ panopt isolate samples/injection_windows.exe --strict-isolation
panopt: 隔离验证通过 seccomp_mode=2 netns_changed=true socket_errno=1 fs_write_errno=1 \
  uid=65534 gid=65534 open_fds=4 mount_ns_changed=false root_readonly=false \
  root_write_errno=0 fd_write_errno=0 已知缺口=4 项                # stderr
{"label":"malicious",...}                                     # 先验证、后执行；exit 2

$ panopt isolate samples/injection_windows.exe --strict-isolation --readonly-root
panopt: 隔离验证通过 seccomp_mode=2 netns_changed=true socket_errno=1 fs_write_errno=1 \
  uid=65534 gid=65534 open_fds=4 mount_ns_changed=true root_readonly=true \
  root_write_errno=30 fd_write_errno=0 已知缺口=3 项                  # stderr
{"label":"malicious",...}                                     # exit 2；宿主根仍可写

$ panopt isolate samples/injection_windows.exe --strict-isolation --harden-writes
panopt: 隔离验证通过 seccomp_mode=2 netns_changed=true socket_errno=1 fs_write_errno=1 \
  uid=65534 gid=65534 open_fds=4 mount_ns_changed=false root_readonly=false \
  root_write_errno=0 fd_write_errno=1 已知缺口=4 项                # stderr
{"label":"malicious",...}                                     # fd≥3 写被 EPERM 拦住；exit 2

$ panopt isolation-probe
{"platform":"linux","network_blocked":false,"fs_write_blocked":false,
 "fs_write_errno":0,"fd_write_blocked":false,"fd_write_errno":0,
 "uid":0,"gid":0,"open_fds":4,"mount_ns":"mnt:[...]",
 "root_write_errno":0,"root_readonly":false,...}
                                                              # 无策略时如实报边界

$ panopt bench samples/injection_windows.exe --iters 500 --release
{"iters":500,"bytes":3072,"elapsed_ms":10.403,"us_per_sample":20.81,
 "samples_per_sec":48062,"avg_instructions":20.0}
```

> 只读根那行里 `fs_write_errno=1`（新建写打开被 seccomp 拒）、`fd_write_errno=1`（已打开 fd≥3
> 写被 seccomp 拒）与 `root_write_errno=30`（只读挂载的 `EROFS`）**是三条独立证据**：前两条都在
> VFS 之前生效、但对应不同 syscall 族，第三条才是文件系统层的结论。任何两条都不许合并成一个
> 「文件不可写」布尔 —— 否则没装 seccomp 的环境、或没做只读根的环境都会假报成功。

`non-executable` 输入（如 `Cargo.toml`）返回 `incomplete` + `unknown_format` + exit 3，**不会误报 clean**。

## 设计红线（在代码与单测里被强制）

1. **单 API 不定罪** —— `RuleSet::compile` 直接拒绝 `required.len() < 2` 的规则，且要求按 `seq` 顺序全部出现。
2. **执行不完整绝不报 clean** —— `EmulationDetail` 默认 `complete=false`（fail-closed）；`Engine::scan` 对 `!complete`、预算触发、无节表/无入口点一律 `mark_incomplete`；已收集的证据链不丢弃。
3. **模拟事件一律 `attempted`** —— `Trace::push` 强制置 `observed=false`；`observed` 只在回放真实沙箱轨迹时显式置位。
4. **分数不是结论** —— verdict 并列给出标签、ATT&CK、MBC、证据链（可展开到事件 `seq`）、置信度、API 覆盖率；覆盖率低时同分也要降置信。
5. **快路径** —— 干净文件不进模拟，集成测试用 `panic!` 后端强制验证。
6. **加载不算客户机行为** —— `write_init` 不置 `written`，否则第一次取指就误报脱壳；也不进轨迹。
7. **能力 ≠ 恶意、轨迹 ≠ 既成事实** —— 规则靠 `norm:` 标签跨平台复用，但原始事件名永不改写，证据链始终指向真实 syscall / API。
8. **内存安全 ≠ 抗 DoS** —— 文件大小、节数、单节大小（64 MiB）、客户机页表（256 MiB）、导入数、字符串长度、指令数、虚拟时间、客户机堆全部有上限；256 组随机畸形输入与全截断前缀回归锁死「任意输入不 panic」。
9. **虚拟时钟** —— `Sleep(60000)` / `nanosleep` 不消耗真实时间，只推进虚拟时间预算并熔断。
10. **worker 隔离不等于 OS 级沙箱** —— 默认 `isolate` 只保证进程边界 + 超时熔断；`--strict-isolation` 才有断网 + 写打开拦截 + 降权等实测措施，`--readonly-root` 叠加只读根，`--harden-writes` 叠加写家族 fd 收口，但 **Windows AppContainer / 外层 VM 仍缺**（逐条见 `isolation::KNOWN_GAPS`），真实恶意样本闸门仍未打开。
11. **预检通过 ≠ 措施生效、失败一律 fail-closed** —— strict 先用同一策略跑 `isolation-probe`，实测 `socket_errno` / `fs_write_errno` / `uid`+`gid` / `open_fds` / `netns` inode / `rlimit`；只读根再验 `root_write_errno` 与 mnt ns inode，写家族收口再验 `fd_write_errno`；验证不过输出 `incomplete` + exit 3 且**不 spawn 扫描 worker**（ADR 0002 / 0003 / 0004 / 0005）。
12. **seccomp 写拦截 ≠ 只读文件系统** —— 第二段只挡「新建可写打开」与元数据修改；`write` 与已打开的可写 fd **默认**不设限，只有显式 `--harden-writes` 才按 fd 号收口。`fs_write_blocked` 只认 EPERM（EACCES 可能来自目录权限，认了就是假成功）；**默认** strict 的 `mount_ns` 只报告不变更，日志明写 `mount_ns_changed=false`，只有显式 `--readonly-root` 才变更。
13. **只读根必须双证据 + 私有化短路**（0.5.0）—— 判定只要 `mountinfo` 根选项含 `ro` **且** `access(W_OK)==EROFS(30)` 且父子 mnt ns inode 不同；`EACCES(13)` 不算。`MS_REC|MS_PRIVATE` 失败时**绝不能**继续 remount ro，否则只读属性沿 shared propagation 反噬宿主挂载命名空间；CI 用「跑完宿主根仍可写」钉死。`KNOWN_GAPS` 常量永远 4 条，`active_gaps()` 只在本次执行凭证据返回 3 条。
14. **BPF 顺序错误 = 静默失效**（0.6.0）—— write-fd JEQ 段必须在默认 `RET ALLOW` **之前**；放在之后时数组形状全对、`write` 却在 ALLOW 处提前返回，探针只能报 `fd_write_errno=0`。`write_fd_checks_precede_default_allow()` 单测与 Gate S6.5 把这一顺序钉死（ADR 0005）。
15. **差分骨架 ≠ 真后端已接入** —— 0.14.0 左右两侧仍是内置解释器；`--inject` 只证明门禁会失败，
   不证明任意真后端正确。`CpuBackend` trait 零改动，真后端适配层负责把客户机可见状态同步回
   `Cpu` / `GuestMemory`（ADR 0012）。
16. **外部真后端轨迹 ≠ 进入 SDK 主路径** —— 0.15.0 的 Unicorn 只在独立 Python 进程跑，经 PFBT v1
   文本协议交给差分框架；SDK 本身零外部 crate 依赖。语义档跳过的是经过论证的宿主相关字段
   （RDTSC/CPUID 输出寄存器、flags 未用位、R8–R15、诊断文本），换后端时必须复核 volatile 表；
   严格档逐字段比较防止语义档变成恒真门禁（ADR 0013）。
17. **差异归档 ≠ 自动放行** —— 0.16.0 的 `--classify` 只对「全部为已知噪声」报 `accepted:true`；
   `halted` 布尔位归噪声的前提是停机语义由 `EndReason=Halt` 兜底，step 的 Fault 仅裸故障码
   相同时归噪声（诊断文本不构成客户机语义）。出现任一 `NeedsReview` 立即退出码 1，
   篡改 RIP 的 4 处 NeedsReview 证明归档门禁不是恒真（ADR 0014）。
18. **合成语料 ≠ 真实样本，形态标签 ≠ 检出结论** —— 0.17.0 的 `corpus` 只从 12 个无害合成
   PoC 确定性变异出语料，`synthetic_only:true` 与 `source:"synthetic"` 必须诚实；`seed_kind`
   只是父样本类别、不是 ground truth，因此**不计算检出率 / 误报率**。CI 只存哈希清单，
   不存语料字节；SHA-256 是完整性校验，不是密码学安全承诺（ADR 0015）。
19. **准入账本 ≠ 检出结论** —— 0.18.0 的 `ledger` 只管来源 / 授权 / 隔离证据 / 判定序号；
   合成样本固定 `SyntheticPoc` 且 `metrics_available:false`，真实样本缺 VM 隔离、断网或
   哈希校验即拒绝入账；只有人工复核 / 情报确认的真值样本才计入 TP/FP/FN/TN。未批准、
   哈希不符、执行不完整、无证据序号的威胁判定一律 fail-closed（ADR 0016）。
20. **轨迹见证 ≠ 外部后端实时接管** —— 0.19.0 的 `backend-verify` 只让 PFBT 外部轨迹
   逐步约束主执行路径；PFBT v1 不带整页字节，见证后端不恢复内存、不伪造执行结果。
   任一状态分叉立刻 `Step::Fault` → `complete:false`，AC-11 与真实样本闸门不因此打开（ADR 0017）。
21. **golden 回放 ≠ 检出率验证** —— 0.20.0 的 `release` 回放对象是 12 条宿主无关合成 PoC，
   证明的是三平台行为逐字节一致，**不是**真实恶意样本检出能力。golden 指纹只有一份实现，
   G8 测试与发布回放共用，改算法必须同步改 G8 基线并评审；本仓库无独立 `LICENSE` 文件，
   许可复核以 `Cargo.toml` 声明 + `THIRD_PARTY.md` 哈希为准，行尾规范化不得掩盖内容变更（ADR 0018）。
22. **审计链 ≠ 数字签名** —— 0.21.0 的 `audit --verify` 只做包内哈希链与判定全字段自洽，
   没有密钥、不抵抗敌手重新计算整条链；只有 `audit --replay` 拿原始样本重扫才证明
   「结论与实际分析一致」。缓存报告不能作为审计源；审计链也不产出任何检出率结论（ADR 0019）。
23. **导出入口点 ≠ 主入口** —— 0.22.0 之前 loader 把每个导出入口点都填成 `entry_rva`，
   等于把主入口重复跑 N 次、导出函数零覆盖；断言「入口点列表非空」证明不了任何事。
   现在导出地址必须来自 `AddressOfFunctions` 且 ≠ 主入口，`rva=0`（转发器/空槽）与
   越界 RVA 一律不执行并记 note；负样本证明缺陷存在时该样本判定为 `Clean`（ADR 0020）。
24. **规则改动不许静默、不许冒充检出覆盖** —— 0.22.0 之前 `Rule` 字段是 `&'static str`，
   规则只能是编译期字面量，「改规则」= 改代码 + 发版，R12 的四件对策全部落空。现在规则
   是 `PANOPT-RULES1` 数据：指纹绑定内容**与顺序**，改规则必须改指纹、改指纹必须过评审；
   `--lint` 有 error 或 `--replay` 有漂移一律退出 3（删掉注入链规则会让两条 injection
   样本 `malicious → clean`，门禁必须红）。覆盖度报表只统计规则集**声明**的标签，
   带「不是对真实样本的检出覆盖」note；`PANOPT-RULES1` 不是 SIGMA / YARA 方言（ADR 0021）。
25. **入口点地址不许靠猜、字符串不许当代码跑** —— TLS `AddressOfCallBacks` 与回调元素按规范
   都是 VA，0.23.0 及之前当 RVA 查节表，**规范写法的 PE 一个回调都解析不出来**；loader 还用
   `cb >= ib` 猜「是 VA 还是 RVA」，低地址映像上会编造地址。现在解析期归一化为 RVA，loader 只做
   加法；非规范写法兼容但必须留 note。转发器的 `rva` 落在导出目录内、指向 `DLL.Func` 字符串，
   **绝不执行**（0.23.0 会把 ASCII 当指令跑 —— 那不是漏报，是编造行为）；空槽与转发器分开计数。
   纯序号导出按 `AddressOfFunctions` 全量枚举，不再只遍历 `NumberOfNames`。每条路径都配
   「只跑主入口必然漏报」的反证（ADR 0022）。
26. **编造的环境值不许不披露、不许冒充真实观测** —— 0.24.0 及之前 `IsDebuggerPresent`
   返回 `SpoofConfig.debugger_present` 却不打任何标签，`Report` 里连字段都没有 —— 报告等于
   隐瞒了「判定建立在编造环境之上」。现在固有编造打 `spoofed:builtin`、`return_override`
   打 `spoofed:override`（按「是否显式指定」计数，覆盖值等于原值也留痕），三处计数贯穿到
   `Report` 与 `to_json`，notes 主动声明。**同一份字节在两种 spoof 下必须给出两种判定** ——
   否则 `SpoofConfig` 只是文档里的一句话（ADR 0023）。
27. **静态 triage 不许成为「不模拟」的 silently 充分条件** —— 0.24.0 的 `low_imports`
   阈值 3 让「4 个导入的注入链」被判 `likely_clean` 并跳过模拟：同一段注入链代码，3 导入判
   `Malicious`，加一个 `IsDebuggerPresent` 变 4 导入就判 `Clean`。**攻击者多用一个 API 导入
   即可完全绕过模拟** —— 这是迄今最严重的漏报（前几版修的是「模拟内部的错误」，这个是根本没
   进模拟）。阈值提到 8 只是把门槛从 4 抬到 9，**不是根治**：研究场景必须用
   `ScanOptions::force_emulate` / `panopt scan --force-emulate`（ADR 0023）。
28. **入口点调用约定不许靠猜、不许缺返回地址** —— 0.25.0 及之前 loader 只设 `RIP`/`RSP`，
   **RCX/RDX/R8 恒为 0**：TLS 回调的 `Reason` 因此恒为 0，任何
   `if (Reason == DLL_PROCESS_ATTACH)` 的分支都走错 —— 探针实测把藏在 TLS 回调里的注入链
   判成 `Clean`。更严重的是栈顶**没有返回地址**：真实回调几乎都以 `ret` 结尾，`ret` 弹出 0
   跳进零页，实测 `cpu_fault` + `complete=false`，**已拿到的注入链证据被降级成 `incomplete`**。
   合成语料过去一律 `hlt` 收尾，所以前 25 版都没暴露。现在：TLS 回调按规范签名传参；Windows
   入口点栈顶压入返回地址哨兵（单条 `hlt`）；主入口点**不传参数**、不得残留编造的伪 PEB；
   导出函数实参未知必须按零传递**并披露**，不得猜一个「看起来合理」的值；Linux 侧**不得**压
   返回地址（会破坏 `RSP` 指向 `argc` 的 ABI 初始栈）（ADR 0024）。
29. **CI workflow 必须能被解析** —— 每次改动 `.github/workflows/*.yml` 必须用 YAML 解析器
   整文件校验通过。0.26.0 发现 `run: cargo test -p panopt-sdk --lib isolation:: -- --nocapture`
   里普通标量值的 `:: `（冒号 + 空格）被 YAML 当成第二个 key —— 这行自 **0.4.0** 起就存在，
   意味着**所有门禁都无法被 GitHub Actions 加载**。已加引号，全文件扫描确认仅此一处。
30. **解释器不许把「合成语料碰不到」当成「真实样本用不到」** —— 0.25.0 的 triage 绕过、
    0.26.0 的 `ret` 结尾降级、0.27.0 的 `leave`/`rep movsb`/`setcc` fault 是同一个根因：
    合成语料只用了已实现的指令子集。新增 opcode 必须按 x86-64 规范实现**完整语义**（不是只
    「不 fault」），逐条配单测；`REP` 必须逐元素扣 fuel，不得在单条 `step()` 内跑完
    （`RCX=u64::MAX` 会把 4 GiB 塞进一次预算 tick）；未实现 opcode 必须进结构化报表，
    已实现的不许进，且**不得写进 notes**（notes 在报告指纹里，会把观测性增强伪装成判定变化）。
    真实函数尾声 `leave; ret`、内存搬运 `rep movsb`、条件物化 `setcc`/`cmovcc` 必须能跑完
    （ADR 0025）。

## 验收门禁（CI）

| 门禁 | 检查内容 |
|---|---|
| G1 | `cargo fmt --all -- --check` 零 diff |
| G2 | `cargo clippy --workspace --all-targets -- -D warnings` 零告警 |
| G3 | `cargo test --workspace --all-targets` 100% 通过、无 `#[ignore]`；含 12 样本全量、256 组随机畸形输入、全截断前缀回归 |
| G3b | `cargo test --workspace --all-targets reg_ -- --nocapture`：REG-001~014 编号锚点逐条可点名执行（WP1.7） |
| G3c | **0.8.0 ABI 覆盖分层**：表规模（64/65）、tier 一致性、真桩 < 表规模、`Observed` 诚实标签、G8 样本全真桩、6 条规则的命中 / 顺序 / 跨平台归一与不误命中（WP2.2） |
| G3d | **0.11.0 真桩升级**：Windows 27→46 / Linux 20→35，升级项逐项核对；VFS / 句柄 / 注册表 / 进程表状态副作用；全 Emulated 集合无 `observed_only` / `unimplemented`；G8 零漂移（WP2.2，见 ADR 0009） |
| G3e | **0.12.0 ABI 缺口 Top-N**：Unknown/Observed 分开、单样本与批量合并、Top-N 确定性、JSON 稳定、G8 样本零浅层缺口（WP2.2，见 ADR 0010） |
| G3f | **0.13.0 ABI 识别面 150/100**：Windows 150 / Linux 105，新增项全为 `Observed`、真桩 46/35 不变、边界调用带 `observed_only`、G8 零漂移（WP2.2，见 ADR 0011） |
| G3g | **0.14.0 CPU 后端差分骨架**：24 个 case 同后端零差异；`--inject` 必须出现 `equal:false`，证明门禁不是恒真；真后端接入复用同一把尺子（WP2.1，见 ADR 0012） |
| G3h | **0.16.0 PFBT v1 真后端差分与差异结论归档，0.55.0 扩到 110 case、0.61.0 case 表 118（Unicorn 跑 110，跳过 8 个：3 FMA3 + 2 x87 + 3 AVX）、0.62.0 case 表 119（Unicorn 仍跑 110，跳过 9 个：3 FMA3 + 2 x87 + 4 AVX）、0.63.0 case 表 120（Unicorn 仍跑 110，跳过 10 个：4 FMA3 + 2 x87 + 4 AVX）、0.64.0 case 表 121（Unicorn 仍跑 110，跳过 11 个：4 FMA3 + 2 x87 + 5 AVX）、0.65.0 case 表 122（Unicorn 仍跑 110，跳过 12 个：4 FMA3 + 2 x87 + 6 AVX）、0.66.0 case 表 123（Unicorn 仍跑 110，跳过 13 个：4 FMA3 + 2 x87 + 7 AVX）、0.67.0 case 表 124（Unicorn 仍跑 110，跳过 14 个：4 FMA3 + 2 x87 + 8 AVX/AVX2）、0.68.0 case 表 125（Unicorn 仍跑 110，跳过 15 个：4 FMA3 + 2 x87 + 9 AVX/AVX2）、0.69.0 case 表 126（Unicorn 仍跑 110，跳过 16 个：4 FMA3 + 2 x87 + 10 AVX/AVX2）、0.70.0 case 表 127（Unicorn 仍跑 110，跳过 17 个：4 FMA3 + 2 x87 + 11 AVX/AVX2）、0.71.0 case 表 128（Unicorn 仍跑 110，跳过 18 个：4 FMA3 + 2 x87 + 12 AVX/AVX2）、0.72.0 case 表 129（Unicorn 仍跑 110，跳过 19 个：4 FMA3 + 2 x87 + 12 AVX/AVX2 + 1 EVEX）、0.73.0 case 表 130（Unicorn 仍跑 110，跳过 20 个：4 FMA3 + 2 x87 + 12 AVX/AVX2 + 2 EVEX）、0.74.0 case 表 131（Unicorn 仍跑 110，跳过 21 个：4 FMA3 + 2 x87 + 12 AVX/AVX2 + 3 EVEX）、0.75.0 case 表 132（Unicorn 仍跑 110，跳过 22 个：4 FMA3 + 2 x87 + 12 AVX/AVX2 + 4 EVEX）、0.76.0 case 表 133（Unicorn 仍跑 110，跳过 23 个：4 FMA3 + 2 x87 + 12 AVX/AVX2 + 5 EVEX）、0.77.0 case 表 134（Unicorn 仍跑 110，跳过 24 个：4 FMA3 + 2 x87 + 12 AVX/AVX2 + 6 EVEX）、0.78.0 case 表 135（Unicorn 仍跑 110，跳过 25 个：4 FMA3 + 2 x87 + 12 AVX/AVX2 + 7 EVEX）、0.79.0 case 表 136（Unicorn 仍跑 110，跳过 26 个：4 FMA3 + 2 x87 + 12 AVX/AVX2 + 8 EVEX）、0.80.0 case 表 137（Unicorn 仍跑 110，跳过 27 个：4 FMA3 + 2 x87 + 12 AVX/AVX2 + 9 EVEX）、0.81.0 case 表 138（Unicorn 仍跑 110，跳过 28 个：4 FMA3 + 2 x87 + 12 AVX/AVX2 + 10 EVEX）、0.82.0 case 表 139（Unicorn 仍跑 110，跳过 29 个：4 FMA3 + 2 x87 + 12 AVX/AVX2 + 11 EVEX）**：Unicorn 2.1.4 独立进程跑 110 case 导出 PFBT v1（含 17 个 0.27.0 新 opcode case、5 个 0.29.0 ALU 标志 case、4 个 0.30.0 LAHF/SAHF/PUSHF case、4 个 0.31.0 ENTER case、4 个 0.32.0 SSE2/XMM case、4 个 0.33.0 整数逻辑/减法/比较 case、5 个 0.34.0 64 位整数/移位 case、5 个 0.35.0 饱和加减 case、3 个 0.36.0 乘法/min-max case、2 个 0.37.0 PACK 窄化 case、4 个 0.38.0 PUNPCK 交错 case 、4 个 0.39.0 洗牌/PMULUDQ case 与 2 个 0.41.0 16 位洗牌 case、2 个 0.42.0 字节/字 case、2 个 0.43.0 归约/平均 case、3 个 0.44.0 XMM↔GPR/字节移位 case、2 个 0.48.0 标量浮点 case、2 个 0.49.0 打包浮点 case、2 个 0.50.0 浮点逻辑/极值 case、2 个 0.51.0 浮点比较 case、2 个 0.52.0 打包/格式转换 case 与 2 个 0.53.0 标量↔GPR 整数转换 case、2 个 0.54.0 浮点加载/存储 case、2 个 0.55.0 搬移/解包/重复 case 、3 个 0.57.0/0.58.0 FMA3 case 与 0.59.0 x87 case（Unicorn 2.1.4 不支持 VEX FMA3 且 x87 控制字 PC/RC 不生效/PFBT v1 无 x87 状态 → 桥显式跳过 `vex_fma3_scalar`/`vex_fma3_packed`/`vex_fma3_addsub`/`x87_fpu_subset`，真后端差分 110 个 Unicorn 可执行 case 全相等）；`STATE` 含 `xmm=` 字段；移位 case 用立即数形式规避 Unicorn 2.1.4 寄存器计数 quirk）；语义档必须 110/110 相等（`diffs:0`、`equal:true`）；严格档 `--classify` 必须 `needs_review:0` / `accepted:true`（3990 处全 KnownNoise，退出码 0）；篡改 RIP、`bswap_rax` RAX、`add_overflow_seto` RDX、`af_carry_lahf` AH、`enter_level0_frame` RBP、`sse2_paddd_lanes` XMM0、`sse2_psubd_lanes` XMM0 lane1、`sse2_qword_shifts` XMM0 lane1、`sse2_saturate_high_lanes` XMM0 高位 16 位 lane 与 `sse2_mul_low_high` XMM0 高位 lane 与 `sse2_pack_wb` XMM0 高半（bit96，来自源 rm）、`sse2_punpck_high_bw_wd` XMM0 lane1（bit8，来自源 rm 的交错元素）、`sse2_pshufd` XMM0 lane3（bit96，洗牌结果的高 dword）、与 `sse2_pshuflw` XMM0 word2（bit32，16 位 word lane）、`sse2_addsub_bytes` XMM0 byte1（bit8，8 位 byte lane）、`sse2_pmaddwd_psadbw` XMM0 lane1（bit64，PSADBW 64 位 lane）、`sse2_movmsk_pmovmskb` RAX bit7、`sse_scalar_float_ss` RAX bit0（标量浮点结果位）、`sse_packed_float_ps` RBX bit0（打包浮点 lane3 结果位）与 `sse_fp_logic_minmax` RBX bit0（maxps lane0 结果位）、`sse_cmp_imm_predicates` ECX bit0（cmpltps lane0）、`sse_fp_compare_flags` RSI bit0（UCOMI→SETcc）、`sse_fp_cvt_ps_pd` RAX bit0（cvtps2pd 低 lane）、`sse_fp_cvt_dq` RCX bit0（cvttps2dq lane0）、`sse_cvt_gpr_ss` RAX bit0（cvtss2si REX.W 2^32f）、`sse_cvt_gpr_sd` RCX bit0（cvtsd2si 0.75d）、`sse_fp_movups_aps` RAX bit0（MOVUPS 加载 A 低 32）、`sse_fp_dup_unpck` 末 STATE 的 xmm0 bit0（UNPCKHPD 结果）必须分别出现 `accepted:false`（退出码 1，二十五条断言各自从干净副本出发，见 ADR 0013 / 0014 / 0026 / 0027 / 0028 / 0029 / 0030 / 0031 / 0032 / 0033 / 0034 / 0035 / 0036 / 0037 / 0040 / 0041 / 0042 / 0043 / 0044 / 0045 / 0048 / 0049 / 0050 / 0051 / 0052 / 0053 / 0054 / 0055）；0.61.0 起 case 表定义 118，0.62.0 起 **case 表定义 119**，Unicorn 2.1.4 不支持 VEX FMA3（`UC_ERR_INSN_INVALID`）、x87 控制字 PC/RC 不生效且 PFBT v1 无 x87 状态字段、VEX.128 译码有大量缺陷（VADDSS 高半丢 vvvv、VMULPS/VDIVPS 误 0、VANDPS/VCMPPS/VPSHUFB/VSHUFPS 错、VZEROUPPER 对 XMM 无效）→ 0.61.0 桥白名单跳过 8 个 case（stderr `skipped 8 unicorn-unsupported: …`）；0.62.0 再加 `avx_vex256_fp`（Unicorn 2.1.4 的 `reg_read(YMMn)` 返回 256 位垃圾）→ 白名单 **9 个**（stderr `skipped 9 unicorn-unsupported: avx_vex128_convert, avx_vex128_fp, avx_vex128_int, avx_vex256_fp, vex_fma3_addsub, vex_fma3_packed, vex_fma3_scalar, x87_fpu_cmp, x87_fpu_subset`），CI Gate 3h 断言 PFBT 无 `CASE vex_fma3_`/`CASE x87_fpu_subset`/`CASE x87_fpu_cmp`/`CASE avx_vex128_` 且桥打印 skipped，真后端仍 110 case 全相等（FMA3 由 FVECT3/FVECT4 表 + `float_vectors_fma`/`float_vectors_fma_addsub` 独立保证，x87 由 FVECT5/FVECT6 表 + `float_vectors_x87`/`float_vectors_x87_cmp` 独立保证，AVX 由 FVECT7 510 行表 + `float_vectors_avx` 独立保证，见 ADR 0057 / 0058 / 0059 / 0060 / 0061 / 0062 / 0063 / 0064 / 0065 / 0066；0.65.0 引入的 `avx2_int_perm` 由 FVECT10 552 行 + 真机逐行探针保证，见 ADR 0065 / AC-73；0.66.0 引入的 `avx2_varshift` 由 FVECT11 480 行 + 真机逐行探针保证，见 ADR 0066 / AC-74；0.67.0 引入的 `avx2_gather` 由 FVECT12 384 行 + 真机逐行探针保证，见 ADR 0067 / AC-75；0.68.0 引入的 `avx2_maskmov` 由 FVECT13 288 行 + 真机逐行探针保证，见 ADR 0068 / AC-76；0.69.0 引入的 `avx2_extend` 由 FVECT14 576 行 + 真机逐行探针保证，见 ADR 0069 / AC-77；0.70.0 引入的 `avx2_intmul` 由 FVECT15 624 行 + 真机逐行探针保证，见 ADR 0070 / AC-78；0.71.0 引入的 `avx2_minmax` 由 FVECT16 384 行 + 真机逐行探针保证，见 ADR 0071 / AC-79；0.72.0 引入的 `avx512_fp_arith` 由 FVECT17 576 行 + 真机逐行探针保证，见 ADR 0072 / AC-80；0.73.0 引入的 `avx512_fp_scalar_bcast` 由 FVECT18 864 行 + 真机逐行探针保证，见 ADR 0073 / AC-81；0.74.0 引入的 `avx512_fp_mask_kmov` 由 FVECT19 2016 行 + 真机逐行探针保证，见 ADR 0074 / AC-82；0.75.0 引入的 `avx512_opmask_logic` 由 FVECT20 672 行 + 真机逐行探针保证，见 ADR 0075 / AC-83；0.76.0 引入的 `avx512_opmask_arith` 由 FVECT21 576 行 + 真机逐行探针保证，见 ADR 0076 / AC-84；0.77.0 引入的 `avx512_opmask_byte` 由 FVECT22 600 行 + 真机逐行探针保证，见 ADR 0077 / AC-85；0.78.0 引入的 `avx512_zmm_fp_arith` 由 FVECT23 600 行 + 真机逐行探针保证，见 ADR 0078 / AC-86；0.79.0 引入的 `avx512_scalar_512` 由 FVECT24 600 行 + 真机逐行探针保证，见 ADR 0079 / AC-87；0.80.0 引入的 `avx512_ext_regs` 由 FVECT25 600 行 + 真机逐行探针保证，见 ADR 0080 / AC-88；0.81.0 引入的 `avx512_sqrt_er` 由 FVECT26 600 行 + 真机逐行探针保证，见 ADR 0081 / AC-89；0.82.0 引入的 `avx512_scalef_er` 由 FVECT27 600 行 + 真机逐行探针保证，见 ADR 0082 / AC-90） |
| G3i | **0.17.0 合成语料确定性重建与哈希清单**：1000 条 `(seed,count)` 重建清单逐字节一致；落盘后 `--verify` 必须 `all_match:true`；篡改一字节必须 `mismatched:1` + 退出码 3；清单必须 `synthetic_only:true`（见 ADR 0015） |
| G3j | **0.18.0 样本准入与判定账本**：合成清单生成账本后必须 `synthetic_samples:1000` / `scored:0` / `metrics_available:false`；真实样本缺隔离证据、未审批、哈希不符、威胁判定缺证据序号、完整性与 label 矛盾一律拒绝；人工复核样本混淆矩阵可复现（见 ADR 0016） |
| G3k | **0.19.0 PFBT 见证主执行路径**：参考轨迹必须 `witness_ok:true` / `complete:true`；篡改 RIP 必须 `witness_ok:false` / `complete:false` / 退出码 3；`run_loaded_with_backend` 与默认路径逐字节一致（见 ADR 0017） |
| G3l | **0.20.0 三平台发布**：固化基线必须 `release --verify --manifest release/PANOPT-REL1.json` 得 `ok:true`；三平台清单 `--cross-check` 必须 `manifests:3 / ok:true`；篡改任一 golden 指纹退出码 3；`THIRD_PARTY.md` 的 CRLF 经行尾规范化后哈希不变（见 ADR 0018） |
| G3m | **0.21.0 单次判定审计链**：`audit --export` → `--verify` → `--replay` 闭环通过；篡改证据字段必须 `ok:false` / 退出码 3；换原始样本必须输入 SHA-256 不符 / 退出码 3；缓存报告不得导出（见 ADR 0019） |
| G3n | **0.22.0 导出入口点真实 RVA**：导出地址必须 ≠ 主入口、全入口点遍历必须捕获导出里的注入链、只跑主入口时进程事件必须为 0（反证不恒真）、golden 保持 12 条（见 ADR 0020） |
| G3o | **0.23.0 规则 Detection as Code**：规则集指纹与 12 条回放指纹必须等于固化基线；单事件规则必须 exit 3、非法 schema 必须 exit 64、删掉 `process_injection_chain` 必须 exit 3 且报表点名 `injection_windows.exe`（见 ADR 0021） |
| G3p | **0.24.0 全入口点收口**：规范 VA 的 TLS 回调必须解析（0.23.0 及之前是 0 个 → 样本判 `Clean`）、转发器绝不执行（0.23.0 会把 ASCII 当指令跑）、纯序号导出必须枚举；六条反证，含「只跑主入口必须 0 进程事件」（见 ADR 0022） |
| G3q | **0.25.0 环境欺骗与 triage 绕过**：同一份字节两种 spoof 必须两种判定；固有编造必须打标+计数+披露（0.24.0 三样都没有）；3 导入与 4 导入的同一段注入链必须判定一致（阈值不得回退到 3）；`force_emulate` 必须绕过静态 triage；单纯环境探测不得定罪；披露增强不得改变判定（见 ADR 0023） |
| G3r | **0.26.0 入口点调用约定**：TLS 回调 `Reason` 必须是 `DLL_PROCESS_ATTACH`（真实 `CMP`/`JNE` 条件分支）、`DllHandle` 必须是映像基址、以 `ret` 结尾的入口点必须正常返回而非 `cpu_fault`、主入口点必须无参数且不得残留伪 PEB、导出未知实参必须按零传递并披露、Linux `RSP` 必须仍指向 `argc`、把 `Reason` 清零必须让注入链消失、披露增强不得改变判定（见 ADR 0024） |
| G3s | **0.27.0 x86 指令覆盖与 REP 预算**：`LEAVE`/`LOOP*`/`PUSHF`/`POPF`/串操作+`REP`/`XCHG`/`MOVSXD`/`MOVSX`/`BSWAP`/`IMUL`/`MUL`/`DIV`/`IDIV`/`SETcc`/`CMOVcc`/`BT`组/`BSF`/`BSR`/`TEST r8,imm8` 全量单测；未实现 opcode 进报表、已实现的不进；`RCX=u64::MAX` 受预算收口；golden 判定零漂移（见 ADR 0025） |
| G4 | release 回归（`panic=abort` + thin LTO 下行为一致，debug/release 各 734 测试） |
| R0 | **0.38.0 发布点版本一致性**：`Cargo.toml` workspace 版本 = `panopt version` 输出 = 新生成 `PANOPT-REL1` 的 `version` 字段，三处必须相等，否则「这次发的是哪版」说不清（fail-closed，`test` 断言） |
| R1–R5 | **0.20.0 三平台发布门禁 + 0.21.0 audit 冒烟**：ubuntu/windows/macos 各自构建 + CLI 冒烟（含 audit export/verify/replay）+ 固化基线 golden 回放 + 生成本平台清单；汇总 job 下载三份清单做 cross-check（见 ADR 0018 / 0019） |
| G5 | CLI 冒烟：非可执行格式 → `incomplete` + exit 3；注入样本 → `malicious` + exit 2 |
| G5b | 全子命令 + 轨迹闭环：`trace` → `replay` → 跨平台规则仍命中；`coverage --top 5` 输出稳定 JSON |
| G5c | C ABI 门面 `panopt-capi` 的 `cdylib` 构建与符号导出 |
| G6 | **强制**行覆盖率：全工作区 ≥ 80%（0.27.0 实测 87.25%）、`panopt-core` ≥ 90%（0.26.0 实测行 98.63%、区域 100%、函数 100%）；CI 去掉 `continue-on-error` |
| G5d | **0.9.0 Python 研究层**：19 条契约镜像测试（Budget 数值 / ABI 布局 / evidence 明细 / fail-closed / hooks 只读 / spoof 拒绝）+ 10 个可运行示例，全部进 CI |
| G7 | release 吞吐上限 `us_per_sample` 断言（宽松护栏，抓数量级退化） |
| G8 | **黄金轨迹**：12 条基线零漂移、篡改敏感、逐字节确定性、复杂度上界 |
| G9 | **0.10.0 确定性 fuzz**：`panopt_sdk::fuzz` 五入口 × 多种子 0 panic、种子可复现、长度有界；`tests/fuzz.rs` 5 条 + CLI 5000×5 冒烟（WP1.6 收口，见 ADR 0008） |
| G10 | 六类样本回归：由 G3 的样本全量覆盖 |
| S6.1 | **worker 隔离**：超时 kill + 父进程存活 + 退出码归一 + `isolate` CLI 冒烟 |
| S6.2 | **隔离基线端到端**（AC-11 ⚠️）：闸门不假成功、断网 + 写拦截 + 降权实测、崩溃注入、`strict` 三段式 |
| S6.3 | **0.4.0 隔离单测**：参数化 BPF 四套数组的形状 / 偏移 / 前向跳转、内核常量、验证条件；独立 Linux job 校验 `uid=65534` / `fs_write_errno=1` / 默认 `mount_ns_changed=false` |
| S6.4 | **0.5.0 只读根**：显式开关零漂移、只读根是必需措施、能力缺失 fail-closed、双证据才减差距、`MS_*` / `CLONE_NEWNS` 常量；独立 Linux job 校验 `mount_ns_changed=true` / `root_readonly=true` / `root_write_errno=30` / `fs_write_errno=1` / `已知缺口=3`，并验证**宿主根仍可写** |
| S6.5 | **0.6.0 写家族 fd 收口**：JEQ 段必须先于默认 ALLOW、`fd≥3` 返回 EPERM、`fd 0/1/2` 放行、独立 `fd_write_errno` 证据、CLI 显式开关零漂移；独立 Linux job 校验 `fd_write_errno=1`、默认仍 `fd_write_errno=0` |

> 完整的 29 条验收标准与 M0–M4 成熟度模型见 [长期计划与验收标准](../panopt-longterm-plan.html)，逐条签字表见 `docs/ACCEPTANCE.md`。

## Python 研究层（0.9.0）

纯标准库、**零 pip 依赖**的薄研究层，核心仍是 Rust。详见 [`python/README.md`](python/README.md) 与 ADR 0007。

```python
import panopt
engine = panopt.Engine()                      # 默认 CLI 后端（完整报告）
report = engine.scan("sample.exe", budget=panopt.Budget.research_default())
for ev in report.evidence:                    # seq / api / detail 明细
    print(ev.seq, ev.api, ev.detail)
engine.emulate("sample.exe", hooks={"VirtualAlloc": my_hook})  # 只读后处理
```

| 后端 | 能力 | 边界 |
|---|---|---|
| CLI（默认） | 完整报告、`budget` 两档、`evidence` 明细、`trace` 导出 | 需 `panopt` 可执行文件 |
| ffi（`backend="ffi"`） | ctypes 快扫 + ABI 查询 | 无 evidence，硬编码 quick |

诚实边界：`hooks` 是**只读后处理**（不改轨迹/分数/标签）、`spoof` 抛 `UnsupportedFeature`、自定义 `Budget` 抛 `ValueError` 不伪装 quick、`rules=` 接受但告警。`PANOPT_BIN` / `PANOPT_LIB` 可覆盖后端路径。

## 确定性 fuzz（0.10.0）

纯 std、**零外部 crate 依赖**的 fuzz 内核（`panopt_sdk::fuzz`），不是 libFuzzer。见 ADR 0008。

```bash
panopt fuzz --seed 42 --iters 5000 --target all   # 五入口 × N 轮，种子可复现
panopt fuzz --seed 7 --iters 1000 --target parse  # 单入口点名
cargo test --test fuzz                            # G9 门禁
```

- 五入口：`parse` / `reader` / `mem` / `cpu` / `engine`，逐条 `catch_unwind` 统计 panic。
- 变异：位翻转 / 字节替换 / 块复制 / 区间删除 / 区间插入；输入硬上限 64 KiB。
- 种子语料：伪装 PE/ELF 极值头 + 全 0xff，**同种子逐字节可复现**。
- 诚实边界：`catch_unwind` **仅 debug 有效**，release `panic=abort` 下捕获不到——
  fuzz 只作测试/CI 门禁，**不是运行时防线**（运行时靠 worker 进程隔离）；
  0 panic 不证明无 bug。M3 的「真 cargo-fuzz 24h」字面仍未达成。

## 诚实边界

- `panopt_cpu::x86` 是**研究用子集解释器**，不是完整 x86-64；未实现 opcode 返回 `Step::Fault` 并降级为「分析不完整」，不静默跳过。
- Windows ABI 登记 **150** 个 API、Linux 登记 **105** 个 syscall；真桩仍为 **46 / 35**，其余是 `Observed`——只做事件识别与能力归因、不模拟副作用，事件带 `observed_only` 标签。**没有真实 DLL / rootfs / 注册表**：0.11.0 的「真桩」是客户机内存中的语义等价物（VFS / 句柄 / 进程表 / 页保护），`GetProcAddress` 返回稳定伪地址（ADR 0009）。表外未知调用仍压低 `api_coverage`；0.13.0 达成的是 **H2 识别面 150 / 100**，不是模拟面终局——识别面扩大不等于模拟面扩大（ADR 0006 / ADR 0011）。
- 0.12.0 的 `coverage` 报表只统计本次输入**实际走到**的 ABI 调用；Unknown 多不代表恶意，Observed 多也不代表安全。它是排优先级的研究工具，不是判定结论（ADR 0010）。0.13.0 新增的 86 个 Windows API / 40 个 Linux syscall 若被走到，会进入 `Observed` 缺口桶而不是被洗成真桩（ADR 0011）。
- 内层隔离已落地（虚拟地址空间、VFS、伪注册表、网络 sink）；外层**默认仍只是进程边界 + 超时熔断**（`sandbox`）。`--strict-isolation` 叠加 seccomp 断网 + **写打开拦截** + `CLONE_NEWNET` + `setrlimit` + 禁提权 + **`setuid(65534)` 降权** + **继承 fd CLOEXEC 收口**并自带实测探针；0.5.0 的 `--readonly-root` 再叠加独立 mount ns + bind-remount 只读根（三条独立证据）；0.6.0 的 `--harden-writes` 把 `write` / `writev` 等写家族按 fd 收口，`fd≥3` 返回 EPERM。**仍是基线而非完整 OS 沙箱**：`fd 0/1/2` 仍可写（父进程把它们指向受控 sink），Windows AppContainer、外层 VM/gVisor 未接入（AC-11 仅 ⚠️ 部分达成）。
- 只读根是**显式开关**，要求宿主有 `CAP_SYS_ADMIN` 且允许 `unshare(CLONE_NEWNS)`；不具备时闸门 `Unavailable`、拒绝执行并输出 `incomplete`，不静默降级。默认 `strict()` 行为与 0.4.0 逐字段一致。
- 降权后 worker 只能读对 UID 65534 可读的样本路径；权限不足会如实返回 `incomplete`，不会伪装成 clean。
- 未接入 icicle-emu / Unicorn / WHP、YARA-X、capa 外部规则、真实样本集与**真 `cargo-fuzz` 24h**（0.10.0 已落地纯 std 确定性 fuzz 内核并按 ADR 0008 收口 WP1.6，但不是 libFuzzer、catch_unwind 仅 debug 有效、不是运行时防线）。Python 研究层已落地（`python/`，0.9.0），但**不是 PyO3**：用纯标准库 ctypes + CLI 双后端；执行时 hook 注入与 `spoof` 环境欺骗 Rust 侧无对应 ABI，按 ADR 0007 显式拒绝/只读后处理，绝不伪造。
- 结论：**闭环跑通了，工程可用（M2）已达成，但还不能直接拿去分析任意真实恶意样本**（M3 未达成，差距见长期计划 §5 / §9 / §10–§13）。`KNOWN_GAPS` 默认基线仍是 4 条；`--harden-writes` 只消减一条写旁路，不减总数；只有显式 `--readonly-root` 且双证据齐备时 `active_gaps()` 在**本次执行**减到 3 条，**没有因此打开真实样本集闸门**。这正对应主篇强调的「CPU 模拟 ≠ OS ABI 层」。

## 目录

```
panopt-sdk/
├── Cargo.toml                       # workspace（6 crate）+ release profile
├── .github/workflows/ci.yml         # G1–G10（含 G3c/3d/3e/3f/3g/3h）+ S6.1 + S6.2 + S6.3 + S6.4 + S6.5 门禁
├── differential/unicorn_bridge.py   # 0.15.0 Unicorn → PFBT v1 离线桥（独立进程，非 SDK 主产物）
├── CHANGELOG.md                     # 版本与许可变更记录
├── THIRD_PARTY.md                   # 依赖许可清单与 GPL 边界
├── docs/
│   ├── ACCEPTANCE.md                # 29 条验收标准逐条签字表
│   ├── REGRESSIONS.md               # REG-001~014 缺陷编号索引与锚点测试
│   ├── adr/0001-contracts.md        # 公开契约冻结 ADR
│   ├── adr/0002-os-isolation.md     # OS 级隔离基线「先验证后执行」ADR
│   ├── adr/0003-fs-write-and-drop-privileges.md  # 0.4.0 写拦截 / 降权 / fd 收口 ADR
│   ├── adr/0004-readonly-root.md    # 0.5.0 可选只读根 / mount ns / 双证据 ADR
│   ├── adr/0005-fd-write-hardening.md  # 0.6.0 写家族 fd 收口 / BPF 控制流顺序 ADR
│   ├── adr/0006-abi-coverage-tiering.md # 0.8.0 ABI 覆盖分层 / 真桩与识别面分离 ADR
│   ├── adr/0007-python-research-layer.md # 0.9.0 Python 研究层 / 纯标准库双后端与诚实边界 ADR
│   ├── adr/0008-deterministic-fuzz.md  # 0.10.0 确定性 fuzz 内核 / 替代 libFuzzer 的决策与边界 ADR
│   ├── adr/0009-emulated-stub-upgrade.md # 0.11.0 高价值 ABI 真桩升级 / 状态副作用与诚实边界 ADR
│   ├── adr/0010-coverage-gap-report.md # 0.12.0 ABI 缺口 Top-N 报表 / Unknown 与 Observed 分离 ADR
│   └── adr/0011-abi-recognition-surface.md # 0.13.0 ABI 识别面 150/100 / 识别面与模拟面再分离 ADR
├── samples/                         # fixtures 导出的 12 个无害 PoC（可重新生成）
├── dumps/                           # dump 子命令产物
├── crates/
│   ├── panopt-core/                 # 基础契约（零依赖、禁 unsafe）
│   ├── panopt-cpu/                  # 稀疏页虚拟内存 + x86-64 子集解释器
│   ├── panopt-analysis/             # 有界解析、规则、打分、能力映射
│   ├── panopt-os/                   # loader / ABI / 环境 / 轨迹 / 合成样本
│   ├── panopt-sdk/                  # 门面 + coverage + C ABI 实现 + sandbox + isolation + CLI + 集成测试
│   └── panopt-capi/                 # C ABI 动态库门面（cdylib）
└── README.md
```

## 许可

本工作区代码 MIT OR Apache-2.0。接入 GPL 组件（Unicorn / Qiling / Sogen / CAPEv2）时，
按工程篇 §10 与 `THIRD_PARTY.md` 的边界处理：**自用/内部/开源分发无负担，闭源对外分发时义务会回来。**
当前零外部 crate 依赖，主产物可闭源分发。
