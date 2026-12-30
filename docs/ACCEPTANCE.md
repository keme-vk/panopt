# PANOPT · 验收 Checklist

> 配套：[第五篇《长期工作计划与验收标准》](../../panopt-longterm-plan.html) §4（AC-01~AC-71）与 §3（M0–M4）。
> 本文件是「阶段验收会 / 季度 M 级评审」逐条签字的载体。每条都有**可执行的判定**，
> 不写「基本完成」「大致达标」这类无法签字的表述。

## 快速自检（本地一条命令）

```bash
cd panopt-sdk
cargo fmt --all -- --check                                  # AC-25
cargo clippy --workspace --all-targets -- -D warnings       # AC-25
cargo test --workspace --all-targets                        # AC-01~29（debug）
cargo test --workspace --all-targets --release              # AC-26（release 一致）
cargo test -p panopt-sdk --test ledger                      # Gate 3j（准入账本 6 条）
cargo test -p panopt-sdk --test audit                        # Gate 3m（审计链端到端 1 条）
cargo test -p panopt-sdk --lib audit::                       # Gate 3m（审计链单测 6 条）
cargo test -p panopt-cpu --lib replay::                      # Gate 3k（PFBT 见证后端 5 条）
cargo run -q -p panopt-sdk --bin panopt -- cpu-diff --emit-foreign > /tmp/witness.pfbt
cargo run -q -p panopt-sdk --bin panopt -- backend-verify --trace /tmp/witness.pfbt --case mov_add_halt
cargo test --test golden                                    # AC-12/13/14/16
cargo test --test sandbox                                   # AC-09/10
cargo test --test isolation                                 # AC-11（18 条，含 REG-007/008 锚点）
cargo test -p panopt-sdk --lib isolation::                  # AC-11（策略 / BPF / 只读根 / fd 写单测，35 条，含 REG-006/009 锚点）
cargo test --test isolation readonly_root                   # Gate S6.4（只读根专项，3 条）
cargo test --test isolation harden                          # Gate S6.5（写家族 fd 收口专项，3 条）
cargo build --release -p panopt-capi                        # AC-28 C ABI 符号
cargo run -q -p panopt-sdk --bin panopt -- isolation-probe  # 复核「默认路径无隔离」
cargo run -q -p panopt-sdk --bin panopt -- isolate samples/injection_windows.exe --strict-isolation
cargo run -q -p panopt-sdk --bin panopt -- isolate samples/injection_windows.exe --strict-isolation --readonly-root
cargo run -q -p panopt-sdk --bin panopt -- isolate samples/injection_windows.exe --strict-isolation --harden-writes
```

## 逐条签字表

| 编号 | 标准（摘要） | 判定 | M2 状态 |
|---|---|---|---|
| AC-01 | PE/ELF 32/64 有界解析、畸形不 panic | `format` 单测 + 随机畸形回归 | ✅ |
| AC-02 | 同宿主 PE 与 ELF 双向跑通 | `both_guest_oses_are_emulated_on_this_host` | ✅ |
| AC-03 | 写后执行 dump 含 `MZ`/`\x7fELF` | `panopt dump` + golden | ✅ |
| AC-04 | 注入样本 malicious/T1055/证据链 3/exit 2 | CLI 冒烟 + `GOLDEN[2]` | ✅ |
| AC-05 | trace → replay → 跨平台规则命中 | `replay_restores_norm_tags...` | ✅ |
| AC-06 | 干净样本走快路径、零模拟 | `fast_path_skips_emulator...`（panic 后端） | ✅ |
| AC-07 | 256 组随机畸形 + 全截断前缀不 panic | `engine_never_panics_*` | ✅ |
| AC-08 | 单节 64 MiB / 页表 256 MiB 等 DoS 上限 | `memory`/`format` 单测 + 复杂度护栏 | ✅ |
| AC-09 | worker 超时 kill、父进程存活 | `timeout_kills_long_worker_and_parent_stays_usable` | ✅ |
| AC-10 | 子进程退出码归一、不吞不伪装 | `child_incomplete_exit_is_preserved_not_swallowed` | ✅ |
| AC-11 | **OS 级沙箱 + 断网 + 崩溃注入** | `cargo test --test isolation`（18 条，含 REG-007/008）、`cargo test -p panopt-sdk --lib isolation::`（35 条，含 REG-006/009）、`cargo test --test isolation readonly_root`（3 条）、`cargo test --test isolation harden`（3 条）、`panopt isolate --strict-isolation`、`panopt isolate --strict-isolation --readonly-root`、`panopt isolate --strict-isolation --harden-writes`、`panopt isolation-probe`、`panopt drill-crash`；CI Gate S6.2 / S6.3 / S6.4 / S6.5 | ⚠️ **0.6.0 仍部分达成**：断网 / **写打开拦截** / **`setuid` 降权** / **fd CLOEXEC 收口** / rlimit / 禁提权 / 崩溃注入（§10 / §11），0.5.0 落地**可选**只读根（三条独立证据，§12），0.6.0 落地**可选**写家族 fd≥3 收口（独立 `fd_write_errno` 证据，§13）；**仍缺** Windows AppContainer / Job Object、外层 VM / gVisor，`fd 0/1/2` 仍可写 → H2 Exit 才转 ✅（见 `isolation::KNOWN_GAPS`、ADR 0003 / 0004 / 0005 与第五篇 §10–§13） |
| AC-12 | 同输入两次逐字节一致 | `same_input_yields_byte_identical_output` | ✅ |
| AC-13 | 12 条黄金指纹零漂移 | `golden_traces_match_committed_baseline` | ✅ |
| AC-14 | 指纹对篡改敏感 | `fingerprint_is_sensitive_to_trace_and_verdict_tampering` | ✅ |
| AC-15 | 批量与串行逐字节一致 | `batch_scan_preserves_order_across_all_fixtures` | ✅ |
| AC-16 | 指令/事件/轨迹/dump/时间/内存确定性上界 | `deterministic_complexity_stays_within_declared_bounds` | ✅ |
| AC-17 | release 吞吐有基线 | `panopt bench` + CI G7 | ✅ |
| AC-18 | 墙钟阈值不 flaky | 以 AC-16 为主门禁，墙钟仅观测 | ⚠️ 取舍（R15） |
| AC-19 | 证据链可展开到 `seq` | `real_backend_produces_cape_json_and_evidence_chain` | ✅ |
| AC-20 | 模拟事件一律 `attempted` | `emulation_events_are_attempted_not_observed` | ✅ |
| AC-21 | 执行不完整绝不报 clean | `incomplete_analysis_never_reports_clean_for_any_fixture` | ✅ |
| AC-22 | API 覆盖率必显且降置信 | `coverage_drops_with_unimplemented_calls` | ✅ |
| AC-23 | 单 API 不定罪 | `rule_compile_rejects_single_event_rules` | ✅ |
| AC-24 | verdict 并列标签/ATT&CK/MBC/证据/置信/覆盖率 | `verdict_carries_labels_and_evidence_not_just_a_number` | ✅ |
| AC-25 | fmt 零 diff、clippy 零告警 | CI G1/G2 | ✅ |
| AC-26 | debug 与 release 行为一致 | CI G4 | ✅ |
| AC-27 | 许可清单与 GPL 边界成文 | `THIRD_PARTY.md` + CHANGELOG | ✅ |
| AC-28 | 契约 ADR、版本可追溯、golden diff 评审 | ADR 0001 + `GOLDEN` 注释 + PR 流程 | ✅ |
| AC-29 | **单次判定可复核审计链** | `cargo test -p panopt-sdk --lib audit::`（6 条）+ `--test audit`（1 条）+ CLI `audit --export/--verify/--replay`；证据篡改与换样本回放必须退出 3；缓存报告不得作为审计源 | ✅（自洽 + 回放一致；**非签名、非检出率**） |
| AC-30 | **导出入口点真实 RVA**（0.22.0 / WP3.5） | `cargo test -p panopt-os --lib loader::` + `cargo test -p panopt-sdk --test entrypoints`；导出地址必须 ≠ 主入口、全入口点遍历必须捕获导出里的注入链、只跑主入口时进程事件必须为 0；`rva=0` 与越界 RVA 不执行且留 note；golden 保持 12 条 | ✅（**有界遍历；WP3.5 整体未达成**） |
| AC-31 | **规则 Detection as Code**（0.23.0 / WP3.3 / R12） | `cargo test -p panopt-sdk --lib ruleset::`（19 条）+ `--test ruleset`（10 条）+ `--bin panopt rules_cli`；规则集指纹必须等于固化基线 `ec73e75f…dd98`、字段与顺序任一改动必须改指纹、`to_text(parse(t))` 必须逐字节往返；内置规则集必须零 lint 发现；单事件规则必须被 lint 拒 **且** `Engine::with_ruleset` 拒绝 **且** `replay` fail-closed；识别面外的名字必须报 `R-UNKNOWN-NAME`；删掉 `process_injection_chain` 必须判为漂移且两条 injection 样本 `malicious → clean`；覆盖度报表必须自带「不是检出覆盖」note | ✅（**技术底座；规则集常态运营属 M4**） |
| AC-32 | **全入口点收口**（0.24.0 / WP3.5） | `cargo test -p panopt-analysis --lib format::` + `cargo test -p panopt-os --lib loader::` + `cargo test -p panopt-sdk --test full_entrypoints` + Gate 3p；规范 VA 写法的 TLS 回调必须解析出来并归一化为 RVA（0.23.0 及之前是 0 个）；转发器必须被识别、记录目标且**绝不进入口点列表**；`n_funcs > n_names` 时无名导出必须被枚举；只跑主入口时 TLS 负样本必须 0 进程事件；转发器 RVA 必须真的落在导出目录内；枚举必须走 `AddressOfFunctions`；0.22.0 的导出真实 RVA 修复不得回退；golden 保持 12 条 | ✅（**有界遍历；转发器链不追到目标 DLL**） |
| AC-33 | **环境欺骗可观测性与 triage 绕过**（0.25.0 / WP3.5） | `cargo test -p panopt-os --lib emulation::` + `cargo test -p panopt-sdk --test environment_spoof`（11 条）+ `cargo test -p panopt-sdk --test golden disclosure_change` + Gate 3q；固有编造必须打 `spoofed:builtin` 标签 + 计入 `Report.spoofed_builtin_events` + notes 主动披露（0.24.0 三样都没有）；`return_override` 按「是否显式指定」计数，覆盖值等于原值也要留痕；**同一份字节在两种 spoof 下必须给出两种判定**；条件性样本必须含真实 `TEST`/`JNZ` 且两分支事件数不同；3 导入与 4 导入的同一段注入链必须判定一致（阈值不得回退到 3）；`force_emulate` 必须绕过静态 triage；单纯的环境探测不得定罪；披露增强不得改变判定 | ✅（**阈值 8 仍是魔法数字；`force_emulate` 是研究开关而非默认值**） |
| AC-34 | **入口点调用约定：参数语义、返回地址哨兵、伪 PEB 移除**（0.26.0 / WP3.5） | `cargo test -p panopt-os --lib loader::` + `cargo test -p panopt-sdk --test entrypoint_abi`（10 条）+ `cargo test -p panopt-sdk --test golden calling_convention_disclosure` + Gate 3r；TLS 回调必须按规范签名传参（`DllHandle`=映像基址 / `Reason`=`DLL_PROCESS_ATTACH` / `Reserved`=NULL），参数全零时条件分支必须走错（退回验证）；以 `ret` 结尾的入口点必须 `stop_reason=halted` 且 `complete=true`，不得 `cpu_fault` / `incomplete`；主入口点必须无参数且不得残留伪 PEB（`RDX==0`）；导出函数实参未知必须按零传递并披露；Linux `RSP` 必须仍指向 `argc=1`（不得压返回地址）；调用约定与哨兵必须在 notes 披露；披露增强不得改变 12 条 golden 判定；`.github/workflows/*.yml` 必须整文件 YAML 可解析 | ✅（**导出函数实参仍未知；`DllMain` 未与导出区分；PEB/TEB 未建模**） |
| AC-35 | **x86 指令覆盖补齐与未实现 opcode 报表**（0.27.0 / WP3.7） | `cargo test -p panopt-cpu --test opcode_coverage`（27 条）+ Gate 3s；`LEAVE`/`LOOP*`/`PUSHF`/`POPF`/串操作+`REP`/`XCHG`/`MOVSXD`/`MOVSX`/`BSWAP`/`IMUL`/`MUL`/`DIV`/`IDIV`/`SETcc`/`CMOVcc`/`BT`组/`BSF`/`BSR`/`TEST r8,imm8` 必须按 x86-64 语义执行；`leave;ret` 必须正常返回；`DIV`/`IDIV` 除零必须 fail-closed；`REP` 必须逐元素扣 fuel（`RCX=u64::MAX` 不得单步跑完）；未实现 opcode 必须进结构化报表、已实现的不许进；报表不写 notes（golden 判定零变化）；12 条 golden 判定逐字段零变化 | ✅（**x87/SSE/AVX、`ENTER`、新 opcode 未接入 PFBT 差分 case 已由 0.28.0 / AC-36 消掉；PF/AF 标志未建模由 0.29.0 / AC-37 消掉**） |
| AC-36 | **新 opcode 接入 PFBT v1 真后端差分**（0.28.0 / WP3.7 延续） | `cargo test -p panopt-cpu --lib differential:: -- --nocapture` + `--lib foreign::` + Gate 3h；`panopt cpu-diff --emit-cases` 必须输出 41 个 case 且 17 个新 opcode case 全部在册；Unicorn 2.1.4 独立进程导出的 PFBT v1 必须语义档 41/41 相等（`diffs:0` / `equal:true`）；严格档 `--classify` 必须 `needs_review:0` / `accepted:true`（685 处全 KnownNoise）；篡改 RIP 与篡改 `bswap_rax` RAX 必须各自 `accepted:false`、退出 1（两条断言各自从干净副本出发）；前缀指令（REP/REX/0x66）step 归一化只改观测粒度、不改寄存器/内存结果；12 条 golden 判定逐字段零变化 | ✅（**PUSHF/POPF 仍未纳入真后端差分；Unicorn 仍是离线桥、非实时接管；严格档归档是规则分类、非逐条人工审阅**） |
| AC-37 | **ALU 标志语义修复与真后端差分**（0.29.0 / WP3.7 延续） | `cargo test -p panopt-cpu --test opcode_coverage`（35 条）+ `--lib differential::` + Gate 3h；`alu_apply` 必须在有符号溢出时置 OF（`SETO` 可物化）、`SBB` 借位判定必须计入输入 CF（`a < b + CF`）、必须置 PF（低 8 位偶校验，`JP`/`JNP` 可用）与 AF（低 4 位进位/借位）；逻辑运算清 CF/OF/AF；`panopt cpu-diff --emit-cases` 必须输出 46 个 case 且 5 个 ALU 标志 case 全部在册；语义档 46/46 相等、严格档 793 处全 KnownNoise；篡改 `add_overflow_seto` 的 RDX 物化值必须 `accepted:false`；源级退回验证（OF 改回旧行为 + SBB 判据改回 `a<b`）必须让两条单测变红；12 条 golden 判定逐字段零变化 | ✅（**AF 无直接 SETcc、未纳入 PFBT 差分；PUSHF/POPF 因真 RFLAGS 恒 1 位与 IF 位仍未纳入；Unicorn 仍是离线桥**） |
| AC-38 | **LAHF/SAHF 物化 AF 与 PUSHF/POPF 接入真后端差分**（0.30.0 / WP3.7 延续） | `cargo test -p panopt-cpu --test opcode_coverage`（39 条）+ `--lib differential::` + `--lib conclusions::` + Gate 3h；单字节 `LAHF`(0x9f)/`SAHF`(0x9e) 必须按 `SF:ZF:0:AF:0:PF:1:CF` 布局往返（bit1 恒 1、bit3/5 恒 0），AF 的低 4 位进位/借位必须能经 AH 物化进差分；语义档仅对 `pushf_popf_lahf` 归一化栈页摘要，其它 case 的页内容差异不得放行；`panopt cpu-diff --emit-cases` 必须输出 50 个 case 且 4 个新 case 全部在册；语义档 50/50 相等、严格档 902 处全 KnownNoise；篡改 `af_carry_lahf` 的 AH bit4 必须 `accepted:false`；12 条 golden 判定逐字段零变化 | ✅（**严格档归档是规则分类、非逐条人工审阅；Unicorn 仍是离线桥；WP3.7 整体仍未达成**） |
| AC-39 | **ENTER 栈帧指令与真后端差分**（0.31.0 / WP3.7 延续） | `cargo test -p panopt-cpu --test opcode_coverage`（43 条）+ `--lib differential::` + Gate 3h；单字节 `0xC8` 必须按 Intel 伪代码实现 64 位栈帧：`nesting=0` 等价于 `push rbp; mov rbp,rsp; sub rsp,imm16` 且不压 frameTemp，`nesting>0` 逐层复制 `[RBP-8]` 并压 frameTemp，`imm8 & 0x1f`、`frameSize` 零扩展 imm16，失败即 `Step::Fault`；`0F C8..CF` 的 BSWAP 不得被误认；`panopt cpu-diff --emit-cases` 必须输出 54 个 case 且 4 个 ENTER case 全部在册；语义档 54/54 相等、严格档 954 处全 KnownNoise；篡改 `enter_level0_frame` 的 RBP 必须 `accepted:false`；`ENTER; LEAVE` 必须完整恢复 RSP/RBP；12 条 golden 判定逐字段零变化 | ✅（**严格档归档是规则分类、非逐条人工审阅；Unicorn 仍是离线桥；WP3.7 整体仍未达成**） |
| AC-41 | **SSE2 整数逻辑、减法与相等比较**（0.33.0 / WP3.7 延续） | `cargo test -p panopt-cpu --test opcode_coverage`（52 条）+ `--lib differential::` + `--lib foreign::` + Gate 3h；`PAND`(66 0F DB)/`PANDN`(66 0F DF，语义为 `~dest & src`)/`POR`(66 0F EB) 必须按 128 位逐位逻辑执行，`PSUBW`(66 0F F9)/`PSUBD`(66 0F FA) 必须按 8×16 / 4×32 位 lane 各自 wrapping 减且不得跨 lane 借位，`PCMPEQD`(66 0F 76) 必须相等 lane 写全 1、不等写全 0；公共骨架必须先 mask lane 再回调，杜绝 128 位整体运算污染相邻 lane；`panopt cpu-diff --emit-cases` 必须输出 62 个 case 且 4 个新 case 全部在册；语义档 62/62 相等、严格档 1194 处全 KnownNoise；篡改 `sse2_psubd_lanes` 的 XMM0 lane1 必须 `accepted:false`；12 条 golden 判定逐字段零变化 | ✅（**x87/AVX/SSE 浮点、`PADDQ`/`PSUBQ`、饱和整数仍未实现；严格档归档是规则分类、非逐条人工审阅；Unicorn 仍是离线桥；WP3.7 整体仍未达成**） |
| AC-42 | **SSE2 64 位整数与移位 lane 语义**（0.34.0 / WP3.7 延续） | `cargo test -p panopt-cpu --test opcode_coverage`（60 条）+ `--lib differential::` + `--lib foreign::` + Gate 3h；`PADDQ`(66 0F D4)/`PSUBQ`(66 0F FB) 必须按 2×64 位 lane 各自 wrapping 加/减且进位借位不跨 lane；`PSLLW/D/Q`(66 0F F1/F2/F3 /r 与 66 0F 71/72/73 /6 ib)、`PSRLW/D/Q`(66 0F D1/D2/D3 /r 与 /2 ib)、`PSRAW/D`(66 0F E1/E2 /r 与 /4 ib) 必须按 lane 宽度移位，count 超界整 lane 归零，算术右移按符号位饱和；`panopt cpu-diff --emit-cases` 必须输出 67 个 case 且 5 个新 case 全部在册；语义档 67/67 相等、严格档 1370 处全 KnownNoise；篡改 `sse2_qword_shifts` 的 XMM0 lane1 必须 `accepted:false`；12 条 golden 判定逐字段零变化 | ✅（**x87/AVX/SSE 浮点与饱和整数仍未实现；寄存器计数移位形式虽已实现但 Unicorn 2.1.4 桥不可作其真后端证据，差分改用立即数形式；严格档归档是规则分类、非逐条人工审阅；Unicorn 仍是离线桥；WP3.7 整体仍未达成**） |
| AC-40 | **SSE2 最小可用子集与 XMM 逐位差分**（0.32.0 / WP3.7 延续） | `cargo test -p panopt-cpu --test opcode_coverage`（48 条）+ `--lib differential::` + `--lib foreign::` + Gate 3h；`Cpu.xmm: [u128;16]` 必须纳入 `BackendState`，`MOVDQU`(F3 0F 6F)/`PXOR`(0F EF)/`PADDD`(0F FE)/`PADDW`(0F FD)/`MOVD`(66 0F 7E) 必须按 lane 语义执行——PADDD 为 4×32 位、PADDW 为 8×16 位各自 wrapping 加、互不进位（`ffffffff+1→0`，不得误用 0xFD 当 PADDD）；XMM 必须逐位进入严格档与语义档比较，`DiffKind::Xmm` 归 `NeedsReview`；PFBT v1 `STATE` 增 `xmm=` 字段且缺省全 0 向后兼容；`panopt cpu-diff --emit-cases` 必须输出 58 个 case 且 4 个 SSE case 全部在册；语义档 58/58 相等、严格档 1058 处全 KnownNoise；篡改 `sse2_paddd_lanes` 的 XMM0 必须 `accepted:false`；12 条 golden 判定逐字段零变化 | ✅（**x87/AVX/SSE 浮点仍未实现；`MOVDQA` 差分用 `MOVDQU` 等价验证；严格档归档是规则分类、非逐条人工审阅；Unicorn 仍是离线桥；WP3.7 整体仍未达成**） |
| AC-43 | **SSE2 饱和整数加减 lane 语义**（0.35.0 / WP3.7 延续） | `cargo test -p panopt-cpu --test opcode_coverage`（65 条）+ `--lib differential::` + `--lib foreign::` + Gate 3h；`PADDSB`(66 0F EC)/`PADDSW`(66 0F ED) 必须按 16×8 / 8×16 位**有符号** lane 饱和加并钳制到补码上下界，`PADDUSB`(66 0F DC)/`PADDUSW`(66 0F DD) 按无符号 lane 饱和加到 `0xff`/`0xffff`，`PSUBSB`(66 0F E8)/`PSUBSW`(66 0F E9)/`PSUBUSB`(66 0F D8)/`PSUBUSW`(66 0F D9) 对应饱和减；钳制绝不跨 lane、有符号与无符号上下界必须区分；`panopt cpu-diff --emit-cases` 必须输出 72 个 case 且 5 个新饱和 case 全部在册；语义档 72/72 相等、严格档 1610 处全 KnownNoise；篡改 `sse2_saturate_high_lanes` 的高位 16 位 lane（bit96）必须 `accepted:false`；12 条 golden 判定逐字段零变化 | ✅（**x87/AVX/SSE 浮点、SSE2 饱和乘/打包仍未实现；严格档归档是规则分类、非逐条人工审阅；Unicorn 仍是离线桥；WP3.7 整体仍未达成**） |
| AC-44 | **SSE2 整数乘法与 min/max lane 语义**（0.36.0 / WP3.7 延续） | `cargo test -p panopt-cpu --test opcode_coverage`（68 条）+ `--lib differential::` + `--lib foreign::` + Gate 3h；`PMULLW`(66 0F D5)/`PMULHW`(66 0F E5) 必须按 8×16 位**有符号** lane 相乘并分别取低/高 16 位（高位按算术右移），`PMINUB`(66 0F DA)/`PMAXUB`(66 0F DE) 按 16×8 位无符号 lane 取极值，`PMINSW`(66 0F EA)/`PMAXSW`(66 0F EE) 按 8×16 位有符号 lane 取极值；`exec_xmm_lane_op` 必须在写回前把闭包结果 mask 到 lane 宽度，乘法 32 位乘积不得溢出污染相邻 lane；`panopt cpu-diff --emit-cases` 必须输出 75 个 case 且 3 个新 case 全部在册；语义档 75/75 相等、严格档 1754 处全 KnownNoise；篡改 `sse2_mul_low_high` 的高位 lane（bit96）必须 `accepted:false`；12 条 golden 判定逐字段零变化 | ✅（**x87/AVX/SSE 浮点、SSE2 饱和乘/打包、`PMULUDQ` 仍未实现；严格档归档是规则分类、非逐条人工审阅；Unicorn 仍是离线桥；WP3.7 整体仍未达成**） |
| AC-45 | **SSE2 打包窄化 lane 语义**（0.37.0 / WP3.7 延续） | `cargo test -p panopt-cpu --test opcode_coverage`（71 条）+ `--lib differential::` + `--lib foreign::` + Gate 3h；`PACKSSWB`(66 0F 63) 必须把 8×16 位有符号 lane 饱和到 8 位 `[-128,127]`，`PACKUSWB`(66 0F 67) 按有符号解释后钳到无符号 `[0,255]`（负数归零，非对无符号取 min），`PACKSSDW`(66 0F 6B) 把 4×32 位有符号 lane 饱和到 16 位；结果**低半来自目的 reg、高半来自源 rm**，用独立 `exec_xmm_pack_op` 骨架且与等宽 lane 骨架分离；`panopt cpu-diff --emit-cases` 必须输出 77 个 case 且 2 个新 PACK case 全部在册；语义档 77/77 相等、严格档 1850 处全 KnownNoise；篡改 `sse2_pack_wb` 的高半（bit96，来自源 rm）必须 `accepted:false`；12 条 golden 判定逐字段零变化 | ✅（**x87/AVX/SSE 浮点、SSE2 饱和乘、`PMULUDQ`、PUNPCK/SHUF 仍未实现；严格档归档是规则分类、非逐条人工审阅；Unicorn 仍是离线桥；WP3.7 整体仍未达成**） |
| AC-46 | **SSE2 PUNPCK 交错 lane 语义**（0.38.0 / WP3.7 延续） | `cargo test -p panopt-cpu --test opcode_coverage`（75 条）+ `--lib differential::` + `--lib foreign::` + Gate 3h；`PUNPCKLBW`(66 0F 60)/`PUNPCKLWD`(66 0F 61)/`PUNPCKLDQ`(66 0F 62)/`PUNPCKLQDQ`(66 0F 6C) 必须取两源**低 64 位**按 8/16/32/64 位 lane 交错，`PUNPCKHBW`(66 0F 68)/`PUNPCKHWD`(66 0F 69)/`PUNPCKHDQ`(66 0F 6A)/`PUNPCKHQDQ`(66 0F 6D) 取两源**高 64 位**；目的 reg 元素写偶数 lane、源 rm 元素写奇数 lane，用独立 `exec_xmm_unpack_op` 骨架且与等宽/打包骨架分离；`panopt cpu-diff --emit-cases` 必须输出 81 个 case 且 4 个新 case 全部在册；语义档 81/81 相等、严格档 2042 处全 KnownNoise；篡改 `sse2_punpck_high_bw_wd` 的奇数 lane（bit8，来自源 rm）必须 `accepted:false`；12 条 golden 判定逐字段零变化 | ✅（**x87/AVX/SSE 浮点、SSE2 饱和乘、`PMULUDQ`、SHUF/PSHUFD 洗牌仍未实现；严格档归档是规则分类、非逐条人工审阅；Unicorn 仍是离线桥；WP3.7 整体仍未达成**） |
| AC-47 | **SSE2 洗牌与 PMULUDQ 语义**（0.39.0 / WP3.7 延续） | `cargo test -p panopt-cpu --test opcode_coverage`（79 条）+ `--lib differential::` + `--lib foreign::` + Gate 3h；`PMULUDQ`(66 0F F4) 必须按 2×64 位 lane 取两源**低 32 位**无符号乘得 64 位（不得把高 32 位乘进去）；`PSHUFD`(66 0F 70 ib8) 必须按 imm8 每 2 位选**源 rm**的 dword（源是 rm 不是目的 reg）；`SHUFPS`(0F C6 ib8) 低 2 dword 取**目的 reg**、高 2 dword 取**源 rm**（与 PSHUFD 相反）；`PSHUFB`(66 0F 38 00) 逐字节查表：mask 第 i 字节 bit7→清零，否则 `(mask[i]&0x0F)` 取目的 reg 字节；各用独立骨架 `exec_xmm_pmuludq`/`exec_xmm_pshufd`/`exec_xmm_shufps`/`exec_xmm_pshufb`；`0F 38` 二级转义未实现 opcode 必须显式 Fault；`panopt cpu-diff --emit-cases` 必须输出 85 个 case 且 4 个新 case 全部在册；语义档 85/85 相等、严格档 2234 处全 KnownNoise；篡改 `sse2_pshufd` 的 lane3（bit96）必须 `accepted:false`；12 条 golden 判定逐字段零变化 | ✅（**x87/AVX/SSE 浮点、SSE2 饱和乘、`PSHUFLW`/`PSHUFHW`/`PSHUFW` 仍未实现；`0F 38` 只实现 00；严格档归档是规则分类、非逐条人工审阅；Unicorn 仍是离线桥；WP3.7 整体仍未达成**） |
| AC-48 | **CLI 覆盖率收口与常驻后端可行性登记**（0.40.0） | `cargo test --workspace --all-targets`（**528** 条，bin `panopt` 21→28）+ `cargo llvm-cov --workspace --all-targets`；`src/bin/panopt.rs` 行覆盖必须 ≥ 85%（0.39.0 基线 61.79% → 实测 **91.25%**，区域 89.49%）、全工作区 ≥ 80%（实测 **90.85% 区域 / 90.74% 行**）；7 条 CLI 分族测试必须在册并钉死三条边界：`persistence_windows.exe` 的 `cmd_report` 是 **1（suspicious）** 而非 0（另加 `clean_windows.exe → 0` 对照）、`corpus --generate 4 --seed 2` 与 8 条 samples 不匹配时 `--verify` 必须 exit 3（负例）、`cmd_isolate` 在 `cargo test` 下只断言 `--readonly-root`/`--harden-writes` 单独出现返回 **64**（真子进程路径留给 `tests/sandbox.rs`/`tests/isolation.rs`）；ADR 0039 的常驻后端探测必须按实测登记：case 级 **6181 µs/次**（P50 4933）、step 级 **2053 µs/往返** → **case 级可行、step 级不可行**、语义 **85/85 逐字节相等**（`rdtsc_cpuid` 为既有已知噪声，`semantic_volatile_regs` 归一化）、**不把常驻后端接入默认路径**（`CpuBackend::step` 契约零改动）；12 条 golden 判定逐字段零变化、`golden_digest=0x34c07b816b4d3943`；发布点版本三处一致（Cargo / CLI / `PANOPT-REL1` = **0.40.0**） | ✅（**只探测不接入：常驻后端未进任何默认路径或 SDK 主产物；覆盖率 ≠ 无缺陷证明；87% 行不等于每条错误消息都被断言；WP3.7 整体仍未达成；M3 仍停在 3/8；AC-11 ⚠️**） |
| AC-49 | **SSE2 16 位洗牌 PSHUFLW / PSHUFHW**（0.41.0 / WP3.7 延续） | `cargo test --workspace --all-targets`（**532** 条）+ `--lib differential::` + `--lib foreign::` + `--test opcode_coverage` + Gate 3h；`exec_0f` 必须新增 `rep: u8` 参数并按前缀分派 0x70：`F2` = `PSHUFLW`、`F3` = `PSHUFHW`、`66` = `PSHUFD`、无前缀 0F 70 是 MMX `PSHUFW` → 必须显式 Fault（0.40.0 的 `F2/F3 0F 70` 会被静默当成 PSHUFD 执行，是真实语义缺口）；新增 `exec_xmm_pshuf_w(high)` 专用骨架（16 位 word 粒度、源 = rm、**未洗的那一半也取源 rm 的原位**——0.41.0 探针以 6 组 imm 12/12 印证）；`panopt cpu-diff --emit-cases` 必须输出 87 个 case 且 2 个新 case（`sse2_pshuflw`/`sse2_pshufhw`）全部在册；语义档 **87/87 相等**、严格档 `--classify` **2330 处全 KnownNoise** / `needs_review:0` / `accepted:true`；新增 d26（翻转 16 位 word2 的 bit32，语义档必须指认 `xmm[0]`）与 CI Gate 3h **第 14 条篡改断言**（`sse2_pshuflw` 的 bit32 → `accepted:false`）；`opcode_coverage` 79→**82**；12 条 golden 逐字段零变化、`golden_digest=0x34c07b816b4d3943` | ✅（**`PSHUFW`（MMX）不做且显式 Fault；`PSHUFLW`/`PSHUFHW` 无内存源变体单独测试（复用 `read_xmm` 已覆盖）；仍不实现 x87/AVX/FMA/SSE 浮点（注：SSE2 并没有饱和乘）；Unicorn 仍是离线桥；WP3.7 整体仍未达成；M3 仍停在 3/8；AC-11 ⚠️**） |
| AC-50 | **SSE2 字节/字补齐**（0.42.0 / WP3.7 延续） | `cargo test --workspace --all-targets`（**539** 条）+ `--lib differential::` + `--test opcode_coverage`（88 条）+ Gate 3h；`PADDB`(66 0F FC)/`PSUBB`(F8)/`PCMPEQB`(74)/`PCMPEQW`(75)/`PCMPGTB`(64)/`PCMPGTW`(65)/`PCMPGTD`(66)/`PMULHUW`(E4) 必须按 lane 语义执行：加减逐字节回绕不跨 lane、相等比较写 lane 全 1/全 0、`PCMPGT*` 按**有符号**、`PMULHUW` 按**无符号**取高 16 位且与 `PMULHW` 同输入结果不同；8 个 opcode 全部复用 `exec_xmm_lane_op` 不加新骨架；`sse2_addsub_bytes`/`sse2_cmp_eq_gt` 2 个 case 必须在册（case 87→**89**）；语义档 89/89 相等、严格档 **2426 处全 KnownNoise** / `needs_review:0` / `accepted:true`；新增 d27（byte1 bit8）与第 15 条篡改断言（`sse2_addsub_bytes` bit8 → `accepted:false`）；探针 16/16 印证且期望值由独立 Python 计算器推导；12 条 golden 逐字段零变化 | ✅（**差分是代表性覆盖（4 条进 case、8 条进 opcode_coverage）；仍不实现 x87/AVX/FMA/SSE 浮点；Unicorn 仍是离线桥；WP3.7 整体仍未达成；M3 仍停在 3/8；AC-11 ⚠️**） |
| AC-51 | **SSE2 跨 lane 归约与平均**（0.43.0 / WP3.7 延续） | `cargo test --workspace --all-targets`（**543** 条）+ `--lib differential::` + `--test opcode_coverage`（91 条）+ Gate 3h；`PMADDWD`(F5) 8×i16 两两相乘求和成 4×32 位且回绕非饱和、`PSADBW`(F6) 16×u8 绝对差每 8 个累加成 2×64 位、`PAVGB`(E0)/`PAVGW`(E3) `(a+b+1)>>1`（0xff+0xff+1 仍 0xff）；新增 `exec_xmm_reduce_op` 骨架；2 个 case（`sse2_pmaddwd_psadbw`/`sse2_pavg_bw`）在册（89→**91**）；语义档 91/91 相等、严格档 **2522 处全 KnownNoise**；d28（bit64）与第 16 条篡改断言；12 条 golden 零变化 | ✅（**差分是代表性覆盖；仍不实现 x87/AVX/FMA/SSE 浮点；Unicorn 仍是离线桥；WP3.7 整体仍未达成；M3 仍停在 3/8；AC-11 ⚠️**） |
| AC-52 | **SSE2 XMM↔GPR 与整数表清表**（0.44.0 / WP3.7 延续） | `cargo test --workspace --all-targets`（**549** 条）+ `--test opcode_coverage`（96 条）+ Gate 3h；`SHUFPD`/`PSLLDQ`/`PSRLDQ`/`PMOVMSKB`/`MOVMSKPS`/`MOVMSKPD`/`PEXTRW`/`PINSRW` 全部按探针语义执行；32 位 GPR 写必须清高 32 位、`0F 50` 无前缀是合法 MOVMSKPS、`0F C4/C5` 无前缀（MMX）必须显式 Fault；3 个 case（91→**94**）；语义档 94/94、严格档 **2646 处全 KnownNoise**；d29 翻 RAX bit7、CI 第 17 条；12 条 golden 零变化 | ✅（**SSE2 整数表已清表；仍不实现 x87/AVX/FMA/SSE 浮点（WP3.7 未达成）；Unicorn 仍是离线桥；M3 仍停在 3/8；AC-11 ⚠️**） |
| AC-53 | **确定性 / fail-closed / fuel 审计**（0.45.0 / WP2.7 延续） | `cargo test --workspace --all-targets`（**551** 条）+ `--test opcode_coverage`（98 条）+ Gate 3h；9 处 `HashMap`/`HashSet` 逐处判定无一处迭代进入 JSON 顺序（零缺陷）、142 处 `Exec::Fault` 抽样五类分类正确（未实现进报表、MMX/截断/UD2 不进）且补 MMX 不污染报表负例、fuel 每 step 扣 1（SSE/REP 不漏不重）且 fuel=1 fail-closed；2 条审计锚点测试；94 case 与严格档 **2646 处全 KnownNoise** 不变；12 条 golden 零变化 | ✅（**三项审计零缺陷、如实不虚构 REG-012；仍不实现 x87/AVX/FMA/SSE 浮点；Unicorn 仍是离线桥；WP3.7 整体未达成；M3 仍停在 3/8；AC-11 ⚠️**） |
| AC-54 | **常驻批级接口候选设计**（0.46.0 / 只写设计不落地） | 零代码改动：`CpuBackend::step` 契约不变、默认路径仍 `Interpreted`、未接常驻后端；ADR 0045 必须在册并含批级契约草案（`run_case`/`run_batch`）、六条准入门槛（语义档 94/94 100% 相等、step 零改动、异常自动回退离线桥、volatile 归一化、零外部 crate、默认不启用）与「为何不接入默认路径」实测依据（case 级 6181 µs 可行 / step 级 2053 µs 出局 / 常驻整批 525 ms vs 一次性桥 562 ms）；测试数 551 / case 94 / 严格档 **2646 处全 KnownNoise** 全不变；12 条 golden 零变化 | ✅（**候选草案、未实施；仍不实现 x87/AVX/FMA/SSE 浮点；Unicorn 仍是离线桥；WP3.7 整体未达成；M3 仍停在 3/8；AC-11 ⚠️**） |
| AC-55 | **CLI 安全与质量收口（输入面）**（0.47.0） | `cargo test --workspace --all-targets`（**553** 条）+ `--lib audit::` + `--lib release::` + **Gate 3t**（CLI 端深层 JSON 必须 rc=64，不得 SIGABRT）；**输入面对同一类 DoS 的负例**：深层嵌套 JSON 曾致 `release --verify` / `audit --verify` **SIGABRT（栈溢出）**，修复后必须 `rc=64` + 「JSON 嵌套深度超过上限 64」；500 层数组/对象必被拒、64 层不触发上限（2 条回归锚点）；错误信息不再双前缀、usage case 数 85→94；截断 PE/极小输入/空文件/非 UTF-8 PFBT 均有界不 panic；94 case、严格档 **2646 处全 KnownNoise**、12 条 golden 全不变 | ✅（**引入 REG-012 栈溢出真缺陷并修复；仍不实现 x87/AVX/FMA/SSE 浮点；Unicorn 仍是离线桥；WP3.7 整体未达成；M3 仍停在 3/8；AC-11 ⚠️**） |
| AC-56 | **SSE 标量浮点（0.48.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**560** 条）+ `--test opcode_coverage`（102 条）+ `--test float_vectors`（2 条）+ Gate 3h 第 18 条 + Gate 5e；F3=SS / F2=SD 的 MOVSS/MOVSD + ADD/SUB/MUL/DIV/SQRT 共 12 opcode 形态按 Intel SDM 与 IEEE-754 执行；期望值来自 TestFloat 3e（BSD）权威表（ADR 0047）；MOVSS reg←reg 保留高 96 位、reg←mem 清零、标量运算只改低 lane、无前缀 Fault；差分 case 94→**96**、严格档 **2802** 处全 KnownNoise、d30 篡改断言 + CI 第 18 条；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：x87 / 打包浮点 / AVX / FMA 未做；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate**） |
| AC-57 | **SSE 打包浮点 + REG-013 修复（0.49.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**567** 条）+ `--test opcode_coverage`（108 条）+ `--test float_vectors`（2 条）+ Gate 3h 第 19 条 + Gate 5e；无前缀 PS / 66 前缀 PD 的 ADD/SUB/MUL/DIV/SQRT 共 10 opcode 形态按 Intel SDM 与 IEEE-754 执行（4×f32 / 2×f64 lane 隔离、支持 reg,m128、写满 128 位）；四路 mandatory-prefix 分派（F3 SS / F2 SD / 66 PD / 无前缀 PS）；SQRT 为单源（取源 rm，忽略目的旧值）并修复 **REG-013**（0.48.0 标量 SQRT 误用目的旧值，`xmm,xmm` 测试掩盖，本版补 `reg_013_scalar_sqrt_is_single_source` 反证）；显式 NaN 收口（真机 SSE 探针：源1优先、SNaN quiet、无效运算 indefinite）；2016 条 TestFloat 3e 期望值表逐条驱动打包与标量两条路径全位模式匹配（2016/2016 ×2）；无前缀 0F 10 MOVUPS 仍 Fault；差分 case 96→**98**（`sse_packed_float_ps/pd`）、严格档 **2802→2958** 处全 KnownNoise（+156）、d31 篡改断言（RBX=lane3 结果位）+ CI 第 19 条；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：x87 / 浮点比较极值逻辑 / AVX / FMA 未做；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate**） |
| AC-58 | **SSE 浮点位逻辑 + 极值（MIN/MAX）+ FVECT2（0.50.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**578** 条）+ `--test opcode_coverage`（116 条）+ `--test float_vectors_ext`（2 条）+ Gate 3h 第 20 条 + Gate 5e；`ANDPS/PD`/`ANDNPS/PD`/`ORPS/PD`/`XORPS/PD`（0F 54–57，无前缀 PS / 66 PD）整 128 位按位、`ANDN = ~dest & src`，NaN 按位传递不 quiet；带 F2/F3 前缀（含 `66+F3`）真机 #UD → 显式 Fault；`MINPS/PD/SS/SD` 与 `MAXPS/PD/SS/SD`（0F 5D/5F，四路 mandatory-prefix）任一源 NaN（含 SNaN）或两源均为 ±0 → 返回**源2（rm）原样位模式不 quiet**，等值返回源2，`min(-0,+0)=+0`、`max(+0,-0)=-0`；标量只写低 32/64 位、高 96/64 保留；支持 reg,reg 与 reg,m128/m32/m64；新增 `PANOPT-FVECT2` 期望值表 1024 条（Python SDM 规则 + 真机 SSE 探针 1024/1024 双源验证，FVECT1 2016 条 digest 不动）逐条驱动打包与标量两条路径（2048 次执行全匹配）；差分 case 98→**100**（`sse_fp_logic_minmax`、`sse_fp_minmax_scalar`）、严格档 **2958→3162** 处全 KnownNoise（+204）、d32 篡改断言（RBX=maxps lane0 结果位）+ CI 第 20 条；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：x87 / SSE 浮点比较转换搬移剩余 / AVX / FMA 未做；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate**） |
| AC-59 | **SSE 浮点比较（CMPPS/PD/SS/SD 8 谓词 + UCOMI/COMI 写 EFLAGS）+ FVECT2 谓词扩展（0.51.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**594** 条）+ `--test opcode_coverage`（129 条）+ `--test float_vectors_ext`（3 条）+ Gate 3h 第 21 条 + Gate 5e；`CMPPS/PD/SS/SD`（0F C2 + imm8，四路 mandatory-prefix）按 IEEE-754 compareQuiet 8 谓词（EQ/LT/LE/UNORD/NEQ/NLT/NLE/ORD）写 lane 全 1/全 0，真机忽略 imm8 bit3..7（实现 `imm & 7`），标量只写低 32/64 位、高 96/64 保留，支持 reg,reg 与 reg,m128/m32/m64；`UCOMISS/UCOMISD`（0F 2E）、`COMISS/COMISD`（0F 2F）只写 ZF/PF/CF（无序 ZF=PF=CF=1、大于全 0、小于 CF=1、等于 ZF=1）并清 OF/SF/AF，不写 XMM/GPR；`F3/F2 0F 2E/2F`（含 66 叠加）真机 #UD → 显式 Fault；COMI 与 UCOMI 同行为（无异常模型，ADR 0051 明示）；`PANOPT-FVECT2` 扩到 **1168** 条（1024 min/max + 144 cmp，digest `0xf2b5281d2fd8c689`，Python IEEE-754 + 宿主机 SSE 探针 1168/1168 双源验证，FVECT1 2016 条 digest 不动）逐条驱动（144 条 CMP 打包与标量两条路径全匹配）；差分 case 100→**102**（`sse_cmp_imm_predicates`、`sse_fp_compare_flags` 经 SETcc 物化 flags 进 GPR）、严格档 **3162→3390** 处全 KnownNoise（+228）、d33 两条篡改断言（CMP 结果位 + SETcc 物化位）+ CI 第 21 条（两条）；Unicorn 桥 `UC_ERR_INSN_INVALID` 归一化为 `fault:UD`；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：x87 / SSE 浮点转换搬移剩余 / AVX / FMA 未做；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate**） |
| AC-60 | **SSE 打包/格式转换（CVTPS2PD/PD2PS/SS2SD/SD2SS、CVTDQ2PS/PS2DQ/TPS2DQ、CVTDQ2PD/PD2DQ/TPD2DQ）+ FVECT2 cvt 扩展（0.52.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**607** 条）+ `--test opcode_coverage`（138 条）+ `--test float_vectors_ext`（5 条）+ Gate 3h 第 22 条 + Gate 5e；`0F 5A` 四路（PS→PD 写满 128 位、PD→PS 高 64 清零、SS→SD 高 64 保留、SD→SS 高 96 保留）；`0F 5B` 三路（CVTDQ2PS 无前缀 / CVTPS2DQ 66 RNE / CVTTPS2DQ F3 截断）；`0F E6` 三路（CVTDQ2PD F3 写满 / CVTPD2DQ F2 RNE 高 64 清零 / CVTTPD2DQ 66 截断）；`F2 0F 5B` 与无前缀 `0F E6` 真机 #UD → 显式 Fault；NaN quiet + payload 左/右移 29；越界/NaN → `0x80000000`；RNE .5 向偶、截断向零；`PANOPT-FVECT2` 1168→**3341** 行（digest `0x82e0adafeda5ef94`，TestFloat 3e 向量并入 + Python 复算 + 宿主机 SSE 探针 3341/3341）；差分 case 102→**104**（`sse_fp_cvt_ps_pd`、`sse_fp_cvt_dq`）、严格档 **3390→3550** 处全 KnownNoise（+160）、d34 两条篡改断言（EAX/ECX）+ CI 第 22 条；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：x87 / SSE 标量↔GPR 转换 / 搬移·重复 / AVX / FMA 未做；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）**） |
| AC-61 | **SSE 标量↔GPR 整数转换（CVTSI2SS/SD、CVTTSS2SI/SD2SI、CVTSS2SI/SD2SI，含 REX.W 64 位）+ REG-014 修复 + FVECT2 扩展（0.53.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**626** 条）+ `--test opcode_coverage`（153 条）+ `--test float_vectors_ext`（7 条）+ Gate 3h 第 23 条 + Gate 5e；`F3/F2 0F 2A`（CVTSI2SS/CVTSI2SD：GPR/mem 源 → XMM 低 32/64 写、高 96/64 保留）、`F3/F2 0F 2C`（CVTTSS2SI/CVTTSD2SI 截断向零）、`F3/F2 0F 2D`（CVTSS2SI/CVTSD2SI RNE 向偶）；REX.W 选 64 位源/目的、r32 目的高 32 清零；无 F3/F2 的 `0F 2A/2C/2D`（MMX CVTPI2PS/PD 等）显式 Fault；66 与 F3/F2 叠加被忽略、F2/F3 同现最后一个生效（真机探针 2026-12-20）；越界/NaN/±inf → `0x80000000` / `0x8000000000000000`；**修复并登记 REG-014**（0.52.0 的 `cvt_*_to_i32` 在 `abs(x) ∈ [0.5,1.0)` 错得 0，`0.625→0` 应为 1）；`PANOPT-FVECT2` 3341→**10315** 行（1024 min/max + 144 cmp + 9147 cvt，digest `0xe4e352533d0f6b7f`，TestFloat 3e 14 个文件并入 + 宿主机 SSE 探针 10315/10315）；差分 case 104→**106**（`sse_cvt_gpr_ss`、`sse_cvt_gpr_sd`）、严格档 **3550→3758** 处全 KnownNoise（+208）、d35 两条篡改断言（RAX/RCX）+ CI 第 23 条；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：x87 / 搬移·重复 / AVX / FMA 未做；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）；MMX 不实现**） |
| AC-62 | **SSE 浮点加载/存储（MOVUPS/UPD/APS/APD + MOVSS/MOVSD store）+ 前缀/宽度语义（0.54.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**641** 条）+ `--test opcode_coverage`（**165** 条）+ Gate 3h 第 24 条；`0F 10/11` 四路（无前缀 MOVUPS、66 MOVUPD、F3 MOVSS、F2 MOVSD）、`0F 28/29` 两路（无前缀 MOVAPS、66 MOVAPD）；F2/F3 优先于 66（与顺序无关）、F2/F3 同现最后一个生效（真机探针 2026-12-20）；`0F 28/29` 带 F2/F3（含 66 叠加）→ #UD 显式 Fault；MOVSS/MOVSD mem load 高位清零、reg-reg 高 96/64 保留、store 只写 4/8 字节不越界、store reg-reg 只改低 32/64；MOVUPS/UPD/APS/APD 16 字节 load/store（不做对齐检查）；差分 case 106→**108**（`sse_fp_movups_aps`、`sse_fp_movss_store`）、严格档 3758→**3862** 全 KnownNoise（+104）、d36 两条篡改断言 + CI 第 24 条；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：x87 / 搬移·重复 / AVX / FMA 未做；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模；对齐不检查**） |
| AC-63 | **SSE 浮点搬移/解包/重复（0F 12/13/14/15/16/17）+ 前缀矩阵/单源/对齐（0.55.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**658** 条）+ `--test opcode_coverage`（**179** 条）+ Gate 3h 第 25 条；`0F 12`（mem 无前缀/66 MOVLPS/MOVLPD、F2 MOVDDUP、F3 MOVSLDUP；reg 无前缀 MOVHLPS、F2 MOVDDUP、F3 MOVSLDUP、66+reg #UD）；`0F 16`（mem MOVHPS/MOVHPD、F3 MOVSHDUP；reg MOVLHPS、F3 MOVSHDUP、F2/66 #UD）；`0F 13/17` 仅 mem+无前缀/66 合法；`0F 14/15` UNPCKL/H PS（32 位 lane）/PD（66）；F2/F3 优先于 66、同现最后一个生效；DUP 家族单源（不读目的旧值）；半写保留；`F3 0F 12/16` mem 需 16 字节对齐（非对齐 → `Step::Fault` + `pending_exception=Some("#GP")`）；差分 case 108→**110**（`sse_fp_movlps_movhps`、`sse_fp_dup_unpck`）、严格档 3862→**3990** 全 KnownNoise（+128）、d37 两条篡改断言 + CI 第 25 条；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：x87 / AVX / FMA 未做；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模；无异常向量建模**） |
| AC-64 | **审计 + 阶段决策 + 覆盖率重跑（0.56.0 / 无新指令）** | `cargo test --workspace --all-targets`（**660** 条）+ `--test opcode_coverage`（**181** 条）+ ADR 0056；（a）确定性：0.50–0.55 无 `HashMap`/`HashSet` 迭代进输出，FVECT1 2016 / FVECT2 10315 摘要未变；（b）fail-closed：补 2 条锚点（`audit_sse_fp_shuffle_negative_branches_fail_closed`：6 个 opcode ModRM 截断 + 源/目未映射 + Fault 不得部分改写目的 XMM；`audit_sse_fp_shuffle_illegal_forms_do_not_pollute_unsupported_report`：10 种非法形式不进 `unsupported_opcodes`，`0xD4` 对照仍进）；（c）fuel：`run()` 每 step 扣 1 不变；（d）覆盖率重跑 **90.92% 区域 / 92.77% 函数 / 90.87% 行**、`panopt-core` 100%（G6 ✅ / G6b ✅），登记不清 `target/llvm-cov-target` 会得到假低值；（e）ADR 0056 对 x87/AVX/FMA 给出指令数 / 状态 / 差分可行性（Unicorn 2.1.4：x87 可执行但控制字 PC/RC 不生效；AVX/FMA 不支持）与建议顺序；不改任何行为、case 110 不变、golden 零漂移 | `cargo test --workspace --all-targets --release`（660）+ `cargo llvm-cov --workspace --all-targets --summary-only` + `docs/adr/0056-stage-decision-x87-avx-fma.md` | ✅ 0.56.0 |
| AC-65 | **VEX FMA3（128 位 XMM 形态）+ FVECT3 期望值表（0.57.0 / WP3.7 延续；NaN 顺序、无效运算结果与 VFMADDSUB/VFMSUBADD 的未实现状态由 0.58.0 更正/补齐（REG-015/REG-016、AC-66））** | `cargo test --workspace --all-targets`（**677** 条）+ `--test opcode_coverage`（**193** 条）+ `--test float_vectors_fma`（2 条）+ Gate 3h 跳过断言；`C4` 3 字节 VEX（map=0F38、pp=66、L=0）；`VFMADD/VFMSUB/VFNMSUB/VFNMADD`（opcode 0x98–0x9F，132/213/231 由高 nibble 0x9/A/B 选）× SS/SD/PS/PD 共 48 形态；132 `dst=dst×rm+vvvv`、213 `dst=vvvv×dst+rm`、231 `dst=vvvv×rm+dst`；`VFNMADD=-(a×b)+c`、`VFNMSUB=-(a×b)-c`；标量保留高 96/64 位、打包写满 128 位；NaN 按 `dst→vvvv→rm` 首个 quiet；`0×inf`、`inf−inf` → QNaN；`VFMADDSUB/VFMSUBADD`、`L=1`、非 0F38 map/pp、2 字节 `C5` → 显式 Fault + `unsupported_opcodes`；前置 REX/66/F2/F3 → #UD Fault；纯整数单舍入内核（U256 + 顶 54 位窗口 + RNE，不走宿主 `mul_add`），对 glibc `fma`/`fmaf` 30 万随机 + 边界双精度/单精度 0 不符；`PANOPT-FVECT3` 4624 行（`f64_fma` 2312 + `f32_fma` 2312，digest `0xba43a1586b0d6993`，Python `fractions` 独立复算 + libm 交叉验证），`float_vectors_fma` 逐行驱动 SD/PD/SS/PS 四条 132 路径 4624/4624 匹配；**Unicorn 2.1.4 不支持 VEX FMA3**（`UC_ERR_INSN_INVALID`）→ 桥显式跳过 2 个 case（白名单 + stderr `skipped 2 unicorn-unsupported`），真后端差分仍 110/110 语义档相等、严格档 3990 处全 KnownNoise；差分 case 110→**112**（`vex_fma3_scalar`、`vex_fma3_packed`）、d38 三条；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：x87 / AVX 未做；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）；无异常向量建模；FMA3 无 Unicorn 真后端（FVECT3 独立期望值源）**） |
| AC-66 | **VEX FMA3 addsub（VFMADDSUB/VFMSUBADD 128 位 XMM）+ REG-015/REG-016 修复 + FVECT4 期望值表（0.58.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**687** 条）+ `--test opcode_coverage`（**198** 条）+ `--test float_vectors_fma` + `--test float_vectors_fma_addsub`（2 条）+ Gate 3h；`C4` 3 字节 VEX（map=0F38、pp=66、L=0）的 `VFMADDSUB/VFMSUBADD` × 132/213/231 × PS/PD 共 **12 形态**（opcode 0x96/0x97、0xA6/0xA7、0xB6/0xB7；addsub 仅打包）；132 `dst×rm ± vvvv`、213 `vvvv×dst ± rm`、231 `vvvv×rm ± dst`；**VFMADDSUB 偶 lane 减 / 奇 lane 加**，**VFMSUBADD 偶加奇减**，lane 独立写满 128 位；**修复并登记 REG-015**：NaN 传播按语义操作数 (a→b→c) —— 132 = dst→rm→vvvv、213 = vvvv→dst→rm、231 = vvvv→rm→dst（0.57.0 固定 dst→vvvv→rm 多 NaN 冲突选错），`reg_015_*` 锚点；**修复并登记 REG-016**：`0×inf`/`inf−inf` 等无效运算返回 x86 负 indefinite（f32 `0xffc00000` / f64 `0xfff8000000000000`，0.57.0 错给正 QNaN），FVECT3 4624 行重生成 digest `0xba43a1586b0d6993` → `0x4d3cee92f25f67c3`，`reg_016_*` 锚点；新增 `PANOPT-FVECT4` 5202 行（6 运算形态 × 3 顺序 × 2 宽度：f64 578/op + f32 289/op，digest `0x6ecd99640ce1d493`），Python 独立复算 + libm 交叉验证 2770 checked / 0 bad / skipped 2432 + 真机 C 探针 5202/5202；`float_vectors_fma_addsub` 5202/5202 逐行驱动；差分 case 112→**113**（`vex_fma3_addsub`）+ d39 三条（132/213 结果篡改与期望值）；**Unicorn 2.1.4 不支持 VEX FMA3** → 桥白名单跳过 3 个 case（stderr `skipped 3 unicorn-unsupported: vex_fma3_scalar, vex_fma3_packed, vex_fma3_addsub`），真后端差分仍 110/110 语义档相等、严格档 3990 处全 KnownNoise；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：x87 / AVX 未做；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）；无异常向量建模；FMA3 无 Unicorn 真后端（FVECT3/FVECT4 独立期望值源）**） |
| AC-67 | **x87 FPU 最小子集（四则 + 加载/存储 + 控制字读写 + 栈操作）+ FVECT5 期望值表（0.59.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**710** 条）+ `--test opcode_coverage`（**206** 条）+ `--test float_vectors_x87`（9 条）+ Gate 3h/5e；`D8–DF` 子集：`FLD/FSTP` m32/m64/m80、`FADD/FSUB/FSUBR/FMUL/FDIV/FDIVR`（D8/DC m32/m64 与 D8/DC/DE ST(i)；DC 写 ST(i) 不弹栈、DE 弹栈；DC/DE 方向与 D8 相反）、`FLDCW/FNSTCW/FNSTSW m16/FNSTSW AX`、`FINIT/FNINIT`、`FXCH`、`FLD/FSTP ST(i)`；`Cpu` 新增 `x87_st[8]/x87_top/x87_cw/x87_sw/x87_tag`（不新增 PFBT/`BackendState` 字段）；FLDCW 掩码 `(v & 0x1F7F) | 0x0040`；FINIT → cw 0x037F、sw 0、top 0、tag 0xFFFF；PC=24/53/64（保留 1 同 64）且指数范围不按 f32/f64 截断、RC 四档；四则与 FSTP m32/m64 为舍入后 tininess；除零仅 ZE；无效编码操作数优先 → 负 indefinite/负 QNaN + IE；NaN quiet+mantissa 取大；伪次正规 DE；空栈/栈溢出置 IE|SF 并 Fault；未实现形态 `((op<<8)|ModRM)` 入 `unsupported_opcodes`；`PANOPT-FVECT5` 5331 行（digest `0x0a65c9365ef157c0`，Python `fractions` 独立复算 + 真机 x87 探针 5331/5331 一致），`float_vectors_x87` 9 条逐行 5331/5331；差分 case 113→**114**（`x87_fpu_subset`）+ d40 三条；**Unicorn 的 x87 不能作真后端**（控制字 PC/RC 不生效、PFBT v1 无 x87 状态字段）→ 桥白名单跳过 `x87_fpu_subset`（stderr `skipped 4 unicorn-unsupported: vex_fma3_scalar, vex_fma3_packed, vex_fma3_addsub, x87_fpu_subset`），真后端差分仍 110/110 语义档相等、严格档 3990 处全 KnownNoise；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：x87 仅最小子集（比较/条件码、整数转换、超越函数未做）、AVX 未做；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）；无异常向量建模；x87/FMA3 无 Unicorn 真后端（FVECT5/FVECT3/FVECT4 独立期望值源）**） |
| AC-68 | **x87 比较/条件码 + 整数转换（FILD/FIST/FISTP/FISTTP）+ FVECT6 期望值表（0.60.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**728** 条）+ `--test opcode_coverage`（**210** 条）+ `--test float_vectors_x87_cmp`（9 条）+ Gate 3h/5e；`FCOM/FCOMP`（D8/DC /2,/3 与 D8/DC ST(i)）、`FUCOM/FUCOMP`（DD E0+i/E8+i）、`FCOMPP`（DE D9）/`FUCOMPP`（DA E9）、`FTST`（D9 E4）、`FXAM`（D9 E5，空栈合法 0101 `C3\|C0`）、`FCOMI/FUCOMI/FCOMIP/FUCOMIP`（DB/DF /6,/5，写 EFLAGS 的 CF/PF/ZF 并清 AF/SF/OF、不改 x87 C 位、I 版本弹栈）、`FCMOVB/E/BE/U`（DA C0/C8/D0/D8+i）与 `FCMOVNB/NE/NBE/NU`（DB C0/C8/D0/D8+i，空 ST(i) 无论条件真伪 Fault + IE\|SF、不改状态字）；`FILD` m16/m32/m64、`FIST` m16/m32、`FISTP` m16/m32/m64、`FISTTP` m16/m32/m64（恒向零截断、忽略 RC、弹栈）；真机探针定稿：小于=`C0`/等于=`C3`/大于=0/无序=`C3\|C2\|C0`、FCOM 任意 NaN 置 IE 而 FUCOM 仅 SNaN、unnormal/7FFF j=0 → 无序 + IE 优先于 NaN、次正规 → DE、±0 相等、`FIST` 按 RC 舍入且越界在舍入后判定 → 整数 indefinite + IE（不置 PE、C1=0）、C1=本次舍入是否增大 \|结果\|（其它 C 位保留）、`FILD` 只清 C1；`PANOPT-FVECT6` 6483 行（digest `0x2a3faabae70f9d9d`，Python `fractions` 独立复算 + 真机 x87 探针 6483/6483 一致），`float_vectors_x87_cmp` 9 条逐行 6483/6483；`opcode_coverage` 206→**210**（+4）、差分 case 114→**115**（`x87_fpu_cmp`）+ d41 三条；**Unicorn 的 x87 不能作真后端** → 桥白名单跳过 `x87_fpu_cmp`（stderr `skipped 5 unicorn-unsupported: vex_fma3_scalar, vex_fma3_packed, vex_fma3_addsub, x87_fpu_subset, x87_fpu_cmp`），真后端差分仍 110/110 语义档相等、严格档 3990 处全 KnownNoise；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：x87 仍为子集（超越函数、控制指令、`DE` 内存 m16 未做）、AVX 未做；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）；无异常向量建模；x87/FMA3 无 Unicorn 真后端（FVECT6/FVECT5/FVECT3/FVECT4 独立期望值源）**） |
| AC-69 | **AVX VEX.128 子集（整数/浮点/转换/洗牌/清零）+ FVECT7 期望值表（0.61.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**734** 条）+ `--test opcode_coverage`（**210** 条）+ `--test float_vectors_avx`（2 条）+ Gate 3h/5e；`Cpu` 新增 `ymm_hi: [u128;16]`、`vex_vvvv: u8`；`BackendState` 新增 `ymm_hi`（严格档+语义档 `DiffKind::Xmm` `ymm_hi[i]`）与 `vex_vvvv`（仅严格档 `DiffKind::Flags`）；PFBT `STATE` 新增可选 `ymm=`（16 个 32 hex）与 `vvvv=`（缺省 0，旧 PFBT 可读）；**VEX 前缀**：`C5 [R vvvv L pp]`（隐含 map=1/W=0/X=B=1）与 `C4 [R X B mmmmm] [W vvvv L pp]`（map=1/2/3，R/X/B 反转位，vvvv 反转）；`L=1`（含 `VZEROALL`）→ Fault + `0x0f00\|op` 入 `unsupported_opcodes`；VEX 前 REX/66/F2/F3 → Fault；**0F map 128 位**：`VZEROUPPER`（`C5 F8 77` → `ymm_hi=[0;16]`）、`VMOVAPS/UPS`、`VMOVDQA/DQU`、`VMOVD/VMOVQ`（6E/7E 66/F3）、`VADD/VSUB/VMUL/VDIV/VSQRT` × PS/PD/SS/SD、`VAND/VANDN/VOR/VXOR` × PS/PD、`VMIN/VMAX` × PS/PD/SS/SD（任一源 NaN 或同为零 → rm；标量高半取 vvvv）、`VCMP` × PS/PD/SS/SD（imm8 低 3 位）、`VUCOMISS/SD`/`VCOMISS/SD`、`VCVTPS2PD/CVTPD2PS/CVTSS2SD/CVTSD2SS`、`VCVTDQ2PS/CVTPS2DQ/CVTTPS2DQ`、`VCVTDQ2PD/CVTPD2DQ/CVTTPD2DQ`、`VCVTSI2SS/SD`、`VCVTSS2SI/SD`、`VCVTTSS2SI/SD`、`VPSHUFD/VPSHUFLW/VPSHUFHW`、`VSHUFPS/VSHUFPD`、`VPEXTRW/VPINSRW/VMOVMSKPS/PD`；**整数 66 前缀**（复用 legacy `_with_lhs` 骨架：VPADDB/D/W/Q、VPSUB*、VPAND/ANDN/OR/XOR、VPADDS*/PSUBS*、VPMULLW/PMULHW/PMULHUW/PMULUDQ、VPMADDWD/VPSADBW、VPAVGB/W、VPACK*、VPUNPCK*、VPCMPEQ*/GT*、VPMIN/MAX U/S、VPSLL/SRL/SRA（imm 71/72/73 与 reg）、VPSLLDQ/PSRLDQ、VPSHUFB（0F38 00）；未实现形态 Fault + `0x0f00\|op`；**FVECT7** `PANOPT-FVECT7` 510 行（digest `0x16352a86567c884c`，行 `op\|a\|b\|expect\|imm`，Python 标准库独立复算 + 传统 SSE 真机探针 510/510 一致；沙箱 `avx` 标志缺 `osxsave` → VEX 指令 SIGILL，故探针用同语义旧式 SSE 形式），`float_vectors_avx` 2 条逐行 VEX 编码驱动 510/510；差分 case 115→**118**（`avx_vex128_fp`/`avx_vex128_int`/`avx_vex128_convert`）+ d42 四条（xmm0/xmm1/RAX 篡改 + 期望值锚点）；**Unicorn 2.1.4 的 VEX.128 译码有大量语义缺陷**（VADDSS 高半丢 vvvv、VMULPS/VDIVPS 误 0、VANDPS/VCMPPS/VPSHUFB/VSHUFPS 结果错等）→ 桥白名单加 3 个 case（世界 8 个：`skipped 8 unicorn-unsupported: avx_vex128_convert, avx_vex128_fp, avx_vex128_int, vex_fma3_addsub, vex_fma3_packed, vex_fma3_scalar, x87_fpu_cmp, x87_fpu_subset`），真后端差分仍 110/110 语义档相等、严格档 3990 处全 KnownNoise；`opcode_coverage` 仍 210（旧负例 `0F38 00` 改为 `0F38 08` 并断言 `unsupported_opcodes` 含 `0x0f08`）；`panopt cpu-diff --emit-cases` 118；全量 728→**734**；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：x87 仍为子集（超越函数/控制指令未做）、AVX 仅 VEX.128 子集（VEX.256/YMM 高半语义/AVX2/gather/permil/test/broadcast/extract 未做）、FMA 仅 XMM 形态；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）；无异常向量建模；AVX/FMA3/x87 无 Unicorn 真后端（FVECT7/FVECT6/FVECT5/FVECT3/FVECT4 独立期望值源）**） |
| AC-70 | **AVX VEX.256（L=1）YMM 高半读写（0.62.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**748** 条）+ `--test opcode_coverage`（**210** 条）+ `--test vex256`（11 条）+ Gate 3h；`ymm_hi: [u128;16]` 从占位改为真实 YMM 高 128 位（YMM = `(xmm[i], ymm_hi[i])` 两个 u128，不引入 u256）；`read_ymm`/`write_ymm`（内存 32 字节小端、含 RipRel、不要求对齐）；`exec_vex` 去掉 L=1 一刀切拒绝，FMA3 的 L=1 仍 Fault + `unsupported_opcodes`；`exec_vex_0f` 开头 `if vex.l` → `exec_vex_0f_256`：`VZEROALL`（`C5 FC 77`，清 xmm+ymm_hi）、`VMOVDQU/DQA/APS/UPS`（6F/7F/28/29）、`VADD/VSUB/VMUL/VDIV/VSQRT` × PS/PD（pp 0/1，pp 2/3 标量 → Fault）、`VAND/VANDN/VOR/VXOR`、`VMIN/VMAX`、`VCMP`（C2 imm8）、`VCVT*` 5A/5B/E6、`VPSHUFD/PSHUFHW/PSHUFLW`（70）、`VSHUFPS/PD`（C6）、其余 → `exec_vex_int_op_256`（`vex_int_eval_128` 纯值函数每半调用一次，覆盖 0.61.0 的约 66 个 66 前缀整数 opcode；imm 移位 71/72/73 由 `exec_vex_imm_shift_256` 每半独立，借 0 号寄存器前保存后恢复）；0F38 的 `VPSHUFB` L=1（每 128 位半独立查自己半的表）；未实现形态 Fault + `0x0f00\|op`；修复两处自发现缺陷（`parse_vex` rex 计算、`exec_vex_imm_shift_256` 未恢复 `xmm[0]`）；真机 `gcc -mavx2` intrinsics 复核 `avx_vex256_fp` 六个结果块（vaddps/vsubps/vminps/vmaxps/vpsllw/vandnps）逐字节一致；差分 case 118→**119**（`avx_vex256_fp` + `AVX256_DATA` 512 字节）+ d43 三条（`ymm_hi[2]`/`xmm[0]` 篡改 + 六块 u128 锚点与 vzeroall 清空）；**Unicorn 2.1.4 的 `reg_read(YMMn)` 返回 256 位垃圾**（实测 `sse2_pshufb` 的 `ymm_hi[0]` 读出堆地址）→ 桥白名单 8→**9**（`skipped 9 unicorn-unsupported: avx_vex128_convert, avx_vex128_fp, avx_vex128_int, avx_vex256_fp, vex_fma3_addsub, vex_fma3_packed, vex_fma3_scalar, x87_fpu_cmp, x87_fpu_subset`），真后端差分仍 110/110 语义档相等、严格档 3990 处全 KnownNoise；`panopt cpu-diff --emit-cases` **119**；全量 734→**748**；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：AVX 仅 VEX.128+VEX.256 子集（AVX2 专属 256 位整数、gather、permil、test、broadcast、extractf128/insertf128 未做）、FMA3 的 YMM 形态未做、EVEX/AVX-512 未做、无 FVECT8 期望值表（VEX.256 由 `vex256.rs` 11 条 + `avx_vex256_fp` d43 锚点 + 真机 gcc 复核保证）；x87 仍为子集；FMA 仅 XMM 形态；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）；无异常向量建模；AVX/FMA3/x87 无 Unicorn 真后端（FVECT7/FVECT6/FVECT5/FVECT3/FVECT4 独立期望值源）**） |
| AC-71 | **FMA3 YMM（VEX.256 打包）+ PANOPT-FVECT8 期望值表（0.63.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**756** 条）+ `--test opcode_coverage`（**210** 条）+ `--test float_vectors_fma256`（6 条）+ Gate 3h；`exec_vex` 去掉 FMA3 的 `L=1` 一刀切拒绝，`exec_vex_fma3_parsed` 支持打包形态 VEX.256：dst/vvvv 读 `(xmm, ymm_hi)`、rm 走 32 字节 `read_ymm`（含内存、不要求对齐），低/高两半各调纯函数 `fma_packed_128`（0.57/0.58 的 128 位行为逐字不变）；6 变体（fmadd/fmsub/fnmadd/fnmsub/fmaddsub/fmsubadd）× 132/213/231 × PS/PD 共 36 个打包形态（编码 `C4 E2 6D/ED op2 C1`）；标量形态（低 nibble 9/B/D/F）+ `L=1` 按 SDM #UD → 触碰内存/寄存器前显式 Fault + `unsupported_opcodes` 记 `0x0f00\|op2`；`PANOPT-FVECT8` 2016 行（36 形态 × 56 向量 = 34 步长旋转 + 9 特殊 + 13 全非 NaN 旋转，digest `0x2fb2bfd835decafd`，`--verify` 通过、`--host-probe` checked 497 / bad 0），独立 .s 精确编码汇编真机复核 2016/2016 全等（intrinsics 直调会因编译器改选等价编码产生 8 处假失配，不能当准）；新增 `tests/float_vectors_fma256.rs` 6 条（schema/digest/锚点、2016 行逐行驱动并验源两半不被踩、标量+L=1 Fault 与报表、内存 32 字节读、跨页 Fault、in-place）；`opcode_coverage` 旧负例 `vex_fma3_rejects_unsupported_vex_forms` 重写（0x96 L=1 现可执行：bcast 1/1/2 → 偶 −1.0 / 奇 3.0），仍 **210** 条；差分 case 119→**120**（`fma3_ymm_packed` + `FMA256_DATA` 512 字节）+ d44 两条（篡改 `ymm_hi[0]` + 三块 u128 锚点/`vzeroall`）；`differential::` 67→**69**；`cpu-diff --verbose` `cases:120 steps:1133 diffs:0 equal:true`；Unicorn 2.1.4 不支持 VEX FMA3 → 桥白名单 9→**10**（`skipped 10 unicorn-unsupported`），`--foreign` 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 748→**756** | ✅（**WP3.7 整体未达成：AVX 仍 VEX.128+VEX.256 子集（AVX2 专属 256 位整数/gather 未做；permil/test/broadcast/extract/insert 已于 0.64.0 落地）、FMA3 仅 XMM 与 YMM 打包形态（标量 YMM 非法、EVEX/AVX-512 未做）、x87 仍为子集；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）；无异常向量建模；AVX/FMA3/x87 无 Unicorn 真后端（FVECT8/FVECT7/FVECT6/FVECT5/FVECT3/FVECT4 独立期望值源）**） |
| AC-72 | **AVX VEX 0F38/0F3A 浮点洗牌/广播/混合/测试 + PANOPT-FVECT9 期望值表（0.64.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**764** 条）+ `--test opcode_coverage`（**212** 条）+ `--test float_vectors_avx_perm`（4 条）+ Gate 3h；`exec_vex_avx` 打通 VEX map=3（0F3A），`exec_vex_0f38` 扩展 `0x0c/0x0d/0x0e/0x0f/0x18..=0x1a`，新增 `exec_vex_0f3a` 覆盖 `0x04/0x05/0x06/0x0c/0x0d/0x18/0x19`，统一进 `exec_vex_perm_ext`（pp=66、W=0，非法形态 Fault + `unsupported_opcodes`）；14 个形态族：VPERMILPS/PD reg（data=vvvv、idx=rm；PS `idx&3`、PD `(idx>>1)&1`）、VTESTPS/PD（vvvv=0、目的不变、CF/ZF 公式、OF/SF/AF/PF 清零）、VBROADCASTSS/SD/F128（18 L=0/1、19/1A 仅 L=1 内存源）、VPERMILPS/PD imm8（源=rm；PS 两半复用 4 个 2-bit 选择子，PD 4 个 64 位 lane 用 `imm8[3:0]`）、VPERM2F128（lo/hi 分别由 imm8[3]/[7] 清零与 imm8[1:0]/[5:4] 选择）、VBLENDPS/PD（逐 lane 1 bit、高半用紧接 `128/bits` 位）、VINSERTF128/VEXTRACTF128（imm8[0] 选半、VEXTRACTF128 源=ModRM.reg 目的=ModRM.rm）；新增 `read_src_vex`/`read_vex_bytes` 与 6 个 128 位单半纯函数；`PANOPT-FVECT9` **448 行**（digest `0x6ece76cdb27d6218`，`--verify` 通过、`--host-probe` checked 448 bad 0，840 组随机样本独立模型 0 失配）；新增 `tests/float_vectors_avx_perm.rs` 4 条 + `opcode_coverage` +2 条；差分 case 120→**121**（`avx_vex_perm_ext` + `PERM_EXT_DATA` 0x260 字节，14 族全入链、12 个输出块与 CF/ZF 逐字节对齐真机汇编）+ d45 两条（`differential::` 69→**71**）；`cpu-diff --verbose` `cases:121 steps:1165 diffs:0 equal:true`；Unicorn 2.1.4 执行 2 步即停（与解释器 6 处差异）→ 桥白名单 10→**11**（`skipped 11 unicorn-unsupported`），`--foreign` 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 756→**764**；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：AVX2 专属 256 位 gather、掩码加载/存储、窄到宽扩展搬移、整数乘加/水平减法/符号/绝对值/舍入乘法与有符号/无符号整数极值已于 0.67.0 / 0.68.0 / 0.69.0 / 0.70.0 / 0.71.0 落地、EVEX/AVX-512 未做（洗牌/广播/混合与变量移位已于 0.65.0 / 0.66.0 落地）；AVX 仍为子集；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）；无异常向量建模；AVX/FMA3/x87 无 Unicorn 真后端（FVECT9/FVECT8/FVECT7/FVECT6/FVECT5/FVECT3/FVECT4 独立期望值源）**） |
| AC-73 | **AVX2 256 位整数洗牌/广播/混合 + PANOPT-FVECT10 期望值表（0.65.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**772** 条）+ `--test opcode_coverage`（**214** 条）+ `--test float_vectors_avx2_perm`（4 条）+ Gate 3h；`exec_vex_0f38` 扩展 `(1, 0x36/0x58/0x59/0x5a/0x78/0x79)`、`exec_vex_0f3a` 扩展 `(1, 0x00/0x02/0x46)`，统一进 `exec_vex_avx2_perm`；`read_vex_bytes` 扩到 1/2/4/8/16 字节，新增 5 个纯函数；10 个形态族：`VPERMD`（0F38 36，data=rm、idx=vvvv、每 dword 取 `idx&7`）、`VPERMQ`（0F3A 00，vvvv=0、W 任意、源=rm 全 256 位 4 qword、低半 `imm[3:0]` 高半 `imm[7:4]`）、`VPERM2I128`（0F3A 46，lo=`imm[3]?0:表[imm[1:0]]`、hi=`imm[7]?0:表[imm[5:4]]`）、`VPBLENDD`（0F3A 02，逐 dword `imm8[i]=1` 取 rm、高半 `imm>>4`）、`VPBROADCASTB/W/D/Q`（0F38 78/79/58/59，寄存器或等宽内存源）、`VBROADCASTI128`（0F38 5A，仅 L=1 内存 m128）；非法形态 Fault + `unsupported_opcodes` 留痕；`PANOPT-FVECT10` **552 行**（digest `0x0c2dd092820303f5`，`--verify` 通过、`--host-probe checked 552 bad 0`）；新增 `tests/float_vectors_avx2_perm.rs` 4 条 + `opcode_coverage` +2 条；差分 case 121→**122**（`avx2_int_perm` + `AVX2_INT_DATA` 0x200 字节，10 个输出块逐字节对齐真机同编码汇编）+ d46 两条（`differential::` 71→**73**）；`cpu-diff --verbose` `cases:122 steps:1191 diffs:0 equal:true`；Unicorn 2.1.4 执行 2 步即停（6 处差异）→ 桥白名单 11→**12**（`skipped 12 unicorn-unsupported`），`--foreign` 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 764→**772**；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：AVX2 专属 256 位 gather、掩码加载/存储、窄到宽扩展搬移、整数乘加/水平减法/符号/绝对值/舍入乘法与有符号/无符号整数极值已于 0.67.0 / 0.68.0 / 0.69.0 / 0.70.0 / 0.71.0 落地、EVEX/AVX-512 未做（洗牌/广播/混合与变量移位已于 0.65.0 / 0.66.0 落地）；AVX 仍为子集；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）；无异常向量建模；AVX/FMA3/x87 无 Unicorn 真后端（FVECT10/FVECT9/FVECT8/FVECT7/FVECT6/FVECT5/FVECT3/FVECT4 独立期望值源）**） |
| AC-74 | **AVX2 256 位变量移位 + PANOPT-FVECT11 期望值表（0.66.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**780** 条）+ `--test opcode_coverage`（**216** 条）+ `--test float_vectors_avx2_varshift`（4 条）+ Gate 3h；`exec_vex_0f38` 扩展 `(1, 0x45..=0x47)` 进入 `exec_vex_avx2_varshift`，新增纯函数 `avx2_varshift_128`；5 个 opcode × L=0/1：`VPSLLVD/Q`（0F38 47 W=0/1）、`VPSRLVD/Q`（0F38 45 W=0/1）、`VPSRAVD`（0F38 46 W=0，W=1 非法）；`vvvv=data`、`rm=count`（寄存器或内存源），L=0 清 YMM 高半，不写 EFLAGS；左移/逻辑右移 count ≥ lane bits 结果为 0，算术右移等效 count=`min(count, bits-1)`；非法形态 Fault + `unsupported_opcodes` 留痕；`PANOPT-FVECT11` **480 行**（digest `0x27d966d6404e6624`，`--verify` 通过、`--host-probe checked 480 bad 0`）；新增 `tests/float_vectors_avx2_varshift.rs` 4 条 + `opcode_coverage` +2 条；差分 case 122→**123**（`avx2_varshift` + `AVX2_VSHIFT_DATA` 0x260 字节，10 个输出块逐字节对齐真机同编码汇编）+ d47 两条（`differential::` 73→**75**）；`cpu-diff --verbose` `cases:123 steps:1217 diffs:0 equal:true`；Unicorn 2.1.4 执行 2 步即停 → 桥白名单 12→**13**（`skipped 13 unicorn-unsupported`），`--foreign` 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 772→**780**；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：AVX2 专属 256 位 gather、掩码加载/存储、窄到宽扩展搬移、整数乘加/水平减法/符号/绝对值/舍入乘法与有符号/无符号整数极值已于 0.67.0 / 0.68.0 / 0.69.0 / 0.70.0 / 0.71.0 落地、EVEX/AVX-512 未做（洗牌/广播/混合与变量移位已于 0.65.0 / 0.66.0 落地）；AVX 仍为子集；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）；无异常向量建模；AVX/FMA3/x87/AVX2 无 Unicorn 真后端（FVECT11/FVECT10/FVECT9/FVECT8/FVECT7/FVECT6/FVECT5/FVECT3/FVECT4 独立期望值源）**） |
| AC-75 | **AVX2 256 位 gather + PANOPT-FVECT12 期望值表（0.67.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**788** 条）+ `--test opcode_coverage`（**218** 条）+ `--test float_vectors_avx2_gather`（4 条）+ Gate 3h；`exec_vex_0f38` 扩展 `(1, 0x90|0x92)` 进入 `exec_vex_avx2_gather`，新增专用 VSIB 解码（ModRM+SIB+disp8/disp32，scale=4/8）；8 个形态族：`VPGATHERDD/QD/DQ/QQ`（0F38 90 W=0/1 scale=4/8）与 `VGATHERDPS/QPS/DPD/QDPD`（0F38 92 W=0/1 scale=4/8）；真机标定：`ModRM.reg`=dst/mask-dest、`VEX.vvvv`=mask 源、VSIB.index=索引向量、索引 lane 恒 32 位零扩展（第 i 个数据 lane 取第 i 个 32 位索引 lane）、地址=`base+disp+scale*index`、仅 mask 符号位（bit31/bit63）为 1 的 lane 读内存、禁用 lane 保留 dst 且抑制越界索引、gather 后 mask 向量清零、L=0 清 YMM 高半、不写 EFLAGS；`0x91/0x93` 与非 VSIB/scale∉{4,8}/pp≠66 显式 Fault + `unsupported_opcodes` 留痕；`PANOPT-FVECT12` **384 行**（digest `0xe03c6c5ca49e7113`，`--verify` 通过、`--host-probe checked 384 bad 0`）；新增 `tests/float_vectors_avx2_gather.rs` 4 条 + `opcode_coverage` +2 条；差分 case 123→**124**（`avx2_gather` + `AVX2_GATHER_DATA` 800 字节，16 个输出块逐字节对齐真机同编码汇编）+ d48 两条（`differential::` 75→**77**）；`cpu-diff --verbose` `cases:124 steps:1300 diffs:0 equal:true`；Unicorn 2.1.4 不支持 VSIB gather → 桥白名单 13→**14**（`skipped 14 unicorn-unsupported`），`--foreign` 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 780→**788**；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：EVEX/AVX-512 未做；AVX 仍为子集；x87 仍为子集；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）；无异常向量建模；AVX/FMA3/x87/AVX2 无 Unicorn 真后端（FVECT12/FVECT11/FVECT10/FVECT9/FVECT8/FVECT7/FVECT6/FVECT5/FVECT3/FVECT4 独立期望值源）**） |
| AC-76 | **AVX2 256 位掩码加载/存储 + PANOPT-FVECT13 期望值表（0.68.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**796** 条）+ `--test opcode_coverage`（**220** 条）+ `--test float_vectors_avx2_maskmov`（4 条）+ Gate 3h；`exec_vex_0f38` 扩展 `(1, 0x2c|0x2d|0x2e|0x2f|0x8c)` 进入 `exec_vex_avx2_maskmov`，复用 `self.modrm` + `self.op_addr` 解码内存源（disp8/disp32/RIP 相对）；12 个合法形态：`VPMASKMOVD/Q`（0F38 8C W=0/1）与 `VMASKMOVPS/PD` load/store（0F38 2C/2D/2E/2F W=0）× L=0/1；真机标定：32 位 lane 掩码位 bit31、64 位 lane 掩码位 bit63、`VEX.vvvv`=掩码向量、load 禁用 lane 清零目的且不访存（与 gather 保留 dst 相反）、store 禁用 lane 保留内存且不访存、源/掩码向量不变、L=0 load 清 YMM 高半、不写 EFLAGS；浮点 W=1、pp≠66 与 mod=3 真机 #UD → 显式 Fault + `unsupported_opcodes` 留痕；`PANOPT-FVECT13` **288 行**（digest `0x355b5c1a47e80e8d`，`--verify` 通过、`--host-probe checked 288 bad 0`，内联 `PROT_NONE` 守卫页确认禁用 lane 无访存）；新增 `tests/float_vectors_avx2_maskmov.rs` 4 条 + `opcode_coverage` +2 条；差分 case 124→**125**（`avx2_maskmov` + `AVX2_MASKMOV_DATA` 1280 字节，24 个输出块逐字节对齐真机同编码汇编）+ d48 两条（`differential::` 77→**79**）；`cpu-diff --verbose` `cases:125 steps:1423 diffs:0 equal:true`；Unicorn 2.1.4 不支持 AVX2 掩码移动 → 桥白名单 14→**15**（`skipped 15 unicorn-unsupported`），`--foreign` 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 788→**796**；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：EVEX/AVX-512 未做；AVX 仍为子集；x87 仍为子集；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）；无异常向量建模；AVX/FMA3/x87/AVX2 无 Unicorn 真后端（FVECT13/FVECT12/FVECT11/FVECT10/FVECT9/FVECT8/FVECT7/FVECT6/FVECT5/FVECT3/FVECT4 独立期望值源）**） |
| AC-77 | **AVX2 窄到宽符号/零扩展搬移 + PANOPT-FVECT14 期望值表（0.69.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**804** 条）+ `--test opcode_coverage`（**222** 条）+ `--test float_vectors_avx2_extend`（4 条）+ Gate 3h；`exec_vex_0f38` 扩展 `(1, 0x20..=0x25 | 0x30..=0x35)` 进入 `exec_vex_avx2_extend`，复用 `self.modrm` + `self.op_addr` 解码寄存器/内存源（disp8/disp32/RIP 相对）；12 opcode × L=0/1 共 24 个合法形态：`VPMOVSXBW/BD/BQ/WD/WQ/DQ`（20..25）与 `VPMOVZXBW/BD/BQ/WD/WQ/DQ`（30..35）；真机标定源字节数由 opcode 与 L 决定（L=1 为 L=0 两倍），符号扩展按 `in_bits` 符号位、零扩展高位清零，`VEX.W` 忽略、`pp≠66` 与 `VEX.vvvv≠0` #UD → 显式 Fault + `unsupported_opcodes` 留痕，寄存器/内存源不变、L=0 写 XMM 并清 YMM 高半、不写 EFLAGS；`0x2A/0x2B/0x38/0x39` 误探纠正为 `VMOVNTDQA`/`VPACKUSDW`/`VPMINSB`/`VPMINSd`；`PANOPT-FVECT14` **576 行**（digest `0xfa9e45823f84c05f`，`--verify` 通过、`--host-probe checked 576 bad 0`，内联 `PROT_NONE` 守卫页）；新增 `tests/float_vectors_avx2_extend.rs` 4 条 + `opcode_coverage` +2 条；差分 case 125→**126**（`avx2_extend` + `AVX2_EXTEND_DATA` 2048 字节、1142 字节代码、48 个输出块逐字节对齐真机同编码汇编）+ d48 两条（`differential::` 79→**81**）；`cpu-diff --verbose` `cases:126 steps:1618 diffs:0 equal:true`，`--inject` `cases:126 diffs:1077 equal:false`；Unicorn 2.1.4 不支持 AVX2 窄到宽扩展搬移 → 桥白名单 15→**16**（`skipped 16 unicorn-unsupported`），`--foreign` 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 796→**804**；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：EVEX/AVX-512 未做；AVX 仍为子集；x87 仍为子集；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）；无异常向量建模；AVX/FMA3/x87/AVX2 无 Unicorn 真后端（FVECT14/FVECT13/FVECT12/FVECT11/FVECT10/FVECT9/FVECT8/FVECT7/FVECT6/FVECT5/FVECT3/FVECT4 独立期望值源）**） |
| AC-78 | **AVX2 整数乘加/水平减法/符号/绝对值/舍入乘法 + PANOPT-FVECT15 期望值表（0.70.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**812** 条）+ `--test opcode_coverage`（**224** 条）+ `--test float_vectors_avx2_intmul`（4 条）+ Gate 3h；`exec_vex_0f38` 扩展 `(1, 0x04..=0x0b | 0x1c..=0x1e | 0x28 | 0x40)` 进入 `exec_vex_avx2_intmul`，复用 `self.modrm` + `self.op_addr` 解码寄存器/内存源（disp8/disp32/RIP 相对）；13 opcode × L=0/1 共 26 个合法形态：双源 `VPMADDUBSW`(04)/`VPHSUBW`(05)/`VPHSUBD`(06)/`VPHSUBSW`(07)/`VPSIGNB`(08)/`VPSIGNW`(09)/`VPSIGND`(0A)/`VPMULHRSW`(0B)/`VPMULDQ`(28)/`VPMULLD`(40) 与单源 `VPABSB`(1C)/`VPABSW`(1D)/`VPABSD`(1E)；`VEX.W` 忽略、`pp≠66` 与单源 `VEX.vvvv≠0` #UD → 显式 Fault + `unsupported_opcodes` 留痕，L=0 写 XMM 并清 YMM 高半、源向量与内存源不变、不写 EFLAGS；真机标定纠正 `VPHSUBSW` 16 位输入、`VPMULHRSW` `0x4000` 舍入且不饱和、`VPABS*` 最小负值回绕、`VPMULDQ` 偶数 lane；`PANOPT-FVECT15` **624 行**（digest `0x2c27a1e0c4ce2fb7`，`--verify` 通过、`--host-probe checked 624 bad 0`，内联 `PROT_NONE` 守卫页）；新增 `tests/float_vectors_avx2_intmul.rs` 4 条 + `opcode_coverage` +2 条；差分 case 126→**127**（`avx2_intmul` + `AVX2_INTMUL_DATA` 2048 字节、1496 字节代码、52 个输出块逐字节对齐真机同编码汇编）+ d48 两条（`differential::` 81→**83**）；`cpu-diff --verbose` `cases:127 steps:1874 diffs:0 equal:true`，`--inject` `cases:127 diffs:1332 equal:false`；Unicorn 2.1.4 不支持 AVX2 整数乘加族 → 桥白名单 16→**17**（`skipped 17 unicorn-unsupported`），`--foreign` 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 804→**812**；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：EVEX/AVX-512 未做；AVX 仍为子集；x87 仍为子集；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）；无异常向量建模；AVX/FMA3/x87/AVX2 无 Unicorn 真后端（FVECT15/FVECT14/FVECT13/FVECT12/FVECT11/FVECT10/FVECT9/FVECT8/FVECT7/FVECT6/FVECT5/FVECT3/FVECT4 独立期望值源）**） |
| AC-79 | **AVX2/SSE4.1 有符号/无符号整数极值族 + PANOPT-FVECT16 期望值表（0.71.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**820** 条）+ `--test opcode_coverage`（**226** 条）+ `--test float_vectors_avx2_minmax`（4 条）+ Gate 3h；`exec_vex_0f38` 扩展 `(1, 0x38..=0x3f)` 进入 `exec_vex_avx2_minmax`，复用 `self.modrm` + `self.op_addr` 解码寄存器/内存源（disp8/disp32/RIP 相对）；8 opcode × L=0/1 共 16 个合法形态：`VPMINSB`(38)/`VPMINSD`(39)/`VPMINUW`(3A)/`VPMINUD`(3B)/`VPMAXSB`(3C)/`VPMAXSD`(3D)/`VPMAXUW`(3E)/`VPMAXUD`(3F)；有符号 lane 按 `i128` 符号扩展比较、无符号 lane 按无符号值比较；`VEX.W` 忽略、`pp≠66` #UD → 显式 Fault + `unsupported_opcodes` 留痕，L=0 写 XMM 并清 YMM 高半、源向量与内存源不变、不写 EFLAGS；`PANOPT-FVECT16` **384 行**（digest `0x849c6fe2464c982b`，`--verify` 通过、`--host-probe checked 384 bad 0`，内联 `PROT_NONE` 守卫页）；新增 `tests/float_vectors_avx2_minmax.rs` 4 条 + `opcode_coverage` +2 条；差分 case 127→**128**（`avx2_minmax` + 复用 `AVX2_INTMUL_DATA` 2048 字节、926 字节代码、32 个输出块逐字节对齐真机同编码汇编）+ d48 两条（`differential::` 83→**85**）；`cpu-diff --verbose` `cases:128 steps:2037 diffs:0 equal:true`，`--inject` `cases:128 diffs:1494 equal:false`；Unicorn 2.1.4 不支持 AVX2 整数极值族 → 桥白名单 17→**18**（`skipped 18 unicorn-unsupported`），`--foreign` 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 812→**820**；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：EVEX/AVX-512 未做；AVX 仍为子集；x87 仍为子集；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）；无异常向量建模；AVX/FMA3/x87/AVX2 无 Unicorn 真后端（FVECT16/FVECT15/FVECT14/FVECT13/FVECT12/FVECT11/FVECT10/FVECT9/FVECT8/FVECT7/FVECT6/FVECT5/FVECT3/FVECT4 独立期望值源）**） |
| AC-80 | **EVEX 前缀解析 + AVX-512 128/256 位打包浮点算术最小子集 + PANOPT-FVECT17 期望值表（0.72.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**828** 条）+ `--test opcode_coverage`（**228** 条）+ `--test float_vectors_avx512_fp_arith`（4 条）+ Gate 3h；`exec_opcode` 新增 `0x62` 分派，`parse_evex` 解析 `62 P0 P1 P2 op modrm`，`exec_evex` fail-closed 合法性收口 → `exec_evex_packed_fp_arith`；6 opcode × PS/PD × L=0/1 共 24 个合法形态：`VADDPS/PD`(58)/`VSUBPS/PD`(5C)/`VMULPS/PD`(59)/`VDIVPS/PD`(5E)/`VMINPS/PD`(5D)/`VMAXPS/PD`(5F)，精确编码 `62 F1 p1 p2 op modrm`（`p1=(w<<7)|((vvvv^0xF)<<3)|(1<<2)|pp`、`p2=(l<<5)|(1<<3)`，PS: `pp=0,W=0`，PD: `pp=1,W=1`）；第一源 `EVEX.vvvv`、第二源 `ModRM.rm`（寄存器或内存源）；真机 #UD（`pp/W` 错配、`P1 bit2=0`、`L'L=11`、`z=1 且 aaa=0`、`map≠0F`、EVEX 前叠加 REX/66/F2/F3）与真机合法但超子集形态（`P0≠0xF1`、`L'L=10` ZMM、`aaa≠0` 写掩码、`b=1` 广播、`V'=0`、`pp=2/3` 标量）均显式 Fault + `unsupported_opcodes` 留痕（超子集不宣称 #UD）；逐 lane IEEE-754 RNE、显式 NaN 传播与 x86 indefinite `0xFFC00000`/`0xFFF8000000000000`、min/max 遇 NaN 或双 ±0 返回源2 原样，`L=0` 写 XMM 并清 YMM 高半、源向量与内存源不变、不写 EFLAGS；真机语义矩阵 192 项 bad=0；`PANOPT-FVECT17` **576 行**（digest `0xd508369ba61d9d37`，`Fraction` 精确有理数独立语义模型 `--verify bad=0`、`--host-probe checked 576 bad 0`）；新增 `tests/float_vectors_avx512_fp_arith.rs` 4 条 + `opcode_coverage` +2 条；差分 case 128→**129**（`avx512_fp_arith` + 复用 `AVX2_INTMUL_DATA` 2048 字节、1406 字节代码、48 个输出块逐字节对齐真机同编码汇编）+ d48 两条（`differential::` 85→**87**）；`cpu-diff --verbose` `cases:129 steps:2280 diffs:0 equal:true`，`--inject` `cases:129 diffs:1736 equal:false`；Unicorn 2.1.4 不支持 EVEX → 桥白名单 18→**19**（`skipped 19 unicorn-unsupported`），`--foreign` `cases:110 steps:884 diffs:0 equal:true`、严格档 3990 全 KnownNoise；全量 820→**828**；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：EVEX/AVX-512 仅 128/256 位无掩码打包浮点算术最小子集（512 位 ZMM、写掩码、归零、广播、EVEX 标量/整数/洗牌/转换未做）；AVX 仍为子集；x87 仍为子集；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）；无异常向量建模；AVX/FMA3/x87/AVX2/EVEX 无 Unicorn 真后端（FVECT17/FVECT16/FVECT15/FVECT14/FVECT13/FVECT12/FVECT11/FVECT10/FVECT9/FVECT8/FVECT7/FVECT6/FVECT5/FVECT3/FVECT4 独立期望值源）**） |
| AC-81 | **EVEX 标量 SS/SD + 内存源广播 {1toN} + PANOPT-FVECT18 期望值表（0.73.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**836** 条）+ `--test opcode_coverage`（**230** 条）+ `--test float_vectors_avx512_fp_scalar_bcast`（4 条）+ Gate 3h / Gate 5e；`exec_evex` 解码 `(pp,w)` 四路 PS/PD/SS/SD，新增 `read_evex_narrow`（4/8 字节窄源）与 `exec_evex_fp_arith`（scalar / broadcast / packed 三条路径）；12 标量形态（6 opcode × SS(pp=2,W=0,p1=0x76)/SD(pp=3,W=1,p1=0xF7)，P2=0x08，L=0，仅写低 32/64 位、`XMM[127:bits]` 取自 EVEX.vvvv 第一源、YMM 高半清零）+ 24 广播形态（6 opcode × PS/PD × L=0/1，P2=(L'L<<5)|0x18，从 [rsi] 读 4/8 字节广播至全部 lane）；`b=1 且 mod=3` 寄存器源时忽略 b 位；真机 #UD（`pp/W` 错配、`P1 bit2=0`、`L'L=11`、`z=1 且 aaa=0`、`map≠0F`、EVEX 前叠加 REX/66/F2/F3、标量 `b=1`）与真机合法但超子集形态（`P0≠0xF1`、`L'L=10` ZMM、`aaa≠0`、`z=1 且 aaa=1`、`V'=0`、标量 `L=1`）均显式 Fault + `unsupported_opcodes` 留痕（超子集不宣称 #UD）；IEEE-754 RNE、显式 NaN 传播与 x86 indefinite、min/max 遇 NaN 或双 ±0 返回源2 原样、源向量与内存源不变、不写 EFLAGS；真机标定 340 项 bad=0；`PANOPT-FVECT18` **864 行**（digest `0x680a686de5675a26`，`Fraction` 精确有理数独立语义模型 `--verify bad=0`、`--host-probe checked 864 bad 0`）；新增 `tests/float_vectors_avx512_fp_scalar_bcast.rs` 4 条 + `opcode_coverage` +2 条；差分 case 129→**130**（`avx512_fp_scalar_bcast` + 复用 `AVX2_INTMUL_DATA` 2048 字节、1406 字节代码、48 个输出块逐字节对齐真机同编码汇编）+ d48 两条（`differential::` 87→**89**）；`cpu-diff --verbose` `cases:130 steps:2523 diffs:0 equal:true`，`--inject` `cases:130 diffs:1978 equal:false`；Unicorn 2.1.4 不支持 EVEX → 桥白名单 19→**20**（`skipped 20 unicorn-unsupported`），`--foreign` `cases:110 steps:884 diffs:0 equal:true`、严格档 3990 全 KnownNoise；全量 828→**836**；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：EVEX/AVX-512 仅 128/256 位打包浮点算术与标量/内存源广播（512 位 ZMM、写掩码、归零、EVEX 标量 L=1、EVEX 整数/洗牌/转换未做）；AVX 与 x87 仍为子集；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）；无异常向量建模；AVX/FMA3/x87/AVX2/EVEX 无 Unicorn 真后端（FVECT18/FVECT17/FVECT16/.../FVECT3/FVECT4 独立期望值源）**） |
| AC-82 | **EVEX 写掩码 {k1..k7} / 归零 {z} + KMOVW/KMOVD/KMOVQ + PANOPT-FVECT19 期望值表（0.74.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**844** 条）+ `--test opcode_coverage`（**232** 条）+ `--test float_vectors_avx512_fp_mask`（4 条）+ Gate 3h / Gate 5e；`Cpu`/`BackendState` 新增 `kregs: [u64; 8]` 并逐位纳入差分/见证，PFBT v1 可选 `k=` 字段向后兼容；`exec_evex_fp_arith` 在既有 60 形态上接受 `aaa=1..7`、`z=0/1`，`z=0` 合并（禁用 lane 保留目的旧值）、`z=1` 归零（禁用 lane 清零），`z=1 且 aaa=0` 真机 #UD；标量掩码仅作用于低 32/64 位、`XMM[127:bits]` 恒取自 `EVEX.vvvv` 第一源、L=0 清 YMM 高半；新增 `exec_vex_kmov`（VEX.L=0 map=0F 90..93，W/D/Q 宽度矩阵、`vvvv=1111b`、k0..k7、零扩展、#UD 留痕）；同步细化 0.73.0 标量 `b=1` 寄存器源分类（真机忽略 b 位，合法超子集，不改 fail-closed 行为）；真机标定 #UD/合法 6144 + 打包 2400 + 标量 384 + 广播 672 项全 bad=0；`PANOPT-FVECT19` **2016 行**（digest `0x8fb6da8749e8c062`，`Fraction` 精确有理数独立语义模型 `--verify bad=0`、`--host-probe checked 2016 bad 0`）；新增 `tests/float_vectors_avx512_fp_mask.rs` 4 条 + `opcode_coverage` +2 条；差分 case 130→**131**（`avx512_fp_mask_kmov`：1766 字节代码、24 个输出块覆盖 256 位 ymm0 + k1 + k2 逐字节对齐真机同编码汇编）+ d48 两条（`differential::` 89→**91**）；`cpu-diff --verbose` `cases:131 steps:2779 diffs:0 equal:true`，`--inject` `cases:131 diffs:2233 equal:false`；Unicorn 2.1.4 不支持 EVEX/KMOV → 桥白名单 20→**21**（`skipped 21 unicorn-unsupported`），`--foreign` `cases:110 steps:884 diffs:0 equal:true`、严格档 3990 全 KnownNoise；全量 836→**844**；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：EVEX/AVX-512 仅 128/256 位打包浮点算术、标量/广播与写掩码/归零/KMOV（512 位 ZMM、EVEX 标量 L=1、EVEX 扩展寄存器、EVEX 整数/洗牌/转换、其它 opmask 指令未做）；AVX 与 x87 仍为子集；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）；无异常向量建模；AVX/FMA3/x87/AVX2/EVEX 无 Unicorn 真后端（FVECT19/FVECT18/.../FVECT3/FVECT4 独立期望值源）**） |
| AC-83 | **AVX-512 opmask 逻辑/测试指令族 + PANOPT-FVECT20 期望值表（0.75.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**852** 条）+ `--test opcode_coverage`（**234** 条）+ `--test float_vectors_avx512_opmask_logic`（4 条）+ Gate 3h / Gate 5e；新增 `exec_vex_kl` 覆盖 `KAND/KANDN/KOR/KXOR`（L=1 三源）、`KNOT/KORTEST/KTEST`（L=0 单源/测试）× W/D/Q，结果截断到 16/32/64 位并零扩展，逻辑/KNOT 不改 EFLAGS，KTEST/KORTEST 清空全部 6 个 ALU 状态位后写 ZF/CF；按 Intel SDM 2.5.1.1 与真机核准 `k0` 可读写（仅 EVEX 谓词位 `aaa=0` 表示不掩码），覆盖 `k0` 读写；非法形态真机 #UD → 显式 Fault + `unsupported_opcodes` 留痕；真机标定 1881 项 bad=0；`PANOPT-FVECT20` **672 行**（digest `0x23a3cb2af8073065`，`--verify bad=0`、`--host-probe checked 672 bad 0`，预置全 ALU 状态位核对保持/清空）；新增 `tests/float_vectors_avx512_opmask_logic.rs` 4 条 + `opcode_coverage` +2 条；差分 case 131→**132**（`avx512_opmask_logic`：3271 字节代码、21 个输出块覆盖 k0..k4 + ALU 标志）+ d48 两条（`differential::` 91→**93**）；`cpu-diff --verbose` `cases:132 steps:3035 diffs:0 equal:true`，`--inject` `cases:132 diffs:2773 equal:false`；Unicorn 2.1.4 不支持 VEX K 逻辑 → 桥白名单 21→**22**（`skipped 22 unicorn-unsupported`），`--foreign` `cases:110 steps:884 diffs:0 equal:true`、严格档 3990 全 KnownNoise；全量 844→**852**；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：EVEX/AVX-512 仅 128/256 位打包浮点算术、标量/广播、写掩码/归零/KMOV 与 opmask 逻辑/测试（512 位 ZMM、EVEX 标量 L=1、EVEX 扩展寄存器、EVEX 整数/洗牌/转换、其它 opmask 指令如 KSHIFT 未做）；AVX 与 x87 仍为子集；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）；无异常向量建模；AVX/FMA3/x87/AVX2/EVEX 无 Unicorn 真后端（FVECT20/FVECT19/.../FVECT3/FVECT4 独立期望值源）**） |
| AC-84 | **AVX-512 opmask 加/交错/移位指令族 + PANOPT-FVECT21 期望值表（0.76.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**860** 条）+ `--test opcode_coverage`（**236** 条）+ `--test float_vectors_avx512_opmask_arith`（4 条）+ Gate 3h / Gate 5e；新增 `exec_vex_ka` 覆盖 `KADD(0x4A)` W/D/Q、`KUNPCK(0x4B)` BW/WD/DQ（map=0F、L=1、vvvv=k2、rm=k3）与 `KSHIFTR(0x30/0x31)` / `KSHIFTL(0x32/0x33)` W/D/Q（map=0F3A、pp=1、L=0、vvvv=1111b、rm=k2 + imm8）共 12 规范形态，全族不写 EFLAGS 且 `k0` 可读写；非法/超子集形态显式 Fault + `unsupported_opcodes` 留痕；`PANOPT-FVECT21` **576 行**（digest `0xb0c39dab2ae86f32`，`--verify bad=0`、`--host-probe checked 576 bad 0`，预置全 ALU 状态位核对保持）；新增 `tests/float_vectors_avx512_opmask_arith.rs` 4 条 + `opcode_coverage` +2 条；差分 case 132→**133**（`avx512_opmask_arith`：1994 字节代码、12 个输出块覆盖 k0..k4 + ALU 标志）+ d48 两条（`differential::` 93→**95**）；桥白名单 22→**23**（`skipped 23 unicorn-unsupported`），可运行 case 仍 110；全量 852→**860**；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：EVEX/AVX-512 仅 128/256 位打包浮点算术、标量/广播、写掩码/归零/KMOV 与 opmask 逻辑/测试/加/交错/移位（512 位 ZMM、EVEX 标量 L=1、EVEX 扩展寄存器、EVEX 整数/洗牌/转换、AVX-512BW 字节 opmask 形态已在 0.77.0 实现（AC-85））；AVX 与 x87 仍为子集；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）；无异常向量建模；AVX/FMA3/x87/AVX2/EVEX 无 Unicorn 真后端（FVECT21/FVECT20/.../FVECT3/FVECT4 独立期望值源）**） |
| AC-85 | **AVX-512BW 字节 opmask 形态族 + PANOPT-FVECT22 期望值表（0.77.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**868** 条）+ `--test opcode_coverage`（**238** 条）+ `--test float_vectors_avx512_opmask_byte`（4 条）+ Gate 3h / Gate 5e；复用并扩展 `exec_vex_kmov`/`exec_vex_kl`/`exec_vex_ka` 覆盖 15 个规范字节形态：三源逻辑/加 `KANDB(0x41)`/`KANDNB(0x42)`/`KORB(0x45)`/`KXORB(0x47)`/`KADDB(0x4A)`（map=0F、L=1、pp=1、W=0、vvvv=k2、ModRM.reg=k1(dst)、rm=k3），单源/测试 `KNOTB(0x44)`/`KTESTB(0x99)`/`KORTESTB(0x98)`（map=0F、L=0、pp=1、W=0、vvvv=1111b），移位 `KSHIFTLB(0x32)`/`KSHIFTRB(0x30)`（map=0F3A、pp=1、L=0、W=0、vvvv=1111b + imm8，imm8≥8→0），`KMOVB`（0x90/0x91/0x92/0x93，32 位 GPR 编码取/写低 8 位零扩展、内存单字节）；除 `KTESTB`/`KORTESTB` 清空全部 ALU 位后写 ZF/CF 外全族保持 EFLAGS，`k0` 可读写；VEX.R/X/B 扩展（k8..15）与非法形态显式 Fault + `unsupported_opcodes` 留痕；`PANOPT-FVECT22` **600 行**（digest `0x2c10c9652c2e555d`，`--verify bad=0`、`--host-probe checked 600 bad 0`，独立 .s 精确编码 runner 逐行核对 k0..k7、GPR、内存与 EFLAGS）；新增 `tests/float_vectors_avx512_opmask_byte.rs` 4 条 + `opcode_coverage` +2（236→**238**）；同步替换 0.76.0 三处过时非法形态负例；差分 case 133→**134**（`avx512_opmask_byte`：2515 字节代码、15 个输出块）+ d48 两条（`differential::` 95→**97**）；桥白名单 23→**24**（`skipped 24 unicorn-unsupported`），可运行 case 仍 110；全量 860→**868**；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：EVEX 扩展寄存器、EVEX 整数/洗牌/转换、x87 超越/控制指令未做（512 位 ZMM 打包浮点算术已在 0.78.0 实现，AC-86）；AVX 与 x87 仍为子集；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）；无异常向量建模；AVX/FMA3/x87/AVX2/EVEX 无 Unicorn 真后端（FVECT22/FVECT21/.../FVECT3/FVECT4 独立期望值源）**） |
| AC-86 | **EVEX.512（512 位 ZMM）打包浮点算术 + PANOPT-FVECT23 期望值表（0.78.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**876** 条）+ `--test opcode_coverage`（**240** 条）+ `--test float_vectors_avx512_zmm_fp_arith`（4 条）+ Gate 3h / Gate 5e；`Cpu` 与 `BackendState` 新增 `zmm_hi256: [[u128; 2]; 16]` 完整建模 ZMM0..15 全 512 位，真机核准 `VZEROUPPER` 清 ZMM[511:128]、EVEX.128/256 写目的与 `VZEROALL` 清 ZMM[511:256]；落地 12 形态（6 opcode × PS/PD，`L'L=10`）：`62 F1 (0x74|0xF5) p2 op modrm`，`p2=(z<<7)|(2<<5)|(b<<4)|(1<<3)|aaa`，支持写掩码合并/归零与内存源广播 `{1to16}`/`{1to8}`；同步落地 EVEX `VMOVDQU64` 加载/存储（`0x6F`/`0x7F`，仅 `pp=2,W=1`）与 PFBT 可选 `zmm=` 字段，`BackendState.zmm_hi256` 逐位纳入严格档与语义档差分；全族保持 EFLAGS、源与内存不改写；非法形态显式 Fault + `unsupported_opcodes` 留痕；`PANOPT-FVECT23` **600 行**（digest `0x11036fe2f81b656f`，`--verify bad=0`、`--host-probe checked 600 bad 0`，独立 .s 328 字节 state + 64 字节守卫页数据区逐行核对 zmm0..zmm3/k0..k7/内存/EFLAGS）；新增 `tests/float_vectors_avx512_zmm_fp_arith.rs` 4 条 + `opcode_coverage` +2（238→**240**）；差分 case 134→**135**（`avx512_zmm_fp_arith`：2351 字节代码、24 个输出块）+ d48 两条（`differential::` 97→**99**）；桥白名单 24→**25**（`skipped 25 unicorn-unsupported`），可运行 case 仍 110；全量 868→**876**；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：EVEX 扩展寄存器、EVEX 整数/洗牌/转换、x87 超越/控制指令未做；AVX 与 x87 仍为子集；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）；无异常向量建模；AVX/FMA3/x87/AVX2/EVEX 无 Unicorn 真后端（FVECT23/FVECT22/.../FVECT3/FVECT4 独立期望值源）**） |
| AC-87 | **EVEX.256/512 标量 SS/SD（L'L=01/10）+ PANOPT-FVECT24 期望值表（0.79.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**884** 条）+ `--test opcode_coverage`（**242** 条）+ `--test float_vectors_avx512_scalar_512`（4 条）+ Gate 3h / Gate 5e；6 opcode × SS(`pp=2,W=0`)/SD(`pp=3,W=1`) × `L'L=01/10` 共 24 形态，精确编码 `62 F1 (0x76|0xF7) p2 op modrm`，`p2=(z<<7)|(ll<<5)|(1<<3)|aaa`；真机核准仅低 32/64 位受 `k[aaa]` bit0 合并/归零控制、XMM[127:bits] 恒取自第一源、ZMM[511:128] 清零、EFLAGS 保持；`PANOPT-FVECT24` **600 行**（digest `0xc9a299d322ed81b3`，`--verify bad=0`、`--host-probe checked 600 bad 0`）；新增 `tests/float_vectors_avx512_scalar_512.rs` 4 条 + `opcode_coverage` +2（240→**242**）；差分 case 135→**136**（`avx512_scalar_512`：2351 字节代码、24 个输出块）+ d48 两条（`differential::` 99→**101**）；桥白名单 25→**26**（`skipped 26 unicorn-unsupported`），可运行 case 仍 110；全量 876→**884**；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：EVEX 扩展寄存器、EVEX 整数/洗牌/转换、x87 超越/控制指令未做；AVX 与 x87 仍为子集；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）；无异常向量建模；AVX/FMA3/x87/AVX2/EVEX 无 Unicorn 真后端（FVECT24/FVECT23/.../FVECT3/FVECT4 独立期望值源）**） |
| AC-88 | **EVEX 扩展寄存器 xmm/ymm/zmm16..31 + PANOPT-FVECT25 期望值表（0.80.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**892** 条）+ `--test opcode_coverage`（**244** 条）+ `--test float_vectors_avx512_ext_regs`（4 条）+ Gate 3h / Gate 5e；`Cpu.xmm`/`ymm_hi`/`zmm_hi256` 扩到 32 项，`modrm_evex` 与 `vvvv_full` 落地 `ModRM.reg=R̄' R̄ reg3`、`ModRM.rm(mod=3)=X̄ B̄ rm3`、`vvvv=V̄' vvvv4` 覆盖 0..31；真机核准 `VZEROUPPER` 清全部 32 个 ZMM[511:128] 保留 XMM[127:0]、`VZEROALL` 清 ZMM[511:128] 与 xmm0..15 但保留 xmm16..31 低 128 位；`BackendState` 新增 `xmm_ext`/`ymm_ext`/`zmm_ext` 逐位比较，PFBT 可选 `xmm16=`/`ymm16=`/`zmm16=` 向后兼容；`PANOPT-FVECT25` **600 行**（digest `0x5bfaf32923dac7f4`，`--verify bad=0`、`--host-probe checked 600 bad 0`）；差分 case 136→**137**（`avx512_ext_regs`）+ d48 两条（`differential::` 101→**103**）；桥白名单 26→**27**（`skipped 27 unicorn-unsupported`），可运行 case 仍 110；全量 884→**892**；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：EVEX 整数/洗牌/转换、EVEX `{er}/{sae}` 其它指令、x87 超越/控制指令未做；AVX 与 x87 仍为子集；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 建模（固定 RNE）；无异常向量建模；AVX/FMA3/x87/AVX2/EVEX 无 Unicorn 真后端（FVECT25/FVECT24/.../FVECT3/FVECT4 独立期望值源）**） |
| AC-89 | **EVEX `VSQRT*`（`0x51`）+ `{er}/{sae}` 静态舍入 + PANOPT-FVECT26 期望值表（0.81.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**900** 条）+ `--test opcode_coverage`（**246** 条）+ `--test float_vectors_avx512_sqrt_er`（4 条）+ Gate 3h / Gate 5e；`exec_evex` 分派 `op2=0x51` 到 `exec_evex_sqrt`，真机核准 `pp/W`=PS/PD/SS/SD、打包单源 `V'=1 且 vvvv=1111b`、`b=1` 寄存器源 `{er}/{sae}`（`L'L` 重解释为 RNE/RD/RU/RZ 且打包强制 512 位 ZMM）、`b=1` 内存源打包广播/标量 #UD、`L'L=3` 非 `{er}` 与 `z=1 且 aaa=0` #UD；`bit_length_u128`/`isqrt_u128`/`fp_sqrt_rounded` 纯整数精确平方根 + 四种静态舍入不依赖宿主浮点模式、不引入 MXCSR；`PANOPT-FVECT26` **600 行**（digest `0x8d566bd02dc5d70e`，`--verify bad=0`、`--host-probe checked 600 bad 0`）；差分 case 137→**138**（`avx512_sqrt_er`）+ d48 两条（`differential::` 103→**105**）；桥白名单 27→**28**（`skipped 28 unicorn-unsupported`），可运行 case 仍 110；全量 892→**900**；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：EVEX 整数/洗牌/转换、EVEX `{er}/{sae}` 其它指令、x87 超越/控制指令未做；AVX 与 x87 仍为子集；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 动态建模（仅 `{er}` 静态舍入）；无异常向量建模；AVX/FMA3/x87/AVX2/EVEX 无 Unicorn 真后端（FVECT26/FVECT25/.../FVECT3/FVECT4 独立期望值源）**） |
| AC-90 | **EVEX map=0F38 `VSCALEF*`（`0x2C`/`0x2D`）+ `{er}/{sae}` 静态舍入 + PANOPT-FVECT27 期望值表（0.82.0 / WP3.7 延续）** | `cargo test --workspace --all-targets`（**908** 条，54 suites）+ `--test opcode_coverage`（**248** 条）+ `--test float_vectors_avx512_scalef_er`（4 条）+ Gate 3h / Gate 5e；`exec_evex` 把 `map=2` 且 `op2=0x2C/0x2D` 分派到 `exec_evex_scalef`，真机核准 `map=0F38`（`P0=0xF2` 起）、`pp=1 (66)`、打包 `W=0/1`=PS/PD、标量 `W=0/1`=SS/SD、三源目的=`ModRM.reg`/第一源=`vvvv_full()`（`V'` 在 `P2 bit3`）/`第二源=ModRM.rm`；`b=1` 寄存器源 `{er}/{sae}`（`L'L`=RNE/RD/RU/RZ 且打包强制 512 位 ZMM、标量 LLIG）、`b=1` 内存源打包广播/标量 #UD、`L'L=3` 非 `{er}` 与 `z=1 且 aaa=0` #UD；新增 `decode_fp`/`floor_fp_exp`/`pack_scaled`/`scale_rounded`，指数源按 **floor（向 -∞）** 转整数 `e`，对 `a*2^e` 纯整数精确有理数单次舍入，10×10 真机特殊值矩阵核准，不引入 MXCSR 动态建模；`PANOPT-FVECT27` **600 行**（digest `0x308a74642f121eeb`，`--verify bad=0`、`--host-probe checked 600 bad 0`）；差分 case 138→**139**（`avx512_scalef_er`：1931 字节代码、24 个输出块）+ d49 两条（`differential::` 105→**107**）；桥白名单 28→**29**（`skipped 29 unicorn-unsupported`），可运行 case 仍 110；全量 900→**908**；12 条 golden 零漂移 | ✅（**WP3.7 整体未达成：EVEX 整数/洗牌/转换（0F38/0F3A 其它指令）、EVEX `{er}/{sae}` 其它指令、x87 超越/控制指令未做；AVX 与 x87 仍为子集；M3 3/8；AC-11 ⚠️；Unicorn 离线桥；零外部 crate；无 MXCSR 动态建模（仅 `{er}` 静态舍入）；无异常向量建模；AVX/FMA3/x87/AVX2/EVEX 无 Unicorn 真后端（FVECT27/FVECT26/.../FVECT3/FVECT4 独立期望值源）**） |

## M2 门槛签字（0.2.0 已达成）

- [x] ① 黄金轨迹门禁真生效（12/12 基线一致 + 篡改敏感）
- [x] ② 确定性复杂度上界齐全
- [x] ③ worker 进程隔离 + 超时熔断 + 退出码归一
- [x] ④ 治理基建齐备（THIRD_PARTY / CHANGELOG / ADR 0001 / 本文件）
- [x] ⑤ 零外部 crate 依赖，可离线复现
- [x] ⑥ 性能门禁有真实阈值断言（G7 `us_per_sample` 上限）
- [x] 全量回归 **337 passed / 0 failed / 0 ignored**（debug + release；0.7.0 的 222 条 + 0.8.0 ABI 完整性 5 条 + 规则扩展 6 条 + 分层语义 2 条 + 0.9.0 evidence 明细 1 条 + 0.10.0 fuzz 单测 6 + 集成 5 + 0.11.0 真桩升级 6 + 0.12.0 缺口报表 9 + 0.13.0 识别面 2 + 0.14.0 差分 7 + 0.15.0 PFBT/语义档 10 + 0.16.0 差异归档 8 + 0.17.0 合成语料/清单 8 + 0.18.0 账本 8 + 集成 6 + 0.19.0 见证 7 + 0.20.0 发布清单 10 + 0.21.0 审计链 6 + CLI 1 + 集成 1）
- [x] fmt / clippy 零告警
- [x] 0.3.0 新增：`cargo test --test isolation` 6 passed；AC-11 由 ❌ → ⚠️ 部分达成（**不改变 M2 门槛定义**）
- [x] 0.4.0 新增：`cargo test --test isolation` 10 passed、`cargo test -p panopt-sdk --lib isolation::` 21 passed；
      strict 验证条件扩到六项实测（断网 / NNP / rlimit / 写拦截 / UID+GID 降权 / 继承 fd 不变量），
      CI Gate S6.3 上线（**M2 门槛定义仍不变**）
- [x] 0.5.0 新增：`cargo test --test isolation` 13 passed、`cargo test -p panopt-sdk --lib isolation::` 27 passed；
      只读根专项 3 passed；`satisfies_strict` 在显式 `--readonly-root` 时追加第八项，
      CI Gate S6.4 上线并校验「宿主根仍可写」（**M2 门槛定义仍不变，默认 strict 零漂移**）
- [x] 0.6.0 新增：`cargo test --test isolation` 16 passed、`cargo test -p panopt-sdk --lib isolation::` 33 passed；
      写家族收口专项 3 passed；BPF 第三段必须在默认 ALLOW 之前，`satisfies_strict` 在显式
      `--harden-writes` 时追加第九项，CI Gate S6.5 上线（**M2 门槛定义仍不变，默认 strict 零漂移**）
- [x] 0.7.0：缺陷回归编号 `REG-001`～`REG-009` 全部入库，9 条 `reg_NNN_*` 锚点测试进全量回归；
      索引见 [`docs/REGRESSIONS.md`](./REGRESSIONS.md)，PR 描述必须关联编号（WP1.7）
- [x] 0.7.0：G6 覆盖率门禁转正（CI 无 `continue-on-error`）——全工作区行覆盖率 **81.03% ≥80%**，
      `panopt-core` **100% ≥90%**；补 1 条公共访问面测试，全量 222 条（WP1.6）
- [x] 0.8.0：ABI 覆盖分层落地（ADR 0006）——Windows API **32 → 64**、Linux syscall **27 → 65**，
      真桩仅 **27 / 20** 并由 `EmulationTier` 显式标注、其余带 `observed_only`；
      内置规则 **2 → 6**，G8 指纹零漂移，CI Gate 3c 上线（WP2.2 中期里程碑）
- [x] 0.9.0：Python 研究层落地（ADR 0007）——纯标准库 `python/panopt/`（零 pip 依赖、零外部 crate），
      CLI + ctypes 双后端；冻结接口 `Engine` / `Budget` / `report.evidence` 可用；
      Rust `Report::to_json()` 追加 `evidence` 明细（C ABI 零变化）；
      **19 条契约镜像测试 + 10 个可运行示例**进 CI Gate 5d（WP2.5）
- [x] 0.10.0：确定性 fuzz 内核落地（ADR 0008）——`panopt_sdk::fuzz` 纯 std（零外部 crate），
      xorshift64* 种子可复现、五种变异算子、长度有界 64KiB、五入口（parse/reader/mem/cpu/engine）
      逐条 `catch_unwind` 0 panic；CLI `panopt fuzz` + CI Gate 9（5 种子 × 5 入口 × 1000 轮）；
      fuzz 单测 6 + 集成 5，全量 247（WP1.6 收口，**非 libFuzzer、非运行时防线**）
- [x] 0.11.0：高价值 ABI 真桩升级（ADR 0009）——Windows 真桩 **27 → 46**、Linux **20 → 35**；
      VFS / 句柄表 / 注册表 / 进程表 / 页保护产生真实状态副作用；
      全 Emulated 集合无 `observed_only` / `unimplemented`，G8 指纹零漂移，CI Gate 3d 上线；
      全量 **253** 条，覆盖率 workspace **83.57%**、core **100%**（当时 WP2.2 持续推进，识别面终局尚未达成）
- [x] 0.12.0：ABI 覆盖率缺口 Top-N 报表落地（ADR 0010）——`panopt_sdk::coverage` 区分
      Unknown / Observed、支持单样本与批量合并、Top-N 排序与稳定 JSON；
      `Engine::coverage_report()` 与 `panopt coverage <file> [--top N]` 均为增量 API；
      `Report::to_json()` / C ABI 零变化；G8 指纹零漂移，CI Gate 3e + Gate 5b CLI 冒烟上线；
      全量 **262** 条，覆盖率 workspace **83.85%**、core **100%**（当时识别面尚未达标）
- [x] 0.13.0：ABI **识别面**达成 Windows 150 / Linux 105（ADR 0011）——新增 86 + 40 个
      元数据项全部 `Observed`，真桩仍为 46 / 35；边界调用带 `observed_only` 且无
      `unimplemented`；G8 零漂移，CI Gate 3f 上线；全量 **264** 条，覆盖率
      workspace **83.92%**、core **100%**。注意这仍不等于模拟面终局，真实样本集闸门未打开。
- [x] 0.14.0：CPU 后端差分骨架落地（ADR 0012）——`panopt_cpu::differential` 以 12 个静态 case
      逐指令对照 `BackendState`（寄存器 / RIP / flags / 页摘要 / wx+SMC）；`CpuBackend` trait 零改动；
      `panopt cpu-diff` 零差异、`--inject` 每个 case 都被抓到（顶层 `equal:false`，36 处 diff）；
      CI Gate 3g 上线；全量 **271** 条，覆盖率 workspace **83.89%**、core **100%**；
      G8 / ABI 150/105 / 真桩 46/35 / C ABI 全零漂移。
      **这是接入真后端的尺子，不是真后端本身。**
- [x] 0.15.0：PFBT v1 外部后端轨迹协议与首次真后端差分（ADR 0013）——`panopt_cpu::foreign`
      白名单行解析 + `INIT`/`STATE` 前后状态重建 + fail-closed；`ComparisonProfile::{Strict,Semantic}`
      语义档忽略经论证的宿主相关字段；Unicorn 2.1.4 离线桥独立进程跑 12 case 输出 26456 字节
      PFBT v1；语义档 **12/12 相等**（`diffs:0`/`equal:true`），严格档 205 处差异属预期；
      篡改 RIP 后语义档 `equal:false`（门禁非恒真）；CI Gate 3h 上线；全量 **281** 条，
      覆盖率 workspace **84.91%**、core **98.63%**；G8 / ABI 150/105 / 真桩 46/35 / C ABI 全零漂移。
      **这是外部真后端轨迹成功接入差分，不是 Unicorn 进入 SDK 主执行路径。**
- [x] 0.16.0：差分 case 12→24 与严格档差异人工结论归档（ADR 0014）——`panopt_cpu::conclusions`
      与 CLI `--classify`；新增 12 个 case 钉死解释器期望结果，`mov_al_bh` 抓到 REG-010
      （`AH/CH/DH/BH` 高字节寄存器修复，见 `docs/REGRESSIONS.md`）；严格档 `pages` 拆分
      为 `pages` / `page_research_flags`；24 case 语义档 **24/24 相等**，严格档归档
      **441 处全 KnownNoise**（`needs_review:0` / `accepted:true`），篡改 RIP 得 **4 处 NeedsReview**
      （`accepted:false`，门禁非恒真）；CI Gate 3h 升级；全量 **289** 条，覆盖率
      workspace **85.70%**、core **100%**；G8 / ABI 150/105 / 真桩 46/35 / C ABI 全零漂移。
      **归档的是差异结论，不是真后端本体接入；Unicorn 仍是离线桥。**
- [x] 0.17.0：合成语料集与哈希清单（ADR 0015）——`panopt_sdk::corpus` 与 CLI `panopt corpus`；
      纯 std SHA-256（NIST 向量钉死）、`PANOC1` 稳定清单、`generate(seed,count)` 确定性重建、
      `verify()` 区分 mismatched/missing/extra、`stats()` 分层统计；1000 条语料 6 形态×2 OS
      全覆盖，两次重建清单**逐字节一致**，落盘 1000/1000 `all_match:true`，篡改 1 字节得
      `mismatched:1` + 退出码 3；清单解析对 `synthetic_only:false` / 错 schema / 条数不符
      fail-closed；CI Gate 3i；全量 **297** 条，覆盖率 workspace **85.97%**、core 行覆盖
      **98.63%**（函数/区域 100%）。
      **这是真实样本集接入前的底座，合成语料不是真实恶意样本，形态标签不是 ground truth，
      不计算检出率 / 误报率；WP2.3 仍 ⚠️ 部分达成。**
- [x] 0.18.0：样本准入与判定账本（ADR 0016）——`panopt_sdk::ledger` 与 CLI `panopt ledger`；
      `PANOL1` 账本 + `PANOR1` 报告、真实样本三重隔离证据 + 人工审批、哈希绑定判定、
      威胁判定必须有证据序号、完整性与 label 一致；合成语料固定 `SyntheticPoc`，
      1000 条清单生成后 `scored:0` / `metrics_available:false`；仅人工复核 / 情报确认的
      真值样本计入 TP/FP/FN/TN，ppm 整数比率稳定；CI Gate 3j；全量 **312** 条，覆盖率
      workspace **85.71%**、core 行 **100%**（区域 98.63%）。
      **账本仍未接入真实样本字节，不产出任何真实检出率 / 误报率；WP2.3 仍 ⚠️ 部分达成。**
- [x] 0.19.0：PFBT 外部轨迹见证主执行路径（ADR 0017）——`panopt_cpu::replay` 与
      `panopt_os::Emulator::run_loaded_with_backend`；内置解释器逐步执行并用 PFBT 记录
      对照客户机可见状态，语义档忽略已论证噪声、严格档逐字段；参考轨迹
      `mov_add_halt` 见证 3/3 步 `witness_ok:true` / `complete:true`，篡改 RIP 得
      `witness_ok:false` / `complete:false` / 退出码 3；默认路径与显式解释器后端
      输出逐字节一致；CI Gate 3k；全量 **319** 条，覆盖率 workspace **85.76%**、
      core 行 **100%**（区域 98.63%）。
      **这是外部轨迹见证，不是外部后端实时接管；AC-11 / 真实样本闸门 / M3 状态不变。**
- [x] 0.20.0：三平台发布流水线与 golden 回放（ADR 0018）——`panopt_sdk::release` 把 golden
      指纹提升为公共 API（G8 与发布共用同一实现），`PANOPT-REL1` 清单绑定版本 / C ABI
      `0x000100` / 双许可 / `THIRD_PARTY.md` 哈希 / 三平台目标矩阵 / CLI 与符号契约；
      固化基线 `release/PANOPT-REL1.json` 回放 `ok:true`（golden 摘要 `0x4edaaa145dc55759`），
      三份清单 `cross-check` 得 `manifests:3 / ok:true`，篡改任一指纹退出码 3；
      `THIRD_PARTY.md` CRLF 行尾规范化后哈希不变；`ci.yml` Gate R1–R5 + `release.yml`（`v*` tag）；
      全量 **329** 条，覆盖率 workspace **85.42%**、core 行 **100%**（区域 98.63%）。
      **golden 回放只证明三平台行为一致，不是检出率验证；AC-11 / 真实样本闸门 / M3 未达成项不变。**
- [x] 0.22.0：**修复 PE 导出入口点假地址缺陷**（ADR 0020 / WP3.5）——`Image.exports`
      由 `Vec<String>` 改为 `Vec<Export { name, rva }>`，按 name → ordinal → function RVA
      映射解析真实地址；`rva=0`（转发器/空槽）与越界 RVA 一律不执行并记 note。
      负样本 `build_export_hidden_pe()`（主入口只有 `hlt`、注入链藏在导出函数）**不进
      `all()`**，12 条 golden 零变动。**回退缺陷后该样本判定为 `Clean`（证据为空）**，
      证明这是真实漏报而非空转。全量 **345** 条；覆盖率 workspace **85.62%**、core 行 **100%**；
      golden 摘要 `0x4edaaa145dc55759` 零漂移。
      **导出遍历仍受 `entrypoint_limit` 约束（有界）；WP3.5 整体未达成；AC-11 ⚠️ 与 M3 结论不变。**
- [x] 0.21.0：单次判定可复核审计链（ADR 0019）——`panopt_sdk::audit` 的 `PANOPT-AUDIT1`
      用 SHA-256 链绑定输入哈希/长度、三重预算、每条证据、CAPE 轨迹、判定全字段、报告全字段
      与公共 `report_fingerprint`；`verify()` 包内自洽、`replay()` 原始样本重扫；`from_scan()`
      拒绝缓存报告。CI Gate 3m 强制证据篡改与错样本回放都退出 3。
      全量 **337** 条，覆盖率 workspace **85.24%**、core 行 **100%**（区域 99.02%、函数 100%）。
      **审计链不是数字签名，也不产出检出率；AC-11 / 真实样本闸门 / M3 未达成项不变。**
- [x] 0.28.0：新 opcode 接入真后端差分（ADR 0026 / AC-36）——`panopt_cpu::differential`
      的 `CASES` 从 24 扩到 **41**，新增 17 个覆盖 0.27.0 新 opcode 的确定性 case
      （flags 敏感指令把结论物化到前 8 通用寄存器，`REP` 用 `RCX=1` 单元素，
      `PUSHF`/`POPF` 因 RFLAGS 栈差异继续由 `opcode_coverage.rs` 覆盖）；Unicorn 2.1.4
      bridge 对 REP/REX/0x66 前缀做驱动层 step 边界归一化（数据已变但 RIP 不动时继续
      `emu_start` 直到 RIP 前进，不改寄存器/内存结果）。语义档 **41/41 相等**
      （`diffs:0` / `equal:true`）；严格档归档 **685 处全 KnownNoise**
      （`needs_review:0` / `accepted:true`）；篡改 RIP 与篡改 `bswap_rax` RAX 各自
      `accepted:false`、退出 1（两条断言各自从干净副本出发）。新增 d7 / d8 / f7
      反证链（case 在册 + 结果可篡改检测 + PFBT 往返与宿主噪声容忍）；全量 **450** 条，
      12 条 golden 判定逐字段零变化、`golden_digest` 与规则集指纹未变。
      **Unicorn 仍是离线桥、非实时接管；PUSHF/POPF 仍未纳入真后端差分；M3 / AC-11 不变。**
- [x] 0.29.0：ALU 标志语义修复与真后端差分（ADR 0027 / AC-37）——探查更正后发现
      0x00–0x3f ALU 主体早已实现，真实缺陷在 `alu_apply` 的**标志语义**：
      `OF` 清零后从未按有符号溢出置位、`SBB` 借位判定漏输入 CF、PF/AF 未建模
      （`JP`/`JNP` 恒 false/true）。本版修正 OF/SBB CF（`a < b + CF`，u128 防回绕），
      新增 `PF`(bit2)/`AF`(bit4) 常量与 `ALU_FLAGS`/`MODELED_FLAGS` 掩码，
      `condition()` 接上真实 PF，`PUSHF`/`POPF` 扩到 7 位建模标志。新增 5 个差分 case
      （`add_overflow_seto`/`sub_overflow_seto`/`sbb_carry_in_setb`/`parity_even_setp`/
      `parity_odd_setnp`），统一用 `SETcc` 把标志物化到 RDX 供语义档比较，`CASES`
      41→**46**。语义档 **46/46 相等**、严格档 **793 处全 KnownNoise**；新增第三条
      篡改断言（篡改 `add_overflow_seto` 的 RDX 物化值，`accepted:false`）；新增 d9/d10
      反证 + 源级退回验证（OF/SBB 改回旧行为精准变红，恢复后全绿）。全量 **460** 条，
      12 条 golden 判定逐字段零变化、`golden_digest` 与规则集指纹未变。
      **AF 无直接 SETcc、未纳入 PFBT 差分；PUSHF/POPF 因真 RFLAGS 恒 1 位与 IF 位
      仍未纳入；Unicorn 仍是离线桥；M3 / AC-11 不变。**

- [x] 0.30.0：LAHF/SAHF 物化 AF 与 PUSHF/POPF 接入差分（ADR 0028 / AC-38）——
      0.29.0 登记的两条边界一并消掉：`AF` 无直接 `SETcc`，改用单字节
      `LAHF`(0x9f)/`SAHF`(0x9e) 把 `SF:ZF:0:AF:0:PF:1:CF` 装进 AH
      （bit1 恒 1、bit3/5 恒 0 与真 CPU 一致，可与 Unicorn 逐位比较），
      `ALTER AH → SAHF → LAHF` 双向验证；PUSHF 栈镜像的 RFLAGS 未建模位由
      `semantic_ignores_memory` 按 case 在语义档归一化，
      `conclusions::classify_for_case` 复用同一判定把严格档 `pages` 差异归
      `KnownNoise`（普通 case 仍 `NeedsReview`）。`CASES` 46→**50**，新增
      `af_carry_lahf`/`af_borrow_lahf`/`sahf_clears_aux`/`pushf_popf_lahf`；
      语义档 **50/50 相等**、严格档 **902 处全 KnownNoise**；新增第 4 条
      篡改断言（翻转 LAHF 的 AH bit4，`accepted:false`），四条断言各自从干净副本出发。
      `opcode_coverage` 35→**39**、全量 **468** 条；12 条 golden 判定零漂移。
      **Unicorn 仍是离线桥；WP3.7 整体未达成；M3 / AC-11 不变。**

- [x] 0.31.0：ENTER 栈帧指令与真后端差分（ADR 0029 / AC-39）——0.30.0 边界清单仍
      点名单字节 `0xC8`。本版按 Intel 伪代码实现 64 位栈帧：`nesting=0` 不压 frameTemp，
      `n>0` 时逐层复制 `[RBP-8]` 并压 frameTemp，`imm8 & 0x1f`、`frameSize` 零扩展，
      失败即 `Step::Fault`；确认 `0F C8..CF` 的 BSWAP 是另一条路径。新增 4 个差分 case
      （`enter_level0_frame`/`enter_level1_frame`/`enter_level2_frame`/
      `enter_leave_roundtrip`，46→50→**54**），语义档 **54/54 相等**、严格档
      **954 处全 KnownNoise**；新增第 5 条篡改断言（翻转 `enter_level0_frame` 的 RBP，
      `accepted:false`），五条断言各自从干净副本出发。新增 d14/d15 与 PFBT f9 往返见证。
      `opcode_coverage` 39→**43**、全量 **474** 条；12 条 golden 判定零漂移。
      **Unicorn 仍是离线桥；WP3.7 整体未达成；M3 / AC-11 不变。**

- [x] 0.32.0：SSE2 最小可用子集与 XMM 逐位差分（ADR 0030 / AC-40）——0.31.0 边界清单仍
      点名 SSE。本版落地 SSE2 整数子集：`Cpu.xmm: [u128;16]` 纳入 `BackendState`，
      `MOVDQU`/`PXOR`/`PADDD`(0F FE)/`PADDW`(0F FD)/`MOVD` 按 lane 语义执行；PFBT v1
      `STATE` 增 `xmm=` 字段（缺省全 0 向后兼容），XMM 逐位进入两档比较、`DiffKind::Xmm`
      归 `NeedsReview`。新增 4 个差分 case（54→**58**），语义档 **58/58 相等**、严格档
      **1058 处全 KnownNoise**；新增第 6 条篡改断言（翻转 `sse2_paddd_lanes` 的 XMM0，
      `accepted:false`），六条断言各自从干净副本出发。新增 d16/d17 与 PFBT f7 见证扩展。
      `opcode_coverage` 43→**48**、全量 **481** 条；12 条 golden 判定零漂移。
      **真后端差分当场纠正 PADDD opcode 误用 0xFD 的语义缺陷（0F FD 实为 PADDW，规范
      PADDD 是 0F FE）。x87/AVX/SSE 浮点仍未实现；Unicorn 仍是离线桥；WP3.7 整体未达成；M3 / AC-11 不变。**

- [x] 0.33.0：SSE2 整数逻辑、减法与相等比较（ADR 0031 / AC-41）——0.32.0 边界清单仍
      点名 SSE。本版在 `Cpu.xmm: [u128;16]` 上补齐 `PAND`/`PANDN`/`POR`/`PSUBW`/
      `PSUBD`/`PCMPEQD`，并用公共骨架 `exec_xmm_lane_op` 先 mask lane 再回调，确保
      32/16 位减法借位不跨 lane 传播。新增 4 个差分 case（58→**62**），语义档
      **62/62 相等**、严格档 **1194 处全 KnownNoise**；新增第 7 条篡改断言（翻转
      `sse2_psubd_lanes` 的 XMM0 lane1，`accepted:false`），七条断言各自从干净副本出发。
      新增 d18 与 PFBT f7 见证扩展。`opcode_coverage` 48→**52**、全量 **486** 条；
      12 条 golden 判定零漂移。      **x87/AVX/SSE 浮点、`PADDQ`/`PSUBQ`、饱和整数仍未实现；
      Unicorn 仍是离线桥；WP3.7 整体未达成；M3 / AC-11 不变。**

- [x] 0.34.0：SSE2 64 位整数与移位 lane 语义（ADR 0032 / AC-42）——0.33.0 边界清单点名
      `PADDQ`/`PSUBQ`。本版补齐 2×64 位 wrapping 加减与 16/32/64 位移位（含立即数形式），
      `xmm_lane_add/sub/shl/shr/sar` 先 mask 再回调，count 超界归零、算术右移按符号位饱和。
      新增 5 个差分 case（62→**67**），语义档 **67/67 相等**、严格档 **1370 处全 KnownNoise**；
      新增第 8 条篡改断言（翻转 `sse2_qword_shifts` 的 XMM0 lane1，`accepted:false`），
      八条断言各自从干净副本出发。新增 d19 与 PFBT f7 见证扩展。`opcode_coverage`
      52→**60**、全量 **495** 条；12 条 golden 判定零漂移。**真后端差分抓到 Unicorn 2.1.4
      寄存器计数移位 quirk（高 lane 复用 lane0 count、16/32 位不提交），差分改用立即数形式
      而解释器保留两种形式；x87/AVX/SSE 浮点与饱和整数仍未实现；Unicorn 仍是离线桥；
      WP3.7 整体未达成；M3 / AC-11 不变。**
- [x] 0.35.0：SSE2 饱和整数加减 lane 语义（ADR 0033 / AC-43）——0.34.0 边界清单点名
      饱和整数未实现。本版补齐 `PADDSB/W`、`PADDUSB/W`、`PSUBSB/W`、`PSUBUSB/W`，
      复用 `exec_xmm_lane_op` 骨架，回调用 Rust `saturating_add/sub` 完成有符号/无符号
      各自上下界钳制，8 个 opcode 编码经 Unicorn 2.1.4 逐条最小实验确认。
      新增 5 个差分 case（67→**72**），语义档 **72/72 相等**、严格档 **1610 处全 KnownNoise**；
      新增第 9 条篡改断言（翻转 `sse2_saturate_high_lanes` 高位 16 位 lane bit96，
      `accepted:false`），九条断言各自从干净副本出发。新增 d20/d21。`opcode_coverage`
      60→**65**、全量 **502** 条；12 条 golden 判定零漂移。期望值由独立 Python 语义
      计算器推导、不从解释器输出抄写；x87/AVX/SSE 浮点与 SSE2 饱和乘/打包仍未实现；
      Unicorn 仍是离线桥；WP3.7 整体未达成；M3 / AC-11 不变。**
- [x] 0.36.0：SSE2 整数乘法与 min/max lane 语义（ADR 0034 / AC-44）——0.35.0 边界
      清单点名乘法与 min/max 未实现。本版补齐 `PMULLW`/`PMULHW`/`PMINUB`/`PMAXUB`/
      `PMINSW`/`PMAXSW`，6 个 opcode 编码经 Unicorn 2.1.4 逐条最小实验确认。
      真后端差分反证发现并修复 `exec_xmm_lane_op` 写回未 mask 到 lane 宽度的缺陷：
      乘法 32 位乘积左移污染相邻 lane，修复为 `out |= (op(a,b) & mask) << shift`，
      lane 隔离由「特定闭包成立」提升为「对所有闭包成立」。新增 3 个差分 case
      （72→**75**），语义档 **75/75 相等**、严格档 **1754 处全 KnownNoise**；
      新增第 10 条篡改断言（翻转 `sse2_mul_low_high` 高位 lane bit96，`accepted:false`），
      十条断言各自从干净副本出发。新增 d22，宏 `sat_case!` 泛化为 `lane_case2!`。
      `opcode_coverage` 65→**68**、全量 **506** 条；12 条 golden 判定零漂移。
      期望值由独立 Python 语义计算器推导、与 d16 末态 XMM 交叉印证；PMULUDQ 因
      真后端高 lane quirk 不纳入；x87/AVX/SSE 浮点、SSE2 饱和乘/打包仍未实现；
      Unicorn 仍是离线桥；WP3.7 整体未达成；M3 / AC-11 不变。**
- [x] 0.37.0：SSE2 打包窄化 lane 语义（ADR 0035 / AC-45）——0.36.0 边界清单
      点名打包窄化未实现。本版补齐 `PACKSSWB`/`PACKUSWB`/`PACKSSDW`，首次引入
      非对称 `exec_xmm_pack_op` 骨架：两源各自窄化，目的 reg 结果写低 64 位、
      源 rm 结果写高 64 位。上一版探针误判 PACK FAIL（只算低 4 lane 且 PACKUSWB
      错用无符号输入），修正后 3 条 opcode 经 Unicorn 2.1.4 逐字节确认。新增 2 个
      差分 case（75→**77**），语义档 **77/77 相等**、严格档 **1850 处全 KnownNoise**；
      新增第 11 条篡改断言（翻转 `sse2_pack_wb` 高半 bit96，`accepted:false`），
      十一条断言各自从干净副本出发。新增 d23，`opcode_coverage` 68→**71**、
      全量 **510** 条；12 条 golden 判定零漂移。期望值由独立 Python 语义计算器
      从差分字节常量推导、与 Unicorn 真后端逐位印证；PUNPCK/SHUF 交错与洗牌、
      x87/AVX/SSE 浮点、SSE2 饱和乘、`PMULUDQ` 仍未实现；Unicorn 仍是离线桥；
      WP3.7 整体未达成；M3 / AC-11 不变。**
- [x] 0.38.0：SSE2 PUNPCK 交错 lane 语义（ADR 0036 / AC-46）——0.37.0 边界清单
      点名 PUNPCK 交错未实现。本版补齐 8 个 opcode，L 取低半、H 取高半，按
      8/16/32/64 位 lane 交错，目的 reg 元素在前、源 rm 元素在后。新增 4 个
      差分 case（77→**81**），语义档 **81/81 相等**、严格档 **2042 处全 KnownNoise**；
      新增第 12 条篡改断言（翻转 `sse2_punpck_high_bw_wd` 的 bit8 交错元素，
      `accepted:false`），十二条断言各自从干净副本出发。新增 d24，`opcode_coverage`
      71→**75**、全量 **516** 条（0.38.0 补 REG-011 锚点 +1）；12 条 golden 判定零漂移。期望值由独立 Python
      语义计算器推导、与 Unicorn 真后端逐位印证；SHUF/PSHUFD 洗牌、x87/AVX/SSE
      浮点、SSE2 饱和乘、`PMULUDQ` 仍未实现；Unicorn 仍是离线桥；WP3.7 整体
      未达成；M3 / AC-11 不变。**

- [x] 0.39.0：SSE2 洗牌与 PMULUDQ 语义（ADR 0037 / AC-47）——0.38.0 边界清单
      点名 SHUF/PSHUFD 洗牌与 `PMULUDQ` 未实现。本版补齐 `PSHUFD`/`SHUFPS`/
      `PSHUFB`/`PMULUDQ` 共 4 个 opcode 形态（`66 0F 70 imm8` / `0F C6 imm8` /
      `66 0F 38 00` 二级转义 / `66 0F F4`），各带专用骨架且彼此分离：`PSHUFD`
      源是 rm 不是目的 reg、`SHUFPS` 低 2 dword 取目的 reg 且高 2 dword 取源 rm
      （与 PSHUFD 相反）、`PSHUFB` 逐字节查表且 mask bit7→清零、`PMULUDQ` 每 64 位
      lane 只取两源低 32 位无符号乘。新增 4 个差分 case（81→**85**），语义档
      **85/85 相等**、严格档 **2234 处全 KnownNoise**；新增第 13 条篡改断言
      （翻转 `sse2_pshufd` 的 lane3 bit96，`accepted:false`），十三条断言各自从
      干净副本出发。新增 d25，`opcode_coverage` 75→**79**、全量 **521** 条；
      12 条 golden 判定零漂移。期望值由独立 Python 语义计算器推导、与 Unicorn
      真后端逐位印证；`0F 38` 只实现 `00`；`PSHUFLW`/`PSHUFHW`/`PSHUFW`、x87/AVX/SSE
      浮点、SSE2 饱和乘仍未实现；Unicorn 仍是离线桥；WP3.7 整体未达成；
      M3 / AC-11 不变。**

- [x] 0.40.0：CLI 覆盖率收口 + 常驻后端可行性探测（ADR 0038 / 0039 / AC-48）——
      0.39.0 全量审计留下的 A–E 五项里，C 与 D 在本版收尾（A/E 随 0.39.0、B 即 0.39.0
      的 SSE2 洗牌与 PMULUDQ）。**本版不改任何指令语义、不改公开契约**。
      C：`src/bin/panopt.rs` 行覆盖 **61.79% → 91.25%**（区域 89.49%）、全工作区
      **87.94% → 90.85% 区域 / 90.74% 行**；新增 7 条 CLI 分族测试与 `args_of` /
      `tmp_dir` / `fixture_dir` 三个 `#[cfg(test)]` 辅助；三条边界钉死——
      `persistence_windows.exe` 判 suspicious=1（另加 clean 对照）、`corpus --verify`
      负例 exit 3、`cmd_isolate` 在 `cargo test` 下只断言参数守卫返回 64。
      D：常驻 Unicorn 进程探测——case 级 **6181 µs/次**（P50 4933）、**step 级 2053 µs/往返**、
      语义 **85/85 逐字节相等**（`rdtsc_cpuid` 既有已知噪声）；结论：**case 级/批级可行、
      step 级 RPC 不可行**（单 case 40~80 ms、85 case 光通信 3.4~6.8 s），**不接入默认路径**，
      `CpuBackend::step` 契约不变。全量 **521 → 528**（bin panopt 21 → 28），debug/release
      双跑各 528；12 条 golden 零漂移；发布点版本三处一致 0.40.0（Gate R0）；
      `release --verify ok:true`。仍不实现 x87/AVX/FMA/SSE 浮点、SSE2 饱和乘、
      `PSHUFLW`/`PSHUFHW`/`PSHUFW`；`0F 38` 只实现 `00`；Unicorn 仍是离线桥（未接常驻后端）；
      WP3.7 整体未达成；M3 停在 3/8；AC-11 ⚠️。

- [x] 0.41.0：SSE2 16 位洗牌 `PSHUFLW` / `PSHUFHW`（ADR 0040 / AC-49）——
      0.39.0 边界清单点名 `PSHUFLW`/`PSHUFHW`/`PSHUFW` 未实现；三者在同一个 `0F 70`
      操作码上**只能靠前缀区分**（`F2`/`F3`/`66`，无前缀是 MMX `PSHUFW`）。0.40.0 的
      `exec_0f` 拿不到 `rep`，`F2/F3 0F 70` 会被静默当成 PSHUFD 执行 —— 本版修掉：
      `exec_0f` 新增 `rep: u8` 参数、0x70 按前缀分派、无前缀显式 Fault；新增
      `exec_xmm_pshuf_w(high: bool)` 骨架（16 位 word 粒度、源 = rm、未洗的那一半也取
      源 rm 原位）。探针 6 组 imm 12/12 印证（初版「保留半 = 目的 reg 原值」被 Unicorn
      全数否掉）。新增 2 个差分 case（85→**87**），语义档 **87/87 相等**、严格档
      **2330 处全 KnownNoise**；新增 d26（word2 bit32）与第 14 条篡改断言
      （`sse2_pshuflw` bit32 → `accepted:false`）；`opcode_coverage` 79→**82**、
      全量 **528→532**；12 条 golden 零漂移；发布点版本三处一致 0.41.0；
      `release --verify ok:true`。仍不实现 `PSHUFW`（MMX，显式 Fault）、x87/AVX/FMA/SSE
      浮点、`0F 38` 其它二级 opcode；Unicorn 仍是离线桥；WP3.7 整体未达成；
      M3 停在 3/8；AC-11 ⚠️。
- [x] 0.42.0：SSE2 字节/字补齐 8 个 opcode（ADR 0041 / AC-50）——
- [x] 0.43.0：SSE2 跨 lane 归约与平均（ADR 0042 / AC-51）——
- [x] 0.44.0：SSE2 XMM↔GPR / 字节移位 / SHUFPD（ADR 0043 / AC-52）——
- [x] 0.45.0：确定性 / fail-closed / fuel 审计（ADR 0044 / AC-53）——
- [x] 0.46.0：常驻批级接口候选设计（ADR 0045 / AC-54）——
      零代码改动；依据 ADR 0039 实测收敛成批级契约草案（`run_case`/`run_batch`、
      `step` 零改动、六条准入门槛、失败自动回退离线桥），明确**不接入默认路径**
      （常驻整批 525 ms vs 一次性桥 562 ms 收益有限、step 级 2053 µs 出局）。
      是否实施由用户另行决定。551 测试 / 94 case / 严格档 2646 全不变；
      12 条 golden 零漂移；新增 §13.41。边界不变：WP3.7 未达成、M3 3/8、AC-11 ⚠️。
      9 处 HashMap/HashSet 逐处判定无迭代进输出、142 处 Fault 五类抽样分类正确、
      fuel 每 step 扣 1 无漏扣，**三项均零缺陷**（如实不虚构 REG-012）。
      补 2 条锚点断言（MMX 不污染未实现报表、逐 step 扣 fuel + fuel 耗尽 fail-closed）。
      opcode_coverage 96→**98**、全量 549→**551**；94 case / 严格档 2646 不变；
      12 条 golden 零漂移；发布点三处一致 0.45.0。新增 §13.40 审计结论表。
      仍不实现 x87/AVX/FMA/SSE 浮点；Unicorn 离线桥；WP3.7 未达成；M3 3/8；AC-11 ⚠️。
      首次只写 GPR 不写 XMM（`PMOVMSKB`/`MOVMSK*`/`PEXTRW`），`PINSRW` 反向插字；
      SHUFPD imm 规则与 SHUFPS 完全不同由探针逐条确认。探针 23/23 + 独立 Python 印证。
      case 91→**94**、d29（RAX bit7，首次 GPR 侧）、第 17 条篡改断言；
      opcode_coverage 91→**96**、全量 543→**549**；语义档 94/94、严格档 **2646 全 KnownNoise**；
      12 条 golden 零漂移；发布点三处一致 0.44.0；新增 §13.39 SSE2 整数覆盖表。
      SSE2 整数表已清表；仍不实现 x87/AVX/FMA/SSE 浮点；Unicorn 离线桥；M3 3/8；AC-11 ⚠️。
      `PMADDWD`/`PSADBW` 输出 lane 比输入宽，新增 `exec_xmm_reduce_op` 骨架；
      `PAVGB`/`PAVGW` 用 `(a+b+1)>>1` 避免进位丢失。探针 12/12 + 独立 Python 印证。
      case 89→**91**、d28（bit64）、第 16 条篡改断言；opcode_coverage 88→**91**、
      全量 539→**543**；语义档 91/91、严格档 **2522 处全 KnownNoise**；
      12 条 golden 零漂移；发布点三处一致 0.43.0。仍不实现 x87/AVX/FMA/SSE 浮点；
      Unicorn 仍是离线桥；WP3.7 整体未达成；M3 停在 3/8；AC-11 ⚠️。
      边界盘点在 `exec_0f` 的 68 个分支里逐条 grep，确认 SSE2 整数表仍缺 20 条指令；
      Unicorn 2.1.4 两组数据 × 8 指令 = 16/16 印证（初版 `PCMPEQB` 相等 lane 写成
      0xffff 被交叉抓出）。8 个 opcode 全复用 `exec_xmm_lane_op`，不加新骨架。
      新增 2 个 case（87→**89**）、d27（byte1 bit8）与第 15 条篡改断言；
      `opcode_coverage` 82→**88**、全量 532→**539**；语义档 89/89 相等、
      严格档 **2426 处全 KnownNoise**；12 条 golden 零漂移；发布点版本三处一致 0.42.0。
      仍不实现 x87/AVX/FMA/SSE 浮点；Unicorn 仍是离线桥；WP3.7 整体未达成；
      M3 停在 3/8；AC-11 ⚠️。

## 缺陷回归编号（WP1.7）

- **编号索引**：[`docs/REGRESSIONS.md`](./REGRESSIONS.md) — **16 条**真实缺陷、根因、修复、主锚点与 REG 锚点一一对应（0.16.0 REG-010 高字节寄存器、0.36.0 REG-011 lane 掩码缺陷，后者由 0.38.0 补登锚点；0.47.0 REG-012 JSON 解析器递归无深度上限致栈溢出；0.48.0 引入 / 0.49.0 修复 REG-013 标量 SQRT 误用目的旧值；0.57.0 引入 / 0.58.0 修复 REG-015 FMA3 NaN 优先级与 REG-016 FMA3 无效运算结果；**0.59.0 x87 子集实现期间无新增缺陷**；**0.60.0 x87 比较/整数转换实现期间无新增已发布缺陷**）。
- **测试约束**：历史测试名保留（稳定文档命令），每条缺陷追加 `reg_NNN_*` 薄锚点测试；
  `cargo test --workspace --all-targets reg_ -- --nocapture` 可一次跑完全部编号。
- **流程约束**：新缺陷先在 REGRESSIONS 登记编号，再补最小复现测试，最后改代码；
  PR 描述必须出现 `REG-NNN`，涉及契约/golden 时同时关联 ADR 或 golden diff 理由。

## M3 未达成项（登记，不伪装完成）

- [ ] AC-11 **⚠️ 仍部分达成，剩余项**：Windows AppContainer / Job Object、外层 VM / gVisor（**仍必须先于真实样本集**）；以及**默认基线未启用**只读根与写家族收口（0.5.0 / 0.6.0 已实现为显式可选开关并有实测证据，但不改变默认行为）。**写拦截与只读根都不等价于完整文件系统隔离**：0.6.0 已把 `fd≥3` 的 `write` 家族收口，但 `fd 0/1/2` 仍可写（父进程指向受控 sink）；`KNOWN_GAPS` 默认 4 条不因单个开关减少，只有启用只读根且双证据齐备时 `active_gaps()` 在本次执行减到 3 条。
      0.4.0 消掉 UID/GID 降权与继承 fd 两条；0.5.0 把只读根从「未接入」改为「默认未启用、实测后可消除」；0.6.0 把 `write` 家族 `fd≥3` 旁路改为「显式启用后 EPERM」。
- [ ] 真 CPU 后端（icicle-emu / WHP）**本体**与子集解释器差分（0.14.0 已落差分骨架与 Gate 3g；0.15.0 已用 Unicorn 2.1.4 独立进程经 PFBT v1 完成首次真后端差分；0.16.0 差分扩到 24 case、语义档 24/24 相等、严格档 441 处差异全归档为已知结论并抓到 REG-010；0.19.0 让 PFBT 轨迹以见证后端进入 SDK 主执行路径；0.28.0 把 0.27.0 新增 17 个 opcode 接入差分、case 扩到 41、语义档 41/41 相等、严格档 685 处差异全归档；0.29.0 修复 ALU 标志语义（OF/SBB CF/PF/AF）、case 扩到 46、语义档 46/46 相等、严格档 793 处全归档——但 Unicorn 仍是离线桥、并非实时接管，icicle-emu / WHP 适配层与真实样本差分仍未接入）
- [ ] Windows API ≥150 / Linux syscall ≥100：识别面 0.13.0 已达 **150 / 105**，真桩 **46 / 35**；**模拟面终局与真实样本集闸门仍未达成**
- [ ] 真实样本集 ≥1000（隔离 VM 内，CI 只存哈希清单；0.17.0 已有合成语料清单底座，0.18.0 已有准入与判定账本，但均未接入真实样本字节）
- [ ] 真 `cargo-fuzz` 24h 0 panic（**0.10.0 已以纯 std 确定性 fuzz 内核收口 WP1.6：五入口 × 多种子 0 panic + CLI 5000×5 + CI Gate 9，见 ADR 0008；但 libFuzzer 24h 字面仍未达成**）
- [ ] PyO3 可 `pip install`（**0.9.0 用纯标准库 ctypes + CLI 落地 Python 研究层并按 ADR 0007 冻结接口；PyO3 扩展模块方案仍未做、也非当前路线**）
- [x] 三平台发布流水线 + golden 回放（**0.20.0 已落地 WP2.7**：ubuntu / windows / macos 构建 + CLI 冒烟 + golden 回放 + 许可复核 + 三平台清单 cross-check，Gate R1–R5 / `release.yml`，见 ADR 0018；此项 M3 门槛达成）
- [x] 单次判定可复核审计链（**0.21.0 已落地**：`PANOPT-AUDIT1` + `panopt audit` 三模式 + Gate 3m；`verify` 自洽、`replay` 原始样本重扫，缓存报告 fail-closed，见 ADR 0019；此项研究侧可复核性达成，**不是签名/检出率**）

## 红线复核（每次发布必须重勾）

- [ ] 单 API 不定罪 —— 代码与单测双重强制
- [ ] 执行不完整绝不报 clean —— fail-closed 默认值 + 双重兜底
- [ ] 模拟事件一律 `attempted` —— `Trace::push` 强制
- [ ] 能力 ≠ 恶意、轨迹 ≠ 既成事实 —— `norm:` 归一化不改原始名
- [ ] 分数不是结论 —— 标签/证据链/覆盖率并列
- [ ] 内存安全 ≠ 抗 DoS —— 九类上限齐全
- [ ] **预检通过 ≠ 措施生效** —— strict 必须先跑 `isolation-probe`，实测 `socket_errno` / `fs_write_errno` / `uid`+`gid` / `open_fds` / `netns` inode / `rlimit`；只读根再验 `root_write_errno` / `root_readonly` / mnt ns inode；验证不过绝不 spawn 扫描 worker（ADR 0002 / 0003 / 0004 / 0005）
- [ ] **EACCES 不是 seccomp 成功、也不是只读根** —— `fs_write_blocked` 只认 EPERM；`root_readonly` 要求 `access(W_OK)==EROFS(30)` 且 mountinfo 根选项含 `ro`，目录权限造成的 EACCES 一律按「未验证」处理
- [ ] **隔离闸门 fail-closed** —— 能力不可用输出 `incomplete` / exit 3，不静默跑未隔离的扫描；默认 `isolate` 仍如实暴露「无网络隔离、无写拦截、未降权、根可写」
- [ ] **没有做的措施不许假装做了** —— 默认 strict 的 `mount_ns` 只报告不变更，日志须出现 `mount_ns_changed=false root_readonly=false`；只有显式 `--readonly-root` 才允许 `true`
- [ ] **只读根不许反噬宿主** —— `MS_REC|MS_PRIVATE` 失败必须短路、不得 remount ro；CI 用「跑完宿主根仍可写」回归（0.5.0 修掉的真实缺陷）
- [ ] **EPERM 与 EROFS 不许混认** —— `fs_write_errno=1`（新建写打开）、`fd_write_errno=1`（已打开 fd≥3 写）与 `root_write_errno=30`（只读挂载）是三条独立证据，合并成一个「文件不可写」布尔就是假成功
- [ ] **写家族 JEQ 必须先于默认 ALLOW** —— 控制流放反时数组形状全对但 `write` 在 ALLOW 处提前返回；单测 `write_fd_checks_precede_default_allow()` 与 Gate S6.5 必须常绿（ADR 0005）
- [ ] **AC-11 差距不被闸门掩盖** —— `KNOWN_GAPS` 常量 4 条在闸门通过时照样输出；`active_gaps()` 只在只读根双证据齐备时本次返回 3 条；真实样本集闸门不因 0.4.0 / 0.5.0 / 0.6.0 打开
- [ ] **缺陷必须编号且锚点可跑** —— 修复不入库等于没修；`REG-NNN` 索引、`reg_NNN_*` 测试与 PR 描述三者缺一不可（WP1.7）
- [ ] **差分门禁不许恒真** —— `panopt cpu-diff` 顶层必须 `diffs:0 / equal:true`；`--inject` 必须出现 `equal:false`，否则 Gate 3g 失效（ADR 0012）
- [ ] **合成语料不许变成检出结论** —— `ledger` 从 `PANOC1` 生成的账本必须 `scored:0` / `metrics_available:false`；`seed_kind` / `SyntheticPoc` 不是 ground truth（ADR 0015 / 0016）
- [ ] **准入证据不许被跳过** —— 真实样本缺 VM 隔离 / 断网 / 哈希校验或 `approved=false` 时拒绝记录判定；判定哈希与准入哈希不符即拒绝；威胁判定缺 `evidence_seqs` 即拒绝；`incomplete` 永不评分（ADR 0016）
- [ ] **语义档跳过字段必须可论证且严格档兜底** —— `foreign` 语义档跳过的 RDTSC/CPUID 输出寄存器、flags 未用位、R8–R15、诊断文本必须有明确理由；严格档仍逐字段比较；篡改外部轨迹任一保留字段必须 `equal:false`，否则 Gate 3h 失效（ADR 0013）
- [ ] **轨迹见证不许冒充实时后端** —— `backend-verify` 只让 PFBT 轨迹约束主执行路径；状态分叉必须 `Step::Fault` → `complete:false` / 退出码 3，参考轨迹必须 `witness_ok:true`，否则 Gate 3k 失效（ADR 0017）
- [ ] **golden 回放不许双份实现、不许冒充检出率** —— G8 测试与 `release --verify` 必须共用 `report_fingerprint` 单一实现；篡改任一 golden 指纹必须退出码 3、三份清单 cross-check 必须不一致；`THIRD_PARTY.md` 行尾规范化只消除 CRLF，不得掩盖内容变更；本仓库无独立 LICENSE 文件，许可复核以 `Cargo.toml` 声明 + `THIRD_PARTY.md` 为准（ADR 0018）
- [ ] **编造的环境值不许不披露、不许冒充真实观测** —— 返回值取自 `SpoofConfig` 的事件必须打 `spoofed:builtin`、必须计入 `Report`、必须在 notes 里主动声明；`return_override` 必须按「是否显式指定」计数（覆盖值等于原值也要留痕）；`is_builtin_spoofed` 是白名单，新增编造桩必须同步加入；环境欺骗必须**真的能改变判定**（同一份字节两种 spoof 两种判定），否则 `SpoofConfig` 只是文档里的一句话（ADR 0023）
- [ ] **静态 triage 不许成为「不模拟」的 silently 充分条件** —— `low_imports` 阈值不得回退到 3（4 导入注入链曾被判 Clean）；研究场景必须用 `ScanOptions::force_emulate`；批量初筛保持默认以保住「快」；阈值仍是魔法数字这一事实必须如实登记，不得包装成根治（ADR 0023）
- [ ] **入口点地址不许靠猜、不许把字符串当代码跑** —— TLS `AddressOfCallBacks` 与回调元素按规范是 VA，必须减 `image_base` 归一化为 RVA（loader 只做加法，不许用 `cb >= ib` 猜）；非规范 RVA 写法兼容但必须留 note；转发器（`rva` 落在导出目录内）**绝不执行**，空槽与转发器分开计数；纯序号导出必须按 `AddressOfFunctions` 全量枚举，名字缺失用 `ordinal#N` 占位；每条路径都要有「只跑主入口必然漏报」的反证（ADR 0022）
- [ ] **规则不许静默改动、不许冒充检出覆盖** —— 规则集指纹必须等于固化基线，改规则必须附逐字段 diff 与评审批准；`--lint` 有 error 或 `--replay` 有漂移必须退出 3；lint 与 `RuleSet::compile` 结论必须一致；覆盖度报表只统计规则集**声明**的标签，必须带「不是对真实样本的检出覆盖」note；`PANOPT-RULES1` 不是 SIGMA / YARA 方言（ADR 0021）
- [ ] **审计链不许冒充数字签名或检出率** —— `audit --verify` 只能证明包内哈希链与判定全字段自洽；`audit --replay` 必须用原始样本在全新 Engine 上重扫；缓存报告拒绝导出；篡改证据或换样本必须退出 3（ADR 0019）
- [ ] **入口点调用约定不许靠猜、不许缺返回地址** —— TLS 回调必须按规范签名传参（`DllHandle`=映像基址、`Reason`=`DLL_PROCESS_ATTACH`、`Reserved`=NULL）；主入口点**不传参数**，不得残留编造的伪 PEB 地址；导出函数实参未知必须按零传递**并披露**，不得猜一个「看起来合理」的值；Windows 入口点栈顶必须压入返回地址哨兵（单条 `hlt`），以 `ret` 结尾的入口点不得变成 `cpu_fault` / `incomplete`；Linux 侧**不得**压返回地址（会破坏 `RSP` 指向 `argc` 的 ABI 初始栈），`_start` 约定必须在 notes 披露；参数按「规范是否明确规定取值」二分，新增入口点种类必须同步登记（ADR 0024）
- [ ] **CI workflow 必须能被解析** —— 每次改动 `.github/workflows/*.yml` 必须用 YAML 解析器整文件校验通过；普通标量值里不得出现 `: `（冒号 + 空格，如 `isolation:: --nocapture`），否则整个 workflow 无法加载、**所有门禁静默失效**（0.26.0 修掉的既有缺陷，自 0.4.0 起存在）
- [ ] **覆盖率不许把未覆盖分支说成已测** —— `cargo llvm-cov` 的百分比只证明「跑到过」，不证明「断言过」；CLI 覆盖率收口断的是**行为**（退出码 / 判定）不是文案；`cmd_isolate` 在 `cargo test` 下不可测是设计边界（取到的是测试二进制），不得为好测改隔离语义；常驻后端**只探测不接入**，`CpuBackend::step` 契约零改动（ADR 0038 / 0039）
- [x] 0.47.0：CLI 安全与质量收口（ADR 0046 / AC-55）——
      **引入并修复 REG-012**：`release::parse` 与 `audit::parse` 的递归 JSON 解析器
      无深度上限，50000 层 `[[[…]]]` 直接打穿调用栈 → SIGABRT（rc=134）。修复：
      两个解析器加 `MAX_JSON_DEPTH=64`，超限返回 Err（fail-closed，CLI rc=64）。
      另修两处小瑕疵：错误信息双重前缀、usage 的 case 数 85→94。新增 2 条
      深度上限回归断言（全量 551→**553**）；94 case / 严格档 2646 / 12 golden
      全不变；`release --verify ok:true`。
- [x] 0.48.0：SSE 标量浮点（ADR 0047 / 0048 / AC-56）——
      **期望值表生成器**（TestFloat 3e BSD 权威 + Python 便携复算，2016 条，Unicorn 交叉验证 1616/1616）
      + **12 个标量浮点 opcode**（MOVSS/SD + ADD/SUB/MUL/DIV/SQRT 的 SS/SD 形式）。
      全程不读 Unicorn/QEMU GPL 源码；用 `from_bits` 位模式运算，RNE 语义逐位一致。
      opcode_coverage 98→**102**、case 94→**96**、严格档 2646→**2802** 全 KnownNoise、
      d30 + CI 第 18 条篡改断言；全量 555→**560**；golden 零漂移；发布点 0.48.0。
      边界不变：WP3.7 整体未达成、M3 3/8、AC-11 ⚠️、Unicorn 离线桥、零外部 crate。
- [x] 0.49.0：SSE 打包浮点 + REG-013 修复（ADR 0049 / AC-57）——
      **10 个打包浮点 opcode**（无前缀 PS / 66 前缀 PD 的 ADD/SUB/MUL/DIV/SQRT），
      与 F3/F2 标量四路分派；共用 `fp_lane` + `fp32_result`/`fp64_result`（IEEE-754 RNE +
      显式 NaN 收口：源1优先 / SNaN quiet / 无效运算 indefinite，真机 SSE 探针确认）。
      **修复并登记 REG-013**：0.48.0 的 SQRTSS/SQRTSD 误用目的旧值（非单源取源），
      本版改为只读源 rm 并加 `reg_013_scalar_sqrt_is_single_source` 反证。
      2016 条 TestFloat 期望值表逐条驱动打包与标量两条路径（位模式全匹配）。
      opcode_coverage 102→**108**、case 96→**98**、严格档 2802→**2958** 全 KnownNoise、
      d31 + CI 第 19 条篡改断言；全量 560→**567**；golden 零漂移；发布点 0.49.0。
      边界不变：WP3.7 整体未达成（x87 / 浮点比较极值逻辑 / AVX / FMA 未做）、M3 3/8、AC-11 ⚠️、Unicorn 离线桥、零外部 crate。
- [x] 0.50.0：SSE 浮点位逻辑 + 极值（MIN/MAX）+ FVECT2（ADR 0050 / AC-58）——
      **16 个 opcode 形态**：`AND/ANDN/OR/XOR` 的 PS/PD（0F 54–57）与 `MIN/MAX` 的 PS/PD/SS/SD
      （0F 5D/5F）。真机 SSE 探针确认：F2/F3 前缀逻辑 opcode 是 #UD（显式 Fault）；
      MIN/MAX 任一源 NaN（含 SNaN）或两源 ±0 返回**源2 原样不 quiet**；标量高位保留。
      新增 `differential/float_vectors_ext.py` + `float_vectors_ext.json`（`PANOPT-FVECT2`，
      1024 条，digest `0x419637d32497ae69`；Python SDM 规则 + 宿主 SSE 探针 1024/1024 交叉验证；
      FVECT1 2016 条不变）+ `tests/float_vectors_ext.rs`（契约 + 2048 次执行全匹配）。
      opcode_coverage 108→**116**、case 98→**100**、严格档 2958→**3162** 全 KnownNoise、
      d32 + CI 第 20 条；全量 567→**578**；golden 零漂移；发布点 0.50.0。
      边界不变：WP3.7 整体未达成、M3 3/8、AC-11 ⚠️、Unicorn 离线桥、零外部 crate。
- [x] 0.51.0：SSE 浮点比较（CMP 8 谓词 + UCOMI/COMI 写 EFLAGS）+ FVECT2 谓词扩展（ADR 0051 / AC-59）——
      `0F C2` 四路 mandatory-prefix（PS/PD/SS/SD）与 `0F 2E/2F`（无前缀 SS / 66 SD）；
      8 谓词按 IEEE-754 compareQuiet 写 lane 全 1/全 0，imm8 高位真机忽略；
      UCOMI/COMI 只写 ZF/PF/CF 并清 OF/SF/AF；F2/F3 前缀 0F 2E/2F 真机 #UD → Fault；
      真机探针 2026-12-20 全表吻合（f32/f64 各 72 条谓词真值 + 前缀矩阵）；
      FVECT2 扩到 1168 条（digest `0xf2b5281d2fd8c689`）+ `tests/float_vectors_ext.rs` 3 条；
      `opcode_coverage` 116→129；差分 100→102、严格档 3162→3390、d33 + CI 第 21 条；
      全量 578→**594**；golden 零漂移；发布点 0.51.0。
- [x] 0.52.0：SSE 打包/格式转换（10 形态：CVTPS2PD/PD2PS/SS2SD/SD2SS、CVTDQ2PS/PS2DQ/TPS2DQ、CVTDQ2PD/PD2DQ/TPD2DQ）+ FVECT2 cvt 扩展（ADR 0052 / AC-60）——
      0F 5A 四路、0F 5B 三路、0F E6 三路；`F2 0F 5B` 与无前缀 `0F E6` 真机 #UD → 显式 Fault；
      NaN quiet + payload 左/右移 29；越界/NaN → `0x80000000`；RNE 向偶 / 截断向零；写宽逐条钉死
      （CVTPS2PD/CVTDQ2PD 写满、CVTPD2PS/CVTPS2DQ/CVTTPS2DQ/CVTDQ2PS 写满、CVTPD2DQ/CVTTPD2DQ 高 64 清零、
      标量高 96/64 保留）；真机探针 2026-12-20 确认；FVECT2 1168→3341 行（digest `0x82e0adafeda5ef94`，
      TestFloat 3e 转换向量并入 + 宿主机 SSE 探针 3341/3341）；`opcode_coverage` 129→138；
      差分 102→104、严格档 3390→3550、d34 两条 + CI 第 22 条；全量 594→**607**；golden 零漂移；发布点 0.52.0。
- [x] 0.53.0：SSE 标量↔GPR 整数转换（6 形态：CVTSI2SS/SD、CVTTSS2SI/SD2SI、CVTSS2SI/SD2SI）+ REG-014 修复 + FVECT2 扩展（ADR 0053 / AC-61）——
      `0F 2A`（F3/F2：整数→标量浮点，只写 XMM 低 32/64、高位保留）、`0F 2C`（截断）、`0F 2D`（RNE）；
      REX.W 64 位、r32 目的清零高 32；无 F3/F2 的 MMX 形态与 66 叠加规则按真机探针 2026-12-20；
      越界/NaN/±inf → `0x80000000` / `0x8000000000000000`；
      **修复并登记 REG-014**：`cvt_f32_to_i32`/`cvt_f64_to_i32` 的 `e == -1` 分支把 `abs(x) ∈ [0.5,1.0)`
      误判为 0（`0.625 → 0` 应为 1），Rust 与 Python 参考同步修正 + `reg_014_*` 锚点；
      FVECT2 3341→**10315** 行（digest `0xe4e352533d0f6b7f`，TestFloat 3e 14 文件 +
      宿主机 SSE 探针 10315/10315）；`opcode_coverage` 138→**153**；差分 104→**106**、
      严格档 3550→**3758** 全 KnownNoise、d35 两条 + CI 第 23 条；全量 607→**626**；
      golden 零漂移；发布点 0.53.0。
- [x] 0.54.0：SSE 浮点加载/存储（0F 10/11 四路 + 0F 28/29 两路）+ 前缀/宽度语义（ADR 0054 / AC-62）——
      `0F 10/11` 四路（无前缀 MOVUPS、66 MOVUPD、F3 MOVSS、F2 MOVSD）、`0F 28/29`（无前缀 MOVAPS、66 MOVAPD）；
      F2/F3 优先于 66、F2/F3 同现最后一个生效（真机探针 2026-12-20）；`0F 28/29` 带 F2/F3 → #UD 显式 Fault；
      MOVSS/MOVSD mem load 高位清零、reg-reg 高 96/64 保留；store 只写 4/8 字节、不越界；16 字节 store 整写；
      `opcode_coverage` 153→**165**（含旧无前缀 0F 10 过期断言更新）；差分 106→**108**、
      严格档 3758→**3862** 全 KnownNoise、d36 两条 + CI 第 24 条；全量 626→**641**；golden 零漂移；发布点 0.54.0。

- [x] 0.55.0：SSE 浮点搬移/解包/重复（0F 12/13/14/15/16/17）+ 前缀矩阵/单源/对齐（ADR 0055 / AC-63）——
      `0F 12`（MOVLPS/MOVLPD、MOVHLPS、MOVDDUP、MOVSLDUP）、`0F 16`（MOVHPS/MOVHPD、MOVLHPS、MOVSHDUP）、
      `0F 13/17`（仅 mem + 无前缀/66 的 8 字节 store）、`0F 14/15`（UNPCKL/H PS/PD）；
      F2/F3 优先于 66；66+reg 的 0F 12/16 → #UD；F2 0F 16 → #UD；F2/F3 0F 13/17 → #UD；
      DUP 家族单源（目的旧值哨兵）；`F3 0F 12/16` mem 需 16 字节对齐（`pending_exception`）；
      `opcode_coverage` 165→**179**；差分 108→**110**、严格档 3862→**3990** 全 KnownNoise、d37 两条 + CI 第 25 条；
      全量 641→**658**；golden 零漂移；发布点 0.55.0。

- [x] 0.56.0：审计 + 阶段决策 + 覆盖率重跑（ADR 0056 / AC-64）——无新指令；确定性 / fail-closed / fuel 三项审计零缺陷，
      补 2 条锚点断言（`opcode_coverage` 179→**181**，全量 658→**660**）；覆盖率重跑 90.92% 区域 / 92.77% 函数 /
      90.87% 行（`panopt-core` 100%，G6 ✅ / G6b ✅）；ADR 0056 评估 x87 / AVX / FMA（Unicorn 2.1.4 实测：x87 可执行但
      控制字不生效，AVX/FMA 不支持）并给出建议顺序（先 FMA3 → x87 四则子集 → AVX 最后）；case 110 不变；golden 零漂移；发布点 0.56.0。

- [x] 0.57.0：VEX FMA3（128 位 XMM 形态）+ FVECT3 期望值表（ADR 0057 / AC-65）——`C4` 3 字节 VEX（map=0F38、pp=66、L=0）的 `VFMADD/VFMSUB/VFNMSUB/VFNMADD` × 132/213/231 × SS/SD/PS/PD 共 48 形态；纯整数单舍入内核（U256 + 顶 54 位窗口 + RNE）；NaN `dst→vvvv→rm` 首个 quiet；标量保留高 96/64 位；`PANOPT-FVECT3` 4624 行（digest `0xba43a1586b0d6993`，Python `fractions` + libm 双源）；`opcode_coverage` 181→**193**；差分 case 110→**112**、d38 三条；Unicorn 不支持 FMA3 → 桥跳过 2 case，真后端差分 110/110 语义档相等、严格档 3990 处全 KnownNoise；全量 660→**677**；golden 零漂移；发布点 0.57.0。

- [x] 0.58.0：VEX FMA3 addsub（VFMADDSUB/VFMSUBADD）+ REG-015/REG-016 修复 + FVECT4 期望值表（ADR 0058 / AC-66）——`C4` 3 字节 VEX（map=0F38、pp=66、L=0）的 `VFMADDSUB/VFMSUBADD` × 132/213/231 × PS/PD 共 12 形态（addsub 仅打包）；VFMADDSUB 偶 lane 减 / 奇 lane 加，VFMSUBADD 偶加奇减，lane 独立；132 `dst×rm±vvvv`、213 `vvvv×dst±rm`、231 `vvvv×rm±dst`；修复 REG-015（NaN 按语义操作数 a→b→c：132 dst→rm→vvvv、213 vvvv→dst→rm、231 vvvv→rm→dst）与 REG-016（`0×inf`/`inf−inf` → x86 负 indefinite `0xffc00000`/`0xfff8000000000000`，不再正 QNaN）；FVECT3 重生成 4624 行 digest `0x4d3cee92f25f67c3`（+ `reg_016_*` 表断言）；新增 `PANOPT-FVECT4` 5202 行 digest `0x6ecd99640ce1d493`（Python 独立复算 + libm 2770 checked 0 bad + 真机探针 5202/5202），`float_vectors_fma_addsub` 5202/5202；`opcode_coverage` 193→**198**（+5）；差分 case 112→**113**（`vex_fma3_addsub`）+ d39 三条；Unicorn 不支持 FMA3 → 桥跳过 3 个 case（stderr `skipped 3 unicorn-unsupported`），真后端差分仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 677→**687**；golden 零漂移；发布点 0.58.0。
- [x] 0.59.0：x87 FPU 最小子集（四则 + 加载/存储 + 控制字读写 + 栈操作）+ FVECT5 期望值表（ADR 0059 / AC-67）——`D8–DF` 子集：`FLD/FSTP` m32/m64/m80、`FADD/FSUB/FSUBR/FMUL/FDIV/FDIVR`（D8/DC m32/m64 与 D8/DC/DE ST(i)；DC 写 ST(i) 不弹栈、DE 弹栈）、`FLDCW/FNSTCW/FNSTSW`、`FINIT/FNINIT`、`FXCH`、`FLD/FSTP ST(i)`；`Cpu` 新增 `x87_st[8]/x87_top/x87_cw/x87_sw/x87_tag`；真机探针定稿语义（舍入后 tininess、除零仅 ZE、无效编码操作数优先、PC 只改精度不改指数范围、FLDCW 掩码 `(v & 0x1F7F) | 0x0040`）；`PANOPT-FVECT5` 5331 行 digest `0x0a65c9365ef157c0`（Python `fractions` 独立复算 + 真机 x87 探针 5331/5331 一致），`float_vectors_x87` 9 条；`opcode_coverage` 198→**206**（+8）；差分 case 113→**114**（`x87_fpu_subset`）+ d40 三条；Unicorn 的 x87 不能作真后端 → 桥白名单跳过 4 个 case（stderr `skipped 4 unicorn-unsupported`），真后端差分仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 687→**710**；golden 零漂移；发布点 0.59.0。
- [x] 0.60.0：x87 比较/条件码 + 整数转换（FILD/FIST/FISTP/FISTTP）+ FVECT6 期望值表（ADR 0060 / AC-68）——`FCOM/FCOMP`（D8/DC /2,/3 与 ST(i)）、`FUCOM/FUCOMP`（DD E4/E5）、`FCOMPP`/`FUCOMPP`、`FTST`（D9 E4）、`FXAM`（D9 E5，空栈合法）、`FCOMI/FUCOMI/FCOMIP/FUCOMIP`（写 EFLAGS、不改 C 位、I 版弹栈）、`FCMOVcc` 八条件（空 ST(i) 无论条件真伪 Fault + IE|SF）；`FILD` m16/m32/m64、`FIST/FISTP/FISTTP` m16/m32/m64（RC 舍入、越界在舍入后判定、`FISTTP` 恒向零）；`PANOPT-FVECT6` 6483 行 digest `0x2a3faabae70f9d9d`（Python `fractions` 独立复算 + 真机 x87 探针 6483/6483 一致），`float_vectors_x87_cmp` 9 条；`opcode_coverage` 206→**210**（+4）；差分 case 114→**115**（`x87_fpu_cmp`）+ d41 三条；Unicorn 的 x87 不能作真后端 → 桥白名单跳过 5 个 case（stderr `skipped 5 unicorn-unsupported`），真后端差分仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 710→**728**；golden 零漂移；发布点 0.60.0。
- [x] 0.61.0：AVX VEX.128 子集（整数/浮点/转换/洗牌/清零）+ FVECT7 期望值表（ADR 0061 / AC-69）——`Cpu` 新增 `ymm_hi`/`vex_vvvv`；`BackendState`/PFBT 新增可选 `ymm=`/`vvvv=`；VEX 前缀 C5/C4（R/X/B 反转位、map 1/2/3、L=1 显式 Fault）；`VZEROUPPER`（`C5 F8 77`）、`VMOVAPS/UPS/DQA/DQU/D/Q`、`VADD/VSUB/VMUL/VDIV/VSQRT` × PS/PD/SS/SD、`VAND/VANDN/VOR/VXOR` × PS/PD、`VMIN/VMAX` × PS/PD/SS/SD、`VCMP` × PS/PD/SS/SD、`VUCOMIS*`、`VCVT*`（5A/5B/E6/2A/2C/2D）、`VPSHUF*`、`VSHUFPS/PD`、`VPEXTRW/VPINSRW/VMOVMSK*` 与全部 66 前缀整数 XMM 指令（复用 legacy `_with_lhs` 骨架，第一源=vvvv）；`PANOPT-FVECT7` 510 行 digest `0x16352a86567c884c`（Python 独立复算 + 传统 SSE 真机探针 510/510），`float_vectors_avx` 2 条；差分 case 115→**118**（`avx_vex128_fp/int/convert`）+ d42 四条；Unicorn 2.1.4 VEX.128 译码有大量缺陷 → 桥白名单 5→8（`skipped 8 unicorn-unsupported`），真后端差分仍 110/110 语义档相等、严格档 3990 全 KnownNoise；`opcode_coverage` 仍 210（旧负例更新）；全量 728→**734**；12 条 golden 零漂移；发布点 0.61.0。

- [x] 0.62.0：AVX VEX.256（L=1）YMM 高半读写（ADR 0062 / AC-70）——`ymm_hi` 成为真实 YMM 高 128 位（YMM = `(xmm, ymm_hi)` 两个 u128）；`exec_vex_0f_256` 覆盖 `VZEROALL`、`VMOVDQU/DQA/APS/UPS`、`VADD/VSUB/VMUL/VDIV/VSQRT` × PS/PD、`VAND/VANDN/VOR/VXOR`、`VMIN/VMAX`、`VCMP`、`VCVT*`、`VPSHUF*`、`VSHUFPS/PD` 与 66 前缀整数 opcode 的 256 位形态（`vex_int_eval_128` 纯值函数 + `exec_vex_imm_shift_256`）；`VPSHUFB` L=1 每半查自己半的表；修复 `parse_vex` rex 计算与 `exec_vex_imm_shift_256` 未恢复 `xmm[0]`；真机 `gcc -mavx2` intrinsics 复核六块输出逐字节一致；差分 case 118→**119**（`avx_vex256_fp`）+ d43 三条；新增 `tests/vex256.rs` 11 条；Unicorn 2.1.4 `reg_read(YMMn)` 返回垃圾 → 桥白名单 8→9（`skipped 9 unicorn-unsupported`），真后端仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 734→**748**；12 条 golden 零漂移；发布点 0.62.0。

- [x] 0.64.0：AVX VEX 0F38/0F3A 浮点洗牌/广播/混合/测试 + FVECT9 期望值表（ADR 0064 / AC-72）——14 个形态族（VPERMILPS/PD reg+imm、VTESTPS/PD、VBROADCASTSS/SD/F128、VPERM2F128、VBLENDPS/PD、VINSERTF128/VEXTRACTF128）真机精确编码探针标定（840 组随机样本 0 失配）；`PANOPT-FVECT9` **448 行**（digest `0x6ece76cdb27d6218`，`--host-probe checked 448 bad 0`）；新增 `tests/float_vectors_avx_perm.rs` 4 条 + `opcode_coverage` +2；差分 case 120→**121**（`avx_vex_perm_ext`）+ d45 两条；桥白名单 10→**11**（`skipped 11 unicorn-unsupported`），真后端仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 756→**764**；12 条 golden 零漂移；发布点 0.64.0。
- [x] 0.65.0：AVX2 256 位整数洗牌/广播/混合 + FVECT10 期望值表（ADR 0065 / AC-73）——10 个形态族（VPERMD/VPERMQ/VPERM2I128/VPBLENDD/VPBROADCASTB/W/D/Q/VBROADCASTI128）真机精确编码探针标定；`PANOPT-FVECT10` **552 行**（digest `0x0c2dd092820303f5`，`--host-probe checked 552 bad 0`）；新增 `tests/float_vectors_avx2_perm.rs` 4 条 + `opcode_coverage` +2（212→**214**）；差分 case 121→**122**（`avx2_int_perm`）+ d46 两条；桥白名单 11→**12**（`skipped 12 unicorn-unsupported`），真后端仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 764→**772**；12 条 golden 零漂移；发布点 0.65.0。
- [x] 0.66.0：AVX2 256 位变量移位 + FVECT11 期望值表（ADR 0066 / AC-74）——5 个 opcode × L=0/1（VPSLLVD/Q、VPSRLVD/Q、VPSRAVD）真机精确编码探针标定；`PANOPT-FVECT11` **480 行**（digest `0x27d966d6404e6624`，`--host-probe checked 480 bad 0`）；新增 `tests/float_vectors_avx2_varshift.rs` 4 条 + `opcode_coverage` +2（214→**216**）；差分 case 122→**123**（`avx2_varshift`）+ d47 两条；桥白名单 12→**13**（`skipped 13 unicorn-unsupported`），真后端仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 772→**780**；12 条 golden 零漂移；发布点 0.66.0。
- [x] 0.67.0：AVX2 256 位 gather + FVECT12 期望值表（ADR 0067 / AC-75）——8 个 VSIB 变体 × L=0/1（VPGATHERDD/QD/DQ/QQ、VGATHERDPS/QPS/DPD/QDPD）真机精确编码探针标定（索引 lane 恒 32 位零扩展、mask 向量清零、`0x91/0x93` 真机 #UD）；`PANOPT-FVECT12` **384 行**（digest `0xe03c6c5ca49e7113`，`--host-probe checked 384 bad 0`）；新增 `tests/float_vectors_avx2_gather.rs` 4 条 + `opcode_coverage` +2（216→**218**）；差分 case 123→**124**（`avx2_gather`）+ d48 两条；桥白名单 13→**14**（`skipped 14 unicorn-unsupported`），真后端仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 780→**788**；12 条 golden 零漂移；发布点 0.67.0。
- [x] 0.68.0：AVX2 256 位掩码加载/存储 + FVECT13 期望值表（ADR 0068 / AC-76）——12 个合法形态（VPMASKMOVD/Q W=0/1、VMASKMOVPS/PD load/store）× L=0/1，真机精确编码探针标定（load 禁用 lane 清零目的、禁用 lane 无访存、浮点 W=1 #UD）；`PANOPT-FVECT13` **288 行**（digest `0x355b5c1a47e80e8d`，`--host-probe checked 288 bad 0`）；新增 `tests/float_vectors_avx2_maskmov.rs` 4 条 + `opcode_coverage` +2（218→**220**）；差分 case 124→**125**（`avx2_maskmov`）+ d48 两条；桥白名单 14→**15**（`skipped 15 unicorn-unsupported`），真后端仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 788→**796**；12 条 golden 零漂移；发布点 0.68.0。
- [x] 0.69.0：AVX2 窄到宽符号/零扩展搬移 + FVECT14 期望值表（ADR 0069 / AC-77）——12 opcode × L=0/1 共 24 形态（VPMOVSXBW/BD/BQ/WD/WQ/DQ、VPMOVZXBW/BD/BQ/WD/WQ/DQ），真机精确编码探针标定（VEX.W 忽略、pp≠66 与 vvvv≠0 #UD、源字节数随 opcode 与 L 变化）；`PANOPT-FVECT14` **576 行**（digest `0xfa9e45823f84c05f`，`--host-probe checked 576 bad 0`）；新增 `tests/float_vectors_avx2_extend.rs` 4 条 + `opcode_coverage` +2（220→**222**）；差分 case 125→**126**（`avx2_extend`）+ d48 两条；桥白名单 15→**16**（`skipped 16 unicorn-unsupported`），真后端仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 796→**804**；12 条 golden 零漂移；发布点 0.69.0。
- [x] 0.70.0：AVX2 整数乘加/水平减法/符号/绝对值/舍入乘法 + FVECT15 期望值表（ADR 0070 / AC-78）——13 opcode × L=0/1 共 26 形态（VPMADDUBSW/VPHSUBW/D/SW、VPSIGNB/W/D、VPMULHRSW、VPABSB/W/D、VPMULDQ、VPMULLD），真机精确编码探针标定（VEX.W 忽略、pp≠66 与单源 vvvv≠0 #UD、VPHSUBSW 16 位输入、VPMULHRSW 0x4000 舍入且不饱和、VPABS* 最小负值回绕）；`PANOPT-FVECT15` **624 行**（digest `0x2c27a1e0c4ce2fb7`，`--host-probe checked 624 bad 0`）；新增 `tests/float_vectors_avx2_intmul.rs` 4 条 + `opcode_coverage` +2（222→**224**）；差分 case 126→**127**（`avx2_intmul`）+ d48 两条；桥白名单 16→**17**（`skipped 17 unicorn-unsupported`），真后端仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 804→**812**；12 条 golden 零漂移；发布点 0.70.0。
- [x] 0.71.0：AVX2/SSE4.1 有符号/无符号整数极值族 + FVECT16 期望值表（ADR 0071 / AC-79）——8 opcode × L=0/1 共 16 形态（VPMINSB/D、VPMINUW/D、VPMAXSB/D、VPMAXUW/D），真机精确编码探针标定（VEX.W 忽略、pp≠66 #UD、有符号/无符号逐 lane 比较）；`PANOPT-FVECT16` **384 行**（digest `0x849c6fe2464c982b`，`--host-probe checked 384 bad 0`）；新增 `tests/float_vectors_avx2_minmax.rs` 4 条 + `opcode_coverage` +2（224→**226**）；差分 case 127→**128**（`avx2_minmax`）+ d48 两条；桥白名单 17→**18**（`skipped 18 unicorn-unsupported`），真后端仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 812→**820**；12 条 golden 零漂移；发布点 0.71.0。
- [x] 0.72.0：EVEX 前缀解析 + AVX-512 128/256 位打包浮点算术最小子集 + FVECT17 期望值表（ADR 0072 / AC-80）——6 opcode × PS/PD × L=0/1 共 24 形态（VADD/VSUB/VMUL/VDIV/VMIN/VMAX × PS/PD），真机精确编码探针标定（PP/W 错配与非法控制位 #UD、超子集形态 fail-closed 留痕、192 项语义矩阵 bad=0）；`PANOPT-FVECT17` **576 行**（digest `0xd508369ba61d9d37`，`--verify bad=0`、`--host-probe checked 576 bad 0`）；新增 `tests/float_vectors_avx512_fp_arith.rs` 4 条 + `opcode_coverage` +2（226→**228**）；差分 case 128→**129**（`avx512_fp_arith`）+ d48 两条；桥白名单 18→**19**（`skipped 19 unicorn-unsupported`），真后端差分仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 820→**828**；12 条 golden 零漂移；发布点 0.72.0。
- [x] 0.73.0：EVEX 标量 SS/SD + 内存源广播 {1toN} + FVECT18 期望值表（ADR 0073 / AC-81）——12 标量 + 24 广播共 36 形态，真机精确编码探针标定（pp/W 错配与非法控制位 #UD、标量 b=1 #UD、超子集形态 fail-closed 留痕、340 项标定 bad=0）；`PANOPT-FVECT18` **864 行**（digest `0x680a686de5675a26`，`--verify bad=0`、`--host-probe checked 864 bad 0`）；新增 `tests/float_vectors_avx512_fp_scalar_bcast.rs` 4 条 + `opcode_coverage` +2（228→**230**）；差分 case 129→**130**（`avx512_fp_scalar_bcast`）+ d48 两条；桥白名单 19→**20**（`skipped 20 unicorn-unsupported`），真后端差分仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 828→**836**；12 条 golden 零漂移；发布点 0.73.0。
- [x] 0.74.0：EVEX 写掩码 {k1..k7} / 归零 {z} + KMOVW/KMOVD/KMOVQ + FVECT19 期望值表（ADR 0074 / AC-82）——新增 `kregs` 状态与 PFBT 可选 `k=` 字段；60 形态上合并/归零掩码 + KMOV 最小子集；真机标定 6144+2400+384+672 项 bad=0；`PANOPT-FVECT19` **2016 行**（digest `0x8fb6da8749e8c062`，`--verify bad=0`、`--host-probe checked 2016 bad 0`）；新增 `tests/float_vectors_avx512_fp_mask.rs` 4 条 + `opcode_coverage` +2（230→**232**）；差分 case 130→**131**（`avx512_fp_mask_kmov`）+ d48 两条；桥白名单 20→**21**（`skipped 21 unicorn-unsupported`），真后端差分仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 836→**844**；12 条 golden 零漂移；发布点 0.74.0。
- [x] 0.78.0：EVEX.512（512 位 ZMM）打包浮点算术 + FVECT23 期望值表（ADR 0078 / AC-86）——完整建模 ZMM0..15 全 512 位（`zmm_hi256`）、真机核准 VZEROUPPER/EVEX.128/256 清高半语义；12 个 EVEX.512 打包浮点形态（写掩码/归零/广播）+ EVEX VMOVDQU64 加载/存储 + PFBT 可选 `zmm=` 字段；`PANOPT-FVECT23` **600 行**（digest `0x11036fe2f81b656f`，`--verify bad=0`、`--host-probe checked 600 bad 0`）；新增 `tests/float_vectors_avx512_zmm_fp_arith.rs` 4 条 + `opcode_coverage` +2（238→**240**）；差分 case 134→**135**（`avx512_zmm_fp_arith`）+ d48 两条；桥白名单 24→**25**；`cases:135 steps:3803 diffs:0 equal:true`，语义档仍 110/110 相等、严格档 3990 全 KnownNoise；全量 868→**876**；12 条 golden 零漂移；发布点 0.78.0。
- [x] 0.77.0：AVX-512BW 字节 opmask 形态族 + FVECT22 期望值表（ADR 0077 / AC-85）——15 个规范形态（KANDB/KANDNB/KORB/KXORB/KADDB/KNOTB/KTESTB/KORTESTB/KSHIFTLB/KSHIFTRB/KMOVB 五形式），真机核准编码矩阵、EFLAGS 与 GPR/内存语义；`PANOPT-FVECT22` **600 行**（digest `0x2c10c9652c2e555d`，`--verify bad=0`、`--host-probe checked 600 bad 0`）；新增 `tests/float_vectors_avx512_opmask_byte.rs` 4 条 + `opcode_coverage` +2（236→**238**）；差分 case 133→**134**（`avx512_opmask_byte`）+ d48 两条；桥白名单 23→**24**（`skipped 24 unicorn-unsupported`），真后端差分仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 860→**868**；12 条 golden 零漂移；发布点 0.77.0。
- [x] 0.76.0：AVX-512 opmask 加/交错/移位指令族 + FVECT21 期望值表（ADR 0076 / AC-84）——12 规范形态（KADD/KUNPCK/KSHIFTL/KSHIFTR），真机核准编码与 EFLAGS 保持；`PANOPT-FVECT21` **576 行**（digest `0xb0c39dab2ae86f32`，`--verify bad=0`、`--host-probe checked 576 bad 0`）；新增 `tests/float_vectors_avx512_opmask_arith.rs` 4 条 + `opcode_coverage` +2（234→**236**）；差分 case 132→**133**（`avx512_opmask_arith`）+ d48 两条；桥白名单 22→**23**（`skipped 23 unicorn-unsupported`），真后端差分仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 852→**860**；12 条 golden 零漂移；发布点 0.76.0。
- [x] 0.75.0：AVX-512 opmask 逻辑/测试指令族 + FVECT20 期望值表（ADR 0075 / AC-83）——新增 `exec_vex_kl` 覆盖 7 opcode × W/D/Q，真机核准 EFLAGS 全 ALU 位清空与 `k0` 可读写；真机标定 1881 项 bad=0；`PANOPT-FVECT20` **672 行**（digest `0x23a3cb2af8073065`，`--verify bad=0`、`--host-probe checked 672 bad 0`）；新增 `tests/float_vectors_avx512_opmask_logic.rs` 4 条 + `opcode_coverage` +2（232→**234**）；差分 case 131→**132**（`avx512_opmask_logic`）+ d48 两条；桥白名单 21→**22**（`skipped 22 unicorn-unsupported`），真后端差分仍 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 844→**852**；12 条 golden 零漂移；发布点 0.75.0。
- [x] 0.63.0：FMA3 YMM（VEX.256 打包）+ FVECT8 期望值表（ADR 0063 / AC-71）——`exec_vex` 去掉 FMA3 的 `L=1` 一刀切拒绝；`exec_vex_fma3_parsed` 支持打包形态 VEX.256（dst/vvvv 读 `(xmm, ymm_hi)`、rm 走 32 字节 `read_ymm` 含内存不要求对齐、低/高两半各调纯函数 `fma_packed_128`，0.57/0.58 的 128 位行为逐字不变）；6 变体 × 132/213/231 × PS/PD 共 **36 个打包形态**（`C4 E2 6D/ED op2 C1`）；标量形态 + `L=1` 按 SDM #UD → 显式 Fault + `unsupported_opcodes`；`PANOPT-FVECT8` **2016 行**（digest `0x2fb2bfd835decafd`，复用 FVECT3 参考实现，`--verify` 通过、`--host-probe` checked 497 bad 0），独立 .s 精确编码汇编真机复核 **2016/2016** 全等（intrinsics 直调因编译器改选等价编码给出 8 处假失配，不能当准）；新增 `tests/float_vectors_fma256.rs` 6 条；`opcode_coverage` 旧负例重写、仍 210；差分 case 119→**120**（`fma3_ymm_packed`）+ d44 两条；`differential::` 67→69；`cpu-diff --verbose` `cases:120 steps:1133 diffs:0 equal:true`；Unicorn 不支持 VEX FMA3 → 桥白名单 9→**10**（`skipped 10 unicorn-unsupported`），`--foreign` 110/110 语义档相等、严格档 3990 全 KnownNoise；全量 748→**756**；12 条 golden 零漂移；发布点 0.63.0。
- [x] 0.79.0：EVEX.256/512 标量 SS/SD（L'L=01/10）+ FVECT24 期望值表（ADR 0079 / AC-87）——24 形态，`PANOPT-FVECT24` **600 行**（digest 0xc9a299d322ed81b3，`--verify bad=0`、`--host-probe checked 600 bad 0`）；新增 `tests/float_vectors_avx512_scalar_512.rs` 4 条 + `opcode_coverage` +2（240→**242**）；差分 case 135→**136**（`avx512_scalar_512`）+ d48 两条；桥白名单 25→**26**；`cases:136 steps:4059 diffs:0 equal:true`，语义档仍 110/110 相等、严格档 3990 全 KnownNoise；全量 876→**884**；12 条 golden 零漂移；发布点 0.79.0。
- [x] 0.80.0：EVEX 扩展寄存器 xmm/ymm/zmm16..31 + FVECT25 期望值表（ADR 0080 / AC-88）——600 行表 digest 0x5bfaf32923dac7f4 真机逐行 600/600；新增 `tests/float_vectors_avx512_ext_regs.rs` 4 条 + `opcode_coverage` +2（242→**244**）；差分 case 136→**137**（`avx512_ext_regs`）+ d48 两条；桥白名单 26→**27**；`cases:137 steps:4315 diffs:0 equal:true`，语义档仍 110/110 相等、严格档 3990 全 KnownNoise；全量 892 条。
- [x] 0.81.0：EVEX `VSQRT*`（`0x51`）+ `{er}/{sae}` 静态舍入 + FVECT26 期望值表（ADR 0081 / AC-89）——600 行表 digest 0x8d566bd02dc5d70e 真机逐行 600/600；新增 `tests/float_vectors_avx512_sqrt_er.rs` 4 条 + `opcode_coverage` +2（244→**246**），同步移除 5 个旧测试与 opcode_coverage 中旧 `op=0x51 未实现` 负例；差分 case 137→**138**（`avx512_sqrt_er`）+ d48 两条；桥白名单 27→**28**；`cases:138 steps:4571 diffs:0 equal:true`，语义档仍 110/110 相等、严格档 3990 全 KnownNoise；全量 900 条。
- [x] 0.82.0：EVEX map=0F38 `VSCALEF*`（`0x2C`/`0x2D`）+ `{er}/{sae}` 静态舍入 + FVECT27 期望值表（ADR 0082 / AC-90）——评估并放弃倒数近似族后改选位精确可锚定族；600 行表 digest 0x308a74642f121eeb 真机逐行 600/600；新增 `tests/float_vectors_avx512_scalef_er.rs` 4 条 + `opcode_coverage` +2（246→**248**）；差分 case 138→**139**（`avx512_scalef_er`）+ d49 两条；桥白名单 28→**29**；`cases:139 steps:4827 diffs:0 equal:true`，语义档仍 110/110 相等、严格档 3990 全 KnownNoise；全量 908 条（54 suites）。
