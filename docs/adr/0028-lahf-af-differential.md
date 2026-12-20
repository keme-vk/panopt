# ADR 0028：LAHF/SAHF 物化 AF 与 PUSHF/POPF 接入真后端差分

- 状态：Accepted
- 日期：2026-12-10
- 版本：0.30.0
- 工作包：WP3.7 延续
- 相关：ADR 0013（PFBT v1）、ADR 0014（差异结论归档）、ADR 0025（x86 指令覆盖）、
  ADR 0026（新 opcode 真后端差分）、ADR 0027（ALU 标志语义修复）、AC-37 / AC-38

## 背景

0.29.0 修复了 OF / SBB CF 并建模 PF / AF，但把 5 个标志 case 接入差分时只用
`SETcc` 物化 OF 与 PF——**x86 没有 `SETA` 这类直接物化 AF 的 SETcc**。于是 AF 只剩单测
覆盖，PFBT 真后端差分仍看不到它。另一条边界是 `PUSHF`：真 CPU 写入栈的 RFLAGS
含恒 1 位（bit1）、IF（bit9）等本解释器未建模的位，逐页摘要必然不同，导致该指令
一直没进差分。

这两条不是边角：多精度 `ADC`/`SBB` 链依赖 AF 的半进位，而 `PUSHF/POPF` 是脱壳 stub
保存/恢复环境的常见形态。差分 case 数从 41 涨到 46 却仍漏掉它们，再次说明
**「case 多」不等于「所有已建模语义都进了比较链路」**。

## 决策

### 1. 实现单字节 LAHF(0x9f) / SAHF(0x9e)，用 AH 物化 AF

编码空间是干净的：解释器里 `0x9c/0x9d` 已是 PUSHF/POPF，`0x9e/0x9f` 之前落到
「未实现 opcode」；`0F 90..9f` 的 SETcc 是**另一条 0F 扩展路径**，不冲突。

- `LAHF`：`AH ← SF:ZF:0:AF:0:PF:1:CF`。bit1 置 1、bit3/bit5 清 0 与真 CPU 一致，
  因此 AH 可与 Unicorn 逐位比较，不是需要容忍的噪声。
- `SAHF`：按 AH 写回 CF/PF/AF/ZF/SF，**不动 OF/DF**（与规范一致）；
  支持「LAHF → 改写 AH → SAHF → LAHF 回读」的双向验证。

这样 AF/PF 无需新指令就能物化到前 8 个通用寄存器，直接被语义档比较。

### 2. 语义档按 case 归一化 PUSHF 栈镜像

新增 `semantic_ignores_memory(case)`，仅对 `pushf_popf_lahf` 跳过页摘要比对。
理由：PUSHF 写入的 RFLAGS 镜像里未建模位是**宿主相关**的，不构成客户机可见语义；
同一 case 的 AH/AL 仍逐位比较，所以这不是放宽门禁。严格档保留全部逐位差异供归档。

### 3. 归档规则复用同一判定，不放宽普通 case

`conclusions::classify_for_case` 复用 `semantic_ignores_memory`，把该 case 的
`pages` / `semantic_pages` 差异归为 `KnownNoise`（reason
`pushf_rflags_mirror_has_unmodeled_bits`）。其它 case 的页内容差异仍是
`NeedsReview`，由单测钉死——避免「为一个 case 开口子」演变成全局放行。

### 4. 反证链

第 4 条篡改断言翻转 `af_carry_lahf` 的 RAX bit4（AH 的 AF 位），严格档归档必须
`accepted:false` 且指认该 case。连同既有的 RIP / `bswap_rax` RAX / `add_overflow_seto`
RDX 篡改，共 4 条，每条都从干净 PFBT 副本出发，互不污染。

## 后果

- 正面：AF/PF 不再是「只有单测、没有真后端交叉验证」的语义；PUSHF/POPF 进入差分；
  case 46→50、语义档 50/50、严格档 902 处全归档。
- 负面：语义档多了一个按 case 的内存豁免入口，必须与归档规则同步维护；
  该入口由 `d13` 与 `c4` 两条单测约束，防止误扩到其它 case。
- 边界：x87 / SSE / AVX、`ENTER`、特权指令与分段前缀完整语义仍未实现；
  Unicorn 仍是离线桥；严格档归档是规则分类、非逐条人工审阅；WP3.7 整体仍未达成，
  M3 停在 3/8，AC-11 ⚠️。

## 验证

- `cargo test --workspace --all-targets`：468 通过（debug / release 各 468）。
- `cargo clippy --workspace --all-targets -- -D warnings`：零问题。
- `panopt cpu-diff --foreign <unicorn.pfbt>`：50 case，语义档 `diffs:0` / `equal:true`。
- `panopt cpu-diff --foreign <unicorn.pfbt> --classify`：902 处全 KnownNoise，
  `needs_review:0` / `accepted:true`。
- 4 条篡改断言各自 `accepted:false`，退出码 1。
- 12 条 golden 判定零漂移，`golden_digest=0x34c07b816b4d3943`；规则指纹
  `ec73e75f…dd98`；`release --verify ok:true`；C ABI `0x000100`；Cargo.lock 外部源 0 行。
