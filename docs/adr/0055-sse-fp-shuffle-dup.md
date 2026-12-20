# ADR 0055：SSE 浮点搬移 / 解包 / 重复（0F 12/13/14/15/16/17）

- 状态：Accepted
- 日期：2026-12-20
- 版本：0.55.0
- 相关：ADR 0054（浮点加载/存储）、ADR 0049（打包浮点）、ADR 0013（PFBT v1）

## 背景

0.54.0 做完了 SSE 浮点的「整 16 字节 + 标量 4/8 字节」加载/存储。WP3.7 列表里还剩最后一组
SSE/SSE2 浮点形态：**半宽搬移、解包、重复**，它们的共同特点是 `0F 12` / `0F 16` 一条 opcode
按「前缀 × 寻址方式」变成不同指令（MOVLPS/MOVHLPS/MOVLPD/MOVDDUP/MOVSLDUP 等），且其中
三条是单源广播（DUP 家族）——0.49.0 的 REG-013 就是单源指令误读目的旧值，这里必须重测。

## 决策

### 1. 实现范围（13 个形态）

| opcode | 前缀 | 寻址 | 指令 | 语义 |
|---|---|---|---|---|
| `0F 12` | 无 / 66 | mem | MOVLPS / MOVLPD xmm, m64 | 低 64 ← m64，高 64 **保留** |
| `0F 12` | 无 | reg | MOVHLPS xmm1, xmm2 | 低 64 ← 源高 64，高保留 |
| `0F 12` | F2 | reg / mem | MOVDDUP xmm1, xmm2/m64 | 64 位两份：dst = (src.lo, src.lo) |
| `0F 12` | F3 | reg / mem | MOVSLDUP xmm1, xmm2/m128 | 4×f32：dst[0,1]=src[0]，dst[2,3]=src[2] |
| `0F 16` | 无 / 66 | mem | MOVHPS / MOVHPD xmm, m64 | 高 64 ← m64，低保留 |
| `0F 16` | 无 | reg | MOVLHPS xmm1, xmm2 | 高 64 ← 源低 64，低保留 |
| `0F 16` | F3 | reg / mem | MOVSHDUP xmm1, xmm2/m128 | 4×f32：dst[0,1]=src[1]，dst[2,3]=src[3] |
| `0F 13` / `0F 17` | 无 / 66 | mem | MOVLPS/MOVLPD / MOVHPS/MOVHPD m64, xmm | 只写 8 字节（低/高 64） |
| `0F 14` | 无 / 66 | reg / mem | UNPCKLPS / UNPCKLPD | 32 位或 64 位 lane 低半交错 |
| `0F 15` | 无 / 66 | reg / mem | UNPCKHPS / UNPCKHPD | 32 位或 64 位 lane 高半交错 |

### 2. 真机探针结论（2026-12-20）

探针方式：独立 C 程序把指令字节写进 `mmap(PROT_READ|PROT_WRITE|PROT_EXEC)` 页，
通过汇编蹦床设置 `rax/rcx/rdx/r8` 与 `xmm0/xmm1` 初值后 `call` 执行；`SIGILL` = rc=-4 (#UD)，
`SIGSEGV` = rc=-11。**关键发现**（均与 Intel SDM 一致，探针做逐字节确认）：

- **前缀矩阵（0F 12/16）**：F2/F3 **优先于** 66，与顺序无关；F2/F3 同现时最后一个生效。
  - `66 0F 12/16` 只有 **mem** 形式合法；`66 + reg`（`66 0F 12 c1` / `66 0F 16 c1`）→ **#UD**。
  - `0F 12 reg` = MOVHLPS；`0F 16 reg` = MOVLHPS。
  - `F2 0F 16`（mem 或 reg）→ **#UD**（没有 `MOVSHDUP` 的 F2 形态）。
  - `F3 0F 12/16 reg` = MOVSLDUP / MOVSHDUP，合法；**mem 形式要求 16 字节对齐**
    （非对齐 → SIGSEGV；探针对 0x00/0x10/0x20 … 对齐位成立，0x01..0x0f 全部 SIGSEGV）。
- **0F 13 / 0F 17**：仅 **mem + 无前缀或 66** 合法；F2/F3 前缀（即使带 66）→ #UD；
  任意 `mod=3`（reg-reg）→ #UD。store 只写 8 字节（哨兵验证不碰相邻字节）。
- **0F 14 / 0F 15**：无前缀 = PS（32 位 lane）、66 = PD（64 位 lane）、F2/F3 → **#UD**；
  reg/mem 同语义（mem 读 m128）。
- **单源**：MOVDDUP / MOVSLDUP / MOVSHDUP 不读目的旧值；用「目的全 F / 源另值」哨兵验证。
- **半写保留**：MOVLPS/MOVHLPS 只改低 64；MOVHPS/MOVLHPS 只改高 64（另一半点逐一验证）。

### 3. 语义细节

- **对齐**：只有 `F3 0F 12/16` 的 mem 形式做 16 字节对齐检查；其余（含 MOVLPS/HPS/LPD/HPD、
  MOVAPS/MOVUPS）**不做**对齐检查，与 0.54.0 同口径。
  对齐违例时 `Exec::Fault` 并置 `cpu.pending_exception = Some("#GP")`（真机该指令 #GP(0)），
  研究子集不模拟 IDT/交付向量；`step()` 每条指令前清空该标志，故只描述「本条指令」。
- 无 MXCSR 建模；无异常向量模型；不改 FVECT1/FVECT2（纯搬运，不涉及浮点算术舍入）。

### 4. 实现（`crates/panopt-cpu/src/x86.rs`）

- `Cpu` 新增 `pub pending_exception: Option<String>`（在 `step()` 开头清空）。
- `exec_xmm_mov12`：0F 12 全部形态（mem：MOVLPS/MOVLPD、MOVDDUP、MOVSLDUP+对齐检查；
  reg：MOVHLPS、MOVDDUP、MOVSLDUP、66+reg Fault）。
- `exec_xmm_mov16`：0F 16 全部形态（mem：MOVHPS/MOVHPD、MOVSHDUP+对齐检查、F2 Fault；
  reg：MOVLHPS、MOVSHDUP、66/F2 Fault）。
- `exec_xmm_mov13_17`：0F 13/17 仅 mem + 无前缀/66，其余 Fault；`write_u64_mem` 写 8 字节。
- `exec_xmm_unpck_fp`：0F 14/15（PS 32 位 lane / PD 64 位 lane），F2/F3 Fault。
- 辅助：`read_u64_mem` / `write_u64_mem` / `xmm_lo64` / `xmm_hi64` / `set_xmm_lo64` /
  `set_xmm_hi64` / `half_op_kind` / `gp_fault`。
- `exec_0f` 分派：`0x12 → mov12`、`0x13|0x17 → mov13_17`、`0x16 → mov16`、`0x14|0x15 → unpck_fp`。

### 5. 测试

- `opcode_coverage` 165 → **179**（+14 条）：`sse_movlps_movhps_mem_load_half_width`、
  `sse_movlps_movhps_load_preserves_other_half`、`sse_movhlps_movlhps_reg_reg_exchange_halves`、
  `sse_movlpd_movhpd_prefix_66_mem_only`、`sse_movlps_movhps_store_writes_only_8_bytes`、
  `sse_movlps_movhps_store_reg_form_and_f2_f3_fault`、`sse_movddup_reg_and_mem_duplicates_low_64`、
  `sse_movsldup_reg_and_mem_lanes`、`sse_movshdup_reg_and_mem_lanes`、
  `sse_movsldup_movshdup_unaligned_mem_gp_fault`、`sse_dup_single_source_ignores_destination_old_value`、
  `sse_unpck_ps_pd_reg_and_mem`、`sse_unpck_f2_f3_prefix_faults`、
  `sse_mov12_mov16_prefix_priority_f2_f3_over_66`。
- `differential.rs`：数据 `SSE_FP_SHUFFLE`（A/B 各 16 字节 + 哨兵 0x5A/0xA5/0xC3）与 2 个 case：
  `sse_fp_movlps_movhps`（MOVLPS/HPS load/store、MOVHLPS/MOVLHPS、MOVAPS store、GPR 回读）、
  `sse_fp_dup_unpck`（MOVDDUP/SLDUP/SHDUP、UNPCKL/H PS/PD、MOVAPS store、movd 回读）。
  case 108 → **110**；d37 两条篡改断言（`sse_fp_movlps_movhps` 的 xmm2、`sse_fp_dup_unpck` 的 xmm3）
  + `sse_fp_shuffle_cases_halt_with_probe_values`。
- CI Gate 3h：`"cases":110`；两个新 case 进入报告检查；**第 25 条**篡改断言
  （篡改 `/tmp/unicorn.pfbt.clean` 中 `sse_fp_dup_unpck` 末 STATE 的 `xmm=` 第一个 128 位值 bit0，
  断言 rc=1、`accepted:false`、指认 `sse_fp_dup_unpck`；本地复演通过）。
- Unicorn 2.1.4 离线桥：语义档 **110/110** `diffs:0 equal:true`；严格档 **3862 → 3990**
  处全 KnownNoise（+128），`needs_review:0 accepted:true`；桥输出 `110 cases, 1059400 bytes`。

## 后果

- 0F 12/13/14/15/16/17 的 SSE 浮点语义全部落地；WP3.7 的 SSE 浮点族「清表」。
- **WP3.7 整体仍未达成**：x87、AVX（VEX/YMM）、FMA（单舍入）未做；M3 仍 3/8；AC-11 ⚠️。
- 全量测试 641 → **658**（debug/release 各 658，0 failed）；12 条 golden 零漂移；
  `release --verify` → `ok:true`、`golden_digest=0x34c07b816b4d3943`；版本三处一致 0.55.0。

## 边界（不变）

零外部 crate（`Cargo.lock` 中 `source =` 0 行）；Unicorn 仅是离线桥；无 MXCSR 建模；
覆盖率未重跑（按计划 0.56.0）；下一版 0.56.0 做审计 + 阶段决策 + 覆盖率重跑。
