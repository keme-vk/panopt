# ADR 0054：SSE 浮点加载 / 存储（MOVUPS/UPD/APS/APD + MOVSS/MOVSD store）

- 状态：Accepted
- 日期：2026-12-20
- 版本：0.54.0
- 相关：ADR 0048（SSE 标量浮点 load）、ADR 0052（打包/格式转换）、ADR 0053（标量↔GPR 转换）、
  ADR 0013（PFBT v1）

## 背景

0.48.0 只实现了 `F3/F2 0F 10` 的标量 load（MOVSS/MOVSD reg←reg 保留高位、reg←mem 清零高位），
其余 SSE 浮点加载/存储全部未实现：无前缀/66 的 `0F 10/11`（MOVUPS/MOVUPD）、`0F 28/29`
（MOVAPS/MOVAPD）、以及 **全部 `0F 11`/`0F 29` store** 和 `F3/F2 0F 11` 标量 store。
0.49 前的 ADR 曾写「无前缀 0F 10 仍 Fault」——本版之后不再是。

## 决策

### 1. 实现范围（10 个净新增 opcode 形态 + 前缀负例）

| opcode | 前缀 | 指令 | 语义 |
|---|---|---|---|
| `0F 10` | 无 | MOVUPS xmm, xmm/m128 | 16 字节 load（reg/mem 同全宽） |
| `0F 10` | 66 | MOVUPD xmm, xmm/m128 | 同上 |
| `0F 10` | F3 | MOVSS xmm, xmm/m32 | reg→reg 低 32 写、高 96 保留；mem→reg 低 32 载入、高 96 **清零**（0.48.0 已有） |
| `0F 10` | F2 | MOVSD xmm, xmm/m64 | reg→reg 低 64 写、高 64 保留；mem→reg 低 64 载入、高 64 **清零**（0.48.0 已有） |
| `0F 11` | 无 / 66 | MOVUPS/MOVUPD xmm/m128, xmm | 16 字节 store（reg-reg 为整寄存器拷贝） |
| `0F 11` | F3 | MOVSS xmm/m32, xmm | mem：只写 4 字节、**不碰相邻内存**；reg-reg：只改目的低 32、高 96 保留 |
| `0F 11` | F2 | MOVSD xmm/m64, xmm | mem：只写 8 字节；reg-reg：只改目的低 64、高 64 保留 |
| `0F 28` | 无 / 66 | MOVAPS/MOVAPD xmm, xmm/m128 | 16 字节 load；F2/F3 前缀（含 66 叠加）→ **#UD** |
| `0F 29` | 无 / 66 | MOVAPS/MOVAPD xmm/m128, xmm | 16 字节 store；F2/F3 前缀（含 66 叠加）→ **#UD** |

真机探针（2026-12-20，`mmap` RWX 页蹦床执行口令字节、`SIGILL` 记为 rc=-4）：

- `0F 10/11` 四路前缀**全部合法**；前缀优先级：**F2/F3 优先于 66**（`66 F3 0F 10` 与
  `F3 66 0F 10` 都走 MOVSS，`66 F2`/`F2 66` 走 MOVSD），与出现顺序无关；
  `F2/F3` 同现时**最后一个生效**（`F3 F2 0F 10`→MOVSD，`F2 F3 0F 10`→MOVSS）。
- `0F 28/29` 只允许无前缀 / 66；带 F2/F3（单独或与 66 叠加、任意顺序）→ **#UD**（`SIGILL`）。
  本子集按 `Exec::Fault` 显式报告，不静默当 MOVAPS 执行。
- `0F 11` F3/F2 的内存宽度：`F3` 只写 4 字节（`[rdx]..[rdx+3]`）、`F2` 只写 8 字节，后续字节保持原值。
- 16 字节 store（MOVUPS/UPD/APS/APD）整 16 字节写入，越界 1 字节不写。
- reg-reg 的 `F3/F2 0F 11`：只改目的低 32/64，其余位保留（与 load 方向一致）。

### 2. 语义细节（研究子集口径）

- **不做对齐检查**（与 `66 0F 6F/7F` MOVDQA 一致）：MOVAPS/MOVAPD 即使地址未 16 字节对齐
  也按线性内存读写，不产生 #GP。
- 「reg/mem 同宽度」：`0F 10/11` 无前缀、66 与 `0F 28/29` 的 mem 形式读/写 128 位；
  `mod=3` 时为 XMM 整寄存器拷贝。
- 无 MXCSR 建模（本版不需要）；无异常（#AC/#GP）模型。

### 3. 实现

`crates/panopt-cpu/src/x86.rs`：

- 新增 `exec_xmm_mov_full(c, rex, mem, start, store)`：`0F 10/28`（load：`read_xmm` 读
  reg/mem 到 `xmm[reg]`）与 `0F 11/29`（store：`write_xmm` 写 `xmm[reg]` 到 reg/mem）。
- 新增 `exec_xmm_movscalar_store(c, rex, mem, start, bits)`（`F3/F2 0F 11`）：
  `Operand::Reg` 低 32/64 写目的保留高位；mem 用 `write_u32/write_u64` 只写 4/8 字节。
- `exec_0f`：
  - `0x10` 从「仅 F2/F3」扩为四路：`F3 → exec_xmm_movscalar(32)`、`F2 → exec_xmm_movscalar(64)`、
    其余 → `exec_xmm_mov_full(…, store=false)`。
  - `0x11` 新增四路：`F3/F2 → exec_xmm_movscalar_store(32/64)`、其余 → `exec_xmm_mov_full(…, store=true)`。
  - `0x28 | 0x29` 新增：`rep != 0` → `Exec::Fault`（真机 #UD）；否则 `exec_xmm_mov_full(…, store = op2==0x29)`。

### 4. 测试

- `opcode_coverage` 152→**165**（+12 条 0.54.0 新测 + 1 条旧断言更新）：
  `sse_movups_load_16_bytes_from_mem`、`sse_movups_store_writes_16_bytes_to_mem`、
  `sse_movups_reg_reg_copies_full_xmm`、`sse_movupd_66_prefix_mem_and_reg`、
  `sse_movaps_movapd_load_and_store_16_bytes`、`sse_movaps_movapd_f2_f3_prefix_is_ud`（8 组前缀 × 28/29 全 Fault）、
  `sse_movss_movsd_mem_load_clears_upper_bits`、`sse_movss_movsd_reg_reg_preserves_upper_bits`、
  `sse_movss_movsd_store_writes_only_4_or_8_bytes`（哨兵验证不越界写）、
  `sse_movss_movsd_store_reg_reg_preserves_upper_bits`、`sse_movusp_prefix_precedence_f3_f2_over_66`、
  `sse_mov_11_four_way_dispatch_not_confused`。
  旧测试 `sse_scalar_float_no_prefix_faults_not_silently_executed` 中「无前缀 0F 10 Fault」的过期
  断言改为「无前缀 0F 10 是 MOVUPS 整 16 字节拷贝」。
- `differential.rs`：新增数据 `SSE_FP_MOV`（A/B 各 16 字节 + 全 0 store 目标 + 哨兵）与 2 个 case：
  `sse_fp_movups_aps`（MOVUPS/MOVAPS load、MOVAPS/MOVUPS store、返回读回值）、
  `sse_fp_movss_store`（MOVSS/MOVSD store 宽度、`mov eax,[rdx+0x20]` 回读 store 结果）。
  case 106→**108**；d36 两条篡改断言（`sse_fp_movups_aps` 的 RAX、`sse_fp_movss_store` 的 RAX）
  + `sse_fp_mov_cases_halt_with_probe_values` 断言两 case 正常 Halt 且物化值符合探针。
- CI Gate 3h：`"cases":108`；0.54.0 两个 case 进入报告的检查；**第 24 条**篡改断言
  （篡改 `/tmp/unicorn.pfbt.clean` 中 `sse_fp_movups_aps` 末 STATE 的 RAX bit0，断言 rc=1、
  `accepted:false`、指认 `sse_fp_movups_aps`）。
- Unicorn 2.1.4 离线桥：语义档 **108/108** `diffs:0 equal:true`；严格档 **3758→3862**
  处全 KnownNoise（+104），`needs_review:0 accepted:true`；桥写出 `108 cases, 1025364 bytes`。

## 后果

- 0.48.0 的 `F3/F2 0F 10` 标量 load 与 0.54.0 的四路分派统一；`0F 10/11/28/29` 全部落地。
- 无前缀 `0F 10` 不再是 Fault；依赖旧行为的测试已更新（仅一条，属过期断言而非语义回退）。
- FVECT1/FVECT2 不新增向量（本版是纯数据搬移，无浮点算术；不涉及 `float_vectors_ext.py`）。
- 全量测试 626→**641**（debug/release 各 641，0 failed）；12 条 golden 零漂移；
  `release --verify` → `ok:true`、`golden_digest=0x34c07b816b4d3943`；版本三处一致 0.54.0。

## 边界（不变）

- **WP3.7 整体仍未达成**：x87 / 搬移·重复（0.55.0 计划）/ AVX / FMA 未做；M3 3/8；AC-11 ⚠️；
  Unicorn 仍是离线桥；零外部 crate（`Cargo.lock` 中 `source =` 0 行）；无 MXCSR 建模；
  覆盖率未重跑（按计划 0.56.0）。
