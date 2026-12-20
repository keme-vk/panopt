# ADR 0027：ALU 标志语义修复与真后端差分

- 状态：Accepted
- 日期：2026-12-10
- 版本：0.29.0
- 工作包：WP3.7 延续
- 相关：ADR 0013（PFBT v1）、ADR 0014（差异结论归档）、ADR 0025（x86 指令覆盖）、
  ADR 0026（新 opcode 真后端差分）、AC-37

## 背景

计划补 0x00–0x3f 的 ADD/OR/ADC/SBB/AND/SUB/XOR/CMP r/m,r 形式。探查后发现
**该补全早已完成**：`x86.rs` 的 `step()` 在 `match op` 之前有一段
`if op < 0x40 && op != 0x0f` 的前置路径，已用 `alu_apply` 实现全部 8 种 ALU 操作
的 r/m,r、r,r/m、AL/imm8、RAX/imm32 形式，覆盖 8/16/32/64 位宽。之前的判断错误
来自只提取了 `match op` 的 case 标签，漏看这段前置路径——**在错误前提下写代码会
造成重复实现**，故先纠正、再重新定位真实缺口。

真正的缺口在 `alu_apply` 的**标志语义**，而 0.28.0 的 41 个差分 case 全部漏掉，
因为 flags 在语义档被忽略、必须用 `SETcc` 物化到通用寄存器才能被比较：

| 缺陷 | 复现 | 根因 |
|---|---|---|
| OF 从未置位 | `mov al,0x7f; add al,1` → `0x80`，`SETO` 恒 0 | `*flags &= !(ZF\|SF\|CF\|OF)` 清了 OF，后面只设 ZF/SF/CF |
| SBB 借位漏 CF | `CF=1` 时 `sbb al,5`（`al==5`）→ `0xff` 却 CF=0 | 判据 `a < b`，没把 carry_in 计入 |
| PF/AF 未建模 | `JP`/`JNP` 恒 false/true；`PUSHF` 只存 5 位 | `condition()` cc=0xa/0xb 硬编码；无 PF/AF 常量 |

这些是编译器与恶意代码的常见形态（多精度 `ADC`/`SBB` 链、`JO`/`JNO` 溢出检查、
`JP` 校验和分支）。**41/41 差分全绿却漏掉它们**，说明「case 多」不等于「语义对」。

## 决策

### 1. 修正 OF / SBB CF，不重写已正确的 ALU 主体

保留 `alu_apply` 的 r 计算（ADD/ADC/SBB/SUB 的 wrapping 语义已对），只修标志：

- **OF**：加法 `同号(a,b) && 结果符号≠a` 置位；减法 `异号(a,b) && 结果符号≠a` 置位；
  逻辑运算保持清零。
- **SBB CF**：判据改为 `a < b + CF`，用 `u128` 避免 64 位回绕；AF 半借位同样
  计入 borrow-in；ADC 的低 4 位进位计入 carry-in。
- 用 `ALU_FLAGS = CF|PF|AF|ZF|SF|OF` 一次性清除再按结果置位，逻辑运算天然保持
  CF/OF/AF=0。

### 2. 补齐 PF / AF 并接上 `condition()`

- 新增 `PF = 1<<2`、`AF = 1<<4`；PF 按结果**低 8 位偶校验**（x86 只看低字节）。
- `condition()` cc=0xa（JP/JPE）= PF、cc=0xb（JNP/JPO）= !PF，不再是恒 false/true。
- `PUSHF`/`POPF` 掩码从 5 位扩到 `MODELED_FLAGS = ALU_FLAGS | DF`（7 位）。

### 3. 用 SETcc 把 flags 物化进语义档比较字段

PF/AF/OF/CF 本身在语义档被忽略（真 CPU 未建模位必然不同）。因此 5 个差分 case
统一用 `SETcc` 把标志写进 RDX（前 8 通用寄存器之一，语义档实际比较字段）：

- `add_overflow_seto`：`mov al,7f; add al,1; seto dl` → RDX=1
- `sub_overflow_seto`：`mov al,80; sub al,1; seto dl` → RDX=1
- `sbb_carry_in_setb`：造 CF=1 后 `sbb al,5`（al==5）`setb dl` → RDX=1
- `parity_even_setp`：`mov al,3; add al,0; setp dl` → RDX=1
- `parity_odd_setnp`：`mov al,7; add al,0; setnp dl` → RDX=1

AF 无直接 `SETcc`（x86 无 SETA），本版**不纳入 PFBT 差分**，仅由
`opcode_coverage.rs` 单测覆盖——这是范围声明，不是放宽比较。

### 4. 反证链：在册 + 结果可篡改检测 + 源级退回验证

- d9：5 个 case 全部在册、非空 step、正常 Halt。
- d10：篡改 `add_overflow_seto` 的 RDX 物化值，语义档必须报 `Registers`/`regs[2]`。
- **源级退回验证**：临时把 OF 修复改回旧行为、SBB 判据改回 `a<b`，
  `add_signed_overflow_*` 与 `sbb_with_carry_in_borrows_extra_one` 两条精准变红，
  恢复后全绿。这证明单测真能抓缺陷，而非恒绿摆设。
- CI Gate 3h 三条篡改断言（RIP / bswap RAX / ALU RDX）各自从干净副本出发，
  互不继承。

## 后果

### 正面

- OF、SBB 借位、PF、AF 四类标志语义修复，多精度运算与条件分支不再走错。
- PFBT case 41→46，语义档 46/46 全等；严格档 793 处差异全 `KnownNoise`
  （比 0.28.0 的 685 增 108，均来自新增 case 的宿主噪声）。
- 12 条 golden 判定逐字段零变化（合成 PoC 未触发这些标志分支），
  `golden_digest` 与规则集指纹未变。

### 负面 / 边界（如实登记）

- AF 无直接 SETcc，未纳入 PFBT 差分，仅单测覆盖。
- `PUSHF`/`POPF` 仍未纳入真后端差分：真 CPU RFLAGS 还有恒 1 位、IF 位等差异，
  即便建模 7 位也无法与 Unicorn 全等。
- 严格档 793 处差异按规则归档，非逐条人工审阅。
- Unicorn 仍是离线桥，非实时接管；icicle-emu / WHP 适配层与真实样本差分未接入。
- **WP3.7 整体仍未达成**；**M3 仍停在 3/8**（保持零外部 crate 红线）；AC-11 ⚠️。

## 验证

- `cargo test -p panopt-cpu --test opcode_coverage`：35 条全绿（新增 8 条）。
- `cargo test -p panopt-cpu --lib differential::`：d9/d10 通过，lib 共 58 条。
- Unicorn 桥导出 46 case PFBT：`diffs:0` / `equal:true`；严格档
  `total:793 / known_noise:793 / needs_review:0 / accepted:true`，退出 0。
- 三条篡改断言各自 `accepted:false`，退出 1；ALU 篡改精准指认
  `add_overflow_seto`。
- 源级退回验证：OF/SBB 两处改回旧逻辑 → 2 条测试变红，恢复后全绿。
- 全量 `cargo test --workspace --all-targets`：460 passed / 0 failed。
- **12 条 golden 判定逐字段零变化**，`golden_digest` `0x34c07b816b4d3943` 未变，
  `release --verify ok:true`。
