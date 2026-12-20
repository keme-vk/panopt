# ADR 0033：SSE2 饱和整数加减 lane 语义

- 状态：Accepted
- 日期：2026-12-14
- 版本：0.35.0
- 工作包：WP3.7 延续
- 相关：ADR 0013（PFBT v1）、ADR 0014（差异结论归档）、ADR 0030（SSE2 最小子集）、
  ADR 0031（SSE2 整数逻辑/减法/比较）、ADR 0032（SSE2 64 位整数与移位）、AC-43

## 背景

0.34.0 覆盖了 SSE2 的 16/32/64 位 wrapping 加减、逻辑/算术比较与移位，但
边界清单仍点名 **SSE2 饱和整数运算**未实现。真实样本里的 SIMD 字节/字统计、
掩码生成、饱和累加常用 `PADDSB/W`、`PADDUSB/W`、`PSUBSB/W`、`PSUBUSB/W`；
把它们误当 wrapping 运算会得到看似合理但语义错误的结果，无法逐位复核。

饱和语义与 wrapping 语义的关键区别：一个 lane 到达上下界后**钳制**在该界，
绝不回绕；有符号与无符号的上下界不同；lane 之间绝不传播钳制/进位。

## 决策

### 1. 新增 8 条 SSE2 饱和加减指令

| 指令 | 编码 | lane 语义 |
|---|---|---|
| PADDSB | `66 0F EC /r` | 16×8 位**有符号**饱和加，钳制到 `[-128, 127]` |
| PADDSW | `66 0F ED /r` | 8×16 位有符号饱和加，钳制到 `[-32768, 32767]` |
| PADDUSB | `66 0F DC /r` | 16×8 位**无符号**饱和加，钳制到 `[0, 255]` |
| PADDUSW | `66 0F DD /r` | 8×16 位无符号饱和加，钳制到 `[0, 65535]` |
| PSUBSB | `66 0F E8 /r` | 16×8 位有符号饱和减，钳制到 `[-128, 127]` |
| PSUBSW | `66 0F E9 /r` | 8×16 位有符号饱和减，钳制到 `[-32768, 32767]` |
| PSUBUSB | `66 0F D8 /r` | 16×8 位无符号饱和减，钳制到 `[0, 255]` |
| PSUBUSW | `66 0F D9 /r` | 8×16 位无符号饱和减，钳制到 `[0, 65535]` |

编码经 Unicorn 2.1.4 逐条最小实验确认：8 个 opcode 的饱和结果与 x86-64
规范一致，且与已实现的 `0xDB/0xDF/0xEB/0xEF` 等逻辑 opcode 不冲突。

### 2. 复用 `exec_xmm_lane_op` 骨架

每条指令走 0.33.0 建立的 `exec_xmm_lane_op`：lane 先被 mask 成独立无符号值，
回调用 Rust 的 `saturating_add` / `saturating_sub` 完成钳制，结果写回时由 `<< shift`
约束在 lane 内。有符号 lane 先把 `u128` 值 `as i8` / `as i16` 解释为补码，
饱和运算后再 `as u8` / `as u16` 转回位模式。lane 之间既不进位也不借位。

### 3. 差分 case 与反证

新增 5 个 case：`sse2_saddsb_saddsw`、`sse2_saddusb_saddusw`、
`sse2_ssubsb_ssubsw`、`sse2_ssubusb_ssubusw`、`sse2_saturate_high_lanes`。
沿用 0.32.0 起的 `sat_case!` 宏：8 位结果物化到 EAX、16 位结果物化到 ECX，
两条运算各自 reload A，避免前一条结果污染后一条。数据含 `0x7f / 0x80 / 0xff /
0x00` 等上下界，确保正负饱和与正常值混合出现。

- opcode_coverage 60→65：逐条钉死 8 个 opcode 的饱和位模式、有符号/无符号
  的边界差异，以及一条专门的「lane0 饱和不得传播到 lane1」反证。
- differential d16 扩到 18 个 SSE case，d20 逐位断言 5 个 case 的 EAX/ECX 结果；
  期望值由独立 Python 语义计算器推导，**不从解释器输出抄写**。
- differential d21 翻转 `sse2_saturate_high_lanes` 的高位 16 位 lane（lane6），
  语义档必须指认 `xmm[0]`。
- CI Gate 3h 加第 9 条篡改断言：翻转 PFBT 里该 case 的 XMM0 bit96，
  严格档归档必须 `accepted:false`。九条断言各自从干净副本出发。

## 后果

- 正面：SSE2 饱和加减不再是 Unsupported；case 67→72，语义档 72/72 相等，
  严格档 1610 处差异全 KnownNoise，第 9 条篡改反证证明高 lane 饱和结果
  也进入逐位比较视野。
- 负面：PFBT 轨迹继续变长，严格档差异从 1370 增至 1610 处（仍全 KnownNoise）；
  `exec_0f` 的 match 分支继续增多。
- 边界：`exec_xmm_lane_op` 的闭包只处理寄存器/立即数无关的二元 lane 运算；
  饱和乘法、饱和打包（PACKSS/PACKUS）仍未实现。

## 边界（如实登记）

- 仍不实现 x87 / AVX / FMA / SSE 浮点算术、SSE2 饱和乘/打包、饱和移位，
  x86-64 之外模式、特权指令、分段前缀完整语义。
- 严格档 1610 处差异按 `DiffKind` / 字段规则归档，非逐条人工审阅。
- Unicorn 仍是离线桥、非实时接管；icicle-emu / WHP 适配层与真实样本差分仍未接入。
- **WP3.7 整体仍未达成**；**M3 仍停在 3/8**（保持零外部 crate 红线）；AC-11 ⚠️。

## 验证

- `cargo test --workspace --all-targets`：502 测试全绿（debug/release）。
- `panopt cpu-diff --foreign <unicorn.pfbt>`：72 case，语义档 `diffs:0` / `equal:true`。
- `panopt cpu-diff --foreign <unicorn.pfbt> --classify`：`needs_review:0` /
  `accepted:true`，1610 处全 KnownNoise。
- 9 条篡改断言各自 `accepted:false`，其中第 9 条针对高位 16 位 lane 的饱和结果。
- 12 条 golden 零变化，`golden_digest=0x34c07b816b4d3943`；规则指纹
  `ec73e75f…dd98`；`release --verify ok:true`。
