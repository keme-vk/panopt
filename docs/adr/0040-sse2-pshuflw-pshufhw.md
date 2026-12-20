# ADR 0040：SSE2 16 位洗牌 PSHUFLW / PSHUFHW（按前缀分派 0F 70）

- 状态：Accepted
- 日期：2026-12-17
- 版本：0.41.0
- 相关：ADR 0013（PFBT v1）、ADR 0014（严格档归档）、ADR 0032（SSE2 最小子集）、
  ADR 0037（PSHUFD / SHUFPS / PSHUFB / PMULUDQ）、AC-49

## 背景

0.39.0 补齐 dword 粒度洗牌后，边界清单仍点名 **`PSHUFLW` / `PSHUFHW` / `PSHUFW`** 未实现。
这三条与 PSHUFD 共用同一个 `0F 70` 操作码，**只能靠前缀区分**：

| 编码 | 指令 | 粒度 |
|---|---|---|
| `66 0F 70 /r ib8` | `PSHUFD` | 4 × dword |
| `F2 0F 70 /r ib8` | `PSHUFLW` | 低 4 word 洗、高 4 word 保留 |
| `F3 0F 70 /r ib8` | `PSHUFHW` | 高 4 word 洗、低 4 word 保留 |
| `0F 70 /r ib8`（无前缀） | `PSHUFW`（**MMX**，MM0..MM7） | 与 XMM 无关 |

0.40.0 的解释器里 `exec_0f` 拿不到前缀（`rep` 没往下传），`F2/F3 0F 70` 会被
**静默当成 PSHUFD 执行** —— 是个真实语义缺口，而非「未实现」。

以下来自 0.41.0 的 Unicorn 2.1.4 探针（`/tmp/probe_pshuf_041.py`、`/tmp/t4.py`）
与独立 Python 计算器的双重印证：

- **PSHUFLW / PSHUFHW 都是单源，源 = rm**（与 PSHUFD 同族）。
- **「未洗的那一半」也取源 rm 的原位**，不是目的 reg 的原值。
  初版按「保留半 = 目的 reg 原值」写公式，Unicorn 对照 6 组 imm（0x00 / 0x1B /
  0xE4 / 0x4E / 0xFF / 0x93）**12/12 全不符**；改成「保留半也取源 rm 原位」后 12/12 全 OK。
  这是 0.41.0 探针最有价值的一次纠正。
- **`imm8` 位段自低起**：`(imm >> (2*i)) & 3` 选源 word 0..3（PSHUFLW）或 4..7（PSHUFHW）。
  `0x1B`（= 00_01_10_11）→ 结果 word0←源 word3、word1←word2、word2←word1、word3←word0。
- **`0F 70` 无前缀是 MMX PSHUFW**，对 XMM 无效（探针实测 XMM0 输出未变）→
  **本轮不做**，且在解释器里显式 Fault，不静默按 PSHUFD 执行。

## 决策

### 1. `exec_0f` 增加 `rep` 参数，`0x70` 按前缀分派

`exec_0f` 增加 `rep: u8` 参数（`exec_opcode` 早已有 `rep`），`0x70` 分支改为：

```rust
match rep {
    0xf2 => self.exec_xmm_pshuf_w(c, _rex, mem, start, false),  // PSHUFLW
    0xf3 => self.exec_xmm_pshuf_w(c, _rex, mem, start, true),   // PSHUFHW
    _ if opsize16 => self.exec_xmm_pshufd(c, _rex, mem, start), // PSHUFD
    _ => Exec::Fault("0F 70 无前缀（MMX PSHUFW）未实现".into()),
}
```

分派顺序有意义：先看 `rep`（F2/F3 优先于 66），再看 `opsize16`（66），
最后无前缀落 Fault。`0xF2`/`0xF3` 在前缀循环里已被记为 `rep`（0.27.0 起），
这里只是第一次真正消费它。

### 2. 新增 `exec_xmm_pshuf_w(..., high: bool)` 专用骨架

与 `exec_xmm_pshufd` 同族但 16 位粒度、单边洗牌：

```rust
fn exec_xmm_pshuf_w(&mut self, c, rex, mem, start, high: bool) -> Exec
```

- `high=false`（PSHUFLW）：低 4 word 用 `imm8` 每 2 位选源 word 0..3；
  高 4 word 取源 word 4..7 原位。
- `high=true`（PSHUFHW）：低 4 word 取源 word 0..3 原位；
  高 4 word 用 `imm8` 每 2 位选源 word 4..7。
- 两者源都是 `read_xmm(mem, &rm, ...)`（源 rm），写回 `xmm[reg]`。
- 取名不用 `pshuflw`/`pshufhw` 两个函数，而是 `high: bool` 参数 —— 语义对称，
  两个函数只会在 `high` 上分叉，合并可比避免重复行（覆盖率也少两条分支）。

### 3. 探针、差分 case 与反证

- 探针 `/tmp/probe_pshuf_041.py` + `/tmp/t4.py`：6 组 imm 的 PSHUFLW/PSHUFHW 语义
  12/12 印证；`/tmp/t5.py` 确认 PSHUFW（无前缀）对 XMM 无效。
- differential 新增 `SSE_PSHUF_W_AB`（32 字节：A=word 0x1000..0x1007、
  B=word 0x2000..0x2007，两源带「来源哨兵」便于看未洗半取自哪一路）；
  新增 2 case：`sse2_pshuflw`、`sse2_pshufhw`（case 85→87），完整字节序列手写
  （F2/F3 前缀无法套 `lane_case2!` 的 `66 0F $op` 模板）；每 case 两条指令，
  末态 xmm0 = 第二条结果、eax = 第一条结果低 32 位。
- d16 新增 2 条断言：末态 xmm0 与 eax 逐位相符；期望值由独立 Python 计算器
  从差分字节常量推导、经 Unicorn 2.1.4 逐位印证（**不从解释器输出抄写**）。
- opcode_coverage 79→82：3 个测试——PSHUFLW 3 组 imm（0x1B / 0xE4 / 0x00）、
  PSHUFHW 3 组 imm、以及「无前缀 0F 70 必须 Fault」的负向测试。
- differential d26：翻转 `sse2_pshuflw`/`sse2_pshufhw` 末态 XMM0 的 word2（bit32），
  语义档必须指认 `xmm[0]`。word 粒度与 dword 粒度（d25）分开印证：
  若实现退化成按 dword 洗牌，本断言翻转 word2 的 bit32 就会恒绿。
- CI Gate 3h 加第 14 条篡改断言：翻转 PFBT 里 `sse2_pshuflw` 的 XMM0 word2（bit32），
  严格档归档必须 `accepted:false`。14 条断言各自从干净副本出发。

### 4. 一条被自己抓到的抄写错误

d16 的 `sse2_pshuflw` 期望值初稿把 `imm=0x1B` 的 `word` 排列写错（把
`b3 b2 b1 b0` 写成了 `b0 b1 b2 b3`）。单测以 `left/right` 精确差值抓到后，
按独立计算器 / Unicorn 一致值（`2007_2006_2005_2004_2000_2001_2002_2003`）改正——
与 0.39.0 的 PSHUFD 一样，逐位期望断言在守护语义。

## 后果

- 正面：`PSHUFLW` / `PSHUFHW` 不再是 Unsupported；`F2/F3 0F 70` 不再被错误当成
  PSHUFD；case 85→87、语义档 87/87 相等、`diffs:0`、`equal:true`；
  严格档差异全 KnownNoise、`needs_review:0` / `accepted:true`；
  第 14 条篡改反证证明 16 位 word lane 也进了逐位比较视野。
- 负面：`exec_0f` 签名多一个 `rep` 参数（与 `exec_opcode` 已 8 参不同，
  `exec_0f` 原有 6 参 → 7 参，未触发 `too_many_arguments`）；
  测试总数 528→532；PFBT 轨迹继续变长（严格档差异新增若干，仍全 KnownNoise）。
- 边界：`0F 38` 只实现 `00`（PSHUFB）；`PSHUFW`（MMX）不做且显式 Fault；
  仍不实现 SSE2 饱和乘（**注：SSE2 并没有饱和乘**，`PMUL*` 家族无饱和变体）、
  x87 / AVX / FMA / SSE 浮点算术，x86-64 之外模式、特权指令、分段前缀完整语义。

## 边界（如实登记）

- 严格档差异按 `DiffKind` / 字段规则归档，非逐条人工审阅。
- Unicorn 仍是离线桥、非实时接管；icicle-emu / WHP 适配层与真实样本差分仍未接入。
- **WP3.7 整体仍未达成**；**M3 仍停在 3/8**（保持零外部 crate 红线）；AC-11 ⚠️。

## 验证

- `cargo test --workspace --all-targets`：532 测试全绿（debug/release）。
- 覆盖率（0.41.0 实测）：全工作区 **90.87% 区域 / 92.40% 函数 / 90.77% 行**；
  `src/bin/panopt.rs` 92.73% 区域 / 91.25% 行；`panopt-cpu/src/x86.rs` 84.10% 行。
- `panopt cpu-diff --foreign <unicorn.pfbt>`：87 case，语义档 `diffs:0` / `equal:true`。
- `panopt cpu-diff --foreign <unicorn.pfbt> --classify`：`needs_review:0` /
  `accepted:true`，严格档差异全 KnownNoise。
- 14 条篡改断言各自 `accepted:false`，其中第 14 条针对 `sse2_pshuflw` 的 word2（bit32）。
- 12 条 golden 零变化，`golden_digest=0x34c07b816b4d3943`；规则指纹未变；
  `release --verify ok:true`。
