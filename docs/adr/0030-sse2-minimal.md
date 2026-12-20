# ADR 0030：SSE2 最小可用子集与 XMM 逐位差分

- 状态：Accepted
- 日期：2026-12-12
- 版本：0.32.0
- 工作包：WP3.7 延续
- 相关：ADR 0013（PFBT v1）、ADR 0014（差异结论归档）、ADR 0025（x86 指令覆盖）、
  ADR 0028 / 0029（标志与栈帧差分）、AC-39 / AC-40

## 背景

从 0.27.0 到 0.31.0，解释器的通用寄存器、标志位、栈帧与串操作逐一补齐并接入
PFBT v1 真后端差分；但 SIMD 一直是空白：任何用到 XMM 的样本都会落到
「未实现 opcode」、`Step::Fault`，客户机可见的 SSE 计算结果完全逃出差分视野。
0.31.0 的边界清单明确点名「x87 / SSE / AVX 浮点」。本版落地 SSE2 的**整数**
最小可用子集，把 XMM 寄存器接入协议与两档比较。

## 决策

### 1. `Cpu.xmm` 用 `[u128; 16]` 表示，逐位接入客户机可见状态

```rust
pub struct Cpu {
    pub regs: [u64; 16],
    pub xmm: [u128; 16],   // 0.32.0
    ...
}
```

一个 u128 就是一条 128 位 XMM 通道，小端序与内存布局一致，`MOVDQU` 加载后
按 `u128::from_le_bytes` 还原，便于与真后端逐位比对。`BackendState` 增同名字段，
`capture_backend_state()` 原样抓取；严格档 `diff_state` 与语义档
`diff_state_semantic` 都新增 16 路 XMM 比较（`DiffKind::Xmm`，字段 `xmm[i]`）。

### 2. 最小指令集与 lane 语义

| 指令 | 编码 | 语义 |
|---|---|---|
| MOVDQA/MOVDQU | `0F 6F /r`、`F3 0F 6F /r` | 128 位小端加载 / reg-reg 复制，研究子集不做对齐检查 |
| PXOR | `0F EF /r` | 128 位逐位异或 |
| PADDD | `0F FE /r` | 4×32 位 lane 各自 wrapping 加，互不进位 |
| PADDW | `0F FD /r` | 8×16 位 lane 各自 wrapping 加 |
| MOVD | `66 0F 7E /r` | XMM 低 32 位物化到 GPR/内存，零扩展高半部 |

解释器忽略 SSE 前缀（`exec_0f` 收到 `opsize16`/`rep` 但这些分支不使用），
所以带不带前缀语义一致。`MOVD` 是把 SIMD 结果搬回通用寄存器的通道，
让只比 GPR 的旧消费者也能观察 SSE 结果。

### 3. PFBT v1 增 `xmm=` 字段，向后兼容

`STATE` 行加 `xmm=<16×32hex,逗号分隔>`。解析侧用可选字段读取：**缺失时全 0**，
旧 PFBT v1 轨迹（外部后端未实现 SIMD）无需改动即可导入。输出侧恒打印该字段。
`conclusions::classify_for_case` 把 `DiffKind::Xmm` 归为 `NeedsReview`——XMM 是
SSE2 计算结果的客户机可见载体，语义档也逐位比较，不存在 RDTSC/CPUID 那种
宿主相关输出，故无 `KnownNoise` 例外。

### 4. 差分 case 用带前缀编码，规避 Unicorn 2.1.4 的 `emu_start` quirk

实测发现 Unicorn 2.1.4 的 `emu_start(..., count=1)` 对**无前缀**的内存型 `0F 6F`
与算术型 `0F EF`/`0F FD` 存在「不提交 XMM 结果」的 quirk；加 `F3`（加载）/
`66`（算术）前缀后正确执行。由于本子集忽略前缀，差分 case 统一采用
`F3 0F 6F` / `66 0F EF` / `66 0F FE`，两侧逐位语义一致。

### 5. 真后端差分当场纠正一处真实语义缺陷

初版把 32 位 lane 加挂在 `0xFD`。Unicorn 对照下 `sse2_paddd_lanes` 给出
lane0 `ffff0000`（16 位行为）而非期望的 `00000000`，暴露 `0F FD` 实为
`PADDW`、规范 `PADDD` 是 `0F FE`。修正解释器为 `0xFE = PADDD`、`0xFD = PADDW`
后四 case 全绿。这是差分门禁「能证伪实现自己」的直接证据，写进 CHANGELOG。

### 6. 反证链

新增 d16（4 个 case 在册、正常 Halt、XMM0/EAX 逐位结果符合预期）、
d17（篡改 PADDD 的 XMM0，语义档与严格档都必须指认 `xmm[0]`）；CI Gate 3h 加
第 6 条篡改断言：翻转 PFBT 里 `sse2_paddd_lanes` 的 XMM0，严格档归档必须
`accepted:false`。每条断言从干净副本出发。

## 后果

- 正面：SSE2 整数子集不再落到未实现 opcode；XMM 首次逐位进入真后端差分；
  4 case 经 Unicorn 2.1.4 独立进程执行后 XMM0/EAX 全一致，并顺带修正了 PADDD
  opcode 误用。
- 负面：`xmm=` 字段使 PFBT 轨迹略变长；严格档差异从 954 增至 1058 处（仍全
  KnownNoise）。
- 边界：x87 / AVX / FMA / SSE 浮点算术仍未实现；`MOVDQA` 与 `MOVDQU` 在本子集
  等价（都不查对齐），差分用后者验证。

## 边界（如实登记）

- 严格档 1058 处差异按 `DiffKind` / 字段规则归档，非逐条人工审阅。
- Unicorn 仍是离线桥、非实时接管；icicle-emu / WHP 适配层与真实样本差分仍未接入。
- **WP3.7 整体仍未达成**；**M3 仍停在 3/8**（保持零外部 crate 红线）；AC-11 ⚠️。

## 验证

- `cargo test --workspace --all-targets`：481 测试全绿（debug/release）。
- `panopt cpu-diff --foreign <unicorn.pfbt>`：58 case，语义档 `diffs:0` / `equal:true`。
- `panopt cpu-diff --foreign <unicorn.pfbt> --classify`：`needs_review:0` /
  `accepted:true`，1058 处全 KnownNoise。
- 6 条篡改断言各自 `accepted:false`，其中第 6 条针对 SSE XMM0。
- 12 条 golden 零变化，`golden_digest=0x34c07b816b4d3943`；规则指纹
  `ec73e75f…dd98`；`release --verify ok:true`。
