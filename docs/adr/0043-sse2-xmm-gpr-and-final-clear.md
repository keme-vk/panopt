# ADR 0043：SSE2 XMM↔GPR 提取、字节移位与 SHUFPD（整数表清表）

- 状态：Accepted
- 日期：2026-12-18
- 版本：0.44.0
- 相关：ADR 0042（跨 lane 归约与平均）、AC-52、长期计划 §13.39

## 背景

0.43.0 收口后 SSE2 整数表缺位从 12 条降到 8 条。本版把最后 8 条（4 个 opcode +
2 个子形式）全部落地，SSE2 整数表**清表**：

| 指令 | 编码 | 类别 |
|---|---|---|
| `SHUFPD` | `66 0F C6 /r ib` | 2×64 位洗牌，与 SHUFPS 共用 opcode 靠 66 前缀区分 |
| `PSLLDQ` | `66 0F 73 /7 ib` | 整寄存器按字节左移 |
| `PSRLDQ` | `66 0F 73 /3 ib` | 整寄存器按字节右移 |
| `PMOVMSKB` | `66 0F D7 /r` | XMM→GPR，16 字节 bit7 → r32 |
| `MOVMSKPS` | `0F 50 /r` | XMM→GPR，4 dword 符号位 → r32（无前缀） |
| `MOVMSKPD` | `66 0F 50 /r` | XMM→GPR，2 qword 符号位 → r32（66 前缀） |
| `PEXTRW` | `66 0F C5 /r ib` | XMM word lane → GPR |
| `PINSRW` | `66 0F C4 /r ib` | GPR 低 16 位 → XMM word lane |

## 探针与期望值

Unicorn 2.1.4 三组数据（含符号/无符号边界）× 全部指令 = **23/23 OK**；
独立 Python 计算器逐位给出期望值。三个坑由探针抓出并钉死：

1. **SHUFPD 的 imm 规则与 SHUFPS 完全不同**：低 64 = 目的 reg 的 q[imm[0]]，
   高 64 = **源 rm** 的 q[imm[1]]；初版把高半写成"取目的"被 imm=0/1 探针抓出。
2. **PMOVMSKB 取每字节 bit7 组成 16 位掩码**：初版漏写 `>> 7`，且探针源寄存器
   误选 xmm1（ModRM 0xc1）而非 xmm0（0xc0）→ 结果与计算器不符而抓出。
3. **`0F 50` 无前缀是 MOVMSKPS、不是 MMX**：与 `0F 70`（无前缀 PSHUFW 必须 Fault）
   不同，MOVMSKPS/PD 都是合法 SSE 指令，按 `opsize16` 分派照做。
4. **`0F C4`/`0F C5` 无前缀是 MMX PINSRW/PEXTRW**：本子集无 MMX 状态 →
   显式 `Fault`，不静默当 XMM 形式（同 0F 70 的教训）。

## 决策

- **新一类骨架**：首次出现**只写 GPR 不写 XMM** 的指令。新增 `exec_xmm_msk`
  （PMOVMSKB/MOVMSKPS/MOVMSKPD 三合一，参数化 lane 宽 8/32/64）、
  `exec_xmm_pextrw`、`exec_xmm_pinsrw`、`exec_xmm_shufpd`；PSLLDQ/PSRLDQ
  内联在 `exec_xmm_imm_shift` 的 `/sub=3/7` 分支（ModRM/imm 已读入，避免二次读流）。
- **32 位写清高 32 位**：`exec_xmm_msk`/`exec_xmm_pextrw` 用 `set_reg(reg, 32, v)`，
  `set_reg` 的 `32 => v & 0xffff_ffff` 天然满足 `mov eax,imm` 语义。
- **`imm>=16` 归零**：PSLLDQ 的 `imm*8 >= 128` 时直接写 0，避免 Rust 左移 128 位 panic。
- **前缀分派**：`0xC6`/`0x50`/`0xC4`/`0xC5` 按 `opsize16`（66 前缀）分派；
  `0F C4/C5` 无前缀显式 `Exec::Fault`（MMX 形式），不放行也不静默降级。

## 反证与验证

- 新增 3 个差分 case：`sse2_shufpd_byte_shift`、`sse2_movmsk_pmovmskb`、
  `sse2_pextrw_pinsrw`，case **91 → 94**。
- `d16` 新增 3 条 case 的末态 xmm0/eax 逐位期望（来自解释器实测 + Unicorn 印证）。
- **d29**：翻转 `sse2_movmsk_pmovmskb` 末态 RAX（`regs[0]`）的 bit7，语义档必须
  指认 `regs[0]`。这是首次**GPR 侧**篡改断言，与前 28 条（XMM/GPR lane）互补。
- CI Gate 3h **第 17 条**篡改断言（RAX bit7 → `accepted:false`）。
- `opcode_coverage` **91 → 96**：5 条测试覆盖 8 条指令语义 + 两个 MMX Fault 反证。
- 全量测试 **543 → 549**（debug / release 双跑）；语义档 94/94 相等；
  严格档 2522 → **2646** 处全 `KnownNoise` / `accepted:true`。
- 12 条 golden 零漂移；`release --verify ok:true`；发布点三处一致 **0.44.0**。

## 后果

- 正面：SSE2 **整数表清表**（20 条指令全落地，除明确排除项）；从此「SSE2 还剩什么」
  有长期计划 §13.39 的覆盖表可查，不再靠 grep。XMM↔GPR 骨架为未来 ABI 交互打底。
- 负面/边界：**WP3.7 整体仍未达成**（它点名 x87 / SSE 浮点 / AVX），`ACCEPTANCE`
  不许勾；差分 case 是代表性覆盖；M3 仍停在 3/8；AC-11 仍 ⚠️。
