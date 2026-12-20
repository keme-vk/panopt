# ADR 0046：CLI 安全与质量收口（深层 JSON 栈溢出修复）

- 状态：Accepted
- 日期：2026-12-19
- 版本：0.47.0
- 相关：ADR 0019（PANOPT-AUDIT1 审计链）、ADR 0018（PANOPT-REL1 发布清单）、
  AC-55、长期计划 §13.42

## 背景

0.46.0 已把「能覆盖的指令」压到 SSE2 整数表清表，但**输入面**的安全与
质量收口还没系统做过：外部文件（发布清单、审计清单、规则集、语料清单、
PFBT 轨迹）都是不可信输入，若解析器有任何未设界的递归/分配，就是一个
「读一个文件就能打崩 CLI」的 DoS 口。本版专门做**边界 / 畸形输入负例审计**，
不新增指令、不改判定。

## (a) 真实缺陷：深层嵌套 JSON 栈溢出（REG-012）

用 Python 生成 `[` × 100000 + `]` × 100000（以及 `{"a":...}` 嵌套）喂给 CLI：

| 命令 | 修复前 | 修复后 |
|---|---|---|
| `panopt release --verify --manifest deep.json` | **SIGABRT（栈溢出），rc=134** | rc=64，`清单解析失败: JSON 嵌套深度超过上限 64` |
| `panopt audit --verify --audit deep.json` | **SIGABRT（栈溢出），rc=134** | rc=64，`审计清单解析失败: JSON 嵌套深度超过上限 64` |
| `panopt audit --replay --audit deep.json <sample>` | 同上 | 同上 |
| `panopt release --cross-check --manifests deep.json` | 同上 | 同上 |

根因：`release.rs` 与 `audit.rs` 各自实现了一个零依赖 JSON 子集解析器，
`JsonParser::value()` 对 `[` / `{` 递归调用自身，**没有任何深度上限**。
深度 50000 层 × 每层栈帧即打穿默认 8 MB 调用栈（实测 depth≈50000 触发
SIGABRT；depth≤20000 尚可返回 Err）。

### 修复

两个解析器都加 `depth: usize` 字段与 `MAX_JSON_DEPTH = 64`：

- `value()` 遇到 `[` / `{` 先 `enter()`（`depth += 1`；超限直接
  `Err(Parse("JSON 嵌套深度超过上限 64"))`），退出容器时 `depth -= 1`；
- 合法 schema 最深只有 4 层（`steps` → 对象 → `report` → `verdict` →
  `evidence`），64 对合法输入「宽松到不可能误伤」，对恶意构造足以
  fail-closed 拒绝；
- **不是**「遇到深嵌套就 panic / abort」，而是**返回 Err**，CLI 按既有
  约定 `fail()` 退出 64 —— 与其它解析失败路径一致。

新增 2 条回归锚点测试（`audit::tests::a6_…`、`release::tests::…`）：
500 层数组/对象必须 `Err` 且信息含「嵌套深度」，64 层**不得**触发深度上限。

### 顺带修复（同一批错误路径）

- `stop` 的 `清单解析失败: 清单解析失败: …` **双重前缀**：`ReleaseError`/
  `AuditError` 的 `Display` 自带「清单解析失败」前缀，CLI 又 `format!("…: {e}")`
  包了一层。现在直接 `fail(e.to_string())`，输出只剩一层前缀。
- `panopt cpu-diff --emit-cases` 的 usage 文案仍写「85 个 case」（实际 94）。
- usage 中 `cpu-diff` 示例同步到当前 case 数。

## (b) 已确认无缺陷的边界（抽样）

| 输入 | 行为 | 结论 |
|---|---|---|
| 截断 PE（0x40/0x60/0x84/0x86/0x90/0xa0 字节） | `scan` rc=3 `incomplete`，无 panic | ✅ |
| 极小输入（1–64 字节） | 同上 | ✅ |
| 空文件 / `{}` / `garbage` 喂给 audit/release/corpus/ledger/cpu-diff | 全部 rc=64 带明确错误，无 panic | ✅ |
| 非 UTF-8 的 PFBT | rc=64「第 2 行未知记录」 | ✅ |
| 截断 PFBT | rc=64「字段需要 16 项，实际 15 项」 | ✅ |
| 100000 条 STATE 的 PFBT（100 MB） | 0.45 s、270 MB 峰值，rc=0 | ✅ 有界 |
| 20000 个 CASE 的 PFBT（80 MB） | 0.21 s、246 MB 峰值，rc=0 | ✅ |
| 非法 `--format` / 未知 `--target` / 缺 `--manifest` 等 | 全部 rc=64 带提示 | ✅ |
| `corpus --verify` 清单与目录不符 | rc=3（fail-closed） | ✅ |

## 决策与后果

- **本版引入 REG-012**（此前 0.45.0 三项审计「零缺陷」是就确定性 /
  Fault 分类 / fuel 记账而言，不含输入面；本次在**输入面**找到真缺陷，
  按实记录，不掩盖）。
- 版本 0.47.0；测试 **551 → 553**（新增 2 条深度上限回归断言）；
  case 94、严格档 2646、12 条 golden 全部不变；`release --verify ok:true`。
- 新增 **CI Gate 3t**：从 CLI 端对 `audit --verify` / `release --verify` 注入 500 层
  JSON，断言 `rc=64` 且输出含「JSON 嵌套深度超过上限 64」；解析器若被改回递归无上限，
  这条门禁会以 rc=134（SIGABRT）直接失败。
- 不改任何判定/指令语义、不改 `CpuBackend::step`、不改 ABI。
- 边界不变：WP3.7 整体未达成、M3 停在 3/8、AC-11 ⚠️、Unicorn 仍是离线桥、
  零外部 crate 红线不变。

## 后续候选（不在本版）

- `foreign.rs` 的 `parse_foreign_trace` 对每个 CASE 的 `backend` / `case`
  字段做了 `Box::leak`（`&'static str` 的既有契约）。单个 CLI 进程一次性
  运行无碍（20000 CASE 实测 246 MB 峰值后即退出），但作为库长期调用会
  持续泄漏——列入「候选」，若未来改 `BackendTrace` 为 `String` 需同步
  改 `compare_traces` 的引用签名，改动面较大，本版不做。
