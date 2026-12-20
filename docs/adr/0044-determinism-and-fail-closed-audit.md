# ADR 0044：确定性、失败路径与 fuel 记账审计（0.45.0）

- 状态：Accepted
- 日期：2026-12-18
- 版本：0.45.0
- 相关：ADR 0039（常驻后端可行性）、ADR 0043（SSE2 清表）、AC-53、长期计划 §13.40

## 背景

0.44.0 完成 SSE2 整数表清表后，覆盖度已可观，但「可信度」缺三块书面结论：
确定性（HashMap 迭代顺序会不会进输出）、失败路径（Fault 是否都能触发且分类正确）、
fuel 记账（SSE 是否漏扣）。本版**不开新指令**，把三条隐忧逐条查清并落表。

## (a) 确定性审计 —— 9 处 HashMap/HashSet

| # | 位置 | 用途 | 是否进入可观测输出 | 结论 |
|---|---|---|---|---|
| 1 | `panopt-analysis/src/lib.rs:558,564` | `score::score` 的 `per_objective` 局部累加器 | 否：只 `entry().or_insert()` 累加，**从不迭代**；输出是 Vec（attack/mbc 有序 push）+ 标量 score | ✅ 安全 |
| 2 | `panopt-analysis/src/lib.rs:613,644-645` | `behavior::attck_navigator_layer` 返回 `HashMap<&str,usize>` | 否：全仓唯一调用点是单测（`lib.rs:961`），不进 JSON/报告 | ✅ 安全 |
| 3 | `panopt-sdk/src/lib.rs:157` | `use std::collections::HashMap` | 导入语句本身 | ✅ 无风险 |
| 4 | `panopt-sdk/src/lib.rs:329,343,359` | `Engine.cache: Mutex<HashMap<u64,Verdict>>` | 否：只 `get`/`insert`，从不迭代；命中只影响 `cached` 标记（缓存语义，非随机顺序） | ✅ 安全 |
| 5 | `panopt-sdk/src/lib.rs` 其它 | 同上 cache 的 `.len()` | 仅 `cache_len()` 返回值 | ✅ 安全 |

`scan_batch` 用 `handles.into_iter().map(join).collect()` 按输入顺序收集，输出顺序确定。
**已有回归断言**：`audit::a1_from_scan_is_deterministic_and_self_consistent`、
`lib::real_emulation_is_deterministic`（同输入两次 `to_json()` 逐字节相等）、
`corpus::c2_generate_is_deterministic_for_same_seed` 等 9 处双跑断言常绿。
**结论：零缺陷，无需改 BTreeMap。**

## (b) 失败路径审计 —— 142 处 `Exec::Fault`（计划写 126 已过时）

抽样覆盖五类 Fault，重点验证「未实现 ≠ 非法」分类：

| 类别 | 触发方式 | 测试触发 | 是否进 `unsupported_opcodes` | 结论 |
|---|---|---|---|---|
| 未实现单字节 opcode | `0xD4`(AAM) | `unsupported_opcodes_reports_only_what_was_actually_hit` | ✅ 进（记录 `0xd4`） | 正确 |
| 未实现双字节 opcode | `0F 0C` | `two_byte_unsupported_opcode_uses_0f00_encoding` | ✅ 进（记录 `0x0f0c`） | 正确 |
| 显式未定义指令 | `UD2`(`0F 0B`) | 同上 | ❌ 不进（不是「未实现」） | 正确 |
| 截断指令 / 非法 ModRM | 缺 imm、ModRM=非寄存器 | d1–d29 差分 Fault 用例 | ❌ 不进（非法输入≠未实现） | 正确 |
| **MMX 非法形式** | `0F 70`/`C4`/`C5` 无前缀 | **本版新增 `audit_mmx_forms_fault_without_polluting_unsupported_report`** | ❌ 不进（明确排除的非法形式） | 正确，补断言 |

`unsupported_opcodes` 用 `BTreeSet<u16>`（有序），只在主分派 `_ =>` 与 `exec_0f` 的 `_ =>`
两处 insert；所有显式 Fault（截断/MMX/UD2）都不 insert。**审计前缺口**：MMX 形式不进报表
这一区分虽行为正确，却无专门断言守住（未来误改成 insert 不会被抓）——本版补上该负例。
**结论：零缺陷，补 1 条负例断言。**

## (c) fuel 记账核对

| 检查项 | 机制 | 结论 |
|---|---|---|
| SSE 指令扣 fuel | `run()` 每 step 前 `meter.tick(1)`，SSE 与普通指令共用该循环 | ✅ 同样扣 1 |
| 内存操作数额外计费 | `exec_*` 只读/写内存，不调 `tick`；只有 `run()` 扣 | ✅ 不额外计费 |
| REP 逐元素扣减 | `Exec::Repeat` 回到指令起点，下次 step 再 `tick(1)` | ✅ 逐元素扣 |
| 单步不扣路径 | 全仓 `tick` 调用点仅 `run()` 一处 | ✅ 不存在漏扣 |
| fuel 耗尽 fail-closed | `tick` 返回 false → `Step::Fault("budget_exhausted")` | ✅ 不静默放行 |

**本版新增 `audit_every_sse_step_charges_exactly_one_fuel`**：钉死 nop=2 fuel、
SSE 128 位=2 fuel（不多扣）、REP 3 元素≥4 fuel、fuel=1 时 fail-closed。
**结论：零缺陷，补 1 条锚点断言。**

## 决策与后果

- 三项审计**均未发现真缺陷**，如实写「零缺陷」，不虚构 REG-012；新增 2 条锚点测试
  把两处「行为正确但无断言」的边界钉死（opcode_coverage 96→**98**，全量 549→**551**）。
- 无 golden 改动、无 case 改动、无版本行为变更；本版价值是**把口头结论变成可复核的表 + 断言**。
- 边界不变：WP3.7 整体未达成、M3 停 3/8、AC-11 ⚠️、Unicorn 仍是离线桥、零外部 crate 红线不变。

## 附注（2026-12-18 全量复核）

0.46.0 收口后重跑 `cargo llvm-cov --workspace --all-targets --summary-only`：
全工作区 **90.97% 区域 / 92.52% 函数 / 90.85% 行**（`panopt-core` 100% 行）。
0.41.0 记录的「90.87% 区域 / 90.77% 行」为历史数字，已由 0.46.0 实测替换。

## 附注（2026-12-19 / 0.47.0 复核）

0.47.0（REG-012 修复 + 2 条深度上限锚点）后重跑覆盖率：
全工作区 **91.04% 区域 / 92.56% 函数 / 90.91% 行**（TOTAL 29931 行 / 1653 函数 / 17509 区域）。
较 0.46.0 微升（区域 +0.07 / 行 +0.06），来自新增的 `enter()` 深度检查与两条锚点测试。
M3 门槛 ⑤（覆盖率 ≥80%、`panopt-core` ≥90%）继续保持达成。
