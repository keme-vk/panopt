# ADR 0020 · PE 导出入口点真实 RVA 与「只跑 DllMain 漏报」门禁

- **状态**：已采纳（0.22.0 / WP3.5）
- **相关**：[ADR 0001 契约冻结](./0001-contracts.md)、[ADR 0012 CPU 后端差分](./0012-cpu-backend-differential.md)

## 背景

WP3.5 的验收标准里有一条「**只跑 DllMain 漏报**用例被捕获」。0.21.0 及之前这条
从未被真正验证过，原因是加载器有一个假地址缺陷：

- `parse_pe_exports` 只读 `AddressOfNames` 取**导出名字**，从不读
  `AddressOfFunctions`，因此 `Image.exports` 是 `Vec<String>`，**没有地址**；
- `loader.rs` 于是把每个导出入口点都填成 `ib + img.entry_rva`；
- 后果：一个有 N 个导出的 PE 会「跑 N+1 个入口点」，其中 N 次**重复跑主入口**，
  `entrypoints_run` 计数虚高，而**导出函数里的逻辑零覆盖**。

现有测试 `entrypoint_enumeration_includes_tls_and_exports` 只断言
`!is_empty()` 与「至少主入口」，所以这个洞一直没被门禁抓到 —— 断言看起来存在，
实际证明不了任何东西。

## 决策

### 1. 导出项带真实 RVA

`Image.exports` 由 `Vec<String>` 改为 `Vec<Export { name, rva }>`。
解析按 PE 规范做 name → ordinal → function RVA 映射：

| 偏移 | 字段 |
|---|---|
| `+20` | NumberOfFunctions |
| `+24` | NumberOfNames |
| `+28` | AddressOfFunctions |
| `+32` | AddressOfNames |
| `+36` | AddressOfNameOrdinals |

### 2. 三条诚实规则（不许编造地址）

- `ordinal >= NumberOfFunctions` 视为损坏 → 丢弃并记 note；
- `rva == 0` 是**转发器或空槽** → **不作为入口点执行**（执行 0 地址等于编造行为），
  保留名字并记 note；
- `rva >= SizeOfImage` 视为越界 → 丢弃并记 note。

被丢弃的导出**必须**体现在 `notes` 里，不静默消失。

### 3. 负样本与反证

新增 `fixtures::build_export_hidden_pe()`：主入口只有一个 `hlt`（零事件），
进程注入链藏在导出函数 `RunPayload` 里。它**刻意不进 `fixtures::all()`** ——
12 条 golden 基线保持零变动（既有样本都不带导出表），负样本由
`tests/entrypoints.rs` 单独驱动。

三条断言让修复可证伪：

1. 导出入口点地址 = 真实 RVA，且 **≠ 主入口地址**；
2. 全入口点遍历**必须**捕获导出里的注入链（`Malicious` + `process_injection_chain` 证据）；
3. `entrypoint_limit = 1`（只跑主入口）时进程事件数**必须为 0** ——
   证明样本确实把行为藏在导出里，这条反证不会恒真。

## 实测验证（缺陷可被抓住）

把 `loader.rs` 的 `ib.saturating_add(ex.rva)` 回退成 `ib.saturating_add(img.entry_rva)`
后重新运行：

```text
export_entrypoint_gets_its_own_real_rva_not_the_main_entry ... FAILED
  assertion `left != right` failed: 导出入口点仍指向主入口
  left: 5368713216   right: 5368713216

behaviour_hidden_in_export_is_caught_by_full_entrypoint_walk ... FAILED
  断言 `left == right` failed: 导出函数里的注入链必须被捕获，实际 Clean（证据 []）
```

第二条是决定性的：**缺陷存在时该样本判定为 `Clean` 且证据为空** —— 真实漏报。
修复后同一脚本判定 `Malicious`、3 条 `process_injection_chain` 证据、10 步审计链。

## 影响

- **golden 零漂移**：摘要仍为 `0x4edaaa145dc55759`，12 条样本无导出表。
- **测试 337 → 345**：loader 单测 +3、集成 +5。
- **C ABI 不变**：`panopt_version() == 0x000100`，`PanoptResult` / 事件 schema 布局零变化。
- **WP3.5 仍非整体达成**：本 ADR 只关掉「导出入口点假地址」这一条；TLS 回调地址
  归一化、DLL 导出遍历的完整语义（转发器链、序号导出）仍是后续项。

## 边界

- 导出入口点仍受 `entrypoint_limit`（默认 4）约束，是**有界遍历**而非全量；
  超限部分不执行且不谎称覆盖。
- 转发器（`rva == 0`）不追到目标 DLL —— 本工具不加载真实 DLL。
- 本 ADR **不改变** AC-11 ⚠️、M3 未达成的结论；真实样本集、真 CPU 后端、
  真 cargo-fuzz、PyO3 仍按原样阻塞。
