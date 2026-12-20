# ADR 0007 · Python 研究层：纯标准库双后端与诚实边界

- **状态**：Accepted（0.9.0 / H2-WP2.5）
- **日期**：2026-11-25
- **决策者**：PANOPT 研发

## 背景

`panopt-plan.md` §3.3 在 P1 就冻结了 Python 研究层接口：

```python
engine = panopt.Engine(rules="rules/")
report = engine.scan("sample.exe", budget=panopt.Budget.research_default())
for ev in report.evidence:
    print(ev.seq, ev.api, ev.detail)
engine.emulate("sample.exe", hooks={"VirtualAlloc": my_hook}, spoof={"time": ...})
```

但九个版本（0.1.0–0.8.0）从未落地，H2/WP2.5 一直挂账。冻结接口里有三处 Rust 侧没有对等能力，若照抄签名会制造「假实现」：

1. `report.evidence` 要逐条 `seq/api/detail`，而 `Report::to_json()` 0.8.0 只输出 `evidence_count`。
2. `budget=research` 要可控预算，而 C ABI `panopt_scan` 硬编码 `Budget::quick()`。
3. `hooks=` / `spoof=` 要执行时环境注入，而 Rust 没有对应的 hook ABI 或环境桩。

## 决策

### 1. 用纯标准库 ctypes + CLI 双后端，不引入 PyO3/maturin

- **快路径（ffi）**：`ctypes.CDLL(libpanopt_capi.so)` 绑定 `panopt_version` / `panopt_scan`，只做阈值判断。
- **全字段路径（cli）**：`subprocess` 调 `panopt scan --budget ...` 消费 JSON。
- **理由**：保住「零外部 crate / 零 pip 依赖」这个核心资产；研究层本就是薄封装，PyO3 会带来编译链、GIL、abi3 与供应链成本，收益不匹配。用户 `pip install` 后 `import panopt` 的体验由纯 Python 包提供，而非扩展模块。

### 2. Rust 侧只追加一个字段：`evidence` 明细

`Report::to_json()` 在末尾追加 `"evidence":[{"seq","api","detail"}]`，既有字段位置不变（符合 §3.4 兼容策略）。C ABI `PanoptResult` 布局零变化，`PANOPT_ABI_VERSION` 仍 `0x000100`（ADR 0001 不受影响）。Python 侧解析时校验 `evidence_count == len(evidence)`，不一致即 fail-closed 到 `incomplete`。

### 3. 诚实边界写进接口行为，不写进注释了事

| 冻结参数 | 落地语义 | 红线 |
|---|---|---|
| `budget=research/quick` | 映射到 CLI 两档；自定义 Budget **抛 `ValueError`** | 不伪装成 quick |
| `hooks={name: fn}` | **轨迹后处理只读回调**：对已生成 evidence 按名调用 | 不改轨迹/分数/标签，不制造 observed 事件 |
| `spoof={...}` | **抛 `UnsupportedFeature`** | 绝不伪造环境欺骗效果 |
| `rules="dir/"` | 接受参数但发出 `warnings.warn`，说明外部规则热加载未实现 | 不假装加载了目录 |
| ffi 后端 `evidence` | 明确返回空数组，并标注 `budget="quick (C ABI 硬编码)"` | 空不是遗漏，是 ABI 不提供 |

## 后果

- 正面：冻结接口首次可用且有测试镜像；10 个示例进 CI；核心仍是 Rust，研究层零编译依赖。
- 代价：ffi 后端拿不到证据链（要证据就走 CLI）；`hooks` 不是执行时注入、`spoof` 不可用——这是诚实代价，不是缺陷隐藏。
- 后续：若将来要做真执行时 hook / 环境欺骗，须在 Rust 侧新增稳定 ABI 并升 `PANOPT_ABI_VERSION` 主版本，另起 ADR。
