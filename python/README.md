# PANOPT Python 研究层（0.9.0 / WP2.5）

`panopt` Python 包是 Rust 核心之上的**薄研究层**，纯标准库、**零 pip 依赖**。
设计决策见 [`../docs/adr/0007-python-research-layer.md`](../docs/adr/0007-python-research-layer.md)。

## 快速开始

```bash
# 1) 构建两个后端产物
cd panopt-sdk
cargo build --release -p panopt-sdk --bin panopt
cargo build --release -p panopt-capi

# 2) 直接跑（示例自带 sys.path bootstrap；pip 安装后可直接 import panopt）
cd python
python3 -m unittest discover -s tests -v     # 19 条契约镜像测试
for f in examples/*.py; do python3 "$f"; done  # 10 个可运行示例
```

环境变量（不设也能自动发现本地 `target/` 产物）：

| 变量 | 用途 |
|---|---|
| `PANOPT_BIN` | `panopt` CLI 可执行文件路径（全字段后端） |
| `PANOPT_LIB` | `libpanopt_capi.so` 路径（ctypes 快路径） |

## 双后端与诚实边界

| 后端 | 入口 | 能力 | 边界 |
|---|---|---|---|
| CLI（默认） | `Engine()` | 完整报告、`budget=quick/research`、`evidence` 明细、`trace` | 需 CLI 可执行文件 |
| ffi（快路径） | `Engine(backend="ffi")` | C ABI 阈值扫描、版本/ABI 查询 | **无 evidence**，硬编码 quick 预算 |

冻结接口参数如何落地：

| 参数 | 行为 | 红线 |
|---|---|---|
| `budget=research/quick` | 映射 CLI 两档；自定义 `Budget` 抛 `ValueError` | 不伪装成 quick |
| `hooks={name: fn}` | 轨迹**后处理只读回调**，对已生成 evidence 按名调用 | 不改轨迹/分数/标签，不制造 observed 事件 |
| `spoof={...}` | 抛 `UnsupportedFeature` | 绝不伪造环境欺骗 |
| `rules="dir/"` | 接受并告警 | 不假装加载外部规则 |

判定红线沿用 Rust：模拟事件一律 `attempted`；能力 ≠ 恶意；预算耗尽/未进入模拟不报 clean。

## 契约镜像

- `Budget` 数值与 `panopt_core::budget::Budget` 常量一致，测试逐字段校验。
- `Report.from_json()` 消费 `Report::to_json()`（含 0.9.0 新增的 `evidence` 数组）。
- `evidence_count != len(evidence)` 时 fail-closed 到 `incomplete`。
- `PanoptResult` ctypes 布局与 Rust `#[repr(C)]` 对齐（`alignment == 4`）自检。
