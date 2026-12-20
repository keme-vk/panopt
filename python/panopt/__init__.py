"""PANOPT / 百眼 — 终端恶意代码研究的 Python 研究层（纯标准库，零 pip 依赖）。

    import panopt
    engine = panopt.Engine()
    report = engine.scan("sample.exe", budget=panopt.Budget.research_default())
    for ev in report.evidence:
        print(ev.seq, ev.api, ev.detail)

设计原则见 docs/adr/0007-python-research-layer.md：
- 核心是 Rust，这里是薄研究层；快路径走 ctypes C ABI，全字段走 CLI JSON。
- 判定红线沿用 Rust：模拟事件一律 attempted，能力 ≠ 恶意，预算耗尽不报 clean。
- 未实现的执行时注入（spoof）显式拒绝，绝不伪造效果。
"""

from .backend import (
    ABI_VERSION,
    ERR_LEN,
    ERR_NULL,
    BackendUnavailable,
    CliBackend,
    FfiBackend,
    PanoptResult,
    ScanError,
    find_library,
)
from .engine import Engine, UnsupportedFeature
from .models import Budget, Evidence, Label, Report, Verdict

__version__ = "0.9.0"

__all__ = [
    "Engine",
    "UnsupportedFeature",
    "Budget",
    "Evidence",
    "Verdict",
    "Report",
    "Label",
    "FfiBackend",
    "CliBackend",
    "PanoptResult",
    "BackendUnavailable",
    "ScanError",
    "find_library",
    "ABI_VERSION",
    "ERR_NULL",
    "ERR_LEN",
    "__version__",
]
