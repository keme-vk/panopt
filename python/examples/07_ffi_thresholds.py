"""示例 7：C ABI 快路径阈值扫描（无证据链、硬编码 quick）。"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import panopt

s = Path(__file__).resolve().parents[2] / "samples" / "injection_windows.exe"
r = panopt.Engine(backend="ffi").scan_thresholds(s.read_bytes())
print(r)
assert r["evidence"] == []  # ABI 不提供，不是遗漏
