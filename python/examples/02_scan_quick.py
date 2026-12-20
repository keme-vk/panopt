"""示例 2：quick 预算快扫。"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import panopt

s = Path(__file__).resolve().parents[2] / "samples" / "injection_windows.exe"
r = panopt.Engine().scan(str(s), panopt.Budget.quick())
print("label =", r.verdict.label.value)
print("confidence =", r.verdict.confidence, "score =", r.verdict.score)
print("stop_reason =", r.stop_reason)
