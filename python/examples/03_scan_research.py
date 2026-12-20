"""示例 3：research 预算完整扫描，含 ATT&CK / MBC 映射。"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import panopt

s = Path(__file__).resolve().parents[2] / "samples" / "injection_windows.exe"
r = panopt.Engine().scan(str(s), panopt.Budget.research_default())
print("label =", r.verdict.label.value)
print("attack =", r.verdict.attack)
print("mbc =", r.verdict.mbc)
print("api_coverage =", r.verdict.api_coverage)
