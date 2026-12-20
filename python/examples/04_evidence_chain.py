"""示例 4：遍历证据链（冻结接口最常用形态）。"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import panopt

s = Path(__file__).resolve().parents[2] / "samples" / "injection_windows.exe"
r = panopt.Engine().scan(str(s), panopt.Budget.quick())
for ev in r.verdict.evidence:  # type: panopt.Evidence
    print(ev.seq, ev.api, ev.detail)
