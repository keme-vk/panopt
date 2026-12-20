"""示例 8：hooks 轨迹后处理观察回调（只读，不改执行）。"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import panopt

s = Path(__file__).resolve().parents[2] / "samples" / "injection_windows.exe"
seen = []
def on_evidence(ev: panopt.Evidence):
    seen.append(ev.api)

r = panopt.Engine().emulate(
    str(s),
    hooks={"process_injection_chain": on_evidence},
    budget=panopt.Budget.quick(),
)
print("hook 观察到", len(seen), "条；报告仍是", r.verdict.label.value)
