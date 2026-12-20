"""示例 6：导出 CAPE JSON 轨迹（可喂 capa -f cape）。"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import json
import panopt

s = Path(__file__).resolve().parents[2] / "samples" / "injection_windows.exe"
text = panopt.Engine().trace(str(s), "cape", panopt.Budget.quick())
obj = json.loads(text)
print("calls =", len(obj["calls"]), "coverage =", obj["api_coverage"])
print("first status =", obj["calls"][0]["status"])  # attempted，非 observed
