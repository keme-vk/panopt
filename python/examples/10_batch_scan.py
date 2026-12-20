"""示例 10：批量扫描合成样本集，聚合判定分布。"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import panopt

root = Path(__file__).resolve().parents[2] / "samples"
engine = panopt.Engine()
dist = {}
for f in sorted(root.glob("*")):
    if not f.is_file():
        continue
    try:
        r = engine.scan(str(f), panopt.Budget.quick())
        dist[r.verdict.label.value] = dist.get(r.verdict.label.value, 0) + 1
    except panopt.ScanError:
        dist["error"] = dist.get("error", 0) + 1
print("判定分布:", dist)
assert sum(dist.values()) > 0
