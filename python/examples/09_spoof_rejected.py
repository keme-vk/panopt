"""示例 9：spoof 环境欺骗未实现，显式拒绝、绝不伪造。"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import panopt

s = Path(__file__).resolve().parents[2] / "samples" / "injection_windows.exe"
try:
    panopt.Engine().emulate(str(s), spoof={"time": 0}, budget=panopt.Budget.quick())
except panopt.UnsupportedFeature as e:
    print("已拒绝:", e)
else:
    raise SystemExit("spoof 不应被静默接受")
