"""示例 5：自定义 Budget 被明确拒绝，不伪装成 quick。"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import panopt

try:
    panopt.Budget(fuel=123, wall_ms=1, mem_bytes=1).as_cli()
except ValueError as e:
    print("已拒绝:", e)
else:
    raise SystemExit("自定义预算不应被静默接受")
