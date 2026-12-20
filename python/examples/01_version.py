"""示例 1：版本与 ABI 查询。"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import panopt

print("Python 研究层:", panopt.__version__)
print("CLI:", panopt.Engine().version().strip())
print("C ABI:", panopt.Engine(backend="ffi").version())
