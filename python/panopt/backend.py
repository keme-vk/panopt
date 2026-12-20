"""PANOPT 双后端：ctypes C ABI（快路径）+ CLI JSON（全字段路径）。

诚实边界（0.9.0 / ADR 0007）：
- C ABI `panopt_scan` 只回 7 个字段且**硬编码 Budget::quick()**，
  没有证据链明细，也没有 budget 开关。因此 ffi 后端**不能**兑现
  `report.evidence` 与 `budget=research`；它只用于快速阈值判断。
- 需要完整报告（evidence / attack / mbc / budget）时走 CLI 后端，
  消费 `panopt scan --budget ...` 的 JSON（含 0.9.0 新增的 evidence 数组）。
- 库/CLI 发现失败时抛 `BackendUnavailable`，绝不静默降级成"clean"。

零第三方依赖：只用 ctypes / subprocess / json / pathlib / os。
"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import List, Optional

from .models import Budget, Report

ERR_NULL = -1
ERR_LEN = -2
ABI_VERSION = 0x00_01_00

# 与 panopt_sdk::capi::PanoptResult 的 #[repr(C)] 布局逐字段对应。
# Rust 侧单测断言 size_of==?/align_of==4；这里在模块加载时用 ctypes 校验。
class PanoptResult(ctypes.Structure):
    _fields_ = [
        ("label", ctypes.c_int32),       # 0 clean / 1 suspicious / 2 malicious / 3 incomplete
        ("confidence", ctypes.c_uint8),
        ("score", ctypes.c_uint16),
        ("evidence_count", ctypes.c_uint32),
        ("api_coverage", ctypes.c_uint8),
        ("emulated", ctypes.c_uint8),
        ("reserved", ctypes.c_uint8),
    ]


class BackendUnavailable(RuntimeError):
    """后端不可用（找不到 .so / CLI，或调用失败）。"""


class ScanError(RuntimeError):
    """后端返回错误码或非法输出。"""


def _candidate_lib_paths(explicit: Optional[str] = None) -> List[Path]:
    cands: List[Path] = []
    if explicit:
        cands.append(Path(explicit))
    env = os.environ.get("PANOPT_LIB")
    if env:
        cands.append(Path(env))
    here = Path(__file__).resolve().parent
    # 包内捆绑目录 → 工程 target/release → 工程 target/debug
    cands += [
        here / "lib" / "libpanopt_capi.so",
        here.parent.parent / "target" / "release" / "libpanopt_capi.so",
        here.parent.parent / "target" / "debug" / "libpanopt_capi.so",
        here.parent.parent / "target" / "release" / "libpanopt_capi.dylib",
    ]
    seen: set[str] = set()
    out: List[Path] = []
    for p in cands:
        key = str(p)
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def find_library(explicit: Optional[str] = None) -> Path:
    for p in _candidate_lib_paths(explicit):
        if p.is_file():
            return p
    raise BackendUnavailable(
        "找不到 libpanopt_capi.so；请设置 PANOPT_LIB 或先 "
        "`cargo build -p panopt-capi --release`"
    )


class FfiBackend:
    """ctypes 快路径：只做阈值扫描，不提供证据链与 budget 控制。"""

    name = "ffi"

    def __init__(self, lib_path: Optional[str] = None):
        self.path = find_library(lib_path)
        self._lib = ctypes.CDLL(str(self.path))
        self._lib.panopt_version.restype = ctypes.c_uint32
        self._lib.panopt_scan.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.POINTER(PanoptResult),
        ]
        self._lib.panopt_scan.restype = ctypes.c_int32
        # 布局自检：align 必须与 Rust 侧一致，否则字段会错位（比 0.6.0 的 BPF
        # 控制流错误更隐蔽——这里会静默读出错误置信度）。
        if ctypes.alignment(PanoptResult) != 4:
            raise BackendUnavailable(
                "PanoptResult 对齐不是 4，ABI 布局与 Rust 不一致"
            )
        if ctypes.sizeof(PanoptResult) < 16:
            raise BackendUnavailable(
                f"PanoptResult 尺寸异常：{ctypes.sizeof(PanoptResult)}"
            )

    def version(self) -> int:
        return int(self._lib.panopt_version())

    def scan_thresholds(self, data: bytes) -> PanoptResult:
        if not data:
            raise ScanError("空输入：C ABI 视 len=0 为非法（ERR_LEN）")
        out = PanoptResult()
        buf = ctypes.create_string_buffer(data, len(data))
        rc = self._lib.panopt_scan(buf, len(data), ctypes.byref(out))
        if rc != 0:
            raise ScanError(f"panopt_scan 返回错误码 {rc}")
        return out


class CliBackend:
    """CLI 全字段路径：拿完整 JSON 报告，支持 budget 与 evidence 明细。"""

    name = "cli"

    def __init__(self, bin_path: Optional[str] = None):
        found = bin_path or os.environ.get("PANOPT_BIN") or shutil.which("panopt")
        if not found:
            # 常见本地路径兜底
            here = Path(__file__).resolve().parent
            for rel in ("../../target/release/panopt", "../../target/debug/panopt"):
                p = (here / rel).resolve()
                if p.is_file():
                    found = str(p)
                    break
        if not found or not Path(found).is_file():
            raise BackendUnavailable(
                "找不到 panopt CLI；请设置 PANOPT_BIN、放入 PATH，或先 "
                "`cargo build --release`"
            )
        self.bin = str(found)

    def _run(self, args: List[str], accept: set[int]) -> str:
        proc = subprocess.run(
            [self.bin, *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if proc.returncode not in accept:
            raise ScanError(
                f"panopt {args[0] if args else ''} 退出码 {proc.returncode}: "
                f"{proc.stderr.strip()}"
            )
        return proc.stdout.strip()

    def version(self) -> str:
        return self._run(["version"], {0})

    def scan(self, path: str, budget: Budget) -> Report:
        # scan 退出码 0/1/2/3 都是合法判定，只有 64 是错误。
        text = self._run(
            ["scan", path, "--budget", budget.as_cli()], {0, 1, 2, 3}
        )
        return Report.from_json(text)

    def trace(self, path: str, fmt: str = "cape", budget: Optional[Budget] = None) -> str:
        b = budget or Budget.research_default()
        args = ["trace", path, "--budget", b.as_cli(), "--format", fmt]
        return self._run(args, {0})
