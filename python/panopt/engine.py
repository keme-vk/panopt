"""PANOPT Python 研究层门面（冻结接口，0.9.0 / WP2.5）。

冻结契约（panopt-plan.md §3.3）：
    import panopt
    engine = panopt.Engine(rules="rules/")
    report = engine.scan("sample.exe", budget=panopt.Budget.research_default())
    for ev in report.evidence:
        print(ev.seq, ev.api, ev.detail)
    engine.emulate("sample.exe", hooks={"VirtualAlloc": my_hook}, spoof={"time": ...})

诚实边界（ADR 0007）：
- `rules=` 参数：外部规则目录热加载在 Rust 侧尚未实现（规则是内置编译的）。
  这里接受参数但不假装加载；传非空目录会给出显式告警。
- `hooks=`：Rust 没有执行时 hook 注入 ABI。这里把 hook 实现为**轨迹后处理
  观察回调**：对已产生的事件按名字调用，能看到事件但不能改变模拟路径或
  返回值，也不能制造 observed 事件。
- `spoof=`：环境欺骗（时间/注册表/文件系统）在 Rust 侧无对应桩，明确登记
  为不支持并抛 `UnsupportedFeature`，绝不伪造效果。
- 预算：`scan()` 走 CLI 后端，支持 quick / research 两档。自定义 Budget 不
  伪装成 quick，直接拒绝。
"""

from __future__ import annotations

import warnings
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .backend import CliBackend, FfiBackend, ScanError
from .models import Budget, Evidence, Report

Hook = Callable[[Evidence], None]


class UnsupportedFeature(RuntimeError):
    """请求了 Rust 侧尚无对应能力的特性（如 spoof）。"""


class Engine:
    """研究层主入口。默认 CLI 后端（全字段）；可用 ffi 后端做快速阈值判断。"""

    def __init__(
        self,
        rules: Optional[str] = None,
        *,
        backend: str = "cli",
        cli_bin: Optional[str] = None,
        lib_path: Optional[str] = None,
    ):
        self.rules_dir = rules
        if rules:
            # 外部规则目录尚未实现；不静默忽略，给出可观测告警。
            p = Path(rules)
            if p.exists():
                warnings.warn(
                    f"rules={rules!r} 已记录，但外部规则热加载尚未实现；"
                    "当前使用 Rust 内置规则。",
                    stacklevel=2,
                )
        self._backend_kind = backend
        if backend == "cli":
            self._cli = CliBackend(cli_bin)
            self._ffi: Optional[FfiBackend] = None
        elif backend == "ffi":
            self._ffi = FfiBackend(lib_path)
            self._cli = None
        else:
            raise ValueError("backend 只支持 'cli' | 'ffi'")

    def scan(self, path: str, budget: Optional[Budget] = None) -> Report:
        """扫描文件，返回完整报告（含 evidence 明细）。"""
        b = budget or Budget.research_default()
        if self._backend_kind == "ffi":
            raise UnsupportedFeature(
                "ffi 后端只提供阈值快扫（scan_thresholds），不返回证据链；"
                "完整 report 请用 backend='cli'"
            )
        return self._cli.scan(str(path), b)

    def scan_thresholds(self, data: bytes) -> Dict[str, Any]:
        """C ABI 快扫：只回阈值字段，明确不含 evidence。硬编码 quick 预算。"""
        if self._backend_kind != "ffi":
            raise UnsupportedFeature("scan_thresholds 需要 backend='ffi'")
        r = self._ffi.scan_thresholds(data)
        return {
            "label": int(r.label),  # 0/1/2/3 对应 clean/suspicious/malicious/incomplete
            "confidence": int(r.confidence),
            "score": int(r.score),
            "evidence_count": int(r.evidence_count),
            "api_coverage": int(r.api_coverage),
            "emulated": bool(r.emulated),
            "budget": "quick (C ABI 硬编码)",
            "evidence": [],  # 明确为空：不是遗漏，是 ABI 不提供
        }

    def emulate(
        self,
        path: str,
        *,
        hooks: Optional[Dict[str, Hook]] = None,
        spoof: Optional[Dict[str, Any]] = None,
        budget: Optional[Budget] = None,
    ) -> Report:
        """生成轨迹并对事件做后处理观察回调。

        hooks 的键是 API/调用名，值是 `fn(ev: Evidence) -> None`。回调**只读**：
        它只拿到已生成的证据条目，看不到执行细节，也不能改变轨迹、分数或标签。
        spoof 一旦非空即抛 UnsupportedFeature（Rust 无对应桩）。
        """
        if spoof:
            raise UnsupportedFeature(
                f"spoof={sorted(spoof)} 环境欺骗尚未实现；Rust 侧无对应 ABI 桩，"
                "不伪造效果。"
            )
        b = budget or Budget.research_default()
        report = self.scan(path, b)
        if hooks:
            for ev in report.verdict.evidence:
                cb = hooks.get(ev.api)
                if cb is not None:
                    cb(ev)
        return report

    def trace(self, path: str, fmt: str = "cape", budget: Optional[Budget] = None) -> str:
        """导出 CAPE JSON / JSONL 轨迹（可喂给 capa -f cape）。"""
        if self._backend_kind != "cli":
            raise UnsupportedFeature("trace 需要 backend='cli'")
        return self._cli.trace(str(path), fmt, budget or Budget.research_default())

    def version(self) -> str:
        if self._backend_kind == "cli":
            return self._cli.version()
        return f"C ABI {self._ffi.version():#08x}"
