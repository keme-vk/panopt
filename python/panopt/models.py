"""Rust 侧公开契约的 Python 镜像（0.9.0 / WP2.5）。

原则：字段与 `panopt-core` / `panopt-sdk` 一一对应，不发明新语义。
- `Budget` 数值来自 `panopt_core::budget::Budget`，必须逐字节镜像。
- `Report.from_json()` 消费 `panopt_sdk::report::Report::to_json()`，
  包括 0.9.0 新增的 `evidence` 明细数组。
- 判定红线沿用 Rust：分数只是排序索引；预算耗尽 / 未进入模拟不得报 clean。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class Label(str, Enum):
    """对应 `panopt_core::verdict::Label`。str 混入便于打印与 JSON 序列化。"""

    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    INCOMPLETE = "incomplete"

    @classmethod
    def from_str(cls, s: str) -> "Label":
        try:
            return cls(s)
        except ValueError:
            # 未知标签一律 fail-closed 到 incomplete，绝不静默当 clean。
            return cls.INCOMPLETE


@dataclass(frozen=True)
class Budget:
    """对应 `panopt_core::budget::Budget`。`wall_ms` 是虚拟毫秒，不消耗真实等待。"""

    fuel: int
    wall_ms: int
    mem_bytes: int

    @staticmethod
    def research_default() -> "Budget":
        # 数值必须与 panopt_core::budget::Budget::research_default() 一致。
        return Budget(fuel=100_000_000, wall_ms=5_000, mem_bytes=512 * 1024 * 1024)

    @staticmethod
    def quick() -> "Budget":
        # 数值必须与 panopt_core::budget::Budget::quick() 一致。
        return Budget(fuel=2_000_000, wall_ms=200, mem_bytes=64 * 1024 * 1024)

    def as_cli(self) -> str:
        """映射到 CLI 的 --budget 取值。CLI 只支持 quick / research 两档。"""
        if self == Budget.quick():
            return "quick"
        if self == Budget.research_default():
            return "research"
        # 自定义预算在 CLI 无对应档位；诚实上报，不伪装成 quick。
        raise ValueError(
            "自定义 Budget 无 CLI 对应档位；请使用 Budget.quick() / "
            "Budget.research_default()（CLI 仅暴露两档）"
        )


@dataclass(frozen=True)
class Evidence:
    """对应 `panopt_core::verdict::Evidence`。"""

    seq: int
    api: str
    detail: str

    @staticmethod
    def from_json(obj: Dict[str, Any]) -> "Evidence":
        return Evidence(
            seq=int(obj.get("seq", 0)),
            api=str(obj.get("api", "")),
            detail=str(obj.get("detail", "")),
        )


@dataclass(frozen=True)
class Verdict:
    """对应 `panopt_core::verdict::Verdict`。分数只是排序索引，不是结论。"""

    label: Label
    confidence: int
    score: int
    attack: List[str] = field(default_factory=list)
    mbc: List[str] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)
    ioc: List[str] = field(default_factory=list)
    api_coverage: int = 0
    incomplete_reason: Optional[str] = None

    @property
    def evidence_count(self) -> int:
        return len(self.evidence)


@dataclass(frozen=True)
class Report:
    """对应 `panopt_sdk::report::Report` 的 JSON 视图。"""

    verdict: Verdict
    file_kind: str = ""
    emulated: bool = False
    event_count: int = 0
    fuel_used: int = 0
    virtual_ms: int = 0
    complete: bool = False
    stop_reason: str = ""
    dumps: int = 0
    instructions: int = 0
    notes: List[str] = field(default_factory=list)

    @staticmethod
    def from_json(text: str) -> "Report":
        """解析 `Report::to_json()`。缺字段按 fail-closed 默认值处理。"""
        obj = json.loads(text)
        label = Label.from_str(str(obj.get("label", "incomplete")))
        evidence = [Evidence.from_json(e) for e in obj.get("evidence", [])]
        # 一致性校验：evidence_count 必须与明细条数吻合，否则视为不可信轨迹。
        declared = int(obj.get("evidence_count", len(evidence)))
        if declared != len(evidence):
            label = Label.INCOMPLETE
        incomplete_reason = obj.get("incomplete_reason")
        verdict = Verdict(
            label=label,
            confidence=int(obj.get("confidence", 0)),
            score=int(obj.get("score", 0)),
            attack=[str(x) for x in obj.get("attack", [])],
            mbc=[str(x) for x in obj.get("mbc", [])],
            evidence=evidence,
            api_coverage=int(obj.get("api_coverage", 0)),
            incomplete_reason=(
                str(incomplete_reason) if incomplete_reason is not None else None
            ),
        )
        return Report(
            verdict=verdict,
            emulated=bool(obj.get("emulated", False)),
            event_count=int(obj.get("event_count", 0)),
            fuel_used=int(obj.get("fuel_used", 0)),
            virtual_ms=int(obj.get("virtual_ms", 0)),
            complete=bool(obj.get("complete", False)),
            stop_reason=str(obj.get("stop_reason", "")),
            dumps=int(obj.get("dumps", 0)),
            instructions=int(obj.get("instructions", 0)),
            notes=[str(x) for x in obj.get("notes", [])],
        )
