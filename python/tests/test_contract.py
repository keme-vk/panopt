"""Python 研究层契约镜像测试（0.9.0 / WP2.5）。

镜像 Rust 侧的冻结契约与诚实边界；纯 unittest，零第三方依赖。
运行：cd python && python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import ctypes
import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import panopt
from panopt import (
    ABI_VERSION,
    ERR_LEN,
    ERR_NULL,
    BackendUnavailable,
    Budget,
    CliBackend,
    Engine,
    Evidence,
    FfiBackend,
    Label,
    PanoptResult,
    Report,
    UnsupportedFeature,
    find_library,
)

ROOT = Path(__file__).resolve().parent.parent.parent  # panopt-sdk/
SAMPLE_INJECT = ROOT / "samples" / "injection_windows.exe"
SAMPLE_CLEAN = ROOT / "samples" / "clean_windows.exe"
SAMPLE_UNKNOWN = ROOT / "samples" / "unknown.bin"


class BudgetMirrorTests(unittest.TestCase):
    def test_budget_values_match_rust_constants(self):
        q = Budget.quick()
        self.assertEqual((q.fuel, q.wall_ms, q.mem_bytes), (2_000_000, 200, 64 * 1024 * 1024))
        r = Budget.research_default()
        self.assertEqual(
            (r.fuel, r.wall_ms, r.mem_bytes), (100_000_000, 5_000, 512 * 1024 * 1024)
        )

    def test_custom_budget_is_rejected_not_faked_as_quick(self):
        custom = Budget(fuel=123, wall_ms=1, mem_bytes=1)
        with self.assertRaises(ValueError):
            custom.as_cli()

    def test_cli_mapping(self):
        self.assertEqual(Budget.quick().as_cli(), "quick")
        self.assertEqual(Budget.research_default().as_cli(), "research")


class ModelTests(unittest.TestCase):
    def test_unknown_label_fails_closed_to_incomplete(self):
        self.assertEqual(Label.from_str("clean"), Label.CLEAN)
        self.assertEqual(Label.from_str("??? whatever"), Label.INCOMPLETE)

    def test_evidence_from_json(self):
        e = Evidence.from_json({"seq": 7, "api": "VirtualAllocEx", "detail": " RWX"})
        self.assertEqual((e.seq, e.api, e.detail), (7, "VirtualAllocEx", " RWX"))

    def test_report_evidence_count_mismatch_is_incomplete(self):
        # 声明 2 条但明细 1 条：不可信 → fail-closed 到 incomplete。
        text = json.dumps(
            {
                "label": "malicious",
                "confidence": 99,
                "score": 900,
                "evidence_count": 2,
                "evidence": [{"seq": 0, "api": "A", "detail": "d"}],
            }
        )
        r = Report.from_json(text)
        self.assertEqual(r.verdict.label, Label.INCOMPLETE)

    def test_report_evidence_detail_parsed(self):
        text = json.dumps(
            {
                "label": "suspicious",
                "confidence": 70,
                "score": 40,
                "evidence_count": 1,
                "evidence": [{"seq": 3, "api": "rule_x", "detail": "chain"}],
                "attack": ["T1055"],
                "mbc": ["F0012"],
            }
        )
        r = Report.from_json(text)
        self.assertEqual(r.verdict.evidence_count, 1)
        self.assertEqual(r.verdict.evidence[0].api, "rule_x")
        self.assertEqual(r.verdict.attack, ["T1055"])
        self.assertEqual(r.verdict.mbc, ["F0012"])

    def test_report_missing_evidence_defaults_empty(self):
        # 旧版 JSON 没有 evidence 字段：按空处理，不改变 count 一致性。
        r = Report.from_json('{"label":"clean","confidence":100,"score":0,"evidence_count":0}')
        self.assertEqual(r.verdict.label, Label.CLEAN)
        self.assertEqual(r.verdict.evidence, [])
        self.assertEqual(r.verdict.evidence_count, 0)


class FfiBackendTests(unittest.TestCase):
    def setUp(self):
        try:
            self.ffi = FfiBackend()
        except BackendUnavailable as e:
            self.skipTest(str(e))

    def test_abi_version(self):
        self.assertEqual(self.ffi.version(), ABI_VERSION)
        self.assertEqual(self.ffi.version(), 0x00_01_00)

    def test_result_layout(self):
        self.assertEqual(ctypes.alignment(PanoptResult), 4)
        self.assertGreaterEqual(ctypes.sizeof(PanoptResult), 16)

    def test_null_and_empty_input_errors(self):
        with self.assertRaises(panopt.ScanError):
            self.ffi.scan_thresholds(b"")
        # 直接 ctypes 调空指针 → ERR_NULL（门面层已拦截，这里验证 C 契约本身）
        lib = self.ffi._lib
        out = PanoptResult()
        rc = lib.panopt_scan(None, 4, ctypes.byref(out))
        self.assertEqual(rc, ERR_NULL)
        rc = lib.panopt_scan(ctypes.c_char_p(b"MZ"), 0, ctypes.byref(out))
        self.assertEqual(rc, ERR_LEN)

    def test_thresholds_have_no_evidence_and_fixed_budget(self):
        data = SAMPLE_INJECT.read_bytes()
        r = Engine(backend="ffi").scan_thresholds(data)
        self.assertIn(r["label"], (0, 1, 2, 3))
        self.assertEqual(r["evidence"], [])
        self.assertIn("quick", r["budget"])


class CliBackendTests(unittest.TestCase):
    def setUp(self):
        try:
            self.cli = CliBackend()
        except BackendUnavailable as e:
            self.skipTest(str(e))
        if not SAMPLE_INJECT.is_file():
            self.skipTest("合成样本未生成")

    def test_scan_returns_full_report_with_evidence(self):
        e = Engine()
        r = e.scan(str(SAMPLE_INJECT), Budget.quick())
        self.assertIsInstance(r, Report)
        self.assertEqual(r.verdict.label, Label.MALICIOUS)
        self.assertGreaterEqual(r.verdict.evidence_count, 1)
        self.assertEqual(len(r.verdict.evidence), r.verdict.evidence_count)
        for ev in r.verdict.evidence:
            self.assertIsInstance(ev, Evidence)
            self.assertTrue(ev.api)

    def test_clean_sample_never_malicious(self):
        r = Engine().scan(str(SAMPLE_CLEAN), Budget.quick())
        self.assertEqual(r.verdict.label, Label.CLEAN)

    def test_hooks_are_readonly_observation(self):
        seen = []
        def hook(ev: Evidence):
            seen.append((ev.seq, ev.api))
            # 尝试篡改证据：dataclass frozen，不应影响报告
            with self.assertRaises(Exception):
                ev.seq = 999
        r = Engine().emulate(str(SAMPLE_INJECT), hooks={"process_injection_chain": hook}, budget=Budget.quick())
        self.assertGreater(len(seen), 0)
        self.assertEqual(r.verdict.label, Label.MALICIOUS)  # 报告未被 hook 改变

    def test_spoof_is_explicitly_unsupported(self):
        with self.assertRaises(UnsupportedFeature):
            Engine().emulate(str(SAMPLE_INJECT), spoof={"time": 0}, budget=Budget.quick())

    def test_trace_exports_cape_json(self):
        text = Engine().trace(str(SAMPLE_INJECT), "cape", Budget.quick())
        obj = json.loads(text)
        self.assertIn("calls", obj)
        self.assertIn("api_coverage", obj)

    def test_evidence_detail_is_real_rust_output(self):
        # 直接验证 CLI JSON 的 evidence 明细字段来自 0.9.0 Rust to_json。
        text = self.cli._run(["scan", str(SAMPLE_INJECT), "--budget", "quick"], {0, 1, 2, 3})
        obj = json.loads(text)
        self.assertIn("evidence", obj)
        self.assertIsInstance(obj["evidence"], list)
        self.assertTrue(all({"seq", "api", "detail"} <= set(e) for e in obj["evidence"]))


class DiscoverTests(unittest.TestCase):
    def test_find_library_env_override(self):
        with mock.patch.dict(os.environ, {"PANOPT_LIB": "/nonexistent/x.so"}):
            cands = panopt.backend._candidate_lib_paths()
            self.assertEqual(str(cands[0]), "/nonexistent/x.so")


if __name__ == "__main__":
    unittest.main()
