"""
Hook 检测器单元测试
"""
import sys
import json
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))

from detection.hook_detector import HookDetector, HOOK_API_SIGNATURES, SUSPICIOUS_FILE_PATTERNS


class TestHookDetector(unittest.TestCase):

    def setUp(self):
        self.detector = HookDetector()

    def test_init_state(self):
        self.assertEqual(self.detector.findings, [])
        self.assertEqual(self.detector.risk_indicators, [])
        self.assertIsNone(self.detector.scan_time)

    def test_scan_all_sets_scan_time(self):
        self.detector.scan_all()
        self.assertIsNotNone(self.detector.scan_time)

    def test_scan_all_returns_report(self):
        report = self.detector.scan_all()
        self.assertIn("total_findings", report)
        self.assertIn("risk_level", report)
        self.assertIn("risk_score", report)
        self.assertIn("findings", report)
        self.assertIn("recommendation", report)

    def test_risk_level_low_by_default(self):
        report = self.detector.scan_all()
        self.assertEqual(report["risk_level"], "LOW")

    def test_risk_level_high(self):
        self.detector.findings = [
            {"type": "suspicious_directory", "severity": "high"},
            {"type": "suspicious_directory", "severity": "high"},
            {"type": "suspicious_directory", "severity": "high"},
        ]
        report = self.detector.generate_report()
        self.assertEqual(report["risk_level"], "HIGH")

    def test_risk_level_medium(self):
        self.detector.findings = [
            {"type": "suspicious_file", "severity": "medium"},
            {"type": "suspicious_file", "severity": "medium"},
            {"type": "suspicious_file", "severity": "medium"},
        ]
        report = self.detector.generate_report()
        self.assertEqual(report["risk_level"], "MEDIUM")

    def test_risk_score_calculation(self):
        self.detector.findings = [
            {"severity": "high"},    # 30
            {"severity": "medium"},  # 15
            {"severity": "low"},     # 5
            {"severity": "info"},    # 1
        ]
        report = self.detector.generate_report()
        self.assertEqual(report["risk_score"], 51)

    def test_risk_score_capped_at_100(self):
        self.detector.findings = [
            {"severity": "high"} for _ in range(10)
        ]
        report = self.detector.generate_report()
        self.assertEqual(report["risk_score"], 100)

    def test_suspicious_file_patterns_compilable(self):
        for pattern, desc in SUSPICIOUS_FILE_PATTERNS:
            try:
                import re
                re.compile(pattern)
            except re.error as e:
                self.fail(f"Pattern {pattern} invalid: {e}")

    def test_hook_api_signatures_non_empty(self):
        self.assertGreater(len(HOOK_API_SIGNATURES), 0)

    def test_generate_report_without_scan(self):
        report = self.detector.generate_report()
        self.assertIsNone(report["scan_time"])
        self.assertEqual(report["total_findings"], 0)

    def test_findings_preserved_in_report(self):
        finding = {"type": "test", "severity": "low", "description": "test finding"}
        self.detector.findings.append(finding)
        report = self.detector.generate_report()
        self.assertIn(finding, report["findings"])

    def test_risk_indicators_in_report(self):
        self.detector.risk_indicators.append("test indicator")
        report = self.detector.generate_report()
        self.assertIn("test indicator", report["risk_indicators"])


if __name__ == "__main__":
    unittest.main()
