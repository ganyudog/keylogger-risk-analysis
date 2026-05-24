"""
进程扫描器单元测试
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from detection.process_scanner import ProcessScanner, HOOK_BEHAVIOR_SIGNATURES


class TestProcessScanner(unittest.TestCase):

    def setUp(self):
        self.scanner = ProcessScanner()

    def test_init_state(self):
        self.assertEqual(self.scanner.scan_results, [])
        self.assertEqual(self.scanner.suspicious_processes, [])
        self.assertIsNone(self.scanner.scan_time)

    def test_safe_system_dirs_configured(self):
        self.assertGreater(len(self.scanner._safe_system_dirs), 0)

    def test_known_safe_processes_configured(self):
        self.assertIn("svchost.exe", self.scanner._known_safe_processes)
        self.assertIn("explorer.exe", self.scanner._known_safe_processes)
        self.assertIn("winlogon.exe", self.scanner._known_safe_processes)

    def test_scan_returns_report(self):
        report = self.scanner.scan()
        self.assertIn("scan_time", report)
        self.assertIn("total_processes", report)
        self.assertIn("suspicious_count", report)
        self.assertIn("high_risk", report)
        self.assertIn("summary", report)

    def test_scan_sets_scan_time(self):
        self.scanner.scan()
        self.assertIsNotNone(self.scanner.scan_time)

    def test_suspicious_process_names_exclude_common_false_positives(self):
        """验证移除了 logger 和 monitor 这两个高频误报规则"""
        patterns = [p for p, _ in HOOK_BEHAVIOR_SIGNATURES["suspicious_process_names"]]
        for pattern in patterns:
            self.assertNotIn("logger", pattern.lower())
            self.assertNotIn("monitor", pattern.lower())

    def test_suspicious_ip_detection(self):
        self.assertTrue(self.scanner._is_suspicious_ip("185.220.101.34"))
        self.assertTrue(self.scanner._is_suspicious_ip("91.234.12.56"))
        self.assertFalse(self.scanner._is_suspicious_ip("192.168.1.1"))
        self.assertFalse(self.scanner._is_suspicious_ip("8.8.8.8"))

    def test_report_summary_counts(self):
        self.scanner.scan()
        report = self.scanner._generate_report()
        summary = report["summary"]
        total = (summary["high_risk_count"] + summary["medium_risk_count"]
                 + summary["low_risk_count"])
        self.assertEqual(total, len(self.scanner.suspicious_processes))

    def test_high_risk_behaviors_defined(self):
        self.assertGreater(len(HOOK_BEHAVIOR_SIGNATURES["high_risk_behaviors"]), 0)

    def test_suspicious_process_names_non_empty(self):
        self.assertGreater(
            len(HOOK_BEHAVIOR_SIGNATURES["suspicious_process_names"]), 0
        )


if __name__ == "__main__":
    unittest.main()
