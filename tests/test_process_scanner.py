"""
进程扫描器单元测试
"""
import sys
import unittest
import types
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

    def test_safe_system_dirs_use_single_backslash(self):
        """验证修复：_safe_system_dirs 使用单反斜杠，非双反斜杠"""
        for d in self.scanner._safe_system_dirs:
            self.assertNotIn("\\\\", d, f"目录 {d} 包含双反斜杠")

    def test_safe_system_dirs_configured(self):
        self.assertGreater(len(self.scanner._safe_system_dirs), 0)

    def test_safe_app_patterns_configured(self):
        """验证新增的安全应用白名单已配置"""
        self.assertGreater(len(self.scanner._safe_app_patterns), 0)
        self.assertIn("chrome.exe", self.scanner._safe_app_patterns)
        self.assertIn("code.exe", self.scanner._safe_app_patterns)
        self.assertIn("python.exe", self.scanner._safe_app_patterns)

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

    def test_analyze_system_dir_process_not_flagged_by_name(self):
        """系统目录下的进程不会因名称匹配而被标记"""
        mock_proc = types.SimpleNamespace()
        mock_proc.info = {
            "pid": 1000,
            "name": "hooktest.exe",
            "exe": "C:\\Windows\\System32\\hooktest.exe",
            "cmdline": ["hooktest.exe"],
        }
        mock_proc.cpu_percent = lambda interval=0: 0.5
        mock_proc.open_files = lambda: []
        mock_proc.connections = lambda: []

        result = self.scanner._analyze_process(mock_proc)
        self.assertFalse(result["suspicious"],
                         "系统目录下匹配可疑名称的进程不应被标记")

    def test_analyze_non_system_hook_process_flagged(self):
        """非系统目录下名称含 hook 的进程应被标记"""
        mock_proc = types.SimpleNamespace()
        mock_proc.info = {
            "pid": 2000,
            "name": "keyhooker.exe",
            "exe": "C:\\Users\\Public\\keyhooker.exe",
            "cmdline": ["keyhooker.exe"],
        }
        mock_proc.cpu_percent = lambda interval=0: 1.0
        mock_proc.open_files = lambda: []
        mock_proc.connections = lambda: []

        result = self.scanner._analyze_process(mock_proc)
        self.assertTrue(result["suspicious"],
                        "非系统目录下名称含 hook 的进程应被标记")

    def test_analyze_safe_app_not_flagged_by_name(self):
        """已知安全应用（如 python.exe）不会因名称匹配而被标记"""
        mock_proc = types.SimpleNamespace()
        mock_proc.info = {
            "pid": 3000,
            "name": "python.exe",
            "exe": "C:\\Python39\\python.exe",
            "cmdline": ["python.exe"],
        }
        mock_proc.cpu_percent = lambda interval=0: 2.0
        mock_proc.open_files = lambda: []
        mock_proc.connections = lambda: []

        result = self.scanner._analyze_process(mock_proc)
        self.assertFalse(result["suspicious"],
                         "已知安全应用不应被标记")

    def test_analyze_system_process_masquerading(self):
        """svchost.exe 在非系统目录下应被标记为伪装"""
        mock_proc = types.SimpleNamespace()
        mock_proc.info = {
            "pid": 4000,
            "name": "svchost.exe",
            "exe": "C:\\Users\\Public\\svchost.exe",
            "cmdline": ["svchost.exe"],
        }
        mock_proc.cpu_percent = lambda interval=0: 3.0
        mock_proc.open_files = lambda: []
        mock_proc.connections = lambda: []

        result = self.scanner._analyze_process(mock_proc)
        self.assertTrue(result["suspicious"],
                        "系统进程名出现在非系统目录应被标记为伪装")

    def test_analyze_system_process_in_system_dir_clean(self):
        """svchost.exe 在系统目录下不应被标记"""
        mock_proc = types.SimpleNamespace()
        mock_proc.info = {
            "pid": 5000,
            "name": "svchost.exe",
            "exe": "C:\\Windows\\System32\\svchost.exe",
            "cmdline": ["svchost.exe"],
        }
        mock_proc.cpu_percent = lambda interval=0: 1.0
        mock_proc.open_files = lambda: []
        mock_proc.connections = lambda: []

        result = self.scanner._analyze_process(mock_proc)
        self.assertFalse(result["suspicious"],
                         "系统目录下的 svchost.exe 不应被标记")

    def test_high_risk_behaviors_defined(self):
        self.assertGreater(len(HOOK_BEHAVIOR_SIGNATURES["high_risk_behaviors"]), 0)

    def test_suspicious_process_names_non_empty(self):
        self.assertGreater(
            len(HOOK_BEHAVIOR_SIGNATURES["suspicious_process_names"]), 0
        )


if __name__ == "__main__":
    unittest.main()
