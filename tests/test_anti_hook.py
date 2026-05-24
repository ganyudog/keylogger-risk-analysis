"""
反Hook防护引擎单元测试
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from protection.anti_hook import AntiHookProtection


class TestAntiHookProtection(unittest.TestCase):

    def setUp(self):
        self.protection = AntiHookProtection()

    def test_init_state(self):
        self.assertFalse(self.protection.protection_active)
        self.assertEqual(self.protection.hook_attempts_blocked, 0)
        self.assertEqual(self.protection.warnings, [])

    def test_enable_protection(self):
        result = self.protection.enable_protection()
        self.assertTrue(self.protection.protection_active)
        self.assertEqual(result["status"], "activated")
        self.assertIn("protections", result)
        self.assertEqual(len(result["protections"]), 4)

    def test_disable_protection(self):
        self.protection.enable_protection()
        result = self.protection.disable_protection()
        self.assertFalse(self.protection.protection_active)
        self.assertEqual(result["status"], "deactivated")

    def test_detect_hook_attempt(self):
        warning = self.protection.detect_hook_attempt()
        self.assertEqual(self.protection.hook_attempts_blocked, 1)
        self.assertEqual(len(self.protection.warnings), 1)
        self.assertEqual(warning["severity"], "high")
        self.assertEqual(warning["type"], "hook_attempt_detected")

    def test_multiple_hook_detections(self):
        for _ in range(5):
            self.protection.detect_hook_attempt()
        self.assertEqual(self.protection.hook_attempts_blocked, 5)
        self.assertEqual(len(self.protection.warnings), 5)

    def test_get_protection_status(self):
        self.protection.enable_protection()
        self.protection.detect_hook_attempt()
        status = self.protection.get_protection_status()
        self.assertTrue(status["active"])
        self.assertEqual(status["hook_attempts_blocked"], 1)
        self.assertEqual(status["total_warnings"], 1)
        self.assertEqual(len(status["recent_warnings"]), 1)

    def test_recent_warnings_limited_to_5(self):
        for _ in range(10):
            self.protection.detect_hook_attempt()
        status = self.protection.get_protection_status()
        self.assertEqual(len(status["recent_warnings"]), 5)

    def test_sanitize_keyboard_input(self):
        result = AntiHookProtection.sanitize_keyboard_input("hello\x00world")
        self.assertEqual(result, "helloworld")

    def test_sanitize_normal_input(self):
        result = AntiHookProtection.sanitize_keyboard_input("normal text")
        self.assertEqual(result, "normal text")

    def test_generate_protection_report(self):
        report = AntiHookProtection.generate_protection_report()
        self.assertIn("strategies", report)
        self.assertIn("best_practices", report)
        self.assertGreater(len(report["strategies"]), 0)
        self.assertGreater(len(report["best_practices"]), 0)

    def test_strategies_have_required_fields(self):
        report = AntiHookProtection.generate_protection_report()
        for strategy in report["strategies"]:
            self.assertIn("name", strategy)
            self.assertIn("description", strategy)
            self.assertIn("effectiveness", strategy)
            self.assertIn("overhead", strategy)

    def test_protection_report_is_static(self):
        """generate_protection_report 是静态方法，不依赖实例状态"""
        r1 = self.protection.generate_protection_report()
        r2 = AntiHookProtection.generate_protection_report()
        self.assertEqual(r1, r2)

    def test_enable_multiple_times(self):
        self.protection.enable_protection()
        self.protection.enable_protection()
        self.assertTrue(self.protection.protection_active)


if __name__ == "__main__":
    unittest.main()
