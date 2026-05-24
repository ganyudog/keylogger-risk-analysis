"""
智能键盘记录器单元测试
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from risk_simulation.logger import SmartKeyLogger, SENSITIVE_PATTERNS


class TestSmartKeyLogger(unittest.TestCase):

    def setUp(self):
        self.logger = SmartKeyLogger()

    def test_init_state(self):
        self.assertEqual(self.logger.buffer, "")
        self.assertEqual(self.logger.window_title, "Unknown")
        self.assertEqual(self.logger.total_keystrokes, 0)
        self.assertIsNone(self.logger.start_time)
        self.assertEqual(self.logger.snapshots, [])

    def test_feed_key_normal_char(self):
        alert = self.logger.feed_key("a")
        self.assertIsNone(alert)
        self.assertEqual(self.logger.total_keystrokes, 1)

    def test_feed_key_special_enter(self):
        self.logger.feed_key("Key.enter")
        self.assertIn("\n", self.logger.buffer)

    def test_feed_key_special_space(self):
        self.logger.feed_key("Key.space")
        self.assertIn(" ", self.logger.buffer)

    def test_feed_key_special_tab(self):
        self.logger.feed_key("Key.tab")
        self.assertIn("\t", self.logger.buffer)

    def test_feed_key_special_backspace(self):
        self.logger.feed_key("Key.backspace")
        self.assertIn("<BS>", self.logger.buffer)

    def test_feed_key_unknown_special(self):
        """未识别的特殊按键应以 <keyname> 格式记录"""
        self.logger.feed_key("Key.f5")
        self.assertIn("<f5>", self.logger.buffer)

    def test_feed_key_increments_counter(self):
        for ch in "hello":
            self.logger.feed_key(ch)
        self.assertEqual(self.logger.total_keystrokes, 5)

    def test_set_window_title(self):
        self.logger.set_window_title("Chrome")
        self.assertEqual(self.logger.window_title, "Chrome")

    def test_window_switch_logged(self):
        self.logger.set_window_title("Firefox")
        self.logger.set_window_title("Chrome")
        self.assertIn("窗口切换", self.logger.buffer)
        self.assertIn("Firefox", self.logger.buffer)
        self.assertIn("Chrome", self.logger.buffer)

    def test_set_window_title_none_ignored(self):
        self.logger.set_window_title("Notepad")
        self.logger.set_window_title(None)
        self.assertEqual(self.logger.window_title, "Notepad")

    def test_set_window_title_same_ignored(self):
        self.logger.set_window_title("Notepad")
        self.logger.set_window_title("Notepad")
        self.assertNotIn("窗口切换", self.logger.buffer)

    def test_take_snapshot(self):
        self.logger.feed_key("a")
        self.logger.feed_key("b")
        snapshot = self.logger.take_snapshot()
        self.assertIn("timestamp", snapshot)
        self.assertIn("window", snapshot)
        self.assertIn("buffer_length", snapshot)
        self.assertIn("recent_keystrokes", snapshot)
        self.assertIn("total_keystrokes", snapshot)
        self.assertEqual(snapshot["total_keystrokes"], 2)

    def test_get_risk_summary(self):
        self.logger.feed_key("a")
        summary = self.logger.get_risk_summary()
        self.assertIn("total_keystrokes", summary)
        self.assertIn("duration_seconds", summary)
        self.assertIn("sensitive_alerts", summary)
        self.assertIn("windows_monitored", summary)
        self.assertIn("buffer_size", summary)
        self.assertIn("snapshot_count", summary)

    def test_clear(self):
        self.logger.feed_key("a")
        self.logger.set_window_title("Test")
        self.logger.take_snapshot()
        self.logger.clear()
        self.assertEqual(self.logger.buffer, "")
        self.assertEqual(self.logger.total_keystrokes, 0)
        self.assertEqual(self.logger.snapshots, [])

    def test_sensitive_password_detection(self):
        """输入 'password' 应触发密码模式告警"""
        alert = None
        for ch in "password":
            alert = self.logger.feed_key(ch)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["pattern"], "password_pattern")

    def test_sensitive_credit_card_detection(self):
        """输入银行卡号应触发告警"""
        card = "1234-5678-9012-3456"
        alert = None
        for ch in card:
            alert = self.logger.feed_key(ch)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["pattern"], "credit_card_pattern")

    def test_sensitive_phone_detection(self):
        """输入手机号应触发告警"""
        phone = "13812345678"
        alert = None
        for ch in phone:
            alert = self.logger.feed_key(ch)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["pattern"], "phone_pattern")

    def test_sensitive_email_detection(self):
        """输入邮箱应触发告警"""
        email = "test@example.com"
        alert = None
        for ch in email:
            alert = self.logger.feed_key(ch)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["pattern"], "email_pattern")

    def test_sensitive_patterns_compilable(self):
        for name, pattern in SENSITIVE_PATTERNS.items():
            try:
                import re
                test = "test"
                pattern.search(test)
            except Exception as e:
                self.fail(f"Pattern {name} error: {e}")


if __name__ == "__main__":
    unittest.main()
