"""
安全输入模块单元测试
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from protection.secure_input import SecureInputEngine, InputProtectionResult


class TestSecureInputEngine(unittest.TestCase):

    def setUp(self):
        self.engine = SecureInputEngine()
        self.test_password = "MySecret123!"

    def test_init(self):
        self.assertEqual(self.engine.protection_results, [])

    def test_virtual_keyboard_input(self):
        result = self.engine.virtual_keyboard_input(self.test_password)
        self.assertIsInstance(result, InputProtectionResult)
        self.assertEqual(result.method, "虚拟键盘输入")
        self.assertEqual(result.protection_level, "high")
        self.assertTrue(result.keylogger_resistant)
        self.assertEqual(result.original_input, self.test_password)

    def test_obfuscated_input(self):
        result = self.engine.obfuscated_input(self.test_password)
        self.assertIsInstance(result, InputProtectionResult)
        self.assertEqual(result.method, "输入混淆")
        self.assertEqual(result.protected_output, self.test_password)
        self.assertTrue(result.keylogger_resistant)

    def test_encrypted_channel_input(self):
        result = self.engine.encrypted_channel_input(self.test_password)
        self.assertIsInstance(result, InputProtectionResult)
        self.assertEqual(result.method, "加密通道输入")
        self.assertTrue(result.keylogger_resistant)
        self.assertEqual(result.original_input, self.test_password)

    def test_encrypted_output_differs_from_input(self):
        result = self.engine.encrypted_channel_input(self.test_password)
        self.assertNotEqual(result.protected_output, self.test_password)

    def test_compare_all_methods(self):
        results = self.engine.compare_all_methods(self.test_password)
        self.assertEqual(len(results), 3)
        methods = {r.method for r in results}
        self.assertIn("虚拟键盘输入", methods)
        self.assertIn("输入混淆", methods)
        self.assertIn("加密通道输入", methods)

    def test_protection_comparison_table(self):
        self.engine.compare_all_methods(self.test_password)
        comparison = self.engine.get_protection_comparison()
        self.assertEqual(len(comparison), 3)
        for entry in comparison:
            self.assertIn("方案", entry)
            self.assertIn("防护等级", entry)
            self.assertIn("抗键盘记录", entry)

    def test_simulate_keylogger_virtual_keyboard(self):
        result = self.engine.virtual_keyboard_input(self.test_password)
        output = SecureInputEngine.simulate_keylogger_attempt(result)
        self.assertIn("空", output)

    def test_simulate_keylogger_obfuscated(self):
        result = self.engine.obfuscated_input(self.test_password)
        output = SecureInputEngine.simulate_keylogger_attempt(result)
        self.assertIn("混淆", output)

    def test_simulate_keylogger_encrypted(self):
        result = self.engine.encrypted_channel_input(self.test_password)
        output = SecureInputEngine.simulate_keylogger_attempt(result)
        self.assertIn("密文", output)

    def test_virtual_keyboard_consistent_output(self):
        """虚拟键盘应返回与输入相同的密码"""
        result = self.engine.virtual_keyboard_input(self.test_password)
        self.assertEqual(result.protected_output, self.test_password)

    def test_two_encryptions_produce_different_ciphertext(self):
        """每次加密应产生不同密文（随机 nonce/key）"""
        r1 = self.engine.encrypted_channel_input(self.test_password)
        r2 = self.engine.encrypted_channel_input(self.test_password)
        self.assertNotEqual(r1.protected_output, r2.protected_output)

    def test_overhead_is_reasonable(self):
        """性能开销应在合理范围内（<100ms）"""
        result = self.engine.encrypted_channel_input(self.test_password)
        self.assertLess(result.overhead_ms, 100)

    def test_empty_password(self):
        """空密码边界测试"""
        for method in [
            self.engine.virtual_keyboard_input,
            self.engine.obfuscated_input,
            self.engine.encrypted_channel_input,
        ]:
            with self.subTest(method=method.__name__):
                result = method("")
                self.assertEqual(result.original_input, "")


if __name__ == "__main__":
    unittest.main()
