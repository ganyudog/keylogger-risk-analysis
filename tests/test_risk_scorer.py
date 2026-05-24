"""
风险评分引擎单元测试
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from detection.risk_scorer import RiskScorer, RiskLevel, quick_risk_score


class TestRiskScorer(unittest.TestCase):

    def setUp(self):
        self.scorer = RiskScorer()

    def test_init_state(self):
        self.assertEqual(self.scorer.total_score, 0)
        self.assertEqual(self.scorer.risk_level, RiskLevel.LOW)
        self.assertIsNone(self.scorer.evaluation_time)

    def test_risk_level_ranges(self):
        test_cases = [
            (0, RiskLevel.LOW),
            (15, RiskLevel.LOW),
            (29, RiskLevel.LOW),
            (30, RiskLevel.MEDIUM),
            (45, RiskLevel.MEDIUM),
            (59, RiskLevel.MEDIUM),
            (60, RiskLevel.HIGH),
            (70, RiskLevel.HIGH),
            (79, RiskLevel.HIGH),
            (80, RiskLevel.CRITICAL),
            (95, RiskLevel.CRITICAL),
            (100, RiskLevel.CRITICAL),
        ]
        for score, expected in test_cases:
            with self.subTest(score=score):
                self.assertEqual(
                    self.scorer._determine_risk_level(score),
                    expected,
                    f"Score {score} should be {expected}"
                )

    def test_evaluate_empty_findings(self):
        report = self.scorer.evaluate()
        self.assertEqual(report["total_score"], 0)
        self.assertEqual(report["risk_level"], "低风险")

    def test_evaluate_high_risk_findings(self):
        file_findings = [
            {"description": "存在隐蔽按键日志文件", "severity": "high"},
            {"description": "日志存储在伪装系统目录", "severity": "high"},
        ]
        process_findings = [
            {"description": "进程导入了键盘Hook API", "severity": "high"},
        ]
        persistence_findings = [
            {"description": "注册了Run自启动项", "severity": "high"},
        ]
        api_findings = [
            {"description": "检测到WH_KEYBOARD_LL钩子", "severity": "high"},
        ]
        report = self.scorer.evaluate(
            file_findings=file_findings,
            process_findings=process_findings,
            persistence_findings=persistence_findings,
            api_findings=api_findings,
        )
        self.assertGreater(report["total_score"], 30)

    def test_report_has_required_fields(self):
        report = self.scorer.evaluate()
        for field in ["evaluation_time", "total_score", "risk_level",
                       "risk_color", "dimension_scores", "risk_bar", "recommendation"]:
            self.assertIn(field, report, f"Missing field: {field}")

    def test_dimension_scores_in_report(self):
        report = self.scorer.evaluate()
        dims = report["dimension_scores"]
        self.assertIn("文件系统指标", dims)
        self.assertIn("进程行为指标", dims)
        self.assertIn("持久化机制指标", dims)
        self.assertIn("API调用特征指标", dims)

    def test_risk_bar_length(self):
        report = self.scorer.evaluate()
        self.assertEqual(len(report["risk_bar"]), 20)

    def test_recommendation_changes_with_risk(self):
        low_report = self.scorer.evaluate()
        self.assertIn("低风险", low_report["recommendation"])

        file_findings = [
            {"description": "存在隐蔽按键日志文件 (.idx.dat, keylog.*)", "severity": "high"},
            {"description": "日志存储在伪装系统目录 (.sys_cache)", "severity": "high"},
            {"description": "日志文件近期被写入 (<1小时)", "severity": "medium"},
        ]
        process_findings = [
            {"description": "进程导入了SetWindowsHookEx API", "severity": "high"},
            {"description": "频繁调用GetAsyncKeyState", "severity": "medium"},
        ]
        persistence_findings = [
            {"description": "注册了Run/RunOnce自启动项", "severity": "high"},
        ]
        api_findings = [
            {"description": "检测到WH_KEYBOARD_LL钩子类型", "severity": "high"},
        ]
        high_report = self.scorer.evaluate(
            file_findings=file_findings,
            process_findings=process_findings,
            persistence_findings=persistence_findings,
            api_findings=api_findings,
        )
        self.assertNotEqual(low_report["recommendation"], high_report["recommendation"])

    def test_calculate_match_empty_findings(self):
        result = self.scorer._calculate_match("file_system", [], "test indicator")
        self.assertEqual(result, 0.0)

    def test_calculate_match_with_findings(self):
        findings = [{"description": "存在隐蔽按键日志文件", "severity": "high"}]
        result = self.scorer._calculate_match("file_system", findings, "隐蔽按键日志")
        self.assertGreater(result, 0.0)

    def test_quick_risk_score_function(self):
        report = quick_risk_score([], [], [], [])
        self.assertIsNotNone(report)
        self.assertIn("total_score", report)


class TestRiskLevelEnum(unittest.TestCase):

    def test_enum_values(self):
        self.assertEqual(RiskLevel.LOW.value[0], "低风险")
        self.assertEqual(RiskLevel.MEDIUM.value[0], "中风险")
        self.assertEqual(RiskLevel.HIGH.value[0], "高风险")
        self.assertEqual(RiskLevel.CRITICAL.value[0], "严重风险")


if __name__ == "__main__":
    unittest.main()
