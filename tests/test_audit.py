import unittest
from pathlib import Path

from qnx_buildaudit.cli import main, run_audit

ROOT = Path(__file__).resolve().parent.parent


class TestQnxBuildAudit(unittest.TestCase):
    def test_clean_qnx8_project_passes_100(self) -> None:
        target = ROOT / "examples" / "qnx8_rt_sensor_node"
        report = run_audit(target, target_arch="aarch64le", simulate_sdp=True)
        self.assertTrue(report.passed)
        self.assertEqual(report.score, 100)
        self.assertEqual(report.findings, [])
        self.assertIn("ChannelCreate", report.metrics["qnx_native_api_calls"])
        self.assertEqual(report.metrics["rt_critical_blocks_audited"], 1)

    def test_legacy_qnx7_project_flags_errors(self) -> None:
        target = ROOT / "examples" / "broken_qnx_legacy"
        report = run_audit(target, target_arch="aarch64le", simulate_sdp=True)
        self.assertFalse(report.passed)
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("QNX8-MIG-001", rule_ids)
        self.assertIn("QNX8-IFS-003", rule_ids)
        self.assertIn("QNX8-IFS-004", rule_ids)
        self.assertIn("QNX8-IFS-005", rule_ids)
        self.assertIn("QNX8-PORT-001", rule_ids)
        self.assertIn("QNX8-PORT-002", rule_ids)
        self.assertIn("QNX8-RT-002", rule_ids)
        self.assertIn("QNX8-RT-003", rule_ids)

    def test_cli_json_and_strict_exit_codes(self) -> None:
        good = str(ROOT / "examples" / "qnx8_rt_sensor_node")
        bad = str(ROOT / "examples" / "broken_qnx_legacy")
        self.assertEqual(main(["scan", good, "--simulate-sdp", "--strict", "--format", "json"]), 0)
        self.assertEqual(main(["scan", bad, "--simulate-sdp", "--strict"]), 1)


if __name__ == "__main__":
    unittest.main()
