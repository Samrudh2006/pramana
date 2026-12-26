import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from policy_drift import VerificationError, verify


class VerifyTests(unittest.TestCase):
    def test_reports_all_policy_divergences(self):
        report = verify(
            {
                "version": 1,
                "allowed_actions": ["read", "write", "publish"],
                "forbidden_actions": ["delete"],
                "required_actions": ["write", "publish"],
            },
            {"actions": ["read", {"action": "delete"}, "unknown"]},
        )
        self.assertEqual(
            report["divergences"],
            [
                {"code": "action_not_allowed", "index": 1, "action": "delete"},
                {"code": "action_forbidden", "index": 1, "action": "delete"},
                {"code": "action_not_allowed", "index": 2, "action": "unknown"},
                {"code": "required_action_missing", "action": "publish"},
                {"code": "required_action_missing", "action": "write"},
            ],
        )

    def test_report_and_input_hashes_are_reproducible(self):
        policy = {"version": 1, "allowed_actions": ["read"]}
        evidence = {"actions": [{"action": "read", "target": "a"}]}
        first = verify(policy, evidence)
        second = verify(
            {"allowed_actions": ["read"], "version": 1},
            {"actions": [{"target": "a", "action": "read"}]},
        )
        self.assertEqual(first, second)
        unsigned = {key: value for key, value in first.items() if key != "report_sha256"}
        expected = hashlib.sha256(
            json.dumps(
                unsigned,
                ensure_ascii=False,
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        self.assertEqual(first["report_sha256"], expected)

    def test_clean_report_when_allowlist_is_omitted(self):
        report = verify({"version": 1}, {"actions": ["anything"]})
        self.assertEqual(report["divergences"], [])

    def test_rejects_conflicting_or_malformed_inputs(self):
        invalid_cases = [
            (
                {"version": 1, "allowed_actions": ["x"], "forbidden_actions": ["x"]},
                {"actions": []},
            ),
            (
                {"version": 1, "required_actions": ["x"], "forbidden_actions": ["x"]},
                {"actions": []},
            ),
            (
                {"version": 1, "allowed_actions": ["y"], "required_actions": ["x"]},
                {"actions": []},
            ),
            ({"version": 1, "allowed_actions": ["x", "x"]}, {"actions": []}),
            ({"version": 1, "typo": []}, {"actions": []}),
            ({"version": 1}, {"actions": [{"action": ""}]}),
        ]
        for policy, evidence in invalid_cases:
            with self.subTest(policy=policy, evidence=evidence):
                with self.assertRaises(VerificationError):
                    verify(policy, evidence)


class CliTests(unittest.TestCase):
    def test_cli_writes_drift_report_and_returns_one(self):
        script = Path(__file__).resolve().parents[1] / "policy_drift.py"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            policy_path = root / "policy.json"
            evidence_path = root / "evidence.json"
            output_path = root / "report.json"
            policy_path.write_text(
                '{"version":1,"allowed_actions":[]}', encoding="utf-8"
            )
            evidence_path.write_text(
                '{"actions":["run"]}', encoding="utf-8"
            )

            result = subprocess.run(
                [
                    sys.executable,
                    str(script),
                    "--policy",
                    str(policy_path),
                    "--evidence",
                    str(evidence_path),
                    "--output",
                    str(output_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertEqual(result.returncode, 1)
            report = json.loads(output_path.read_text(encoding="utf-8"))
            self.assertEqual(report["divergences"][0]["code"], "action_not_allowed")
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr, "")


if __name__ == "__main__":
    unittest.main()
