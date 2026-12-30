"""The queue result must say HOW a task ended, not only that it did.

Observed in the full-pipeline run: every queue result had `returncode: None` while the artifact held
the real value (0). `exit_reason` (added for D8) was missing from the success path entirely. So an
audit reading the queue alone could not tell a clean exit from an unrecorded one -- which is exactly
the kind of ambiguity this board keeps refusing to tolerate elsewhere.

These call `run_task` with the worker stubbed, so the outcome dict is built for real.
"""
import json
import pathlib
import sys
import unittest
import uuid

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import agent_runner as AR  # noqa: E402

REAL_MODEL = "deepseek/deepseek-v4.1-flash"


class OutcomeCarriesExitFieldsTest(unittest.TestCase):
    def setUp(self):
        limb = AR.AGENTS_DIR / "NOSE"
        limb.mkdir(parents=True, exist_ok=True)
        (limb / "config.json").write_text(json.dumps({
            "agent_name": "NOSE",
            "model_assignment": REAL_MODEL,
            "max_seconds": 60,
            "constraints": {},
        }), encoding="utf-8")

    def _run(self, fake):
        task = {
            "id": str(uuid.uuid4()),
            "agent": "NOSE",
            "payload": {
                "description": "probe the target",
                "target": "192.0.2.1:8888",
                "skip_resolve_check": True,       # no real DNS for a lab literal
                "scope_mode": "lab",
            },
        }
        old = AR.execute_with_hermes
        AR.execute_with_hermes = lambda *a, **k: dict(fake)
        try:
            return AR.run_task(task)
        finally:
            AR.execute_with_hermes = old

    def test_success_outcome_carries_returncode_and_exit_reason(self):
        out = self._run({"success": True, "stdout": "crAPI behind openresty", "stderr": "",
                         "returncode": 0, "exit_reason": "ok", "truncated": False})
        self.assertIn("returncode", out, "the queue result still omits returncode")
        self.assertEqual(out["returncode"], 0, "a clean exit must not read as unrecorded")
        self.assertEqual(out.get("exit_reason"), "ok")

    def test_failure_outcome_carries_them_too(self):
        out = self._run({"success": False, "stdout": "", "stderr": "killed",
                         "returncode": 143, "exit_reason": "signal:15", "truncated": False})
        self.assertEqual(out.get("returncode"), 143)
        self.assertEqual(out.get("exit_reason"), "signal:15")
        self.assertIn("failure_reason", out)

    def test_a_zero_returncode_is_not_confused_with_missing(self):
        """The distinction that motivated this: 0 is a fact, None is an absence."""
        ok = self._run({"success": True, "stdout": "x", "stderr": "",
                        "returncode": 0, "exit_reason": "ok", "truncated": False})
        self.assertIsNotNone(ok["returncode"])
        self.assertNotEqual(ok["returncode"], None)


if __name__ == "__main__":
    unittest.main()
