"""The self-check must fail when it should and stay quiet when it shouldn't.

The dangerous failure for a doctor is the false NEGATIVE -- reporting "ok" for a board that is
quietly broken, which is exactly how today's failures survived unnoticed. These tests pin the
two checks that would have caught them.
"""
import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import doctor as D  # noqa: E402

BOGUS_STDOUT = ("Query: You are NOSE...\n"
                "  HTTP 404: Model 'nemotron-3.5-lightning-free' not found. The requested "
                "model does not exist in our configuration\n")
GOOD_STDOUT = ("Query: You are NOSE...\nThe root document returned 200.\n"
               "  Messages: 2 (1 user, 1 assistant, 3 tool calls)\n")


class TestFalseCompletionCheck(unittest.TestCase):
    """A task the board called `completed` whose artifact proves it never ran."""

    def _queue_with(self, tmp, stdout):
        art = pathlib.Path(tmp) / "art.json"
        art.write_text(json.dumps({"stdout": stdout}), encoding="utf-8")
        q = pathlib.Path(tmp) / "q.json"
        q.write_text(json.dumps({"tasks": [
            {"id": "aaaaaaaa-1111", "agent": "NOSE", "status": "completed",
             "result": {"artifact_path": str(art)}},
        ]}), encoding="utf-8")
        return q

    def test_flags_a_completed_task_that_never_executed(self):
        with tempfile.TemporaryDirectory() as tmp:
            q = self._queue_with(tmp, BOGUS_STDOUT)
            with mock.patch.object(D, "QUEUE", q):
                ok, detail = D.check_false_completions()
        self.assertFalse(ok, "a certified-false completion MUST be caught")
        self.assertIn("aaaaaaaa", detail)

    def test_does_not_flag_a_genuine_completion(self):
        with tempfile.TemporaryDirectory() as tmp:
            q = self._queue_with(tmp, GOOD_STDOUT)
            with mock.patch.object(D, "QUEUE", q):
                ok, detail = D.check_false_completions()
        self.assertTrue(ok, f"clean run wrongly flagged: {detail}")

    def test_a_failed_task_is_not_a_false_completion(self):
        """Only `completed` tasks are suspects; a failed one is already honest."""
        with tempfile.TemporaryDirectory() as tmp:
            q = self._queue_with(tmp, BOGUS_STDOUT)
            data = json.loads(q.read_text(encoding="utf-8"))
            data["tasks"][0]["status"] = "failed"
            q.write_text(json.dumps(data), encoding="utf-8")
            with mock.patch.object(D, "QUEUE", q):
                ok, _ = D.check_false_completions()
        self.assertTrue(ok)


class TestLimbModelCheck(unittest.TestCase):

    def _agents_dir(self, tmp, model):
        d = pathlib.Path(tmp) / "agents" / "NOSE"
        d.mkdir(parents=True)
        (d / "config.json").write_text(
            json.dumps({"agent_name": "NOSE", "model_assignment": model}), encoding="utf-8")
        return pathlib.Path(tmp) / "agents"

    def test_flags_a_known_bad_model(self):
        with tempfile.TemporaryDirectory() as tmp:
            ad = self._agents_dir(tmp, "nemotron-3.5-lightning-free")
            with mock.patch.object(D, "AGENTS_DIR", ad):
                ok, detail = D.check_limb_models()
        self.assertFalse(ok, "an id probed broken must be flagged")
        self.assertIn("NOSE", detail)

    def test_passes_on_a_verified_model(self):
        with tempfile.TemporaryDirectory() as tmp:
            ad = self._agents_dir(tmp, "deepseek/deepseek-v4.1-flash")
            with mock.patch.object(D, "AGENTS_DIR", ad):
                ok, detail = D.check_limb_models()
        self.assertTrue(ok, detail)

    def test_the_known_bad_list_is_not_empty(self):
        self.assertIn("nemotron-3.5-lightning-free", D.KNOWN_BAD_MODELS)


class TestDoctorExitCode(unittest.TestCase):
    """It must be usable as a gate: non-zero when anything fails."""

    def test_exit_is_nonzero_on_failure(self):
        with mock.patch.object(D, "CHECKS", (("x", lambda: (False, "boom")),)):
            self.assertEqual(D.main(["--quiet"]), 1)

    def test_exit_is_zero_when_all_pass(self):
        with mock.patch.object(D, "CHECKS", (("x", lambda: (True, "fine")),)):
            self.assertEqual(D.main([]), 0)

    def test_a_raising_check_is_a_failure_not_a_crash(self):
        def boom():
            raise RuntimeError("nope")
        with mock.patch.object(D, "CHECKS", (("x", boom),)):
            self.assertEqual(D.main(["--quiet"]), 1)


if __name__ == "__main__":
    unittest.main()