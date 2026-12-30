"""A zero exit code is not proof the task ran.

Observed live 2026-10-10: two NOSE dispatches recorded `completed` having executed NOTHING --
14 seconds, 1 message, 0 tool calls -- because `hermes` exits 0 when the provider answers
"HTTP 404: Model '<bogus id>' not found". The board trusted the exit code, so the queue, the
artifact and the agent's own memory all inherited a success that never happened.

The markers must also stay NARROW: the worker's stdout echoes the task description and may quote
target content, so a broad marker like "HTTP 404" would fail genuine tasks.
"""
import importlib
import pathlib
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import agent_runner as AR  # noqa: E402

BOGUS = ("Query: You are NOSE - Enumeration...\n\n"
         "  HTTP 404: Model 'nemotron-3.5-lightning-free' not found. The requested model\n"
         "  does not exist in our configuration or OpenRouter catalog.\n\n"
         "  Messages: 1 (1 user, 0 tool calls)\n")
GOOD = ("Query: You are NOSE - Enumeration...\n\n"
        "The sandbox root returned HTTP 200 with a Server header.\n\n"
        "  Messages: 2 (1 user, 1 assistant, 3 tool calls)\n")


class TestProviderFailureDetection(unittest.TestCase):

    def _run(self, stdout, stderr="", rc=0):
        # `_run_worker` is the seam now, not `subprocess.run`: it returns
        # (returncode, stdout, stderr, timed_out) and kills the child on unwind, so it wraps Popen
        # rather than run. Patching the old seam would silently let `hermes` execute for real.
        with mock.patch.object(AR, "_run_worker",
                              return_value=(rc, stdout, stderr, False)):
            return AR.execute_with_hermes("some/model", "prompt")

    # ---- the bug ----

    def test_a_404_model_call_is_not_a_success_even_though_the_exit_code_is_zero(self):
        r = self._run(BOGUS)
        self.assertEqual(r["returncode"], 0, "hermes really does exit 0 here")
        self.assertFalse(r["success"], "exit 0 must not certify a call that never happened")
        self.assertIn("model call failed", r["failure_reason"])

    def test_a_real_run_still_succeeds(self):
        r = self._run(GOOD)
        self.assertTrue(r["success"])
        self.assertIsNone(r["failure_reason"])

    def test_a_nonzero_exit_is_still_a_failure(self):
        r = self._run("whatever", rc=1)
        self.assertFalse(r["success"])

    # ---- the markers must not fire on target data echoed in the prompt ----

    def test_target_content_mentioning_404_does_not_fail_the_task(self):
        echoed = ("Query: fetch the root document\n\nCONTEXT:\n"
                  "the target returned HTTP 404 Not Found for /admin\n\n"
                  "  Messages: 2 (1 user, 1 assistant, 1 tool calls)\n")
        r = self._run(echoed)
        self.assertTrue(r["success"],
                        "a 404 in TARGET output is a result, not a provider failure")

    def test_the_marker_list_is_narrow_on_purpose(self):
        for broad in ("HTTP 404", "rate limit", "error"):
            self.assertNotIn(broad, AR._PROVIDER_FAILURE_MARKERS,
                             f"{broad!r} is too broad -- the prompt echo would trip it")

    def test_a_quota_or_key_failure_is_also_caught(self):
        for text in ("invalid_api_key provided", "insufficient_quota for this account"):
            r = self._run(text)
            self.assertFalse(r["success"], text)


if __name__ == "__main__":
    unittest.main()