"""Ctrl-C must stop the WORKER, not just the runner.

An orphaned `hermes chat` keeps calling the model and spending tokens after you asked it to stop,
and nothing reports it. Two facts make that a real risk:
  * the child is spawned with CREATE_NO_WINDOW, giving it its OWN console rather than sharing the
    runner's -- so the console CTRL_C_EVENT that reaches the runner does not reach the child;
  * `subprocess.run` does not kill its child on KeyboardInterrupt, it only propagates.

These test the replacement directly, with a fake process, so they assert the kill happens rather
than that a function was called.
"""
import pathlib
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import agent_runner as AR  # noqa: E402


class FakeProc:
    """A stand-in Popen that records what it was asked to do."""

    def __init__(self, on_communicate):
        self.on_communicate = on_communicate
        self.killed = False
        self.returncode = 0
        self.communicate_calls = 0

    def communicate(self, timeout=None):
        self.communicate_calls += 1
        return self.on_communicate(timeout, self)

    def kill(self):
        self.killed = True


def _run_via(fake):
    """Call _run_worker with Popen stubbed out."""
    with mock.patch.object(AR.subprocess, "Popen", lambda *a, **k: fake):
        return AR._run_worker(["hermes", "chat"], None, None, 900)


class WorkerKillTest(unittest.TestCase):
    def test_a_normal_run_reports_the_returncode_and_does_not_kill(self):
        fake = FakeProc(lambda t, p: ("out text", "err text"))
        rc, out, err, timed_out = _run_via(fake)
        self.assertEqual(rc, 0)
        self.assertEqual(out, "out text")
        self.assertFalse(timed_out)
        self.assertFalse(fake.killed)

    def test_an_interrupt_kills_the_child_before_unwinding(self):
        def boom(timeout, proc):
            raise KeyboardInterrupt()

        fake = FakeProc(boom)
        with self.assertRaises(KeyboardInterrupt):
            _run_via(fake)
        self.assertTrue(fake.killed,
                        "Ctrl-C left the worker running -- it keeps calling the model and spending")

    def test_a_timeout_kills_the_child_and_is_reported(self):
        """The fake raises ONCE, as a real timeout does -- `communicate` after `kill` returns."""
        state = {"raised": False}

        def slow(timeout, proc):
            if not state["raised"]:
                state["raised"] = True
                raise subprocess.TimeoutExpired("hermes", timeout)
            return ("", "")

        fake = FakeProc(slow)
        rc, out, err, timed_out = _run_via(fake)
        self.assertTrue(timed_out)
        self.assertEqual(rc, -1)
        self.assertTrue(fake.killed)

    def test_a_spawn_failure_does_not_raise_into_the_caller(self):
        """A Popen that cannot even start must surface as a failure, not a traceback."""
        with mock.patch.object(AR.subprocess, "Popen",
                               side_effect=FileNotFoundError("hermes not on PATH")):
            r = AR.execute_with_hermes("some/model", "prompt")
        self.assertFalse(r["success"])
        self.assertIn("hermes not on PATH", r["stderr"])


class SpawnPathTest(unittest.TestCase):
    def test_the_worker_is_run_through_the_kill_safe_helper(self):
        """A revert to a bare subprocess.run would silently reintroduce the orphan."""
        src = pathlib.Path(AR.__file__).read_text(encoding="utf-8")
        # Match the CALL, not an exact argument list. Pinning the signature made this fail for a
        # change that ADDED `pidfile=` -- i.e. it broke on an improvement, which is the test being
        # wrong rather than the code. Anchor on the helper receiving the cmd, and on the dangerous
        # shape being absent.
        self.assertRegex(src, r"_run_worker\(\s*\n?\s*cmd,\s*fo,\s*fe,\s*timeout")
        self.assertNotIn("subprocess.run(cmd, stdout=fo", src)
        # The pidfile is what lets --abort kill a live worker without enumerating every process.
        self.assertIn('pidfile=out_log.with_suffix(".pid")', src)

    def test_the_child_console_is_still_suppressed_deliberately(self):
        old = AR._WORKER_CONSOLE
        AR._WORKER_CONSOLE = ""
        try:
            flags = AR._worker_creation_flags()
        finally:
            AR._WORKER_CONSOLE = old
        import os
        if os.name == "nt":
            self.assertTrue(flags & subprocess.CREATE_NO_WINDOW)


if __name__ == "__main__":
    unittest.main()
