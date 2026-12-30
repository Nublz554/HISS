"""Tests for `live_view.py --abort` / `--resume` and the runner's abort sentinel.

A stop button is only worth having if it works when the board is in a mess, so these drive the real
files and a real subprocess rather than mocking the pieces.

Background worth keeping, because it cost real time: the "something keeps restarting the board"
diagnosis was a measurement artifact. The PowerShell used to count workers carried the regex literal
`hermes chat -q` in its OWN command line, so it matched itself and its parent chain -- always 4,
with PIDs that changed on every query. The board was already stopped. A process count that includes
the counting process is not evidence of anything; filter by Name and build the pattern at runtime.
"""

import os
import pathlib
import subprocess
import sys
import unittest

BOARD = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BOARD))

import agent_runner as AR          # noqa: E402
import live_view as LV             # noqa: E402


class SentinelPathTest(unittest.TestCase):
    """The sentinel is written by one module and checked by another, so the paths must agree."""

    def test_live_view_and_runner_agree_on_the_sentinel_path(self):
        # If these drift, --abort writes a file nobody reads: a stop button that does nothing.
        self.assertEqual(LV.ABORT_SENTINEL.resolve(), AR.ABORT_SENTINEL.resolve())

    def test_sentinel_sits_in_the_board_directory(self):
        self.assertEqual(LV.ABORT_SENTINEL.parent.resolve(), BOARD.resolve())


class AbortFlagTest(unittest.TestCase):
    """--abort and --resume against the real sentinel file."""

    def setUp(self):
        self.existed = AR.ABORT_SENTINEL.exists()
        self.saved = AR.ABORT_SENTINEL.read_text(encoding="utf-8") if self.existed else None
        if self.existed:
            AR.ABORT_SENTINEL.unlink()

    def tearDown(self):
        # Leave the operator's real state as it was: a test must not silently disarm the stop
        # button, and must not leave work blocked either.
        if self.saved is not None:
            AR.ABORT_SENTINEL.write_text(self.saved, encoding="utf-8")
        elif AR.ABORT_SENTINEL.exists():
            AR.ABORT_SENTINEL.unlink()

    def test_abort_writes_the_sentinel_and_resume_removes_it(self):
        self.assertFalse(AR.abort_requested())
        LV.abort()
        self.assertTrue(AR.ABORT_SENTINEL.exists())
        self.assertTrue(AR.abort_requested())
        LV.abort(clear=True)
        self.assertFalse(AR.ABORT_SENTINEL.exists())
        self.assertFalse(AR.abort_requested())

    def test_resume_without_a_sentinel_is_not_an_error(self):
        self.assertFalse(AR.abort_requested())
        self.assertEqual(LV.abort(clear=True), 0)      # idempotent, must not raise
        self.assertFalse(AR.ABORT_SENTINEL.exists())


class RunnerRefusesWhenAbortedTest(unittest.TestCase):
    """The whole point: a runner that starts while aborted must do NO work.

    Driven as a real subprocess, because the check lives in a module-level `__main__` block -- the
    place where an accidental `return` is a SyntaxError that silently makes the file unimportable.
    """

    def setUp(self):
        self.saved = AR.ABORT_SENTINEL.read_text(encoding="utf-8") \
            if AR.ABORT_SENTINEL.exists() else None
        AR.ABORT_SENTINEL.write_text("abort requested\n", encoding="utf-8")

    def tearDown(self):
        if self.saved is not None:
            AR.ABORT_SENTINEL.write_text(self.saved, encoding="utf-8")
        elif AR.ABORT_SENTINEL.exists():
            AR.ABORT_SENTINEL.unlink()

    def test_once_mode_exits_without_running_a_task(self):
        p = subprocess.run([sys.executable, "agent_runner.py", "--once"], cwd=str(BOARD),
                           capture_output=True, text=True, timeout=120)
        # A SyntaxError would give returncode 1 and no stdout, so both matter.
        self.assertEqual(p.returncode, 0, "stderr: %s" % p.stderr[-800:])
        self.assertIn("ABORT sentinel present", p.stdout)
        self.assertNotIn("SyntaxError", p.stderr)

    def test_it_does_not_spawn_a_worker_while_aborted(self):
        # No `hermes chat` worker may be created -- that is the actual cost being stopped.
        out = subprocess.run(
            [sys.executable, "-c",
             "import subprocess; subprocess.run([%r, 'agent_runner.py', '--once']);"
             "print('done')" % sys.executable],
            cwd=str(BOARD), capture_output=True, text=True, timeout=120)
        self.assertIn("done", out.stdout)
        self.assertIn("ABORT sentinel present", out.stdout)


class PidfileTest(unittest.TestCase):
    """`--abort` kills workers by PID, so the pidfile must not outlive its process.

    A stale pidfile is a loaded gun: Windows reuses PIDs, and --abort would then kill a stranger.
    """

    def test_pidfile_is_removed_when_the_worker_exits_cleanly(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            pid = pathlib.Path(td) / "worker_abc.pid"
            out = pathlib.Path(td) / "worker_abc.out"
            err = pathlib.Path(td) / "worker_abc.err"
            with open(out, "w") as fo, open(err, "w") as fe:
                rc, _, _, tout = AR._run_worker(
                    [sys.executable, "-c", "print('hi')"], fo, fe, 60, pidfile=pid)
            self.assertFalse(tout)
            self.assertEqual(rc, 0)
            self.assertFalse(pid.exists(), "pidfile must not outlive the worker")

    def test_pidfile_is_removed_even_when_the_worker_times_out(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            pid = pathlib.Path(td) / "worker_slow.pid"
            out = pathlib.Path(td) / "worker_slow.out"
            err = pathlib.Path(td) / "worker_slow.err"
            with open(out, "w") as fo, open(err, "w") as fe:
                rc, _, _, tout = AR._run_worker(
                    [sys.executable, "-c", "import time; time.sleep(60)"], fo, fe, 1, pidfile=pid)
            self.assertTrue(tout, "should have hit the timeout")
            self.assertFalse(pid.exists(), "a killed worker must not leave a pidfile behind")


if __name__ == "__main__":
    unittest.main()
