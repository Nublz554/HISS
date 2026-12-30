"""live_view makes all limbs visible; the console decision is explicit.

The operator asked for this directly: "i like seeing each limb working, please make all limbs
visible". What he saw was a console Windows allocated by accident -- one limb only, gone when that
worker died, and absent entirely for a backgrounded `--once` run, which is how runs are driven.

The console itself is now a deliberate choice, so it is tested as one: suppressed by default, and
that suppression is asserted rather than left to a missing keyword argument somebody could restore.
"""
import contextlib
import io
import json
import os
import pathlib
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import agent_runner as AR  # noqa: E402
import live_view as LV  # noqa: E402


class LabellingTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        self._old = LV.LOG_DIR
        self._old_strix = LV.STRIX_RUN_DIR
        self._old_pentagi = LV.PENTAGI_RUN_DIR
        LV.LOG_DIR = self.dir
        LV.STRIX_RUN_DIR = self.dir / "nope_strix"
        # Same isolation as STRIX: a real pentagi_runs/flow-<id>/flow.log on disk would make
        # "the log dir is empty" untrue and the test would fail for the right reason.
        LV.PENTAGI_RUN_DIR = self.dir / "nope_pentagi"

    def tearDown(self):
        LV.LOG_DIR = self._old
        LV.STRIX_RUN_DIR = self._old_strix
        LV.PENTAGI_RUN_DIR = self._old_pentagi
        self.tmp.cleanup()

    def _log(self, stem, text, limb=None):
        p = self.dir / ("worker_%s.out" % stem)
        p.write_text(text, encoding="utf-8")
        if limb:
            (self.dir / ("worker_%s.limb" % stem)).write_text(limb, encoding="utf-8")
        return p

    def test_the_sidecar_supplies_the_limb(self):
        p = self._log("aaa", "hello\n", limb="NOSE")
        self.assertEqual(LV.limb_of(p), "NOSE")

    def test_without_a_sidecar_the_limb_is_unknown_not_invented(self):
        p = self._log("bbb", "hello\n")
        self.assertEqual(LV.limb_of(p), "?",
                         "an unattributed live feed would be worse than none")

    def test_replay_labels_every_limb(self):
        self._log("aaa", "from legs\n", limb="LEGS")
        self._log("bbb", "from nose\n", limb="NOSE")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            LV.replay(colour_on=False)
        out = buf.getvalue()
        self.assertIn("[LEGS", out)
        self.assertIn("[NOSE", out)
        self.assertIn("from legs", out)
        self.assertIn("from nose", out)

    def test_tail_resumes_from_an_offset(self):
        """The follow loop must print only what is new, or it re-prints the whole run each poll."""
        p = self._log("ccc", "first\n", limb="EYES")
        first = LV._tail_from(p, 0, False)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            second = LV._tail_from(p, first, False)
        self.assertEqual(buf.getvalue(), "", "unchanged content was printed again")
        self.assertEqual(second, first)

        with open(p, "a", encoding="utf-8") as f:
            f.write("second\n")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            LV._tail_from(p, first, False)
        self.assertIn("second", buf.getvalue())
        self.assertNotIn("first", buf.getvalue(), "old content was re-emitted")

    def test_ansi_is_stripped_in_plain_mode(self):
        self._log("ddd", "\x1b[31mred line\x1b[0m\n", limb="HANDS")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            LV.replay(colour_on=False)
        self.assertNotIn("\x1b[", buf.getvalue())
        self.assertIn("red line", buf.getvalue())

    def test_it_survives_an_empty_log_dir(self):
        self.assertEqual(LV.discover(), [])
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            LV.replay(colour_on=False)
        self.assertEqual(buf.getvalue(), "")

    def test_main_returns_zero_and_never_hangs_on_a_bad_flag(self):
        """A typo must not start an endless tail -- it did, and it looked exactly like a hang."""
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = LV.main(["live_view.py", "--bogus"])
        self.assertEqual(rc, 0)
        self.assertIn("unrecognised", buf.getvalue())

    def test_main_returns_zero_for_the_normal_modes(self):
        """Report-only: nothing it finds, or fails to find, is a gate signal."""
        for args in (["live_view.py", "--replay"], ["live_view.py", "--idle-exit", "0"],
                     ["live_view.py", "--help"], ["live_view.py", "--idle-exit", "abc"]):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = LV.main(args)
            self.assertEqual(rc, 0, args)

    def test_a_bounded_follow_terminates(self):
        """--idle-exit is what makes a scripted run capable of finishing at all."""
        self._log("eee", "one line\n", limb="NOSE")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = LV.follow(idle_exit=0.2, poll=0.05)
        self.assertEqual(rc, 0)

    def test_follow_ignores_logs_that_predate_it(self):
        """The logs dir holds hundreds of files. Announcing stale ones buries the live work.

        Observed on the real store: eight 43-minute-old zero-byte logs from failed deploys opened
        the view with eight `[?    ]` lines before anything real appeared.
        """
        self._log("old_stale", "STALE CONTENT FROM AN OLD RUN\n")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            LV.follow(idle_exit=0.15, poll=0.05)
        out = buf.getvalue()
        self.assertNotIn("STALE CONTENT", out, "a pre-existing log was replayed at startup")
        self.assertNotIn("--- started", out, "a pre-existing log was announced as if it just began")

    def test_replay_still_shows_everything(self):
        """Ignoring stale files is a FOLLOW-mode rule; review mode must not lose history."""
        self._log("old_stale", "STALE CONTENT FROM AN OLD RUN\n", limb="LEGS")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            LV.replay(colour_on=False)
        self.assertIn("STALE CONTENT", buf.getvalue())


class ConsoleDecisionTest(unittest.TestCase):
    """Suppressing the incidental console is a decision, so it is asserted."""

    def test_the_console_is_suppressed_by_default(self):
        old = AR._WORKER_CONSOLE
        AR._WORKER_CONSOLE = ""
        try:
            flags = AR._worker_creation_flags()
        finally:
            AR._WORKER_CONSOLE = old
        if os.name == "nt":
            self.assertTrue(flags & getattr(__import__("subprocess"), "CREATE_NO_WINDOW", 0),
                            "the incidental console came back -- that is the side effect the "
                            "operator's request was about")
        else:
            self.assertEqual(flags, 0)

    def test_HISS_WORKER_CONSOLE_inherit_opts_back_in(self):
        old = AR._WORKER_CONSOLE
        AR._WORKER_CONSOLE = "inherit"
        try:
            self.assertEqual(AR._worker_creation_flags(), 0)
        finally:
            AR._WORKER_CONSOLE = old

    def test_the_runner_writes_a_limb_sidecar(self):
        """Without it the live view can show activity but not attribute it."""
        src = pathlib.Path(AR.__file__).read_text(encoding="utf-8")
        self.assertIn(".limb", src)
        self.assertIn("creationflags=", src)


class ToolFollowTest(unittest.TestCase):
    """`follow_tools` against a real sqlite file.

    The crash was `IndexError: No item with that key` on `m["rowid"]`. `messages` has
    `id INTEGER PRIMARY KEY`, and for such a table SQLite returns `rowid` under the PRIMARY KEY's
    name -- so `row["rowid"]` raises. `--tools --replay` worked because it never asks for the
    cursor, which is exactly why a replay-only test missed this.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = pathlib.Path(self.tmp.name) / "state.db"
        c = sqlite3.connect(self.db)
        c.execute("CREATE TABLE sessions (id TEXT PRIMARY KEY, title TEXT, model TEXT,"
                  " tool_call_count INT, message_count INT, last_activity_description TEXT,"
                  " started_at REAL, ended_at REAL)")
        c.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, session_id TEXT, role TEXT,"
                  " tool_name TEXT, tool_calls TEXT, content TEXT)")
        c.execute("INSERT INTO sessions VALUES ('s1','Set up NOSE enumeration agent','m',2,2,"
                  "'tool running',1.0,NULL)")
        c.execute("INSERT INTO messages (session_id, role, tool_calls, content) VALUES"
                  " ('s1','assistant',?,'')",
                  (json.dumps([{"function": {"name": "terminal",
                                             "arguments": {"command": "nmap -sV 198.51.100.1"}}}]),))
        c.execute("INSERT INTO messages (session_id, role, content) VALUES"
                  " ('s1','tool','HTTP/1.1 200 OK')")
        c.commit()
        c.close()
        self._old = LV.SESSION_DB
        LV.SESSION_DB = self.db

    def tearDown(self):
        LV.SESSION_DB = self._old
        self.tmp.cleanup()

    def test_follow_tools_survives_the_id_column(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = LV.follow_tools(idle_exit=0.2, poll=0.05)
        self.assertEqual(rc, 0, "follow_tools must be report-only and always return 0")
        out = buf.getvalue()
        self.assertIn("nmap -sV 198.51.100.1", out, "the real command was not shown")
        self.assertIn("HTTP/1.1 200 OK", out, "the response was not shown")
        self.assertIn("NOSE", out, "the session title did not yield a limb")

    def test_replay_tools_survives_it_too(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            LV.replay_tools(colour_on=False)
        self.assertIn("nmap -sV 198.51.100.1", buf.getvalue())

    def test_a_missing_database_is_reported_not_crashed(self):
        LV.SESSION_DB = pathlib.Path(self.tmp.name) / "nope.db"
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = LV.follow_tools(idle_exit=0.1, poll=0.05)
        self.assertEqual(rc, 0)
        self.assertIn("cannot read", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
