"""B9 -- the gated per-call tool execution path.

Every gate gets a test that proves it REFUSES. A gate with no refusal test is a
comment.
"""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import escalation
import rate_limiter
import tool_runner as TR

LAB = "192.0.2.10"      # inside scope.LAB_CIDRS (192.0.2.0/24)
OUT = "evil.example.com"   # not a lab target

TOOLS = {
    # present, takes a target, prints it
    "probe": {"command": 'python -c "print(\'{target}\')"'},
    # declares a linux path that does not exist here  -> B21
    "absent": {"command": "python /opt/nope/missing.py --target {target}"},
    # requires a parameter the caller will not supply -> fail closed
    "needs_var": {"command": 'python -c "print(\'{unprovided}\')"'},
    # renders fine with no parameters, but a target is still mandatory
    "slotless": {"command": 'python -c "print(1)"'},
}


class RunnerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="tools-"))
        # mkdtemp does not clean up after itself. Left unfixed this leaked one directory per test
        # invocation -- 1,931 of them were sitting in %LOCALAPPDATA%\Temp on 2026-10-28, each
        # holding one TESTER file, because nothing ever removed them.
        self.addCleanup(shutil.rmtree, self.tmp, True)
        agent = self.tmp / "TESTER"
        agent.mkdir(parents=True, exist_ok=True)
        (agent / "config.json").write_text(json.dumps({
            "agent_name": "TESTER",
            "description": "synthetic agent for the tool-runner tests",
            "tools": TOOLS,
            "memory_structure": {},
        }), encoding="utf-8")
        # a clean rate window per test; each test should not inherit the last one's
        rate_limiter.save_rate_state({})

    def _add_tool(self, name, command):
        cfg_path = self.tmp / "TESTER" / "config.json"
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        cfg.setdefault("tools", {})[name] = {"command": command}
        cfg_path.write_text(json.dumps(cfg), encoding="utf-8")

    # ---- gates ----

    def test_unknown_agent_refused(self):
        r = TR.plan("NOBODY", "probe", {"target": LAB}, config_dir=self.tmp)
        self.assertFalse(r["ok"])
        self.assertIn("unknown agent", r["error"])

    def test_unknown_tool_refused(self):
        r = TR.plan("TESTER", "nope", {"target": LAB}, config_dir=self.tmp)
        self.assertFalse(r["ok"])
        self.assertIn("does not declare", r["error"])

    def test_absent_tool_refused_before_anything_runs(self):
        r = TR.plan("TESTER", "absent", {"target": LAB}, config_dir=self.tmp)
        self.assertFalse(r["ok"])
        self.assertTrue(r["unavailable"])
        self.assertIn("/opt/nope/missing.py", r["error"])

    def test_missing_parameter_fails_closed(self):
        r = TR.plan("TESTER", "needs_var", {"target": LAB}, config_dir=self.tmp)
        self.assertFalse(r["ok"])
        self.assertIn("missing parameters", r["error"])
        self.assertIn("unprovided", r["error"])

    def test_missing_target_is_caught_as_a_missing_parameter(self):
        # `probe` interpolates {target}, so the render gate refuses first -- and with
        # the more precise message. The slot-less case is the next test.
        r = TR.plan("TESTER", "probe", {}, config_dir=self.tmp)
        self.assertFalse(r["ok"])
        self.assertIn("missing parameters", r["error"])
        self.assertIn("target", r["error"])

    def test_target_is_required_even_when_the_command_has_no_target_slot(self):
        r = TR.plan("TESTER", "slotless", {"target": "   "}, config_dir=self.tmp)
        self.assertFalse(r["ok"])
        self.assertIn("target is required", r["error"])

    def test_out_of_scope_target_refused_at_tool_call_time(self):
        r = TR.plan("TESTER", "probe", {"target": OUT}, config_dir=self.tmp)
        self.assertFalse(r["ok"])
        self.assertEqual(r["verdict"], "denied")
        self.assertIn("evil.example.com", r["command"])

    def test_open_escalation_on_the_host_refuses_the_call(self):
        esc = escalation.raise_escalation(
            "instruction-shaped-content", "test escalation", scope_key=LAB)
        try:
            r = TR.plan("TESTER", "probe", {"target": LAB}, config_dir=self.tmp)
            self.assertFalse(r["ok"])
            self.assertEqual(r["verdict"], "escalation")
        finally:
            escalation.clear_escalation(esc.id, "t1", "test cleanup")

    def test_rate_limit_refuses_the_second_call_in_the_same_second(self):
        first = TR.plan("TESTER", "probe", {"target": LAB}, config_dir=self.tmp)
        self.assertTrue(first["ok"], first)
        second = TR.plan("TESTER", "probe", {"target": LAB}, config_dir=self.tmp)
        self.assertFalse(second["ok"])
        self.assertEqual(second["verdict"], "rate_limited")

    # ---- the path that actually works ----

    def test_dry_run_renders_without_executing(self):
        r = TR.run("TESTER", "probe", {"target": LAB}, execute=False, config_dir=self.tmp)
        self.assertTrue(r["ok"])
        self.assertFalse(r["executed"])
        self.assertIn(LAB, r["command"])

    def test_happy_path_executes_and_returns_output(self):
        r = TR.run("TESTER", "probe", {"target": LAB}, config_dir=self.tmp)
        self.assertTrue(r["ok"], r)
        self.assertTrue(r["executed"])
        self.assertEqual(r["returncode"], 0)
        self.assertTrue(r["succeeded"])
        self.assertIn(LAB, r["stdout"])

    def test_timeout_kills_the_tool_instead_of_letting_it_run(self):
        # shell=True makes the direct child cmd.exe; killing only that leaves python
        # running and holding the pipes, so the call returns long after its deadline.
        # This test is the one that catches that.
        self._add_tool("sleeper", 'python -c "import time; time.sleep(30)"')
        started = time.monotonic()
        r = TR.run("TESTER", "sleeper", {"target": LAB}, timeout=2, config_dir=self.tmp)
        elapsed = time.monotonic() - started
        self.assertTrue(r["ok"], r)          # the gates allowed it; it just ran badly
        self.assertTrue(r["executed"])
        self.assertTrue(r["timed_out"])
        self.assertFalse(r["succeeded"])
        self.assertIn("timeout", r["error"])
        self.assertLess(elapsed, 15, f"timeout was not enforced: took {elapsed:.1f}s")

    def test_nonzero_exit_is_not_reported_as_a_gate_refusal(self):
        self._add_tool("fails", 'python -c "raise SystemExit(3)"')
        r = TR.run("TESTER", "fails", {"target": LAB}, config_dir=self.tmp)
        self.assertTrue(r["ok"], "a tool that ran badly was still ALLOWED")
        self.assertEqual(r["returncode"], 3)
        self.assertFalse(r["succeeded"])

    # ---- rendering ----

    def test_percent_brace_is_not_a_parameter(self):
        # curl's `%{http_code}` format syntax must survive untouched
        rendered = TR.render_command("curl -s -w '%{http_code}' {url}", {"url": "http://x"})
        self.assertEqual(rendered, "curl -s -w '%{http_code}' http://x")

    def test_unfilled_placeholder_raises_rather_than_reaching_a_shell(self):
        with self.assertRaises(TR.ToolCallRefused):
            TR.render_command("scan {target}", {})

    def test_rendered_command_carries_every_supplied_parameter(self):
        rendered = TR.render_command(
            "sqlmap -u {url} --threads {threads}", {"url": "http://t", "threads": 4})
        self.assertEqual(rendered, "sqlmap -u http://t --threads 4")


class ParameterInjectionTest(unittest.TestCase):
    """A parameter value must never be able to add to the command.

    The tool, the agent and the target are gated; the ARGUMENTS are the part a
    caller (or a model choosing its own --param values) controls. Before
    `quote_param` existed a value containing `&` started a second command and the
    call still reported ok=True / succeeded=True -- `shell=True` with a raw
    substitution.
    """

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="hiss-inj-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)  # 1,069 of these had leaked
        agent = self.tmp / "TESTER"
        agent.mkdir(parents=True, exist_ok=True)
        (agent / "config.json").write_text(json.dumps({
            "agent_name": "TESTER",
            "description": "synthetic agent for the injection tests",
            "tools": {"echoer": {"command": "echo {v}"}},
            "memory_structure": {},
        }), encoding="utf-8")
        rate_limiter.save_rate_state({})

    def test_a_metacharacter_value_is_quoted_as_one_argument(self):
        rendered = TR.render_command("echo {v}", {"v": "a & echo PWNED"})
        self.assertEqual(rendered, f"echo {TR.quote_param('a & echo PWNED')}")
        self.assertNotEqual(rendered, "echo a & echo PWNED")

    def test_a_benign_value_is_left_byte_identical(self):
        # The guard must not reformat ordinary arguments -- that is what keeps
        # every pre-existing template and test valid. A hostname, URL or integer
        # cannot break out, so it renders exactly as before.
        for benign in ("192.0.2.10", "http://target.local/path?a=1", "4", ".", "example.com"):
            self.assertEqual(TR.render_command("x {v}", {"v": benign}), f"x {benign}")

    def test_embedded_double_quote_cannot_escape_the_quoting(self):
        # A `"` inside the value would otherwise close the wrapper early and let
        # the rest of the value run. Measured: doubling it is what closes this.
        rendered = TR.render_command("echo {v}", {"v": 'a" & echo PWNED & "'})
        self.assertNotIn('"a" &', rendered)

    def test_cmd_variable_expansion_is_refused_not_quoted(self):
        # `%NAME%` expands even INSIDE double quotes, so quoting cannot help.
        with self.assertRaises(TR.ToolCallRefused):
            TR.render_command("echo {v}", {"v": "%USERNAME%"})

    def test_cmd_expansion_modifier_forms_are_refused(self):
        # A red-team found the first version of this guard was bypassable: it
        # only refused `%NAME%`, but cmd also expands `%NAME:~0,9%` and
        # `%NAME:old=new%`, and those performed command execution when the named
        # variable held a payload. Every expansion form must be refused.
        for v in ("%USERNAME:~0,1%", "%OS:Windows=INJ%", "%PATH:~0,9%"):
            with self.assertRaises(TR.ToolCallRefused, msg=v):
                TR.render_command("echo {v}", {"v": v})

    def test_percent_encoding_survives_end_to_end(self):
        # `%20` / `%2F%2F` are ordinary URL escapes, not expansions, and must
        # still reach the tool byte-for-byte. Asserted by RUNNING it, because the
        # rendered form is caret-escaped and would not match the input literally.
        for enc in ("a%20b", "%2F%2F", "%41", "http://h/a%20b%2Fc"):
            rendered = TR.render_command("echo {v}", {"v": enc})
            p = subprocess.run(rendered, shell=True, capture_output=True, text=True, timeout=30)
            self.assertEqual((p.stdout or "").strip(), enc, f"rendered as {rendered!r}")

    def test_a_percent_value_is_left_unquoted_and_caret_escaped(self):
        # `^` does not escape inside double quotes, so quoting a '%' value would
        # be worse than useless -- it would disable the only working escape.
        rendered = TR.render_command("echo {v}", {"v": "a%20b"})
        self.assertNotIn('"', rendered)
        self.assertIn("^%", rendered)

    def test_percent_with_whitespace_is_refused(self):
        # Whitespace needs quoting, '%' needs unquoted caret-escaping: the two
        # cannot coexist, so the value is refused rather than guessed at.
        with self.assertRaises(TR.ToolCallRefused):
            TR.render_command("echo {v}", {"v": "a b%20c"})

    def test_control_characters_are_refused(self):
        with self.assertRaises(TR.ToolCallRefused):
            TR.render_command("echo {v}", {"v": "a\nb"})

    def test_execution_cannot_be_hijacked_into_a_second_command(self):
        # The real proof: run it. If the value escaped the quoting, cmd.exe runs
        # `echo 1> marker` and the file appears.
        marker = self.tmp / "PWNED_BY_PARAM.txt"
        r = TR.run("TESTER", "echoer", {"target": LAB, "v": f"x & echo 1> {marker}"},
                   config_dir=self.tmp)
        self.assertFalse(marker.exists(),
                         "a parameter value executed as a second command")
        self.assertTrue(r["ok"], r)


if __name__ == "__main__":
    unittest.main()
