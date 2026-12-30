"""B21 -- is the declared toolchain actually present on this host?"""
import json
import pathlib
import unittest

import tool_availability as TA

BASE = pathlib.Path(__file__).resolve().parent.parent
AGENTS = BASE / "agents"
ABSENT = "definitely_not_a_real_tool_xyz"


def load_cfg(name):
    return json.loads((AGENTS / name / "config.json").read_text(encoding="utf-8"))


class TestResolveTool(unittest.TestCase):
    def test_real_interpreter_resolves(self):
        r = TA.resolve_tool('python -c "print(1)"')
        self.assertTrue(r["available"], r)

    def test_absent_program_is_unavailable(self):
        r = TA.resolve_tool(f"{ABSENT} --flag")
        self.assertFalse(r["available"])
        self.assertIn("not on PATH", r["reason"])

    def test_interpreter_with_missing_script_is_unavailable(self):
        r = TA.resolve_tool("python3 /opt/spiderfoot/sf.py -m all -s example.com")
        self.assertFalse(r["available"])
        self.assertIn("/opt/spiderfoot/sf.py", r["reason"])

    def test_interpreter_dash_flag_is_not_treated_as_a_script(self):
        # `python -c "..."` must not be read as "python + script -c"
        r = TA.resolve_tool('python -c "print(1)"')
        self.assertTrue(r["available"])
        self.assertNotIn("script", r)

    def test_empty_command_reported_not_raised(self):
        r = TA.resolve_tool("")
        self.assertFalse(r["available"])

    def test_unparseable_command_reported_not_raised(self):
        r = TA.resolve_tool('python "unclosed')
        self.assertFalse(r["available"])
        self.assertIn("not parseable", r["reason"])


class TestRealAgentConfigs(unittest.TestCase):
    def test_eyes_parser_tools_resolve_to_existing_scripts(self):
        # B21 in reverse: a declared interpreter+script tool must resolve, and its
        # script must actually exist. custom_parsers and regex_extractor used to
        # point at paths/one-liners that were absent-or-broken here; they now point
        # at real scripts. Mirrors the LEGS philosophy -- installing a declared
        # tool must not be hardcoded as an absence.
        audit = TA.audit_agent_tools(load_cfg("EYES"))
        self.assertTrue(audit["custom_parsers"]["available"], audit["custom_parsers"])
        self.assertTrue(audit["regex_extractor"]["available"], audit["regex_extractor"])
        for name in ("custom_parsers", "regex_extractor"):
            script = audit[name].get("script")
            if script is not None:
                self.assertTrue(pathlib.Path(script).exists(), script)

    def test_hands_burp_entries_retired(self):
        # burpsuite_api / burp_collab pointed at /opt paths that never existed on
        # this host, and custom_payloads at another -- the board advertised a
        # toolchain it did not have. They are retired in favour of OSS
        # equivalents (dalfox, interactsh, inject.py). Assert the retirement
        # rather than a hardcoded absence: whether the replacements resolve
        # depends on what is installed, which the partition test below covers.
        audit = TA.audit_agent_tools(load_cfg("HANDS"))
        self.assertNotIn("burpsuite_api", audit)
        self.assertNotIn("burp_collab", audit)
        self.assertIn("dalfox", audit)
        self.assertIn("interactsh", audit)

    def test_hands_declared_tools_are_fully_partitioned(self):
        cfg = load_cfg("HANDS")
        audit = TA.audit_agent_tools(cfg)
        available, unavailable = TA.split_tools(cfg)
        self.assertEqual(sorted(available),
                         sorted(n for n, r in audit.items() if r["available"]))
        self.assertEqual(sorted(unavailable),
                         sorted(n for n, r in audit.items() if not r["available"]))
        for name in unavailable:
            self.assertTrue(audit[name]["reason"],
                            f"{name} reported unavailable with no reason")

    def test_every_declared_tool_uses_an_absolute_program_path(self):
        # The board must not depend on how its parent process was launched. A stale
        # PATH (Hermes started before the tools dirs were added to the user
        # PATH) made every bare-name tool resolve to None, so the board silently
        # reported its whole toolchain as absent. Absolute program paths make the
        # declared toolchain resolve regardless of the launching environment.
        for name in ("EYES", "HANDS", "LEGS", "NOSE"):
            cfg = load_cfg(name)
            for tool, spec in (cfg.get("tools") or {}).items():
                command = spec.get("command", "") if isinstance(spec, dict) else str(spec)
                prog = command.split(" ", 1)[0]
                self.assertTrue(
                    prog[1:3] == ":/" or prog.startswith("/"),
                    f"{name}.{tool} program is not an absolute path: {prog!r}",
                )

    def test_no_agent_config_points_at_a_linux_path(self):
        # The failure this whole module exists for: a config written for a Linux
        # range silently declaring a capability the Windows host does not have.
        for name in ("EYES", "HANDS", "LEGS", "NOSE"):
            cfg = load_cfg(name)
            for tool, spec in (cfg.get("tools") or {}).items():
                command = spec.get("command", "") if isinstance(spec, dict) else str(spec)
                self.assertNotIn("/opt/", command,
                                 f"{name}.{tool} points at a Linux path: {command}")
                self.assertFalse(command.startswith("python3 "),
                                 f"{name}.{tool} relies on a PATH-resolved python3: {command}")

    def test_legs_declared_tools_are_fully_partitioned(self):
        # Which LEGS tools resolve depends on what is actually installed on the
        # host, so assert the partition is consistent with the audit rather than
        # hardcoding an absence. Installing a declared tool must not break this.
        cfg = load_cfg("LEGS")
        audit = TA.audit_agent_tools(cfg)
        available, unavailable = TA.split_tools(cfg)
        self.assertEqual(sorted(available),
                         sorted(n for n, r in audit.items() if r["available"]))
        self.assertEqual(sorted(unavailable),
                         sorted(n for n, r in audit.items() if not r["available"]))
        for name in unavailable:
            self.assertTrue(audit[name]["reason"],
                            f"{name} reported unavailable with no reason")

    def test_split_tools_partitions_every_declared_tool(self):
        # Asserted against the CONFIG, not a hardcoded list: the property is "every declared
        # tool lands in exactly one bucket", and a fixed list made adding a tool a test edit.
        cfg = load_cfg("LEGS")
        available, unavailable = TA.split_tools(cfg)
        self.assertEqual(sorted(available + unavailable), sorted(cfg["tools"]))
        self.assertEqual(set(available) & set(unavailable), set())

    def test_tool_line_names_the_absent_tools(self):
        # Uses a synthetic config so the assertion does not depend on which real
        # tools happen to be installed on the host running the suite.
        cfg = {"tools": {
            "real": {"command": 'python -c "print(1)"'},
            "ghost": {"command": f"{ABSENT} -x"},
        }}
        line, note = TA.tool_line(cfg)
        self.assertIn("real", line)
        self.assertIn("ghost", note)
        self.assertIn("NOT present on this host", note)

    def test_tool_line_reports_none_present_when_nothing_resolves(self):
        cfg = {"tools": {"ghost": {"command": f"{ABSENT} -x"}}}
        line, note = TA.tool_line(cfg)
        self.assertEqual(line, "none present on this host")
        self.assertIn("ghost", note)

    def test_no_note_when_every_tool_resolves(self):
        cfg = {"tools": {"ok": {"command": 'python -c "print(1)"'}}}
        line, note = TA.tool_line(cfg)
        self.assertIn("ok", line)
        self.assertEqual(note, "")


if __name__ == "__main__":
    unittest.main()
