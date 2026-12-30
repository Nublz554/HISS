"""B22 -- the dispatch CLI must be able to select PROGRAM scope.

logic_orchestrator reads `task_payload.get("scope_mode") or "lab"`, and the CLI
built a payload with no `scope_mode` key at all. So every dispatch was checked
against the lab CIDR (192.0.2.0/24) and any Bugcrowd target came back
"outside the lab network". The enforcement was correct; the entry point could
not express the work it exists for.

These tests assert the contract at the payload boundary -- what the orchestrator
will actually enforce -- rather than reading the source, and they pin the safe
default: an operator who forgets `--mode` must land on the NARROWER
authorisation, never on a program's wildcard allow-list.
"""
import pathlib
import sys
import unittest
from unittest import mock

BASE = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

import logic_main  # noqa: E402


class TestDispatchScopeMode(unittest.TestCase):
    def setUp(self):
        self.captured = []
        self.core = {"agent_status": {"LEGS": "standby", "NOSE": "standby",
                                      "HANDS": "standby", "EYES": "standby"}}
        patches = [
            mock.patch.object(logic_main, "load_core_memory", return_value=self.core),
            mock.patch.object(logic_main, "save_core_memory"),
            mock.patch.object(logic_main, "_dispatch_requires_target", return_value=True),
            mock.patch.object(logic_main, "dispatch_to_agent",
                              side_effect=lambda agent, payload: self.captured.append(payload) or {}),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def test_scope_mode_is_present_in_the_payload(self):
        # The whole bug: the key must exist, or the orchestrator silently uses "lab".
        logic_main.handle_dispatch("LEGS", "recon the host", target="192.0.2.101")
        self.assertIn("scope_mode", self.captured[-1])

    def test_default_mode_is_lab(self):
        logic_main.handle_dispatch("LEGS", "recon the host", target="192.0.2.101")
        self.assertEqual(self.captured[-1]["scope_mode"], "lab")
        self.assertEqual(self.captured[-1]["scope"]["authorization"], "explicit_lab_only")

    def test_program_mode_reaches_the_payload(self):
        logic_main.handle_dispatch("LEGS", "recon the target",
                                   target="{CLIENT}.com", mode="program")
        payload = self.captured[-1]
        self.assertEqual(payload["scope_mode"], "program")
        self.assertEqual(payload["scope"]["authorization"], "explicit_program_scope")
        self.assertEqual(payload["target"], "{CLIENT}.com")

    def test_unknown_mode_is_refused_before_dispatch(self):
        ok = logic_main.handle_dispatch("LEGS", "recon", target="{CLIENT}.com",
                                        mode="free-for-all")
        self.assertFalse(ok)
        self.assertEqual(self.captured, [], "nothing may reach the orchestrator on a bad mode")

    def test_mode_is_normalised(self):
        logic_main.handle_dispatch("LEGS", "recon", target="{CLIENT}.com", mode=" PROGRAM ")
        self.assertEqual(self.captured[-1]["scope_mode"], "program")

    def test_unknown_agent_is_refused(self):
        ok = logic_main.handle_dispatch("FINGERS", "recon", target="{CLIENT}.com")
        self.assertFalse(ok)
        self.assertEqual(self.captured, [])


class TestFlagParsing(unittest.TestCase):
    def test_pop_flag_removes_both_tokens(self):
        args = ["LEGS", "recon", "the", "host", "--target", "{CLIENT}.com"]
        self.assertEqual(logic_main._pop_flag(args, "--target"), "{CLIENT}.com")
        self.assertEqual(args, ["LEGS", "recon", "the", "host"])

    def test_pop_flag_absent_returns_none(self):
        args = ["LEGS", "recon"]
        self.assertIsNone(logic_main._pop_flag(args, "--mode"))
        self.assertEqual(args, ["LEGS", "recon"])

    def test_pop_flag_without_value_exits(self):
        with self.assertRaises(SystemExit):
            logic_main._pop_flag(["LEGS", "--mode"], "--mode")


if __name__ == "__main__":
    unittest.main()