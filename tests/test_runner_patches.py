"""Regression tests for the D1/D2/D7/D9/D11 patches.

Each test names the defect it pins so a future edit that reintroduces the bug fails here
instead of in a live run:

  D1  a timed-out worker still leaves its partial output (no more total loss)
  D2  a limb's wall clock comes from its own config, not one global cap
  D7  the derivation document is passed by file, not as an argv element
  D9  a DNS failure and a refused connection are named apart, and a bad name fails fast
  D11 NOSE's ffuf auto-calibrates instead of hardcoding one target's catch-all size
"""
import importlib
import json
import os
import pathlib
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import agent_runner as AR          # noqa: E402
import derivation as D             # noqa: E402


class TestD1PartialOutputOnTimeout(unittest.TestCase):
    """D1: a timeout used to return stdout="" -- 900s of work discarded."""

    def test_tail_keeps_the_end_and_marks_elision(self):
        out = AR._tail("x" * 10000, 8000)
        self.assertTrue(out.endswith("x" * 8000), "the useful end must survive")
        self.assertIn("elided", out, "truncation must be visible, not silent")

    def test_tail_short_input_is_unchanged(self):
        self.assertEqual(AR._tail("abc", 8000), "abc")

    def test_timeout_is_flagged_truncated(self):
        exc = subprocess.TimeoutExpired("hermes", 900)
        with mock.patch.object(AR, "_run_worker", side_effect=exc):
            r = AR.execute_with_hermes("some/model", "prompt")
        self.assertFalse(r["success"])
        self.assertTrue(r["truncated"], "a timeout must be marked truncated")
        self.assertIn("TIMEOUT", r["stderr"])
        self.assertIn("log_path", r, "the on-disk partial log must be reported")


class TestD2PerLimbTimeout(unittest.TestCase):
    """D2: one global 900s cap could not fit NOSE's own tool budgets."""

    def test_max_seconds_is_read_from_the_limb_config(self):
        # conftest isolates AGENTS_DIR to a temp dir; write a config there so this
        # exercises the reader itself rather than the shipped values.
        cfg_dir = Path(AR.AGENTS_DIR) / "NOSE"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        (cfg_dir / "config.json").write_text(json.dumps({"max_seconds": 1800}))
        self.assertEqual(AR._agent_max_seconds("NOSE"), 1800)

    def test_unknown_agent_has_no_ceiling(self):
        self.assertIsNone(AR._agent_max_seconds("NO_SUCH_LIMB"))

    def test_shipped_limb_ceilings(self):
        # read the REAL repo configs, bypassing the isolated AGENTS_DIR.
        expect = {"NOSE": 1800, "LEGS": 1800, "HANDS": 1200, "EYES": 900}
        for limb, secs in expect.items():
            cfg = json.loads((ROOT / "agents" / limb / "config.json").read_text())
            self.assertEqual(cfg.get("max_seconds"), secs, limb)

    def test_nose_ceiling_exceeds_its_own_tool_budgets(self):
        cfg = json.loads((ROOT / "agents" / "NOSE" / "config.json").read_text())
        budgets = sum(int(t.get("timeout", 0)) for t in cfg["tools"].values()
                      if isinstance(t, dict))
        self.assertGreater(cfg["max_seconds"], budgets,
                           "the limb ceiling must exceed the sum of its tool timeouts")


class TestD7QueryFile(unittest.TestCase):
    """D7: a >32KB brief hit the Windows argv cap and silently failed derivation."""

    def test_cmd_passes_a_file_not_the_text(self):
        cmd = D._build_hermes_cmd("somepath.txt")
        self.assertIn("--query-file", cmd)
        self.assertNotIn("-q", cmd, "argv must no longer carry the document")
        self.assertEqual(cmd[cmd.index("--query-file") + 1], "somepath.txt")

    def test_large_brief_roundtrips_through_the_file(self):
        big = "A" * 40000          # well past the ~32KB CreateProcess ceiling
        path = D._write_query_file(big)
        try:
            self.assertTrue(os.path.exists(path))
            self.assertEqual(Path(path).read_text(encoding="utf-8"), big)
        finally:
            os.unlink(path)

    def test_the_model_call_cleans_up_its_temp_file(self):
        seen = {}

        def fake_run(cmd, **kw):
            seen["path"] = cmd[cmd.index("--query-file") + 1]
            self.assertTrue(os.path.exists(seen["path"]), "file must exist while running")
            return subprocess.CompletedProcess(cmd, 0, stdout="{}", stderr="")

        with mock.patch.object(D.subprocess, "run", side_effect=fake_run):
            D._default_model_call("hello")
        self.assertFalse(os.path.exists(seen["path"]), "temp file must be removed after")


class TestD9TargetResolution(unittest.TestCase):
    """D9: bad name vs refused connection collapsed into one opaque error."""

    def test_dns_and_connection_are_named_apart(self):
        self.assertIn("dns-failure", AR._network_failure("", "[Errno 11001] getaddrinfo failed"))
        self.assertIn("connection-failure", AR._network_failure("", "Connection refused"))
        self.assertIsNone(AR._network_failure("all fine here", ""))

    def test_ip_literals_never_need_resolution(self):
        self.assertTrue(AR._is_ip("192.0.2.1"))
        self.assertTrue(AR._is_ip("::1"))
        self.assertFalse(AR._is_ip("example.com"))
        # A literal IP skips the lookup entirely -- safe to call with no network.
        self.assertIsNone(AR._target_resolution_error("http://192.0.2.1:8081/login.php"))

    def test_host_extraction_handles_urls_and_ports(self):
        self.assertEqual(AR._target_host("http://192.0.2.1:8081/login.php"), "192.0.2.1")
        self.assertEqual(AR._target_host("https://a.{CLIENT}.com/api"), "a.{CLIENT}.com")
        self.assertEqual(AR._target_host("example.com:443"), "example.com")
        self.assertEqual(AR._target_host("user@host.example/x"), "host.example")

    def test_skip_flag_bypasses_the_lookup(self):
        self.assertIsNone(
            AR._target_resolution_error("host.invalid", {"skip_resolve_check": True}))


class TestD11FfufMatcher(unittest.TestCase):
    """D11: the matcher caught Juice Shop's 9,393-byte catch-all as a hit."""

    def test_ffuf_auto_calibrates(self):
        cfg = json.loads((ROOT / "agents" / "NOSE" / "config.json").read_text())
        cmd = cfg["tools"]["ffuf"]["command"]
        self.assertIn("-ac", cmd,
                      "-ac auto-calibrates the target's catch-all response")

    def test_ffuf_does_not_hardcode_one_targets_size(self):
        cfg = json.loads((ROOT / "agents" / "NOSE" / "config.json").read_text())
        self.assertNotIn("-fs 9393", cfg["tools"]["ffuf"]["command"],
                         "a size filter pinned to Juice Shop breaks every other target")


if __name__ == "__main__":
    unittest.main()
