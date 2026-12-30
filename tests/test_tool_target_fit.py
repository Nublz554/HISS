"""The tool/target-fit report is ADVISORY -- and it must never be mistaken for a gate.

`check_limb_tools` says "every declared tool resolves on this host". That is true and it is a
different claim from "this limb can do its job against this target shape": LEGS reported `amass`,
`subfinder` and `gau` on PATH yet inapplicable to a single RFC1918 address.

The capability-bounds check earlier in this project claimed to verify enforcement while being a
tautology. This one asserts nothing and says so in its own output line, which is why the tests below
mostly prove it CANNOT fail the board.
"""
import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import doctor  # noqa: E402


class BareIpTest(unittest.TestCase):
    def test_bare_ips_with_ports_and_schemes(self):
        for t in ("192.0.2.1", "192.0.2.1:8888", "http://192.0.2.1:8888/x", "8.8.8.8"):
            self.assertTrue(doctor._is_bare_ip(t), t)

    def test_domains_are_not_bare_ips(self):
        for t in ("example.com", "a.b.c.example.com", "http://example.com:443/"):
            self.assertFalse(doctor._is_bare_ip(t), t)

    def test_a_hostname_containing_numbers_is_not_an_ip(self):
        self.assertFalse(doctor._is_bare_ip("192.0.2.1.example.com"))

    def test_an_out_of_range_quad_is_not_an_ip(self):
        self.assertFalse(doctor._is_bare_ip("999.1.1.1"))


class ToolTargetFitTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(self.tmp.name)
        agents = root / "agents"
        (agents / "LEGS").mkdir(parents=True)
        (agents / "LEGS" / "config.json").write_text(json.dumps({
            "agent_name": "LEGS",
            "tools": {"amass": {"command": "C:/x/amass.exe -d {target}"},
                      "subfinder": {"command": "C:/x/subfinder.exe -d {target}"},
                      "curl": {"command": "C:/x/curl.exe {url}"}},
        }), encoding="utf-8")
        self.queue = root / "task_queue.json"

        self._old_agents, self._old_queue = doctor.AGENTS_DIR, doctor.QUEUE
        doctor.AGENTS_DIR = agents
        doctor.QUEUE = self.queue

    def tearDown(self):
        doctor.AGENTS_DIR, doctor.QUEUE = self._old_agents, self._old_queue
        self.tmp.cleanup()

    def _write_queue(self, target):
        self.queue.write_text(json.dumps({"version": "1.0", "tasks": [
            {"id": "t1", "agent": "LEGS", "payload": {"target": target}}]}), encoding="utf-8")

    def test_reports_domain_only_tools_against_a_bare_ip(self):
        self._write_queue("192.0.2.1:8888")
        ok, detail = doctor.check_tool_target_fit()
        self.assertTrue(ok)
        self.assertIn("LEGS.amass", detail)
        self.assertIn("LEGS.subfinder", detail)
        self.assertNotIn("LEGS.curl", detail, "curl works fine against an IP")

    def test_no_mismatch_reported_for_a_domain_target(self):
        self._write_queue("example.com")
        ok, detail = doctor.check_tool_target_fit()
        self.assertTrue(ok)
        self.assertIn("has a domain", detail)

    def test_no_target_is_reported_not_guessed(self):
        self.queue.write_text(json.dumps({"version": "1.0", "tasks": []}), encoding="utf-8")
        ok, detail = doctor.check_tool_target_fit()
        self.assertTrue(ok)
        self.assertIn("no current target", detail)

    def test_a_missing_queue_file_is_survivable(self):
        ok, detail = doctor.check_tool_target_fit()
        self.assertTrue(ok)

    # -- the advisory property, enforced -------------------------------------------

    def test_it_NEVER_fails_the_board(self):
        """Advisory means advisory. If this ever returns False it has become a gate."""
        for target in ("192.0.2.1:8888", "example.com", "", "999.1.1.1"):
            self._write_queue(target)
            self.assertTrue(doctor.check_tool_target_fit()[0],
                            "the advisory report failed the board for target %r" % target)

    def test_the_detail_line_says_it_is_advisory(self):
        self._write_queue("192.0.2.1:8888")
        self.assertIn("advisory", doctor.check_tool_target_fit()[1].lower())


if __name__ == "__main__":
    unittest.main()
