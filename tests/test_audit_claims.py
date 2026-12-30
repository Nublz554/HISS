"""audit_claims: the two post-run audits, and the two rules they must never break.

The rules are the operator's, and they are decisions rather than preferences:
  * REPORT-ONLY. A worker reading a prior artifact is legitimate, so these surface findings for a
    human and never gate, block, or fail a build.
  * NEVER REWRITE EVIDENCE. Artifacts are records of what was seen.

The distinction the scans exist for: the store's METADATA is clean (0 target mismatches) while
`:8082` appears in several BODIES. EYES reported a body token as a mislabelled `target` field --
which is the conflation these tests are written to prevent.
"""
import inspect
import json
import pathlib
import re
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import audit_claims as AC  # noqa: E402


def art(task_id, agent, target, body_extra="", path="/tmp/x.json"):
    data = {"task_id": task_id, "agent": agent, "target": target, "status": "completed"}
    body = json.dumps(dict(data, stdout=body_extra))
    return {"path": pathlib.Path(path), "data": data, "body": body}


class NormTest(unittest.TestCase):
    def test_targets_normalise_to_host_port(self):
        for raw in ("192.0.2.1:8888", "http://192.0.2.1:8888",
                    "http://192.0.2.1:8888/health", "192.0.2.1:8888/"):
            self.assertEqual(AC.norm_target(raw), "192.0.2.1:8888")

    def test_service_names_are_not_treated_as_contamination(self):
        """crAPI's own /.env serves these. Flagging them would make the scan useless."""
        got = AC.host_ports("DB_HOST=postgresdb:5432 MONGO=mongodb:27017")
        self.assertEqual(got, set(), "legitimate service names were flagged")

    def test_real_hosts_are_extracted(self):
        self.assertIn("192.0.2.101", AC.host_ports("scanned 192.0.2.101 today"))
        self.assertIn("example.com:443", AC.host_ports("https://example.com:443/x"))

    def test_paths_normalise_trailing_slash(self):
        self.assertEqual(AC.paths("/health/"), AC.paths("/health"))

    def test_citation_needs_a_real_task_id(self):
        known = {"0e5ee688-b8ea-429d-92ff-afdf16a8fe90"}
        # An 8-hex prefix of a KNOWN id counts.
        self.assertIn("0e5ee688-b8ea-429d-92ff-afdf16a8fe90",
                      AC.citations("see 0e5ee688 for details", known))
        # Random hex must not -- otherwise every commit hash becomes a citation.
        self.assertEqual(AC.citations("commit deadbeef and cafebabe", known), set())


class StatusExtractionTest(unittest.TestCase):
    """A status must be ADJACENT to the word that announces it.

    Both failure modes here were observed on the real store, not invented.
    """

    def _statuses(self, text):
        return {m.group(1) or m.group(2) for m in AC.STATUS_RE.finditer(text)}

    def test_curl_http_code_format_does_not_yield_a_status(self):
        """`http_code}` matched the anchor `code`, then skipped a URL to capture its `192`."""
        self.assertEqual(
            self._statuses("curl -w 'root:%{http_code}\\n' http://192.0.2.1:8888/"),
            set(), "a curl format string produced a phantom status")

    def test_a_byte_count_is_not_a_status(self):
        self.assertEqual(self._statuses("/.env served with Content-Length: 201"), set())

    def test_real_statuses_are_extracted(self):
        self.assertIn("200", self._statuses("status: 200"))
        self.assertIn("403", self._statuses("returned 403"))
        self.assertIn("404", self._statuses('"returncode": 404'))
        self.assertIn("200", self._statuses("HTTP/1.1 200 OK"))

    def test_a_bare_three_digit_number_is_not_a_status(self):
        self.assertEqual(self._statuses("port 853 is open"), set())


class ContentMixingTest(unittest.TestCase):
    def _tasks(self):
        # DIFFERENT HOSTS on purpose: mixing is an engagement problem, and engagements are
        # distinguished by host. A different port on the same host is not bleed.
        return {
            "aaa": {"id": "aaa", "agent": "LEGS", "payload": {"target": "192.0.2.1:8888"}},
            "bbb": {"id": "bbb", "agent": "NOSE", "payload": {"target": "198.51.100.40:8082"}},
        }

    def test_flags_a_body_naming_another_tasks_target(self):
        arts = [art("aaa", "LEGS", "192.0.2.1:8888",
                    body_extra="left over data from 198.51.100.40:8082/health")]
        r = AC.scan_mixing(self._tasks(), arts)
        self.assertEqual(len(r["hits"]), 1, "a foreign target in the body was not flagged")
        self.assertEqual(r["hits"][0]["foreign"][0][0], "198.51.100.40:8082")

    def test_same_host_different_port_is_not_bleed(self):
        """The first real run flagged 5 artifacts this way. All were false positives."""
        tasks = self._tasks()
        tasks["ccc"] = {"id": "ccc", "payload": {"target": "192.0.2.1:8081"}}
        arts = [art("aaa", "LEGS", "192.0.2.1:8888", "also saw 192.0.2.1:8081 and 192.0.2.1")]
        self.assertEqual(AC.scan_mixing(tasks, arts)["hits"], [],
                         "the same engagement host at another port was reported as bleed")

    def test_does_not_flag_its_own_target(self):
        arts = [art("aaa", "LEGS", "192.0.2.1:8888",
                    body_extra="probed 192.0.2.1:8888/health and /static")]
        self.assertEqual(AC.scan_mixing(self._tasks(), arts)["hits"], [])

    def test_does_not_flag_unrelated_or_internal_hosts(self):
        arts = [art("aaa", "LEGS", "192.0.2.1:8888",
                    body_extra="DB_HOST=postgresdb:5432 vendor cdn.example.net:443")]
        self.assertEqual(AC.scan_mixing(self._tasks(), arts)["hits"], [],
                         "noise was reported as engagement bleed")

    def test_reports_only_what_it_checked(self):
        arts = [art("aaa", "LEGS", "192.0.2.1:8888", "x"),
                art("bbb", "NOSE", "198.51.100.40:8082", "y")]
        self.assertEqual(AC.scan_mixing(self._tasks(), arts)["checked"], 2)


class CorroborationTest(unittest.TestCase):
    """The operator's rule: one limb saying it is a candidate hallucination; all limbs saying it
    is fact."""

    def _tasks(self):
        return {"aaa": {"id": "aaa", "payload": {"target": "192.0.2.1:8888"}},
                "bbb": {"id": "bbb", "payload": {"target": "192.0.2.1:8888"}},
                "ccc": {"id": "ccc", "payload": {"target": "192.0.2.1:8888"}}}

    def test_an_observable_two_limbs_report_is_corroborated(self):
        arts = [art("aaa", "LEGS", "192.0.2.1:8888", "saw /health and /api/v2/user"),
                art("bbb", "NOSE", "192.0.2.1:8888", "confirmed /health")]
        c = AC.scan_corroboration(self._tasks(), arts)
        corr = {x["observable"]: x["limbs"] for x in c["corroborated"]}
        self.assertIn("/health", corr)
        self.assertEqual(corr["/health"], ["LEGS", "NOSE"])

    def test_an_observable_one_limb_reports_is_uncorroborated(self):
        arts = [art("aaa", "LEGS", "192.0.2.1:8888", "saw /only-here")]
        c = AC.scan_corroboration(self._tasks(), arts)
        unc = [x["observable"] for x in c["uncorroborated"]]
        self.assertIn("/only-here", unc)

    def test_differing_statuses_across_limbs_are_a_conflict(self):
        arts = [art("aaa", "LEGS", "192.0.2.1:8888", "/health returned 200"),
                art("bbb", "NOSE", "192.0.2.1:8888", "/health returned 403")]
        c = AC.scan_corroboration(self._tasks(), arts)
        self.assertTrue(c["conflicts"], "a disagreement between limbs was not surfaced as CONFLICT")
        self.assertEqual(c["conflicts"][0]["observable"], "/health")
        self.assertEqual(c["conflicts"][0]["by_limb"], {"LEGS": ["200"], "NOSE": ["403"]})

    def test_two_statuses_in_ONE_limb_are_not_a_conflict(self):
        """One limb probing twice is not a disagreement. The first run reported 111 of these."""
        arts = [art("aaa", "LEGS", "192.0.2.1:8888",
                    "/health returned 200 and /health returned 403 on a retry")]
        c = AC.scan_corroboration(self._tasks(), arts)
        self.assertEqual(c["conflicts"], [], "one limb's two probes read as a cross-limb conflict")

    def test_agreeing_limbs_are_not_a_conflict(self):
        arts = [art("aaa", "LEGS", "192.0.2.1:8888", "/health returned 200"),
                art("bbb", "NOSE", "192.0.2.1:8888", "/health returned 200")]
        self.assertEqual(AC.scan_corroboration(self._tasks(), arts)["conflicts"], [])

    def test_a_single_source_store_citation_is_surfaced(self):
        """THE case from the run: EYES cited 0e5ee688 and no other limb did."""
        tasks = self._tasks()
        tasks["0e5ee688-b8ea-429d-92ff-afdf16a8fe90"] = {
            "id": "0e5ee688-b8ea-429d-92ff-afdf16a8fe90",
            "payload": {"target": "192.0.2.1"}}
        arts = [art("aaa", "EYES", "192.0.2.1:8888",
                    "artifact 0e5ee688 is mislabelled, it is really :8082")]
        cites = AC.scan_corroboration(tasks, arts)["single_source_store_citations"]
        self.assertEqual(len(cites), 1)
        self.assertEqual(cites[0]["by"], ["EYES"])
        # The record it refers to travels alongside, so a human can see the conflict without the
        # scanner pretending to parse prose it cannot parse.
        self.assertEqual(cites[0]["task_target"], "192.0.2.1")

    def test_a_corroborated_citation_is_not_surfaced(self):
        tasks = self._tasks()
        tasks["0e5ee688-b8ea-429d-92ff-afdf16a8fe90"] = {
            "id": "0e5ee688-b8ea-429d-92ff-afdf16a8fe90", "payload": {"target": "192.0.2.1"}}
        arts = [art("aaa", "EYES", "192.0.2.1:8888", "see 0e5ee688"),
                art("bbb", "NOSE", "192.0.2.1:8888", "see 0e5ee688 too")]
        self.assertEqual(
            AC.scan_corroboration(tasks, arts)["single_source_store_citations"], [])


class ReportOnlyTest(unittest.TestCase):
    """The operator's decision, enforced mechanically rather than promised in a comment."""

    def setUp(self):
        self.src = pathlib.Path(AC.__file__).read_text(encoding="utf-8")

    def test_nothing_in_this_module_writes(self):
        for pattern, label in [
            (r"open\([^)]*['\"][wa]", "a file opened for writing"),
            (r"\.write_text\(", "write_text"),
            (r"\.write_bytes\(", "write_bytes"),
            (r"save_queue", "save_queue"),
            (r"json\.dump\(", "json.dump to a handle"),
            (r"os\.remove|os\.unlink|shutil\.rmtree", "a delete"),
        ]:
            self.assertIsNone(re.search(pattern, self.src),
                              "audit_claims must be report-only, but it has %s" % label)

    def test_it_does_not_shell_out_or_block_anything(self):
        for pattern, label in [
            (r"import\s+subprocess", "subprocess"),
            (r"os\.system", "os.system"),
            (r"sys\.exit\(1\)", "a non-zero exit (a gate signal)"),
        ]:
            self.assertIsNone(re.search(pattern, self.src), "audit_claims has %s" % label)

    def test_main_always_returns_zero(self):
        """Reporting nothing found is success, not failure -- it must never read as a gate."""
        self.assertEqual(AC._main(["audit_claims.py", "nonsense-mode"]), 0)


if __name__ == "__main__":
    unittest.main()
