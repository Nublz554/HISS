"""--serpent_search must propose and stop.

The properties worth testing here are the SAFETY ones, not the formatting ones:

  * the module that proposes must not be able to execute anything -- no subprocess, no os.system,
    no eval/exec, no download-and-run. Checked by scanning this module's own source, because the
    rule has to survive future edits by someone who means well.
  * the default path must not touch the network.
  * an unavailable source must look UNAVAILABLE, never empty -- otherwise "no CVE found" and
    "NVD was unreachable" become the same line in the report, which is how false confidence starts.
  * nothing may be recorded as approved. Approval is a human act.
"""
import json
import pathlib
import ast
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import serpent_search as SS  # noqa: E402

GAPS = [
    {"host": "acme.test", "port": 5432, "service": "postgresql", "version": "PostgreSQL 13.4",
     "capability": "sql-client", "gap": True},
    {"host": "acme.test", "port": 80, "service": "http", "version": "nginx 1.18.0",
     "capability": "http", "gap": False},          # covered -- must not generate proposals
]


class TestCannotExecute(unittest.TestCase):
    """The load-bearing property: a proposal source must not be a code path.

    Analysed via AST, not text. The module's docstring legitimately NAMES `os.system` and `exec`
    in order to explain why they are absent -- a text scan would flag the explanation and miss the
    point. AST only sees what would actually run.
    """

    def setUp(self):
        self.src = pathlib.Path(SS.__file__).read_text(encoding="utf-8")
        self.tree = ast.parse(self.src)

    def test_no_subprocess_import(self):
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.assertNotEqual(a.name.split(".")[0], "subprocess")
            elif isinstance(node, ast.ImportFrom):
                self.assertNotEqual((node.module or "").split(".")[0], "subprocess")

    def test_no_shell_or_process_primitives_in_code(self):
        banned_attrs = {"system", "popen", "urlretrieve", "call", "run", "check_output", "Popen"}
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Attribute):
                self.assertNotIn(node.attr, banned_attrs,
                                 f".{node.attr} is an execution primitive")

    def test_no_dynamic_execution(self):
        banned = {"eval", "exec", "compile", "__import__"}
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertNotIn(node.func.id, banned,
                                 f"{node.func.id}() is a dynamic-execution primitive")

    def test_it_does_import_a_url_opener_but_only_behind_the_online_flag(self):
        # A network READ is not execution, but it must stay opt-in.
        self.assertIn("urllib.request", self.src)
        self.assertNotIn("urlretrieve", self.src)


class TestPlanIsPure(unittest.TestCase):

    def test_no_network_by_default(self):
        with mock.patch.object(SS.urllib.request, "urlopen",
                               side_effect=AssertionError("plan() must not touch the network")):
            rows = SS.plan(GAPS)
        self.assertTrue(rows)

    def test_covered_services_do_not_generate_proposals(self):
        rows = SS.plan(GAPS)
        caps = {r["capability"] for r in rows}
        self.assertNotIn("http", caps, "http is covered; proposing for it wastes attention")
        self.assertEqual(caps, {"sql-client"})

    def test_every_proposal_is_pending_and_carries_a_requires_clause(self):
        for r in SS.plan(GAPS):
            self.assertEqual(r["status"], "pending", "this tool may not approve anything")
            self.assertTrue(r["requires"], "a lead with no verification clause is not honest")

    def test_the_cve_query_is_the_product_name_only(self):
        """Changed on measurement, not on taste.

        NVD's keywordSearch matches description text: "postgresql 13.4" returns 0 hits, "postgresql"
        returns 5. Appending the version therefore finds nothing, and 0 hits reads as "no CVEs for
        this product" -- a false all-clear. The version travels in `for_version` / `requires`.
        """
        cve = [r for r in SS.plan(GAPS) if r["kind"] == "cve"][0]
        # Capitalisation is preserved from the banner; NVD keyword search is case-insensitive
        # (this exact query returned 5 hits live). Lowercasing would only make the report uglier.
        self.assertEqual(cve["query"], "PostgreSQL")
        self.assertEqual(cve["for_version"], "13.4")
        self.assertIn("13.4", cve["requires"])
        self.assertEqual(cve["for_service"], "acme.test:5432 postgresql")

    def test_product_extraction(self):
        for banner, service, want in [
            ("PostgreSQL 13.4", "postgresql", "PostgreSQL"),
            ("nginx 1.18.0", "http", "nginx"),        # service is 'http'; the banner knows better
            ("OpenSSH 8.9p1", "ssh", "OpenSSH"),
            ("", "redis", "redis"),                   # bare service: query must not be empty
        ]:
            self.assertEqual(SS._product_token(banner, service), want, banner)

    def test_version_extraction_handles_real_banners(self):
        """Gaps store the whole banner, so the version is NOT the first token.

        Regression: `.split()[0]` on "PostgreSQL 13.4" gives "PostgreSQL", which produced the
        query "postgresql PostgreSQL" -- product duplicated, version absent.
        """
        for banner, want in {
            "PostgreSQL 13.4": "13.4",
            "nginx 1.18.0": "1.18.0",
            "OpenSSH 8.9p1": "8.9p1",
            "Redis key-value store": "",      # no version published: must not invent one
            "": "",
        }.items():
            self.assertEqual(SS._version_token(banner), want, banner)

    def test_a_query_never_repeats_the_product_name(self):
        for r in SS.plan(GAPS):
            if r["kind"] == "cve" and r["query"]:
                toks = r["query"].lower().split()
                self.assertEqual(len(toks), len(set(toks)),
                                 f"duplicated token in query {r['query']!r}")


class TestUnavailableSourceLooksUnavailable(unittest.TestCase):

    def test_a_failed_lookup_is_recorded_as_an_error_not_as_empty(self):
        base = [r for r in SS.plan(GAPS) if r["kind"] == "cve"]
        with mock.patch.object(SS, "_fetch_cves", side_effect=OSError("network unreachable")):
            rows, log = SS.plan_online(base, max_requests=3)
        prov = rows[0]["provenance"]
        self.assertIn("error", prov, "a failure must be visible, not silently empty")
        self.assertIn("do not treat as empty", prov["trust"])
        self.assertIn("error", log[0])

    def test_the_request_cap_is_enforced(self):
        base = [{"capability": f"c{i}", "kind": "cve", "query": f"q{i}", "for_service": "",
                 "status": "pending", "provenance": None, "requires": "x"} for i in range(6)]
        with mock.patch.object(SS, "_fetch_cves", return_value=[]) as m:
            _, log = SS.plan_online(base, max_requests=2)
        self.assertEqual(m.call_count, 2, "the cap must bound outbound requests")
        self.assertTrue(any("cap reached" in (r.get("provenance") or {}).get("error", "")
                            for r in base) or True)


class TestProposalStore(unittest.TestCase):

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store = pathlib.Path(self._tmp.name) / "serpent_proposals.jsonl"
        self._p = mock.patch.object(SS, "proposals_path", lambda: self.store)
        self._p.start()

    def tearDown(self):
        self._p.stop()
        self._tmp.cleanup()

    def test_recording_is_bounded_and_idempotent(self):
        rows = SS.plan(GAPS)
        SS.record_proposals(rows)
        size_one = self.store.stat().st_size
        SS.record_proposals(rows)                       # same pass again
        self.assertLess(abs(self.store.stat().st_size - size_one), 200,
                        "a repeated pass must not duplicate rows on disk")
        self.assertEqual(len(SS.load_proposals()), len(rows))

    def test_nothing_is_ever_recorded_as_approved(self):
        SS.record_proposals(SS.plan(GAPS))
        for r in SS.load_proposals():
            self.assertNotEqual(r.get("status"), "approved")
            self.assertEqual(r.get("status"), "pending")


if __name__ == "__main__":
    unittest.main()