"""--db-scan: the local CVE database as serpent_search's primary CVE source.

The safety properties here mirror the NVD path's, because a local file is not a licence to
relax them:

  * the default path must not touch the network, and neither must --db-scan
  * an unreadable database must look UNAVAILABLE, never empty -- "no CVE matched" and "the DB
    was missing" becoming the same line is how false confidence starts
  * a structured CPE match and a keyword match are NOT the same evidence, and the provenance
    must say which one produced the candidate
  * nothing may be recorded as approved
"""
import json
import pathlib
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import serpent_search as SS  # noqa: E402

GAP = [{"capability": "sql-client", "kind": "cve", "query": "PostgreSQL", "for_service":
        "acme.test:5432 postgresql", "for_version": "13.4", "status": "pending",
        "provenance": None, "requires": "confirm applicability"}]

SCHEMA = """
CREATE TABLE cve (
  cve_id TEXT PRIMARY KEY, published TEXT, modified TEXT, vuln_status TEXT, severity TEXT,
  score REAL, vector TEXT, description TEXT, cwe TEXT, cpe_products TEXT, refs TEXT,
  kev INTEGER DEFAULT 0, kev_date_added TEXT, kev_due TEXT, kev_ransomware TEXT,
  epss REAL, epss_pct REAL, fetched_at TEXT
);
CREATE VIRTUAL TABLE cve_fts USING fts5(
  cve_id, description, cwe, cpe_products, content='cve', content_rowid='rowid');
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
"""


def make_db(path: pathlib.Path, rows, meta=None) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    for r in rows:
        conn.execute(
            "INSERT INTO cve (cve_id, published, severity, score, description, cpe_products, "
            "                 kev, epss) VALUES (?,?,?,?,?,?,?,?)",
            (r["cve_id"], r.get("published", "2026-01-01"), r.get("severity", "HIGH"),
             r.get("score", 7.5), r.get("description", ""), r.get("cpe_products", ""),
             r.get("kev", 0), r.get("epss")))
    conn.execute("INSERT INTO cve_fts(cve_fts) VALUES('rebuild')")
    for k, v in (meta or {}).items():
        conn.execute("INSERT INTO meta (key,value) VALUES (?,?)", (k, str(v)))
    conn.commit()
    conn.close()


class TestDbScanIsOffline(unittest.TestCase):

    def test_db_scan_never_touches_the_network(self):
        with mock.patch.object(SS.urllib.request, "urlopen",
                               side_effect=AssertionError("--db-scan must not use the network")):
            with tempfile.TemporaryDirectory() as d:
                with mock.patch.object(SS, "cve_db_path",
                                       lambda: pathlib.Path(d) / "missing.db"):
                    rows, log = SS.plan_db_scan(GAP)
        self.assertEqual(log["source"], "local-cve-db")
        self.assertTrue(rows)

    def test_db_scan_has_no_request_cap(self):
        """The NVD path is capped at 3. The local DB has no such budget and must not pretend
        to: a cap here would silently drop queries the operator asked for."""
        base = [{**GAP[0], "query": f"prod{i}"} for i in range(12)]
        with tempfile.TemporaryDirectory() as d:
            db = pathlib.Path(d) / "cve.db"
            make_db(db, [{"cve_id": "CVE-2026-0001", "description": "prod",
                          "cpe_products": "vendor:prod0"}])
            with mock.patch.object(SS, "cve_db_path", lambda: db):
                rows, log = SS.plan_db_scan(base)
        self.assertEqual(len(log["queries"]), 12, "every query must be attempted")


class TestUnavailableDbLooksUnavailable(unittest.TestCase):

    def test_missing_db_is_an_error_not_an_empty_result(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(SS, "cve_db_path",
                                   lambda: pathlib.Path(d) / "nope.db"):
                rows, log = SS.plan_db_scan(GAP)
        prov = rows[0]["provenance"]
        self.assertIn("error", prov, "a missing DB must be visible, not silently empty")
        self.assertIn("do not treat as empty", prov["trust"])
        self.assertIn("error", log["queries"][0])

    def test_no_match_is_recorded_as_a_note_not_an_error(self):
        with tempfile.TemporaryDirectory() as d:
            db = pathlib.Path(d) / "cve.db"
            make_db(db, [], meta={"built_at": "2026-10-21T00:00:00+00:00"})
            with mock.patch.object(SS, "cve_db_path", lambda: db):
                rows, log = SS.plan_db_scan(GAP)
        prov = rows[0]["provenance"]
        self.assertNotIn("error", prov)
        self.assertIn("no CVE matched", prov["note"])


class TestMatchesAreLabelled(unittest.TestCase):

    def test_a_structured_cpe_match_beats_a_keyword_hit(self):
        """Regression: a keyword-only lookup returned Splunk and Coolify for a PostgreSQL gap
        because the word appeared in their prose. The structured product list is stronger
        evidence and must be preferred when it has anything to say."""
        with tempfile.TemporaryDirectory() as d:
            db = pathlib.Path(d) / "cve.db"
            make_db(db, [
                {"cve_id": "CVE-2026-KEYWORD", "description": "mentions postgresql in prose",
                 "cpe_products": "splunk:splunk", "severity": "CRITICAL", "score": 9.9},
                {"cve_id": "CVE-2026-CPE", "description": "the real postgres one",
                 "cpe_products": "postgresql:postgresql", "severity": "HIGH", "score": 7.0},
            ])
            with mock.patch.object(SS, "cve_db_path", lambda: db):
                rows, _ = SS.plan_db_scan(GAP)
        cands = [r for r in rows if r.get("candidate")]
        self.assertEqual(len(cands), 1, "the CPE tier should have answered on its own")
        self.assertEqual(cands[0]["candidate"], "CVE-2026-CPE")
        self.assertEqual(cands[0]["provenance"]["match"], "cpe")

    def test_a_keyword_match_is_labelled_weaker(self):
        with tempfile.TemporaryDirectory() as d:
            db = pathlib.Path(d) / "cve.db"
            make_db(db, [{"cve_id": "CVE-2026-KW",
                          "description": "prose that says postgresql somewhere",
                          "cpe_products": "unrelated:thing"}])
            with mock.patch.object(SS, "cve_db_path", lambda: db):
                rows, _ = SS.plan_db_scan(GAP)
        cands = [r for r in rows if r.get("candidate")]
        self.assertEqual(cands[0]["provenance"]["match"], "keyword")
        self.assertIn("keyword match", cands[0]["provenance"]["trust"])

    def test_snapshot_age_travels_into_the_provenance(self):
        with tempfile.TemporaryDirectory() as d:
            db = pathlib.Path(d) / "cve.db"
            make_db(db, [{"cve_id": "CVE-2026-1", "description": "postgresql",
                          "cpe_products": "postgresql:postgresql"}],
                    meta={"built_at": "2026-10-21T20:52:35+00:00",
                          "published_min": "2025-10-21", "published_max": "2026-01-22"})
            with mock.patch.object(SS, "cve_db_path", lambda: db):
                rows, _ = SS.plan_db_scan(GAP)
        prov = [r for r in rows if r.get("candidate")][0]["provenance"]
        self.assertEqual(prov["snapshot_built_at"], "2026-10-21T20:52:35+00:00")
        self.assertEqual(prov["snapshot_window"], "2025-10-21..2026-01-22")

    def test_candidates_still_cannot_be_approved(self):
        with tempfile.TemporaryDirectory() as d:
            db = pathlib.Path(d) / "cve.db"
            make_db(db, [{"cve_id": "CVE-2026-2", "description": "postgresql",
                          "cpe_products": "postgresql:postgresql"}])
            with mock.patch.object(SS, "cve_db_path", lambda: db):
                rows, _ = SS.plan_db_scan(GAP)
        for r in rows:
            self.assertEqual(r["status"], "pending")
            self.assertTrue(r["requires"])


class TestOnlineFillsOnlyTheGaps(unittest.TestCase):

    def test_answered_queries_are_not_sent_to_nvd(self):
        """With --db-scan --online the NVD budget is for gaps only. Re-asking NVD what the
        local DB already answered would burn the 3-request cap for nothing."""
        answered = {**GAP[0], "candidate": "CVE-2026-X", "provenance": {"source": "local-cve-db"}}
        missed = {**GAP[0], "query": "nginx", "provenance":
                  {"source": "local-cve-db", "note": "no CVE matched this keyword"}}
        todo = SS._unanswered([answered, missed])
        self.assertEqual([t["query"] for t in todo], ["nginx"])
        for t in todo:
            self.assertIsNone(t["provenance"], "a gap is re-asked clean")


if __name__ == "__main__":
    unittest.main()
