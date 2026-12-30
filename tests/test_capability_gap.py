"""Capability gap analysis: a nearby tool must NOT count as coverage.

The failure this guards against is a report that looks reassuring and is wrong -- concluding the
board can handle PostgreSQL because sqlmap is declared. sqlmap does SQL *injection*; it does not
connect to and query a database. Those are different capabilities and the second is a real gap.
"""
import importlib
import json
import os
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))


class TestCapabilityGap(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["HISS_FINDINGS_HOME"] = self.tmp.name
        import findings_model as FM
        importlib.reload(FM)
        import capability_gap as C
        importlib.reload(C)
        self.C = C
        self.FM = FM

    def tearDown(self):
        os.environ.pop("HISS_FINDINGS_HOME", None)
        self.tmp.cleanup()

    # ---- the mapping is precise, which is the whole point ----

    def test_web_services_are_covered_by_declared_tools(self):
        rows = self.C.assess([{"service": "http", "port": 80}])
        self.assertFalse(rows[0]["gap"])
        self.assertTrue(rows[0]["covered_by"], "http is handled by the web toolchain")

    def test_a_database_is_a_gap_even_though_sqlmap_is_declared(self):
        rows = self.C.assess([{"service": "postgresql", "port": 5432}])
        self.assertEqual(rows[0]["capability"], "sql-client")
        self.assertTrue(rows[0]["gap"], "an injection tool is not a database client")
        self.assertEqual(rows[0]["covered_by"], [])

    def test_ssh_and_smb_and_redis_are_gaps(self):
        for svc in ("ssh", "microsoft-ds", "redis"):
            row = self.C.assess([{"service": svc}])[0]
            self.assertTrue(row["gap"], f"{svc} should be an uncovered capability")

    def test_an_unknown_service_is_reported_as_unknown_not_as_fine(self):
        row = self.C.assess([{"service": "wat"}])[0]
        self.assertEqual(row["capability"], "unknown")
        self.assertTrue(row["gap"], "an unknown service must not read as covered")

    def test_nmap_is_declared_so_service_detection_is_not_a_gap(self):
        declared = self.C.declared_tools()
        self.assertIn("nmap", declared)
        rows = self.C.assess([{"service": "http"}])
        self.assertFalse(rows[0]["gap"])

    # ---- parsing ----

    def test_parse_nmap_keeps_open_ports_and_drops_the_rest(self):
        text = ("PORT     STATE    SERVICE    VERSION\n"
                "22/tcp   open     ssh        OpenSSH 8.9\n"
                "80/tcp   closed   http       nginx\n"
                "5432/tcp open     postgresql PostgreSQL DB 16.3\n"
                "Starting Nmap 7.92 ( https://nmap.org )\n")
        rows = self.C.parse_nmap(text, host="h.test")
        self.assertEqual([r["port"] for r in rows], [22, 5432])
        self.assertEqual(rows[1]["service"], "postgresql")
        self.assertEqual(rows[1]["version"], "PostgreSQL DB 16.3")
        self.assertEqual(rows[0]["host"], "h.test")

    # ---- where the gaps go ----

    def test_only_gaps_are_recorded_and_they_land_in_the_data_home(self):
        rows = self.C.assess([{"service": "http"}, {"service": "postgresql"}])
        n = self.C.record(rows)
        self.assertEqual(n, 1, "the covered http service is not a gap")
        p = self.C.gaps_path()
        self.assertEqual(p.parent, pathlib.Path(self.tmp.name))
        self.assertNotIn("OneDrive", str(p))
        saved = self.C.load_gaps()
        self.assertEqual(len(saved), 1)
        self.assertEqual(saved[0]["capability"], "sql-client")

    def test_recording_nothing_writes_nothing(self):
        self.assertEqual(self.C.record(self.C.assess([{"service": "http"}])), 0)
        self.assertFalse(self.C.gaps_path().exists())


if __name__ == "__main__":
    unittest.main()