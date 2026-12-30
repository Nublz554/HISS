#!/usr/bin/env python3
"""Unit tests for provenance.py -- the audit trail that protects the operator."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import provenance as P


SRC = {"url": "https://example.test/program/acme", "captured_at": "2026-10-03"}


class ProvTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig = P.PROVENANCE_FILE
        P.PROVENANCE_FILE = Path(self._tmp.name) / "provenance.jsonl"

    def tearDown(self):
        P.PROVENANCE_FILE = self._orig
        self._tmp.cleanup()

    def _auth(self, **over):
        kw = dict(engagement="acme-2026-10", target="www.acme.com", verdict="allow",
                  mode="program", rule="*.acme.com", scope_hash="a" * 64, source=SRC)
        kw.update(over)
        return P.authorize(**kw)


class TestAuthorize(ProvTestCase):
    def test_returns_auth_id(self):
        self.assertTrue(self._auth())

    def test_engagement_required(self):
        # An unattributed scan is not auditable, so it must not be recordable.
        with self.assertRaises(ValueError):
            self._auth(engagement="")

    def test_target_required(self):
        with self.assertRaises(ValueError):
            self._auth(target="")

    def test_verdict_validated(self):
        with self.assertRaises(ValueError):
            self._auth(verdict="probably-fine")

    def test_records_source_document(self):
        aid = self._auth()
        stmt = P.authorization_statement(aid)
        self.assertIn("https://example.test/program/acme", stmt)
        self.assertIn("2026-10-03", stmt)

    def test_statement_names_engagement_and_hash(self):
        stmt = P.authorization_statement(self._auth())
        self.assertIn("acme-2026-10", stmt)
        self.assertIn("a" * 16, stmt)

    def test_records_restrictions(self):
        aid = self._auth(techniques_denied=["dos"], capabilities_denied=["shell"])
        rec = [r for r in P._read_raw() if r.get("auth_id") == aid][0]
        self.assertEqual(rec["techniques_denied"], ["dos"])
        self.assertEqual(rec["capabilities_denied"], ["shell"])


class TestOutcome(ProvTestCase):
    def test_outcome_requires_authorization(self):
        # An outcome with no authorization is exactly the reconstruction we refuse.
        with self.assertRaises(KeyError):
            P.outcome("00000000-0000-0000-0000-000000000000", "completed")

    def test_outcome_after_authorize(self):
        aid = self._auth()
        P.outcome(aid, "completed", detail="banner grab")
        rows = P.chronology()
        self.assertEqual(rows[0]["status"], "completed")

    def test_status_validated(self):
        aid = self._auth()
        with self.assertRaises(ValueError):
            P.outcome(aid, "went-fine")

    def test_missing_outcome_is_reported_not_implied(self):
        self._auth()
        self.assertEqual(P.chronology()[0]["status"], "no outcome recorded")


class TestChain(ProvTestCase):
    def test_empty_chain_is_ok(self):
        ok, msg = P.verify_chain()
        self.assertTrue(ok)
        self.assertIn("empty", msg)

    def test_chain_intact_after_writes(self):
        aid = self._auth()
        P.outcome(aid, "completed")
        self._auth(target="api.acme.com")
        ok, msg = P.verify_chain()
        self.assertTrue(ok, msg)
        self.assertIn("3 records", msg)

    def test_first_record_links_to_genesis(self):
        self._auth()
        self.assertEqual(P._read_raw()[0]["prev_hash"], P.GENESIS)

    def test_each_record_links_to_predecessor(self):
        self._auth()
        self._auth(target="api.acme.com")
        recs = P._read_raw()
        self.assertEqual(recs[1]["prev_hash"], recs[0]["record_hash"])

    def test_content_edit_is_detected(self):
        self._auth(verdict="allow")
        recs = P._read_raw()
        recs[0]["verdict"] = "deny"          # rewrite history
        P.PROVENANCE_FILE.write_text(
            "\n".join(json.dumps(r, sort_keys=True) for r in recs) + "\n", encoding="utf-8")
        ok, msg = P.verify_chain()
        self.assertFalse(ok)
        self.assertIn("does not match its hash", msg)

    def test_removing_a_record_breaks_the_link(self):
        self._auth()
        self._auth(target="api.acme.com")
        self._auth(target="blog.acme.com")
        recs = P._read_raw()
        del recs[1]                           # drop the middle record
        P.PROVENANCE_FILE.write_text(
            "\n".join(json.dumps(r, sort_keys=True) for r in recs) + "\n", encoding="utf-8")
        ok, msg = P.verify_chain()
        self.assertFalse(ok)
        self.assertIn("does not link to its predecessor", msg)

    def test_corrupt_line_reported(self):
        self._auth()
        with P.PROVENANCE_FILE.open("a", encoding="utf-8") as fh:
            fh.write("{not json\n")
        ok, msg = P.verify_chain()
        self.assertFalse(ok)
        self.assertIn("not valid JSON", msg)


class TestReporting(ProvTestCase):
    def test_chronology_filters_by_engagement(self):
        self._auth(engagement="acme")
        self._auth(engagement="other", target="x.test")
        self.assertEqual(len(P.chronology("acme")), 1)

    def test_report_notes_intact_chain(self):
        aid = self._auth()
        P.outcome(aid, "completed")
        r = P.report()
        self.assertIn("INTACT", r)
        self.assertIn("www.acme.com", r)

    def test_report_notes_broken_chain(self):
        recs_json = P.PROVENANCE_FILE
        aid = self._auth()
        recs = P._read_raw()
        recs[0]["verdict"] = "deny"
        recs_json.write_text(json.dumps(recs[0], sort_keys=True) + "\n", encoding="utf-8")
        self.assertIn("BROKEN", P.report())

    def test_report_on_empty(self):
        self.assertIn("no authorizations", P.report())

    def test_statement_for_unknown_id(self):
        self.assertIn("no authorization found", P.authorization_statement("nope"))


if __name__ == "__main__":
    unittest.main(verbosity=2)