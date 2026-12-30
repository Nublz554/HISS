#!/usr/bin/env python3
"""Unit tests for record_store.py -- query-not-load, encounters-not-interactions."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import record_store as RS


class StoreTestCase(unittest.TestCase):
    """Each test gets its own store file so tests cannot leak into each other."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig = RS.STORE_FILE
        RS.STORE_FILE = Path(self._tmp.name) / "record_store.jsonl"

    def tearDown(self):
        RS.STORE_FILE = self._orig
        self._tmp.cleanup()


class TestEncounters(StoreTestCase):
    def test_encounter_in_scope(self):
        r = RS.record_encounter("192.0.2.101", "program-doc", True, "lab subnet")
        self.assertTrue(r.in_scope)
        self.assertFalse(r.touched)
        self.assertEqual(r.encounters, 1)

    def test_encounter_out_of_scope_is_allowed(self):
        # Noticing an out-of-scope host is the whole point -- it is awareness, not contact.
        r = RS.record_encounter("staging.acme.com", "program-doc", False, "excluded")
        self.assertFalse(r.in_scope)
        self.assertFalse(r.touched)

    def test_repeat_encounter_increments(self):
        RS.record_encounter("a.test", "doc", True)
        r = RS.record_encounter("a.test", "page-link", True)
        self.assertEqual(r.encounters, 2)

    def test_host_is_normalised(self):
        RS.record_encounter("https://Api.Acme.com:8443/x", "doc", True)
        self.assertIsNotNone(RS.lookup("api.acme.com"))

    def test_empty_host_rejected(self):
        with self.assertRaises(ValueError):
            RS.record_encounter("", "doc", True)


class TestInteractionRefusal(StoreTestCase):
    """The rule that makes this a memory rather than a violation log."""

    def test_interaction_allowed_for_in_scope(self):
        RS.record_encounter("192.0.2.101", "lab", True)
        r = RS.record_interaction("192.0.2.101", note="banner grab")
        self.assertTrue(r.touched)
        self.assertEqual(r.touch_count, 1)

    def test_interaction_refused_for_out_of_scope(self):
        RS.record_encounter("staging.acme.com", "program-doc", False, "excluded")
        with self.assertRaises(PermissionError) as ctx:
            RS.record_interaction("staging.acme.com", note="scanned anyway")
        self.assertIn("OUT OF SCOPE", str(ctx.exception))

    def test_interaction_refused_for_unknown_host(self):
        with self.assertRaises(PermissionError) as ctx:
            RS.record_interaction("never-seen.test")
        self.assertIn("no encounter on record", str(ctx.exception))

    def test_refusal_does_not_write(self):
        RS.record_encounter("staging.acme.com", "program-doc", False, "excluded")
        try:
            RS.record_interaction("staging.acme.com")
        except PermissionError:
            pass
        self.assertFalse(RS.lookup("staging.acme.com").touched)
        self.assertEqual(RS.lookup("staging.acme.com").touch_count, 0)

    def test_touch_count_accumulates(self):
        RS.record_encounter("192.0.2.101", "lab", True)
        RS.record_interaction("192.0.2.101")
        r = RS.record_interaction("192.0.2.101")
        self.assertEqual(r.touch_count, 2)


class TestQuery(StoreTestCase):
    def test_unknown_host_is_not_permission(self):
        msg = RS.have_i_seen("198.51.100.1")
        self.assertIn("not seen before", msg)
        self.assertIn("NOT permission", msg)

    def test_seen_host_answer_is_one_line(self):
        RS.record_encounter("192.0.2.101", "program-doc", True)
        msg = RS.have_i_seen("192.0.2.101")
        self.assertEqual(len(msg.splitlines()), 1)
        self.assertIn("in scope", msg)

    def test_out_of_scope_answer_is_explicit(self):
        RS.record_encounter("staging.acme.com", "program-doc", False)
        self.assertIn("OUT OF SCOPE", RS.have_i_seen("staging.acme.com"))

    def test_answer_reports_touched(self):
        RS.record_encounter("192.0.2.101", "lab", True)
        RS.record_interaction("192.0.2.101")
        self.assertIn("touched 1x", RS.have_i_seen("192.0.2.101"))

    def test_answer_reports_never_touched(self):
        RS.record_encounter("192.0.2.101", "lab", True)
        self.assertIn("never touched", RS.have_i_seen("192.0.2.101"))


class TestViews(StoreTestCase):
    def test_stats(self):
        RS.record_encounter("a", "doc", True)
        RS.record_encounter("b", "doc", False)
        RS.record_encounter("c", "doc", True)
        RS.record_interaction("a")
        s = RS.stats()
        self.assertEqual(s["total"], 3)
        self.assertEqual(s["in_scope"], 2)
        self.assertEqual(s["out_of_scope"], 1)
        self.assertEqual(s["touched"], 1)

    def test_out_of_scope_list(self):
        RS.record_encounter("a", "doc", True)
        RS.record_encounter("b", "doc", False)
        names = [r.host for r in RS.all_out_of_scope()]
        self.assertEqual(names, ["b"])

    def test_touched_list(self):
        RS.record_encounter("a", "doc", True)
        RS.record_encounter("b", "doc", True)
        RS.record_interaction("a")
        self.assertEqual([r.host for r in RS.touched_hosts()], ["a"])


class TestLogRobustness(StoreTestCase):
    def test_empty_store(self):
        self.assertEqual(RS.stats()["total"], 0)

    def test_corrupt_line_does_not_hide_the_rest(self):
        RS.record_encounter("a", "doc", True)
        with RS.STORE_FILE.open("a", encoding="utf-8") as fh:
            fh.write("{not json\n")
        RS.record_encounter("b", "doc", True)
        self.assertEqual(RS.stats()["total"], 2)

    def test_append_only(self):
        RS.record_encounter("a", "doc", True)
        first = RS.STORE_FILE.read_text(encoding="utf-8")
        RS.record_encounter("b", "doc", True)
        self.assertTrue(RS.STORE_FILE.read_text(encoding="utf-8").startswith(first))

    def test_orphan_interaction_is_surfaced_not_hidden(self):
        # Only reachable by hand-editing the log. It must not vanish silently.
        RS.STORE_FILE.write_text(
            json.dumps({"op": "interaction", "host": "ghost.test", "at": "2026-01-01T00:00:00Z"}) + "\n",
            encoding="utf-8")
        rec = RS.lookup("ghost.test")
        self.assertIsNotNone(rec)
        self.assertEqual(rec.source, "ORPHAN-INTERACTION")
        self.assertFalse(rec.in_scope)


if __name__ == "__main__":
    unittest.main(verbosity=2)