"""Contract tests for the finding-claim rules.

Each rule exists because a specific defect was recorded, so each test names the defect
it prevents. The point of these is not coverage -- it is that the four rules cannot be
weakened silently by a later edit.
"""
import importlib
import json
import os
import pathlib
import sys
import tempfile
import unittest

BASE = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))
sys.path.insert(0, str(BASE / "scripts"))

import findings_model as FM  # noqa: E402


def good(**over) -> dict:
    """A record that satisfies every rule, so each test can break exactly one thing."""
    f = {
        "id": "F-20261009-abcd",
        "title": "a claim",
        "target": "{CLIENT}.com",
        "vuln_class": "idor",
        "status": "candidate",
        "summary": "one line",
        "impact": {"claimed": "", "basis": "none", "evidence_ref": ""},
        "evidence": [],
        "replication": {"steps": ["step one", "step two"],
                        "expected_observation": "something observable",
                        "false_positive_looks_like": "how this could be wrong"},
        "scope": {"mode": "lab", "targets": ["192.0.2.101"],
                  "scope_hash": "", "checked_at": "2026-10-09T20:00:00+00:00"},
        "verified_by": "",
        "verified_at": "",
        "reported": {"submitted": False},
    }
    f.update(over)
    return f


def verified(**over) -> dict:
    base = dict(
        status="verified",
        verified_by="t1",
        verified_at="2026-10-09T21:00:00+00:00",
        impact={"claimed": "attacker reads another account's export",
                "basis": "demonstrated", "evidence_ref": "findings/HANDS/abc.json"},
        evidence=[{"kind": "artifact", "ref": "findings/HANDS/abc.json", "note": "request+response"}],
    )
    base.update(over)
    return good(**base)


class TestRule1Impact(unittest.TestCase):
    """The iRobot correction note, encoded: no impact from a status code."""

    def test_status_code_basis_is_refused(self):
        f = good(impact={"claimed": "the key grants access", "basis": "status-code",
                         "evidence_ref": ""})
        problems = FM.validate(f)
        self.assertTrue(any("R1" in p for p in problems), problems)
        self.assertEqual(FM.effective_status(f), FM.REFUSED)

    def test_demonstrated_impact_requires_an_evidence_ref(self):
        f = verified(impact={"claimed": "reads another account", "basis": "demonstrated",
                             "evidence_ref": ""})
        self.assertTrue(any("must name the evidence" in p for p in FM.validate(f)))

    def test_cannot_verify_without_demonstrated_impact(self):
        f = verified(impact={"claimed": "", "basis": "none", "evidence_ref": ""})
        problems = FM.validate(f)
        self.assertTrue(any("cannot be 'verified'" in p for p in problems), problems)


class TestRule2Verification(unittest.TestCase):
    def test_verified_requires_a_human_and_a_timestamp(self):
        self.assertTrue(any("verified_by" in p for p in FM.validate(verified(verified_by=""))))
        self.assertTrue(any("verified_at" in p for p in FM.validate(verified(verified_at=""))))

    def test_verified_requires_evidence(self):
        self.assertTrue(any("cite at least one" in p
                            for p in FM.validate(verified(evidence=[]))))

    def test_clean_verified_record_passes(self):
        self.assertEqual(FM.validate(verified()), [])
        self.assertEqual(FM.effective_status(verified()), "verified")


class TestRule3Replication(unittest.TestCase):
    def test_needs_two_steps(self):
        f = good(replication={"steps": ["only one"], "expected_observation": "x",
                              "false_positive_looks_like": "y"})
        self.assertTrue(any("two numbered" in p for p in FM.validate(f)))

    def test_needs_expected_observation(self):
        f = good(replication={"steps": ["a", "b"], "expected_observation": "",
                              "false_positive_looks_like": "y"})
        self.assertTrue(any("expected_observation" in p for p in FM.validate(f)))

    def test_needs_the_false_positive_case(self):
        f = good(replication={"steps": ["a", "b"], "expected_observation": "x",
                              "false_positive_looks_like": ""})
        self.assertTrue(any("false_positive_looks_like" in p for p in FM.validate(f)))


class TestRule4Scope(unittest.TestCase):
    def test_program_mode_requires_the_artifact_hash(self):
        f = good(scope={"mode": "program", "targets": ["{CLIENT}.com"], "scope_hash": "",
                        "checked_at": "2026-10-09T20:00:00+00:00"})
        self.assertTrue(any("artifact hash" in p for p in FM.validate(f)))

    def test_scope_needs_named_targets(self):
        f = good(scope={"mode": "lab", "targets": [], "scope_hash": "",
                        "checked_at": "2026-10-09T20:00:00+00:00"})
        self.assertTrue(any("scope.targets" in p for p in FM.validate(f)))

    def test_program_mode_with_hash_passes(self):
        f = good(scope={"mode": "program", "targets": ["{CLIENT}.com"],
                        "scope_hash": "deadbeef", "checked_at": "2026-10-09T20:00:00+00:00"})
        self.assertEqual(FM.validate(f), [])


class TestRule5Examples(unittest.TestCase):
    def test_an_example_may_not_be_verified(self):
        self.assertTrue(any("example" in p for p in FM.validate(verified(example=True))))

    def test_an_example_may_not_be_submitted(self):
        f = good(example=True, reported={"submitted": True, "bugcrowd_ref": "x"})
        self.assertTrue(any("submitted" in p for p in FM.validate(f)))

    def test_is_submittable_excludes_examples_and_the_unverified(self):
        self.assertTrue(FM.is_submittable(verified()))
        self.assertFalse(FM.is_submittable(good()))
        self.assertFalse(FM.is_submittable(verified(example=True)))
        self.assertFalse(FM.is_submittable(verified(reported={"submitted": True})))


class TestStore(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["HISS_FINDINGS_HOME"] = self.tmp.name
        importlib.reload(FM)

    def tearDown(self):
        os.environ.pop("HISS_FINDINGS_HOME", None)
        self.tmp.cleanup()
        importlib.reload(FM)

    def test_data_home_honours_the_override(self):
        self.assertEqual(str(FM.data_home()), self.tmp.name)

    def test_append_then_load_roundtrips(self):
        FM.append_claim(good())
        claims = FM.load_claims()
        self.assertEqual(len(claims), 1)
        self.assertEqual(claims[0]["id"], "F-20261009-abcd")
        self.assertIn("created_at", claims[0])

    def test_duplicate_id_is_refused_not_shadowed(self):
        FM.append_claim(good())
        with self.assertRaises(ValueError):
            FM.append_claim(good())

    def test_unparseable_line_is_reported_not_skipped(self):
        # A silently-skipped line is a gap in the record, which is unrecoverable.
        p = FM.claims_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text('{"id": "F-20261009-aaaa", "ok": true}\nnot json at all\n', encoding="utf-8")
        claims = FM.load_claims()
        self.assertEqual(len(claims), 2)
        self.assertEqual(FM.effective_status(claims[1]), FM.REFUSED)
        self.assertIn("line 2", claims[1]["notes"])

    def test_counts_includes_refused_and_examples(self):
        FM.append_claim(good(id="F-20261009-abcd"))
        FM.append_claim(verified(id="F-20261009-aaaa"))
        FM.append_claim(good(id="F-20261009-beef", example=True))
        tally = FM.counts(FM.load_claims())
        # The example is itself a candidate, so it counts in both buckets: a status bucket
        # and the separate example tally. Counts describe claims on file, not findings.
        self.assertEqual(tally["candidate"], 2)
        self.assertEqual(tally["verified"], 1)
        self.assertEqual(tally["example"], 1)

    def test_duplicate_ids_across_statuses_still_refused(self):
        # ids are the record key; a verified claim must not shadow a candidate of the same id
        FM.append_claim(good(id="F-20261009-cafe"))
        with self.assertRaises(ValueError):
            FM.append_claim(verified(id="F-20261009-cafe"))


class TestRender(unittest.TestCase):
    """The renderer must SHOW a refusal, not hide it."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["HISS_FINDINGS_HOME"] = self.tmp.name
        importlib.reload(FM)
        import build_dashboard
        importlib.reload(build_dashboard)
        self.bd = build_dashboard

    def tearDown(self):
        os.environ.pop("HISS_FINDINGS_HOME", None)
        self.tmp.cleanup()
        importlib.reload(FM)

    def test_refused_claim_is_rendered_with_its_reason(self):
        FM.append_claim(good(id="F-20261009-dead",
                             impact={"claimed": "x", "basis": "status-code", "evidence_ref": ""}))
        result = self.bd.render()
        index = (pathlib.Path(result["out_dir"]) / "index.html").read_text(encoding="utf-8")
        self.assertIn("Refused by the rules", index)
        self.assertIn("F-20261009-dead", index)
        detail = (pathlib.Path(result["out_dir"]) / "F-20261009-dead.html").read_text(encoding="utf-8")
        self.assertIn("R1", detail)

    def test_only_a_verified_claim_produces_a_report_draft(self):
        FM.append_claim(good(id="F-20261009-1111"))
        FM.append_claim(verified(id="F-20261009-2222"))
        result = self.bd.render()
        self.assertIn("F-20261009-2222.report.md", result["written"])
        self.assertNotIn("F-20261009-1111.report.md", result["written"])
        draft = (pathlib.Path(result["out_dir"]) / "F-20261009-2222.report.md").read_text(encoding="utf-8")
        self.assertIn("Steps to reproduce", draft)
        self.assertIn("attacker reads another account's export", draft)

    def test_unverified_claim_is_badged_unverified(self):
        FM.append_claim(good(id="F-20261009-3333"))
        result = self.bd.render()
        index = (pathlib.Path(result["out_dir"]) / "index.html").read_text(encoding="utf-8")
        self.assertIn("Unverified", index)

    def test_refused_example_still_surfaces_in_the_refused_section(self):
        # Quarantining an example that BREAKS A RULE would hide the refusal from the index,
        # which is the same failure mode as dropping the claim.
        FM.append_claim(good(id="F-20261009-e002", example=True,
                             impact={"claimed": "x", "basis": "status-code", "evidence_ref": ""}))
        result = self.bd.render()
        index = (pathlib.Path(result["out_dir"]) / "index.html").read_text(encoding="utf-8")
        self.assertIn("Refused by the rules", index)
        self.assertIn("F-20261009-e002", index)

    def test_no_refused_claim_means_no_refused_section(self):
        FM.append_claim(good(id="F-20261009-4444"))
        result = self.bd.render()
        index = (pathlib.Path(result["out_dir"]) / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("Refused by the rules", index)


class TestLiveTracker(unittest.TestCase):
    """The tracker must tie the three layers together and admit what it cannot tie."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["HISS_FINDINGS_HOME"] = self.tmp.name
        importlib.reload(FM)
        import build_dashboard
        importlib.reload(build_dashboard)
        self.bd = build_dashboard
        self.home = pathlib.Path(self.tmp.name)

    def tearDown(self):
        os.environ.pop("HISS_FINDINGS_HOME", None)
        self.tmp.cleanup()
        importlib.reload(FM)

    def _artifact(self, sub, name, text):
        p = self.home / sub / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        return p

    # ---- staleness: the check that would have caught a 7-hour-old render ----

    def test_a_store_newer_than_any_render_reports_stale(self):
        FM.append_claim(good(id="F-20261010-aaaa"))
        self.assertTrue(self.bd.staleness()["stale"],
                        "no render exists yet, so nothing can be current")

    def test_a_render_clears_staleness(self):
        FM.append_claim(good(id="F-20261010-bbbb"))
        self.bd.render()
        self.assertFalse(self.bd.staleness()["stale"], "a render has just happened")

    def test_the_page_says_fresh_after_rendering_and_names_both_times(self):
        FM.append_claim(good(id="F-20261010-cccc"))
        result = self.bd.render()
        index = (pathlib.Path(result["out_dir"]) / "index.html").read_text(encoding="utf-8")
        self.assertIn("FRESH", index)
        self.assertIn("store ", index)
        self.assertIn("rendered ", index)

    def test_a_claim_appended_after_the_render_is_reported_stale(self):
        """Two different questions, and conflating them is how the 7-hour gap hid.

        'Was the tracker behind when I looked?' -> the verdict returned by that render.
        'Is the page I am reading current?'     -> the line on the page.
        """
        FM.append_claim(good(id="F-20261010-0001"))
        first = self.bd.render()
        index = (pathlib.Path(first["out_dir"]) / "index.html").read_text(encoding="utf-8")
        self.assertIn("Tracker freshness", index)
        self.assertIn("FRESH", index)
        # The returned verdict is deliberately NOT asserted here: it answers "was the tracker
        # behind when this render started", and on a first-ever render there was no previous
        # render to be behind -- so it reports stale, correctly. The page answers a different
        # question and says FRESH, because the render that produced it has just happened.

        # Put the store strictly ahead of the render. A real append is used where possible,
        # but mtime ticks can TIE on a busy filesystem, which made this test pass alone and
        # fail inside the full suite -- so the ordering is forced rather than hoped for.
        far = 2_000_000_000.0
        os.utime(FM.claims_path(), (far, far))
        self.assertTrue(self.bd.staleness()["stale"], "the render is now behind the store")

        second = self.bd.render()      # the verdict must name the render that WAS behind
        self.assertTrue(second["stale"])
        index2 = (pathlib.Path(second["out_dir"]) / "index.html").read_text(encoding="utf-8")
        self.assertIn("STALE RENDER", index2,
                      "the store still claims to be newer, so the page says so too")

    # ---- linking the three layers ----

    def test_a_report_sharing_a_title_token_is_linked_with_its_rule(self):
        FM.append_claim(good(id="F-20261010-eeee", title="{CLIENT} Copilot: channel name"))
        self._artifact("reports", "copilot-channel-name-draft.md", "body")
        hits = self.bd.link_artifacts(FM.load_claims()[0], "reports")
        self.assertEqual(len(hits), 1)
        self.assertIn("copilot", hits[0]["rule"])
        self.assertTrue(hits[0]["path"].startswith("reports"))

    def test_an_unrelated_artifact_is_not_linked(self):
        FM.append_claim(good(id="F-20261010-ffff", title="{CLIENT} Copilot: channel name"))
        self._artifact("reports", "zzz-unrelated-thing.md", "body")
        self.assertEqual(self.bd.link_artifacts(FM.load_claims()[0], "reports"), [])

    def test_an_explicitly_named_artifact_wins_over_any_guess(self):
        claim = good(id="F-20261010-4444", title="{CLIENT} Copilot: channel name")
        claim["reports"] = ["oddly-named-xyz.md"]
        FM.append_claim(claim)
        self._artifact("reports", "oddly-named-xyz.md", "body")
        hits = self.bd.link_artifacts(FM.load_claims()[0], "reports")
        self.assertEqual(hits[0]["rule"], "named explicitly on the claim")

    def test_a_claim_id_inside_a_file_links_it(self):
        FM.append_claim(good(id="F-20261010-1111"))
        self._artifact("evidence", "session/whatever.json", '{"claim": "F-20261010-1111"}')
        hits = self.bd.link_artifacts(FM.load_claims()[0], "evidence")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["rule"], "claim id inside the file")

    def test_no_links_renders_an_explicit_none_recorded_not_a_blank(self):
        html_out = self.bd.linked_block("Path", [], "None recorded. No file could be tied.")
        self.assertIn("None recorded", html_out)
        self.assertNotIn("<table>", html_out)

    def test_the_index_lists_artifacts_no_claim_references(self):
        FM.append_claim(good(id="F-20261010-2222"))
        self._artifact("evidence", "orphan/some-lab-scan.json", "no claim mentions me")
        result = self.bd.render()
        index = (pathlib.Path(result["out_dir"]) / "index.html").read_text(encoding="utf-8")
        self.assertIn("no claim references it", index)
        self.assertIn("some-lab-scan.json", index)

    # ---- readiness, and the constraint that rendering mutates nothing but the dashboard ----

    def test_readiness_says_why_a_draft_is_withheld(self):
        FM.append_claim(good(id="F-20261010-0003"))
        FM.append_claim(good(id="F-20261010-0004", example=True))
        self.bd.render()
        out = pathlib.Path(FM.dashboard_dir())
        unverified = (out / "F-20261010-0003.html").read_text(encoding="utf-8")
        example = (out / "F-20261010-0004.html").read_text(encoding="utf-8")
        self.assertIn("Withheld: not verified", unverified)
        self.assertIn("Withheld: this record is an EXAMPLE", example)

    def test_rendering_does_not_touch_the_claim_store(self):
        FM.append_claim(good(id="F-20261010-3333"))
        store = FM.claims_path()
        before, mtime = store.read_bytes(), store.stat().st_mtime
        self.bd.render()
        self.bd.render()
        self.assertEqual(store.read_bytes(), before, "the store is append-only, not a render target")
        self.assertEqual(store.stat().st_mtime, mtime)


if __name__ == "__main__":
    unittest.main()
