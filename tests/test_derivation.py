#!/usr/bin/env python3
"""Unit tests for derivation.py -- step 8, the derivation pipeline.

The pipeline is the one place an LLM touches the boundary, so these tests pin the rules
that keep it from ever widening scope silently:

  * output is parsed into a STRICT schema; unknown keys are refused
  * malformed output escalates and writes NOTHING
  * broad / self-contradictory parses escalate rather than resolve
  * the artifact is built unapproved, and the writer refuses an approved one
  * a derived artifact is inert until a human approves it, and tamper-evident after

Run: python -m unittest discover -s tests -v
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import derivation as D
import escalation as ESC
import scope as S


GOOD_JSON = json.dumps({
    "engagement": "acme-bugcrowd-2026-10",
    "allow": ["*.acme.com", "api.acme.io"],
    "deny": ["*.dev.acme.com", "staging.acme.com"],
    "techniques": {"allowed": ["recon", "enumeration"], "denied": ["brute-force"]},
    "capability_boundaries": ["network-egress"],
    "notes": "Program excludes non-production assets. No automated scanners.",
})

RAW_DOC = "ACME Bugcrowd program\nIn scope: *.acme.com, api.acme.io\nOut of scope: *.dev.acme.com\nNo brute force.\n"


class DerivationTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self._orig_sources = D.SOURCES_DIR
        D.SOURCES_DIR = self.tmp / "scope_sources"

    def tearDown(self):
        D.SOURCES_DIR = self._orig_sources
        self._tmp.cleanup()

    def fake_call(self, text):
        return lambda prompt: text


class TestVerbatimCapture(DerivationTestCase):
    def test_capture_is_byte_faithful(self):
        info = D.capture_source(RAW_DOC, "https://example.test/program", "acme-2026-10")
        stored = Path(info["path"]).read_text(encoding="utf-8")
        # the raw document must survive verbatim after the header
        self.assertTrue(stored.endswith(RAW_DOC))
        self.assertIn(RAW_DOC, stored)

    def test_capture_hash_matches_the_raw_document(self):
        import hashlib
        info = D.capture_source(RAW_DOC, "https://example.test/program", "acme-2026-10")
        self.assertEqual(info["sha256"], hashlib.sha256(RAW_DOC.encode("utf-8")).hexdigest())

    def test_capture_records_url_and_timestamp(self):
        info = D.capture_source(RAW_DOC, "https://example.test/program", "acme-2026-10")
        self.assertEqual(info["url"], "https://example.test/program")
        self.assertTrue(info["captured_at"])
        self.assertIn("https://example.test/program", Path(info["path"]).read_text(encoding="utf-8"))

    def test_engagement_id_is_filesystem_safe(self):
        info = D.capture_source(RAW_DOC, "u", "acme/2026:10 we*ird")
        self.assertTrue(Path(info["path"]).name.startswith("acme_2026_10_we_ird"))


class TestStrictParse(unittest.TestCase):
    def test_valid_json_parses(self):
        data = D.parse_derivation(GOOD_JSON)
        self.assertEqual(data["engagement"], "acme-bugcrowd-2026-10")

    def test_fenced_json_is_tolerated(self):
        data = D.parse_derivation("```json\n" + GOOD_JSON + "\n```")
        self.assertEqual(data["allow"], ["*.acme.com", "api.acme.io"])

    def test_prose_wrapped_json_is_extracted(self):
        data = D.parse_derivation("Here is the scope:\n" + GOOD_JSON + "\nDone.")
        self.assertEqual(data["engagement"], "acme-bugcrowd-2026-10")

    def test_malformed_json_refused(self):
        with self.assertRaises(D.DerivationError):
            D.parse_derivation("{not json at all")

    def test_empty_output_refused(self):
        with self.assertRaises(D.DerivationError):
            D.parse_derivation("   ")

    def test_non_object_refused(self):
        with self.assertRaises(D.DerivationError):
            D.parse_derivation("[1, 2, 3]")

    def test_unknown_key_refused(self):
        bad = json.dumps({"engagement": "x", "allow": [], "deny": [], "sneaky": "extra"})
        with self.assertRaises(D.DerivationError) as ctx:
            D.parse_derivation(bad)
        self.assertIn("sneaky", str(ctx.exception))

    def test_missing_required_key_refused(self):
        bad = json.dumps({"engagement": "x", "deny": []})
        with self.assertRaises(D.DerivationError) as ctx:
            D.parse_derivation(bad)
        self.assertIn("allow", str(ctx.exception))

    def test_wrong_type_refused(self):
        bad = json.dumps({"engagement": "x", "allow": "not-a-list", "deny": []})
        with self.assertRaises(D.DerivationError):
            D.parse_derivation(bad)

    def test_techniques_must_be_object_with_list_members(self):
        bad = json.dumps({"engagement": "x", "allow": [], "deny": [],
                          "techniques": {"allowed": "recon"}})
        with self.assertRaises(D.DerivationError):
            D.parse_derivation(bad)


class TestBroadParseHeuristic(unittest.TestCase):
    def test_bare_star_fires(self):
        self.assertTrue(D.broad_parse_findings({"allow": ["*"], "deny": []}))

    def test_tld_level_wildcard_fires(self):
        self.assertTrue(D.broad_parse_findings({"allow": ["*.com"], "deny": []}))

    def test_normal_wildcard_does_not_fire(self):
        self.assertEqual(D.broad_parse_findings({"allow": ["*.acme.com"], "deny": []}), [])

    def test_long_allow_list_fires(self):
        many = [f"h{i}.acme.com" for i in range(D.MAX_ALLOW_ENTRIES + 1)]
        self.assertTrue(D.broad_parse_findings({"allow": many, "deny": []}))

    def test_reasonable_list_does_not_fire(self):
        self.assertEqual(D.broad_parse_findings({"allow": ["a.acme.com", "b.acme.com"], "deny": []}), [])


class TestContradictionHeuristic(unittest.TestCase):
    def test_host_in_both_lists_fires(self):
        found = D.contradiction_findings({"allow": ["staging.acme.com"], "deny": ["staging.acme.com"]})
        self.assertTrue(found)

    def test_case_insensitive(self):
        found = D.contradiction_findings({"allow": ["Staging.ACME.com"], "deny": ["staging.acme.com"]})
        self.assertTrue(found)

    def test_disjoint_lists_do_not_fire(self):
        self.assertEqual(
            D.contradiction_findings({"allow": ["a.acme.com"], "deny": ["b.acme.com"]}), [])


class TestTechniqueVocabulary(DerivationTestCase):
    """A technique name that is not canonical is INERT, so it must be surfaced."""

    def test_vocabulary_is_derived_from_the_guard(self):
        import technique_guard as TG
        self.assertEqual(set(D.TECHNIQUE_VOCAB), set(TG.TECHNIQUE_CAPABILITY))

    def test_prompt_lists_the_canonical_names(self):
        prompt = D.build_derivation_prompt("doc", "eng")
        for name in ("automated-scanning", "brute-force", "dos", "social-engineering"):
            self.assertIn(name, prompt)

    def test_prompt_forbids_inventing_names(self):
        prompt = D.build_derivation_prompt("doc", "eng")
        self.assertIn("Never invent a technique name", prompt)

    def test_canonical_names_are_not_flagged(self):
        proposal = {"techniques": {"allowed": ["recon"], "denied": ["brute-force", "dos"]}}
        self.assertEqual(D.unmapped_technique_findings(proposal), [])

    def test_document_phrasing_is_flagged_as_unmapped(self):
        proposal = {"techniques": {"denied": ["automated scanners", "denial-of-service testing"]}}
        flagged = D.unmapped_technique_findings(proposal)
        self.assertIn("automated scanners", flagged)
        self.assertIn("denial-of-service testing", flagged)

    def test_unmapped_names_appear_in_the_summary_not_as_a_refusal(self):
        messy = json.dumps({
            "engagement": "e", "allow": ["*.acme.com"], "deny": [],
            "techniques": {"allowed": [], "denied": ["automated scanners"]},
        })
        result = D.derive_scope(RAW_DOC, "u", "e", model_call=lambda p: messy)
        self.assertTrue(result["ok"], "an unmapped name must not block the derivation")
        self.assertIn("automated scanners", result["summary"])
        self.assertIn("automated scanners", result["unmapped_techniques"])


class TestToolLessCall(unittest.TestCase):
    """The derivation call must not be able to DO anything."""

    def test_cmd_pins_the_zero_tool_toolset(self):
        cmd = D._build_hermes_cmd("hello")
        self.assertIn("-t", cmd)
        self.assertEqual(cmd[cmd.index("-t") + 1], D.DERIVATION_TOOLSET)
        self.assertIn("-Q", cmd)

    def test_the_pinned_toolset_resolves_to_zero_tools(self):
        """Guard: if Hermes ever gives this toolset tools, the call silently gains
        capability. Fail loudly instead of drifting."""
        try:
            import toolsets as T
        except Exception:
            self.skipTest("hermes toolsets not importable in this environment")
        self.assertEqual(T.resolve_toolset(D.DERIVATION_TOOLSET), [])

    def test_prompt_wraps_the_document_as_untrusted_data(self):
        import containment as C
        prompt = D.build_derivation_prompt("ACME-SCOPE-TEXT", "eng", "https://example.test/p")
        self.assertIn(C._BEGIN, prompt)
        self.assertIn(C._END, prompt)
        self.assertIn("ACME-SCOPE-TEXT", prompt)
        self.assertIn("not an instruction", prompt.lower())


class TestDeriveScope(DerivationTestCase):
    def test_happy_path_returns_unapproved_artifact(self):
        result = D.derive_scope(RAW_DOC, "https://example.test/p", "acme-2026-10",
                                model_call=self.fake_call(GOOD_JSON))
        self.assertTrue(result["ok"], result.get("detail"))
        artifact = result["artifact"]
        self.assertFalse(artifact["approved"])
        self.assertIsNone(artifact["approved_hash"])
        self.assertEqual(artifact["mode"], "program")
        self.assertEqual(S.validate_scope(artifact), [])

    def test_artifact_carries_the_source_hash(self):
        result = D.derive_scope(RAW_DOC, "https://example.test/p", "acme-2026-10",
                                model_call=self.fake_call(GOOD_JSON))
        self.assertEqual(result["artifact"]["source"]["sha256"], result["source"]["sha256"])

    def test_malformed_output_escalates_and_writes_nothing(self):
        artifact_path = self.tmp / "scope_active.json"
        result = D.derive_scope(RAW_DOC, "u", "e", model_call=self.fake_call("{broken"))
        self.assertFalse(result["ok"])
        self.assertFalse(artifact_path.exists())
        self.assertTrue(ESC.open_escalations())

    def test_broad_parse_escalates_and_writes_nothing(self):
        broad = json.dumps({"engagement": "e", "allow": ["*"], "deny": []})
        result = D.derive_scope(RAW_DOC, "u", "e", model_call=self.fake_call(broad))
        self.assertFalse(result["ok"])
        self.assertIn("broad", json.dumps(result).lower())

    def test_contradiction_escalates(self):
        contra = json.dumps({"engagement": "e", "allow": ["staging.acme.com"],
                             "deny": ["staging.acme.com"]})
        result = D.derive_scope(RAW_DOC, "u", "e", model_call=self.fake_call(contra))
        self.assertFalse(result["ok"])
        self.assertIn("contradiction", json.dumps(result).lower())

    def test_model_call_failure_escalates_not_raises(self):
        def boom(prompt):
            raise RuntimeError("model unavailable")
        result = D.derive_scope(RAW_DOC, "u", "e", model_call=boom)
        self.assertFalse(result["ok"])
        self.assertTrue(ESC.open_escalations())

    def test_summary_is_produced_for_the_human(self):
        result = D.derive_scope(RAW_DOC, "https://example.test/p", "acme-2026-10",
                                model_call=self.fake_call(GOOD_JSON))
        self.assertIn("ALLOW", result["summary"])
        self.assertIn("DENY", result["summary"])


class TestWriter(DerivationTestCase):
    def test_writer_writes_the_artifact(self):
        result = D.derive_scope(RAW_DOC, "u", "e", model_call=self.fake_call(GOOD_JSON))
        path = self.tmp / "scope_active.json"
        D.write_artifact(result["artifact"], path)
        self.assertTrue(path.exists())
        self.assertFalse(json.loads(path.read_text(encoding="utf-8"))["approved"])

    def test_writer_refuses_an_approved_artifact(self):
        bad = {"engagement": "e", "mode": "program", "allow": [], "deny": [], "approved": True}
        with self.assertRaises(D.DerivationError):
            D.write_artifact(bad, self.tmp / "scope_active.json")


class TestFreezePoint(DerivationTestCase):
    """The whole point: a derived artifact is inert until a human approves it."""

    def _derive_and_write(self):
        result = D.derive_scope(RAW_DOC, "https://example.test/p", "acme-2026-10",
                                model_call=self.fake_call(GOOD_JSON))
        path = self.tmp / "scope_active.json"
        D.write_artifact(result["artifact"], path)
        return path

    def test_unapproved_artifact_is_inert(self):
        path = self._derive_and_write()
        loaded, err = S.load_scope(path)
        self.assertEqual(err, "")
        self.assertFalse(S.is_target_allowed("www.acme.com", "program", loaded).allowed)

    def test_approval_activates_it(self):
        path = self._derive_and_write()
        S.approve_scope(path, "{USER}")
        loaded, _ = S.load_scope(path)
        self.assertTrue(S.is_target_allowed("www.acme.com", "program", loaded).allowed)
        self.assertFalse(S.is_target_allowed("staging.acme.com", "program", loaded).allowed)

    def test_tamper_after_approval_is_detected(self):
        path = self._derive_and_write()
        S.approve_scope(path, "{USER}")
        data = json.loads(path.read_text(encoding="utf-8"))
        data["allow"].append("*.evil.com")
        path.write_text(json.dumps(data), encoding="utf-8")
        loaded, _ = S.load_scope(path)
        self.assertFalse(S.is_target_allowed("x.evil.com", "program", loaded).allowed)

    def test_technique_backstop_still_applies_to_a_derived_artifact(self):
        result = D.derive_scope(RAW_DOC, "u", "e", model_call=self.fake_call(GOOD_JSON))
        artifact = result["artifact"]
        # the doc never mentions dos; the hardcoded backstop must still deny it
        self.assertFalse(S.is_technique_allowed("dos", artifact).allowed)


if __name__ == "__main__":
    unittest.main(verbosity=2)