"""A scope refusal caused by an omitted `--mode` must SAY so, and must not wedge the target.

Observed live 2026-10-10: a dispatch to the Aiven CTF sandbox omitted `--mode program`, so it was
checked against the lab CIDR and refused. That refusal raised a host-scoped escalation, and
escalations are evaluated BEFORE the scope check -- so the correct re-dispatch, with the flag,
was blocked by the wreckage of the first attempt. The target stayed wedged until a human cleared
it. The enforcement was right; the message and the side effect were not.
"""
import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import logic_orchestrator as LO  # noqa: E402
import scope as S  # noqa: E402


class TestModeHint(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.art = pathlib.Path(self.tmp.name) / "scope_active.json"
        self._orig = S.ARTIFACT_PATH
        S.ARTIFACT_PATH = self.art

    def tearDown(self):
        S.ARTIFACT_PATH = self._orig
        self.tmp.cleanup()

    def _approved(self, allow):
        art = S.build_scope(engagement="acme", allow=allow, deny=[])
        self.art.write_text(json.dumps(art), encoding="utf-8")
        S.approve_scope(self.art, "t1")

    # ---- the hint is silent when it has nothing useful to say ----

    def test_program_mode_gets_no_hint(self):
        self._approved(["acme.test"])
        self.assertIsNone(LO._mode_hint("program", "acme.test"))

    def test_no_artifact_means_no_hint(self):
        self.assertIsNone(LO._mode_hint("lab", "acme.test"))

    # ---- the two cases that matter ----

    def test_lab_mode_over_a_covering_artifact_names_the_real_cause(self):
        self._approved(["acme.test"])
        hint = LO._mode_hint("lab", "acme.test")
        self.assertIsNotNone(hint)
        self.assertIn("omitted --mode program", hint)
        self.assertIn("not blocked for later attempts", hint)

    def test_lab_mode_over_a_non_covering_artifact_says_it_is_genuine(self):
        self._approved(["acme.test"])
        hint = LO._mode_hint("lab", "evil.test")
        self.assertIsNotNone(hint)
        self.assertIn("genuinely is not authorised", hint)

    def test_an_unapproved_artifact_is_reported_as_such(self):
        art = S.build_scope(engagement="acme", allow=["acme.test"], deny=[])
        self.art.write_text(json.dumps(art), encoding="utf-8")      # never approved
        hint = LO._mode_hint("lab", "acme.test")
        self.assertIsNotNone(hint)
        self.assertIn("approval is not valid", hint)


class TestRefusalDoesNotWedgeTheTarget(unittest.TestCase):
    """The refusal path must not escalate when the cause is mode selection."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.art = pathlib.Path(self.tmp.name) / "scope_active.json"
        self._orig = S.ARTIFACT_PATH
        S.ARTIFACT_PATH = self.art
        art = S.build_scope(engagement="acme", allow=["acme.test"], deny=[])
        self.art.write_text(json.dumps(art), encoding="utf-8")
        S.approve_scope(self.art, "t1")

        self.raised = []
        self._orig_raise = LO.ESCALATION.raise_escalation
        LO.ESCALATION.raise_escalation = lambda *a, **k: self.raised.append(a) or None
        self._orig_audit = LO._audit_dispatch
        LO._audit_dispatch = lambda *a, **k: None

    def tearDown(self):
        LO.ESCALATION.raise_escalation = self._orig_raise
        LO._audit_dispatch = self._orig_audit
        S.ARTIFACT_PATH = self._orig
        self.tmp.cleanup()

    def _payload(self, mode):
        return {"description": "fetch the status of the root document",
                "target": "acme.test", "scope_mode": mode}

    def test_mode_omission_refuses_without_escalating(self):
        result = LO.dispatch_to_agent("NOSE", self._payload("lab"))
        self.assertTrue(result["blocked"])
        self.assertIn("omitted --mode program", result["error"])
        self.assertEqual(self.raised, [],
                         "operator error must not leave a sticky host escalation behind")

    def test_a_genuinely_unauthorised_host_still_escalates(self):
        payload = {"description": "fetch the status of the root document",
                   "target": "evil.test", "scope_mode": "lab"}
        result = LO.dispatch_to_agent("NOSE", payload)
        self.assertTrue(result["blocked"])
        self.assertEqual(len(self.raised), 1,
                         "a real out-of-scope target is still recorded as an escalation")

    # NOTE: the success path (correct --mode) is deliberately NOT exercised here. It runs past
    # the refusal and reaches RECORD_STORE.record_encounter and the provenance writer, which
    # touch real state -- a unit test must not do that. The refusal paths above return before
    # either, which is what makes them safe to assert against.


if __name__ == "__main__":
    unittest.main()
