#!/usr/bin/env python3
"""Unit tests for scope.py -- the deterministic enforcement layer.

These tests exist to pin the rules that must not be relaxed:
  * deny beats allow
  * UNKNOWN is not ALLOW
  * fail closed on missing / unapproved / tampered / expired scope
  * the technique backstop is monotonic

Run: python -m unittest discover -s tests -v
"""

import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import scope as S


def make_program_scope(**over):
    """A realistic approved program scope: wildcard allow with a subdomain exclusion."""
    s = S.build_scope(
        engagement="acme-test",
        allow=["*.acme.com", "api.acme.io", "192.0.2.0/24"],
        deny=["*.dev.acme.com", "staging.acme.com", "blog.acme.com"],
        techniques_allowed=["recon", "enumeration", "web-fuzzing"],
        techniques_denied=["brute-force"],
        source={"url": "https://example.test/program", "captured_at": "2026-10-03"},
    )
    s.update(over)
    s["approved"] = True
    s["approved_by"] = "tester"
    s["approved_at"] = datetime.now(timezone.utc).isoformat()
    s["approved_hash"] = S.scope_hash(s)
    return s


class TestHostNormalisation(unittest.TestCase):
    def test_strips_scheme_path_port(self):
        self.assertEqual(S.normalize_host("https://api.acme.com:8443/v1/x?q=1"), "api.acme.com")

    def test_strips_userinfo_and_trailing_dot(self):
        self.assertEqual(S.normalize_host("http://user:pw@acme.com./"), "acme.com")

    def test_bare_host_unchanged(self):
        self.assertEqual(S.normalize_host("192.0.2.101"), "192.0.2.101")

    def test_empty_is_empty(self):
        self.assertEqual(S.normalize_host(""), "")


class TestLabMode(unittest.TestCase):
    def test_lab_ip_allowed(self):
        self.assertTrue(S.is_target_allowed("192.0.2.101", mode="lab").allowed)

    def test_lab_subnet_boundaries(self):
        self.assertTrue(S.is_target_allowed("192.0.2.1", mode="lab").allowed)
        self.assertTrue(S.is_target_allowed("192.0.2.254", mode="lab").allowed)

    def test_adjacent_subnet_denied(self):
        # 192.0.3.x is one bit outside; it must not be allowed.
        self.assertFalse(S.is_target_allowed("192.0.3.1", mode="lab").allowed)

    def test_home_lan_denied_in_lab_mode(self):
        # The original bug: is_lab_target allowed ANY private IP.
        self.assertFalse(S.is_target_allowed("198.51.100.5", mode="lab").allowed)  # TEST-NET-2, outside lab

    def test_public_ip_denied_in_lab_mode(self):
        self.assertFalse(S.is_target_allowed("8.8.8.8", mode="lab").allowed)

    def test_loopback_denied_in_lab_mode(self):
        self.assertFalse(S.is_target_allowed("127.0.0.1", mode="lab").allowed)

    def test_lab_ignores_program_scope(self):
        # Lab mode must not consult the artifact at all.
        scope = make_program_scope(allow=["203.0.113.0/24"])
        self.assertFalse(S.is_target_allowed("203.0.113.5", mode="lab", scope=scope).allowed)


class TestDenyBeatsAllow(unittest.TestCase):
    """The single most important rule in this module."""

    def test_wildcard_allow_does_not_override_exclusion(self):
        s = make_program_scope()
        # *.acme.com is allowed, but *.dev.acme.com is excluded.
        self.assertTrue(S.is_target_allowed("www.acme.com", "program", s).allowed)
        self.assertFalse(S.is_target_allowed("api.dev.acme.com", "program", s).allowed)

    def test_nested_subdomain_of_exclusion_denied(self):
        s = make_program_scope()
        self.assertFalse(S.is_target_allowed("x.y.dev.acme.com", "program", s).allowed)

    def test_exact_exclusion_denied(self):
        s = make_program_scope()
        self.assertFalse(S.is_target_allowed("staging.acme.com", "program", s).allowed)

    def test_deny_reason_names_the_rule(self):
        s = make_program_scope()
        d = S.is_target_allowed("staging.acme.com", "program", s)
        self.assertEqual(d.rule, "staging.acme.com")

    def test_apex_not_covered_by_wildcard(self):
        # *.acme.com must not authorise the apex acme.com itself.
        s = make_program_scope()
        self.assertFalse(S.is_target_allowed("acme.com", "program", s).allowed)

    def test_wildcard_respects_label_boundary(self):
        # *.acme.com must not match xacme.com.
        s = make_program_scope()
        self.assertFalse(S.is_target_allowed("xacme.com", "program", s).allowed)

    def test_cidr_allow_works(self):
        s = make_program_scope()
        self.assertTrue(S.is_target_allowed("192.0.2.55", "program", s).allowed)
        self.assertFalse(S.is_target_allowed("192.0.3.55", "program", s).allowed)


class TestUnknownIsNotAllow(unittest.TestCase):
    def test_unlisted_host_is_unknown_not_allowed(self):
        s = make_program_scope()
        d = S.is_target_allowed("random.example.org", "program", s)
        self.assertFalse(d.allowed)
        self.assertIs(d.verdict, S.Verdict.UNKNOWN)

    def test_unknown_distinct_from_deny(self):
        s = make_program_scope()
        self.assertIs(S.is_target_allowed("nope.example.org", "program", s).verdict, S.Verdict.UNKNOWN)
        self.assertIs(S.is_target_allowed("staging.acme.com", "program", s).verdict, S.Verdict.DENY)

    def test_empty_host_refused(self):
        self.assertFalse(S.is_target_allowed("", "program", make_program_scope()).allowed)

    def test_unknown_mode_refused(self):
        self.assertFalse(S.is_target_allowed("192.0.2.1", "whatever").allowed)


class TestFailClosed(unittest.TestCase):
    def test_no_scope_refused(self):
        self.assertFalse(S.is_target_allowed("www.acme.com", "program", None).allowed)

    def test_unapproved_refused(self):
        s = make_program_scope()
        s["approved"] = False
        s["approved_hash"] = None
        self.assertFalse(S.is_target_allowed("www.acme.com", "program", s).allowed)

    def test_tamper_after_approval_detected(self):
        s = make_program_scope()
        s["allow"].append("*.evil.com")           # widen the scope post-approval
        d = S.is_target_allowed("x.evil.com", "program", s)
        self.assertFalse(d.allowed)
        self.assertIn("changed after approval", d.reason)

    def test_expired_refused(self):
        s = make_program_scope()
        past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        s["expires"] = past
        s["approved_hash"] = S.scope_hash(s)      # re-hash so only expiry is under test
        d = S.is_target_allowed("www.acme.com", "program", s)
        self.assertFalse(d.allowed)
        self.assertIn("expired", d.reason)

    def test_missing_file_refused(self):
        scope, err = S.load_scope(Path(tempfile.gettempdir()) / "definitely-not-here.json")
        self.assertIsNone(scope)
        self.assertIn("not found", err)

    def test_unparseable_file_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "s.json"
            p.write_text("{not json", encoding="utf-8")
            scope, err = S.load_scope(p)
            self.assertIsNone(scope)
            self.assertIn("unreadable", err)

    def test_bare_wildcard_rejected(self):
        problems = S.validate_scope({"mode": "program", "allow": ["*"], "deny": []})
        self.assertTrue(any("too broad" in p for p in problems))

    def test_program_scope_with_no_allow_rejected(self):
        problems = S.validate_scope({"mode": "program", "allow": [], "deny": []})
        self.assertTrue(any("no allowed targets" in p for p in problems))


class TestApprovalLifecycle(unittest.TestCase):
    def test_approve_then_allow(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "scope_active.json"
            s = S.build_scope("acme", allow=["www.acme.com"], deny=["*.dev.acme.com"])
            p.write_text(json.dumps(s), encoding="utf-8")

            loaded, err = S.load_scope(p)
            self.assertEqual(err, "")
            self.assertFalse(S.is_target_allowed("www.acme.com", "program", loaded).allowed)

            S.approve_scope(p, "{USER}")
            loaded, _ = S.load_scope(p)
            self.assertTrue(S.is_target_allowed("www.acme.com", "program", loaded).allowed)

    def test_approval_requires_identity(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "s.json"
            p.write_text(json.dumps(S.build_scope("a", allow=["x.com"])), encoding="utf-8")
            with self.assertRaises(ValueError):
                S.approve_scope(p, "  ")

    def test_approval_hash_survives_approval(self):
        s = make_program_scope()
        before = S.scope_hash(s)
        s["approved"] = True
        s["approved_at"] = "later"
        self.assertEqual(before, S.scope_hash(s))   # metadata must not affect the hash


class TestTechniqueBackstop(unittest.TestCase):
    def test_backstop_blocks_with_no_scope(self):
        self.assertFalse(S.is_technique_allowed("dos", None).allowed)

    def test_backstop_blocks_even_when_engagement_allows_it(self):
        s = make_program_scope(techniques_allowed=["dos"])
        self.assertFalse(S.is_technique_allowed("dos", s).allowed)

    def test_engagement_can_add_restriction(self):
        s = make_program_scope()
        self.assertTrue(S.is_technique_allowed("brute-force", s).allowed is False)

    def test_effective_denied_is_superset_of_backstop(self):
        s = make_program_scope()
        self.assertTrue(S.TECHNIQUE_BACKSTOP.issubset(S.effective_denied_techniques(s)))

    def test_allowed_techniques_excludes_denied(self):
        s = make_program_scope(techniques_allowed=["recon", "dos"])
        self.assertNotIn("dos", S.allowed_techniques(s))
        self.assertIn("recon", S.allowed_techniques(s))

    def test_all_permanent_entries_blocked(self):
        for t in S.TECHNIQUE_BACKSTOP:
            self.assertFalse(S.is_technique_allowed(t, None).allowed, t)


if __name__ == "__main__":
    unittest.main(verbosity=2)