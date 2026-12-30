"""URL-form host patterns must be repaired before the matcher ever sees them.

Both defects below were found in a real derived artifact (usingly, 2026-10-09) and both are
pure loss with no upside:

  * "a.usingly.com/api" never matches host "a.usingly.com", so a legitimately in-scope API
    target is UNKNOWN and refused. Fail-closed, so nothing unsafe happens -- but the scope we
    were granted is not the scope we can use.
  * "20.*" never matches "20.5.5.5", so a stated exclusion enforces NOTHING.

These assert against scope._match_any -- the function enforcement actually calls -- rather
than against the transformed string, because the point is whether the pattern MATCHES, not
whether it looks tidy.
"""
import pathlib
import sys
import unittest

BASE = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

import derivation  # noqa: E402
import scope  # noqa: E402


class TestNormalisePatterns(unittest.TestCase):
    def norm(self, allow=(), deny=()):
        out, changes = derivation.normalise_patterns({"allow": list(allow), "deny": list(deny)})
        return out, changes

    def test_path_is_stripped_from_a_host_pattern(self):
        out, changes = self.norm(allow=["a.usingly.com/api"])
        self.assertEqual(out["allow"], ["a.usingly.com"])
        self.assertTrue(changes, "the change must be reported, never applied in silence")

    def test_the_repaired_host_actually_matches(self):
        out, _ = self.norm(allow=["a.usingly.com/api"])
        self.assertEqual(scope._match_any("a.usingly.com", out["allow"]), "a.usingly.com")

    def test_scheme_and_wildcard_path_are_stripped(self):
        out, _ = self.norm(allow=["https://*.services.usingly.com/*"])
        self.assertEqual(out["allow"], ["*.services.usingly.com"])

    def test_ip_fragment_becomes_a_cidr_that_denies(self):
        out, changes = self.norm(deny=["20.*"])
        self.assertEqual(out["deny"], ["20.0.0.0/8"])
        self.assertEqual(scope._match_any("20.5.5.5", out["deny"]), "20.0.0.0/8")
        self.assertTrue(changes)

    def test_two_and_three_octet_fragments(self):
        out, _ = self.norm(deny=["20.1.*", "20.1.2.*"])
        self.assertEqual(out["deny"], ["20.1.0.0/16", "20.1.2.0/24"])

    def test_existing_cidr_is_untouched(self):
        # A CIDR contains "/", which the path strip would otherwise eat.
        out, changes = self.norm(allow=["12.109.179.242/32", "144.121.5.144/29"])
        self.assertEqual(out["allow"], ["12.109.179.242/32", "144.121.5.144/29"])
        self.assertEqual(changes, [])

    def test_clean_hosts_are_untouched_and_not_reported(self):
        out, changes = self.norm(allow=["usingly.com", "*.myklpages.com", "mcp.usingly.com"])
        self.assertEqual(out["allow"], ["usingly.com", "*.myklpages.com", "mcp.usingly.com"])
        self.assertEqual(changes, [])

    def test_a_bare_star_is_not_repaired_into_something_that_matches(self):
        # It must stay refusable by broad_parse, never be normalised into a working wildcard.
        out, _ = self.norm(allow=["*"])
        self.assertIn("*", out["allow"])
        self.assertIsNone(scope._match_any("anything.com", out["allow"]))

    def test_normalising_a_deny_never_widens_the_exclusion(self):
        out, _ = self.norm(deny=["20.1.*"])
        self.assertEqual(scope._match_any("20.1.9.9", out["deny"]), "20.1.0.0/16")
        self.assertIsNone(scope._match_any("20.2.5.5", out["deny"]),
                          "the repaired CIDR must not cover addresses outside the written prefix")

    def test_empty_entries_are_dropped_not_kept_as_blank_patterns(self):
        out, _ = self.norm(allow=["", "  ", "usingly.com"])
        self.assertEqual(out["allow"], ["usingly.com"])


if __name__ == "__main__":
    unittest.main()
