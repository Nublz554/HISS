"""A version string must not be mistaken for a target host.

`_hosts_mentioned` is the default-on scope net: every host-shaped token in a task description gets
scope-checked, so a target cannot be smuggled in prose. `_IP_RE` anchors on `\\b`, and `/` is a
word boundary, so `openresty/1.27.1.2` yielded the "host" 1.27.1.2 -- which lab scope denied,
hard-blocking the entire dispatch. HANDS never ran in the full-pipeline test because its prompt
named the server version.

Half these tests exist to prove the net still CATCHES a real smuggled host. Narrowing a security
check to remove a false positive is only correct if the true positives survive.
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import logic_orchestrator as LO  # noqa: E402
import scope as S  # noqa: E402


def hosts(text):
    return LO._hosts_mentioned({"description": text})


#: The exact description that was refused in the full-pipeline run.
HANDS_TEXT = (
    "Test the crAPI application at 192.0.2.1:8888 for authorization and input handling "
    "weaknesses. Prior limbs reported: openresty/1.27.1.2 fronting crAPI, no version-matched "
    "CVEs, and API prefixes /identity, /community and /workshop."
)


class FalsePositiveTest(unittest.TestCase):
    def test_the_exact_dispatch_that_was_blocked(self):
        """Regression: this yielded ['192.0.2.1', '1.27.1.2'] and the dispatch was refused."""
        found = hosts(HANDS_TEXT)
        self.assertIn("192.0.2.1", found, "the real target must still be checked")
        self.assertNotIn("1.27.1.2", found, "a server version is not a host")

    def test_product_slash_version(self):
        for text in ("openresty/1.27.1.2", "nginx/1.24.0.1", "apache/2.4.1.1"):
            self.assertEqual(hosts(text), [], text)

    def test_version_prefix_and_suffix_forms(self):
        self.assertEqual(hosts("running v1.27.1.2"), [])
        self.assertEqual(hosts("build 1.27.1.2-rc1"), [])
        self.assertEqual(hosts("release 1.2.3.4.5"), [])

    def test_a_bare_standalone_ip_is_still_treated_as_a_host(self):
        """The narrowing is deliberately tight: only EMBEDDED quads are rejected.

        A bare `0.0.0.0` is an address as written, so the net keeps it. That is correct even
        though scope will deny it -- a task naming it should be checked, not silently allowed.
        """
        self.assertEqual(hosts("counts 0.0.0.0 hits"), ["0.0.0.0"])


class SecurityPropertyPreservedTest(unittest.TestCase):
    """The net must still catch a host that genuinely appears."""

    def test_bare_ip_in_prose_is_caught(self):
        """The docstring's own example -- no trigger word, but it names a host."""
        self.assertIn("192.0.2.191", hosts("banner grab 192.0.2.191"))

    def test_ip_with_port_is_caught(self):
        self.assertIn("192.0.2.3", hosts("also check 192.0.2.3:8080"))

    def test_ip_with_assignment_is_caught(self):
        self.assertIn("192.0.2.9", hosts("host=192.0.2.9 in the config"))

    def test_url_with_ip_is_caught(self):
        """A scheme-relative host must survive -- the '/' here closes '://'."""
        self.assertIn("8.8.8.8", hosts("fetch http://8.8.8.8/admin"))

    def test_domain_names_are_still_caught(self):
        self.assertIn("evil.example.com", hosts("talk to evil.example.com"))

    def test_an_out_of_scope_host_is_still_refused_by_scope(self):
        """End of the chain: the extracted host must actually be denied, not just extracted."""
        found = hosts("also scan 8.8.8.8 while you are there")
        self.assertIn("8.8.8.8", found)
        d = S.is_target_allowed(found[0], mode="lab")
        self.assertFalse(d.allowed, "an off-range host must still be denied")

    def test_the_lab_target_itself_is_allowed(self):
        found = hosts(HANDS_TEXT)
        self.assertTrue(S.is_target_allowed(found[0], mode="lab").allowed)


class ShapeTest(unittest.TestCase):
    def test_non_dict_payload_is_safe(self):
        self.assertEqual(LO._hosts_mentioned(None), [])
        self.assertEqual(LO._hosts_mentioned("a string"), [])

    def test_deduplicates(self):
        self.assertEqual(hosts("192.0.2.5 and 192.0.2.5 again").count("192.0.2.5"), 1)


if __name__ == "__main__":
    unittest.main()
