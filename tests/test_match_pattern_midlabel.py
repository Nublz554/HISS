"""Mid-label wildcard support in scope._match_pattern.

Bugcrowd briefs express per-researcher instances as `tenant-<instance>.cloud.example.com`.
Before this was supported, such a pattern fell through to exact-string equality, so it matched
no real host while still looking correct in a derived artifact -- a scope that silently
authorised nothing. These tests pin the semantics: one DNS label per `*`, no widening.
"""
import scope


def m(host, pattern):
    return scope._match_pattern(host, pattern)


class TestMidLabelWildcard:
    def test_matches_own_instance(self):
        assert m("tenant-abc.cloud.example.com", "tenant-*.cloud.example.com")

    def test_matches_opaque_instance_name(self):
        assert m("tenant-xyz.cloud.example.com", "tenant-*.cloud.example.com")

    def test_star_does_not_cross_a_label_boundary(self):
        # `*` is [^.]* -- it must not span dots, or it would authorise nested names.
        assert not m("tenant-a.b.cloud.example.com", "tenant-*.cloud.example.com")

    def test_requires_literal_prefix(self):
        assert not m("xbar.cloud.example.com", "tenant-*.cloud.example.com")

    def test_requires_literal_suffix(self):
        assert not m("tenant-x.cloud.example.com.evil.com",
                     "tenant-*.cloud.example.com")

    def test_does_not_match_parent_domain(self):
        assert not m("cloud.example.com", "tenant-*.cloud.example.com")


class TestUnchangedSemantics:
    def test_bare_star_still_refused(self):
        assert not m("anything.example.com", "*")

    def test_leading_wildcard_still_crosses_labels(self):
        assert m("a.b.acme.com", "*.acme.com")

    def test_leading_wildcard_still_excludes_apex(self):
        assert not m("acme.com", "*.acme.com")

    def test_exact_hostname_unchanged(self):
        assert m("a.example.com", "a.example.com")
        assert not m("b.example.com", "a.example.com")

    def test_cidr_unchanged(self):
        assert m("192.0.2.10", "192.0.2.0/24")
        assert not m("192.0.2.57.10", "192.0.2.0/24")
