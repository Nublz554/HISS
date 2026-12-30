"""Tests for the asset-module ported from ARTEX's dual-graph design (asset half)."""
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import asset_model as AM  # noqa: E402


class DedupKeyTest(unittest.TestCase):
    def test_dedup_ignores_source(self):
        a = AM.new_asset("eng", "subdomain", "Api.Example.com", source="scan",
                         evidence_ref="e1")
        b = AM.new_asset("eng", "subdomain", "api.example.com", source="ct",
                         evidence_ref="e2")
        self.assertEqual(AM.dedup_key(a), AM.dedup_key(b))
        self.assertEqual(AM.dedup_key(a), "subdomain|api.example.com")


class ParentKeyTest(unittest.TestCase):
    def test_root_has_no_parent(self):
        self.assertEqual(AM.parent_key(AM.new_asset("e", "root_domain", "example.com", source="s")), "")

    def test_subdomain_nests_under_root(self):
        a = AM.new_asset("e", "subdomain", "api.example.com", source="s")
        self.assertEqual(AM.parent_key(a), "root_domain|example.com")

    def test_service_nests_under_subdomain(self):
        a = AM.new_asset("e", "service", "api.example.com:443", source="s")
        self.assertEqual(AM.parent_key(a), "subdomain|api.example.com")

    def test_endpoint_nests_under_subdomain(self):
        a = AM.new_asset("e", "endpoint", "api.example.com/v1/login", source="s")
        self.assertIn("|api.example.com", AM.parent_key(a))


class StoreRoundTripTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)
        self.env = AM.engagement_root
        AM.engagement_root = staticmethod(lambda: pathlib.Path(self.d.name))
        self.addCleanup(lambda: setattr(AM, "engagement_root", self.env))

    def test_append_and_load(self):
        AM.store_path("w eird+name?")  # sanitised path must work
        a = AM.new_asset("my-eng", "subdomain", "api.example.com", source="scan",
                         evidence_ref="e")
        # append_asset is not exported; use direct JSONL append via store semantics
        p = AM.store_path("my-eng")
        p.parent.mkdir(parents=True, exist_ok=True)
        import json as _json
        with p.open("a") as fh:
            fh.write(_json.dumps(a, sort_keys=True) + "\n")
        loaded = AM.load_assets("my-eng")
        self.assertIn("subdomain|api.example.com", loaded)
        self.assertEqual(loaded["subdomain|api.example.com"]["source"], "scan")

    def test_later_observation_supersedes(self):
        import json as _json
        p = AM.store_path("my-eng")
        p.parent.mkdir(parents=True, exist_ok=True)
        a1 = AM.new_asset("my-eng", "ip", "1.2.3.4", source="old")
        a2 = AM.new_asset("my-eng", "ip", "1.2.3.4", source="new")
        with p.open("a") as fh:
            fh.write(_json.dumps(a1, sort_keys=True) + "\n")
            fh.write(_json.dumps(a2, sort_keys=True) + "\n")
        loaded = AM.load_assets("my-eng")
        self.assertEqual(loaded["ip|1.2.3.4"]["source"], "new")
        self.assertEqual(len(loaded), 1)


class CoverageTest(unittest.TestCase):
    def test_coverage_counts_by_kind(self):
        assets = {
            "root_domain|example.com": AM.new_asset("e", "root_domain", "example.com", source="s"),
            "subdomain|api.example.com": AM.new_asset("e", "subdomain", "api.example.com", source="s"),
            "ip|1.2.3.4": AM.new_asset("e", "ip", "1.2.3.4", source="s"),
        }
        cov = AM.coverage(assets)
        self.assertEqual(cov["root_domain"], 1)
        self.assertEqual(cov["subdomain"], 1)
        self.assertEqual(cov["ip"], 1)
        self.assertEqual(cov["endpoint"], 0)


class ScopeSeedTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)
        import os as _os
        try:
            import msvcrt  # noqa: F401
        except ImportError:
            self.skipTest("append_asset file lock is Windows-only")
        # Point the store at a temp dir for these writes
        self._env = AM.engagement_root
        AM.engagement_root = staticmethod(lambda: pathlib.Path(self.d.name))
        self.addCleanup(lambda: setattr(AM, "engagement_root", self._env))

    def test_record_scope_wildcard_and_host(self):
        scope = {"engagement": "acme-fullscope",
                 "allow": ["*.example.com", "api.example.com", "198.51.100.5"]}
        assets = AM.record_scope(scope, target="alerts.example.com")
        kinds = {a["kind"]: a["value"] for a in assets}
        self.assertIn("root_domain", kinds)
        self.assertEqual(kinds["root_domain"], "example.com")
        self.assertIn("subdomain", kinds)
        self.assertEqual(kinds["subdomain"], "alerts.example.com")
        self.assertIn("ip", kinds)
        self.assertEqual(kinds["ip"], "198.51.100.5")

    def test_append_asset_then_load(self):
        scope = {"engagement": "acme-eng", "allow": ["*.acme.com"]}
        for a in AM.record_scope(scope, target="beta.acme.com"):
            AM.append_asset(a)
        loaded = AM.load_assets("acme-eng")
        self.assertIn("root_domain|acme.com", loaded)
        self.assertIn("subdomain|beta.acme.com", loaded)

    def test_anchor_finding_attaches_id(self):
        scope = {"engagement": "acme-eng", "allow": ["*.acme.com", "api.acme.com"]}
        for a in AM.record_scope(scope, target="api.acme.com"):
            AM.append_asset(a)
        AM.anchor_finding("acme-eng", "F-2026-0001", host="api.acme.com")
        loaded = AM.load_assets("acme-eng")
        self.assertIn("F-2026-0001", loaded["subdomain|api.acme.com"].get("finding_ids", []))
        anchored = AM.anchored_findings(loaded)
        self.assertEqual(anchored.get("subdomain|api.acme.com"), ["F-2026-0001"])


class NormalizeHostTest(unittest.TestCase):
    def test_strips_scheme_port_path(self):
        self.assertEqual(AM.normalize_host("https://Api.Example.com:8443/v1/x."), "api.example.com")

    def test_endpoint_keeps_path_in_dedup(self):
        a = AM.new_asset("e", "endpoint", "API.Example.com/v1/LOGIN", source="s")
        b = AM.new_asset("e", "endpoint", "api.example.com/v2/login", source="s")
        self.assertNotEqual(AM.dedup_key(a), AM.dedup_key(b))
        self.assertEqual(AM.dedup_key(a), "endpoint|api.example.com/v1/LOGIN")
        self.assertEqual(AM.parent_key(a), "subdomain|api.example.com")

    def test_endpoint_on_apex_host_nests_under_root(self):
        # A service/endpoint whose head IS the apex (e.g. bracketlane.com/api/* with
        # no api. subdomain) must nest under root_domain, not a phantom subdomain.
        e = AM.new_asset("e", "endpoint", "bracketlane.com/api/planner", source="s")
        self.assertEqual(AM.parent_key(e), "root_domain|bracketlane.com")
        s = AM.new_asset("e", "service", "bracketlane.com:443", source="s")
        self.assertEqual(AM.parent_key(s), "root_domain|bracketlane.com")
        # A genuine subdomain still nests under root via its own node, unchanged.
        api = AM.new_asset("e", "service", "api.bracketlane.com:443", source="s")
        self.assertEqual(AM.parent_key(api), "subdomain|api.bracketlane.com")
        # an IP service stays under ip
        ip = AM.new_asset("e", "service", "198.51.100.5:443", source="s")
        self.assertEqual(AM.parent_key(ip), "ip|198.51.100.5")


if __name__ == "__main__":
    unittest.main()
