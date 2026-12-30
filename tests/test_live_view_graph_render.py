import contextlib
import io
import json
import os
import pathlib
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import asset_model as AM
import live_view as LV  # noqa: E402


class AssetGraphRenderTest(unittest.TestCase):
    """The --graph view must actually EMIT the lines for nodes it found.

    Regression: _render_tree built lines into `out` but never returned/printed
    them, so a real store (2 ip nodes) showed a header + coverage + a separator
    and ZERO node lines -- identical to an empty tree. Any future change that
    makes a store render an empty-looking tree fails here.
    """

    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)
        self.root = pathlib.Path(self.d.name)
        self._env = AM.engagement_root
        AM.engagement_root = staticmethod(lambda: self.root)
        self._lv_root = LV.ASSET_ROOT
        LV.ASSET_ROOT = self.root
        self.addCleanup(lambda: setattr(AM, "engagement_root", self._env))
        self.addCleanup(lambda: setattr(LV, "ASSET_ROOT", self._lv_root))

    def test_tree_lines_are_emitted_not_dropped(self):
        for a in AM.record_scope({"engagement": "lab", "allow": []},
                                 target="192.0.2.1"):
            AM.append_asset(a)
        assets = AM.load_assets("lab", path=self.root / "lab.jsonl")
        tree = AM.tree(assets)
        self.assertTrue(tree, "tree should have the seeded ip node")
        all_lines = []
        for node in tree.values():
            lines = LV._render_tree(node)
            all_lines += lines
        self.assertTrue(all_lines, "BUG: nodes existed but produced zero rendered lines")
        rendered = "\n".join(all_lines)
        self.assertIn("192.0.2.1", rendered)

    def test_endpoint_renders_nested_under_host_with_finding(self):
        for a in AM.record_scope({"engagement": "lab", "allow": []},
                                 target="192.0.2.1"):
            AM.append_asset(a)
        AM.anchor_finding("lab", "F-x", host="192.0.2.1",
                          endpoint="/rest/products/search")
        assets = AM.load_assets("lab", path=self.root / "lab.jsonl")
        tree = AM.tree(assets)
        rendered = "\n".join(
            ln for n in tree.values() for ln in LV._render_tree(n))
        self.assertIn("[ip] 192.0.2.1", rendered)
        self.assertIn("rest/products/search", rendered)
        self.assertIn("(1 finding)", rendered)

    def test_most_recent_engagement_uses_mtime_not_name(self):
        # Regression: with `lab` and a real engagement both stored, `--graph` (no
        # --engagement) must draw the LIVE one, not the alphabetically-last name.
        import time
        old = LV.ASSET_ROOT
        d = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(lambda: setattr(LV, "ASSET_ROOT", old))
        LV.ASSET_ROOT = d
        (d / "bracketlane-owner-webreview.jsonl").write_text("x", encoding="utf-8")
        fut = time.time() - 60
        os.utime(d / "bracketlane-owner-webreview.jsonl", (fut, fut))
        (d / "lab.jsonl").write_text("y", encoding="utf-8")  # written NOW
        self.assertEqual(LV._most_recent_engagement(), "lab")
        # now edit bracketlane more recently than lab
        fut2 = time.time() + 60
        os.utime(d / "bracketlane-owner-webreview.jsonl", (fut2, fut2))
        self.assertEqual(LV._most_recent_engagement(), "bracketlane-owner-webreview")


if __name__ == "__main__":
    unittest.main()
