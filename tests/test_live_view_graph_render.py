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
                                 target="192.168.56.1"):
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
        self.assertIn("192.168.56.1", rendered)

    def test_endpoint_renders_nested_under_host_with_finding(self):
        for a in AM.record_scope({"engagement": "lab", "allow": []},
                                 target="192.168.56.1"):
            AM.append_asset(a)
        AM.anchor_finding("lab", "F-x", host="192.168.56.1",
                          endpoint="/rest/products/search")
        assets = AM.load_assets("lab", path=self.root / "lab.jsonl")
        tree = AM.tree(assets)
        rendered = "\n".join(
            ln for n in tree.values() for ln in LV._render_tree(n))
        self.assertIn("[ip] 192.168.56.1", rendered)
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


class ProgressBarTest(unittest.TestCase):
    """The --progress discovery bar renders from REAL counts and labels a plateau."""

    def _render(self, frac, n_now, seen_max, stable):
        import contextlib
        import io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            LV._print_progress_bar(frac, n_now, seen_max, stable)
        return buf.getvalue()

    def test_empty_state_says_waiting(self):
        out = self._render(0.0, 0, 0, 2)
        self.assertIn("discovery [", out)
        self.assertIn("waiting for discovery", out)

    def test_half_progress_renders_percent_and_fill(self):
        # 50 of 100 endpoints: bar should be ~half # and show 50%.
        out = self._render(0.5, 50, 100, 0)
        self.assertIn("50%", out)
        hashes = out.count("#")
        dashes = out.count("-")
        self.assertGreater(hashes, 0)
        self.assertGreater(dashes, 0)

    def test_full_marks_plateau(self):
        out = self._render(1.0, 481, 481, 3)
        self.assertIn("100%", out)
        self.assertIn("plateau", out)

    def test_growth_resets_plateau(self):
        # A new asset arrives: stable=0 means no plateau label yet.
        out = self._render(1.0, 481, 481, 0)
        self.assertNotIn("plateau", out)


if __name__ == "__main__":
    unittest.main()
