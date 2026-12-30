import json
import os
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import asset_model as AM
import agent_runner as AR


class AssetIngestTest(unittest.TestCase):
    """_ingest_asset_report seeds endpoints from a completed worker's report."""

    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)
        root = pathlib.Path(self.d.name)
        # asset store -> temp
        self._env = AM.engagement_root
        AM.engagement_root = staticmethod(lambda: root)
        self.addCleanup(lambda: setattr(AM, "engagement_root", self._env))
        # runner's evidence dir -> same temp so the fake artifact is found
        self._ev = AR._evidence_root
        AR._evidence_root = staticmethod(lambda: root)
        self.addCleanup(lambda: setattr(AR, "_evidence_root", self._ev))
        self.root = root

    def test_ingest_reads_api_probes_from_report(self):
        agent, task_id = "LEGS", "abcdef1234"
        payload = {
            "target": "bracketlane.com",
            "worker_report": {"api_probes": {"items": [
                {"route": "/api/events", "status": 401},
                {"route": "/api/planner", "status": 200},
                {"url": "https://bracketlane.com/api/support/human", "status": 200},
            ]}},
        }
        art = self.root / agent / f"{task_id}.json"
        art.parent.mkdir(parents=True, exist_ok=True)
        art.write_text(json.dumps(payload), encoding="utf-8")

        added = AR._ingest_asset_report({"engagement": "bracketlane-owner-webreview"},
                                        target="bracketlane.com", agent=agent, task_id=task_id)
        self.assertEqual(added, 3)
        assets = AM.load_assets("bracketlane-owner-webreview")
        self.assertIn("endpoint|bracketlane.com/api/events", assets)
        # full-URL form resolves host from the URL itself
        self.assertIn("endpoint|bracketlane.com/api/support/human", assets)
        self.assertEqual(assets["endpoint|bracketlane.com/api/planner"].get("status"), "200")

    def test_ingest_reads_nose_route_inventory(self):
        """NOSE reports 482 routes under route_inventory.routes; they must land too."""
        agent, task_id = "NOSE", "nose999888"
        payload = {
            "target": "192.0.2.1:8082",
            "worker_report": {"route_inventory": {"routes": [
                {"method": "GET", "path": "/api/Challenges", "status": 200,
                 "url": "http://192.0.2.1:8082/api/Challenges"},
                {"method": "GET", "path": "/rest/memories", "status": 200,
                 "url": "http://192.0.2.1:8082/rest/memories"},
                {"method": "GET", "path": "/api/Users", "status": 401,
                 "url": "http://192.0.2.1:8082/api/Users"},
            ]}},
        }
        art = self.root / agent / f"{task_id}.json"
        art.parent.mkdir(parents=True, exist_ok=True)
        art.write_text(json.dumps(payload), encoding="utf-8")

        added = AR._ingest_asset_report({"engagement": "lab"},
                                        target="192.0.2.1:8082", agent=agent, task_id=task_id)
        self.assertEqual(added, 3)
        assets = AM.load_assets("lab")
        # url-based host resolved + path extracted
        self.assertIn("endpoint|192.0.2.1/api/Challenges", assets)
        self.assertIn("endpoint|192.0.2.1/rest/memories", assets)
        self.assertEqual(assets["endpoint|192.0.2.1/api/Challenges"].get("status"), "200")

    def test_ingest_missing_report_is_noop(self):
        added = AR._ingest_asset_report({"engagement": "x"}, target="t.com",
                                        agent="LEGS", task_id="nope")
        self.assertEqual(added, 0)


if __name__ == "__main__":
    unittest.main()
