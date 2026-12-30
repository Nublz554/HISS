"""--db-scan: the local CVE database as a surface the WORKER can query.

The defect this guards is a conflation, not a crash. A worker that believes it can query the
database but cannot will report "no known CVEs for this product" where it means "I could not
read the database" -- and those are opposite conclusions about a live target. So the contract
is injected only when asked for, it carries the snapshot's own provenance so a stale DB
announces itself, and the unreadable case has its own message that cannot read as an all-clear.
"""
import json
import os
import pathlib
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import agent_runner as AR  # noqa: E402


class DbScanContractTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = pathlib.Path(self.tmp.name) / "cve.db"
        conn = sqlite3.connect(self.db)
        conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
        for k, v in (("built_at", "2026-10-21T22:22:13+00:00"),
                     ("published_min", "2023-01-01"),
                     ("published_max", "2026-10-21"),
                     ("total_rows", "197226")):
            conn.execute("INSERT INTO meta (key, value) VALUES (?,?)", (k, v))
        conn.commit()
        conn.close()
        self._old = os.environ.get("HISS_CVE_DB")
        os.environ["HISS_CVE_DB"] = str(self.db)

    def tearDown(self):
        if self._old is None:
            os.environ.pop("HISS_CVE_DB", None)
        else:
            os.environ["HISS_CVE_DB"] = self._old
        self.tmp.cleanup()

    # -- injection is opt-in -------------------------------------------------

    def test_absent_without_the_flag(self):
        prompt = AR.load_agent_prompt("EYES", payload={"description": "scan something"})
        self.assertNotIn("LOCAL CVE DATABASE", prompt)
        self.assertNotIn(str(self.db), prompt)

    def test_absent_when_flag_is_false(self):
        prompt = AR.load_agent_prompt("EYES", payload={"db_scan": False})
        self.assertNotIn("LOCAL CVE DATABASE", prompt)

    def test_present_when_flag_is_set(self):
        prompt = AR.load_agent_prompt("EYES", payload={"db_scan": True})
        self.assertIn("LOCAL CVE DATABASE", prompt)
        self.assertIn(str(self.db).replace("\\", "/"), prompt.replace("\\", "/"))

    def test_no_payload_keeps_the_prompt_unchanged(self):
        """The default path must be byte-identical to before this feature existed."""
        self.assertEqual(AR.load_agent_prompt("EYES"), AR.load_agent_prompt("EYES", payload={}))

    # -- the contract carries what the worker needs --------------------------

    def test_contract_carries_snapshot_provenance(self):
        prompt = AR.load_agent_prompt("EYES", payload={"db_scan": True})
        self.assertIn("2026-10-21T22:22:13+00:00", prompt)
        self.assertIn("2023-01-01", prompt)
        self.assertIn("2026-10-21", prompt)

    def test_contract_states_existence_is_not_applicability(self):
        prompt = AR.load_agent_prompt("EYES", payload={"db_scan": True})
        self.assertIn("EXISTS", prompt)

    def test_contract_names_the_unavailable_case(self):
        prompt = AR.load_agent_prompt("EYES", payload={"db_scan": True})
        self.assertIn("UNAVAILABLE", prompt)

    def test_contract_is_offline(self):
        """A worker on a scan must not be told to reach the network for this."""
        prompt = AR.load_agent_prompt("EYES", payload={"db_scan": True})
        block = prompt.split("LOCAL CVE DATABASE", 1)[1]
        self.assertNotIn("http://", block)
        self.assertNotIn("https://", block)

    # -- the unreadable case is its own answer -------------------------------

    def test_unreadable_db_does_not_read_as_an_all_clear(self):
        os.environ["HISS_CVE_DB"] = str(pathlib.Path(self.tmp.name) / "missing.db")
        prompt = AR.load_agent_prompt("EYES", payload={"db_scan": True})
        self.assertIn("UNAVAILABLE", prompt)
        # It must say so in a way that cannot be mistaken for "nothing found".
        self.assertNotIn("no known CVEs found", prompt.lower())
        self.assertIn("does NOT mean", prompt)

    def test_corrupt_db_is_reported_not_crashed(self):
        bad = pathlib.Path(self.tmp.name) / "corrupt.db"
        bad.write_bytes(b"this is not a sqlite file")
        os.environ["HISS_CVE_DB"] = str(bad)
        prompt = AR.load_agent_prompt("EYES", payload={"db_scan": True})
        self.assertIn("UNAVAILABLE", prompt)

    def test_contract_never_raises(self):
        """Whatever happens to the DB, building a prompt must still succeed."""
        os.environ["HISS_CVE_DB"] = str(pathlib.Path(self.tmp.name))
        prompt = AR.load_agent_prompt("EYES", payload={"db_scan": True})
        self.assertIsInstance(prompt, str)
        self.assertIn("EYES", prompt)


class DispatchFlagTest(unittest.TestCase):
    """The CLI switch must reach the payload without eating the task description."""

    def setUp(self):
        self._argv = list(sys.argv)

    def tearDown(self):
        sys.argv = self._argv

    def test_bool_flag_is_removed_and_reported(self):
        import logic_main as LM
        args = ["NOSE", "scan", "it", "--db-scan", "--target", "host"]
        self.assertTrue(LM._pop_bool_flag(args, "--db-scan"))
        self.assertNotIn("--db-scan", args)
        self.assertFalse(LM._pop_bool_flag(args, "--db-scan"))

    def test_switch_does_not_swallow_the_next_word(self):
        """Through _pop_flag a valueless switch would consume the task's first word."""
        import logic_main as LM
        args = ["scan", "the", "--db-scan", "host"]
        LM._pop_bool_flag(args, "--db-scan")
        self.assertEqual(args, ["scan", "the", "host"])

    def test_cli_passes_db_scan_through_without_mangling_the_task(self):
        import logic_main as LM
        captured = {}

        def fake(agent, desc, target=None, mode="lab", db_scan=False, serpent_scan=False,
                 allow_mentioned=None, parent_id=None, needed=False, children=False,
                 relay=False, model=None, session_seed=None, hunter=None, tool_hunt=False, rounds=1,
                 top_n=3, tool_hunt_live=False, requires=None):
            # Mirror the REAL signature exactly: a hand-rolled mock that lags the function it
            # stands in for turns a plumbing change into a false alarm on this shard.
            captured.update(agent=agent, desc=desc, target=target, mode=mode, db_scan=db_scan,
                            serpent_scan=serpent_scan, children=children, model=model,
                            session_seed=session_seed, hunter=hunter, tool_hunt=tool_hunt,
                            rounds=rounds, top_n=top_n, tool_hunt_live=tool_hunt_live)
            return True

        old = LM.handle_dispatch
        LM.handle_dispatch = fake
        try:
            sys.argv = ["logic_main.py", "dispatch", "NOSE", "enumerate", "services",
                        "--target", "example.test", "--db-scan"]
            LM.main()
        finally:
            LM.handle_dispatch = old

        self.assertTrue(captured.get("db_scan"))
        self.assertFalse(captured.get("serpent_scan"))
        self.assertEqual(captured.get("agent"), "NOSE")
        self.assertEqual(captured.get("target"), "example.test")
        self.assertEqual(captured.get("desc"), "enumerate services")

    def test_cli_without_the_switch_leaves_it_off(self):
        import logic_main as LM
        captured = {}
        old = LM.handle_dispatch
        LM.handle_dispatch = lambda a, d, target=None, mode="lab", db_scan=False, serpent_scan=False, allow_mentioned=None, parent_id=None, needed=False, children=False, relay=False, model=None, session_seed=None, hunter=None, tool_hunt=False, rounds=1, top_n=3, tool_hunt_live=False, requires=None: captured.update(
            db_scan=db_scan, serpent_scan=serpent_scan, children=children, desc=d, model=model, session_seed=session_seed, hunter=hunter)
        try:
            sys.argv = ["logic_main.py", "dispatch", "NOSE", "look", "around"]
            LM.main()
        finally:
            LM.handle_dispatch = old
        self.assertFalse(captured.get("db_scan"))
        self.assertEqual(captured.get("desc"), "look around")

    def test_handle_dispatch_writes_the_flag_into_the_payload(self):
        """The link between the CLI and the runner: the payload must actually carry it."""
        import logic_main as LM
        captured = {}
        patches = {
            "load_core_memory": lambda: {"agent_status": {"NOSE": "standby"}},
            "save_core_memory": lambda core: None,
            "_dispatch_requires_target": lambda payload: False,
            "dispatch_to_agent": lambda agent, payload: (captured.update(agent=agent, payload=payload)
                                                         or {"blocked": False}),
        }
        old = {k: getattr(LM, k) for k in patches}
        for k, v in patches.items():
            setattr(LM, k, v)
        try:
            LM.handle_dispatch("NOSE", "enumerate services", db_scan=True)
        finally:
            for k, v in old.items():
                setattr(LM, k, v)

        self.assertTrue(captured["payload"].get("db_scan"))
        self.assertEqual(captured["payload"]["description"], "enumerate services")

    def test_handle_dispatch_omits_the_flag_by_default(self):
        import logic_main as LM
        captured = {}
        patches = {
            "load_core_memory": lambda: {"agent_status": {"NOSE": "standby"}},
            "save_core_memory": lambda core: None,
            "_dispatch_requires_target": lambda payload: False,
            "dispatch_to_agent": lambda agent, payload: (captured.update(payload=payload)
                                                         or {"blocked": False}),
        }
        old = {k: getattr(LM, k) for k in patches}
        for k, v in patches.items():
            setattr(LM, k, v)
        try:
            LM.handle_dispatch("NOSE", "look around")
        finally:
            for k, v in old.items():
                setattr(LM, k, v)
        self.assertNotIn("db_scan", captured["payload"])


if __name__ == "__main__":
    unittest.main()
