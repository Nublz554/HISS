"""`--serpent-scan`: the opt-in that lets a limb look for tools it does not have.

The flag has two halves that already exist and one that never did:

  * `serpent_search.py`  -- PROPOSES candidates. Cannot install; a static-scan test keeps it that way.
  * `serpent_arm.py`     -- WIRES a tool into a limb's own `tools` table, but only if the executable
                            already resolves on this host.
  * `--serpent-scan`     -- the dispatch flag that tells a worker to use both. **This is the part
                            that was never implemented**: the string appears nowhere in the board.

What must not be softened while building it, because this is the path from "a model suggested a
tool" to "the board runs it against a client's host":

  * A tool is adoptable only if it is ALREADY on the host. No download, no install, ever. A gap that
    can only be closed by fetching something gets REPORTED, not closed.
  * The wiring lands for the worker's NEXT dispatch -- its tools were fixed at spawn. A worker that
    believes it just armed itself mid-run will call a tool that is not there.
"""

import pathlib
import sys
import unittest

BOARD = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BOARD))

import agent_runner as AR          # noqa: E402


class SerpentScanContractTest(unittest.TestCase):
    """The prompt block a worker gets when the task opts in."""

    def _prompt(self, **payload):
        return AR.load_agent_prompt("NOSE", payload=payload)

    def test_absent_without_the_flag(self):
        self.assertNotIn("SELF-ARM", self._prompt().upper())

    def test_absent_when_the_flag_is_false(self):
        self.assertNotIn("SELF-ARM", self._prompt(serpent_scan=False).upper())

    def test_present_when_the_flag_is_set(self):
        self.assertIn("SELF-ARM", self._prompt(serpent_scan=True).upper())

    def test_no_payload_leaves_the_prompt_unchanged(self):
        self.assertEqual(AR.load_agent_prompt("EYES"),
                         AR.load_agent_prompt("EYES", payload={}))

    def test_it_forbids_fetching_a_tool(self):
        # The whole boundary. If this wording softens, the board can be talked into installing.
        p = self._prompt(serpent_scan=True).lower()
        self.assertTrue("no download" in p or "never downloads" in p)
        self.assertIn("report", p)
        for banned in ("curl ", "wget ", "pip install", "npm install", "git clone"):
            self.assertNotIn(banned, p, "the contract must not hand the worker an install recipe")

    def test_it_states_that_wiring_lands_next_dispatch(self):
        # Otherwise the worker expects the tool it just adopted to work in this very run.
        p = self._prompt(serpent_scan=True).lower()
        self.assertIn("next", p)
        self.assertTrue("this run" in p or "not this" in p)

    def test_it_names_the_unreadable_case_honestly(self):
        p = self._prompt(serpent_scan=True).upper()
        self.assertIn("COULD NOT", p)
        self.assertIn("NOT", p)

    def test_it_names_both_halves(self):
        p = self._prompt(serpent_scan=True)
        self.assertIn("serpent_arm", p)
        self.assertIn("serpent_search", p)

    def test_contract_survives_a_missing_module(self):
        # Prompt building must not raise because a sibling module is broken.
        real = sys.modules.pop("serpent_arm", None)
        sys.modules["serpent_arm"] = None            # forces ImportError inside the contract
        try:
            p = AR.load_agent_prompt("NOSE", payload={"serpent_scan": True})
            self.assertIsInstance(p, str)
            self.assertIn("UNAVAILABLE", p.upper())
        finally:
            sys.modules.pop("serpent_arm", None)
            if real is not None:
                sys.modules["serpent_arm"] = real


class SerpentScanIndependenceTest(unittest.TestCase):
    """--serpent-scan and --db-scan are separate opt-ins and must not imply each other."""

    def test_db_scan_alone_does_not_arm(self):
        p = AR.load_agent_prompt("NOSE", payload={"db_scan": True})
        self.assertNotIn("SELF-ARM", p.upper())

    def test_serpent_scan_alone_does_not_hand_over_the_db(self):
        p = AR.load_agent_prompt("NOSE", payload={"serpent_scan": True})
        self.assertNotIn("LOCAL CVE DATABASE", p)

    def test_both_together_carry_both(self):
        p = AR.load_agent_prompt("NOSE", payload={"db_scan": True, "serpent_scan": True})
        self.assertIn("LOCAL CVE DATABASE", p)
        self.assertIn("SELF-ARM", p.upper())

    def test_the_payload_key_is_named_for_the_flag(self):
        self.assertEqual(AR.SERPENT_SCAN_KEY, "serpent_scan")


class SerpentScanPlumbingTest(unittest.TestCase):
    """The prompt block is worthless if the flag never reaches the payload.

    Everything under `handle_dispatch` is stubbed out, including `save_core_memory`, so this
    test cannot flip a limb's real status or write a queue row while proving the wiring.
    """

    def _dispatch_payload(self, **flags):
        import logic_main as LM
        captured = {}
        saved = (LM.load_core_memory, LM.save_core_memory, LM.dispatch_to_agent,
                 LM._dispatch_requires_target)
        LM.load_core_memory = lambda: {"agent_status": {"NOSE": "standby"}}
        LM.save_core_memory = lambda core: None
        LM._dispatch_requires_target = lambda payload: False
        LM.dispatch_to_agent = lambda agent, payload: captured.update(payload) or {}
        try:
            LM.handle_dispatch("NOSE", "enumerate the admin surface", target=None, mode="lab",
                               **flags)
        finally:
            (LM.load_core_memory, LM.save_core_memory, LM.dispatch_to_agent,
             LM._dispatch_requires_target) = saved
        return captured

    def test_the_flag_reaches_the_payload(self):
        self.assertTrue(self._dispatch_payload(serpent_scan=True).get("serpent_scan"))

    def test_off_by_default(self):
        self.assertNotIn("serpent_scan", self._dispatch_payload())

    def test_it_does_not_imply_db_scan(self):
        self.assertNotIn("db_scan", self._dispatch_payload(serpent_scan=True))

    def test_db_scan_does_not_imply_it(self):
        self.assertNotIn("serpent_scan", self._dispatch_payload(db_scan=True))

    def test_the_cli_switch_is_valueless(self):
        """Routed through _pop_flag it would eat the first word of the task description."""
        import logic_main as LM
        args = ["NOSE", "scan", "it", "--serpent-scan", "--target", "host"]
        self.assertTrue(LM._pop_bool_flag(args, "--serpent-scan"))
        self.assertNotIn("--serpent-scan", args)
        self.assertIn("scan", args)


if __name__ == "__main__":
    unittest.main()
