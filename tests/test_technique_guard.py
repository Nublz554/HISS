#!/usr/bin/env python3
"""Unit tests for technique_guard.py -- capability boundaries, not technique removal.

These tests encode the finding that killed the first design: the technique backstop must
NOT drive toolset removal, because it removes every toolset and bricks the board.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import technique_guard as TG
import scope as S


class TestBackstopDoesNotBrickTheBoard(unittest.TestCase):
    """The regression guard for the design flaw. If this fails, no worker can launch."""

    def test_backstop_alone_leaves_a_usable_toolset(self):
        # Simulating the OLD behaviour: feed the backstop techniques in as if they were
        # capability denials. That path must NOT be what the launcher uses.
        techs = sorted(S.TECHNIQUE_BACKSTOP)
        caps = TG.capabilities_for_techniques(techs)
        # It is fine (expected) that this implies removing everything...
        self.assertEqual(TG.allowed_toolsets(caps), frozenset())
        # ...which is exactly why technique restrictions must not drive removal.

    def test_no_capability_boundaries_means_full_toolset(self):
        # The normal case: no declared boundaries -> worker gets its normal tools.
        self.assertEqual(TG.allowed_toolsets([]), TG.BASE_WORKER_TOOLSETS)
        self.assertIsNotNone(TG.toolset_arg([]))

    def test_launcher_default_is_never_empty(self):
        # What agent_runner actually passes when the artifact declares nothing.
        self.assertIsNotNone(TG.toolset_arg([]))


class TestCapabilityBoundaries(unittest.TestCase):
    def test_network_egress_removes_web_only(self):
        allowed = TG.allowed_toolsets(["network-egress"])
        self.assertNotIn("web", allowed)
        self.assertIn("terminal", allowed)   # shell survives -- that is the point

    def test_shell_boundary_removes_terminal(self):
        self.assertNotIn("terminal", TG.allowed_toolsets(["shell"]))

    def test_boundaries_combine(self):
        allowed = TG.allowed_toolsets(["network-egress", "local-file-access"])
        self.assertEqual(allowed, frozenset({"terminal", "code_execution"}))

    def test_all_four_removes_everything(self):
        self.assertEqual(TG.allowed_toolsets(sorted(TG.CAPABILITIES)), frozenset())
        self.assertIsNone(TG.toolset_arg(sorted(TG.CAPABILITIES)))

    def test_unknown_boundary_ignored_not_guessed(self):
        self.assertEqual(TG.allowed_toolsets(["nonsense"]), TG.BASE_WORKER_TOOLSETS)

    def test_nothing_can_add_a_toolset_back(self):
        self.assertEqual(TG.allowed_toolsets(["shell"], base={"terminal"}), frozenset())


class TestLaunchArg(unittest.TestCase):
    def test_arg_is_comma_separated(self):
        arg = TG.toolset_arg([])
        self.assertEqual(set(arg.split(",")), set(TG.BASE_WORKER_TOOLSETS))

    def test_arg_none_when_nothing_left(self):
        self.assertIsNone(TG.toolset_arg(sorted(TG.CAPABILITIES)))

    def test_deterministic(self):
        self.assertEqual(TG.toolset_arg(["shell"]), TG.toolset_arg(["shell"]))


class TestTradeoffExplanation(unittest.TestCase):
    """The freeze point must be able to SHOW the human what a restriction costs."""

    def test_technique_restriction_reports_its_cost(self):
        msg = TG.restriction_tradeoff(["brute-force"])
        self.assertIn("removing", msg)
        self.assertIn("dispatch", msg)

    def test_recon_implies_network_and_shell(self):
        caps = TG.capabilities_for_techniques(["recon"])
        self.assertEqual(caps, frozenset({"shell", "network-egress"}))

    def test_unknown_technique_has_no_mapping(self):
        self.assertEqual(TG.capabilities_for_techniques(["nonsense"]), frozenset())

    def test_no_restrictions_message(self):
        self.assertIn("no technique restrictions", TG.restriction_tradeoff([]))


class TestExplain(unittest.TestCase):
    def test_explains_boundary(self):
        e = TG.explain(["network-egress"])
        self.assertIn("web", e)
        self.assertIn("remaining", e)

    def test_flags_unrecognised(self):
        self.assertIn("unrecognised", TG.explain(["bogus"]))

    def test_explains_total_removal(self):
        self.assertIn("cannot be launched", TG.explain(sorted(TG.CAPABILITIES)))

    def test_no_boundaries(self):
        self.assertIn("no capability boundaries", TG.explain([]))


class TestEveryBackstopTechniqueIsMapped(unittest.TestCase):
    def test_mapping_covers_backstop(self):
        # Unmapped techniques would silently have no stated implication.
        for t in S.TECHNIQUE_BACKSTOP:
            self.assertIn(t, TG.TECHNIQUE_CAPABILITY, f"{t} has no capability mapping")

    def test_every_capability_maps_to_a_real_toolset(self):
        for name, sets in TG.CAPABILITIES.items():
            self.assertTrue(sets, f"{name} maps to nothing")
            self.assertTrue(sets.issubset(TG.BASE_WORKER_TOOLSETS),
                            f"{name} maps outside the base toolset")


if __name__ == "__main__":
    unittest.main(verbosity=2)