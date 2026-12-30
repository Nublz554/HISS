"""The recursive-dispatch guard: depth, tree size, and per-limb branch caps.

DEPTH ALONE DOES NOT BOUND COST. Two children a node at depth 8 is 256 leaf runs, so the number
that actually bounds a tree is how many tasks one ROOT may produce. These tests pin that, the
generous depth a relay chain is allowed, and the tighter cap NOSE/EYES carry because a scanner
that fans out sub-scanners hammers a client host.

Every rejection must name the ceiling it hit: "recursive dispatch refused" with no number in it
cannot be told apart from a cap that `needed=true` would clear.
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import logic_orchestrator as LO  # noqa: E402


def task(tid, parent=None, depth=0, agent="NOSE"):
    return {"id": tid, "parent_id": parent, "depth": depth, "agent": agent, "status": "completed"}


def queue(*tasks):
    return {"version": "1.0", "tasks": list(tasks)}


class DepthTest(unittest.TestCase):
    def test_a_relay_chain_is_allowed_to_be_deep(self):
        for d in range(LO.MAX_DEPTH):
            ok, why = LO.guard_child_dispatch(queue(), "p", d, agent="HANDS")
            self.assertTrue(ok, f"depth {d} should still be able to spawn: {why}")

    def test_the_last_generation_may_not_spawn(self):
        ok, why = LO.guard_child_dispatch(queue(), "p", LO.MAX_DEPTH, agent="HANDS")
        self.assertFalse(ok)
        self.assertIn(str(LO.MAX_DEPTH), why)

    def test_the_depth_message_points_at_relaying(self):
        """A stopped worker has to be told what to do instead of spawning."""
        _, why = LO.guard_child_dispatch(queue(), "p", LO.MAX_DEPTH, agent="HANDS")
        self.assertIn("relay", why.lower())


class PerLimbCapTest(unittest.TestCase):
    def test_legs_and_hands_get_two_children(self):
        for limb in ("LEGS", "HANDS"):
            q = queue(task("c1", "p"), task("c2", "p"))
            ok, why = LO.guard_child_dispatch(q, "p", 0, agent=limb)
            self.assertFalse(ok, limb)
            self.assertIn("2", why)

    def test_legs_and_hands_claim_the_third_only_when_needed(self):
        q = queue(task("c1", "p"), task("c2", "p"))
        ok, _ = LO.guard_child_dispatch(q, "p", 0, needed=True, agent="HANDS")
        self.assertTrue(ok)
        q3 = queue(task("c1", "p"), task("c2", "p"), task("c3", "p"))
        ok, why = LO.guard_child_dispatch(q3, "p", 0, needed=True, agent="HANDS")
        self.assertFalse(ok)
        self.assertIn("3", why)

    def test_nose_and_eyes_get_two_children(self):
        q = queue(task("c1", "p"), task("c2", "p"))
        ok, why = LO.guard_child_dispatch(q, "p", 0, agent="NOSE")
        self.assertFalse(ok)
        self.assertIn("2", why)
        ok, _ = LO.guard_child_dispatch(q, "p", 0, agent="EYES")
        self.assertFalse(ok)

    def test_nose_and_eyes_can_claim_the_extra_slot_for_a_big_site(self):
        q = queue(task("c1", "p"), task("c2", "p"))
        ok, why = LO.guard_child_dispatch(q, "p", 0, needed=True, agent="NOSE")
        self.assertTrue(ok, why)

    def test_a_needed_claim_does_not_raise_the_cap_for_nose_beyond_three(self):
        q = queue(task("c1", "p"), task("c2", "p"), task("c3", "p"))
        ok, _ = LO.guard_child_dispatch(q, "p", 0, needed=True, agent="NOSE")
        self.assertFalse(ok)

    def test_the_slot_hint_is_only_offered_when_it_would_help(self):
        """At the default cap the +1 slot is the way through, so the message must name it."""
        q = queue(task("c1", "p"), task("c2", "p"))
        _, why = LO.guard_child_dispatch(q, "p", 0, agent="HANDS")
        self.assertIn("needed=true", why)
        _, why2 = LO.guard_child_dispatch(queue(task("c1", "p"), task("c2", "p"), task("c3", "p")),
                                          "p", 0, needed=True, agent="HANDS")
        self.assertNotIn("needed=true", why2)

    def test_an_unknown_limb_gets_the_default_caps(self):
        self.assertEqual(LO.DEFAULT_CHILD_CAPS, (2, 3))
        q = queue(task("c1", "p"), task("c2", "p"))
        ok, _ = LO.guard_child_dispatch(q, "p", 0, agent="SOMETHING_NEW")
        self.assertFalse(ok)


class TreeSizeTest(unittest.TestCase):
    def test_the_root_is_found_by_walking_parent_links(self):
        q = queue(task("root"), task("a", "root", 1), task("b", "a", 2))
        self.assertEqual(LO._root_id(q, "b"), "root")

    def test_descendants_are_counted_across_the_whole_tree(self):
        q = queue(task("root"), task("a", "root", 1), task("b", "a", 2), task("c", "a", 2))
        self.assertEqual(LO._descendant_count(q, "root"), 3)

    def test_a_second_branch_does_not_smuggle_the_tree_past_the_budget(self):
        """The per-parent cap is per node; the budget is per ROOT, and only the budget bounds."""
        tasks = [task("root")]
        for i in range(LO.MAX_DESCENDANTS_PER_ROOT):
            parent = "root" if i < 2 else f"n{i - 1}"
            tasks.append(task(f"n{i}", parent, 1))
        q = queue(*tasks)
        ok, why = LO.guard_child_dispatch(q, "n0", 1, needed=True, agent="HANDS")
        self.assertFalse(ok)
        self.assertIn(str(LO.MAX_DESCENDANTS_PER_ROOT), why)
        self.assertIn("closed", why.lower())

    def test_a_root_with_room_still_spawns(self):
        q = queue(task("root"), task("a", "root", 1))
        ok, why = LO.guard_child_dispatch(q, "root", 0, agent="HANDS")
        self.assertTrue(ok, why)


class FailClosedTest(unittest.TestCase):
    def test_an_empty_or_missing_queue_is_handled(self):
        for q in (None, {}, {"tasks": []}):
            ok, why = LO.guard_child_dispatch(q, "p", 0, agent="NOSE")
            self.assertIsInstance(ok, bool)
            self.assertIsInstance(why, str)

    def test_a_parent_that_is_not_in_the_queue_is_still_bounded_by_its_own_children(self):
        ok, _ = LO.guard_child_dispatch(
            queue(task("c1", "ghost"), task("c2", "ghost")), "ghost", 0, agent="EYES")
        self.assertFalse(ok)


if __name__ == "__main__":
    unittest.main()
