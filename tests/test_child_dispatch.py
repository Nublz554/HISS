"""Child dispatch: the contract is opt-in, and the guards actually refuse.

Written because on 2026-10-28 a HANDS worker recorded a GAP - the exact input a child consumes -
and stopped, since nothing had told it spawning was allowed. The spec's status table claimed a
`dispatch_child` tool was DONE; it did not exist. These tests pin the two halves that now do:

  * the prompt only carries the contract when the task opted in (--allow-children)
  * the orchestrator guard admits within the caps and refuses past each ceiling, naming it
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import pytest

import agent_runner as AR
import logic_orchestrator as LO

if __name__ == "__main__":
    # Runnable directly like its unittest sibling, instead of importing and exiting 0 having run
    # nothing - a test file that silently does nothing is a test file that never fails.
    sys.exit(pytest.main([__file__, "-q"]))


def test_contract_absent_unless_opted_in():
    p = AR.load_agent_prompt("HANDS", {}, task_id="abc123")
    assert "CHILD DISPATCH" not in p


def test_contract_present_and_names_the_task_id_when_opted_in():
    p = AR.load_agent_prompt("HANDS", {"children": True}, task_id="abc123")
    assert "CHILD DISPATCH" in p
    assert "abc123" in p                       # the worker is told its own --parent value
    assert "--parent" in p
    assert "logic_main.py dispatch" in p


def test_contract_carries_the_hard_rules():
    p = AR.load_agent_prompt("HANDS", {"children": True}, task_id="abc123")
    flat = " ".join(p.split()).lower()
    assert "in-scope hosts only" in flat
    assert "no tool-layer teeth" in flat        # denied techniques have no teeth; restraint is it
    assert "gap|<id>" in flat or "recorded gap" in flat


def test_guard_admits_first_child():
    ok, why = LO.guard_child_dispatch({"tasks": []}, "parent1", 0, agent="HANDS")
    assert ok, why


def test_guard_refuses_at_max_depth_and_names_it():
    ok, why = LO.guard_child_dispatch({"tasks": []}, "parent1", LO.MAX_DEPTH, agent="HANDS")
    assert not ok
    assert str(LO.MAX_DEPTH) in why


def test_guard_allows_two_hands_children_then_the_needed_slot_then_refuses():
    cap_default, cap_needed = LO.LIMB_CHILD_CAPS["HANDS"]
    two = {"tasks": [{"id": "c1", "parent_id": "parent1", "depth": 1},
                     {"id": "c2", "parent_id": "parent1", "depth": 1}]}
    ok, why = LO.guard_child_dispatch(two, "parent1", 0, agent="HANDS")
    assert not ok, "a plain 3rd child must be refused at the default cap"
    assert str(cap_default) in why

    ok, why = LO.guard_child_dispatch(two, "parent1", 0, needed=True, agent="HANDS")
    assert ok, why                                  # the +1 slot
    assert cap_needed == cap_default + 1

    three = {"tasks": [{"id": "c1", "parent_id": "parent1", "depth": 1},
                       {"id": "c2", "parent_id": "parent1", "depth": 1},
                       {"id": "c3", "parent_id": "parent1", "depth": 1}]}
    ok, why = LO.guard_child_dispatch(three, "parent1", 0, needed=True, agent="HANDS")
    assert not ok, "even the needed slot has a ceiling"


def test_guard_refuses_past_the_root_descendant_ceiling():
    kids = [{"id": f"d{i}", "parent_id": "root", "depth": 1}
            for i in range(LO.MAX_DESCENDANTS_PER_ROOT)]
    ok, why = LO.guard_child_dispatch({"tasks": kids}, "root", 0, agent="LEGS")
    assert not ok
    assert str(LO.MAX_DESCENDANTS_PER_ROOT) in why


def test_limited_limbs_get_two_children_not_three():
    """NOSE/EYES share LEGS/HANDS caps at two default children (authorized 2026-10-31:
    3 per limb, 2 per generation) -- a scanner that fans out sub-scanners is how a
    client host gets hammered by parallel traffic."""
    two = {"tasks": [{"id": "c1", "parent_id": "parent2", "depth": 1},
                     {"id": "c2", "parent_id": "parent2", "depth": 1}]}
    ok, why = LO.guard_child_dispatch(two, "parent2", 0, agent="NOSE")
    assert not ok, why
    ok, why = LO.guard_child_dispatch({"tasks": []}, "parent2", 0, agent="NOSE")
    assert ok, why
