#!/usr/bin/env python3
"""The worker prompt must carry authorisation it can VERIFY, not a claim it must trust.

Why this exists: a worker receives its authorisation as prompt text plus its own injected memory
block, and it should treat both as untrusted. With nothing checkable it can only trust the text or
refuse -- and one pass refused outright (`reason: authorization_unverifiable`, zero requests),
correctly, arguing that the legal exposure would fall on the account holder rather than the prompt.

These tests pin three things:
  * the block renders the checkable provenance (artifact path, approved hash, approver, expiry, deny)
    AND the decision for the task's own target, with the rule that matched;
  * it NEVER raises -- prompt building must succeed whatever state the scope is in -- and it returns
    "" for lab mode, so lab dispatches are unchanged;
  * it is actually CALLED on the prompt path (existence is not integration: a renderer nobody calls
    reads as finished and is not).

Run: python -m pytest tests/test_scope_provenance_prompt.py -q
"""

import ast
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import agent_runner as AR
import scope as S


def make_approved(tmp_path, allow=("*.mi.com", "mi.com"), deny=("sec.{CLIENT}.com",)):
    """A genuinely approved artifact, built through the module's own approval path."""
    art = S.build_scope("test-engagement", allow=list(allow), deny=list(deny), mode="program",
                        techniques_allowed=["recon"])
    path = tmp_path / "scope_active.json"
    path.write_text(json.dumps(art), encoding="utf-8")
    S.approve_scope(path, "tester")
    loaded, err = S.load_scope(path)
    assert loaded is not None, err
    return loaded


def test_lab_mode_renders_nothing(tmp_path):
    """No artifact means no block -- lab dispatches must be byte-identical to before."""
    assert AR._scope_provenance_block(None) == ""
    assert AR._scope_provenance_block({}) == "" or "AUTHORISATION" in AR._scope_provenance_block({})


def test_block_carries_the_checkable_provenance(tmp_path):
    scope = make_approved(tmp_path)

    block = AR._scope_provenance_block(scope, targets=["sub.mi.com"])

    assert "AUTHORISATION" in block
    assert scope["engagement"] in block
    assert str(AR.SCOPE.ARTIFACT_PATH) in block
    assert scope["approved_hash"] in block
    assert "tester" in block
    assert scope["expires"] in block
    assert "sec.{CLIENT}.com" in block


def test_block_states_the_decision_and_the_rule_for_the_task_target(tmp_path):
    scope = make_approved(tmp_path)

    block = AR._scope_provenance_block(scope, targets=["sub.mi.com"])

    assert "sub.mi.com" in block
    assert "ALLOW" in block
    assert "*.mi.com" in block, "the matching rule must be shown, not just the verdict"


def test_block_shows_an_out_of_scope_target_as_refused(tmp_path):
    scope = make_approved(tmp_path)

    block = AR._scope_provenance_block(scope, targets=["evil.example.com"])

    assert "evil.example.com" in block
    assert "UNKNOWN" in block
    assert "ALLOW" not in block.split("evil.example.com")[1].splitlines()[0]


def test_block_tells_the_worker_it_may_refuse(tmp_path):
    """The whole point: refusing is an acceptable outcome, so the fix is evidence not coercion."""
    scope = make_approved(tmp_path)

    block = AR._scope_provenance_block(scope, targets=["sub.mi.com"])

    assert "SEND NOTHING" in block
    assert "acceptable" in block


def test_block_never_raises_on_a_malformed_scope():
    """Prompt building must survive any scope state -- a raise here costs the whole dispatch."""
    malformed = [
        {"engagement": "x", "deny": "not-a-list", "approved_hash": None},
        {"engagement": None, "allow": None, "deny": [None, 42], "expires": object()},
        {"mode": "program", "allow": [None], "techniques": "nonsense"},
    ]
    for scope in malformed:
        block = AR._scope_provenance_block(scope, targets=["sub.mi.com", None, ""])
        assert isinstance(block, str)


def test_block_survives_a_target_that_is_not_a_string():
    assert isinstance(AR._scope_provenance_block(
        {"engagement": "x", "deny": [], "approved": True}, targets=[None, 42, ""]), str)


def test_the_block_reaches_the_worker_prompt(tmp_path, monkeypatch):
    """End to end through run_task: the rendered block must reach the prompt handed to the worker.

    Note where the injection happens: execute_with_hermes RECEIVES the prompt, run_task BUILDS it.
    So driving execute_with_hermes directly proves nothing about the block -- run_task has to run.
    """
    monkeypatch.setattr(AR, "FINDINGS_DIR", tmp_path / "findings")
    monkeypatch.setattr(AR, "save_agent_result", lambda *a, **k: None)
    real_scope, _err = AR.SCOPE.load_scope(AR.SCOPE.ARTIFACT_PATH)
    assert real_scope, "the real approved artifact must be present for this test"
    # Take the probe host FROM the live artifact. This test originally hardcoded the host of the
    # engagement that was live when it was written; when the scope moved on, the gate correctly
    # refused the stale host and the test read as a code regression. A test that pins one
    # engagement's target is testing the artifact, not the prompt.
    probe = next((str(p).lstrip("*.") for p in (real_scope.get("allow") or []) if str(p).strip()), "")
    assert probe, "the live artifact names no target to probe with"

    seen = {}

    def fake_exec(model, prompt, **kwargs):
        seen["prompt"] = prompt
        return {"success": True, "stdout": "DONE|t|ok\n", "stderr": "", "returncode": 0,
                "truncated": False, "failure_reason": None, "exit_reason": "ok"}

    monkeypatch.setattr(AR, "execute_with_hermes", fake_exec)

    AR.run_task({
        "id": "argv0000-0000-4000-8000-000000000001",
        "agent": "NOSE",
        "status": "pending",
        "depth": 0,
        "payload": {"description": "provenance wiring probe", "target": probe,
                    "scope_mode": "program", "max_seconds": 5, "max_iterations": 1},
    })

    prompt = seen.get("prompt") or ""
    assert "AUTHORISATION" in prompt, "run_task did not put the authorisation block in the prompt"
    assert real_scope["approved_hash"] in prompt, "the approved hash never reached the worker"
    assert str(AR.SCOPE.ARTIFACT_PATH) in prompt, "the worker was not told where the artifact is"
    assert probe in prompt and "ALLOW" in prompt, "the task target's own decision is missing"
    assert "SEND NOTHING" in prompt



def test_the_block_is_actually_called_on_the_prompt_path():
    """Existence is not integration: assert run_task CALLS it, by reading the AST not the text."""
    src = (Path(AR.__file__)).read_text(encoding="utf-8")
    tree = ast.parse(src)
    run_task = next((n for n in ast.walk(tree)
                     if isinstance(n, ast.FunctionDef) and n.name == "run_task"), None)
    assert run_task is not None, "run_task not found"

    called = {n.func.id for n in ast.walk(run_task)
              if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
    assert "_scope_provenance_block" in called, (
        "run_task no longer calls _scope_provenance_block -- the worker prompt has lost the "
        "authorisation it needs to verify, and a fresh worker can only refuse")

    # and the rendered block must reach the prompt, not just be computed
    names = {n.id for n in ast.walk(run_task) if isinstance(n, ast.Name)}
    assert "scope_block" in names, "scope_block is computed but never used in the prompt"
