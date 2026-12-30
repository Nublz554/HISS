import json

import pytest

import logic_orchestrator


@pytest.fixture(autouse=True)
def _isolate_hiss_stores(monkeypatch, tmp_path):
    # Dispatch now raises host/technique-scoped escalations and records encounters.
    # Point both stores at per-test temp files so state cannot leak between tests
    # (a host-scoped escalation from one test would otherwise block another test's target).
    import escalation
    import record_store
    monkeypatch.setattr(escalation, "ESCALATION_FILE", tmp_path / "escalations.jsonl")
    monkeypatch.setattr(record_store, "STORE_FILE", tmp_path / "record_store.jsonl")


def test_dispatch_rejects_security_task_without_target(monkeypatch):
    result = logic_orchestrator.dispatch_to_agent("EYES", {"description": "run reconnaissance scan"})
    assert result["blocked"] is True
    assert "explicit target" in result["error"]


def test_dispatch_rejects_public_target_without_scope(monkeypatch, tmp_path):
    monkeypatch.setattr(logic_orchestrator, "load_core_memory", lambda: {
        "session_vars": {"token_budget": {"current_usage": 0}},
        "agents": {"EYES": {}},
    })
    result = logic_orchestrator.dispatch_to_agent(
        "EYES", {"description": "run reconnaissance", "target": "example.com"}
    )
    assert result["blocked"] is True
    assert "scope" in result["error"]


def test_dispatch_allows_scoped_program_target(monkeypatch, tmp_path):
    core = logic_orchestrator.load_core_memory()
    core.setdefault("session_vars", {}).setdefault("token_budget", {})["current_usage"] = 0
    monkeypatch.setattr(logic_orchestrator, "load_core_memory", lambda: core)
    monkeypatch.setattr(logic_orchestrator, "save_core_memory", lambda value: None)
    monkeypatch.setattr(logic_orchestrator, "record_usage", lambda *args: None)
    monkeypatch.setattr(logic_orchestrator, "notify_task_update", lambda *args: None)
    queue_path = tmp_path / "queue.json"
    monkeypatch.setattr(logic_orchestrator, "load_queue", lambda: {"version": "1.0", "tasks": []})
    monkeypatch.setattr(logic_orchestrator, "save_queue", lambda queue: queue_path.write_text(json.dumps(queue)))

    # Program mode reads a frozen, human-approved artifact. Build one, approve it, and
    # point scope.ARTIFACT_PATH at it -- this is the real current contract.
    import scope
    artifact = tmp_path / "scope_active.json"
    artifact.write_text(json.dumps(scope.build_scope("test-engagement", allow=["example.com"])))
    scope.approve_scope(artifact, "tester")
    monkeypatch.setattr(scope, "ARTIFACT_PATH", artifact)

    result = logic_orchestrator.dispatch_to_agent(
        "EYES",
        {"description": "run reconnaissance", "target": "example.com", "scope_mode": "program"},
    )
    assert result["to"] == "EYES"


def test_dispatch_preserves_target_in_queued_task(monkeypatch, tmp_path):
    core = logic_orchestrator.load_core_memory()
    core.setdefault("session_vars", {}).setdefault("token_budget", {})["current_usage"] = 0
    monkeypatch.setattr(logic_orchestrator, "load_core_memory", lambda: core)
    monkeypatch.setattr(logic_orchestrator, "save_core_memory", lambda value: None)
    monkeypatch.setattr(logic_orchestrator, "record_usage", lambda *args: None)
    monkeypatch.setattr(logic_orchestrator, "notify_task_update", lambda *args: None)
    queue_path = tmp_path / "queue.json"
    monkeypatch.setattr(logic_orchestrator, "load_queue", lambda: {"version": "1.0", "tasks": []})
    monkeypatch.setattr(logic_orchestrator, "save_queue", lambda queue: queue_path.write_text(json.dumps(queue)))

    result = logic_orchestrator.dispatch_to_agent(
        "EYES", {"description": "run reconnaissance", "target": "192.0.2.10"}
    )
    assert result["to"] == "EYES"
    queued = json.loads(queue_path.read_text())["tasks"][0]
    assert queued["payload"]["target"] == "192.0.2.10"
    assert queued["scope"]["target"] == "192.0.2.10"
