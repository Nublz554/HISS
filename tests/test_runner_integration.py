import json

import agent_runner


def test_run_task_records_audit_and_adaptive_state(tmp_path, monkeypatch):
    monkeypatch.setattr(agent_runner, "AGENTS_DIR", tmp_path / "agents")
    monkeypatch.setattr(agent_runner, "AUDIT_FILE", tmp_path / "audit.jsonl")
    agent_dir = agent_runner.AGENTS_DIR / "EYES"
    agent_dir.mkdir(parents=True)
    (agent_dir / "config.json").write_text(json.dumps({"description": "analysis", "tools": {}}))
    (agent_dir / "memory.json").write_text("{}")
    monkeypatch.setattr(agent_runner, "execute_with_hermes", lambda model, prompt, **kwargs: {
        "success": True, "stdout": "verified lab observation", "stderr": "", "returncode": 0
    })

    outcome = agent_runner.run_task({
        "id": "task-123456",
        "agent": "EYES",
        "model": "local-model",
        "payload": {"description": "analyze local lab result", "target": "192.0.2.10"},
    })

    assert outcome["status"] == "completed"
    assert outcome["adaptive_state"]["iteration"] == 1
    audit = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert audit[0]["target"] == "192.0.2.10"
    assert audit[0]["classification"] == "read_only"


def test_run_task_blocks_public_target_before_model_call(tmp_path, monkeypatch):
    monkeypatch.setattr(agent_runner, "AGENTS_DIR", tmp_path / "agents")
    monkeypatch.setattr(agent_runner, "AUDIT_FILE", tmp_path / "audit.jsonl")
    called = []
    monkeypatch.setattr(agent_runner, "execute_with_hermes", lambda *args: called.append(args))

    outcome = agent_runner.run_task({
        "id": "task-public",
        "agent": "EYES",
        "model": "local-model",
        "payload": {"description": "inspect", "target": "example.com"},
    })

    assert outcome["status"] == "blocked"
    assert called == []
    assert "scope" in outcome["error"]
