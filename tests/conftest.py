import importlib

import pytest


@pytest.fixture(autouse=True)
def isolate_rate_limit_state(monkeypatch, tmp_path):
    import rate_limiter
    monkeypatch.setattr(rate_limiter, "RATE_STATE_FILE", tmp_path / "rate_limit_state.json")


@pytest.fixture(autouse=True)
def isolate_board_state(monkeypatch, tmp_path):
    board_dir = tmp_path / "board"
    findings_dir = board_dir / "findings"
    agents_dir = board_dir / "agents"
    findings_dir.mkdir(parents=True, exist_ok=True)
    agents_dir.mkdir(parents=True, exist_ok=True)

    targets = {
        "logic_orchestrator": {
            "AUDIT_FILE": board_dir / "audit.jsonl",
            "CORE_MEMORY": board_dir / "hermes_core.json",
        },
        "agent_runner": {
            "AUDIT_FILE": board_dir / "audit.jsonl",
            "FINDINGS_DIR": findings_dir,
            "AGENTS_DIR": agents_dir,
            "QUEUE_FILE": board_dir / "task_queue.json",
            "CORE_MEMORY": board_dir / "hermes_core.json",
        },
        "provenance": {"PROVENANCE_FILE": board_dir / "provenance.jsonl"},
        "record_store": {"STORE_FILE": board_dir / "record_store.jsonl"},
        "escalation": {"ESCALATION_FILE": board_dir / "escalations.jsonl"},
        "classifier": {"CLASSIFICATIONS_FILE": board_dir / "classifications.jsonl"},
        "task_queue": {"QUEUE_FILE": board_dir / "task_queue.json"},
    }

    for module_name, attrs in targets.items():
        try:
            module = importlib.import_module(module_name)
        except Exception:
            continue
        for attr, value in attrs.items():
            if hasattr(module, attr):
                monkeypatch.setattr(module, attr, value)
