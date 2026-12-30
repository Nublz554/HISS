import json
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE))


def test_agent_prompt_includes_persistent_memory(tmp_path, monkeypatch):
    import agent_runner

    monkeypatch.setattr(agent_runner, "AGENTS_DIR", tmp_path / "agents")
    agent_dir = agent_runner.AGENTS_DIR / "EYES"
    agent_dir.mkdir(parents=True)
    (agent_dir / "config.json").write_text(json.dumps({
        "description": "analysis",
        "tools": {},
    }))
    (agent_dir / "memory.json").write_text(json.dumps({
        "agent_name": "EYES",
        "memory": {"key_finding": "preserve this"},
    }))

    prompt = agent_runner.load_agent_prompt("EYES")
    assert "preserve this" in prompt


def test_agent_prompt_excludes_task_history(tmp_path, monkeypatch):
    import agent_runner

    monkeypatch.setattr(agent_runner, "AGENTS_DIR", tmp_path / "agents")
    agent_dir = agent_runner.AGENTS_DIR / "LEGS"
    agent_dir.mkdir(parents=True)
    (agent_dir / "config.json").write_text(json.dumps({
        "description": "recon",
        "tools": {},
    }))
    marker = "NESTED_PROMPT_MARKER_9f3c"
    (agent_dir / "memory.json").write_text(json.dumps({
        "agent_name": "LEGS",
        "memory": {"key_finding": "keep me"},
        "task_history": [
            {"task_id": "t1", "summary": marker * 50},
        ],
    }))

    prompt = agent_runner.load_agent_prompt("LEGS")
    assert marker not in prompt
    assert "keep me" in prompt


def test_chat_prompt_includes_recent_conversation(tmp_path, monkeypatch):
    import patch_chat_twoway

    core_file = tmp_path / "hermes_core.json"
    core_file.write_text(json.dumps({
        "chat_log": [
            {"direction": "incoming", "text": "first message"},
            {"direction": "outgoing", "text": "first answer"},
        ]
    }))
    monkeypatch.setattr(patch_chat_twoway, "BASE_DIR", tmp_path)
    prompt = patch_chat_twoway.build_chat_prompt("second message")
    assert "first message" in prompt
    assert "first answer" in prompt
    assert "second message" in prompt
