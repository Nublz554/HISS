import pytest

from tool_guard import ToolGuard


def test_guard_logs_and_allows_read_only_lab_action(tmp_path):
    guard = ToolGuard(tmp_path / "audit.jsonl")
    result = guard.run("terminal", {"command": "nmap -sV 192.0.2.10"}, lambda: "ok", target="192.0.2.10")
    assert result == "ok"
    assert guard.audit.read()[0]["classification"] == "read_only"


def test_guard_blocks_public_target(tmp_path):
    guard = ToolGuard(tmp_path / "audit.jsonl")
    with pytest.raises(PermissionError):
        guard.check("terminal", {"command": "nmap example.com"}, target="example.com")


def test_guard_requires_approval_for_destructive_action(tmp_path):
    guard = ToolGuard(tmp_path / "audit.jsonl")
    with pytest.raises(PermissionError):
        guard.check("terminal", {"command": "rm -rf /"}, target="192.0.2.10")
