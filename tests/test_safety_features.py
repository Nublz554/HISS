import json
from pathlib import Path

import audit_log
import adaptive_loop


def test_adaptive_loop_stops_after_convergence():
    loop = adaptive_loop.AdaptiveLoop(max_iterations=5)
    assert loop.update({"confidence": 0.8, "next_action": "verify"})["stop"] is False
    assert loop.update({"confidence": 0.8, "next_action": "verify"})["stop"] is True


def test_audit_redacts_secret_values(tmp_path):
    audit = audit_log.ActionAudit(tmp_path / "audit.jsonl")
    record = audit.record(
        "terminal",
        {"command": "curl http://lab.local", "Authorization": "Bearer supersecret"},
        target="lab.local",
    )
    assert record["classification"] == "read_only"
    assert "supersecret" not in json.dumps(record)
    assert audit.read()[0]["target"] == "lab.local"


def test_audit_classifies_dangerous_and_external_actions():
    assert audit_log.classify_action("terminal", {"command": "rm -rf /"}) == "destructive"
    assert audit_log.classify_action("send_message", {}) == "external_side_effect"


def test_scope_guard_allows_only_lab_targets():
    # Lab scope is hardcoded to 192.0.2.0/24; anything else (incl. .local) is denied.
    assert audit_log.is_lab_target("192.0.2.10")
    assert not audit_log.is_lab_target("http://thales.local")
    assert not audit_log.is_lab_target("https://example.com")
