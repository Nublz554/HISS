"""Scope-aware append-only action audit for the desktop board."""
from __future__ import annotations

import hashlib
import json
import re
import time

import scope
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_SECRET_KEYS = re.compile(r"(?i)(authorization|api[_-]?key|token|password|secret|cookie)")
_SECRET_VALUE = re.compile(r"(?i)(bearer\s+|token\s*[:=]|password\s*[:=]|secret\s*[:=])[^\s,;]+")
_DANGEROUS = re.compile(r"(?i)(rm\s+-rf|format\s+[a-z]:|shutdown|halt|del\s+/f|drop\s+database)")
_EXTERNAL = {"send_email", "send_message", "post_message", "purchase", "delete_record"}


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): "[REDACTED]" if _SECRET_KEYS.search(str(key)) else redact(item) for key, item in value.items()}
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, str):
        return _SECRET_VALUE.sub("[REDACTED]", value)
    return value


def classify_action(tool: str, arguments: dict[str, Any]) -> str:
    if tool in _EXTERNAL:
        return "external_side_effect"
    text = json.dumps(arguments, default=str)
    if _DANGEROUS.search(text):
        return "destructive"
    if tool in {"write_file", "patch"}:
        return "modifying"
    return "read_only"


def is_lab_target(target: str) -> bool:
    """True only for hosts inside the hardcoded lab network (192.0.2.0/24)."""
    host = scope.normalize_host(target)
    return scope.is_target_allowed(host, mode="lab").allowed


def is_authorized_target(target: str) -> bool:
    """Authorize program targets only through the frozen, approved scope artifact."""
    host = scope.normalize_host(target)
    artifact, _error = scope.load_scope(scope.ARTIFACT_PATH)
    if artifact is None:
        return False
    return scope.is_target_allowed(host, mode="program", scope=artifact).allowed


def is_allowed_target(target: str) -> bool:
    """Allow lab targets or explicitly authorized bounty targets."""
    return is_lab_target(target) or is_authorized_target(target)


def target_scope_mode(target: str) -> str:
    if is_lab_target(target):
        return "lab"
    if is_authorized_target(target):
        return "program"
    return "blocked"


class ActionAudit:
    def __init__(self, path: str | Path | None = None):
        # Runtime audit lives outside the repo by default (user data dir via env),
        # so a run never writes operational state into the source tree.
        import os as _os
        _base = _os.environ.get("HISS_AUDIT_HOME", "")
        default = Path(_base) / "audit.jsonl" if _base else (
            Path(_os.environ.get("LOCALAPPDATA", Path.home())) / "hiss" / "audit.jsonl"
        )
        self.path = Path(path or default)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, tool: str, arguments: dict[str, Any], *, target: str = "", approved: bool = False) -> dict[str, Any]:
        safe = redact(arguments)
        record = {
            "timestamp": time.time(), "tool": tool, "arguments": safe, "target": target,
            "classification": classify_action(tool, arguments), "approved": bool(approved),
            "argument_hash": hashlib.sha256(json.dumps(safe, sort_keys=True, default=str).encode()).hexdigest(),
        }
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")
        return record

    def read(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()]
