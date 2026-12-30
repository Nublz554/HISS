"""Explicit lab/bounty scope loading and target authorization.

NOTE: superseded by scope.py, which is now the single source of truth for the guard path.
"""
from __future__ import annotations

import fnmatch
import json
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

BASE_DIR = Path(r"{REPO_ROOT}/HISS")
SCOPE_FILE = BASE_DIR / "bounty_scope.json"


def _host(target: str) -> str:
    parsed = urlparse(target if "://" in target else f"https://{target}")
    return (parsed.hostname or "").lower().rstrip(".")


def load_scope(path: str | Path | None = None) -> dict:
    scope_path = Path(path or SCOPE_FILE)
    if not scope_path.exists():
        return {"mode": "lab", "authorized": False, "targets": []}
    data = json.loads(scope_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("scope file must contain a JSON object")
    return data


def target_allowed(target: str, scope: dict) -> bool:
    host = _host(target)
    if not host:
        return False
    mode = scope.get("mode", "lab")
    if mode == "lab":
        from audit_log import is_lab_target
        return is_lab_target(target)
    if mode != "bounty" or scope.get("authorized") is not True:
        return False
    if scope.get("expires_at") and scope["expires_at"] < datetime.now(timezone.utc).isoformat():
        return False
    patterns = [str(pattern).lower() for pattern in scope.get("targets", [])]
    excluded = [str(pattern).lower() for pattern in scope.get("excluded_targets", [])]
    if any(fnmatch.fnmatch(host, pattern) for pattern in excluded):
        return False
    return any(fnmatch.fnmatch(host, pattern) for pattern in patterns)


def scope_rate_limit(scope: dict) -> float:
    try:
        return max(0.01, float(scope.get("rate_limit_rps", 1)))
    except (TypeError, ValueError):
        return 1.0


def validate_scope(scope: dict) -> list[str]:
    errors = []
    if scope.get("mode") != "bounty":
        errors.append("mode must be bounty")
    if scope.get("authorized") is not True:
        errors.append("authorized must be true")
    if not scope.get("program"):
        errors.append("program is required")
    if not isinstance(scope.get("targets"), list) or not scope["targets"]:
        errors.append("targets must be a non-empty list")
    if not scope.get("rate_limit_rps") or float(scope["rate_limit_rps"]) <= 0:
        errors.append("rate_limit_rps must be positive")
    return errors
