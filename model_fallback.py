#!/usr/bin/env python3
"""Fallback router - cycles through free models when caps hit."""

import json
from pathlib import Path

BASE_DIR = Path(r"{REPO_ROOT}/HISS")
REGISTRY_FILE = BASE_DIR / "model_registry.json"
USAGE_FILE = BASE_DIR / "model_usage.json"


def load_registry():
    return json.loads(REGISTRY_FILE.read_text())


def load_usage():
    if USAGE_FILE.exists():
        return json.loads(USAGE_FILE.read_text())
    return {}


def save_usage(usage):
    USAGE_FILE.write_text(json.dumps(usage, indent=2))


def pick_model(tier="operator", blocked=None):
    """Pick next available model for tier, skipping blocked ones."""
    blocked = blocked or []
    reg = load_registry()
    usage = load_usage()
    chain = reg["conglomerate"].get(tier, [])
    limits = reg.get("weekly_limits", {})

    for model in chain:
        if model in blocked:
            continue
        used = usage.get(model, 0)
        limit = limits.get(model, 9999999)
        if used < limit * 0.85:
            return model
    return chain[-1] if chain else None


def record_usage(model, tokens):
    usage = load_usage()
    usage[model] = usage.get(model, 0) + tokens
    # Also track OpenRouter models under a unified key to aggregate token spend
    if model.startswith("openrouter:") or "openrouter" in model:
        usage["openrouter"] = usage.get("openrouter", 0) + tokens
    save_usage(usage)


def get_conglomerate_status():
    reg = load_registry()
    usage = load_usage()
    status = {}
    for tier, chain in reg["conglomerate"].items():
        status[tier] = []
        for m in chain:
            used = usage.get(m, 0)
            limit = reg.get("weekly_limits", {}).get(m, 9999999)
            pct = (used / limit * 100) if limit != 9999999 else 0
            status[tier].append(f"{m}: {used}/{limit} ({pct:.1f}%)")
    return status
