#!/usr/bin/env python3
"""
Rate limit enforcement for multi-agent dispatches.
Tracks timestamps per agent and blocks dispatches exceeding configured RPS.
"""

import time
import json
from pathlib import Path
from collections import deque

BASE_DIR = Path(r"{REPO_ROOT}/HISS")
RATE_STATE_FILE = BASE_DIR / "rate_limit_state.json"


def load_rate_state():
    """Load or initialize the rate limit tracking state."""
    if RATE_STATE_FILE.exists():
        with open(RATE_STATE_FILE, "r") as f:
            return json.load(f)
    return {}


def save_rate_state(state):
    """Persist rate limit state to disk."""
    with open(RATE_STATE_FILE, "w") as f:
        json.dump(state, f, indent=2)


def check_rate_limit(agent_name, max_rps, max_per_minute=None):
    """
    Check if dispatching to agent_name would exceed rate limits.
    Returns (allowed, reason, wait_seconds).
    """
    state = load_rate_state()
    now = time.time()
    window = 60.0  # 1 minute rolling window

    agent_key = f"agent:{agent_name}"
    timestamps = state.get(agent_key, [])

    # Prune old timestamps outside the rolling window
    timestamps = [t for t in timestamps if now - t < window]

    per_minute_limit = max_per_minute if max_per_minute else (max_rps * 60)

    if len(timestamps) >= per_minute_limit:
        # Calculate wait time
        oldest = min(timestamps) - window + 0.1
        wait = oldest - now
        if wait > 0:
            return False, "PERCENT_LIMIT_EXCEEDED", round(wait, 2)

    # Also check burst RPS
    burst_window = 1.0  # 1 second window
    recent = [t for t in timestamps if now - t < burst_window]
    if len(recent) >= max_rps and recent:
        wait = 1.0 - (now - recent[0])
        if wait > 0:
            return False, "BURST_RPS_EXCEEDED", round(wait, 2)

    # Record this dispatch
    timestamps.append(now)
    state[agent_key] = timestamps
    save_rate_state(state)

    return True, None, 0


def get_agent_rate_limits(core):
    """Extract rate limits from core memory and agent configs."""
    model_routing = core.get("session_vars", {}).get("model_routing", {})
    base_rps = core.get("session_vars", {}).get("rate_limit", 50)

    limits = {}
    for agent_name, agent_config in core.get("agents", {}).items():
        cfg_file = BASE_DIR / "agents" / agent_name / "config.json"
        if cfg_file.exists():
            with open(cfg_file, "r") as f:
                cfg = json.load(f)
            max_per_minute = cfg.get("constraints", {}).get("max_requests_per_minute", base_rps)
            # A per-minute allowance below 60 still permits one request per second.
            max_rps = max(1, max_per_minute // 60)
            limits[agent_name] = {
                "max_rps": max_rps,
                "max_per_minute": max_per_minute
            }
        else:
            limits[agent_name] = {"max_rps": max(1, base_rps // 60), "max_per_minute": base_rps}

    return limits
