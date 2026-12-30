#!/usr/bin/env python3
"""Memory persistence: serialization hooks and pruning."""

import json
import os
import time
from pathlib import Path

BASE_DIR = Path(r"{REPO_ROOT}/HISS")
CORE_MEMORY = BASE_DIR / "hermes_core.json"


def load_core_memory():
    if CORE_MEMORY.exists():
        with open(CORE_MEMORY, "r") as f:
            return json.load(f)
    return {"identity": "LOGIC_OLLAMA_PREEM", "agents": {}}


def save_core_memory(core):
    with open(CORE_MEMORY, "w") as f:
        json.dump(core, f, indent=2)


def append_to_memory(memory_bank, entry, max_age=7200, importance_threshold=0.7):
    """Append serialized JSON to a memory bank with pruning."""
    if "entries" not in memory_bank:
        memory_bank["entries"] = []

    entry["timestamp"] = time.time()
    memory_bank["entries"].append(entry)

    now = time.time()
    memory_bank["entries"] = [
        e for e in memory_bank["entries"]
        if (now - e.get("timestamp", 0) < max_age) and
           (e.get("importance", 1.0) >= importance_threshold)
    ]

    return memory_bank


def get_agent_memory(agent_name):
    """Read an agent's isolated memory from disk."""
    agent_mem = BASE_DIR / "agents" / agent_name / "memory.json"
    if agent_mem.exists():
        with open(agent_mem, "r") as f:
            return json.load(f)
    return {"agent_name": agent_name, "memory": {}}


def save_agent_memory(agent_name, memory_data):
    """Write an agent's isolated memory to disk."""
    agent_dir = BASE_DIR / "agents" / agent_name
    agent_dir.mkdir(parents=True, exist_ok=True)
    agent_mem = agent_dir / "memory.json"
    with open(agent_mem, "w") as f:
        json.dump(memory_data, f, indent=2)
