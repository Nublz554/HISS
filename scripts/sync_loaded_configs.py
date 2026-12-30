#!/usr/bin/env python3
"""Keep hermes_core.json's loaded_configs in step with agents/<NAME>/config.json.

`load_agent_config` reads agents/<NAME>/config.json, NOT hermes_core.json's
loaded_configs -- so editing loaded_configs alone changes nothing, and editing
only the agent file leaves the declared view lying. Both have to be written.

This tool makes agents/<NAME>/config.json the single source of truth: it rewrites
loaded_configs[<NAME>]["tools"] from the agent file and reports anything else that
diverges, so a drift becomes visible instead of silent.

Run:  python scripts/sync_loaded_configs.py [--check]
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "hermes_core.json"
AGENTS = ROOT / "agents"


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    check_only = "--check" in sys.argv
    core = load(CORE)
    loaded = core.get("loaded_configs") or {}
    problems: list[str] = []
    changed: list[str] = []

    for agent_dir in sorted(p for p in AGENTS.iterdir() if p.is_dir()):
        name = agent_dir.name
        cfg_path = agent_dir / "config.json"
        if not cfg_path.exists():
            continue
        cfg = load(cfg_path)

        if name not in loaded:
            problems.append(f"{name}: present on disk but absent from loaded_configs")
            continue

        declared = loaded[name]
        # model_assignment / tier / paid_model / agent_name are part of the DECLARED view, so
        # they are synced like `tools` rather than merely reported. A divergence that is only
        # printed is still a lie sitting in hermes_core.json for whatever reads it next.
        for key in ("model_assignment", "tier", "paid_model", "agent_name"):
            if key not in cfg:
                continue
            if key not in declared:
                problems.append(f"{name}.{key}: in the agent file, absent from loaded_configs")
                continue
            if declared[key] != cfg[key]:
                if check_only:
                    problems.append(
                        f"{name}.{key}: DIVERGED (agent file={cfg[key]!r} "
                        f"loaded_configs={declared[key]!r})"
                    )
                else:
                    declared[key] = cfg[key]
                    changed.append(f"{name}.{key}")
        loaded[name] = declared

        if declared.get("tools") != cfg.get("tools"):
            if check_only:
                problems.append(f"{name}.tools: DIVERGED (loaded_configs != agent file)")
            else:
                declared["tools"] = cfg["tools"]
                changed.append(f"{name}.tools")
        loaded[name] = declared

        if not check_only:
            cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")

    if not check_only and changed:
        CORE.write_text(json.dumps(core, indent=2) + "\n", encoding="utf-8")

    print(f"changed: {changed or 'nothing'}")
    if problems:
        print("divergence / problems:")
        for p in problems:
            print("  -", p)
        return 1
    print("no divergence")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())