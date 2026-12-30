#!/usr/bin/env python3
"""Daily token-budget reset for HISS.

WHY THIS EXISTS
---------------
`check_token_budget` only ever adds to `current_usage`; nothing in
logic_orchestrator.py decrements it. Without a reset the counter ratchets
upward forever and every dispatch eventually carries a soft-limit warning,
with cloud/strategist permanently refused.

Called by a Hermes cron job. Safe to run repeatedly: resetting an already-zero
counter is a no-op that still records last_reset for auditability.

Usage:
    python reset_budget.py            # reset now
    python reset_budget.py --dry-run  # report what would be reset
"""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

BOARD = Path(r"{REPO_ROOT}/HISS")
CORE = BOARD / "hermes_core.json"


def main(argv):
    dry = "--dry-run" in argv
    if not CORE.exists():
        print(f"FAIL: {CORE} not found")
        return 1

    core = json.loads(CORE.read_text(encoding="utf-8"))
    budget = core.setdefault("session_vars", {}).setdefault("token_budget", {})
    previous = budget.get("current_usage", 0)

    if dry:
        print(f"dry-run: current_usage={previous}, soft={budget.get('soft_limit')}")
        return 0

    # keep a rolling history so a runaway is visible after the fact
    history = budget.setdefault("reset_history", [])
    history.append({
        "at": datetime.now(timezone.utc).isoformat(),
        "released": previous,
    })
    budget["reset_history"] = history[-30:]

    budget["current_usage"] = 0
    budget["last_reset"] = {
        "reason": "scheduled_daily",
        "at": datetime.now(timezone.utc).isoformat(),
        "released": previous,
    }

    CORE.write_text(json.dumps(core, indent=2), encoding="utf-8")

    # verify by reading back
    check = json.loads(CORE.read_text(encoding="utf-8"))
    now = check["session_vars"]["token_budget"]["current_usage"]
    ok = now == 0
    print(f"released {previous} tokens; current_usage now {now} "
          f"({'OK' if ok else 'FAILED TO PERSIST'})")
    print(f"last_reset: {check['session_vars']['token_budget']['last_reset']}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))