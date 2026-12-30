#!/usr/bin/env python3
"""Spend tracker for Hermes usage.

WHY: t1 asked to track balance used and be warned when it drops to a threshold
(default $35). Hermes cannot read the Nous Portal balance directly, so this tracks
two things:

  1. The Portal balance t1 reports (source of truth) -- `--set-balance N`.
  2. Hermes's own cost estimate from `hermes insights` (a proxy for spend since the
     last balance report). NOTE: insights uses a rolling 30-day window, so its number
     can go DOWN when old sessions age out. Treat the delta as an estimate, not a
     ledger of truth.

Usage:
    python spend_check.py                 # report remaining + warn if at/below threshold
    python spend_check.py --set-balance 59.69
    python spend_check.py --threshold 35
    python spend_check.py --history
"""
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

LEDGER = Path(__file__).resolve().parent / "spend_ledger.json"
DEFAULT_THRESHOLD = 35.0


def _now():
    return datetime.now(timezone.utc).isoformat()


def load():
    if LEDGER.exists():
        return json.loads(LEDGER.read_text(encoding="utf-8"))
    return {"baseline_balance": None, "threshold": DEFAULT_THRESHOLD,
            "baseline_insights": None, "snapshots": []}


def save(d):
    LEDGER.write_text(json.dumps(d, indent=2), encoding="utf-8")


def insights_cost():
    """Parse 'Estimated: ~$X' out of `hermes insights`. None if unavailable."""
    try:
        out = subprocess.run(["hermes", "insights"], capture_output=True,
                             text=True, timeout=120).stdout
    except Exception:
        return None
    m = re.search(r"Estimated:\s*~?\$([0-9]+(?:\.[0-9]+)?)", out)
    return float(m.group(1)) if m else None


def main(argv):
    d = load()
    if "--set-balance" in argv:
        i = argv.index("--set-balance")
        d["baseline_balance"] = float(argv[i + 1])
        d["baseline_insights"] = insights_cost()
        d["set_at"] = _now()
        save(d)
        print(f"baseline balance set to ${d['baseline_balance']:.2f}; "
              f"insights snapshot ${d['baseline_insights']}")
        return 0
    if "--threshold" in argv:
        i = argv.index("--threshold")
        d["threshold"] = float(argv[i + 1])
        save(d)
        print(f"warning threshold set to ${d['threshold']:.2f}")
        return 0
    if "--history" in argv:
        print(json.dumps(d.get("snapshots", []), indent=2))
        return 0

    if d.get("baseline_balance") is None:
        print("no baseline set. Run: python spend_check.py --set-balance <balance>")
        return 1

    now_cost = insights_cost()
    base_cost = d.get("baseline_insights")
    spent_since = None
    if now_cost is not None and base_cost is not None:
        spent_since = max(0.0, now_cost - base_cost)

    remaining = d["baseline_balance"] - (spent_since or 0.0)
    thr = float(d.get("threshold", DEFAULT_THRESHOLD))

    d.setdefault("snapshots", []).append({
        "at": _now(), "insights": now_cost, "spent_since_baseline": spent_since,
        "estimated_remaining": round(remaining, 2),
    })
    d["snapshots"] = d["snapshots"][-50:]
    save(d)

    print(f"baseline balance : ${d['baseline_balance']:.2f} (set {d.get('set_at','?')[:19]})")
    print(f"insights cost    : ${now_cost:.2f}" if now_cost is not None else "insights cost    : n/a")
    print(f"spent since base : ${spent_since:.2f}" if spent_since is not None else "spent since base : n/a")
    print(f"est. remaining   : ${remaining:.2f}   (threshold ${thr:.2f})")
    if remaining <= thr:
        print(f"\n*** WARNING: estimated balance ${remaining:.2f} has hit the "
              f"${thr:.2f} threshold. ***")
        return 2
    print(f"ok — ${remaining - thr:.2f} above the warning line")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))