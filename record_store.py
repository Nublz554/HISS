#!/usr/bin/env python3
"""Record store for HISS -- engagement memory that costs no context.

WHY THIS EXISTS

Across a long engagement LOGIC re-evaluates the same host, link, or IP repeatedly. It cannot
hold that history in context -- that is the token sink this module exists to remove -- and it
also cannot forget it, because re-testing something it already cleared is wasted work and
re-touching something out of scope is a problem.

TWO RULES THAT DEFINE THE DESIGN

1. QUERY, NEVER LOAD.
   LOGIC asks "have I seen this host?" and gets a short answer back. If the record had to be
   carried in context to be useful, the fix would cost exactly what the problem costs.

2. RECORD ENCOUNTERS, NEVER INTERACTIONS.
   Logging "this host appeared in the program doc and is out of scope" is memory: it stops
   needless re-evaluation and it is safe to keep forever.
   Logging "we scanned this host and it is out of scope" is not a memory -- it is EVIDENCE OF
   A VIOLATION. This module refuses to write that, rather than trusting callers not to.

   The memory value comes from what was NOTICED, not what was TOUCHED. Same benefit, no
   exposure. See docs/HISS_SCOPE_AND_INJECTION_SPEC.md section 8.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(r"{REPO_ROOT}/HISS")
STORE_FILE = BASE_DIR / "record_store.jsonl"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _norm(host: str) -> str:
    """Normalise via scope.py so both modules agree on what a host is."""
    try:
        import scope as S
        return S.normalize_host(host)
    except Exception:
        return str(host or "").strip().lower().rstrip(".")


@dataclass(frozen=True)
class Record:
    host: str
    first_seen: str
    last_seen: str
    source: str
    in_scope: bool
    reason: str
    engagement: str
    touched: bool
    touch_count: int
    encounters: int

    def describe(self) -> str:
        state = "IN SCOPE" if self.in_scope else "OUT OF SCOPE"
        touched = f", touched {self.touch_count}x" if self.touched else ", never touched"
        return f"{self.host} [{state}{touched}] via {self.source} ({self.reason})"


# ── Writing ──────────────────────────────────────────────────────────────────

def _append(rec: dict) -> None:
    STORE_FILE.parent.mkdir(parents=True, exist_ok=True)
    with STORE_FILE.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")


def record_encounter(host: str, source: str, in_scope: bool, reason: str = "",
                     engagement: str = "") -> Record:
    """Record that a host was NOTICED. Safe for in-scope and out-of-scope hosts alike.

    Never implies the host was contacted. This is the only way an out-of-scope host should
    ever enter the store.
    """
    h = _norm(host)
    if not h:
        raise ValueError("host is required")
    _append({
        "op": "encounter", "host": h, "source": str(source), "in_scope": bool(in_scope),
        "reason": str(reason), "engagement": str(engagement), "at": _now_iso(),
    })
    return _replay()[h]


def record_interaction(host: str, engagement: str = "", note: str = "") -> Record:
    """Record that a host was TOUCHED.

    REFUSES for a host that is not recorded in scope. An out-of-scope interaction is not
    data to be filed, it is a boundary breach -- the correct response is an escalation,
    not a log line.
    """
    h = _norm(host)
    if not h:
        raise ValueError("host is required")
    existing = _replay().get(h)
    if existing is None:
        raise PermissionError(
            f"refusing to record an interaction with {h}: no encounter on record. "
            f"Record the encounter first, and check scope before touching anything."
        )
    if not existing.in_scope:
        raise PermissionError(
            f"refusing to record an interaction with {h}: recorded OUT OF SCOPE "
            f"({existing.reason}). This is evidence of a violation, not a memory. "
            f"Raise an escalation instead of logging it."
        )
    _append({
        "op": "interaction", "host": h, "engagement": str(engagement),
        "note": str(note), "at": _now_iso(),
    })
    return _replay()[h]


# ── Reading ──────────────────────────────────────────────────────────────────

def _replay() -> dict[str, Record]:
    """Derive current state by replaying the append-only log."""
    if not STORE_FILE.exists():
        return {}
    acc: dict[str, dict] = {}
    for line in STORE_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue                       # a corrupt line must not hide the rest
        h = rec.get("host")
        if not h:
            continue
        if rec.get("op") == "interaction":
            e = acc.get(h)
            if e is None:
                # an interaction with no prior encounter is not reachable through the API,
                # but a hand-edited log could contain one. Surface it rather than hide it.
                acc[h] = {"host": h, "first_seen": rec.get("at", ""), "last_seen": rec.get("at", ""),
                          "source": "ORPHAN-INTERACTION", "in_scope": False,
                          "reason": "interaction logged with no encounter", "engagement": "",
                          "touched": True, "touch_count": 1, "encounters": 0}
                continue
            e["touched"] = True
            e["touch_count"] += 1
            e["last_seen"] = rec.get("at", e["last_seen"])
            continue
        e = acc.get(h)
        if e is None:
            acc[h] = {"host": h, "first_seen": rec.get("at", ""), "last_seen": rec.get("at", ""),
                      "source": rec.get("source", ""), "in_scope": bool(rec.get("in_scope")),
                      "reason": rec.get("reason", ""), "engagement": rec.get("engagement", ""),
                      "touched": False, "touch_count": 0, "encounters": 1}
        else:
            e["encounters"] += 1
            e["last_seen"] = rec.get("at", e["last_seen"])
    return {h: Record(**v) for h, v in acc.items()}


def have_i_seen(host: str) -> str:
    """THE query. Short answer, no history dump -- this is what replaces context.

    Returns one line, deliberately: LOGIC asks often and must not pay much for the answer.
    """
    h = _norm(host)
    rec = _replay().get(h)
    if rec is None:
        return f"{h}: not seen before -- treated as unknown, which is NOT permission to touch"
    state = "in scope" if rec.in_scope else "OUT OF SCOPE"
    touched = f"touched {rec.touch_count}x" if rec.touched else "never touched"
    return f"{h}: seen ({state}, {touched}) via {rec.source}; first {rec.first_seen[:10]}"


def lookup(host: str) -> Record | None:
    return _replay().get(_norm(host))


def all_out_of_scope() -> list[Record]:
    """Everything noticed but out of bounds. Useful for a scope review without re-reading docs."""
    return [r for r in _replay().values() if not r.in_scope]


def touched_hosts() -> list[Record]:
    return [r for r in _replay().values() if r.touched]


def stats() -> dict:
    recs = _replay().values()
    return {
        "total": len(recs),
        "in_scope": sum(1 for r in recs if r.in_scope),
        "out_of_scope": sum(1 for r in recs if not r.in_scope),
        "touched": sum(1 for r in recs if r.touched),
    }


def summary() -> str:
    s = stats()
    return (f"record store: {s['total']} hosts ({s['in_scope']} in scope, "
            f"{s['out_of_scope']} out of scope, {s['touched']} touched)")