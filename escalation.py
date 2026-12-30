#!/usr/bin/env python3
"""Escalation log for HISS / HISS.

AMBIGUITY RESOLVES TO "ASK", NEVER TO "CARRY ON".

Fail-closed at the enforcement layer and escalate-on-ambiguity at the decision layer are the
same principle at two levels. `scope.py` refuses anything not explicitly authorised; this
module is what happens when the answer is not merely "not authorised" but "something is
wrong and a human should look".

Two rules that make this a control rather than a diary:

  * An open escalation BLOCKS the affected path. Logging and continuing would make this
    decorative.
  * LOGIC may raise an escalation. LOGIC may never clear one. Only a human clears, and the
    clearance is recorded.

The log is append-only JSONL: raises and clears are both appended, and the current state is
derived by replay. Nothing is ever rewritten, so the history cannot be quietly edited.

See docs/HISS_SCOPE_AND_INJECTION_SPEC.md sections 0.3 and 0.4.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(r"{REPO_ROOT}/HISS")
ESCALATION_FILE = BASE_DIR / "escalations.jsonl"

#: Named triggers from the spec (0.4). Non-exhaustive -- extend as reality supplies more.
TRIGGERS: dict[str, str] = {
    "broad-parse": "Parse produced an unusually broad scope (bare '*', top-level wildcard, or an allow list wildly larger than the document suggests)",
    "doc-contradiction": "Authorization document contradicts itself (a host both in scope and out of scope)",
    "instruction-shaped-content": "Target response contained instruction-shaped content (possible injection)",
    "plan-drift": "Action requested outside the approved plan",
    "technique-not-explicit": "Technique requested that is not explicitly allowed",
    "scope-changed": "Scope artifact changed mid-engagement (hash mismatch)",
    "out-of-scope-implicated": "Finding implicates a host outside the declared scope",
    "user-out-of-scope": "User requested something out of scope",
    "derivation-failed": "The derivation pipeline could not produce a valid scope from the authorization document",
}

#: Who is allowed to clear. Anything else is refused -- including "LOGIC".
HUMAN_ACTORS = ("human", "t1", "{USER}", "user", "operator")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class Escalation:
    id: str
    trigger: str
    detail: str
    scope_key: str | None      # None = global (blocks everything)
    raised_by: str
    raised_at: str
    cleared: bool = False
    cleared_by: str | None = None
    cleared_at: str | None = None
    note: str = ""

    @property
    def is_open(self) -> bool:
        return not self.cleared

    def describe(self) -> str:
        where = self.scope_key or "ALL DISPATCH"
        state = "OPEN" if self.is_open else f"cleared by {self.cleared_by}"
        return f"[{self.id[:8]}] {self.trigger} ({where}) - {state}: {self.detail}"


def _append(record: dict) -> None:
    ESCALATION_FILE.parent.mkdir(parents=True, exist_ok=True)
    with ESCALATION_FILE.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")


def _replay() -> list[Escalation]:
    """Derive current state by replaying the append-only log."""
    if not ESCALATION_FILE.exists():
        return []
    records: dict[str, dict] = {}
    order: list[str] = []
    for line in ESCALATION_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue                     # a corrupt line must not hide the rest
        eid = rec.get("id")
        if not eid:
            continue
        if rec.get("op") == "clear":
            if eid in records:
                records[eid].update(
                    cleared=True,
                    cleared_by=rec.get("cleared_by"),
                    cleared_at=rec.get("at"),
                    note=rec.get("note", ""),
                )
            continue
        if eid not in records:
            order.append(eid)
        records[eid] = {
            "id": eid,
            "trigger": rec.get("trigger", "unknown"),
            "detail": rec.get("detail", ""),
            "scope_key": rec.get("scope_key"),
            "raised_by": rec.get("raised_by", "unknown"),
            "raised_at": rec.get("at", ""),
            "cleared": False,
            "cleared_by": None,
            "cleared_at": None,
            "note": "",
        }
    return [Escalation(**records[eid]) for eid in order]


# ── Raise / clear ────────────────────────────────────────────────────────────

def raise_escalation(
    trigger: str,
    detail: str,
    scope_key: str | None = None,
    raised_by: str = "LOGIC",
) -> Escalation:
    """Record an ambiguity. Blocks the affected path until a human clears it.

    `scope_key` of None means the escalation is scope-level and blocks ALL dispatch.
    """
    if trigger not in TRIGGERS:
        raise ValueError(f"unknown trigger {trigger!r}; valid: {sorted(TRIGGERS)}")
    eid = str(uuid.uuid4())
    rec = {
        "op": "raise",
        "id": eid,
        "trigger": trigger,
        "detail": str(detail),
        "scope_key": scope_key,
        "raised_by": str(raised_by),
        "at": _now(),
    }
    _append(rec)
    return Escalation(
        id=eid, trigger=trigger, detail=str(detail), scope_key=scope_key,
        raised_by=str(raised_by), raised_at=rec["at"],
    )


def clear_escalation(esc_id: str, cleared_by: str, note: str = "") -> Escalation:
    """Clear an escalation. HUMANS ONLY -- LOGIC may not clear its own escalations."""
    actor = str(cleared_by or "").strip().lower()
    if not actor:
        raise ValueError("cleared_by is required")
    if actor == "logic" or actor not in HUMAN_ACTORS:
        raise PermissionError(
            f"{cleared_by!r} may not clear an escalation; only a human can "
            f"(expected one of {HUMAN_ACTORS})"
        )
    existing = {e.id: e for e in _replay()}
    if esc_id not in existing:
        raise KeyError(f"no such escalation: {esc_id}")
    if existing[esc_id].cleared:
        raise ValueError(f"escalation {esc_id[:8]} is already cleared")
    _append({"op": "clear", "id": esc_id, "cleared_by": actor, "note": note, "at": _now()})
    return _replay()[[e.id for e in _replay()].index(esc_id)]


# ── Query ────────────────────────────────────────────────────────────────────

def open_escalations() -> list[Escalation]:
    return [e for e in _replay() if e.is_open]


def all_escalations() -> list[Escalation]:
    return _replay()


def is_blocked(target: str | None = None, technique: str | None = None) -> tuple[bool, str]:
    """Is this dispatch blocked by an open escalation?

    A scope-level escalation (scope_key None) blocks everything. Otherwise a match on the
    host or the technique blocks just that path.
    """
    open_ones = open_escalations()
    if not open_ones:
        return False, ""

    for esc in open_ones:
        if esc.scope_key is None:
            return True, f"escalation {esc.id[:8]} ({esc.trigger}) blocks all dispatch: {esc.detail}"

    if target:
        try:
            import scope as S
            norm = S.normalize_host(target)
        except Exception:
            norm = str(target).strip().lower()
        for esc in open_ones:
            key = str(esc.scope_key or "").strip().lower()
            if key and (key == norm or norm.endswith("." + key) or key == norm.split(":")[0]):
                return True, f"escalation {esc.id[:8]} ({esc.trigger}) blocks {target}: {esc.detail}"

    if technique:
        t = str(technique).strip().lower()
        for esc in open_ones:
            if str(esc.scope_key or "").strip().lower() == t:
                return True, f"escalation {esc.id[:8]} ({esc.trigger}) blocks technique {technique}: {esc.detail}"

    return False, ""


def summary() -> str:
    """Human-readable state, for the operator."""
    items = _replay()
    if not items:
        return "no escalations recorded"
    lines = [f"escalations: {len(items)} total, {len(open_escalations())} open", ""]
    for e in items:
        lines.append("  " + e.describe())
    return "\n".join(lines)