#!/usr/bin/env python3
"""Audit and provenance for HISS.

WHAT THIS ADDS OVER ActionAudit

`audit_log.ActionAudit` records what happened: tool, arguments, classification, approval.
Useful, but it cannot answer the question that actually protects the operator:

    "What authorized this scan, against which target, under whose scope, and when?"

So this module records the AUTHORIZATION, not just the action:

    engagement · scope artifact hash · source document (URL + capture date)
    · allow/deny decision and the rule that matched · technique/capability restrictions

WRITTEN BEFORE, NOT RECONSTRUCTED AFTER

A provenance record assembled after the fact is worthless -- it proves nothing, because
whoever did the scan had every opportunity to shape it. Every dispatch costs one
`authorize()` call BEFORE the target is contacted, and that record is what makes the
history defensible.

TAMPER-EVIDENT BY CONSTRUCTION

Each record carries the hash of the record before it, forming a chain. Editing or removing
a record anywhere in the middle breaks every subsequent link, and `verify_chain()` reports
exactly where. This does not make the log impossible to rewrite -- an attacker with the file
can rebuild the whole chain -- but it makes a partial edit detectable, which is the realistic
threat for an audit trail.

See docs/HISS_SCOPE_AND_INJECTION_SPEC.md section 9.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BASE_DIR = Path(r"{REPO_ROOT}/HISS")
PROVENANCE_FILE = BASE_DIR / "provenance.jsonl"
GENESIS = "0" * 64


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical(rec: dict) -> str:
    body = {k: v for k, v in rec.items() if k != "record_hash"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)


def _hash_record(rec: dict) -> str:
    return hashlib.sha256(_canonical(rec).encode("utf-8")).hexdigest()


def _read_raw() -> list[dict]:
    if not PROVENANCE_FILE.exists():
        return []
    out = []
    for line in PROVENANCE_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            out.append({"__corrupt__": line[:200]})
    return out


def _last_hash() -> str:
    for rec in reversed(_read_raw()):
        if isinstance(rec, dict) and rec.get("record_hash"):
            return rec["record_hash"]
    return GENESIS


def _append(rec: dict) -> dict:
    """Append with a hash link to the previous record."""
    rec = dict(rec)
    rec["record_hash"] = None
    rec["prev_hash"] = _last_hash()
    rec["record_hash"] = _hash_record(rec)
    PROVENANCE_FILE.parent.mkdir(parents=True, exist_ok=True)
    with PROVENANCE_FILE.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, sort_keys=True, default=str) + "\n")
    return rec


# ── The pre-scan authorization (the record that matters) ─────────────────────

def authorize(
    engagement: str,
    target: str,
    verdict: str,
    mode: str,
    rule: str | None = None,
    scope_hash: str | None = None,
    source: dict | None = None,
    techniques_denied: list[str] | None = None,
    capabilities_denied: list[str] | None = None,
    actor: str = "LOGIC",
) -> str:
    """Write the authorization record for one dispatch. Returns an auth id.

    Call this BEFORE the target is contacted. `verdict` must be the enforcement decision
    from scope.py, not a re-derivation -- this module records decisions, it does not make
    them.
    """
    if not engagement:
        raise ValueError("engagement is required: an unattributed scan is not auditable")
    if not target:
        raise ValueError("target is required")
    if verdict not in ("allow", "deny", "unknown"):
        raise ValueError(f"verdict must be allow/deny/unknown, got {verdict!r}")

    auth_id = str(uuid.uuid4())
    _append({
        "op": "authorize",
        "auth_id": auth_id,
        "at": _now(),
        "actor": str(actor),
        "engagement": str(engagement),
        "target": str(target),
        "mode": str(mode),
        "verdict": str(verdict),
        "rule": rule,
        "scope_hash": scope_hash,
        "source": source or {},
        "techniques_denied": sorted(techniques_denied or []),
        "capabilities_denied": sorted(capabilities_denied or []),
    })
    return auth_id


def outcome(auth_id: str, status: str, detail: str = "", bytes_out: int | None = None) -> dict:
    """Record what actually happened, against a previously written authorization."""
    if not auth_id:
        raise ValueError("auth_id is required")
    if status not in ("completed", "failed", "blocked", "aborted"):
        raise ValueError(f"unexpected status {status!r}")
    known = {r.get("auth_id") for r in _read_raw() if r.get("op") == "authorize"}
    if auth_id not in known:
        raise KeyError(f"no authorization on record for {auth_id}; refusing to file an outcome")
    return _append({
        "op": "outcome",
        "auth_id": auth_id,
        "at": _now(),
        "status": str(status),
        "detail": str(detail)[:2000],
        "bytes_out": bytes_out,
    })


# ── Verification ─────────────────────────────────────────────────────────────

def verify_chain() -> tuple[bool, str]:
    """Recompute the hash chain. Returns (ok, message naming the first broken link)."""
    recs = _read_raw()
    if not recs:
        return True, "empty log"
    prev = GENESIS
    for i, rec in enumerate(recs):
        if "__corrupt__" in rec:
            return False, f"record {i} is not valid JSON"
        if rec.get("prev_hash") != prev:
            return False, (f"record {i} (op={rec.get('op')}, at={rec.get('at')}) "
                           f"does not link to its predecessor -- the log was edited")
        if _hash_record(rec) != rec.get("record_hash"):
            return False, f"record {i} (op={rec.get('op')}) content does not match its hash"
        prev = rec["record_hash"]
    return True, f"chain intact across {len(recs)} records"


# ── Reporting ────────────────────────────────────────────────────────────────

def chronology(engagement: str | None = None) -> list[dict]:
    """Authorizations joined to their outcomes, oldest first."""
    recs = _read_raw()
    auths: dict[str, dict] = {}
    outcomes: dict[str, dict] = {}
    order: list[str] = []
    for r in recs:
        if r.get("op") == "authorize":
            aid = r.get("auth_id")
            if aid not in auths:
                order.append(aid)
            auths[aid] = r
        elif r.get("op") == "outcome":
            outcomes[r.get("auth_id")] = r

    rows = []
    for aid in order:
        a = auths[aid]
        if engagement and a.get("engagement") != engagement:
            continue
        o = outcomes.get(aid)
        rows.append({
            "auth_id": aid,
            "at": a.get("at"),
            "engagement": a.get("engagement"),
            "target": a.get("target"),
            "verdict": a.get("verdict"),
            "rule": a.get("rule"),
            "status": (o or {}).get("status", "no outcome recorded"),
            "source_url": (a.get("source") or {}).get("url"),
        })
    return rows


def report(engagement: str | None = None) -> str:
    """Human-readable provenance, in the form that protects the operator."""
    ok, msg = verify_chain()
    rows = chronology(engagement)
    lines = [f"provenance chain: {'INTACT' if ok else 'BROKEN - ' + msg}",
             f"records: {len(rows)}" + (f" for engagement {engagement}" if engagement else ""),
             ""]
    if not rows:
        lines.append("  (no authorizations recorded)")
        return "\n".join(lines)
    for r in rows:
        src = r["source_url"] or "(no source document)"
        lines.append(f"  {r['at'][:19] if r['at'] else '?'}  {r['target']}")
        lines.append(f"      engagement {r['engagement']} | verdict {r['verdict']}"
                     f"{' rule ' + str(r['rule']) if r['rule'] else ''} | {r['status']}")
        lines.append(f"      authorized by {src}")
    return "\n".join(lines)


def authorization_statement(auth_id: str) -> str:
    """The one-liner. This is the sentence the audit exists to be able to produce."""
    for r in _read_raw():
        if r.get("op") == "authorize" and r.get("auth_id") == auth_id:
            src = (r.get("source") or {})
            return (f"This action against {r.get('target')} was authorized under engagement "
                    f"{r.get('engagement')} by scope extracted from "
                    f"{src.get('url', '(unknown source)')} captured {src.get('captured_at', '(unknown date)')}, "
                    f"scope artifact hash {str(r.get('scope_hash'))[:16]}...")
    return f"no authorization found for {auth_id}"