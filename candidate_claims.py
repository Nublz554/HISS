#!/usr/bin/env python3
"""The one place that decides what a CANDIDATE claim looks like.

Two autonomous tools now feed HISS: Strix (strix_bridge.py) and PentAGI (hiss_pentagi.py).
Both find things and both are wrong to trust, so both must produce exactly the same shape of
record -- a candidate claim that satisfies findings_model's rules, carries the scope decision
that authorised the run, and states in terms that no human has reproduced it. Duplicating
that shape in two files is how the two drift apart, and a drifted claim is one that renders
as a finding when it is not.

WHAT EVERY CANDIDATE CARRIES, AND WHY

  * status "candidate", impact.basis "none"  -- R1 is satisfied truthfully. We claim no
    impact because we demonstrated none; what the tool says is recorded as the tool's
    statement, not as ours.
  * replication.steps, expected_observation, false_positive_looks_like -- R3, and the
    observation is the TOOL'S OWN DETAIL TEXT, never its message header. A label is not an
    observation; if the tool gave no detail, the claim is refused visibly by R3.
  * scope.mode / targets / scope_hash / checked_at -- R4, taken from scope.py's own
    enforcement function and from the artifact's approval hash, never from a guess.
  * source.validated = False -- the automation's own statement that it is not the thing
    that makes a claim reportable. Only findings_model.is_submittable() can say that, and
    it requires a human's name and time.

FAIL CLOSED. A host the gate refuses produces no claim at all, whatever the tool claims to
have found. A tool's output cannot authorise a target.
"""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))

import audit_log  # noqa: E402
import findings_model  # noqa: E402
import scope  # noqa: E402
import task_queue  # noqa: E402

#: How long a reproduction task's brief may run. Generous: a reproduction may need to install
#: a tool. The estimate is only used for queue accounting, never as a hard stop.
DEFAULT_TASK_TOKENS = 8000


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def claim_id_for(*parts: Any) -> str:
    """Deterministic id, so re-running a bridge cannot file the same candidate twice."""
    seed = "|".join(str(p) for p in parts)
    digest = hashlib.sha1(seed.encode("utf-8")).hexdigest()[:4]
    return f"F-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{digest}"


def scope_gate(host: str) -> dict:
    """(mode, verdict, scope_hash) asked of scope.py's enforcement function, not decided here.

    DENY and UNKNOWN both mean the result is recorded and NOT filed.
    """
    mode = audit_log.target_scope_mode(host)
    if mode == "blocked":
        return {"mode": "blocked", "verdict": "unknown", "rule": None, "scope_hash": "",
                "why": "host is neither a lab target nor in the approved program artifact"}

    scope_obj = None
    scope_hash = ""
    if mode == "program":
        loaded, why = scope.load_scope(scope.ARTIFACT_PATH)
        if loaded is None:
            return {"mode": mode, "verdict": "unknown", "rule": None, "scope_hash": "",
                    "why": f"program scope could not be loaded ({why})"}
        scope_obj = loaded
        ok, _ = scope.approval_is_valid(loaded)
        scope_hash = scope.scope_hash(loaded) if ok else ""

    decision = scope.is_target_allowed(host, mode, scope_obj)
    return {"mode": mode, "verdict": decision.verdict.value, "rule": decision.rule,
            "scope_hash": scope_hash, "why": decision.reason}


def build_candidate(*, claim_id: str, target: str, risk_area: str, summary: str,
                    observation: str, source: dict, evidence: list[dict], gate: dict,
                    artifact_rel: str, tool_label: str, steps_extra: list[str] | None = None,
                    note: str = "", severity: str = "none") -> dict:
    """Assemble one candidate claim. Pure -- no I/O, so it is trivial to test."""
    reasoning_is_candidate = (
        f"{tool_label} is an automated tool. Nothing here is reportable until a human "
        f"reproduces it: the engagement artifact requires a manual reproduction of anything "
        f"an automated tool reports."
    )
    steps = list(steps_extra or [])
    steps.append(
        f"EYES: reproduce this independently against {target} and file the reproduction with "
        f"{artifact_rel} before it appears in any report."
    )
    return {
        "id": claim_id,
        "title": (risk_area or "candidate")[:160],
        "target": target,
        "vuln_class": (risk_area or "")[:80],
        "status": "candidate",
        "severity": severity,
        "summary": summary[:600],
        "impact": {"claimed": summary[:400], "basis": "none", "evidence_ref": artifact_rel},
        "evidence": evidence,
        "replication": {
            "steps": steps,
            "expected_observation": (observation or "")[:400],
            "false_positive_looks_like": (
                "the claim does not reproduce under independent testing. An autonomous tool "
                "validating with its own PoC is stronger than a scanner banner and is still "
                "one automated tool's word, so a non-reproduction is the expected failure mode."
            ),
        },
        "scope": {
            "mode": gate["mode"],
            "targets": [target],
            "scope_hash": gate.get("scope_hash", ""),
            "checked_at": now_iso(),
        },
        "source": {**source, "validated": False, "bridged_at": now_iso()},
        "notes": note or reasoning_is_candidate,
    }


def file_claims(claims: list[dict], existing_ids: set[str] | None = None
                ) -> tuple[list[str], list[str]]:
    """Append claims to the store. Returns (filed_ids, skipped_reasons)."""
    existing = existing_ids if existing_ids is not None else {
        str(c.get("id")) for c in findings_model.load_claims()
    }
    filed, skipped = [], []
    for claim in claims:
        if claim["id"] in existing:
            skipped.append(f"{claim['id']} (already stored)")
            continue
        try:
            findings_model.append_claim(claim)
            filed.append(claim["id"])
            existing.add(claim["id"])
        except (ValueError, OSError) as exc:
            # A duplicate id means a concurrent writer won; a failed write is reported, never
            # swallowed -- a claim that vanished is worse than one that was refused.
            skipped.append(f"{claim['id']} ({type(exc).__name__}: {exc})")
    return filed, skipped


def queue_reproduction_tasks(items: list[dict], artifact_rel: str, *, run_ref: str,
                             agent: str = "EYES", tool_label: str = "an automated tool"
                             ) -> list[str]:
    """Queue one reproduction task per candidate. Idempotent by candidate id.

    `items` are (claim, gate, detail) triples already filtered to claims that landed.
    """
    queue = task_queue.load_queue()
    already = {str((t.get("payload") or {}).get("candidate_id") or "")
               for t in queue.get("tasks", [])}
    try:
        model = json.loads((BASE_DIR / "agents" / agent / "config.json").read_text(
            encoding="utf-8")).get("model_assignment", "unknown")
    except (OSError, json.JSONDecodeError):
        model = "unknown"

    added = []
    for claim, gate, detail in items:
        if claim["id"] in already:
            continue
        task = task_queue.create_task(
            agent_name=agent,
            payload={
                "target": claim["target"],
                "candidate_id": claim["id"],
                "run_id": run_ref,
                "brief": (f"Independently reproduce {tool_label} candidate {claim['id']}: "
                          f"{claim['title']}. Reported: {str(detail)[:300]} "
                          f"Evidence: {artifact_rel}. Reproduction is required before this "
                          f"is reportable."),
                "evidence": artifact_rel,
                "mode": gate["mode"],
                "authorization": "unverified -- the gate decision for this host is on the task",
            },
            priority=3,
            model=model or "unknown",
            estimated_tokens=DEFAULT_TASK_TOKENS,
            scope_decision={"verdict": gate["verdict"], "rule": gate.get("rule"),
                            "mode": gate["mode"]},
        )
        queue.setdefault("tasks", []).append(task)
        added.append(str(task["id"]))
    if added:
        task_queue.save_queue(queue)
    return added
