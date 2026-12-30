#!/usr/bin/env python3
"""Finding-claim model for HISS: the middle layer between raw evidence and a report.

Three layers, deliberately separate:

    EVIDENCE  findings/<AGENT>/<task_id>.json   raw worker output, immutable, never rewritten
    CLAIM     <data home>/findings.jsonl        a curated assertion, with its proof and scope
    RENDER    build_dashboard.py                HTML + a submit-ready report draft

A dashboard that renders raw worker stdout as "findings" manufactures exactly the
defect recorded in Irobot_security_audit/CORRECTION_2026-10-06.md: an impact asserted
from a status code, and a target probed before its scope was confirmed. The rules
below encode both corrections so the failure is structural rather than a matter of
care on the day.

THE FOUR RULES (each traced to a real incident, not a preference)

  R1  no impact without demonstration. An impact whose basis is a status code is
      REFUSED, not downgraded -- the iRobot report inferred "grants website access"
      from HTTP 200 on pages that are public anyway, while its own probe returned
      403 for every token.
  R2  "verified" is a human act. It requires verified_by AND verified_at AND a
      complete replication block. The tooling cannot bless a finding, the same way
      derivation.py cannot bless a scope.
  R3  every claim carries replication steps, an expected observation, and what a
      false positive would look like -- so a second person can try to break it.
  R4  every claim carries the scope decision that authorised it (mode + artifact
      hash + when), so provenance shows it was in scope BEFORE testing.

A claim that breaks a rule is NOT dropped. It is marked `refused`, rendered with its
reasons, and shown to the operator. Silence is indistinguishable from "never found",
and the findings README is explicit that a gap in the record is the thing you cannot
recover from.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

# ── Where the data lives ─────────────────────────────────────────────────────
# LOCAL ONLY. Deliberately outside BOTH the repository and any cloud sync root. A claim
# carries target hostnames, request/response excerpts and possibly PII. {CLIENT}'s brief
# requires that such material stay on the Bugcrowd platform; no engagement wants its
# vulnerability details mirrored to a third-party sync service, and none wants a permanent
# record of who was targeted sitting in git history.
# %LOCALAPPDATA% is neither OneDrive-synced nor inside the repo.
#
# (The board moved out of OneDrive on 2026-10-21, so the sync argument no longer applies to
# the repo. The rule is unchanged: version control is reason enough on its own.)
LOCALAPPDATA = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")


def data_home() -> Path:
    """Override with HISS_FINDINGS_HOME (tests use this to stay off the real store)."""
    override = os.environ.get("HISS_FINDINGS_HOME")
    return Path(override) if override else Path(LOCALAPPDATA) / "hermes" / "hiss"


def claims_path() -> Path:
    return data_home() / "findings.jsonl"


def dashboard_dir() -> Path:
    return data_home() / "dashboard"


# ── Vocabulary ───────────────────────────────────────────────────────────────
STATUSES = ("candidate", "verified", "rejected", "duplicate")
#: How the claimed impact was established. There is no "looked plausible".
IMPACT_BASES = ("demonstrated", "none", "status-code")
REFUSED = "refused"

REQUIRED_FIELDS = (
    "id", "title", "target", "vuln_class", "status", "summary",
    "impact", "evidence", "replication", "scope",
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id(prefix: str = "F") -> str:
    today = datetime.now(timezone.utc).strftime("%Y%m%d")
    return f"{prefix}-{today}-{os.urandom(2).hex()}"


# ── The rules ────────────────────────────────────────────────────────────────

def rule_1_impact(finding: dict) -> list[str]:
    """R1 -- no impact without demonstration."""
    problems: list[str] = []
    impact = finding.get("impact") or {}
    if not isinstance(impact, dict):
        return ["impact must be an object with 'claimed' and 'basis'"]
    basis = str(impact.get("basis") or "none").strip().lower()
    claimed = str(impact.get("claimed") or "").strip()
    if basis not in IMPACT_BASES:
        problems.append(f"impact.basis {basis!r} is not one of {IMPACT_BASES}")
    if basis == "status-code":
        problems.append(
            "R1: impact inferred from an HTTP status code is refused. A 200 on a page "
            "that is public anyway proves nothing about authorization. Provide an "
            "observation that differs between a caller who should and should not have access."
        )
    if basis == "demonstrated" and not claimed:
        problems.append("R1: impact.basis is 'demonstrated' but nothing is claimed")
    if basis == "demonstrated" and not str(impact.get("evidence_ref") or "").strip():
        problems.append("R1: a demonstrated impact must name the evidence that demonstrates it")
    if finding.get("status") == "verified" and basis != "demonstrated":
        problems.append(
            "R1/R2: a finding cannot be 'verified' with impact.basis "
            f"{basis!r} -- only a demonstrated impact supports a verified claim"
        )
    return problems


def rule_2_verification(finding: dict) -> list[str]:
    """R2 -- 'verified' is a human act, and it is recorded as one."""
    problems: list[str] = []
    status = finding.get("status")
    if status != "verified":
        return problems
    if not str(finding.get("verified_by") or "").strip():
        problems.append("R2: status 'verified' requires verified_by (a human identity)")
    if not str(finding.get("verified_at") or "").strip():
        problems.append("R2: status 'verified' requires verified_at")
    rep = finding.get("replication") or {}
    if len(rep.get("steps") or []) < 2:
        problems.append("R2: status 'verified' requires a complete replication block")
    return problems


def rule_3_replication(finding: dict) -> list[str]:
    """R3 -- someone else must be able to try to break it."""
    problems: list[str] = []
    rep = finding.get("replication")
    if not isinstance(rep, dict):
        return ["replication must be an object"]
    steps = [s for s in (rep.get("steps") or []) if str(s).strip()]
    if len(steps) < 2:
        problems.append("R3: at least two numbered replication steps are required")
    if not str(rep.get("expected_observation") or "").strip():
        problems.append("R3: expected_observation is required -- what should be seen if it is real")
    if not str(rep.get("false_positive_looks_like") or "").strip():
        problems.append("R3: false_positive_looks_like is required -- how this could be wrong")
    return problems


def rule_4_scope(finding: dict) -> list[str]:
    """R4 -- it was in scope BEFORE testing, and the record shows it."""
    problems: list[str] = []
    scope = finding.get("scope")
    if not isinstance(scope, dict):
        return ["scope must be an object"]
    claim_scope = scope.get("targets")
    if not isinstance(claim_scope, list) or not [t for t in claim_scope if str(t).strip()]:
        problems.append("R4: scope.targets is required -- the authorised host(s) tested")
    if str(scope.get("mode") or "") not in ("lab", "program"):
        problems.append("R4: scope.mode must be 'lab' or 'program'")
    if scope.get("mode") == "program" and not str(scope.get("scope_hash") or "").strip():
        problems.append(
            "R4: program-mode claims must carry the approved artifact hash, so the "
            "authorization in force at test time is visible -- not reconstructed later"
        )
    if not str(scope.get("checked_at") or "").strip():
        problems.append("R4: scope.checked_at is required")
    return problems


def rule_5_examples(finding: dict) -> list[str]:
    """An explicitly-marked example can never pretend to be a live finding."""
    problems: list[str] = []
    if finding.get("example") and finding.get("status") == "verified":
        problems.append("an 'example' record may not be marked verified")
    if finding.get("example") and (finding.get("reported") or {}).get("submitted"):
        problems.append("an 'example' record may not be marked as submitted")
    return problems


RULES = (rule_1_impact, rule_2_verification, rule_3_replication, rule_4_scope, rule_5_examples)


# ── Validation ───────────────────────────────────────────────────────────────

def validate(finding: dict) -> list[str]:
    """Return every problem with this claim. Empty list means it is renderable as stated."""
    problems: list[str] = []
    if not isinstance(finding, dict):
        return ["finding is not an object"]
    for field in REQUIRED_FIELDS:
        if field not in finding:
            problems.append(f"missing required field {field!r}")
    fid = str(finding.get("id") or "")
    if fid and not re.match(r"^F-\d{8}-[0-9a-f]{4,}$", fid):
        problems.append(f"id {fid!r} does not look like F-YYYYMMDD-xxxx")
    if finding.get("status") not in STATUSES:
        problems.append(f"status must be one of {STATUSES}, got {finding.get('status')!r}")
    if not isinstance(finding.get("evidence"), list):
        problems.append("evidence must be a list (may be empty for a candidate)")
    if finding.get("status") in ("verified",) and not finding.get("evidence"):
        problems.append("a 'verified' claim must cite at least one piece of evidence")
    for rule in RULES:
        problems.extend(rule(finding))
    return problems


def effective_status(finding: dict) -> str:
    """A claim that breaks a rule is refused, whatever it claimed to be."""
    return REFUSED if validate(finding) else str(finding.get("status"))


def is_submittable(finding: dict) -> bool:
    """Only a verified, non-example claim that passed every rule may go to a program."""
    return (
        effective_status(finding) == "verified"
        and not finding.get("example")
        and not (finding.get("reported") or {}).get("submitted")
    )


# ── Store I/O (JSONL: append-only, diffable, no database) ────────────────────

def load_claims(path: Path | None = None) -> list[dict]:
    p = Path(path) if path else claims_path()
    if not p.exists():
        return []
    claims: list[dict] = []
    for lineno, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            claims.append(json.loads(line))
        except json.JSONDecodeError as exc:
            claims.append({
                "id": f"UNPARSEABLE-LINE-{lineno}", "title": "unparseable claim line",
                "target": "", "vuln_class": "", "status": "rejected", "summary": str(exc),
                "impact": {"claimed": "", "basis": "none", "evidence_ref": ""},
                "evidence": [], "replication": {"steps": [], "expected_observation": "",
                                                "false_positive_looks_like": ""},
                "scope": {"mode": "", "targets": [], "scope_hash": "", "checked_at": ""},
                "notes": f"line {lineno} of {p} is not valid JSON; it is reported, never skipped",
            })
    return claims


def append_claim(finding: dict, path: Path | None = None) -> Path:
    """Append one claim. Refuses a duplicate id rather than silently shadowing it."""
    p = Path(path) if path else claims_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    existing = {c.get("id") for c in load_claims(p)}
    if finding.get("id") in existing:
        raise ValueError(f"claim id {finding.get('id')!r} already exists in {p}")
    finding.setdefault("created_at", _now())
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(finding, sort_keys=True) + "\n")
    return p


def counts(claims: list[dict]) -> dict[str, int]:
    out: dict[str, int] = {s: 0 for s in STATUSES}
    out[REFUSED] = 0
    out["example"] = 0
    for c in claims:
        out[effective_status(c)] = out.get(effective_status(c), 0) + 1
        if c.get("example"):
            out["example"] += 1
    return out