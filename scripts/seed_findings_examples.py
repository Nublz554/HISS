#!/usr/bin/env python3
"""Seed the claim store with two EXAMPLE records. Idempotent.

They are marked `example: true`, which the model refuses to let become "verified" or
"submitted", and the dashboard quarantines them in their own section. They exist so
the format is visible and so the rule that matters most is demonstrably enforced:

  example-refused  a claim whose impact was inferred from an HTTP 200. R1 refuses it.
                   This is defect 1 from Irobot_security_audit/CORRECTION_2026-10-06.md,
                   reproduced as a test case so the generator is shown to catch it.

Both records are truthful statements about public program documents. Neither is an
invented vulnerability -- manufacturing a plausible-looking finding to populate a demo
is the exact failure this system exists to prevent.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import findings_model as FM  # noqa: E402

NOW = "2026-10-09T20:00:00+00:00"

EXAMPLES = [
    {
        "id": "F-20261009-e001",
        "title": "EXAMPLE - scope contradiction in a program brief (not a vulnerability)",
        "target": "{CLIENT} (program brief)",
        "vuln_class": "program-clarification",
        "status": "candidate",
        "summary": ("The brief lists a cloud.{CLIENT}.com instance as the primary in-scope "
                    "target while its Exclusions section marks *.{CLIENT}.com ineligible for "
                    "bounty. This is a documentation conflict, not a security finding."),
        "example": True,
        "impact": {"claimed": "", "basis": "none", "evidence_ref": ""},
        "evidence": [
            {"kind": "url", "ref": "https://bugcrowd.com/engagements/{CLIENT}-mbb-public",
             "note": "Targets table: https://bugcrowd-*your-own-instance*.cloud.{CLIENT}.com/"},
            {"kind": "url", "ref": "https://bugcrowd.com/engagements/{CLIENT}-mbb-public",
             "note": "Exclusions: 'In scope but ineligible for bounty: *.{CLIENT}.com'"},
        ],
        "replication": {
            "preconditions": ["Access to the program brief (public program)."],
            "steps": [
                "Open the brief's Targets section and note the cloud.{CLIENT}.com instance entry.",
                "Open the Exclusions section and note the *.{CLIENT}.com ineligibility line.",
                "Observe that the first target matches the second pattern.",
            ],
            "expected_observation": ("The primary listed target matches the pattern declared "
                                     "ineligible, so the brief is ambiguous about whether the "
                                     "main target pays."),
            "false_positive_looks_like": ("The exclusion is aimed only at the other {CLIENT}.com "
                                          "subdomains and the cloud instance does pay. Ask Bugcrowd "
                                          "support; do not assume either reading."),
        },
        "scope": {"mode": "lab", "targets": ["(documentation review - no host tested)"],
                  "scope_hash": "", "checked_at": NOW},
        "verified_by": "", "verified_at": "",
        "reported": {"submitted": False, "bugcrowd_ref": "", "submitted_at": ""},
        "notes": "EXAMPLE ONLY. Demonstrates the format and the R3 replication block.",
    },
    {
        "id": "F-20261009-e002",
        "title": "EXAMPLE - refused: impact inferred from an HTTP 200",
        "target": "example.invalid",
        "vuln_class": "broken-access-control",
        "status": "candidate",
        "summary": ("A claim that an extracted key 'grants access' because pages returned 200. "
                    "Included so the R1 refusal is visible rather than merely described."),
        "example": True,
        "impact": {"claimed": "The key grants access to the administrative area.",
                   "basis": "status-code", "evidence_ref": "see correction note"},
        "evidence": [
            {"kind": "artifact", "ref": "Irobot_security_audit/CORRECTION_2026-10-06.md",
             "note": "Documents this exact inference being drawn and then withdrawn"},
        ],
        "replication": {
            "preconditions": ["None - this record is a demonstration."],
            "steps": ["Request a page that is public anyway.",
                      "Observe HTTP 200.", "Conclude the credential worked."],
            "expected_observation": "A 200, which proves nothing because the page is public.",
            "false_positive_looks_like": ("The page returns 200 with no credential presented, so "
                                          "the status code carries no information about access."),
        },
        "scope": {"mode": "lab", "targets": ["example.invalid"], "scope_hash": "", "checked_at": NOW},
        "verified_by": "", "verified_at": "",
        "reported": {"submitted": False, "bugcrowd_ref": "", "submitted_at": ""},
        "notes": "EXAMPLE ONLY. R1 must refuse this record. If it does not, the guard is broken.",
    },
]


def main() -> int:
    existing = {c.get("id") for c in FM.load_claims()}
    added = 0
    for rec in EXAMPLES:
        if rec["id"] in existing:
            print(f"skip (already present): {rec['id']}")
            continue
        FM.append_claim(dict(rec))
        added += 1
        print(f"added: {rec['id']}")
    print(f"\nclaim store: {FM.claims_path()}")
    print(f"added {added} example record(s)")
    for c in FM.load_claims():
        print(f"  {c.get('id'):20} effective={FM.effective_status(c)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())