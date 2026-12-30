GOAL: One live tracker — wire the dashboard to every finding, report and piece of evidence

CONTEXT (verified 2026-10-10, not assumed)
- Repo: {REPO_ROOT}/HISS
- Data home (LOCAL ONLY, never OneDrive): %LOCALAPPDATA%\hermes\hiss  (override: HISS_FINDINGS_HOME)
- Three layers that already exist and are populated:
      EVIDENCE  <hiss>\evidence\            e.g. session-20261009-{CLIENT}\ , {CLIENT}-ai\ , EYES\ , LEGS\
      CLAIM     <hiss>\findings.jsonl       6 claims, one JSON object per line, append-only
      RENDER    <hiss>\dashboard\           index.html + per-finding pages
- The repo's own findings\ directory is EMPTY. Evidence actually lives under <hiss>\evidence\.
- findings.jsonl holds 6 claims:
      F-20261009-e001  example=True   scope-contradiction demo
      F-20261009-e002  example=True   refused: impact inferred from an HTTP 200
      F-20261010-83ee  example=False  {CLIENT} Jira plugin: subscription-template write endpoint
      F-20261010-ee8e  example=False  {CLIENT} Copilot: attacker-influenceable channel context
      F-20261010-75a0  example=False  {CLIENT} Copilot: channel display name injects instructions
      F-20261010-0f30  example=False  {CLIENT} Jira plugin: sub-template create/edit/delete
    All six are status=candidate. Nothing is verified.
- dashboard\index.html was last rendered 2026-10-09 17:30 and contains ONLY the two example pages.
  The four real claims have never been rendered. The store is 7 hours newer than the render.
- <hiss>\reports\ holds the real deliverables and NOTHING links to them:
      SUBMIT-copilot-description.md, SUBMIT-jira-description.md
      copilot-channel-name-prompt-injection.md, jira-subscription-template-bac.md
      EVIDENCE-copilot-captured-prompt.log, EVIDENCE-copilot-injection.json, EVIDENCE-jira-bac.json

TASK
Make the dashboard the single live tracker for the whole findings pipeline: every claim, its
evidence, its report artifacts, and its readiness to submit — rendered from the stores, never
hand-maintained, and honest about anything missing.

DELIVERABLES (each must be demonstrated with real output, not described)

1. RE-RENDER. `python scripts/build_dashboard.py` must produce a page for all 6 claims, not 2.
   Print the file list it writes.

2. LINK THE OTHER TWO LAYERS. Each finding page gains, where applicable:
   - an Evidence section listing the <hiss>\evidence\ path(s) backing it;
   - a Reports section listing that claim's files in <hiss>\reports\ (report draft + SUBMIT-*);
   - explicit "none recorded" text when a link is absent — never a silent blank.
   Mapping claims to report/evidence files may be by id, by engagement, or by an explicit field
   you add to the claim; state which you chose and why.

3. ONE INDEX, HONEST. The index must show: counts by status (candidate / verified / refused),
   which claims are submittable, the quarantined examples in their own section, refused claims
   rendered WITH their rule reasons, and a STALENESS LINE comparing the claim store's mtime to
   the render's mtime (so a stale tracker announces itself instead of looking current).

4. ONE REFRESH ENTRY POINT. A single command that rebuilds everything, e.g.
   `python scripts/refresh_tracker.py` (or a documented flag on build_dashboard). It must be
   safe to run repeatedly and must not touch the claim store.

5. MAKE IT LIVE, MINIMALLY. Choose ONE and justify it: a `--watch` loop that re-renders when
   the store changes; or a small local HTTP server bound to 127.0.0.1 that serves the dashboard
   and re-renders on request. No network exposure beyond loopback, no external calls.

6. REPORT-DRAFT READINESS. The documented workflow says only a VERIFIED, non-example claim
   yields a *.report.md draft. Right now nothing is verified, so nothing is drafted — make the
   tracker state that plainly per claim (e.g. "withheld: not verified; set verified_by and
   verified_at") rather than showing an empty section.

CONSTRAINTS
- Engagement data stays local: never write claims, evidence or reports under OneDrive, and never
  inside the repo. Code may live in the repo; data may not. The board itself moved out of OneDrive
  on 2026-10-21, but the data rule stands -- git history is permanent and shareable.
- Do NOT touch scope_active.json, do NOT approve anything, do NOT widen any scope.
- Do NOT mark anything verified. Verification is a human act (R2) and stays one.
- Do NOT rewrite, move or rename evidence. It is immutable (R1-R5 live in findings_model.py).
- Do NOT invent findings, and do not auto-append claims. Hand-authored claims are intentional.
- Keep the existing test suite green — 342 tests pass as of 2026-10-10. Add tests for new
  behaviour (staleness detection, claim→report mapping, example quarantine).
- Follow the board's existing conventions; see the `skills` skill and
  <hiss>\README.md.

ACCEPTANCE — prove each with pasted output, not assertion
- build_dashboard runs clean and writes a page for every claim; show the file list.
- The index reports 6 claims: 2 examples quarantined, 4 real, 0 verified, 0 submittable.
- Each of the four real claims' pages show their evidence path(s) and their report artifact(s),
  or an explicit "none recorded".
- The staleness line is present and correct: it reports STALE now, and FRESH immediately after a
  successful re-render.
- The refresh entry point rebuilds everything in one command, twice in a row, with no error.
- The liveness mechanism works and is loopback-only; show how you proved it.
- `python -m pytest tests/ -q` passes, with the new test count stated.

ANTI-GOALS
- No new network calls, no telemetry, no uploads.
- No "cleanup" that deletes claims, evidence or reports.
- No cosmetic-only change: if a page still cannot say where its evidence is, it is not done.
