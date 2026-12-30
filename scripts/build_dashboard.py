#!/usr/bin/env python3
"""Render the HISS findings dashboard from the claim store. Read-only, local-only.

    python scripts/build_dashboard.py            # render to <data home>/dashboard/
    python scripts/build_dashboard.py --open     # render, then print the index path

Output never leaves the machine: the data home is %LOCALAPPDATA%\\hermes\\hiss, which
OneDrive does not sync. The rendered pages contain target hostnames and request
excerpts, so they are treated as engagement material ({CLIENT}'s brief requires that
stay on the Bugcrowd platform; nothing here is a substitute for the submission).

Rendering rules:
  * a claim that breaks a rule is RENDERED as refused WITH its reasons -- never dropped
  * every claim shows a VERIFIED / UNVERIFIED badge
  * an explicitly-marked example is quarantined in its own section and cannot be
    mistaken for a live finding
  * the claim's scope hash is shown beside the artifact currently in force, so a
    claim tested under a superseded authorization is visible as such
"""
from __future__ import annotations

import html
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import findings_model as FM  # noqa: E402
import scope as S  # noqa: E402

BADGE = {
    "verified": ("Verified", "#14532d", "#86efac"),
    "candidate": ("Unverified", "#3f2d10", "#fcd34d"),
    "rejected": ("Rejected", "#3f1d1d", "#fca5a5"),
    "duplicate": ("Duplicate", "#2a2f3a", "#cbd5e1"),
    "refused": ("Refused by rules", "#42121a", "#fb7185"),
    "example": ("EXAMPLE", "#1e3a5f", "#93c5fd"),
}

CSS = """
body{font-family:system-ui,sans-serif;background:#0f1117;color:#e5e7eb;margin:0;padding:30px;}
.container{max-width:1400px;margin:auto;}
.card{background:#181b25;border:1px solid #303442;border-radius:10px;padding:22px;margin-bottom:25px;}
h1,h2,h3{color:#f8fafc;}
a{color:#93c5fd;}
.muted{color:#94a3b8;}
.badge{display:inline-block;padding:4px 9px;border-radius:6px;font-size:13px;font-weight:600;}
table{width:100%;border-collapse:collapse;}
th,td{padding:11px;border-bottom:1px solid #303442;text-align:left;vertical-align:top;font-size:14px;}
th{background:#222633;}
code,pre{background:#11141c;border:1px solid #303442;border-radius:6px;padding:2px 6px;font-size:13px;}
pre{padding:14px;overflow:auto;white-space:pre-wrap;}
.warn{background:#2a1a10;border-left:4px solid #f59e0b;padding:14px;border-radius:6px;}
.bad{background:#2a1218;border-left:4px solid #fb7185;padding:14px;border-radius:6px;}
.good{background:#0f2018;border-left:4px solid #22c55e;padding:14px;border-radius:6px;}
ol,ul{padding-left:22px;}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px;}
.kv{background:#11141c;border:1px solid #303442;border-radius:8px;padding:12px;}
.kv .k{color:#94a3b8;font-size:12px;text-transform:uppercase;letter-spacing:.04em;}
.kv .v{font-size:15px;margin-top:4px;word-break:break-word;}
"""


def esc(value) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def badge(status: str) -> str:
    label, bg, fg = BADGE.get(status, (status, "#2a2f3a", "#cbd5e1"))
    return f'<span class="badge" style="background:{bg};color:{fg}">{esc(label)}</span>'


def page(title: str, body: str) -> str:
    return (f"<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"UTF-8\">\n"
            f"<title>{esc(title)}</title>\n<style>{CSS}</style>\n</head>\n<body>\n"
            f'<div class="container">\n{body}\n</div>\n</body>\n</html>\n')


def current_scope() -> dict:
    """The artifact in force right now, or {} -- shown beside each claim's hash."""
    artifact, _err = S.load_scope(S.ARTIFACT_PATH)
    if not artifact:
        return {}
    ok, _why = S.approval_is_valid(artifact)
    return {"hash": artifact.get("approved_hash") or "", "engagement": artifact.get("engagement"),
            "approval_valid": ok, "expires": artifact.get("expires")}


def replication_block(rep: dict) -> str:
    pre = rep.get("preconditions") or []
    steps = rep.get("steps") or []
    out = []
    if pre:
        out.append("<h3>Preconditions</h3><ul>"
                   + "".join(f"<li>{esc(p)}</li>" for p in pre) + "</ul>")
    out.append("<h3>Steps to reproduce</h3><ol>"
               + "".join(f"<li>{esc(s)}</li>" for s in steps) + "</ol>")
    out.append(f"<h3>Expected observation</h3><p>{esc(rep.get('expected_observation'))}</p>")
    out.append(f'<h3>What a false positive would look like</h3>'
               f'<div class="warn">{esc(rep.get("false_positive_looks_like"))}</div>')
    return "\n".join(out)


def evidence_block(items: list) -> str:
    if not items:
        return '<p class="muted">No evidence attached.</p>'
    rows = []
    for e in items:
        if not isinstance(e, dict):
            rows.append(f"<tr><td colspan=3>{esc(e)}</td></tr>")
            continue
        rows.append(
            f"<tr><td>{esc(e.get('kind'))}</td>"
            f"<td><code>{esc(e.get('ref'))}</code></td>"
            f"<td>{esc(e.get('note'))}</td></tr>")
    return ("<table><tr><th>Kind</th><th>Reference</th><th>Note</th></tr>"
            + "".join(rows) + "</table>")


# ── Linking the three layers ─────────────────────────────────────────────────
#
# The renderer used to see only the CLAIM layer. Evidence and reports sit beside it under
# the same data home and nothing tied them to a claim. The mapping chosen is by SHARED
# DISTINCTIVE TOKEN between the claim's title and the artifact's filename (one token of
# length >= 5), because:
#   * no artifact on disk contains a claim id, so id-matching alone finds nothing;
#   * the claims carry no engagement field to match on;
#   * an explicit field is supported first (claim["reports"] / claim["evidence_files"]) and
#     is the right long-term fix -- but the existing claims have none and the store is
#     append-only, so rewriting them to add one is not this tool's business.
# Every link names the rule that produced it, and the index reports how many artifacts are
# linked to NO claim, so a weak match is visible rather than authoritative.

_MIN_TOKEN = 4

# Structural words that carry no claim identity. Without this, every file whose name contains
# "description" or "evidence" would link to every claim. Content words are deliberately NOT
# listed -- "channel", "copilot", "template" are exactly the tokens that make a link meaningful.
_STOP = {"submit", "description", "readme", "manifest", "session", "evidence", "notes",
         "demo", "data", "test", "tests", "local", "index", "main", "file", "files"}


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat() if ts else "(never)"


def _tokens(text) -> set:
    toks = set(re.findall(r"[a-z0-9]{%d,}" % _MIN_TOKEN, str(text or "").lower()))
    return toks - _STOP


def data_files(sub: str) -> list:
    """Every file under <data home>/<sub>, recursively. Empty list if the dir is absent."""
    root = FM.data_home() / sub
    if not root.is_dir():
        return []
    return sorted(p for p in root.rglob("*") if p.is_file())


def _sample(path, limit: int = 200_000) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")[:limit].lower()
    except OSError:
        return ""


def link_artifacts(claim: dict, sub: str) -> list:
    """Artifacts under <data home>/<sub> tied to this claim, each with the rule that tied it."""
    key = "reports" if sub == "reports" else "evidence_files"
    files = data_files(sub)
    by_name = {p.name: p for p in files}
    hits, seen = [], set()

    for want in claim.get(key) or []:
        p = by_name.get(str(want)) or (FM.data_home() / str(want))
        if p and p.is_file():
            rel = str(p.relative_to(FM.data_home()))
            if rel not in seen:
                hits.append({"path": rel, "rule": "named explicitly on the claim"})
                seen.add(rel)

    cid = str(claim.get("id") or "").lower()
    want_tokens = _tokens(claim.get("title"))
    for p in files:
        rel = str(p.relative_to(FM.data_home()))
        if rel in seen:
            continue
        rule = ""
        if cid and cid in p.name.lower():
            rule = "claim id in filename"
        elif cid and cid in _sample(p):
            rule = "claim id inside the file"
        else:
            # A claim names a target; an artifact that names that same target is plausibly
            # its evidence. Weaker than an id, stronger than a filename token, and labelled.
            target = str(claim.get("target") or "").strip().lower()
            shared = sorted(want_tokens & _tokens(p.stem))
            if target and target in p.name.lower():
                rule = "target host in filename"
            elif target and target in _sample(p):
                rule = "target host named inside the file"
            elif shared:
                rule = "shared filename token(s): " + ", ".join(shared)
        if rule:
            hits.append({"path": rel, "rule": rule})
            seen.add(rel)
    return hits


def linked_block(label: str, hits: list, empty: str) -> str:
    """Rendered listing, or an explicit statement that nothing is recorded. Never blank."""
    if not hits:
        return '<p class="warn">%s</p>' % esc(empty)
    rows = "".join('<tr><td><code>%s</code></td><td class="muted">%s</td></tr>'
                   % (esc(h["path"]), esc(h["rule"])) for h in hits)
    return ('<table><tr><th>%s</th><th>Why it is linked</th></tr>%s</table>'
            % (esc(label), rows))


def readiness_block(claim: dict, status: str) -> str:
    """Why a submission draft is or is not available. Never an empty section."""
    if claim.get("example"):
        return ('<div class="warn">Withheld: this record is an EXAMPLE. Examples can never be '
                'marked verified or submitted (R5).</div>')
    if status == FM.REFUSED:
        return ('<div class="bad">Withheld: refused by the rules above. Fix the underlying '
                'problem and re-record it; do not submit it as it stands.</div>')
    if status != "verified":
        return ('<div class="warn">Withheld: not verified. Set <code>verified_by</code> and '
                '<code>verified_at</code> on the claim once you have reproduced it by hand; the '
                'draft is generated on the next run of the tracker.</div>')
    return ('<div class="good">Draft available: <code>%s.report.md</code>, assembled only from '
            'recorded fields.</div>' % esc(claim.get("id")))


def staleness() -> dict:
    """Store mtime vs render mtime, so a stale tracker announces itself instead of looking live."""
    store = FM.claims_path()
    out_dir = FM.dashboard_dir()
    store_at = store.stat().st_mtime if store.exists() else 0.0
    pages = list(out_dir.glob("*.html")) if out_dir.is_dir() else []
    render_at = max((p.stat().st_mtime for p in pages), default=0.0)
    # No tolerance floor. An earlier version allowed 1.0s of slack "for filesystem noise",
    # which silently swallowed a claim appended a fraction of a second after a render -- the
    # exact thing this check exists to catch. Rendering always writes pages AFTER reading the
    # store, so a correct render satisfies store_at <= render_at on its own.
    return {"store_at": store_at, "render_at": render_at,
            "store_iso": _iso(store_at), "render_iso": _iso(render_at),
            "stale": bool(store_at > render_at)}


def staleness_block(st: dict) -> str:
    """The line that would have caught the 7-hour gap between the store and the render."""
    if st["stale"]:
        # render_at == 0 means nothing has ever been rendered, and subtracting from the epoch
        # yields an absurd duration (observed: "29,860,109 minutes"). Say the true thing instead.
        if not st["render_at"]:
            cause = ('this claim store has <strong>never been rendered</strong>')
        else:
            mins = int((st["store_at"] - st["render_at"]) / 60)
            cause = ('the claim store changed <strong>%d minute(s)</strong> after the last render'
                     % mins)
        return ('<div class="bad"><strong>STALE RENDER.</strong> What you are reading does not '
                'reflect the claim store: %s. Re-run the tracker.<br>'
                '<span class="muted">store %s &middot; rendered %s</span></div>'
                % (cause, esc(st["store_iso"]), esc(st["render_iso"])))
    return ('<div class="good">FRESH: the render is at least as new as the claim store. '
            '<span class="muted">store %s &middot; rendered %s</span></div>'
            % (esc(st["store_iso"]), esc(st["render_iso"])))


def impact_block(impact: dict) -> str:
    basis = str(impact.get("basis") or "none")
    claimed = esc(impact.get("claimed")) or '<span class="muted">(none claimed)</span>'
    extra = ""
    if basis == "status-code":
        extra = ('<div class="bad">R1 refusal: an impact derived from a status code is not '
                 'evidence of impact. See Irobot_security_audit/CORRECTION_2026-10-06.md.</div>')
    elif basis == "none":
        extra = ('<div class="warn">No impact claimed. This is a lead, not a vulnerability, and '
                 'it must not be reported as one.</div>')
    return ("<h3>Impact claimed</h3><p>" + claimed + "</p>"
            '<p class="muted">Basis: <strong>' + esc(basis) + "</strong> &middot; "
            "evidence ref: <code>" + esc(impact.get("evidence_ref")) + "</code></p>" + extra)


def scope_block(claim_scope: dict, live: dict) -> str:
    rows = [
        f'<div class="kv"><div class="k">Scope mode</div><div class="v">{esc(claim_scope.get("mode"))}</div></div>',
        f'<div class="kv"><div class="k">Authorised target(s)</div><div class="v">'
        f'{esc(", ".join(str(t) for t in (claim_scope.get("targets") or [])))}</div></div>',
        f'<div class="kv"><div class="k">Scope checked at</div><div class="v">'
        f'{esc(claim_scope.get("checked_at"))}</div></div>',
        f'<div class="kv"><div class="k">Artifact hash at test time</div><div class="v">'
        f'<code>{esc((claim_scope.get("scope_hash") or "")[:24]) or "n/a"}</code></div></div>',
    ]
    out = f'<div class="grid">{"".join(rows)}</div>'
    claim_hash = str(claim_scope.get("scope_hash") or "")
    if claim_scope.get("mode") == "program":
        if not live:
            out += ('<div class="warn">No scope artifact is in force right now. This claim was '
                    'tested under the hash above; do not re-test without re-approving scope.</div>')
        elif live.get("hash") and live["hash"] != claim_hash:
            out += ('<div class="warn">The authorization has CHANGED since this was tested. '
                    'The claim was made under a different artifact hash than the one in force '
                    'now, so re-confirm the target is still in scope before repeating it.</div>')
        elif live.get("hash") == claim_hash:
            out += ('<div class="good">The artifact in force matches the one this claim was '
                    'tested under.</div>')
    return out


def finding_page(finding: dict, status: str, problems: list[str], live: dict) -> str:
    rep = finding.get("replication") or {}
    impact = finding.get("impact") or {}
    sc = finding.get("scope") or {}
    reported = finding.get("reported") or {}
    body = [
        f'<p><a href="index.html">&larr; all findings</a></p>',
        f'<div class="card"><h1>{esc(finding.get("title"))}</h1>',
        f'<p>{badge(status)} '
        f'<span class="muted">{esc(finding.get("id"))} &middot; {esc(finding.get("vuln_class"))} '
        f'&middot; target: {esc(finding.get("target"))}</span></p>',
    ]
    if finding.get("example"):
        body.append('<div class="warn">This record is explicitly marked as an EXAMPLE. It exists '
                    'to show the format. It is not a finding and must never be submitted.</div>')
    if problems:
        body.append('<div class="bad"><strong>Refused by the rules &mdash; reasons:</strong><ul>'
                    + "".join(f"<li>{esc(p)}</li>" for p in problems) + "</ul></div>")
    body.append(f'<p>{esc(finding.get("summary"))}</p>')
    body.append(impact_block(impact))
    body.append("</div>")

    body.append(f'<div class="card"><h2>Replication</h2>{replication_block(rep)}</div>')
    body.append(f'<div class="card"><h2>Evidence</h2>{evidence_block(finding.get("evidence") or [])}'
                f'<p class="muted">Raw worker artifacts live outside this dashboard and are the '
                f'immutable record. A claim cites them; it never replaces them.</p></div>')

    ev_all, ev_hits = data_files("evidence"), link_artifacts(finding, "evidence")
    body.append('<div class="card"><h2>Evidence files on disk</h2>'
                + linked_block("Path", ev_hits,
                               "None recorded. No file under the evidence store could be tied to "
                               "this claim.")
                + f'<p class="muted">{len(ev_hits)} of {len(ev_all)} file(s) in the evidence store '
                  f'are linked to this claim, by the rule shown beside each. The whole store, '
                  f'including anything linked to no claim, is listed on the index.</p></div>')

    rp_all, rp_hits = data_files("reports"), link_artifacts(finding, "reports")
    body.append('<div class="card"><h2>Reports</h2>'
                + linked_block("Path", rp_hits,
                               "None recorded. No report draft or SUBMIT-* file could be tied to "
                               "this claim.")
                + f'<p class="muted">{len(rp_hits)} of {len(rp_all)} file(s) in the reports store '
                  f'are linked to this claim, by the rule shown beside each.</p></div>')

    body.append(f'<div class="card"><h2>Authorization provenance</h2>{scope_block(sc, live)}</div>')

    ver = "UNVERIFIED"
    if status == "verified":
        ver = f'Verified by {esc(finding.get("verified_by"))} at {esc(finding.get("verified_at"))}'
    body.append(f'<div class="card"><h2>Verification</h2><div class="'
                f'{"good" if status == "verified" else "warn"}">{ver}'
                + ("" if status == "verified" else
                   ". A human must reproduce this before it is reported. Unverified is a lead.")
                + "</div>"
                + (f'<p class="muted">Submission: {esc(reported.get("bugcrowd_ref"))} '
                   f'({esc(reported.get("submitted_at"))})</p>' if reported.get("submitted")
                   else '<p class="muted">Not submitted.</p>')
                + "</div>")
    body.append('<div class="card"><h2>Submission readiness</h2>'
                f'{readiness_block(finding, status)}'
                '<p class="muted">A draft is only ever assembled from recorded fields. Empty '
                'fields stay empty: fill them from evidence, never from memory.</p></div>')
    if finding.get("notes"):
        body.append(f'<div class="card"><h2>Notes</h2><p>{esc(finding.get("notes"))}</p></div>')
    return page(f'{finding.get("id")} - {finding.get("title")}', "\n".join(body))


def report_markdown(finding: dict) -> str:
    """A submit-ready draft assembled only from recorded fields. It invents nothing."""
    rep = finding.get("replication") or {}
    impact = finding.get("impact") or {}
    lines = [
        f'# {finding.get("title")}',
        "",
        f'<!-- DRAFT generated from claim {finding.get("id")} by scripts/build_dashboard.py.',
        f'     Every statement below comes from a recorded field. If a field is empty it is',
        f'     left empty on purpose: fill it from evidence, do not fill it from memory. -->',
        "",
        f'**Target:** {finding.get("target")}',
        f'**Class:** {finding.get("vuln_class")}',
        f'**Status:** {finding.get("status")}',
        "",
        "## Summary",
        "",
        str(finding.get("summary") or ""),
        "",
        "## Steps to reproduce",
        "",
    ]
    pre = rep.get("preconditions") or []
    if pre:
        lines += ["**Preconditions**", ""] + [f"- {p}" for p in pre] + [""]
    for i, s in enumerate(rep.get("steps") or [], 1):
        lines.append(f"{i}. {s}")
    ev_refs = ", ".join(
        str(e.get("ref")) for e in (finding.get("evidence") or []) if isinstance(e, dict)
    ) or "(none recorded)"
    basis = str(impact.get("basis"))
    lines += ["", "**Expected observation**", "", str(rep.get("expected_observation") or ""),
              "", "## Impact", "", str(impact.get("claimed") or "(not yet demonstrated)"), "",
              "## Notes on this report", "",
              f"- Impact basis recorded as: `{basis}`",
              f"- Evidence: {ev_refs}",
              "- Failure mode to rule out first: "
              + str(rep.get("false_positive_looks_like") or "(not recorded)"),
              ""]
    return "\n".join(lines)


def render(open_after: bool = False) -> dict:
    claims = FM.load_claims()
    live = current_scope()
    # Verdict on the PREVIOUS render, taken before we write anything. This is the one that
    # matters to a caller checking whether the tracker was behind; it is what refresh_tracker
    # prints. The line embedded in the page is computed later, once the pages exist, because a
    # render that has just happened is by definition current -- reporting it as stale would be
    # the same class of lie this card exists to prevent.
    st_pre = staleness()
    out_dir = FM.dashboard_dir()
    out_dir.mkdir(parents=True, exist_ok=True)

    live_rows, refused_rows, example_rows = [], [], []
    written: list[str] = []
    for c in claims:
        status = FM.effective_status(c)
        problems = FM.validate(c)
        rel = f'{c.get("id")}.html'
        (out_dir / rel).write_text(finding_page(c, status, problems, live), encoding="utf-8")
        written.append(rel)
        if FM.is_submittable(c):
            (out_dir / f'{c.get("id")}.report.md').write_text(report_markdown(c), encoding="utf-8")
            written.append(f'{c.get("id")}.report.md')
        impact = (c.get("impact") or {}).get("basis")
        verified_by = esc(c.get("verified_by")) or '<span class="muted">&mdash;</span>'
        row = (f'<tr><td>{badge("example" if c.get("example") else status)}</td>'
               f'<td><a href="{esc(rel)}">{esc(c.get("id"))}</a></td>'
               f'<td>{esc(c.get("title"))}</td>'
               f'<td>{esc(c.get("target"))}</td>'
               f'<td>{esc(c.get("vuln_class"))}</td>'
               f'<td>{esc(impact)}</td>'
               f'<td>{verified_by}</td></tr>')
        # A refusal outranks the example quarantine. Routing an example that BREAKS A RULE
        # into the examples section would hide the refusal, and a hidden refusal is the same
        # failure as a dropped claim. The badge still marks it EXAMPLE.
        if status == FM.REFUSED:
            refused_rows.append(row)
        elif c.get("example"):
            example_rows.append(row)
        else:
            live_rows.append(row)

    tally = FM.counts(claims)
    header_row = ("<tr><th>Status</th><th>ID</th><th>Title</th><th>Target</th>"
                  "<th>Class</th><th>Impact basis</th><th>Verified by</th></tr>")
    table = lambda rows: f"<table>{header_row}{''.join(rows)}</table>" if rows else \
        '<p class="muted">None.</p>'

    live_note = "no scope artifact is in force"
    if live:
        live_note = (f'{esc(live.get("engagement"))} &middot; hash '
                     f'<code>{esc((live.get("hash") or "")[:24])}</code> &middot; '
                     f'approval {"VALID" if live.get("approval_valid") else "NOT VALID"} '
                     f'&middot; expires {esc(live.get("expires"))}')

    body = [
        '<div class="card"><h1>HISS findings dashboard</h1>',
        f'<p class="muted">Generated {esc(datetime.now(timezone.utc).isoformat())} &middot; '
        f'data home <code>{esc(FM.data_home())}</code> '
        f'(local-only, not OneDrive-synced) &middot; {len(claims)} claim(s).</p>',
        f'<p class="muted">Scope in force: {live_note}</p></div>',

        f'<div class="card"><h2>Tracker freshness</h2>{staleness_block(staleness())}'
        f'<p class="muted">Checked when this page was written, after the claim pages were '
        f'rendered, so it reflects the render you are reading.</p></div>',

        '<div class="card"><h2>Read this before trusting anything here</h2>'
        '<ul>'
        '<li><strong>Unverified is not a finding.</strong> Only a claim a human has reproduced, '
        'with <code>verified_by</code>/<code>verified_at</code> set, may be reported.</li>'
        '<li><strong>No impact without demonstration.</strong> An impact inferred from an HTTP '
        'status code is refused by the generator (R1). This is the defect recorded in '
        'Irobot_security_audit/CORRECTION_2026-10-06.md.</li>'
        '<li><strong>Scope first, then test.</strong> Every claim carries the authorization it '
        'was tested under (R4), so the record shows it was authorised before the test.</li>'
        '<li><strong>A refusal is shown, never hidden.</strong> Claims that break a rule appear '
        'in their own section with reasons. A gap in the record is the one thing that cannot be '
        'recovered from.</li>'
        '</ul></div>',

        # `submittable` is the one count that actually gates work, so it is added explicitly
        # rather than inferred by the reader from "verified minus examples minus reported".
        '<div class="card"><h2>Counts</h2><div class="grid">'
        + "".join(f'<div class="kv"><div class="k">{esc(k)}</div><div class="v">{v}</div></div>'
                  for k, v in tally.items())
        + f'<div class="kv"><div class="k">submittable</div><div class="v">'
          f'{sum(1 for c in claims if FM.is_submittable(c))}</div></div>'
        + '</div><p class="muted">Counts describe claims on file, not vulnerabilities found. '
          'Only a verified, non-example, not-yet-submitted claim is <strong>submittable</strong>; '
          'everything else is withheld for the reason shown on its page.</p></div>',

        f'<div class="card"><h2>Claims</h2>{table(live_rows)}</div>',
    ]
    if refused_rows:
        body.append('<div class="card"><h2>Refused by the rules</h2>'
                    '<p class="muted">These are reported, not discarded. Each carries the rule '
                    'it broke on its detail page.</p>' + table(refused_rows) + '</div>')
    if example_rows:
        body.append('<div class="card"><h2>Examples (not findings)</h2>'
                    '<p class="muted">Format demonstrations only. They cannot be marked verified '
                    'or submitted.</p>' + table(example_rows) + '</div>')

    # Every artifact in the two side stores, and whether ANY claim references it. The rows
    # marked "no claim" are the point of this panel: a report or evidence file the tracker
    # cannot attribute is exactly the gap this page exists to expose.
    ev_all, rp_all = data_files("evidence"), data_files("reports")
    linked_ev, linked_rp = set(), set()
    for c in claims:
        linked_ev |= {h["path"] for h in link_artifacts(c, "evidence")}
        linked_rp |= {h["path"] for h in link_artifacts(c, "reports")}
    store_rows = []
    for paths, linked in ((ev_all, linked_ev), (rp_all, linked_rp)):
        for p in paths:
            rel = str(p.relative_to(FM.data_home()))
            if rel in linked:
                att = '<span class="muted">linked to a claim</span>'
            else:
                att = '<span style="color:#fb7185;font-weight:600">no claim references it</span>'
            store_rows.append(f'<tr><td><code>{esc(rel)}</code></td><td>{att}</td></tr>')
    body.append('<div class="card"><h2>Stores</h2>'
                f'<p class="muted">{len(ev_all)} file(s) in <code>evidence/</code>, '
                f'{len(rp_all)} in <code>reports/</code>. An artifact with no claim behind it is '
                f'shown here, not hidden.</p>'
                '<table><tr><th>Path</th><th>Attribution</th></tr>'
                + "".join(store_rows) + '</table></div>')

    (out_dir / "index.html").write_text(page("HISS findings dashboard", "\n".join(body)),
                                        encoding="utf-8")
    written.insert(0, "index.html")
    # Set arithmetic needs the parentheses: `-` and `|` bind left-to-right at equal
    # precedence, so `A - b | C - d` would subtract d from the union instead.
    unclaimed = sorted(
        ({str(p.relative_to(FM.data_home())) for p in ev_all} - linked_ev)
        | ({str(p.relative_to(FM.data_home())) for p in rp_all} - linked_rp))
    return {"claims": len(claims), "tally": tally, "written": written,
            "out_dir": str(out_dir), "stale": st_pre["stale"],
            "evidence_files": len(ev_all), "report_files": len(rp_all),
            "unclaimed": unclaimed}


def main() -> int:
    open_after = "--open" in sys.argv
    result = render()
    print(f"claims rendered : {result['claims']}")
    print(f"tally           : {result['tally']}")
    print(f"output dir      : {result['out_dir']}")
    print(f"files written   : {len(result['written'])}")
    print(f"open this       : {Path(result['out_dir']) / 'index.html'}")
    if open_after:
        print(f"\nfile:///{str(Path(result['out_dir']) / 'index.html').replace(chr(92), '/')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())