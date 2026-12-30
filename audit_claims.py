#!/usr/bin/env python3
"""Post-run audit over the artifact store. REPORT-ONLY by design.

    python audit_claims.py mixing       # items in an artifact's BODY that belong to another task
    python audit_claims.py corroborate  # which claims one limb makes alone, and which are agreed
    python audit_claims.py all

Two rules this file must never break, both operator decisions:

  * **It reports; it never gates.** A worker reading a prior artifact is a legitimate pattern, so
    findings here are for a human to judge. Nothing in this module blocks a dispatch, fails a
    build, or writes to the store.
  * **It never rewrites evidence.** Artifacts are records of what was seen. This reads them.

WHY TWO MODES, AND WHY THEY SHARE CODE
Both ask the same question -- "what does this text claim about targets?" -- so the token
normalisation lives in one place. The observed defect made the distinction load-bearing: the
artifact store's METADATA is clean (0 target mismatches across 21 artifacts), while `:8082` does
appear in several artifacts' BODIES. Those are different defects and must not be conflated, which is
exactly what EYES did when it reported a body token as a mislabelled `target` field.
"""
from __future__ import annotations

import json
import os
import pathlib
import re
import sys
from collections import defaultdict

HISS = pathlib.Path(os.environ.get("LOCALAPPDATA", "")) / "hermes" / "hiss"
BOARD = pathlib.Path(__file__).resolve().parent

#: host[:port] -- an IP or a domain, optionally with a port.
HOSTPORT_RE = re.compile(
    r"\b((?:\d{1,3}\.){3}\d{1,3}|[a-z0-9][a-z0-9.\-]*\.[a-z]{2,})(?::(\d{1,5}))?\b", re.I)
#: /path -- anchored so it does not eat the tail of a filename or a URL's host.
PATH_RE = re.compile(r"(?<![\w.:/])/(?:[A-Za-z0-9._\-]+/)*[A-Za-z0-9._\-]{0,60}")
#: HTTP status, ANCHORED TO CONTEXT AND TIGHTLY SEPARATED. Two failure modes fixed here, both
#: observed on the real store:
#:   * a bare `[1-5]\d\d` matched byte counts, PIDs and line numbers -- 111 "conflicts" whose
#:     "statuses" included 168, 191 and 248, which are not statuses at all;
#:   * a loose `\D{0,12}` gap let the anchor `code` match inside curl's `http_code}` and then skip
#:     across a URL to capture the `192` of `http://192.0.2.1`. A status must be ADJACENT to
#:     the word that announces it, not merely somewhere after it.
STATUS_RE = re.compile(
    r"(?:status|http|code|responded|returned|returncode|exit)[\"']?[\s:=]{1,3}([1-5]\d\d)\b"
    r"|\b([1-5]\d\d)\s+(?:OK|Created|No Content|Moved|Found|Bad Request|Unauthorized|Forbidden"
    r"|Not Found|Method Not Allowed|Internal Server Error)\b", re.I)
STATUS_WINDOW = 150
UUID_RE = re.compile(r"\b([0-9a-f]{8})-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)

#: Tokens that are legitimate content rather than contamination. crAPI's own /.env serves these,
#: so flagging them would make the scan useless. Kept explicit so the list is auditable.
IGNORE_HOSTPORTS = frozenset({
    "postgresdb", "mongodb", "chromadb", "mailhog", "redis", "localhost",
})


def norm_target(value) -> str:
    """Comparable form of a target or a token: no scheme, no path, lowercase, host[:port]."""
    s = str(value or "").strip().lower()
    s = re.sub(r"^[a-z][a-z0-9+.\-]*://", "", s)
    s = s.split("/")[0].strip()
    return s


def host_of(value) -> str:
    """The host part only, port dropped.

    Mixing is an ENGAGEMENT problem: one client's data inside another client's artifact. Engagements
    are distinguished by host, not by port, so `192.0.2.1:8888` and `192.0.2.1` are the same
    engagement and must not be reported as bleed. The first run flagged 5 artifacts that way --
    all of them the same host at a different port granularity, i.e. false positives.
    """
    return norm_target(value).split(":")[0]


def host_ports(text) -> set:
    """host[:port] tokens in a body, normalised, with legitimate service names dropped."""
    out = set()
    for host, port in HOSTPORT_RE.findall(str(text or "")):
        host = host.lower()
        if host in IGNORE_HOSTPORTS:
            continue
        out.add("%s:%s" % (host, port) if port else host)
    return out


def paths(text) -> set:
    """Path-shaped tokens, normalised. Trailing slashes stripped so /a and /a/ agree."""
    out = set()
    for p in PATH_RE.findall(str(text or "")):
        p = p.rstrip("/").lower()
        if len(p) > 1:
            out.add(p)
    return out


def citations(text, known_ids) -> set:
    """Task ids a body refers to, restricted to tasks that actually exist.

    Both routes require a KNOWN id, and for the same reason: the point is to report claims about
    real store records. Adding any UUID-shaped string found in a body produced rows citing ids that
    are not in the queue at all, which read as duplicate citations of a real id sharing their first
    eight characters. Matching a bare 8-hex against the task list keeps this from firing on every
    commit hash and random hex string in a tool's output.
    """
    out = set()
    body = str(text or "")
    lowercase = {k.lower(): k for k in known_ids}
    for full in UUID_RE.findall(body):
        if full.lower() in lowercase:
            out.add(lowercase[full.lower()])
    prefixes = {k[:8].lower(): k for k in known_ids}
    for m in re.findall(r"\b([0-9a-f]{8})\b", body, re.I):
        if m.lower() in prefixes:
            out.add(prefixes[m.lower()])
    return out


def load_tasks():
    """The queue's tasks, so a target is 'declared' rather than guessed."""
    try:
        q = json.loads((BOARD / "task_queue.json").read_text(encoding="utf-8"))
    except Exception:
        return {}
    tasks = q.get("tasks", q) if isinstance(q, dict) else q
    return {t["id"]: t for t in tasks if isinstance(t, dict) and t.get("id")}


def load_artifacts():
    """Every artifact that names a task, with its recorded target and full body text.

    The body is the whole JSON dumped, because a finding can live in any field -- restricting to
    one field would miss claims and make the scan look cleaner than it is.
    """
    out = []
    root = HISS / "evidence"
    if not root.is_dir():
        return out
    for path in sorted(root.rglob("*.json")):
        try:
            d = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(d, dict) or not d.get("task_id"):
            continue
        out.append({"path": path, "data": d, "body": json.dumps(d, ensure_ascii=False)})
    return out


def declared_target(task) -> str:
    return str(((task or {}).get("payload") or {}).get("target") or "")


# -- mode 1: content mixing ----------------------------------------------------------

def scan_mixing(tasks=None, artifacts=None):
    """Artifacts whose BODY names a target belonging to a DIFFERENT task.

    The discriminator matters. Flagging any IP-shaped token would mostly report nmap output, a JS
    bundle's third-party URLs, and crAPI's own service names -- noise. Intersecting with the
    targets OTHER tasks declared catches engagement bleed: one client's data inside another's
    artifact, which is a correctness and a confidentiality problem rather than untidiness.
    """
    tasks = load_tasks() if tasks is None else tasks
    arts = load_artifacts() if artifacts is None else artifacts

    others = {}                       # normalised target -> task id, for every task
    for tid, t in tasks.items():
        n = norm_target(declared_target(t))
        if n:
            others.setdefault(n, tid)

    hits, checked = [], 0
    for a in arts:
        tid = a["data"].get("task_id")
        own = norm_target(a["data"].get("target") or declared_target(tasks.get(tid, {})))
        if not own:
            continue
        checked += 1
        own_host = host_of(own)
        found = set()
        for tok in host_ports(a["body"]):
            other_tid = others.get(tok) or others.get(host_of(tok))
            if not other_tid or other_tid == tid:
                continue
            if host_of(tok) == own_host:
                continue          # same engagement, different port -- not bleed
            found.add((tok, other_tid))
        if found:
            hits.append({"task_id": tid, "agent": a["data"].get("agent"),
                         "own_target": own, "foreign": sorted(found)})
    return {"checked": checked, "hits": hits}


# -- mode 2: corroboration -----------------------------------------------------------

def _path_statuses(text):
    """path -> statuses, associating each status with a nearby path.

    Approximate on purpose and declared as such: pairing every status with the path that produced it
    would need layout parsing, and claiming false precision is worse than admitting a 150-char
    window. What it must not do is attribute a body-wide status set to every path, which is how the
    first run produced 111 "conflicts" out of byte counts.
    """
    out = defaultdict(set)
    body = str(text or "")
    for m in STATUS_RE.finditer(body):
        status = m.group(1) or m.group(2)
        if not status:
            continue
        window = body[max(0, m.start() - STATUS_WINDOW): m.end() + STATUS_WINDOW]
        for p in paths(window):
            out[p].add(status)
    return out


def scan_corroboration(tasks=None, artifacts=None):
    """Group each observable by how many limbs report it INDEPENDENTLY.

    The operator's rule: "if something shows up once and never again it's a hallucination, but if
    every agent says the same thing, then it's fact." So the unit is the number of independent
    limbs, not the confidence of any one of them.

    CONFLICT is deliberately narrow: `disjoint` status sets from two or more limbs. Two numbers in
    one limb's transcript is not a disagreement, it is one limb probing twice.
    """
    tasks = load_tasks() if tasks is None else tasks
    arts = load_artifacts() if artifacts is None else artifacts

    per_path_limbs = defaultdict(set)
    per_path_status = defaultdict(lambda: defaultdict(set))

    for a in arts:
        limb = a["data"].get("agent") or "?"
        for p in paths(a["body"]):
            per_path_limbs[p].add(limb)
        for p, sts in _path_statuses(a["body"]).items():
            per_path_status[p][limb] |= sts

    corroborated, uncorroborated = [], []
    for p, limbs in sorted(per_path_limbs.items()):
        (corroborated if len(limbs) > 1 else uncorroborated).append(
            {"observable": p, "limbs": sorted(limbs)})

    conflicts = []
    for p, by_limb in sorted(per_path_status.items()):
        sets = [s for s in by_limb.values() if s]
        if len(by_limb) < 2 or len(sets) < 2:
            continue
        shared = set.intersection(*sets)
        if not shared:
            conflicts.append({"observable": p,
                              "by_limb": {k: sorted(v) for k, v in sorted(by_limb.items())}})

    # Store citations, each reported with the record it refers to rather than against prose.
    known = set(tasks)
    cited_by = defaultdict(set)
    for a in arts:
        limb = a["data"].get("agent") or "?"
        for cid in citations(a["body"], known):
            cited_by[cid].add(limb)
    recorded = defaultdict(set)
    for x in arts:
        t = str(x["data"].get("target") or "")
        if t:
            recorded[x["data"].get("task_id")].add(t)

    single_source = []
    for cid, limbs in sorted(cited_by.items()):
        if len(limbs) == 1:
            single_source.append({
                "cited": cid, "by": sorted(limbs),
                "recorded_targets": sorted(recorded.get(cid, set())),
                "task_target": declared_target(tasks.get(cid, {})),
            })

    return {"corroborated": corroborated, "uncorroborated": uncorroborated,
            "conflicts": conflicts, "single_source_store_citations": single_source,
            "artifacts": len(arts), "artifacts_with_a_target": sum(
                1 for a in arts if a["data"].get("target"))}


# -- CLI -----------------------------------------------------------------------------

def _main(argv):
    mode = (argv[1] if len(argv) > 1 else "all").lower()
    if mode in ("mixing", "all"):
        r = scan_mixing()
        print("=== content mixing (report-only) ===")
        print("  artifacts checked : %d" % r["checked"])
        print("  with foreign targets: %d" % len(r["hits"]))
        for h in r["hits"]:
            print("   %s %-6s own=%-22s -> %s"
                  % (str(h["task_id"])[:8], h["agent"], h["own_target"], h["foreign"]))
        print()
    if mode in ("corroborate", "all"):
        c = scan_corroboration()
        print("=== corroboration (report-only) ===")
        print("  CORROBORATED observables   : %d" % len(c["corroborated"]))
        for x in c["corroborated"][:10]:
            print("     %-28s %s" % (x["observable"], x["limbs"]))
        print("  UNCORROBORATED observables : %d" % len(c["uncorroborated"]))
        for x in c["uncorroborated"][:10]:
            print("     %-28s %s" % (x["observable"], x["limbs"]))
        print("  CONFLICTED observables     : %d" % len(c["conflicts"]))
        for x in c["conflicts"][:10]:
            print("     %-28s %s" % (x["observable"], x["by_limb"]))
        print("  SINGLE-SOURCE store citations: %d" % len(c["single_source_store_citations"]))
        for x in c["single_source_store_citations"][:10]:
            print("     cited=%s by=%s recorded=%s task_target=%r"
                  % (str(x["cited"])[:8], x["by"], x["recorded_targets"], x["task_target"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv))
