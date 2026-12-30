#!/usr/bin/env python3
"""--serpent_search: the self-arming half. PROPOSES. Never installs, never wires.

    python serpent_search.py plan                 # offline: turn gaps into queries (no network)
    python serpent_search.py plan --db-scan       # OFFLINE lookups against the local CVE database
    python serpent_search.py plan --db-scan --online   # local first, NVD fills the gaps
    python serpent_search.py plan --online        # live NVD lookups (capped), with provenance
    python serpent_search.py report               # what is pending a human decision
    python serpent_search.py list

WHAT THIS IS FOR
----------------
`capability_gap.py` answers "what is missing". This answers "what could fill it" -- and stops
there. The output is a PROPOSAL record, one per candidate, each carrying provenance and a
`requires` field naming what a human must check before anything becomes executable.

WHY IT CANNOT INSTALL
---------------------
A search result becoming executable code inside the tool that commands live targets is a
supply-chain hole: the crawl would be a path from "someone published a string" to "the board runs
it against a client's host". So this module has no subprocess import, no `os.system`, no
`eval`/`exec`, no download-and-run path -- enforced by a test that statically scans this file.
Wiring a tool stays a separate, human-run action.

PROVENANCE, NOT POPULARITY
--------------------------
Every candidate records WHERE it came from and what KIND of source that is. NVD is a primary
record for whether a CVE exists; it is NOT evidence that the CVE applies to a given host. A
proposal is a lead, and the `requires` field says so.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capability_gap as CG  # noqa: E402
import findings_model as FM  # noqa: E402

#: Hard ceiling on outbound requests per run. NVD allows 5 per 30s without a key; three requests
#: with a gap between them stays well inside that. `--online` is opt-in precisely so that the
#: default path never touches the network (the user may be on a metered or monitored link).
MAX_REQUESTS = 3
REQUEST_GAP_S = 7.0
NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

#: Query text per gap.
#:
#: For CVEs the query is the PRODUCT NAME ONLY. Measured 2026-10-10: NVD's keywordSearch returns
#: 0 hits for "postgresql 13.4" and 5 for "postgresql", because it matches description text rather
#: than a structured product/version pair. Appending a version silently finds nothing, which would
#: read as "this product has no CVEs" -- a false all-clear. The version travels alongside the
#: proposal in `for_version` and in `requires`, where a human judges applicability.
QUERY_TEMPLATES = {
    "cve": "{product}",
    "tool": "{capability} tool",
}


def proposals_path() -> Path:
    return FM.data_home() / "serpent_proposals.jsonl"


def _key(p: dict) -> tuple:
    return (p.get("capability", ""), p.get("kind", ""), p.get("candidate", ""))


def load_proposals() -> list:
    p = proposals_path()
    if not p.exists():
        return []
    latest = {}
    for line in p.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        latest[_key(r)] = r
    return sorted(latest.values(), key=lambda r: (r.get("capability", ""), r.get("kind", "")))


def record_proposals(rows: list) -> int:
    """Merge proposals on disk, bounded -- same pattern as the gap store, for the same reason."""
    if not rows:
        return 0
    p = proposals_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    merged = {_key(r): r for r in load_proposals()}
    added = 0
    for r in rows:
        if _key(r) not in merged:
            added += 1
        merged[_key(r)] = r
    tmp = p.with_suffix(".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        for r in sorted(merged.values(), key=lambda x: (x.get("capability", ""), x.get("kind", ""))):
            f.write(json.dumps(r, sort_keys=True) + "\n")
    tmp.replace(p)
    return added


def _version_token(version: str) -> str:
    """Pull the version NUMBER out of a service banner.

    Gap records store the whole banner -- "PostgreSQL 13.4", "nginx 1.18.0", "OpenSSH 8.9p1" -- so
    taking the first token yields the PRODUCT name, not the version. That produced the query
    "postgresql PostgreSQL": the product duplicated and no version in it at all, which would have
    silently searched the wrong thing. Find the first token carrying a digit instead.
    """
    for tok in re.split(r"[\s/]+", str(version or "")):
        if re.search(r"\d", tok):
            return tok.strip(",;()")
    return ""


def _product_token(version: str, service: str) -> str:
    """The PRODUCT name from a banner: the first token carrying no digits.

    "PostgreSQL 13.4" -> "PostgreSQL", "nginx 1.18.0" -> "nginx", "Redis key-value store" -> the
    whole thing. Falls back to the service name when the banner has no product token, so a query is
    never empty just because a scan recorded a bare version.
    """
    for tok in re.split(r"[\s/]+", str(version or "")):
        tok = tok.strip(",;()")
        if tok and not re.search(r"\d", tok):
            return tok
    return str(service or "").strip()


def plan(gaps: list | None = None) -> list:
    """Turn recorded gaps into proposals. Pure -- no network, no side effects."""
    rows = []
    for g in (gaps if gaps is not None else CG.load_gaps()):
        if not g.get("gap"):
            continue
        product = _product_token(g.get("version", ""), g.get("service", ""))
        ver = _version_token(g.get("version", ""))
        for kind, tmpl in QUERY_TEMPLATES.items():
            rows.append({
                "capability": g.get("capability", ""),
                "kind": kind,
                "query": tmpl.format(service=g.get("service", ""), product=product,
                                     version=ver, capability=g.get("capability", "")),
                "for_service": f"{g.get('host', '')}:{g.get('port')} {g.get('service', '')}",
                "for_version": ver,
                "status": "pending",
                "provenance": None,
                "requires": (f"confirm a returned CVE actually affects {product} {ver} "
                             f"(NVD records that a CVE exists, not that this build is affected), "
                             f"then check it before wiring -- a proposal is a lead, not a finding"),
            })
    return rows


# -- The local CVE database (primary source) -----------------------------------
# Built and refreshed by the `cve-database` skill: NVD records enriched with CISA KEV
# (known-exploited) and FIRST EPSS (exploit probability). Unlike the NVD API it is OFFLINE,
# instant and UNCAPPED, so it is the first place to look. It is a SNAPSHOT, not a live feed --
# `meta` carries when it was built and which published window it covers, and BOTH travel into
# the proposal's provenance so a stale snapshot cannot pass itself off as current.
CVE_DB_ENV = "HISS_CVE_DB"
LOCALAPPDATA = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")


def cve_db_path() -> Path:
    """Override with HISS_CVE_DB. Defaults to the board root."""
    override = os.environ.get(CVE_DB_ENV)
    if override:
        return Path(override)
    return Path(r"{REPO_ROOT}/HISS/cve.db")


def db_meta(db: Path | None = None) -> dict:
    """Build provenance for the local DB, or {} if it cannot be read."""
    path = db or cve_db_path()
    try:
        conn = sqlite3.connect("file:%s?mode=ro" % path, uri=True)
        try:
            rows = conn.execute("SELECT key, value FROM meta").fetchall()
        finally:
            conn.close()
        return {str(k): str(v) for k, v in rows}
    except Exception:                                    # noqa: BLE001
        return {}


def _fts_query(text: str) -> str:
    """FTS5-safe form of a product name: every token quoted, then ANDed.

    Quoting is required, not cosmetic: a bare C++ or a name carrying a hyphen is FTS5
    operator syntax and would raise instead of searching.
    """
    toks = [t for t in re.split(r"[^A-Za-z0-9_.-]+", str(text or "")) if t]
    if not toks:
        return '""'
    return " AND ".join('"%s"' % t for t in toks)


def _cpe_token(query: str) -> str:
    """The single token to try against the structured CPE product list.

    Only the FIRST meaningful token: cpe_products stores vendor:product pairs, so a
    multi-word phrase will never match one, while the leading product token will
    ("PostgreSQL" -> "postgresql"). Returns "" when there is nothing usable.
    """
    toks = [t for t in re.split(r"[^A-Za-z0-9_.-]+", str(query or "")) if len(t) > 1]
    return toks[0].lower() if toks else ""


def _fetch_cves_local(query: str, limit: int = 5, db: Path | None = None) -> list:
    """Look the product up in the LOCAL CVE database. No network, no request cap.

    A different SOURCE, not a different KIND of claim. Exactly like the NVD path it
    establishes that a CVE EXISTS -- never that this host runs the affected build -- so the
    provenance says so, in the same words.

    Raises on an unreadable DB so the caller can record "unavailable". The caller must never
    let that read as "no CVEs found"; conflating those is what this module exists to prevent.
    """
    path = db or cve_db_path()
    cols = ("SELECT c.cve_id, c.description, c.severity, c.score, c.epss, c.kev, "
            "       c.published, c.cpe_products FROM cve c ")
    order = ("ORDER BY c.kev DESC, c.epss DESC NULLS LAST, c.score DESC NULLS LAST LIMIT ?")
    conn = sqlite3.connect("file:%s?mode=ro" % path, uri=True)
    try:
        conn.row_factory = sqlite3.Row
        rows, tier = [], ""

        # Tier 1 -- STRUCTURED. The CVE's own affected-product list names this product.
        # cpe_products is stored "vendor:product,vendor:product", so comma-wrap it and look
        # for the token on either side of the colon.
        tok = _cpe_token(query)
        if tok:
            wrapped = "(',' || lower(replace(c.cpe_products,' ','')) || ',')"
            rows = conn.execute(
                cols + "WHERE " + wrapped + " LIKE ? OR " + wrapped + " LIKE ? " + order,
                ("%," + tok + ":%", "%:" + tok + ",%", int(limit))).fetchall()
            if rows:
                tier = "cpe"

        # Tier 2 -- KEYWORD. Weaker: the word merely occurs somewhere in the prose, which is
        # how a PostgreSQL gap surfaced Splunk and Coolify. Kept because it still finds real
        # leads the CPE list misses, but labelled so nobody reads it as a product match.
        if not rows:
            rows = conn.execute(
                cols + "JOIN cve_fts f ON f.rowid = c.rowid WHERE cve_fts MATCH ? " + order,
                (_fts_query(query), int(limit))).fetchall()
            if rows:
                tier = "keyword"
    finally:
        conn.close()

    meta = db_meta(path)
    out = []
    for r in rows:
        signal = []
        if r["severity"]:
            signal.append(r["severity"] if r["score"] is None
                          else "%s %.1f" % (r["severity"], r["score"]))
        if r["kev"]:
            signal.append("KNOWN-EXPLOITED")
        if r["epss"] is not None:
            signal.append("EPSS %.3f" % r["epss"])
        out.append({
            "candidate": r["cve_id"],
            "title": (r["description"] or "")[:200],
            "signal": " | ".join(signal),
            "cpe_products": r["cpe_products"] or "",
            "provenance": {
                "source": "local-cve-db",
                "url": str(path),
                "query": query,
                "retrieved_at": datetime.now(timezone.utc).isoformat(),
                "match": tier,
                "trust": ("local snapshot (NVD + KEV + EPSS); %s match -- existence of the CVE "
                          "only, NOT applicability to this host" % (tier or "no")),
                "snapshot_built_at": meta.get("built_at", ""),
                "snapshot_window": "%s..%s" % (meta.get("published_min", "?"),
                                               meta.get("published_max", "?")),
            },
        })
    return out


def plan_db_scan(base: list, limit: int = 5, db: Path | None = None) -> tuple:
    """Attach CVE candidates from the LOCAL database. Offline, instant, uncapped.

    Mirrors plan_online's contract exactly: an unreadable DB is recorded as an ERROR on the
    proposal, never as an empty result, so "no CVE matched" and "the DB was unavailable"
    cannot collapse into the same line in the report.
    """
    path = db or cve_db_path()
    out, log = [], {"source": "local-cve-db", "db": str(path), "queries": []}
    for p in base:
        if p["kind"] != "cve" or not p["query"].strip():
            out.append(p)
            continue
        try:
            found = _fetch_cves_local(p["query"], limit=limit, db=path)
        except Exception as exc:                          # noqa: BLE001
            log["queries"].append({"query": p["query"], "error": str(exc)})
            out.append({**p, "provenance": {
                "source": "local-cve-db", "url": str(path), "error": str(exc),
                "trust": "NOT RETRIEVED -- local DB unreadable, do not treat as empty"}})
            continue
        log["queries"].append({"query": p["query"], "found": len(found)})
        if not found:
            out.append({**p, "provenance": {
                "source": "local-cve-db", "url": str(path),
                "trust": "local snapshot",
                "retrieved_at": datetime.now(timezone.utc).isoformat(),
                "note": "no CVE matched this keyword in the local snapshot"}})
            continue
        ver = (p.get("for_version") or "").lower()
        for f in found:
            out.append({**p, "candidate": f["candidate"], "title": f["title"],
                        "signal": f.get("signal", ""),
                        # Triage aid only, exactly as in the NVD path: descriptions often omit
                        # versions, so a miss is a hint and never a filter.
                        "mentions_version": bool(ver) and ver in f["title"].lower(),
                        "provenance": f["provenance"]})
    return out, log


def _unanswered(rows: list) -> list:
    """CVE proposals the local DB could not answer -- the only ones worth an NVD call."""
    out = []
    for r in rows:
        if r.get("kind") != "cve" or r.get("candidate"):
            continue
        prov = r.get("provenance") or {}
        if prov.get("error") or prov.get("note") or prov.get("source") is None:
            out.append({**r, "provenance": None})
    return out


def _fetch_cves(query: str, timeout: float = 20.0) -> list:
    """One NVD keyword lookup. Returns candidates with provenance, or [] on any failure.

    Failures are returned as an empty list AND recorded in the proposal, never swallowed into a
    silent success: an unavailable source must look unavailable, not empty.
    """
    url = f"{NVD_CVE_URL}?{urllib.parse.urlencode({'keywordSearch': query, 'resultsPerPage': 5})}"
    req = urllib.request.Request(url, headers={"User-Agent": "hiss-serpent-search/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:      # noqa: S310 (fixed https host)
        data = json.loads(resp.read().decode("utf-8"))
    out = []
    for item in data.get("vulnerabilities", [])[:5]:
        cve = item.get("cve", {})
        cid = cve.get("id", "")
        desc = next((d.get("value", "") for d in cve.get("descriptions", [])
                     if d.get("lang") == "en"), "")
        out.append({
            "candidate": cid,
            "title": desc[:200],
            "provenance": {
                "source": "nvd",
                "url": f"https://nvd.nist.gov/vuln/detail/{cid}" if cid else url,
                "query": query,
                "retrieved_at": datetime.now(timezone.utc).isoformat(),
                # NVD records THAT a CVE exists. It says nothing about whether THIS host runs the
                # affected build -- that is the human's job, and the `requires` field says so.
                "trust": "primary-record (existence of the CVE only, not applicability)",
            },
        })
    return out


def plan_online(base: list, max_requests: int = MAX_REQUESTS) -> tuple[list, list]:
    """Attach CVE candidates to the `cve` proposals. Returns (proposals, request_log).

    Hard-capped and gapped. Any failure is recorded as an error on the proposal rather than
    being dropped, so the report can show what could not be checked.
    """
    out, log, used = [], [], 0
    for p in base:
        if p["kind"] != "cve" or not p["query"].strip():
            out.append(p)
            continue
        if used >= max_requests:
            out.append({**p, "provenance": {"source": "nvd", "error": "request cap reached",
                                            "trust": "not retrieved"}})
            continue
        try:
            if used:
                time.sleep(REQUEST_GAP_S)
            found = _fetch_cves(p["query"])
            used += 1
            log.append({"query": p["query"], "found": len(found)})
            if not found:
                out.append({**p, "provenance": {"source": "nvd", "url": NVD_CVE_URL,
                                                "trust": "primary-record",
                                                "retrieved_at": datetime.now(timezone.utc).isoformat(),
                                                "note": "no CVE matched this keyword search"}})
                continue
            ver = (p.get("for_version") or "").lower()
            for f in found:
                out.append({**p, "candidate": f["candidate"], "title": f["title"],
                            # Triage aid only: whether the version string appears in the summary.
                            # False is NOT evidence of non-applicability -- descriptions often omit
                            # versions -- so it is recorded as a hint, never as a filter.
                            "mentions_version": bool(ver) and ver in f["title"].lower(),
                            "provenance": f["provenance"]})
        except Exception as exc:                                     # noqa: BLE001
            used += 1
            log.append({"query": p["query"], "error": str(exc)})
            out.append({**p, "provenance": {"source": "nvd", "error": str(exc),
                                            "trust": "NOT RETRIEVED -- do not treat as empty"}})
    return out, log


def _print(rows: list) -> None:
    if not rows:
        print("  (nothing to propose -- assess gaps first: capability_gap.py from-nmap ...)")
        return
    for r in rows:
        print(f"  [{r['kind']:5s}] {r['capability']:16s} {r.get('candidate') or '(unsearched)'}")
        print(f"           query   : {r['query'] or '-'}")
        if r.get("signal"):
            print(f"           signal  : {r['signal']}")
        if r.get("title"):
            print(f"           title   : {r['title'][:96]}")
        prov = r.get("provenance") or {}
        if prov:
            print(f"           source  : {prov.get('url') or prov.get('source')} "
                  f"[{prov.get('trust')}]")
            if prov.get("match"):
                print(f"           match   : {prov['match']}"
                      + ("  (structured product match)"
                         if prov["match"] == "cpe" else "  (keyword only -- weaker)"))
            if prov.get("error"):
                print(f"           WARNING : {prov['error']}")
        print(f"           status  : {r['status']}  (a human act; this tool cannot approve)")


def main(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    cmd, rest = argv[0], argv[1:]

    if cmd == "plan":
        base = plan()
        if not base:
            print("  no gaps recorded; nothing to search for")
            return 0
        rows = base
        if "--db-scan" in rest:
            rows, dblog = plan_db_scan(rows)
            print(f"  LOCAL DB: {dblog['db']}")
            print(f"  {len(dblog['queries'])} local query/queries: "
                  + ", ".join(f"{q.get('query')}->{q.get('found', q.get('error'))}"
                              for q in dblog["queries"]))
        if "--online" in rest:
            # With both flags the local DB answers first and NVD only fills the gaps --
            # otherwise the capped NVD budget is spent re-answering what we already have.
            todo = _unanswered(rows) if ("--db-scan" in rest) else [
                {**r, "provenance": None} for r in rows if r["kind"] == "cve"]
            if todo:
                filled, log = plan_online(todo)
                print(f"  {len(log)} NVD request(s): "
                      + ", ".join(f"{l.get('query')}->{l.get('found', l.get('error'))}"
                                  for l in log))
                rows = [r for r in rows if r["kind"] != "cve"] + filled
            else:
                print("  NVD: not needed -- the local DB answered every CVE query")
        if "--db-scan" not in rest and "--online" not in rest:
            print("  OFFLINE: queries planned, NOTHING fetched "
                  "(use --db-scan for the local DB, --online for live NVD)")
        added = record_proposals(rows)
        print(f"  {added} new proposal(s), {len(rows)} total this pass\n")
        _print(rows)
        return 0

    if cmd == "list":
        rows = load_proposals()
        print(f"  {len(rows)} proposal(s)") if rows else print("  no proposals recorded")
        _print(rows)
        return 0

    if cmd == "report":
        rows = load_proposals()
        pending = [r for r in rows if r.get("status") == "pending"]
        print(f"  {len(pending)} of {len(rows)} proposal(s) awaiting a human decision")
        for r in pending:
            print(f"    - {r['capability']} via {r.get('candidate') or 'CVE search needed'} "
                  f"({r['kind']})")
        print("\n  To act on one: install it by hand, then declare it in the owning agent's config")
        print("  and re-run `doctor.py`. This tool will not do that for you.")
        return 0

    print(f"unknown command {cmd!r}; try: plan | report | list")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))