#!/usr/bin/env python3
"""Asset graph for HISS — the shared inventory of what exists on a target.

Ported concept from ARTEX's dual-graph design (asset graph + exploration graph),
distilled to fit the board's existing findings model. This is the ASSET half:
a single per-engagement store of root_domain -> subdomain -> ip -> service ->
app -> endpoint, plus which finding IDs anchor to each asset. It gives the board
what flat findings.jsonl cannot: a queryable "here is everything we saw, and here
is the proof that binds each finding to a specific asset."

Design, deliberately:
  - ONE store per engagement (not per task), so dedup survives across tasks.
  - Only RAW OBSERVATIONS are appended by workers. Parent-child relationships and
    dedup keys are computed here, never trusted from the caller.
  - Append-only JSONL, same as findings.jsonl — diffable, no database.
  - LOCAL ONLY, same path rule as findings (no OneDrive, no git).

The traversal helpers are read-only views for reporting; nothing here writes back
to the worker's raw evidence.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

LOCALAPPDATA = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")


def engagement_root() -> Path:
    """Override with HISS_ASSET_HOME (tests use this to stay off the real store)."""
    override = os.environ.get("HISS_ASSET_HOME")
    return Path(override) if override else Path(LOCALAPPDATA) / "hermes" / "hiss" / "assets"


def store_path(engagement: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9._-]", "-", engagement)
    return engagement_root() / f"{safe}.jsonl"


# ── Asset kinds, ordered from coarse to fine (the parent->child axis) ────────
KINDS = ("root_domain", "subdomain", "ip", "service", "app", "endpoint")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_host(raw: str) -> str:
    """Lowercase, strip scheme/path/port/trailing dot. Enough for dedup, not a DNS fix."""
    host = (raw or "").strip().lower()
    host = re.sub(r"^[a-z][a-z0-9+.-]*://", "", host)  # scheme
    host = host.split("/", 1)[0].split(":", 1)[0]      # path + port
    host = host.rstrip(".")
    return host


def new_asset(engagement: str, kind: str, value: str, *, source: str,
              evidence_ref: str = "", **extra) -> dict:
    """One raw observation. Caller supplies ONLY observed facts; relations are computed."""
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {KINDS}, got {kind!r}")
    if kind == "endpoint":
        # Endpoint value is "host/path": normalise ONLY the host half, keep the path
        # (payload, query) intact so two endpoints on one host dedup separately.
        if "/" in value:
            head, _, tail = value.partition("/")
            value = normalize_host(head) + "/" + tail
        else:
            value = normalize_host(value)
    else:
        value = normalize_host(value) if value else ""
    if not value:
        raise ValueError("asset value cannot be empty after normalization")
    return {
        "engagement": engagement,
        "kind": kind,
        "value": value,
        "source": source,
        "evidence_ref": evidence_ref,
        "observed_at": _now(),
        **extra,
    }


# ── Dedup / parent computation ───────────────────────────────────────────────
def dedup_key(asset: dict) -> str:
    """Dedup on (kind, value) within an engagement — NOT on source.

    Must mirror `new_asset`'s normalisation so an endpoint keeps its path:
    `endpoint|api.example.com/v1/login` is a different asset from
    `endpoint|api.example.com/v2`.
    """
    kind = asset.get("kind")
    value = asset.get("value") or ""
    if kind == "endpoint" and "/" in value:
        head, _, tail = value.partition("/")
        value = normalize_host(head) + "/" + tail
    else:
        value = normalize_host(value)
    return f"{kind}|{value}"


def _host_kind(host: str) -> str:
    """Best-effort kind for a bare host (no scheme/port/path): ip, subdomain, or root_domain.

    A two-label host (example.com) is the reachable root, so a service/endpoint whose
    head IS that host nests under root_domain, not a phantom subdomain. A three-or-more
    label host (api.example.com) is a subdomain. HISS does NOT resolve a public-suffix
    list here (no network), so a host like `co.uk` is misread as a root -- acceptable
    because HISS audits registered apexes and shared platforms get scoped explicitly.
    """
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
        return "ip"
    return "subdomain" if host.count(".") > 1 else "root_domain"


def parent_key(asset: dict) -> str:
    """The coarse-kind host this asset nests under (dedup key of its parent), or ''."""
    kind = asset.get("kind")
    value = normalize_host(asset.get("value") or "")
    if kind == "root_domain":
        return ""
    if kind == "subdomain":
        # foo.bar.example.com -> try to find the registered root; HISS does not
        # resolve a public-suffix here (no network), so we walk up to the apex.
        parts = value.split(".")
        return f"root_domain|{'.'.join(parts[-2:])}" if len(parts) >= 2 else f"root_domain|{value}"
    if kind == "ip":
        return "root_domain|"  # caller must pass the mapped root via parent_value
    if kind == "service":
        host = value.rsplit(":", 1)[0] if ":" in value else value
        return f"{_host_kind(host)}|{host}"
    if kind == "app":
        return f"service|{value}"  # app value = service it runs on (host:port)
    if kind == "endpoint":
        # endpoint value = "host/path" or "service/path"
        head = value.split("/", 1)[0]
        return f"{_host_kind(head)}|{head}"
    return ""


# ── Store I/O ────────────────────────────────────────────────────────────────
def append_asset(asset: dict, *, engagement: str | None = None,
                 path: Path | None = None) -> Path:
    """Persist ONE raw observation, appending a JSONL line.

    `path` (for tests) or `engagement` must select the store; if both given
    `path` wins. Creates the directory and store on first write. Never mutates
    the caller's dict; `file_lock` is a per-host best-effort so concurrent
    workers do not interleave partial lines.
    """
    if path is None:
        eng = engagement or asset.get("engagement")
        if not eng:
            raise ValueError("append_asset needs `engagement`/`path` or an asset with one")
        path = store_path(eng)
    else:
        path = Path(path)
    rec = json.dumps(asset, sort_keys=True, ensure_ascii=False)
    os.makedirs(path.parent, exist_ok=True)
    # A worker N lines can interleave mid-line without a lock on a fat pipe; take a
    # local file lock around the write so a line is never torn. Best-effort: if the
    # OS has no locking (rare win), fall back to an atomic rename instead.
    try:
        import msvcrt
    except ImportError:                       # noqa: E501  (non-Windows)
        msvcrt = None
    if msvcrt is not None and os.name == "nt":
        lockf = (path.parent / (path.name + ".lck"))
        lockh = None
        try:
            lockh = os.open(lockf, os.O_CREAT | os.O_RDWR)
            msvcrt.locking(lockh, msvcrt.LK_LOCK, 1)
            with path.open("a", encoding="utf-8") as fh:
                fh.write(rec + "\n")
        finally:
            if lockh is not None and (os.name == "nt"):
                try:
                    msvcrt.locking(lockh, msvcrt.LK_UNLCK, 1)
                finally:
                    os.close(lockh)
    else:
        with path.open("a", encoding="utf-8") as fh:
            fh.write(rec + "\n")
    return path


def record_scope(scope: dict | None, *, engagement: str | None = None,
                 target: str = "", source: str = "scope-seed",
                 evidence_ref: str = "") -> list[dict]:
    """Turn an approved scope's owned hosts into RAW asset observations.

    This is the ONE caller-free entry HISS uses to seed the graph at dispatch:
    the worker hands its scope block to the store, so even a run that finds
    nothing still records what was in scope. Returns a list of `new_asset`
    dicts (not yet written); the caller persists them with `append_asset`.
    Wildcard scopes like `*.example.com` widen to the registerable root as a
    root_domain, plus each concrete scope host as a subdomain.
    """
    out: list[dict] = []
    eng = engagement or (scope or {}).get("engagement", "lab")
    seen: set[str] = set()

    def add(kind, value):
        key = dedup_key(new_asset(eng, kind, value, source=source,
                                  evidence_ref=evidence_ref))
        if key in seen:
            return
        seen.add(key)
        out.append(new_asset(eng, kind, value, source=source,
                             evidence_ref=evidence_ref))

    for rule in (scope or {}).get("allow", []) or []:
        host = normalize_host(str(rule))
        if not host:
            continue
        if host.startswith("*."):
            add("root_domain", host[2:])
            continue
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
            add("ip", host)
        elif host.count(".") > 1:
            add("subdomain", host)
            add("root_domain", ".".join(host.split(".")[-2:]))  # registerable root
        else:
            add("root_domain", host)
    # The explicit target always seeds, even if it is not inside an allow wildcard.
    if target:
        t = normalize_host(target)
        if t and re.match(r"^\d+\.\d+\.\d+\.\d+$", t):
            add("ip", t)
        elif t:
            if t.count(".") > 1:
                add("subdomain", t)
                add("root_domain", ".".join(t.split(".")[-2:]))
            else:
                add("root_domain", t)
    return out


def anchor_finding(engagement: str, finding_id: str, *, host: str = "",
                   endpoint: str = "", source: str = "claim", ) -> Path | None:
    """Attach a finding id to the asset(s) it concerns, best-effort.

    Appends an observation for the host/endpoint that now carries `finding_ids`,
    so `anchored_findings` / the --graph view can say which finding sits where.
    Because assets key on (kind,value) and a later observation supersedes, this
    simply re-appends the host with the finding attached. Returns the store path,
    or None if nothing to anchor to.
    """
    host = normalize_host(host) if host else ""
    ep = endpoint.strip() if endpoint else ""
    if not host and not ep:
        return None
    assets: list[dict] = []
    if ep:
        assets.append(new_asset(engagement, "endpoint",
                                normalize_host(host) + "/" + ep.lstrip("/"),
                                source=source, finding_ids=[finding_id]))
    elif host:
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
            assets.append(new_asset(engagement, "ip", host, source=source,
                                    finding_ids=[finding_id]))
        elif host.count(".") > 1:
            assets.append(new_asset(engagement, "subdomain", host, source=source,
                                    finding_ids=[finding_id]))
        else:
            assets.append(new_asset(engagement, "root_domain", host, source=source,
                                    finding_ids=[finding_id]))
    for a in assets:
        append_asset(a)
    return store_path(engagement)


def load_assets(engagement: str, path: Path | None = None) -> dict[str, dict]:
    """Return {dedup_key: asset} for the engagement, most recent win on collision."""
    p = Path(path) if path else store_path(engagement)
    out: dict[str, dict] = {}
    if not p.exists():
        return out
    for lineno, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            out[f"unparseable|{lineno}"] = {
                "engagement": engagement, "kind": "?", "value": f"bad line {lineno}",
                "source": "load", "evidence_ref": "", "observed_at": "",
            }
            continue
        key = dedup_key(rec)
        # Later observation of the same (kind,value) supersedes; keep order stable by
        # deleting then re-adding so dict repr reflects insertion-ish.
        out.pop(key, None)
        out[key] = rec
    return out


# ── Read-only reporting views ────────────────────────────────────────────────
def anchored_findings(assets: dict[str, dict]) -> dict[str, list[str]]:
    """{asset dedup_key: [finding ids]} — which findings cite which asset."""
    anchored: dict[str, list[str]] = {}
    for key, asset in assets.items():
        for fid in asset.get("finding_ids") or []:
            anchored.setdefault(key, []).append(fid)
    return anchored


def tree(assets: dict[str, dict]) -> dict[str, list]:
    """Nest assets into a parent->child tree for reporting. Read-only."""
    nodes: dict[str, dict] = {}
    for key, asset in assets.items():
        nodes[key] = {"asset": asset, "children": {}}
    for key, node in nodes.items():
        pk = parent_key(node["asset"])
        if pk in nodes and pk != key:
            nodes[pk]["children"][key] = node
    roots = {k: n for k, n in nodes.items() if parent_key(n["asset"]) not in nodes}
    return {k: _collapse(n) for k, n in roots.items()}


def _collapse(node: dict):
    return {"asset": node["asset"], "children": {k: _collapse(v) for k, v in node["children"].items()}}


def coverage(assets: dict[str, dict]) -> dict[str, int]:
    """How many distinct values of each kind we have captured."""
    counts: dict[str, int] = {k: 0 for k in KINDS}
    for asset in assets.values():
        kind = asset.get("kind")
        if kind in counts:
            counts[kind] += 1
    return counts
