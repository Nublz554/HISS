#!/usr/bin/env python3
"""Capability gap analysis: what a target exposes, versus what the board can actually do.

    python capability_gap.py assess --service postgresql --version 16.3 --host acme.test --port 5432
    python capability_gap.py from-nmap scan.txt --host acme.test
    python capability_gap.py list

This is the SAFE half of the `--serpent_search` idea: the part that decides a tool is NEEDED.
It never fetches, installs, or wires anything. A gap is recorded, and acquiring a tool for it is
a separate step a human approves -- because a search result becoming executable code inside the
tool that commands live targets is a supply-chain hole, and the board's own doctrine is that
enforcement does not happen without a green light.

WHY THE MAPPING IS SPELLED OUT RATHER THAN INFERRED
---------------------------------------------------
The interesting answer is the honest one. "postgresql is open on 5432" does NOT mean the board
can do anything with it: sqlmap covers SQL *injection*, not "connect and query a database".
Conflating those would produce a tool report that looks reassuring and is wrong. So capabilities
are named precisely, and a capability with no declared tool is a gap even when a nearby-sounding
tool exists.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import findings_model as FM  # noqa: E402

AGENTS_DIR = Path(__file__).resolve().parent / "agents"

# service name (as nmap reports it) -> capability the board would need
SERVICE_CAPABILITY = {
    "http": "http", "https": "http", "http-alt": "http", "http-proxy": "http",
    "ssl/http": "http", "http-proxy": "http",
    "domain": "dns-enum", "dns": "dns-enum",
    "postgresql": "sql-client", "mysql": "sql-client", "ms-sql-s": "sql-client",
    "oracle": "sql-client", "mariadb": "sql-client",
    "ssh": "ssh-client",
    "microsoft-ds": "smb-client", "netbios-ssn": "smb-client", "smb": "smb-client",
    "ms-wbt-server": "rdp-client", "rdp": "rdp-client",
    "ldap": "ldap-client", "ldaps": "ldap-client",
    "snmp": "snmp-client",
    "redis": "redis-client",
    "mongodb": "mongo-client", "mongod": "mongo-client",
    "ftp": "ftp-client", "smtp": "smtp-client", "imap": "imap-client",
    "vnc": "vnc-client",
}

# capability -> which DECLARED tools genuinely cover it. An empty list is a real gap.
# Read the tool names from the agent configs at runtime (declared_tools) so this cannot drift
# from what the board actually advertises.
CAPABILITY_TOOLS = {
    "http":            ["curl", "nuclei", "nikto", "ffuf"],
    "dns-enum":        ["amass", "subfinder", "spiderfoot", "gau"],
    "service-detect":  ["nmap"],
    "web-fuzz":        ["ffuf"],
    "xss":             ["dalfox"],
    "sql-injection":   ["sqlmap"],
    "oob-callback":    ["interactsh", "interactsh-client"],
    "payload-delivery": ["custom_payloads"],
    "parse":           ["grep", "jq", "regex_extractor", "custom_parsers"],
    # Named deliberately as gaps: no declared tool does these, and a nearby tool does NOT count.
    "sql-client":      [],
    "ssh-client":      [],
    "smb-client":      [],
    "rdp-client":      [],
    "ldap-client":     [],
    "snmp-client":     [],
    "redis-client":    [],
    "mongo-client":    [],
    "ftp-client":      [],
    "imap-client":     [],
    "vnc-client":      [],
    "payload-gen":     [],   # msfvenom lives here; the narrowed MSF ask
    "exploit-framework": [],
}


def declared_tools() -> set:
    """Every tool name declared by any limb, read from the agent configs (one source)."""
    out = set()
    if not AGENTS_DIR.is_dir():
        return out
    for cfg_file in sorted(AGENTS_DIR.glob("*/config.json")):
        try:
            cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        out |= set((cfg.get("tools") or {}).keys())
    return out


def capability_for(service: str) -> str:
    return SERVICE_CAPABILITY.get(str(service or "").strip().lower(), "unknown")


def assess(services: list) -> list:
    """services: [{"service": "postgresql", "version": "16.3", "port": 5432, "host": "..."}]

    Returns one row per service: the capability it implies, the declared tools that cover it,
    and whether it is a gap. Never fetches anything.
    """
    declared = declared_tools()
    rows = []
    for s in services:
        svc = str(s.get("service") or "").strip().lower()
        cap = capability_for(svc)
        candidates = CAPABILITY_TOOLS.get(cap, [])
        covering = [t for t in candidates if t in declared]
        rows.append({
            "host": s.get("host", ""),
            "port": s.get("port"),
            "service": svc,
            "version": s.get("version", ""),
            "capability": cap,
            "covered_by": covering,
            "gap": not covering,
            "assessed_at": datetime.now(timezone.utc).isoformat(),
        })
    return rows


def gaps_path() -> Path:
    return FM.data_home() / "capability_gaps.jsonl"


def record(rows: list) -> int:
    """Merge the GAPS into the local store, keyed by (host, port, capability).

    Covered services are not recorded as gaps.

    Recording is the default now, so this has to be idempotent ON DISK. A plain append let the file
    grow without bound across repeated assessments -- observed live: two runs of the same scan wrote
    8 lines for 4 gaps. load_gaps() dedupes as well, but that is a safety net for the reader; the
    store itself should stay bounded. Latest assessment wins.
    """
    todo = [r for r in rows if r["gap"]]
    if not todo:
        return 0
    p = gaps_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    key = lambda r: (r.get("host", ""), r.get("port"), r.get("capability", ""))  # noqa: E731
    merged = {key(r): r for r in load_gaps()}
    merged.update({key(r): r for r in todo})
    tmp = p.with_suffix(".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        for r in sorted(merged.values(), key=lambda x: (x.get("host", ""), x.get("port") or 0)):
            f.write(json.dumps(r, sort_keys=True) + "\n")
    tmp.replace(p)
    return len(todo)


def load_gaps() -> list:
    """The gap store, deduped.

    Recording is now the DEFAULT (a local append with no network and no target contact), so the
    same nmap file can be assessed repeatedly. Without dedupe that would accumulate duplicates and
    the store would overstate what is missing -- the mirror image of the bug this store exists to
    avoid. Latest assessment wins per (host, port, capability).
    """
    p = gaps_path()
    if not p.exists():
        return []
    rows = [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]
    latest = {}
    for r in rows:
        latest[(r.get("host", ""), r.get("port"), r.get("capability", ""))] = r
    return sorted(latest.values(), key=lambda r: (r.get("host", ""), r.get("port") or 0))


def parse_nmap(text: str, host: str = "") -> list:
    """Parse `nmap -oN` normal output into service rows.

    Only OPEN ports, and only lines shaped `PORT/proto  state  service  version...`.
    """
    out = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 3 or "/" not in parts[0] or parts[1] != "open":
            continue
        port_s, _, proto = parts[0].partition("/")
        if not port_s.isdigit():
            continue
        out.append({
            "host": host,
            "port": int(port_s),
            "proto": proto,
            "service": parts[2],
            "version": " ".join(parts[3:]).strip(),
        })
    return out


def _print_rows(rows: list) -> None:
    if not rows:
        print("  (nothing assessed)")
        return
    for r in rows:
        mark = "GAP " if r["gap"] else "ok  "
        cover = ",".join(r["covered_by"]) or "NOTHING DECLARED"
        print(f"  {mark} {r['host']}:{r['port']} {r['service']} {r['version']:<22.22s} "
              f"needs={r['capability']:<18s} have={cover}")


def main(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    cmd, rest = argv[0], argv[1:]

    def flag(name, default=""):
        return rest[rest.index(name) + 1] if name in rest and rest.index(name) + 1 < len(rest) \
            else default

    if cmd == "assess":
        svc = flag("--service")
        if not svc:
            print("usage: python capability_gap.py assess --service <name> [--version V] "
                  "[--host H] [--port N] [--dry-run]")
            return 2
        rows = assess([{"service": svc, "version": flag("--version"),
                        "host": flag("--host"), "port": flag("--port") or None}])
        _print_rows(rows)
        if "--dry-run" not in rest:
            print(f"  recorded {record(rows)} gap(s)")
        return 0

    if cmd == "from-nmap":
        if not rest or rest[0].startswith("-"):
            print("usage: python capability_gap.py from-nmap <nmap-output-file> [--host H] [--dry-run]")
            return 2
        text = Path(rest[0]).read_text(encoding="utf-8", errors="ignore")
        rows = assess(parse_nmap(text, host=flag("--host")))
        print(f"  parsed {len(rows)} open service(s)")
        _print_rows(rows)
        if "--dry-run" not in rest:
            print(f"  recorded {record(rows)} gap(s)")
        return 0

    if cmd == "list":
        gaps = load_gaps()
        if not gaps:
            print("  no gaps recorded")
            return 0
        _print_rows(gaps)
        return 0

    print(f"unknown command {cmd!r}; try: assess | from-nmap | list")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
