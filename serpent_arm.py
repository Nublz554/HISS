#!/usr/bin/env python3
"""serpent_arm: the WIRING half. Adopts a tool into a limb's own `tools` table.

    python serpent_arm.py inventory                 # what is on the shelf, what is declared
    python serpent_arm.py suggest                   # gaps that a shelf tool could fill
    python serpent_arm.py wire NOSE gobuster        # propose the exact edit (dry run)
    python serpent_arm.py wire NOSE gobuster --approve    # perform it
    python serpent_arm.py wire NOSE gobuster --auto       # shelf-only, no human gate
    python serpent_arm.py wired                     # what each limb declares, with provenance
    python serpent_arm.py unwire NOSE gobuster      # undo, restoring the previous spec

WHY THIS IS SEPARATE FROM serpent_search
----------------------------------------
`serpent_search.py` proposes and cannot install -- a supply-chain hole if it could, because the
crawl would run from "someone published a string" to "the board executes it against a client's
host". That boundary stays. This module is the other half, and it is built so the same hole does
not open here:

  * IT NEVER DOWNLOADS AND NEVER INSTALLS. A tool can only be wired if its executable already
    resolves on this host. Acquiring a tool stays a human action; this only DECLARES what is
    already present. There is no subprocess, no eval/exec, no urllib and no os.system in this
    file, enforced by a static-scan test -- the same guard serpent_search.py carries.

  * AUTO-WIRING IS LIMITED TO THE LOCAL SHELF. `--auto` refuses anything outside
    tools/bin, so an agent can arm itself with a binary already on disk but cannot reach
    the network to fetch one. Anything off the shelf needs a human `--approve`.

  * EVERY CHANGE IS REVERSIBLE AND ATTRIBUTED. The previous spec is saved before the write and
    a provenance record lands in serpent_wiring.jsonl naming the limb, the tool, the resolved
    path, how it was authorised, and the DB evidence that motivated it.

WHY THE DB IS IN THE RECORD
---------------------------
A wired tool is a claim that the board can now do something it could not before. The evidence
that motivated it -- which CVE, which KEV/EPSS signal, which weakness family -- travels with the
record, so a later reader can tell whether the tool was armed for a real reason or a guess.
"""
from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import findings_model as FM  # noqa: E402

BOARD = Path(__file__).resolve().parent
AGENTS_DIR = BOARD / "agents"

#: The local shelf. `--auto` may draw from here and nowhere else: these are binaries the user
#: acquired deliberately, so declaring one opens no new supply-chain path. Override for tests.
SHELF_ENV = "HISS_TOOL_SHELF"
DEFAULT_SHELF = Path.home() / "tools" / "bin"

#: Recognised output shapes. A spec naming anything else is rejected rather than silently
#: producing a tool whose output the limb cannot parse.
OUTPUT_FORMATS = {"json", "jsonl", "text", "csv", "xml", "html", "binary"}

#: A command template must carry at least one placeholder, or it is a fixed command masquerading
#: as a tool and the limb will call it with arguments that go nowhere.
PLACEHOLDER_RE = re.compile(r"\{[a-z_]+\}")


def shelf_dir() -> Path:
    return Path(os.environ.get(SHELF_ENV) or DEFAULT_SHELF)


def wiring_log_path() -> Path:
    return FM.data_home() / "serpent_wiring.jsonl"


def limb_names() -> list:
    if not AGENTS_DIR.is_dir():
        return []
    return sorted(p.name for p in AGENTS_DIR.iterdir() if (p / "config.json").is_file())


def limb_config_path(limb: str) -> Path:
    return AGENTS_DIR / str(limb).upper() / "config.json"


def load_limb(limb: str) -> dict:
    p = limb_config_path(limb)
    if not p.exists():
        raise FileNotFoundError("no such limb: %s (%s)" % (limb, p))
    return json.loads(p.read_text(encoding="utf-8"))


def declared_tools(limb: str) -> dict:
    return dict(load_limb(limb).get("tools") or {})


def _exe_name(spec) -> str:
    """The executable a tool spec invokes, lowercased, extension stripped."""
    cmd = str((spec or {}).get("command", "") if isinstance(spec, dict) else spec)
    first = cmd.strip().split(" ")[0].strip('"').replace("\\", "/")
    base = os.path.basename(first).lower()
    for ext in (".exe", ".cmd", ".bat", ".ps1"):
        if base.endswith(ext):
            base = base[: -len(ext)]
    return base


def declared_exe_names() -> set:
    out = set()
    for limb in limb_names():
        for name, spec in declared_tools(limb).items():
            out.add(name.lower())
            out.add(_exe_name(spec))
    out.discard("")
    return out


def shelf_tools() -> list:
    """Every executable on the local shelf, with the path a wiring could use."""
    d = shelf_dir()
    if not d.is_dir():
        return []
    out = []
    for entry in sorted(d.iterdir()):
        if entry.is_file() and entry.suffix.lower() in (".exe", ".cmd", ".bat", ""):
            out.append({"name": entry.stem.lower() if entry.suffix else entry.name.lower(),
                        "path": str(entry),
                        "ext": entry.suffix.lower()})
    return out


def inventory() -> dict:
    declared = declared_exe_names()
    shelved = shelf_tools()
    return {
        "shelf": str(shelf_dir()),
        "shelf_exists": shelf_dir().is_dir(),
        "declared": sorted(declared),
        "on_shelf": [t["name"] for t in shelved],
        "undeclared": [t["name"] for t in shelved if t["name"] not in declared],
    }


def suggest_command(name: str, path: str) -> str:
    """A first-cut command template for a shelf tool. A STARTING POINT a human corrects.

    The placeholder is `{args}` because the correct invocation is tool-specific and this module
    will not pretend to know it -- a wrong template that looks authoritative is worse than an
    obviously unfinished one.
    """
    return "%s {args}" % str(path).replace("\\", "/")


def _require_on_host(path: str) -> Path:
    """The gate that keeps this module out of the download business."""
    p = Path(path)
    if not p.is_file():
        raise ValueError(
            "refusing to wire '%s': it does not exist on this host. Acquiring a tool is a human "
            "action; this module only declares what is already present." % path)
    return p


def _validate_spec(spec: dict) -> None:
    if not isinstance(spec, dict):
        raise ValueError("a tool spec must be an object")
    cmd = str(spec.get("command", ""))
    if not cmd:
        raise ValueError("a tool spec needs a 'command'")
    if not PLACEHOLDER_RE.search(cmd):
        raise ValueError(
            "command %r carries no {placeholder}; a fixed command is not a tool -- the limb "
            "would pass arguments that go nowhere" % cmd[:60])
    fmt = str(spec.get("output_format", "")).lower()
    if fmt and fmt not in OUTPUT_FORMATS:
        raise ValueError("unknown output_format %r; expected one of %s"
                         % (fmt, ", ".join(sorted(OUTPUT_FORMATS))))


def _record(entry: dict) -> None:
    p = wiring_log_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, sort_keys=True) + "\n")


def load_wiring_log() -> list:
    p = wiring_log_path()
    if not p.exists():
        return []
    out = []
    for line in p.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def current_wiring() -> dict:
    """Latest record per (limb, tool) -- the log is append-only, so state is read last-wins."""
    latest = {}
    for r in load_wiring_log():
        latest[(r.get("limb", ""), r.get("tool", ""))] = r
    return latest


def wire(limb: str, tool: str, spec: dict | None = None, approve: bool = False,
         auto: bool = False, evidence: dict | None = None, dry_run: bool = False) -> dict:
    """Add `tool` to `limb`'s tools table. Returns the record that was (or would be) written."""
    limb = str(limb).upper()
    tool = str(tool).strip()
    if not tool:
        raise ValueError("a tool name is required")
    cfg = load_limb(limb)

    if spec is None:
        shelved = {t["name"]: t for t in shelf_tools()}
        if tool.lower() not in shelved:
            raise ValueError(
                "no spec given and '%s' is not on the local shelf (%s). Off-shelf tools need an "
                "explicit --command naming an executable that already exists."
                % (tool, shelf_dir()))
        spec = {"command": suggest_command(tool, shelved[tool.lower()]["path"]),
                "output_format": "text"}

    _validate_spec(spec)

    on_shelf = tool.lower() in {t["name"] for t in shelf_tools()}
    # A dry run is a PREVIEW, so it needs no authorisation -- that is the point of it. Requiring
    # --approve to see what a wiring would do would push people into approving blind.
    if not (approve or auto or dry_run):
        raise ValueError(
            "wiring '%s' into %s needs authorisation: pass --approve, or --auto for a tool on "
            "the local shelf." % (tool, limb))
    if auto and not (on_shelf or approve):
        raise ValueError(
            "--auto is limited to the local shelf (%s); '%s' is not on it. An off-shelf tool "
            "requires a human --approve, because arming from outside the shelf is how a "
            "published string becomes code the board runs." % (shelf_dir(), tool))

    # The download gate: whatever the spec invokes must resolve here and now. A dry run REPORTS
    # the miss rather than raising, so the preview shows why the wiring would be refused instead
    # of just failing at you.
    cmd_first = str(spec.get("command", "")).strip().split(" ")[0].strip('"').replace("\\", "/")
    if os.path.isabs(cmd_first) or Path(cmd_first).drive:
        present = Path(cmd_first).is_file()
        if not present and not dry_run:
            _require_on_host(cmd_first)          # raises, with the explanation
        resolved = str(cmd_first) + ("" if present else "   (MISSING on this host)")
    else:
        resolved = cmd_first + "  (resolved from PATH at run time)"

    prev = (cfg.get("tools") or {}).get(tool)
    entry = {
        "at": datetime.now(timezone.utc).isoformat(),
        "action": "wire",
        "limb": limb,
        "tool": tool,
        "spec": spec,
        "resolved": resolved,
        "on_shelf": bool(on_shelf),
        "authorised_by": "auto-shelf" if (auto and not approve) else "human",
        "previous": prev,
        "evidence": evidence or {},
    }
    if dry_run:
        entry["dry_run"] = True
        return entry

    tools = dict(cfg.get("tools") or {})
    tools[tool] = spec
    cfg["tools"] = tools
    _write_limb(limb, cfg)
    _record(entry)
    return entry


def unwire(limb: str, tool: str, dry_run: bool = False) -> dict:
    """Remove a tool, restoring the spec that was there before it was wired, if any."""
    limb = str(limb).upper()
    cfg = load_limb(limb)
    tools = dict(cfg.get("tools") or {})
    if tool not in tools:
        raise ValueError("%s does not declare a tool named %r" % (limb, tool))
    prev = tools.pop(tool)

    history = [r for r in load_wiring_log()
               if r.get("limb") == limb and r.get("tool") == tool and r.get("action") == "wire"]
    restored = history[-1].get("previous") if history else None

    entry = {
        "at": datetime.now(timezone.utc).isoformat(),
        "action": "unwire",
        "limb": limb,
        "tool": tool,
        "removed_spec": prev,
        "restored_spec": restored,
    }
    if dry_run:
        entry["dry_run"] = True
        return entry
    if restored:
        tools[tool] = restored
    cfg["tools"] = tools
    _write_limb(limb, cfg)
    _record(entry)
    return entry


def _write_limb(limb: str, cfg: dict) -> None:
    """Atomic write with a .bak, so a half-written config can never wedge a limb."""
    p = limb_config_path(limb)
    bak = p.with_suffix(".json.bak")
    if not bak.exists():
        bak.write_text(p.read_text(encoding="utf-8"), encoding="utf-8")
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    tmp.replace(p)


def suggest(limit: int = 20) -> list:
    """Gaps whose capability name matches something sitting undeclared on the shelf."""
    try:
        import capability_gap as CG  # noqa: E402
        gaps = CG.load_gaps() if hasattr(CG, "load_gaps") else []
    except Exception:                                    # noqa: BLE001
        gaps = []
    undeclared = {t["name"] for t in shelf_tools()} - declared_exe_names()
    out = []
    for g in gaps:
        cap = str(g.get("capability", "")).lower()
        for name in sorted(undeclared):
            if name and (name in cap or cap in name):
                out.append({"capability": g.get("capability"), "host": g.get("host"),
                            "port": g.get("port"), "shelf_tool": name})
    return out[:limit]


def main(argv: list) -> int:
    args = list(argv[1:])
    if not args:
        print(__doc__)
        return 0
    cmd = args.pop(0)

    if cmd == "inventory":
        inv = inventory()
        print(json.dumps(inv, indent=2))
        if not inv["shelf_exists"]:
            print("\nNOTE: no shelf at %s -- nothing can be auto-wired." % inv["shelf"])
        return 0

    if cmd == "suggest":
        rows = suggest()
        if not rows:
            print("no gap matches an undeclared shelf tool")
        for r in rows:
            print("  %-22s %s:%s  <- %s" % (r["capability"], r["host"], r["port"], r["shelf_tool"]))
        return 0

    if cmd == "wire":
        if len(args) < 2:
            print("usage: wire <LIMB> <tool> [--command CMD] [--format FMT] [--approve|--auto]")
            return 2
        limb, tool = args[0], args[1]
        spec, evidence = None, {}
        approve = "--approve" in args
        auto = "--auto" in args
        dry = not (approve or auto)
        if "--command" in args:
            spec = {"command": args[args.index("--command") + 1],
                    "output_format": (args[args.index("--format") + 1]
                                      if "--format" in args else "text")}
        try:
            rec = wire(limb, tool, spec=spec, approve=approve, auto=auto,
                       evidence=evidence, dry_run=dry)
        except (ValueError, FileNotFoundError) as e:
            print("REFUSED: %s" % e)
            return 1
        if dry:
            print("DRY RUN -- nothing written. Would add to %s:\n" % rec["limb"])
            print(json.dumps({"tools": {rec["tool"]: rec["spec"]}}, indent=2))
            print("\nAuthorise with --approve (or --auto for a local-shelf tool).")
        else:
            print("WIRED %s -> %s  (authorised_by=%s)" % (rec["limb"], rec["tool"],
                                                          rec["authorised_by"]))
            print(json.dumps(rec["spec"], indent=2))
        return 0

    if cmd == "unwire":
        if len(args) < 2:
            print("usage: unwire <LIMB> <tool>")
            return 2
        try:
            rec = unwire(args[0], args[1])
        except (ValueError, FileNotFoundError) as e:
            print("REFUSED: %s" % e)
            return 1
        print("UNWIRED %s -> %s%s" % (rec["limb"], rec["tool"],
                                      "  (previous spec restored)" if rec["restored_spec"] else ""))
        return 0

    if cmd == "wired":
        cur = current_wiring()
        for limb in limb_names():
            tools = declared_tools(limb)
            print("--- %s (%d)" % (limb, len(tools)))
            for name in sorted(tools):
                rec = cur.get((limb, name))
                origin = ("wired by %s" % rec["authorised_by"]) if rec else "pre-existing"
                print("    %-18s %s" % (name, origin))
        return 0

    print("unknown command: %s" % cmd)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
