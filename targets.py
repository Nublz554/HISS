#!/usr/bin/env python3
"""Named targets for the board. Declare a host once; refer to it as @name afterwards.

    python targets.py add aiven-ctf falcon-...e.aivencloud.com --mode program --note "P1 $25k CTF"
    python targets.py list
    python targets.py remove aiven-ctf

    python logic_main.py dispatch NOSE "fetch the root status" --target @aiven-ctf --mode program

WHAT THIS IS NOT
----------------
It is NOT a way to skip the scope check. Resolution happens in logic_main BEFORE the payload is
built, the alias is replaced by the real host, and the orchestrator then runs its normal
`is_target_allowed` check on that host exactly as if you had typed it. If the alias resolved to
something outside the approved artifact, dispatch still refuses. The alias is a spelling aid, not
an authorisation.

The reason it exists is the opposite of bypass: DECLARATION VALIDATES. A host that is not in the
approved artifact cannot be registered at all, so the mistake surfaces the moment you name the
target instead of poisoning a dispatch later. (Observed 2026-10-10: a long hostname retyped with
one omission produced a refusal that wedged the target behind a sticky escalation.)

WHERE IT LIVES
--------------
The store is <data home>/targets.json -- target hostnames are engagement material, so the data
home is deliberately outside both the repository and any cloud sync root: a hostname list in git
history is a permanent record of who was targeted. Code lives in the repo; engagement data does
not.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import findings_model as FM  # noqa: E402  (for data_home, the one definition of "local")
import scope as S  # noqa: E402

ALIAS_PREFIX = "@"


def registry_path() -> Path:
    return FM.data_home() / "targets.json"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load() -> dict:
    p = registry_path()
    if not p.exists():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


def _save(data: dict) -> None:
    p = registry_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _authorise(host: str, mode: str) -> tuple[bool, str, str]:
    """Is `host` authorised under `mode` right now? Returns (ok, reason, artifact_hash)."""
    if mode not in S.VALID_MODES:
        return False, f"mode must be one of {S.VALID_MODES}, got {mode!r}", ""
    artifact = None
    if mode == "program":
        artifact, err = S.load_scope(S.ARTIFACT_PATH)
        if artifact is None:
            return False, f"program mode needs a valid approved artifact: {err}", ""
        ok, why = S.approval_is_valid(artifact)
        if not ok:
            return False, f"the artifact on disk is not validly approved ({why})", ""
    decision = S.is_target_allowed(host, mode=mode, scope=artifact)
    if not decision.allowed:
        return False, str(decision), ""
    return True, "", (artifact or {}).get("approved_hash") or ""


def declare(name: str, host: str, mode: str = "program", note: str = "") -> tuple[bool, str]:
    """Register `name` -> `host`, but only if the host is authorised right now."""
    name = str(name or "").strip().lstrip(ALIAS_PREFIX)
    host = S.normalize_host(host) or str(host or "").strip().lower()
    mode = str(mode or "program").strip().lower()
    if not name:
        return False, "a name is required"
    if not host:
        return False, "a host is required"
    if " " in name or "/" in name:
        return False, "a name may not contain spaces or slashes"

    ok, why, artifact_hash = _authorise(host, mode)
    if not ok:
        return False, (f"refusing to register {name!r}: {host} is not authorised under "
                       f"{mode} mode right now -> {why}")

    data = load()
    existing = data.get(name)
    if existing and existing.get("host") != host:
        return False, (f"{name!r} is already registered to {existing.get('host')!r}; "
                       f"remove it first if you really mean to repoint it")

    data[name] = {
        "host": host,
        "mode": mode,
        "note": note,
        # The hash in force at declaration time. Dispatch re-checks against whatever is in force
        # THEN, so a stale hash here is informational, never an authorisation.
        "scope_hash_at_declaration": artifact_hash,
        "declared_at": _now(),
    }
    _save(data)
    return True, f"registered {name!r} -> {host} ({mode})"


def resolve(value: str) -> tuple[str | None, str]:
    """`@name` -> (host, ""). Anything else -> (value, ""). Unknown alias -> (None, reason).

    A value that does not start with '@' is returned unchanged, so this is safe to call on every
    dispatch: literal hostnames pass straight through.
    """
    text = str(value or "").strip()
    if not text.startswith(ALIAS_PREFIX):
        return text, ""
    name = text[len(ALIAS_PREFIX):].strip()
    if not name:
        return None, "empty target alias"
    entry = load().get(name)
    if not entry:
        known = ", ".join(sorted(load())) or "(none registered)"
        return None, (f"unknown target alias {text!r}. Registered: {known}. "
                      f"Declare one with: python targets.py add {name} <host> --mode program")
    return entry["host"], ""


def remove(name: str) -> tuple[bool, str]:
    name = str(name or "").strip().lstrip(ALIAS_PREFIX)
    data = load()
    if name not in data:
        return False, f"{name!r} is not registered"
    host = data.pop(name)["host"]
    _save(data)
    return True, f"removed {name!r} (was {host})"


def main(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    cmd, rest = argv[0], argv[1:]
    if cmd == "list":
        data = load()
        if not data:
            print("no targets registered")
            return 0
        for name in sorted(data):
            e = data[name]
            print(f"  @{name:20s} {e['host']:58s} {e['mode']:8s} {e.get('note','')}")
        return 0
    if cmd in ("add", "declare"):
        if len(rest) < 2:
            print("usage: python targets.py add <name> <host> [--mode program|lab] [--note ...]")
            return 2
        mode, note = "program", ""
        if "--mode" in rest:
            i = rest.index("--mode")
            mode = rest[i + 1] if i + 1 < len(rest) else "program"
            del rest[i:i + 2]
        if "--note" in rest:
            i = rest.index("--note")
            note = rest[i + 1] if i + 1 < len(rest) else ""
            del rest[i:i + 2]
        ok, msg = declare(rest[0], rest[1], mode=mode, note=note)
        print(("OK: " if ok else "REFUSED: ") + msg)
        return 0 if ok else 1
    if cmd in ("remove", "rm"):
        if not rest:
            print("usage: python targets.py remove <name>")
            return 2
        ok, msg = remove(rest[0])
        print(("OK: " if ok else "REFUSED: ") + msg)
        return 0 if ok else 1
    print(f"unknown command {cmd!r}; try: add | list | remove")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
