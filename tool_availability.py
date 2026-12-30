#!/usr/bin/env python3
"""Does the toolchain each agent declares actually exist on THIS host?

The agent configs describe an intended toolchain written for a Linux range:
spiderfoot at /opt/spiderfoot/sf.py, burp at /opt/burpsuite/, custom payloads
under /opt/payloads/. Nothing checked whether any of it resolves here, so a worker
was told "Your tools: spiderfoot, amass, subfinder, gau" and then failed at runtime
in a way that read like a tool fault rather than a configuration one -- the board's
stated capability silently exceeded its actual capability.

This module resolves every declared command against the host. agent_runner
advertises only what resolves and surfaces the rest, so what the board claims it
can do matches what it can do. Resolution says nothing about *authorization* --
that stays with scope.py.
"""
from __future__ import annotations

import shlex
import shutil
from pathlib import Path
from typing import Any

#: A declared command is often an interpreter plus a script path. On Windows the
#: interpreter is normally `python`, not `python3`, so accept the aliases rather
#: than reporting every python-declared tool as missing.
_INTERPRETER_ALIASES: dict[str, tuple[str, ...]] = {
    "python3": ("python3", "python", "py"),
    "python": ("python", "py"),
    "py": ("py", "python"),
}

_SCRIPT_SUFFIXES = (".py", ".sh", ".ps1", ".bat", ".cmd")


def _resolve_program(token: str) -> tuple[str | None, str | None]:
    for candidate in _INTERPRETER_ALIASES.get(token.lower(), (token,)):
        found = shutil.which(candidate)
        if found:
            return candidate, found
    return None, None


def resolve_tool(command: str, requires: list[str] | None = None) -> dict[str, Any]:
    """Resolve one declared command template against this host.

    Returns a dict with `available`, `reason`, and the resolved program/script.
    Never raises: an unparseable command is reported, not thrown.

    `requires` names binaries the command TRULY needs, which the template's first
    token cannot express when the tool is a wrapper.

    Without it, a wrapper declaration reports itself available because its
    interpreter (`python`) is on PATH, while the thing the wrapper exists to run is
    not installed -- and the limb is then advertised a capability it does not have.
    That is the same defect this module was written to fix ("the board silently
    claimed capabilities it did not have"), recurring one indirection deeper: the
    check was satisfied by the wrapper's interpreter rather than by the capability.
    So a wrapper declares what it needs, and this refuses on its behalf.
    """
    for needed in (requires or []):
        if shutil.which(needed) is None:
            return {
                "available": False,
                "requires": list(requires or []),
                "reason": f"'{needed}' is not on PATH on this host",
            }

    try:
        tokens = shlex.split(command)
    except ValueError as exc:
        return {"available": False, "reason": f"command is not parseable: {exc}"}
    if not tokens:
        return {"available": False, "reason": "command is empty"}

    declared = tokens[0]
    program, program_path = _resolve_program(declared)
    if not program:
        return {
            "available": False,
            "declared_program": declared,
            "reason": f"'{declared}' is not on PATH on this host",
        }

    detail: dict[str, Any] = {
        "declared_program": declared,
        "program": program,
        "program_path": program_path,
    }

    # Interpreter + script: the script has to exist too, or the command fails at
    # runtime with a traceback that looks like a tool error.
    if len(tokens) > 1:
        script = tokens[1]
        if not script.startswith("-") and (
            script.startswith("/") or script.endswith(_SCRIPT_SUFFIXES)
        ):
            detail["script"] = script
            if not Path(script).exists():
                detail["available"] = False
                detail["reason"] = f"script {script} does not exist on this host"
                return detail

    detail["available"] = True
    detail["reason"] = "" if program == declared else f"resolved via '{program}'"
    return detail


def audit_agent_tools(config: dict) -> dict[str, dict]:
    """Per-tool resolution for one agent config."""
    tools = config.get("tools", {}) or {}
    out: dict[str, dict] = {}
    for name, spec in tools.items():
        command = spec.get("command", "") if isinstance(spec, dict) else str(spec)
        requires = spec.get("requires") if isinstance(spec, dict) else None
        out[name] = {"command": command, **resolve_tool(command, requires)}
    return out


def split_tools(config: dict) -> tuple[list[str], list[str]]:
    """(available, unavailable) tool names for one agent config."""
    audit = audit_agent_tools(config)
    available = sorted(n for n, r in audit.items() if r["available"])
    unavailable = sorted(n for n, r in audit.items() if not r["available"])
    return available, unavailable


def tool_line(config: dict) -> tuple[str, str]:
    """(advertised line, note about declared-but-absent tools) for a prompt."""
    available, unavailable = split_tools(config)
    advertised = ", ".join(available) if available else "none present on this host"
    note = ""
    if unavailable:
        audit = audit_agent_tools(config)
        bits = ", ".join(f"{n} ({audit[n]['reason']})" for n in unavailable)
        note = f"declared but NOT present on this host -- do not attempt: {bits}"
    return advertised, note
