#!/usr/bin/env python3
"""Gated per-call execution of the tools an agent declares.

tool_guard.ToolGuard gates a *target*. Nothing ever ran a declared command through
it: a worker was handed a toolset and left to choose its own commands, so the tool
layer existed in the config files and nowhere else. This is the enforcement point
B9 named as missing.

Every declared tool call passes, in this order:

    agent exists -> tool is declared -> tool is present on this host ->
    command renders (fails closed on a missing parameter) -> a target is named ->
    target is in scope (ToolGuard: audited, approval for destructive/external) ->
    no open escalation on it -> rate limit -> execute with a timeout.

Refusals come back as `{"ok": False, "blocked": True, ...}` rather than being
raised across the boundary, so a caller can report them instead of crashing.

What this does NOT do: isolate the network. A worker launched as a full agent can
still reach the network on its own; this gates the board's own tool calls. Real
egress isolation needs a container or per-process firewall rule and is tracked
separately. Do not read this module as covering that.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import time
from pathlib import Path
from typing import Any

import escalation
import rate_limiter
from tool_availability import resolve_tool
from tool_guard import ToolGuard

BASE_DIR = Path(__file__).resolve().parent
AGENTS_DIR = BASE_DIR / "agents"
DEFAULT_TIMEOUT = 120

#: `{name}` is a parameter. `%{http_code}` is curl's own format syntax, not a
#: parameter, so a placeholder preceded by '%' must be left alone.
_PLACEHOLDER = re.compile(r"(?<!%)\{([a-zA-Z_][a-zA-Z0-9_]*)\}")

#: All C0 control characters, newline and CR included: POSIX `sh` treats a
#: newline as a command separator and cmd.exe drops the rest of the line, and no
#: legitimate parameter value contains one.
_CONTROL_CHARS = re.compile(r"[\x00-\x1f]")

#: Only these are treated as legitimate uses of '%': percent-encoding (`%20`,
#: `%2F`). Everything else containing '%' is a cmd.exe variable-expansion form.
_PERCENT_ESCAPE = re.compile(r"%[0-9A-Fa-f]{2}")

#: Characters cmd.exe treats specially in an UNQUOTED argument. Caret-escaping
#: each of these was measured to deliver the LITERAL character to the receiving
#: program (`a^&b` -> `a&b`, `a^^b` -> `a^b`, `a^%b` -> `a%b`). `"` and space are
#: deliberately absent: `^` cannot escape them, so those still need quoting.
_WINDOWS_CARET_ESCAPABLE = "^&|<>()%!"
_WINDOWS_NEEDS_QUOTING = re.compile(r'[\s&|<>^()"!]')


class ToolCallRefused(Exception):
    def __init__(self, reason: str, **detail: Any):
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


def quote_param(value: Any) -> str:
    """Return one parameter value rendered so the shell sees a single inert argument.

    Without this a `--param` value reaches cmd.exe (this module runs with
    `shell=True`) verbatim, and a value containing `&` starts a SECOND command.

    Two mechanisms, chosen by what the value contains, both measured on cmd.exe:

    1. **Any `%` -> caret-escape and leave UNQUOTED.** Double quotes do NOT stop
       cmd's variable expansion, so quoting a `%` is useless. Caret does stop it
       (`a^%b` delivers a literal `a%b`), and because `^` is inert inside quotes
       the two mechanisms are mutually exclusive. A value that needs BOTH (a `%`
       plus whitespace or a `"`) cannot be represented safely and is refused.
       Refusing the `%NAME%` form alone is NOT enough -- cmd also expands
       `%NAME:~0,9%` and `%NAME:a=b%`, and those performed command execution in
       testing when the named variable held a payload.
    2. **Anything else special -> double-quote**, doubling any embedded `"`.
       Measured inert for `&`, `|`, `&&`, `^&`, `>` and an embedded quote.
       Ordinary values (hostname, URL, integer) are returned byte-identical, so
       no pre-existing template has to change.
    """
    text = str(value)
    if _CONTROL_CHARS.search(text):
        raise ToolCallRefused(
            "parameter contains control characters", value_repr=repr(text)[:120])
    if os.name == "nt":
        if "%" in text:
            # Only percent-ENCODING (`%20`, `%2F`) is a legitimate use of '%'.
            # Every other '%' is a variable-expansion form: `%NAME%`,
            # `%NAME:~0,9%`, `%NAME:old=new%`. Caret-escaping neutralises the
            # first two but NOT the `:old=new` substitution form (measured:
            # `%OS:Windows=INJ%` still expanded to `INJ_NT`), so expansion forms
            # are refused outright rather than escaped.
            residual = _PERCENT_ESCAPE.sub("", text)
            if "%" in residual:
                raise ToolCallRefused(
                    "parameter contains a '%' that is not percent-encoding; "
                    "cmd.exe variable expansion cannot be reliably neutralised "
                    "(the %NAME% and %NAME:old=new% forms both expand)",
                    value_repr=repr(text)[:120])
            if any(c.isspace() or c == '"' for c in text):
                raise ToolCallRefused(
                    "parameter combines '%' with whitespace or a quote; it cannot "
                    "be left unquoted for caret-escaping and quoting does not stop "
                    "cmd.exe expansion -- refusing",
                    value_repr=repr(text)[:120])
            return "".join(
                ("^" + c) if c in _WINDOWS_CARET_ESCAPABLE else c for c in text)
        if not _WINDOWS_NEEDS_QUOTING.search(text):
            return text
        return '"' + text.replace('"', '""') + '"'
    return shlex.quote(text)


def load_tool_config(agent: str, config_dir: Path | None = None) -> dict:
    cfg_file = (config_dir or AGENTS_DIR) / agent / "config.json"
    if not cfg_file.exists():
        raise ToolCallRefused(f"unknown agent {agent!r}", agent=agent)
    return json.loads(cfg_file.read_text(encoding="utf-8"))


def render_command(template: str, params: dict[str, Any]) -> str:
    """Substitute {placeholders}. Fails closed: an unfilled parameter is an error.

    A half-rendered command must never reach a shell -- `{target}` left literal
    would run against a path literally named `{target}`.

    Every substituted value is QUOTED (see `quote_param`). The template supplies
    the shell syntax; a value must never be able to add to it. Templates must
    therefore NOT wrap a placeholder in their own quotes.
    """
    missing: list[str] = []

    def sub(match: re.Match) -> str:
        name = match.group(1)
        if name not in params:
            missing.append(name)
            return match.group(0)
        return quote_param(params[name])

    rendered = _PLACEHOLDER.sub(sub, template)
    if missing:
        raise ToolCallRefused(
            f"missing parameters: {', '.join(sorted(set(missing)))}",
            missing=sorted(set(missing)),
        )
    return rendered


def _refuse(reason: str, agent: str, tool: str, **extra: Any) -> dict:
    return {"ok": False, "blocked": True, "error": reason, "agent": agent, "tool": tool, **extra}


def plan(
    agent: str,
    tool: str,
    params: dict[str, Any],
    *,
    config_dir: Path | None = None,
    guard: ToolGuard | None = None,
    core: dict | None = None,
) -> dict:
    """Run every gate and return the decision without starting a process."""
    raw_target = str(params.get("target") or "").strip()
    try:
        cfg = load_tool_config(agent, config_dir)
    except ToolCallRefused as exc:
        return _refuse(exc.reason, agent, tool, refused=True, target=raw_target)

    tools = cfg.get("tools", {}) or {}
    if tool not in tools:
        return _refuse(
            f"agent {agent} does not declare a tool named {tool!r}", agent, tool,
            target=raw_target,
        )

    spec = tools[tool] if isinstance(tools[tool], dict) else {}
    template = spec.get("command", "")

    # B21 -- never advertise or run a tool this host does not have.
    # `requires` is passed through so a wrapper tool is judged by the capability it
    # needs, not by the interpreter on its command line (see tool_availability).
    availability = resolve_tool(template, spec.get("requires"))
    if not availability.get("available"):
        return _refuse(
            f"tool {tool!r} is not available on this host: {availability.get('reason')}",
            agent, tool, unavailable=True, availability=availability, target=raw_target,
        )

    try:
        command = render_command(template, params)
    except ToolCallRefused as exc:
        return _refuse(exc.reason, agent, tool,
                       missing=exc.detail.get("missing"), target=raw_target)

    target = raw_target
    if not target:
        return _refuse("a target is required for every tool call", agent, tool, target="")

    guard = guard or ToolGuard()

    # Scope + audit + approval. ToolGuard records the attempt either way.
    try:
        guard.check(
            tool,
            {"command": command, "params": {k: v for k, v in params.items() if k != "approved"}},
            target=target,
            approved=bool(params.get("approved")),
        )
    except PermissionError as exc:
        return _refuse(
            f"scope/approval refusal: {exc}", agent, tool,
            target=target, command=command, verdict="denied",
        )

    blocked, why = escalation.is_blocked(target)
    if blocked:
        return _refuse(
            f"open escalation on {target}: {why}", agent, tool,
            target=target, command=command, verdict="escalation",
        )

    limits: dict = {}
    if core:
        limits = (rate_limiter.get_agent_rate_limits(core) or {}).get(agent) or {}
    max_rps = int(limits.get("max_rps") or 1)  # fail toward the tightest allowance
    max_per_minute = limits.get("max_per_minute")
    allowed, reason, wait = rate_limiter.check_rate_limit(agent, max_rps, max_per_minute)
    if not allowed:
        return _refuse(
            f"rate limited: {reason}", agent, tool,
            target=target, command=command, wait_seconds=wait, verdict="rate_limited",
        )

    timeout = spec.get("timeout") or DEFAULT_TIMEOUT
    return {
        "ok": True,
        "blocked": False,
        "agent": agent,
        "tool": tool,
        "target": target,
        "command": command,
        "timeout": timeout,
        "availability": availability,
    }


def _kill_tree(proc: subprocess.Popen) -> None:
    """Kill the process AND its children.

    With shell=True the direct child is cmd.exe / sh, so killing only it leaves the
    actual tool running and holding the pipes open -- which is why `subprocess.run(
    timeout=)` returns long after its deadline on Windows.
    """
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                       capture_output=True, text=True)
        return
    import signal
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except Exception:
        proc.kill()


def _execute(command: str, timeout: float) -> dict:
    """Run one command, enforcing the timeout against the whole tree."""
    started = time.monotonic()
    kwargs: dict[str, Any] = {}
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True

    proc = subprocess.Popen(
        command, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, **kwargs)

    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_tree(proc)
        try:
            out, err = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            out, err = "", ""
        return {
            "returncode": None,
            "stdout": (out or "")[:20000],
            "stderr": ((err or "") + "\nTIMEOUT").strip(),
            "timed_out": True,
            "succeeded": False,
            "error": f"tool exceeded its {timeout}s timeout and was killed",
            "duration_s": round(time.monotonic() - started, 2),
        }

    return {
        "returncode": proc.returncode,
        "stdout": (out or "")[:20000],
        "stderr": (err or "")[:4000],
        "timed_out": False,
        "succeeded": proc.returncode == 0,
        "duration_s": round(time.monotonic() - started, 2),
    }


def run(
    agent: str,
    tool: str,
    params: dict[str, Any],
    *,
    execute: bool = True,
    timeout: float | None = None,
    config_dir: Path | None = None,
    guard: ToolGuard | None = None,
    core: dict | None = None,
) -> dict:
    """Plan, then execute unless `execute=False` (dry run)."""
    decision = plan(agent, tool, params, config_dir=config_dir, guard=guard, core=core)
    if not decision["ok"]:
        return decision

    if not execute:
        decision["executed"] = False
        decision["dry_run"] = True
        return decision

    outcome = _execute(decision["command"], timeout or decision["timeout"])
    decision.update({"executed": True, **outcome})
    # `ok` means "every gate allowed the call and it ran". A tool that ran and exited
    # non-zero was still ALLOWED, and a timeout was not a refusal either -- conflating
    # them would hide which layer refused. Process outcome rides in `succeeded`.
    return decision


def _main(argv: list[str] | None = None) -> int:
    import argparse

    ap = argparse.ArgumentParser(
        prog="tool_runner.py",
        description="Run one declared tool through every gate (presence, scope, "
                    "escalation, rate limit) and optionally execute it.")
    ap.add_argument("--agent", required=True, help="agent name, e.g. NOSE")
    ap.add_argument("--tool", required=True,
                    help="a tool declared in that agent's config.json")
    ap.add_argument("--target", default="",
                    help="the scope subject; mandatory for every call")
    ap.add_argument("--param", action="append", default=[], metavar="K=V",
                    help="template parameter, repeatable (e.g. --param url=http://host)")
    ap.add_argument("--dry-run", action="store_true",
                    help="render and gate but do not execute")
    ap.add_argument("--timeout", type=float, default=None, help="seconds")
    ap.add_argument("--json", action="store_true", help="emit the raw decision as JSON")
    args = ap.parse_args(argv)

    params: dict[str, Any] = {"target": args.target}
    for item in args.param:
        if "=" not in item:
            ap.error(f"--param expects K=V, got {item!r}")
        key, value = item.split("=", 1)
        params[key] = value

    decision = run(args.agent, args.tool, params,
                   execute=not args.dry_run, timeout=args.timeout)

    if args.json:
        print(json.dumps(decision, indent=2, default=str))
    else:
        print(f"agent   : {decision.get('agent')}")
        print(f"tool    : {decision.get('tool')}")
        print(f"target  : {decision.get('target')}")
        print(f"decision: {'RUN' if decision.get('ok') else 'REFUSED'}")
        if decision.get("command"):
            print(f"command : {decision['command']}")
        if decision.get("error"):
            print(f"reason  : {decision['error']}")
        if decision.get("executed"):
            print(f"exit    : {decision.get('returncode')}  "
                  f"({decision.get('duration_s')}s)  "
                  f"succeeded={decision.get('succeeded')}")
            if decision.get("stdout"):
                print(f"stdout  : {decision['stdout'][:500]}")
            if decision.get("stderr"):
                print(f"stderr  : {decision['stderr'][:500]}")

    # exit 0 only when every gate allowed the call AND it produced a good result,
    # so a script gets one signal while the text above names the layer that refused.
    allowed = bool(decision.get("ok"))
    worked = allowed and (not decision.get("executed") or decision.get("succeeded"))
    return 0 if worked else 1


if __name__ == "__main__":
    raise SystemExit(_main())
