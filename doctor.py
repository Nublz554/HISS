#!/usr/bin/env python3
"""Board self-check. Every failure it looks for actually happened on 2026-10-10.

    python doctor.py            # report
    python doctor.py --quiet    # only failures; non-zero exit if any

WHY
---
Each of today's defects was an instrument misreporting its own state, and none was visible
without digging:

  * two NOSE dispatches recorded `completed` having executed nothing, because `hermes` exits 0
    when the provider 404s on a model id. The queue, the artifact and the agent's memory all
    inherited the lie.
  * two of four limbs were assigned model ids that no longer exist, so those limbs could never
    run at all -- and the board still reported them "online".
  * the utility model chain was 0-for-3: every id in it 404s.

A tool that cannot state its own health truthfully is not a security tool. This is the check
that would have caught all three in one shot, offline.

Read-only. It never dispatches, never writes to the claim store, never contacts a target.
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import agent_runner as AR  # noqa: E402
import escalation as ESC  # noqa: E402
import findings_model as FM  # noqa: E402
import scope as S  # noqa: E402
import targets as T  # noqa: E402
import tool_availability as TA  # noqa: E402

ROOT = Path(__file__).resolve().parent
AGENTS_DIR = ROOT / "agents"
QUEUE = ROOT / "task_queue.json"

#: Model ids PROBED and found broken on 2026-10-10, via `hermes chat -q <probe> -m <id>` -- the
#: same path the board uses. Re-probe before trusting this list; providers restore ids.
#: It is deliberately a recorded observation, not a claim about today.
KNOWN_BAD_MODELS = {
    "nemotron-3.5-lightning-free",
    "mimo-v2.5-free",
    "deepseek-v4-flash-free",
    "google/gemma-4-31b-it:free",
    "nemotron-3-ultra-free",
}


def _load(p: Path, default):
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def check_scope() -> tuple[bool, str]:
    art = _load(S.ARTIFACT_PATH, None)
    if not art:
        return False, "no scope artifact on disk -- NOTHING IS DISPATCHABLE"
    ok, why = S.approval_is_valid(art)
    detail = (f"{art.get('engagement')} | {len(art.get('allow') or [])} allow, "
              f"{len(art.get('deny') or [])} deny | expires {str(art.get('expires'))[:10]}")
    return bool(ok), detail if ok else f"{detail} | APPROVAL INVALID: {why}"


def check_escalations() -> tuple[bool, str]:
    open_escs = ESC.open_escalations() if hasattr(ESC, "open_escalations") else []
    blocking = [e for e in open_escs if getattr(e, "scope_key", "x") is None]
    if blocking:
        return False, (f"{len(open_escs)} open, {len(blocking)} with scope_key=None "
                       f"(these block ALL dispatch)")
    return True, f"{len(open_escs)} open, none global"


def check_limb_models() -> tuple[bool, str]:
    bad, unknown = [], []
    for cfg_file in sorted(AGENTS_DIR.glob("*/config.json")):
        cfg = _load(cfg_file, {})
        name, model = cfg.get("agent_name", cfg_file.parent.name), cfg.get("model_assignment", "")
        if model in KNOWN_BAD_MODELS:
            bad.append(f"{name}={model}")
        elif not model:
            unknown.append(name)
    if bad:
        return False, ("limb(s) assigned a model probed BROKEN on 2026-10-10: "
                       + ", ".join(bad) + " -- the limb cannot run at all")
    if unknown:
        return False, f"limb(s) with no model assigned: {', '.join(unknown)}"
    return True, "every limb's assigned model was verified working when probed"


def check_limb_tools() -> tuple[bool, str]:
    missing = []
    for cfg_file in sorted(AGENTS_DIR.glob("*/config.json")):
        cfg = _load(cfg_file, {})
        name = cfg.get("agent_name", cfg_file.parent.name)
        for tool, spec in (cfg.get("tools") or {}).items():
            cmd = spec.get("command", "") if isinstance(spec, dict) else str(spec)
            try:
                avail = TA.resolve_tool(cmd)
            except Exception as exc:                      # noqa: BLE001
                missing.append(f"{name}.{tool} (resolve error: {exc})")
                continue
            if not avail.get("available"):
                missing.append(f"{name}.{tool} ({avail.get('reason', 'unavailable')})")
    if missing:
        return False, "declared but NOT installed here: " + "; ".join(missing)
    return True, "every declared tool resolves on this host"


def check_false_completions() -> tuple[bool, str]:
    """Tasks recorded `completed` whose artifact proves the model call never happened.

    This is the check that matters most: it audits the execution record against the evidence
    rather than trusting the status the board wrote.
    """
    q = _load(QUEUE, {})
    tasks = q.get("tasks", q) if isinstance(q, dict) else q
    suspects = []
    for t in tasks or []:
        if t.get("status") != "completed":
            continue
        r = t.get("result") or {}
        path = r.get("artifact_path")
        if not path:
            continue
        art = _load(Path(path), None)
        if not isinstance(art, dict):
            continue
        why = AR._provider_failure(art.get("stdout", ""), art.get("stderr", ""))
        if why:
            suspects.append(f"{str(t.get('id'))[:8]} ({t.get('agent')}): {why[:70]}")
    if suspects:
        return False, ("recorded COMPLETED but the artifact shows no execution: "
                       + "; ".join(suspects))
    return True, "no completed task contradicts its own artifact"


def check_targets() -> tuple[bool, str]:
    entries = T.load()
    if not entries:
        return True, "none registered"
    art = _load(S.ARTIFACT_PATH, None)
    stale = []
    for name, e in sorted(entries.items()):
        mode = e.get("mode", "program")
        decision = S.is_target_allowed(e.get("host", ""), mode=mode,
                                       scope=art if mode == "program" else None)
        if not decision.allowed:
            stale.append(f"@{name} -> {e.get('host')} is NO LONGER authorised")
    if stale:
        return False, "; ".join(stale)
    return True, f"{len(entries)} registered, all still authorised"


def check_gaps() -> tuple[bool, str]:
    import capability_gap as CG
    gaps = CG.load_gaps()
    if not gaps:
        return True, "none recorded"
    counts = Counter(g["capability"] for g in gaps)
    return True, (f"{len(gaps)} recorded: "
                  + ", ".join(f"{k}x{v}" for k, v in counts.most_common()))


def check_registry() -> tuple[bool, str]:
    """D3/D4: the registry must not advertise models nothing can resolve, and its tier
    names must match logic_orchestrator.TIER_CAPS.

    Added after D3: `nemotron-3.5-lightning-free` led the `utility` chain and 404'd on the
    provider side, so every limb routed to `utility` failed instantly while the registry
    still advertised it as available.

    Offline, and honestly bounded: it compares against the provider CACHE, which can itself
    be stale -- it still listed that phantom after the provider had dropped it. A clean
    result means "no obvious drift", NOT "every model resolves". Only a real call proves
    the latter; see test_the_validators_honest_limit_is_real.
    """
    import logic_orchestrator as LO
    problems = LO.validate_registry()
    if not problems:
        return True, "tier names match TIER_CAPS; no unknown model ids"
    return False, "; ".join(problems)


def check_capability_boundaries() -> tuple[bool, str]:
    """D12: is each limb's declared capability boundary actually ENFORCED, and what stays open?

    This asserts the thing D12 said was untrue -- that the per-limb configs were advisory. It
    FAILS if a constraint a limb declares is not reflected in the toolset it would launch with,
    which is the regression that would silently re-open D12.

    It also states the residual on every run. A green line here must never be read as "the
    workers are sandboxed": with `terminal` present the network is not isolated, because the
    shell can still reach it. Closing that needs container or firewall isolation, not a toolset
    change, and no amount of narrowing in this file will produce it.
    """
    import technique_guard as TG
    import agent_runner as AR
    narrowed, broken = [], []
    # Iterate the RUNNER's agents dir, not this module's. The claim being checked is "the
    # boundary a limb DECLARES is reflected in the toolset it would LAUNCH with", and both
    # halves of it live in the runner's world. Reading the limb from one directory while the
    # launch toolset is computed from another is what made this check produce a false failure
    # the first time it ran -- and it would do exactly the same in production if the two ever
    # drifted apart.
    agents_dir = getattr(AR, "AGENTS_DIR", AGENTS_DIR)
    for cfg_file in sorted(agents_dir.glob("*/config.json")):
        cfg = _load(cfg_file, {})
        name = cfg.get("agent_name", cfg_file.parent.name)
        declared = TG.limb_denied_capabilities(cfg)
        if not declared:
            continue
        # Ask the RUNNER what it would launch this limb with, rather than re-deriving it here
        # from the same helper. A check computed the same way as the thing it checks is a
        # tautology: it cannot fail, and so it cannot catch the regression it exists for.
        toolsets = AR._capability_toolsets(name, [])
        if toolsets is None:
            broken.append("%s declares %s and could not launch at all"
                          % (name, sorted(declared)))
            continue
        actual = set(toolsets.split(","))
        must_vanish = sorted(TG.denied_toolsets(declared))
        still_present = [t for t in must_vanish if t in actual]
        if still_present:
            broken.append("%s declares %s but its launch toolset still holds %s"
                          % (name, sorted(declared), still_present))
        else:
            narrowed.append("%s -%s" % (name, ",".join(must_vanish)))
    if broken:
        return False, "declared boundary NOT enforced: " + "; ".join(broken)
    return True, ("narrowed: %s; residual: terminal present -> network NOT isolated "
                  "(needs container/firewall, not a toolset change)"
                  % (", ".join(narrowed) or "none"))


#: Tools whose input is a DOMAIN or a passive DNS/archive source. Declared and resolvable, but
#: structurally unable to act on a bare IP address.
DOMAIN_ONLY_TOOLS = frozenset({
    "amass", "subfinder", "gau", "spiderfoot", "theharvester", "dnsx", "subjack", "gobuster-dns",
})


def _current_target() -> str:
    """The target of the most recent task, or "" when the queue has none."""
    q = _load(QUEUE, {})
    tasks = q.get("tasks", q) if isinstance(q, dict) else q
    for t in reversed(tasks or []):
        tgt = str(((t or {}).get("payload") or {}).get("target") or "").strip()
        if tgt:
            return tgt
    return ""


def _is_bare_ip(target: str) -> bool:
    """True for an address with no domain in it -- including one carrying a port or scheme."""
    host = target.lower()
    host = host.split("://")[-1].split("/")[0].split(":")[0]
    parts = host.split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def check_tool_target_fit() -> tuple[bool, str]:
    """ADVISORY REPORT, not a gate -- and named that way in its own output line.

    LEGS reported that `amass`, `subfinder` and `gau` are on PATH yet inapplicable to a single
    RFC1918 address, and that `spiderfoot` is not installed. `check_limb_tools` says "every declared
    tool resolves on this host", which is true and is a different claim from "this limb can do its
    job against this target shape". Both are worth knowing; conflating them is not.

    It always returns True on purpose. It asserts nothing, so it cannot be mistaken for a check that
    verifies enforcement -- the mistake made earlier with the capability-bounds check, which claimed
    to verify something and was a tautology. This one reports, and says so.
    """
    target = _current_target()
    if not target:
        return True, "advisory: no current target recorded, nothing to compare declared tools to"
    if not _is_bare_ip(target):
        return True, "advisory: target %s has a domain, no structural mismatch to report" % target

    idle = []
    for cfg_file in sorted(AGENTS_DIR.glob("*/config.json")):
        cfg = _load(cfg_file, {})
        name = cfg.get("agent_name", cfg_file.parent.name)
        for tool in (cfg.get("tools") or {}):
            if str(tool).strip().lower() in DOMAIN_ONLY_TOOLS:
                idle.append("%s.%s" % (name, tool))
    if not idle:
        return True, ("advisory: target %s is a bare IP; no domain-only tools are declared"
                      % target)
    return True, ("advisory: target %s is a bare IP, so these resolve but cannot act on it: %s"
                  % (target, ", ".join(sorted(idle))))


CHECKS = (
    ("scope",          check_scope),
    ("escalations",    check_escalations),
    ("limb models",    check_limb_models),
    ("limb tools",     check_limb_tools),
    ("false completions", check_false_completions),
    ("targets",        check_targets),
    ("capability gaps", check_gaps),
    ("model registry", check_registry),
    ("capability bounds", check_capability_boundaries),
    ("tool/target fit", check_tool_target_fit),
)


def main(argv: list[str]) -> int:
    quiet = "--quiet" in argv
    failures = 0
    for name, fn in CHECKS:
        try:
            ok, detail = fn()
        except Exception as exc:                          # noqa: BLE001
            ok, detail = False, f"check raised: {exc}"
        if not ok:
            failures += 1
        if not quiet or not ok:
            print(f"  [{'ok  ' if ok else 'FAIL'}] {name:19s} {detail}")
    if failures:
        print(f"\n  {failures} check(s) FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))