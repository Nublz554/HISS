#!/usr/bin/env python3
"""
LOGIC_OLLAMA_PREEM
Central Orchestrator for fragmented memory multi-agent system.
Never acts directly. Parses reports, applies logic, dispatches agents.
"""

import json
import os
import re
import sys
from pathlib import Path
from datetime import datetime, timezone
from rate_limiter import check_rate_limit, get_agent_rate_limits
from task_queue import create_task, load_queue, save_queue, update_task_status
from telegram_notifier import notify_task_update
from model_fallback import pick_model, record_usage
from audit_log import ActionAudit
from agent_runner import artifact_path, write_artifact
import scope as SCOPE
import escalation as ESCALATION
import provenance as PROV
import record_store as RECORD_STORE

# --- Recursive dispatch guard (HISS_RECURSIVE_DISPATCH_2026-10-25.md) ---
# Anti-fork-bomb: a node may spawn at most MAX_CHILDREN_DEFAULT children, plus one more
# only when the child explicitly marks itself "needed". Depth is hard-capped. Enforced at
# the single dispatch choke point so no path (CLI, worker terminal, future tool) bypasses it.
# DEPTH alone does not bound cost -- BRANCHING does: 2 children a node at depth 8 is 256 leaf
# runs. So the ceiling that actually bounds the work is the total number of tasks one root may
# produce; depth is only the generation count.
#
# Recursion is WANTED (t1, 2026-10-27): a limb that is stumped, or that found nothing, should
# hand its findings to a child and task it to go further -- a RELAY, where the next generation
# succeeds the previous one. A relay chain is LINEAR (n generations = n runs), which is why
# depth can be generous here while the branch budget stays tight.
MAX_DEPTH = 8                       # generations; root = 0
MAX_DESCENDANTS_PER_ROOT = 12       # the real anti-fork-bomb: tasks one root may spawn in total
# Per-limb (children, children-with-needed). The comment in 2026-10 said NOSE and EYES
# get a "single child"; the actual dict had all four at (2,3) — doc/impl drift. Fixed to
# intent:
#   LEGS (recon)   — broad sweep, may fan to NOSE/HANDS. 2 / 3.
#   HANDS (exploit)– the deep-dive limb (evolve + --relay); the biggest legitimate need. 2 / 3.
#   NOSE (scan)    — a scanner that fans out sub-scanners is how a client host gets hammered;
#                    keep it to ONE child gate. 1 / 2.
#   EYES (analyse) — read-only (read_mode_only, no active requests). It does not spawn.
#                    Its output is analysis a DIFFERENT limb acts on. 0 / 1.
LIMB_CHILD_CAPS = {
    "LEGS":  (2, 3),
    "HANDS": (2, 3),
    "NOSE":  (1, 2),
    "EYES":  (0, 1),
}
DEFAULT_CHILD_CAPS = (2, 3)


def _task_depth(task) -> int:
    """Depth of a task record (0 for root)."""
    try:
        return int((task or {}).get("depth", 0) or 0)
    except (TypeError, ValueError):
        return 0


def _child_count(queue, parent_id) -> int:
    """How many tasks already carry this parent id (children spawned so far)."""
    if not parent_id:
        return 0
    return sum(1 for t in queue.get("tasks", []) if str(t.get("parent_id", "")) == str(parent_id))


def _root_id(queue, task_id) -> str:
    """Walk parent_id links up to the task that has no parent -- the root of this tree."""
    by_id = {str(t.get("id", "")): t for t in (queue or {}).get("tasks", [])}
    seen = set()
    cur = str(task_id or "")
    while cur and cur not in seen:
        seen.add(cur)
        task = by_id.get(cur)
        if not task:
            return cur
        parent = str(task.get("parent_id") or "")
        if not parent:
            return cur
        cur = parent
    return cur


def _descendant_count(queue, root_id) -> int:
    """How many tasks this root's tree already holds, excluding the root itself."""
    root = str(root_id or "")
    tree = {root}
    changed = True
    while changed:                     # transitive closure over parent links
        changed = False
        for t in (queue or {}).get("tasks", []):
            tid, pid = str(t.get("id", "")), str(t.get("parent_id") or "")
            if pid and pid in tree and tid not in tree:
                tree.add(tid)
                changed = True
    return len(tree) - 1


def guard_child_dispatch(queue, parent_id, parent_depth, needed=False, agent=None):
    """Enforce the depth + tree-size + per-limb guard. Returns (ok, reason). Fail closed.

    Every rejection names the ceiling that refused it and what would clear it. "Recursive
    dispatch refused" with no number in it is unactionable: the operator cannot tell a
    fork-bomb stop from a per-limb cap that `needed=true` would raise.
    """
    if parent_depth >= MAX_DEPTH:
        return False, (f"depth {parent_depth} >= MAX_DEPTH {MAX_DEPTH}: this generation may not "
                       f"spawn. Finish, report, and let the parent relay.")
    queue = queue or {"tasks": []}
    root = _root_id(queue, parent_id)
    spawned = _descendant_count(queue, root)
    if spawned >= MAX_DESCENDANTS_PER_ROOT:
        return False, (f"root {str(root)[:8]} already produced {spawned} descendants >= "
                       f"MAX_DESCENDANTS_PER_ROOT {MAX_DESCENDANTS_PER_ROOT}: this tree is "
                       f"closed. Finish and report; re-rooting is an operator decision.")
    default_cap, needed_cap = LIMB_CHILD_CAPS.get(str(agent or "").upper(), DEFAULT_CHILD_CAPS)
    ceiling = needed_cap if needed else default_cap
    count = _child_count(queue, parent_id)
    if count >= ceiling:
        slot = "" if needed else " (mark the child needed=true to claim the +1 slot)"
        return False, (f"{agent or 'limb'} child count {count} >= ceiling {ceiling} for parent "
                       f"{str(parent_id or '?')[:8]}{slot}")
    return True, "ok"



def _target_from_payload(payload):
    return str(payload.get("target", "")).strip() if isinstance(payload, dict) else ""


_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HOST_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b", re.I)


def _standalone_address(text: str, start: int, end: int) -> bool:
    """True when the dotted quad at [start:end] is an ADDRESS, not part of a version string.

    `_IP_RE` anchors on `\\b`, and `/` counts as a word boundary -- so the `1.27.1.2` in
    `openresty/1.27.1.2` matched, was scope-checked as a host, and hard-blocked the whole
    dispatch with "1.27.1.2 is outside the lab network". Version strings are unavoidable in
    security work, so the default-on check has to tell them from addresses or it refuses
    legitimate tasks. (Observed 2026-10-21: the HANDS limb never ran in a full-pipeline test
    because its prompt named the server version.)

    Rejected when embedded in a larger token: preceded by a word character, `.` or `-`; preceded
    by a `/` that is not closing a scheme; or followed by a word character, `.` or `-`.
    `http://198.51.100.5` still counts, because its `/` closes `://`.
    """
    before = text[start - 1] if start > 0 else ""
    after = text[end] if end < len(text) else ""
    if before and (before.isalnum() or before in ".-"):
        return False
    if before == "/" and not text[max(0, start - 3):start].endswith("://"):
        return False
    if after and (after.isalnum() or after in ".-"):
        return False
    return True


def _hosts_mentioned(payload):
    """Every host-shaped token in the task description.

    Scope checking is DEFAULT-ON: we do not wait for a trigger word to decide whether to
    check. The keyword list is a secondary net at best and is inherently leaky -- "banner
    grab 192.0.2.191" contains no trigger word but names a host.

    Addresses are filtered through `_standalone_address` so a version number cannot masquerade
    as one. Domain names are taken as written: a version never looks like `foo.example.com`.
    """
    if not isinstance(payload, dict):
        return []
    text = str(payload.get("description", ""))
    found = []
    for m in _IP_RE.finditer(text):
        if _standalone_address(text, m.start(), m.end()) and m.group() not in found:
            found.append(m.group())
    for h in _HOST_RE.findall(text):
        if h not in found:
            found.append(h)
    return found


def _scope_candidates(target, payload):
    """Split the hosts that must pass scope into (to-check, overridden).

    Scope checking is DEFAULT-ON: the declared target AND anything host-shaped in the prose. That
    net has a known false positive -- a four-part version like `openresty 1.27.1.2` is
    indistinguishable from an address by shape -- so it needs an escape hatch. What it must not need
    is a WEAKER net.

    So the override is per-host and explicit: `payload["allow_mentioned"]` names the hosts the
    operator has decided are not targets, those are lifted out and AUDITED, and every other
    candidate is still checked normally. A genuinely smuggled target that was not named is refused
    exactly as before -- which is the property the override is only acceptable because of.

    Returns (candidates_to_check, overridden_hosts).
    """
    allowed = set()
    raw = (payload or {}).get("allow_mentioned") or []
    if isinstance(raw, str):
        raw = [raw]
    for h in raw:
        n = SCOPE.normalize_host(h)
        if n:
            allowed.add(n)

    to_check, overridden = [], []
    declared = SCOPE.normalize_host(target) if target else ""

    # The DECLARED target is never waivable. An override exists for tokens that are not targets,
    # and if it could name the target itself then one flag would disable scope checking for the
    # thing scope checking exists for. Checked first, and unconditionally.
    if declared:
        to_check.append(declared)

    for h in _hosts_mentioned(payload):
        n = SCOPE.normalize_host(h)
        if not n:
            continue
        if n in allowed and n != declared:
            if n not in overridden:
                overridden.append(n)
            continue
        if n not in to_check:
            to_check.append(n)
    return to_check, overridden


def _requires_target(payload):
    if not isinstance(payload, dict):
        return False
    text = str(payload.get("description", "")).lower()
    return bool(payload.get("target")) or any(word in text for word in ("scan", "recon", "nmap", "nikto", "exploit", "vulnerability", "pentest"))


def _audit_dispatch(payload, agent_name, target, status, approved=False):
    return ActionAudit(AUDIT_FILE).record(
        "agent_dispatch", {"agent": agent_name, "payload": payload, "status": status},
        target=target, approved=approved,
    )


# Fail-closed budget guard: callers must not dispatch after a hard-limit failure.


BASE_DIR = Path(r"{REPO_ROOT}/HISS")
CORE_MEMORY = BASE_DIR / "hermes_core.json"
AUDIT_FILE = BASE_DIR / "audit.jsonl"
AGENTS_DIR = BASE_DIR / "agents"
SKILLS_DIR = BASE_DIR / "skills"


TIER_CAPS = {"local": 1000, "utility": 1500, "operator": 1000, "cloud": 8000, "strategist": 8000}
EXPENSIVE_TIERS = {"cloud", "strategist"}
# Legacy alias: an unset/unknown tier must get the SMALLEST allowance, never per_task_cap.
DEFAULT_TIER = "local"


def resolve_tier(model_tier):
    """Normalize a tier name. Unknown names fall back to the cheapest tier, not the largest."""
    if not model_tier:
        return DEFAULT_TIER
    t = str(model_tier).lower()
    # D4: `operator` used to be folded to `local` here, because TIER_CAPS had no key for it --
    # so a tier the registry advertised resolved under a different name than it was configured
    # with. It is a real key now (same allowance and same model list as `local`), so it resolves
    # as itself. Unknown names still fall back to the SMALLEST allowance, never per_task_cap.
    return t if t in TIER_CAPS else DEFAULT_TIER


def check_token_budget(core, model_tier="local"):
    """Enforce token spending limits before dispatching to an agent."""
    budget = core.get("session_vars", {}).get("token_budget", {})
    current = budget.get("current_usage", 0)
    soft = budget.get("soft_limit", 100000)
    hard = budget.get("hard_limit", 262000)

    model_tier = resolve_tier(model_tier)
    tier_cap = TIER_CAPS[model_tier]

    if current + tier_cap > hard:
        return {"blocked": True, "reason": "HARD_LIMIT_EXCEEDED", "tier": model_tier}

    result = {"blocked": False, "cap": tier_cap, "tier": model_tier}
    if current + tier_cap > soft:
        if model_tier in EXPENSIVE_TIERS:
            # Expensive tiers are refused past the soft limit...
            return {"blocked": True, "reason": "SOFT_LIMIT_EXCEEDED", "tier": model_tier}
        # ...cheap tiers only get a warning.
        result["warning"] = "SOFT_LIMIT_EXCEEDED"
    return result


def reset_token_usage(core, reason="scheduled"):
    """Zero current_usage. Nothing else in this module resets it, so a caller must.

    Without this, current_usage only ever grows and every dispatch eventually trips
    the soft limit permanently.
    """
    budget = core.setdefault("session_vars", {}).setdefault("token_budget", {})
    previous = budget.get("current_usage", 0)
    budget["current_usage"] = 0
    budget["last_reset"] = {"reason": reason, "released": previous}
    save_core_memory(core)
    return previous


def update_token_usage(core, tokens_used):
    """Persist updated token usage back to core memory."""
    budget = core.get("session_vars", {}).get("token_budget", {})
    budget["current_usage"] = budget.get("current_usage", 0) + tokens_used
    core["session_vars"]["token_budget"] = budget
    save_core_memory(core)


def load_core_memory():
    """Load or initialize the master memory file."""
    if CORE_MEMORY.exists():
        with open(CORE_MEMORY, "r") as f:
            return json.load(f)
    return {
        "identity": "LOGIC_OLLAMA_PREEM",
        "session_vars": {
            "active_bounty": "",
            "token_threshold": 0.85,
            # D5: this seeded a first-run config with a model that is in neither the registry
            # nor caps (deepseek-coder:1.3b) -- the same bug class as D3. Pointed at real entries.
            "model_routing": {
                "local": "poolside/laguna-s-2.1",
                "operator": "poolside/laguna-s-2.1",
                "utility": "mimo-v2.6-flash-free",
                "cloud": "{CLIENT}/mimo-v2.5",
                "strategist": "nvidia/nemotron-3-ultra-550b-a55b:free"
            }
        },
        "agents": {},
        "pruning_rules": {
            "max_age": 7200,
            "importance_threshold": 0.7
        }
    }


def save_core_memory(core):
    """Serialize core memory back to hermes_core.json."""
    with open(CORE_MEMORY, "w") as f:
        json.dump(core, f, indent=2)


def load_agent_config(agent_name):
    """Load an agent's isolated config/memory."""
    agent_file = AGENTS_DIR / agent_name / "config.json"
    if agent_file.exists():
        with open(agent_file, "r") as f:
            cfg = json.load(f)
            # Apply health-aware fallback via limb_bridge
            try:
                sys.path.insert(0, str(Path(r"C:/Users/{USER}/{HERMES_DATA}/skills/software-development/skills/scripts")))
                from limb_bridge import resolve_model
                orig = cfg.get("model_assignment", "")
                cfg["model_assignment"] = resolve_model(orig)
                if cfg["model_assignment"] != orig:
                    print(f"[LIMB_BRIDGE] {agent_name}: {orig} -> {cfg['model_assignment']}")
            except Exception as e:
                pass
            return cfg
    return None


def _mode_hint(mode: str, host: str) -> str | None:
    """Explain a scope refusal caused by an omitted `--mode`, or return None if not applicable.

    Why this exists: `--mode` defaults to `lab` DELIBERATELY (the narrower authorisation -- see
    logic_main), but the resulting refusal read only "outside the lab network (192.0.2.0/24)",
    which says nothing about the real cause. Worse, the refusal raised a host-scoped escalation
    and escalations are checked BEFORE the scope check, so a forgotten flag wedged that target
    for every later attempt. Observed live: the Aiven CTF sandbox was blocked by its own first
    refusal, and the correct re-dispatch never even reached the scope check.

    A refusal caused by mode selection is OPERATOR ERROR, not evidence the host is out of scope.
    The caller still refuses, but it does not leave a sticky block behind.
    """
    if mode != "lab":
        return None
    artifact, _err = SCOPE.load_scope(SCOPE.ARTIFACT_PATH)
    if not artifact:
        return None
    engagement = artifact.get("engagement")
    valid, why = SCOPE.approval_is_valid(artifact)
    if not valid:
        return (f"HINT: a program scope ({engagement!r}) is on disk but its approval is not "
                f"valid ({why}), so --mode program would refuse it too.")
    if SCOPE.is_target_allowed(host, mode="program", scope=artifact).allowed:
        return (f"HINT: {host} IS inside the approved program scope {engagement!r}. You almost "
                f"certainly omitted --mode program. Re-run with: --mode program. No escalation "
                f"was raised, so this target is not blocked for later attempts.")
    return (f"HINT: program scope {engagement!r} is approved and {host} is not in it either, so "
            f"--mode program would not help -- this host genuinely is not authorised.")


def dispatch_to_agent(agent_name, task_payload):
    """Route a task to the specified agent via the skill bridge."""
    core = load_core_memory()
    target = _target_from_payload(task_payload)
    mode = str(task_payload.get("scope_mode") or "lab").strip().lower()

    # A security task still needs an explicit target declared.
    if _requires_target(task_payload) and not target:
        _audit_dispatch(task_payload, agent_name, target, "blocked")
        return {"error": "Security/tool tasks require an explicit target", "blocked": True}

    # Program mode requires a valid, approved, untampered, unexpired artifact.
    program_scope = None
    if mode == "program":
        program_scope, scope_err = SCOPE.load_scope(SCOPE.ARTIFACT_PATH)
        if program_scope is None:
            _audit_dispatch(task_payload, agent_name, target, "blocked_scope")
            return {"error": f"program mode requires a valid approved scope: {scope_err}",
                    "blocked": True}

    # Escalations block BEFORE anything else. An open escalation is a control, not a note.
    esc_blocked, esc_why = ESCALATION.is_blocked(target=target or None)
    if esc_blocked:
        _audit_dispatch(task_payload, agent_name, target, "blocked_escalation")
        return {"error": esc_why, "blocked": True, "escalated": True}

    # DEFAULT-ON scope check: the explicit target AND anything host-shaped in the text.
    candidates, overridden = _scope_candidates(target, task_payload)
    for host in overridden:
        # An explicit operator override, recorded rather than silent. The guard stays in place for
        # every host it was not waived for, so a genuinely smuggled target is still refused.
        _audit_dispatch(task_payload, agent_name, host, "allowed_mentioned")

    for host in candidates:
        decision = SCOPE.is_target_allowed(host, mode=mode, scope=program_scope)
        if not decision.allowed:
            hint = _mode_hint(mode, host)
            # B15: block only this host via a host-scoped escalation, never all dispatch.
            # NOT when the refusal is explained by mode selection: that is operator error, and a
            # sticky escalation would then block the target for every correct later attempt.
            if hint is None or "genuinely is not authorised" in hint:
                try:
                    ESCALATION.raise_escalation(
                        "user-out-of-scope",
                        f"Dispatch target {host} refused by scope: {decision}",
                        scope_key=host,
                    )
                except Exception as exc:
                    print(f"[ESCALATION] could not raise for {host}: {exc}")
            _audit_dispatch(task_payload, agent_name, host, "blocked_scope")
            return {"error": f"Target refused: {decision}" + (f"\n{hint}" if hint else ""),
                    "blocked": True, "verdict": decision.verdict.value, "rule": decision.rule,
                    "hint": hint}

    # B14: technique gate, applied only after the target scope check has passed.
    technique = ""
    if isinstance(task_payload, dict):
        technique = str(task_payload.get("technique") or "").strip()
    if technique:
        tdecision = SCOPE.is_technique_allowed(technique, program_scope)
        if not tdecision.allowed:
            _audit_dispatch(task_payload, agent_name, target, "blocked_technique")
            return {"error": f"Technique refused: {tdecision}", "blocked": True,
                    "verdict": tdecision.verdict.value, "rule": tdecision.rule}
        # Program mode requires explicit allowlisting; lab applies the denylist only.
        if mode == "program" and technique.lower() not in SCOPE.allowed_techniques(program_scope):
            try:
                ESCALATION.raise_escalation(
                    "technique-not-explicit",
                    f"Technique {technique} is not explicitly allowed in the program scope",
                    scope_key=technique,
                )
            except Exception as exc:
                print(f"[ESCALATION] could not raise technique escalation: {exc}")
            _audit_dispatch(task_payload, agent_name, target, "blocked_technique")
            return {"error": f"Technique not explicitly allowed: {technique}", "blocked": True}

    # Recursive-dispatch guard: a child dispatch carries parent_id + depth + needed.
    # Enforced here, at the single choke point, so no path bypasses the anti-fork-bomb.
    parent_id = str(task_payload.get("parent_id") or "") if isinstance(task_payload, dict) else ""
    parent_depth = 0
    if parent_id:
        try:
            parent_depth = _task_depth(next(
                (t for t in load_queue().get("tasks", []) if str(t.get("id", "")) == parent_id), {}))
        except Exception:
            parent_depth = 0
    needed = bool(task_payload.get("needed")) if isinstance(task_payload, dict) else False
    if parent_id:
        ok, why = guard_child_dispatch(load_queue(), parent_id, parent_depth, needed=needed,
                                       agent=agent_name)
        if not ok:
            _audit_dispatch(task_payload, agent_name, target, "blocked_recursion")
            return {"error": f"Recursive dispatch refused: {why}", "blocked": True,
                    "recursion": True, "parent_id": parent_id, "depth": parent_depth}

    scope_decision = {"verdict": "unverified", "rule": None, "mode": mode}
    if candidates:
        task_payload = dict(task_payload)
        task_payload["scope_mode"] = mode
        task_payload["scope_checked"] = candidates
        last = SCOPE.is_target_allowed(candidates[0], mode=mode, scope=program_scope)
        scope_decision = {"verdict": last.verdict.value, "rule": last.rule, "mode": mode}
        # B16: record the encounter (never an interaction -- the worker touches the host).
        try:
            RECORD_STORE.record_encounter(
                candidates[0], source="dispatch", in_scope=last.allowed,
                reason=last.reason,
                engagement=(program_scope or {}).get("engagement") or ("lab" if mode == "lab" else ""),
            )
        except Exception as exc:
            print(f"[RECORD_STORE] encounter not recorded for {candidates[0]}: {exc}")

    # PROVENANCE, written BEFORE anything is contacted. `authorize()` records the decision
    # from scope.py -- it does not re-derive it -- together with the scope artifact hash and
    # the source authorization document. Post-hoc records prove nothing.
    try:
        auth_id = PROV.authorize(
            engagement=(program_scope or {}).get("engagement") or ("lab" if mode == "lab" else f"unattributed-{mode}"),
            target=target or (candidates[0] if candidates else ""),
            verdict=scope_decision.get("verdict", "unverified"),
            mode=mode,
            rule=scope_decision.get("rule"),
            scope_hash=(program_scope or {}).get("approved_hash") or SCOPE.scope_hash(program_scope) if program_scope else None,
            source=(program_scope or {}).get("source") or ({"url": "lab-mode", "captured_at": ""} if mode == "lab" else {}),
            techniques_denied=sorted(SCOPE.effective_denied_techniques(program_scope)),
            capabilities_denied=list((program_scope or {}).get("capability_boundaries", [])),
        )
        task_payload = dict(task_payload)
        task_payload["auth_id"] = auth_id
    except Exception as exc:
        # Provenance failure must not silently produce an unauditable dispatch.
        _audit_dispatch(task_payload, agent_name, target, "blocked_provenance")
        return {"error": f"provenance could not be recorded: {exc}", "blocked": True}
    _audit_dispatch(task_payload, agent_name, target, "accepted")
    agent_config = load_agent_config(agent_name)
    if not agent_config:
        return {"error": f"Agent {agent_name} config not found"}

    # An explicit per-dispatch model override wins over the limb's configured model.
    # This is the documented path for pointing a one-off run at a :free model (the
    # default intent) -- the config assignment stays the regulatory fallback so a
    # dispatch that never asked for an override keeps using what the limb declares.
    model = task_payload.get("model") or agent_config.get(
        "model_assignment", "poolside/laguna-s-2.1")
    if task_payload.get("model"):
        print(f"[DISPATCH] {agent_name} model override -> {task_payload['model']}")
    # Route by the configured model's actual role. Laguna is the local/free
    # mechanical tier; strategist/cloud models must opt in explicitly.
    # Prefer the explicit tier on the agent config. Substring matching is a
    # fallback only: it silently broke when a model id changed (google/gemma-4-31b-it
    # contains "gemma-4", not "gemma4"), downgrading cloud work to the cheap tier.
    model_tier = agent_config.get("tier")
    if not model_tier:
        model_lower = model.lower()
        if "gemma" in model_lower or "muse-spark-1.3" in model_lower or "ultra" in model_lower:
            model_tier = "cloud"
        elif "nemotron" in model_lower:
            model_tier = "utility"
        else:
            model_tier = "local"
    model_tier = resolve_tier(model_tier)

    # Rate limit check first
    rate_limits = get_agent_rate_limits(core)
    agent_limits = rate_limits.get(agent_name, {"max_rps": 1, "max_per_minute": 50})
    allowed, rate_reason, wait_seconds = check_rate_limit(
        agent_name,
        max_rps=agent_limits["max_rps"],
        max_per_minute=agent_limits["max_per_minute"]
    )
    if not allowed:
        return {"error": rate_reason, "blocked": True, "wait_seconds": wait_seconds}

    # Try conglomerate fallback if primary blocked
    original_model = model
    blocked = []
    budget_check = check_token_budget(core, model_tier)
    if budget_check.get("blocked"):
        blocked.append(model)
        fallback = pick_model(model_tier, blocked)
        if fallback and fallback != model:
            print(f"[FALLBACK] {model} capped -> trying {fallback}")
            model = fallback
            budget_check = check_token_budget(core, model_tier)
        if budget_check.get("blocked"):
            _audit_dispatch(task_payload, agent_name, target, "blocked_budget")
            return {"error": budget_check.get("reason", "TOKEN_BUDGET_EXCEEDED"), "blocked": True}

    # Charge the same cap the check used: one source of truth (TIER_CAPS).
    tokens_used = budget_check.get("cap", TIER_CAPS[model_tier])
    update_token_usage(core, tokens_used)
    record_usage(model, tokens_used)
    timestamp = datetime.now(timezone.utc).isoformat()

    # Create task queue entry
    queue = load_queue()
    task_description = task_payload.get("description", "unknown") if isinstance(task_payload, dict) else str(task_payload)
    queue_payload = task_payload if isinstance(task_payload, dict) else {"description": task_description}
    new_task = create_task(agent_name, queue_payload, priority=5, model=model,
                          estimated_tokens=tokens_used, scope_decision=scope_decision,
                          requires=queue_payload.get("requires"))
    # Recursive-dispatch lineage: stamp the child with its parent + depth so the guard
    # and the collector can trace the tree. Root tasks carry depth 0 and no parent.
    if parent_id:
        new_task["parent_id"] = parent_id
        new_task["depth"] = parent_depth + 1
        new_task["needed"] = needed
    else:
        new_task["depth"] = 0
    queue["tasks"].append(new_task)
    save_queue(queue)

    # Leave the task PENDING. agent_runner.main_loop only picks up pending tasks,
    # so marking it active here stranded every dispatch: the dispatcher claimed the
    # task was running and the runner never saw it. The runner owns the
    # pending -> active transition (update_task_status at the top of its loop).
    notify_task_update(agent_name, new_task, {"status": "dispatched"})

    # Tool-hunt loop routing
    if task_payload.get("tool_hunt"):
        import tool_hunt
        # The hunt is a special dispatch: it runs a loop and writes a report.
        # We must still enforce scope (already done by dispatch_to_agent).
        # Mode, rounds, top_n, and dispatch flag come from payload.
        try:
            hunt_results = tool_hunt.run_hunt(
                target=target,
                mode=mode,
                rounds=task_payload.get("rounds", 1),
                top_n=task_payload.get("top_n", 3),
                dispatch=task_payload.get("tool_hunt_live", False)
                )
        except tool_hunt.HuntRefused as refused:
            # A refusal is an outcome, not a crash: name the layer and stop. run_hunt loads
            # and validates the artifact itself, so this fires only when the scope genuinely
            # cannot be read.
            _audit_dispatch(task_payload, "board_hunt", target, "hunt_refused:" + refused.layer)
            return {"ok": False, "blocked": True, "status": "hunt_refused",
                    "reason": refused.reason, "layer": refused.layer, "target": target}
        except Exception as exc:                                     # noqa: BLE001
            _audit_dispatch(task_payload, "board_hunt", target, "hunt_failed")
            return {"ok": False, "blocked": True, "status": "hunt_failed",
                    "reason": f"{type(exc).__name__}: {exc}", "layer": "hunt", "target": target}
        # Write report to evidence root
        # tool_hunt results are a list of HuntReport, use to_json for the body
        report_json = tool_hunt.to_json(hunt_results)
        # We need a task_id for the artifact path. Since this is a board-level hunt,
        # we use "board_hunt" as the agent and a timestamp-based id or a fixed one.
        # Actually, let's use the current target and a timestamp.
        import uuid
        hunt_id = f"hunt_{uuid.uuid4().hex[:8]}"
        art_path = write_artifact("board_hunt", hunt_id, {"report": report_json})
        
        # Audit entry
        _audit_dispatch(task_payload, "board_hunt", target, "hunt_completed")
        
        return {
            "status": "hunt_completed",
            "artifact": art_path,
            "summary": f"Hunt completed: {len(hunt_results)} reports generated.",
            "hunt_id": hunt_id
        }
 
    dispatch_packet = {
        "from": "LOGIC_OLLAMA_PREEM",
        "to": agent_name,
        "task": task_payload,
        "model": model,
        "timestamp": timestamp
    }

    print(f"[LOGIC] Dispatching to {agent_name} via {model}")
    print(json.dumps(dispatch_packet, indent=2))
    return dispatch_packet



# ── Registry validation (D3 / D4) ────────────────────────────────────────────

REGISTRY_FILE = BASE_DIR / "model_registry.json"


def _provider_cache_path():
    """Where the hermes CLI caches each configured provider's model list."""
    import os
    local = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return Path(local) / "hermes" / "provider_models_cache.json"


def _cached_model_ids(cache_path=None):
    """Every model id in any provider catalog the CLI has cached. Empty set if unreadable."""
    path = Path(cache_path) if cache_path else _provider_cache_path()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return set()
    ids = set()
    if isinstance(raw, dict):
        for entry in raw.values():
            models = entry.get("models") if isinstance(entry, dict) else None
            if isinstance(models, list):
                ids.update(str(m) for m in models)
    return ids


def validate_registry(registry_path=None, cache_path=None):
    """Check the registry against reality. Returns a list of problems; empty means clean.

    WHY: `nemotron-3.5-lightning-free` sat at the head of the `utility` chain and 404'd on
    the provider side, so every limb routed to `utility` failed instantly. Nothing compared
    the registry to reality -- it advertised a model that did not exist and the board
    believed it.

    HONEST LIMIT: this compares the registry to the provider CACHE, and the cache is itself
    stale -- it still listed that phantom after the provider had dropped it. So this catches
    a typo, or an id that was never real; it does NOT catch an id the provider has since
    removed. Only an actual call proves that. A clean result means "no obvious drift",
    never "every model resolves".
    """
    reg_path = Path(registry_path) if registry_path else REGISTRY_FILE
    try:
        reg = json.loads(reg_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return ["registry unreadable (%s): %s" % (reg_path, exc)]

    problems = []
    tiers = reg.get("conglomerate") or {}

    # D4: the registry's own _comment requires tier names to match TIER_CAPS.
    missing = sorted(set(tiers) - set(TIER_CAPS))
    extra = sorted(set(TIER_CAPS) - set(tiers))
    if missing:
        problems.append(
            "registry tier(s) %s have no TIER_CAPS entry; they would silently resolve to "
            "%r and inherit its (smallest) allowance" % (missing, DEFAULT_TIER))
    if extra:
        problems.append(
            "TIER_CAPS tier(s) %s have no registry chain; a dispatch routed there would "
            "have no model to fall back to" % extra)

    # D3: every advertised model id must exist in a provider catalog.
    cached = _cached_model_ids(cache_path)
    if not cached:
        problems.append("provider cache unreadable or empty -- model ids could not be checked")
        return problems

    for tier_name, chain in sorted(tiers.items()):
        if not isinstance(chain, list):
            continue
        for model in chain:
            if str(model) not in cached:
                problems.append(
                    "%s chain advertises %r, which appears in no provider catalog"
                    % (tier_name, model))
    for section in ("caps", "weekly_limits"):
        for model in sorted(reg.get(section) or {}):
            if str(model) not in cached:
                problems.append(
                    "%s lists %r, which appears in no provider catalog" % (section, model))
    return problems