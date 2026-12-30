#!/usr/bin/env python3
"""
Main entry for LOGIC_OLLAMA_PREEM.
Self-assigns memory variables, loads skill bridge, accepts CLI dispatches.
"""

import sys
import json
import time
from pathlib import Path

BASE_DIR = Path(r"{REPO_ROOT}/HISS")
sys.path.insert(0, str(BASE_DIR))

import banner
from tool_availability import tool_line
from logic_orchestrator import (
    load_core_memory,
    save_core_memory,
    dispatch_to_agent,
    load_agent_config,
)
from logic_orchestrator import _requires_target as _dispatch_requires_target
from task_queue import load_queue, save_queue
import chat_listener as chat_bridge
# Load chat patch before dispatching messages so the live module reference is used.
import patch_chat_twoway  # noqa: E402,F401 — patches chat_bridge.forward_to_logic
from chat_listener import poll_chat

#: Which authorisation a dispatch is checked against. `lab` is the narrow one --
#: a single /24 we own, hardcoded in scope.py. `program` uses the approved scope
#: artifact (scope_active.json) and its allow/deny lists.
VALID_SCOPE_MODES = ("lab", "program")


def initialize_logic():
    """LOGIC self-assigns its own memory variables on startup."""
    core = load_core_memory()

    # Self-assigned session variables
    core.setdefault("agents", {})
    core.setdefault("active_tasks", [])
    core.setdefault("agent_status", {})

    for agent_name in ["LEGS", "NOSE", "HANDS", "EYES", "STRIX", "PENTAGI"]:
        core["agent_status"][agent_name] = "idle"

    core["identity"] = "LOGIC_OLLAMA_PREEM"
    core["last_reset"] = None
    core["task_queue"] = []

    # Pre-load all agent configs to verify limb readiness
    agent_configs = {}
    for agent_name in ["LEGS", "NOSE", "HANDS", "EYES", "STRIX", "PENTAGI"]:
        cfg = load_agent_config(agent_name)
        if cfg:
            agent_configs[agent_name] = cfg
            core["agent_status"][agent_name] = "standby"
            # B21: report what actually resolves on this host, not what the config
            # wishes for. `init` previously listed Linux-range tools that do not exist
            # here, which is the same false-capability claim B21 was about.
            advertised, absent_note = tool_line(cfg)
            print(f"[LOGIC] {agent_name} online - tools: {advertised}")
            if absent_note:
                print(f"[LOGIC]   {absent_note}")
        else:
            core["agent_status"][agent_name] = "offline"
            print(f"[LOGIC] {agent_name} OFFLINE - config not found")

    core["loaded_configs"] = agent_configs
    save_core_memory(core)
    print(f"[LOGIC] Initialized as {core['identity']}")
    print(f"[LOGIC] All limbs registered: {', '.join(core['agent_status'].keys())}")
    return core


def handle_dispatch(target_agent, task_description, target=None, mode="lab", db_scan=False,
                    serpent_scan=False, allow_mentioned=None, parent_id=None, needed=False,
                    children=False, relay=False, model=None, session_seed=None, hunter=None,
                    tool_hunt=False, rounds=1, top_n=3, tool_hunt_live=False, requires=None):
    """Accept a dispatch command and route it through the skill bridge.

    `target` is required for any security/tool task: dispatch_to_agent runs a
    scope check (is_allowed_target) that needs an explicit target, and refuses
    to proceed without one. This CLI previously built a payload with no target
    field at all, so every recon/scan/exploit dispatch was rejected with
    "Security/tool tasks require an explicit target" and could never run.

    `mode` selects WHICH authorisation the orchestrator enforces. It defaults to
    "lab" deliberately: lab scope is the narrower authorisation (one /24 we own),
    so an operator who forgets the flag fails toward the smaller permission
    rather than toward a program's wildcard allow-list. Program work has to ask
    for program mode explicitly.

    The mode has to travel IN THE PAYLOAD. logic_orchestrator reads
    `task_payload.get("scope_mode") or "lab"`, so a payload without that key is
    checked against the lab CIDR no matter what the operator intended -- every
    Bugcrowd target was refused as "outside the lab network" for exactly this
    reason. Enforcement was right; the entry point could not express the work.
    """
    core = load_core_memory()

    if target_agent not in core["agent_status"]:
        print(f"[LOGIC] ERROR: Unknown agent '{target_agent}'")
        return False

    mode = str(mode or "lab").strip().lower()
    if mode not in VALID_SCOPE_MODES:
        print(f"[LOGIC] ERROR: --mode must be one of {VALID_SCOPE_MODES}, got {mode!r}")
        return False

    # Resolve a registered target alias (@name) BEFORE the payload is built, so the REAL host
    # travels in the payload and lands in the audit and provenance records -- an alias in a
    # provenance record would be worth nothing. This is a spelling aid, never an authorisation:
    # the orchestrator still runs is_target_allowed on the resolved host, so an alias pointing
    # outside the approved artifact is refused exactly like a typed host would be.
    # Placed before any state mutation, so an unknown alias changes nothing.
    import targets  # local: keeps this entry point's dependencies visible, and logic_main's
                    # import block is not this change's business.
    alias = None
    if target and str(target).startswith(targets.ALIAS_PREFIX):
        alias = str(target).strip()
        resolved, why = targets.resolve(target)
        if not resolved:
            print(f"[LOGIC] ERROR: {why}")
            return False
        print(f"[LOGIC] target {alias} -> {resolved}")
        target = resolved

    task_payload = {
        "description": task_description,
        "status": "pending",
        "assigned_at": json.dumps({"agent": target_agent}),
        "scope_mode": mode,
    }
    if model:
        # Explicit per-dispatch model override. Off by default: without it the
        # orchestrator uses the limb's own config.json model_assignment. An engine
        # model that spends is forwarded only when the operator names it -- the whole
        # reason for the flag is to keep limb runs on :free models by default.
        task_payload["model"] = model
    if session_seed:
        # Authorized session (see hiss_session.py capture). The PATH travels in the payload and
        # queue; the token/cookies never do. Validate the file exists HERE so a bad path refuses
        # the dispatch instead of failing the worker 40 minutes in -- and so an operator cannot
        # point a limb at a seed for a host it has no licence to hold.
        import pathlib as _pl
        _seed = _pl.Path(session_seed)
        if not _seed.is_file():
            print(f"[LOGIC] ERROR: --session-seed path not found: {session_seed}")
            return False
        task_payload["session_seed"] = str(_seed.resolve())
    if hunter:
        # Researcher handle to tag outbound test traffic with (User-Agent header), per bounty
        # etiquette. Identity only: travels as a string in the payload; never widens scope.
        task_payload["hunter"] = str(hunter).strip()
    if db_scan:
        # Opt-in per dispatch, never global: this hands the worker the local CVE database for
        # THIS task. Off by default because the database is a snapshot, and a worker given one
        # unasked will reason from it as though it were current.
        task_payload["db_scan"] = True
    if serpent_scan:
        # A second, separate opt-in: this points the worker at serpent_search (proposes) and
        # serpent_arm (wires a tool this host already has). Off by default because it is the one
        # path from "a model suggested a tool" to "the board runs it against a client's host",
        # and the contract it injects is the only thing holding that boundary.
        task_payload["serpent_scan"] = True
    if tool_hunt:
        # Tool-hunt loop opt-in. Carry parameters and dispatch flag.
        # Default is a PLAN (dispatch=False) unless --tool-hunt-live is passed.
        task_payload["tool_hunt"] = True
        task_payload["rounds"] = rounds
        task_payload["top_n"] = top_n
        task_payload["tool_hunt_live"] = tool_hunt_live
    if allow_mentioned:
        # Per-host waiver of the prose-host scope check, for tokens that are versions rather than
        # targets. Recorded in the payload so the audit shows what was waived and by which dispatch.
        task_payload["allow_mentioned"] = list(allow_mentioned)
    if children:
        # Third opt-in: tells the worker WHEN and HOW to spawn a child of its own. The caps
        # (depth / descendants-per-root / per-limb) live in logic_orchestrator and apply whatever
        # the prompt says, so this cannot raise the ceiling - only use what is left of it.
        task_payload["children"] = True
    if relay:
        # Same-limb RELAY: the worker may hand a narrowed sub-problem to a fresh child of the
        # SAME limb. Uses the identical ceilings to children; only the child's limb kind differs.
        # Carried separately so --allow-children and --relay can be set independently.
        task_payload["relay"] = True
    if requires:
        # OPPLAN-DAG gate: this task will not run until every named prerequisite task is
        # completed WITH durable evidence. Travels in the payload so the runner's gate can
        # read it from the queue row. This is the board's fact-gated dependency -- a
        # dependent objective starts only after the evidence it built on exists on disk.
        task_payload["requires"] = [str(r).strip() for r in requires if str(r).strip()]
    if parent_id:
        # Recursive dispatch: this task is a child of parent_id. The orchestrator enforces the
        # depth + child-count guard on it. `needed` claims the +1-if-needed slot.
        task_payload["parent_id"] = str(parent_id)
        task_payload["needed"] = bool(needed)
    if target:
        task_payload["target"] = target
        task_payload["scope"] = {
            "target": target,
            "authorization": "explicit_program_scope" if mode == "program"
                             else "explicit_lab_only",
            "mode": mode,
        }
        if alias:
            # Provenance: records that the operator named @alias, and which host that meant.
            task_payload["scope"]["alias"] = alias

    # Validate scope BEFORE marking the limb active, so a rejected dispatch
    # does not leave the agent parked in "active".
    if _dispatch_requires_target(task_payload):
        if not target:
            print("[LOGIC] BLOCKED: this task needs --target <host> "
                  "(security/tool tasks are scope-checked)")
            core["agent_status"][target_agent] = "standby"
            save_core_memory(core)
            return False

    core["agent_status"][target_agent] = "active"
    save_core_memory(core)

    dispatch_result = dispatch_to_agent(target_agent, task_payload)

    if dispatch_result.get("blocked"):
        print(f"[LOGIC] BLOCKED: {dispatch_result.get('error')}")
        core = load_core_memory()
        core["agent_status"][target_agent] = "blocked"
        save_core_memory(core)
        return False

    print(f"[LOGIC] Task dispatched to {target_agent} (scope mode: {mode})")
    return True


def handle_evolve(target_agent, target=None, mode="lab", population=4, generations=4,
                  keep=2):
    """Run the trait-genome evolution loop against a target.

    Each 'kid' is a HANDS worker dispatched with a serialized attack-genome
    (attack angle, depth/breadth, toolset, request budget). Kids run through the
    existing scope gate + queue, then are executed synchronously via run_task so
    the loop can read their findings immediately, score them, and breed the next
    generation. Selection pressure is deterministic (evolve.score_fitness), not an
    LLM judge -- see evolve.py for why.
    """
    import evolve
    import agent_runner
    from task_queue import load_queue, save_queue

    if not target_agent:
        target_agent = "HANDS"
    if not target:
        print("[EVOLVE] requires --target <host> (evolution hits a real host)")
        return False

    opts = evolve.EvoOpts(
        population=int(population), generations=int(generations), keep=int(keep),
        target=target, agent=target_agent,
    )

    def run_kid(genome: evolve.Genome) -> dict:
        """Dispatch one genome as a scope-gated task, then run it to completion."""
        block = genome.as_prompt_block()
        payload = {
            "description": (
                f"Apply this attack profile against {target} and report findings.\n"
                + block
                + f"Emit FINDING|id|severity|target|summary per confirmed finding, or "
                  f"DONE|none|no findings as the final line. Report how many requests "
                  f"you made as 'requests made: <n>' in your answer."
            ),
            "target": target,
            "scope": {"target": target, "authorization": "explicit_program_scope"
                      if mode == "program" else "explicit_lab_only", "mode": mode},
            "scope_mode": mode,
            "children": True,   # a kid may relay/narrow its deep dive to a same-limb child
            "relay": True,
            "hunter": "t1",
        }
        # Scope-gated dispatch (this is the real host contact path).
        from logic_orchestrator import dispatch_to_agent
        result = dispatch_to_agent(target_agent, payload)
        if isinstance(result, dict) and result.get("blocked"):
            return {"status": "failed", "error": result.get("error"),
                    "handoff_line": "DONE|none|scope refused", "requests_made": 0}
        # Pull the just-queued pending task and run it synchronously so the outcome
        # (handoff line, findings, requests) is readable by the fitness scorer.
        queue = load_queue()
        q = queue.get("tasks") or []
        task = None
        for t in reversed(q):
            p = t.get("payload") or {}
            if p.get("target") == target and t.get("status") == "pending":
                task = t
                break
        if task is None:
            return {"status": "failed", "error": "queued task not found",
                    "handoff_line": "DONE|none|not queued", "requests_made": 0}
        try:
            outcome = agent_runner.run_task(task)
        except Exception as exc:                         # noqa: BLE001
            return {"status": "failed", "error": f"{type(exc).__name__}: {exc}",
                    "handoff_line": "DONE|none|crash", "requests_made": 0}
        return outcome if isinstance(outcome, dict) else {"status": "unknown"}

    result = evolve.evolve(run_kid, opts)
    print(f"[EVOLVE] best fitness {result['best_fitness']:.3f} across "
          f"{result['generations_run']} generations")
    return True


def reset_core_memory():
    """Reset command: clear all serialized memory banks."""
    core = load_core_memory()
    core["active_tasks"] = []
    core["task_queue"] = []

    for agent_name in core.get("agent_status", {}):
        core["agent_status"][agent_name] = "idle"

    core["last_reset"] = "manual_reset_triggered"
    save_core_memory(core)

    # Clear task queue file. `replace=True` is required: save_queue merges with what is on disk
    # by default so a concurrent dispatch cannot be lost, which makes saving an empty queue a
    # no-op. A reset means to discard everything, so it has to say so explicitly.
    queue = {"version": "1.0", "tasks": []}
    save_queue(queue, replace=True)

    print("[LOGIC] Core memory reset. All memory banks reinitialized.")


def _pop_bool_flag(args, name):
    """Remove a VALUELESS switch from args and report whether it was present.

    Separate from _pop_flag because it must not take a value: routing --db-scan through
    _pop_flag would swallow the next argument -- the first word of the task description -- and
    dispatch a task nobody asked for.
    """
    if name in args:
        args.remove(name)
        return True
    return False


def _pop_flags(args, name):
    """Remove EVERY `name <value>` occurrence from args and return the values.

    Repeatable on purpose: an override is per-host, and a task can name more than one version-shaped
    token. `_pop_flag` takes only the first, which would silently leave later ones in the arguments
    to be read as part of the task description.
    """
    values = []
    while name in args:
        i = args.index(name)
        if i + 1 >= len(args):
            print(f"ERROR: {name} needs a value")
            sys.exit(1)
        values.append(args[i + 1])
        del args[i:i + 2]
    return values


def _pop_flag(args, name):
    """Remove `name <value>` from args and return the value (or None)."""
    if name not in args:
        return None
    i = args.index(name)
    if i + 1 >= len(args):
        print(f"ERROR: {name} needs a value")
        sys.exit(1)
    value = args[i + 1]
    del args[i:i + 2]
    return value


def main():
    """CLI interface for LOGIC orchestrator."""
    if len(sys.argv) < 2:
        banner.show(status=True)
        print("Usage: logic_main.py [init|dispatch <agent> <task> "
              "[--target <host>] [--mode lab|program] [--db-scan] [--serpent-scan] "
              "[--tool-hunt] [--rounds <n>] [--top-n <n>] [--tool-hunt-live] "
              "[--model <id>] [--session-seed <file>] [--hunter <handle>] "
              "[--allow-children] [--relay] [--allow-mentioned <host>] [--parent <id>] [--needed]"
              "[--requires <task_id>]... "
              "|reset|listen|evolve]")
        sys.exit(1)

    command = sys.argv[1]

    # The banner is for human-facing entry points only, so scripted dispatches stay
    # machine-clean. HISS_NO_BANNER=1 silences it everywhere.
    if command in ("init", "listen"):
        banner.show(status=True)

    if command == "init":
        initialize_logic()
    elif command == "dispatch":
        args = sys.argv[2:]
        target = _pop_flag(args, "--target")
        mode = _pop_flag(args, "--mode") or "lab"
        model = _pop_flag(args, "--model")
        session_seed = _pop_flag(args, "--session-seed")
        hunter = _pop_flag(args, "--hunter")
        db_scan = _pop_bool_flag(args, "--db-scan")
        serpent_scan = _pop_bool_flag(args, "--serpent-scan")
        children = _pop_bool_flag(args, "--allow-children")
        relay = _pop_bool_flag(args, "--relay")
        allow_mentioned = _pop_flags(args, "--allow-mentioned")
        parent_id = _pop_flag(args, "--parent")
        needed = _pop_bool_flag(args, "--needed")
        requires = _pop_flags(args, "--requires")
        tool_hunt = _pop_bool_flag(args, "--tool-hunt")
        rounds = int(_pop_flag(args, "--rounds") or 1)
        top_n = int(_pop_flag(args, "--top-n") or 3)
        tool_hunt_live = _pop_bool_flag(args, "--tool-hunt-live")
        if rounds < 1:
            print("ERROR: --rounds must be >= 1")
            sys.exit(1)
        if not (1 <= top_n <= 10):
            print("ERROR: --top-n must be between 1 and 10")
            sys.exit(1)
        if len(args) < 2:
            print("Usage: logic_main.py dispatch <agent> <task_description> "
                  "[--target <host>] [--mode lab|program] [--db-scan] [--serpent-scan] "
                  "[--tool-hunt] [--rounds <n>] [--top-n <n>] [--tool-hunt-live] "
                  "[--model <id>] [--session-seed <file>] [--hunter <handle>] "
                  "[--allow-children] [--relay] [--allow-mentioned <host>]... [--parent <id>] [--needed]"
                  " [--requires <task_id>]...")
            sys.exit(1)
        handle_dispatch(args[0], " ".join(args[1:]), target=target, mode=mode, db_scan=db_scan,
                        serpent_scan=serpent_scan, allow_mentioned=allow_mentioned,
                        parent_id=parent_id, needed=needed, children=children, relay=relay, model=model,
                        session_seed=session_seed, hunter=hunter, tool_hunt=tool_hunt, rounds=rounds, top_n=top_n, tool_hunt_live=tool_hunt_live,
                        requires=requires)
    elif command == "evolve":
        args = sys.argv[2:]
        ev_agent = _pop_flag(args, "--agent") or "HANDS"
        ev_target = _pop_flag(args, "--target")
        ev_mode = _pop_flag(args, "--mode") or "lab"
        ev_pop = int(_pop_flag(args, "--population") or 4)
        ev_gens = int(_pop_flag(args, "--generations") or 4)
        ev_keep = int(_pop_flag(args, "--keep") or 2)
        if not ev_target:
            print("Usage: logic_main.py evolve --target <host> [--agent <limb>] "
                  "[--mode lab|program] [--population <n>] [--generations <n>] [--keep <n>]")
            sys.exit(1)
        handle_evolve(ev_agent, target=ev_target, mode=ev_mode,
                      population=ev_pop, generations=ev_gens, keep=ev_keep)
    elif command == "reset":
        reset_core_memory()
    elif command == "listen":
        import chat_listener as cl
        print("[LOGIC] Entering polling mode. Send messages on Telegram.")
        while True:
            msgs = poll_chat()
            if msgs:
                # Ack (advance the Telegram offset) only AFTER handling. Advancing first
                # meant a crash mid-reply consumed the message silently. The finally block
                # still acks after a failure so a poison message cannot loop forever.
                try:
                    chat_bridge.forward_to_logic(msgs)  # Use patched module attribute
                except Exception as exc:              # noqa: BLE001 - keep the poller alive
                    print(f"[LOGIC] chat handling failed: {type(exc).__name__}: {exc}")
                finally:
                    cl.ack_offset(msgs)
            time.sleep(1)
    else:
        print(f"Unknown command: {command}")
        sys.exit(1)


if __name__ == "__main__":
    main()