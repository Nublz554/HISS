# HISS — Hierarchical Intelligence Scoring System

**Autonomous, scope-enforced, evidence-backed web security testing — driven by a swarm of AI agents.**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Python](https://img.shields.io/badge/Python-3.11+-blue)
![Agents](https://img.shields.io/badge/agents-5+-green)
![Tests](https://img.shields.io/badge/tests-745--passing-brightgreen)

You hand it a target and a **written scope**. HISS plans, dispatches agent limbs (recon → analysis →
payload → validation), **enforces allow/deny rules the LLM can't talk its way past**, captures evidence,
and anchors every finding to a **live asset graph**. Nothing runs without an approved scope. Anything not
explicitly authorised is refused.

```
target + written scope ──► HISS ──► asset graph + evidence-backed findings
                                      └─ enforce, don't persuade ◎ fail-closed
```

## 🩸 Why it's different
- **Deterministic scope enforcement** — DENY beats ALLOW; UNKNOWN is NOT ALLOW; fail closed. The AI cannot
  `rm` a safety rule.
- **Live asset graph** — `live_view --graph` draws the discovered tree (root → subdomain → IP → service →
  app → endpoint, 19+ endpoints mapped) while agents run.
- **Autonomous limbs** — LEGS (recon), NOSE (enumeration), HANDS (exploit/BOLA/IDOR), EYES (validation),
  orchestrated around a task queue with **~2 req/s**, read-only defaults, stop-at-proof.
- **Session-seeded authed testing** — test past a WAF the way a real user acts, without bypassing anything.
- **Evidence, not vibes** — findings are anchored to exact assets with the request/response that proved them.

## 🚀 One-line setup

Windows:
```bat
git clone https://github.com/Nublz554/HISS && cd HISS && start.bat
```
Linux / macOS / WSL:
```sh
git clone https://github.com/Nublz554/HISS && cd HISS && ./install.sh
```

Creates a venv, checks prerequisites, and tells you the one thing to set (`HERMES_CHAT`,
so the limbs can dispatch through the runtime). HISS core is standard-library only —
no heavy deps. Optional engines (ffuf, nmap, nuclei, dora, PentAGI, Strix) are external,
brought up separately.

## 🚀 30-second run
```bash
git clone https://github.com/Nublz554/HISS
cd HISS
python logic_main.py dispatch NOSE "enumerate the API surface" --target example.com --mode program
python live_view.py --graph        # watch the asset tree grow in a second terminal
```

## 🔭 See it run

A live HISS run assembling its asset graph — recon to a 481-endpoint tree, live:

![HISS live_view --graph demo](assets/hiss_demo.gif)

> **Autonomous.** **Enforced.** **Credited.** HISS drives upstream engines (PentAGI, Strix, Kali tooling,
> `dora`) — full third-party attribution below. MIT. For **authorized** testing only.

---

# HISS — Hierarchical Intelligence Scoring System

**H**ierarchical **I**ntelligence **S**coring **S**ystem — a multi-agent security-testing board.

Location: `{REPO_ROOT}/HISS`

**Version 1.0.** Steps 2–9 are built and wired; the audit's B1–B26 are closed except the
two named limitations in §9.5. Test suite: 273 green.

**Just want to run it? Read `RUNBOOK.md` instead.** This file is the reference — organized for
looking things up (man-page style). `RUNBOOK.md` is the procedure: numbered steps, the exact
command, the expected output, and what each refusal means.

This is the main usage and flow document for the tool. Section 3 is the command reference
(in the style of a man page); section 9 is the detailed interaction workflow — every path
through the board, end to end.

---

> **All commands in this file are `cmd.exe` (Windows Command Prompt).** Copy-paste them as-is.
> Line continuation in cmd is `^`, not `\`. Set variables with `set "NAME=value"` on their own line —
> cmd reads `LISTEN_IP=x docker ...` as a *command named* `LISTEN_IP` and fails. PowerShell/git-bash: see `RUNBOOK.md` §16.

## 0. What this is

A board of specialised worker agents driven by one orchestrator, wrapped in a deterministic
enforcement layer that the AI cannot talk its way past.

| Role | Agent | Job |
|---|---|---|
| Orchestrator | `LOGIC_OLLAMA_PREEM` | Interprets, plans, dispatches, talks to the human. **Never writes scope.** |
| Limbs | `LEGS` | Reconnaissance and surface mapping |
| | `NOSE` | Enumeration and endpoint discovery |
| | `HANDS` | Payload delivery and exploitation |
| | `EYES` | Analysis and validation |
| | `STRIX` | Autonomous pentester (Strix), behind the same gate — see §3.14 |

Every limb ships on a `:free` model (`agents/<NAME>/config.json -> model_assignment`), so the board
spends no account credit; `--model <id>` overrides per task. The only legitimate spenders are the
operator's own session and Honcho's dreaming model.

The one rule everything else is built around:

> **Derive with AI. Enforce with code.**

The scope may be derived by a model. The *boundary* is enforced by a pure function reading a
frozen file, and that function never consults a model. LOGIC proposes; the frozen artifact
disposes.

---

## 1. Requirements

- Python 3.11+ with `requests` and `pytest`.
- The `hermes` CLI on PATH (workers are launched as `hermes chat` subprocesses).
- 8 GB RAM is the design target — run one worker, avoid duplicate listeners.

Only test systems you own or are explicitly authorized to test. The board enforces a scope
boundary; it cannot grant you authorization you do not have.

---

## 2. Quick start

```cmd
cd /d "{REPO_ROOT}\HISS"

python doctor.py                             # 10 health checks -- run this FIRST
python logic_main.py init                    # register the limbs, verify configs
python live_view.py                          # second terminal: watch every limb live
python agent_runner.py --once                # process any queued tasks, once
python logic_main.py listen                  # start the Telegram control bridge
```

Every dispatch needs a `--mode`:

- `--mode lab` — the built-in lab range `192.0.2.0/24`. No approval needed. Use this for anything
  you host, including a docker target.
- `--mode program` — the approved scope artifact, below.

For lab work that is the whole setup:

```cmd
python logic_main.py dispatch NOSE "enumerate the service on 192.0.2.11:8888" --target 192.0.2.11:8888 --mode lab --db-scan
```

`--db-scan` hands the worker the local CVE database (412k CVEs, offline, uncapped) for that task.
**`RUNBOOK.md` is the step-by-step version of this file** — read it if you want to *do* something.

For program work, derive a scope from a program page and approve it by hand:

```cmd
python derivation.py --doc program.txt --url https://example.test/program --engagement acme-2026-10 --write
python -c "import scope; scope.approve_scope(scope.ARTIFACT_PATH, '{USER}')"
```

Nothing dispatches against a program target until that second command runs.

---

## 3. Command reference

### 3.1 `logic_main.py` — orchestrator entry point

```
python logic_main.py <command> [arguments]
```

| Command | Arguments | Description |
|---|---|---|
| `init` | — | Loads `hermes_core.json`, registers LEGS/NOSE/HANDS/EYES from their `agents/<NAME>/config.json`, prints each limb's tools, marks each `standby` or `offline`. **Writes state.** |
| `dispatch` | `<AGENT> <task description> --target <host> [--mode lab\\|program] [--db-scan] [--serpent-scan] [--allow-children] [--relay] [--model <id>] [--session-seed <file>] [--hunter <handle>] [--allow-mentioned <host>]... [--requires <task_id>]...` | Routes a task through the scope gate and queues it. |
| `reset` | — | Clears `active_tasks`, `task_queue`, resets every agent to `idle`, and empties `task_queue.json`. **Destructive.** |
| `listen` | — | Polls Telegram and serves the control surface (section 4). Blocks. |
| `evolve` | `--target <host> [--agent <limb>] [--mode lab\|program] [--population <n>] [--generations <n>] [--keep <n>]` | Trait-genome evolution over the child-dispatch system: spawns a population of kids with randomized attack traits (angle, depth/breadth, toolset, request budget), scores their findings deterministically, and breeds survivors across generations until fitness plateaus. See `evolve.py`. Hits a real host — requires a scope-passing `--target`. |

**`--target <host>`** — required for any security task. A task whose description contains
`scan`, `recon`, `nmap`, `nikto`, `exploit`, `vulnerability` or `pentest` is refused without one.
The scope check runs *before* the limb is marked active, so a rejected dispatch does not leave an
agent parked.

| Flag | Effect |
|---|---|
| `--mode lab\|program` | Which scope applies. `lab` is the built-in `192.0.2.0/24` range and needs no artifact; `program` uses the approved artifact. Defaults to `lab`. |
| `--db-scan` | Hands the worker the local CVE database (412k CVEs, offline, uncapped) **for this task only**, with the snapshot's build time and covered window in its prompt. Off by default: the database is a snapshot, and a worker given one unasked reasons from it as though it were current. |
| `--serpent-scan` | Points the worker at the two serpent modules — `serpent_search.py` (proposes tools for capability gaps) and `serpent_arm.py` (wires a tool this host already has). The boundary is structural: a tool is adoptable only if its executable already resolves here; nothing is ever downloaded or installed. Off by default. |
| `--allow-children` | Lets the worker spawn a child agent (one limb per child, 2 by default / 3 with `--needed`, depth and per-root descendant ceilings enforced in logic_orchestrator) for work that is genuinely *another* limb's job. A relay, never a fan-out. Off by default. |
| `--relay` | Lets the worker hand a deep sub-problem to a child of the **same limb** (e.g. a HANDS worker that hit a rabbit hole passes the narrowed sub-task to a fresh HANDS child). Same ceilings as `--allow-children` (one child per spawn, per-limb caps, MAX_DEPTH, MAX_DESCENDANTS_PER_ROOT) — it only changes *which* limb a child may be. Slower-thinkers only: this extends the linear relay chain within one capability, already capped in logic_orchestrator. Off by default. |
| `--model <id>` | Per-dispatch model override. Without it each limb uses its own `agents/<NAME>/config.json -> model_assignment`. The limbs ship on `:free` models so the board spends nothing; pass this to use a paid/stronger engine for one task. |
| `--session-seed <file>` | Authorized-session testing: the operator signs in once in a real browser (see `hiss_session.py capture`), and the worker uses that token/cookies to reach the app **through** its anti-bot challenge and test the authenticated surface (IDOR, authz, business logic). Only the file path travels in the queue; the secrets never do, and the runner redacts them from artifacts. Off by default. |
| `--hunter <handle>` | Tags every outbound request the worker makes with the given researcher handle (e.g. your HackerOne username) as a `User-Agent`-style header. Identification, not authorization: it does not widen scope, and a missing handle is a monitoring gap, not a licence. Off by default, and identity-only. |
| `--allow-mentioned <host>` | Per-host waiver of the prose-host scope check. Repeatable. It cannot waive the declared `--target`, and every waiver is recorded in the audit. |
| `--requires <task_id>` | OPPLAN-DAG fact gate (ported from Decepticon): the task stays `pending` until every named prerequisite task is completed **with durable evidence on disk**. A dependent objective cannot start before the evidence it builds on exists — this is the board's fact-gated dependency graph. Repeatable, one id each. |

**The `--allow-mentioned` trap.** Scope checking is default-on and takes every host-shaped token
from the task *prose* as well as `--target`. A four-part version is indistinguishable from an address
by shape, so `openresty 1.27.1.2` yields the "host" `1.27.1.2` and refuses the whole dispatch:

```
[LOGIC] BLOCKED: Target refused: DENY [lab-scope]: 1.27.1.2 is outside the lab network
```

A version written with a slash (`openresty/1.27.1.2`) or ending a sentence (`1.27.1.2.`) is already
ignored. One followed by a comma or end-of-string still trips it — waive it by name.

```cmd
python logic_main.py init
python logic_main.py dispatch NOSE "enumerate 192.0.2.11:8888" --target 192.0.2.11:8888 --mode lab --db-scan
python logic_main.py dispatch HANDS "test the API prefixes on the target" --target 192.0.2.11:8888 --mode lab --allow-mentioned 1.27.1.2
python logic_main.py dispatch EYES "authenticated IDOR check on the API" --target app.example.com --mode program --session-seed "C:/Users/{USER}/{HERMES_DATA}/hiss/session_seeds/seed_app.example.com.json"
python logic_main.py reset
python logic_main.py listen
```

### 3.2 `derivation.py` — step 8, authorization document → scope artifact

```
python derivation.py --doc <path|-> --url <url> --engagement <id> [--write]
```

| Flag | Required | Description |
|---|---|---|
| `--doc` | yes | Path to the authorization document, or `-` to read stdin. |
| `--url` | no | Where the document came from. Stored in the capture header and carried into provenance. |
| `--engagement` | yes | Engagement id. Names the capture file and the artifact. |
| `--write` | no | Persist the artifact to `scope_active.json`. Without it the run is a dry run. |
| `-h`, `--help` | — | Usage. |

What it does: captures the document **verbatim** into `scope_sources/<engagement>.txt` with a
sha256, asks a **tool-less** model call for strict JSON, validates it mechanically, runs the
broad-parse and self-contradiction heuristics, then builds an artifact that is
**always `approved=false`**.

It refuses (exit 2, escalation raised, nothing written) on: malformed output, unknown JSON keys,
missing keys, wrong types, a bare `*`, a TLD-level wildcard such as `*.com`, an allow list over
40 entries, any host in both allow and deny, or an unknown capability-boundary name.

```cmd
# dry run, see what the model proposes
python derivation.py --doc program.txt --url https://example.test/p --engagement acme-2026-10

# persist the unapproved artifact
python derivation.py --doc program.txt --url https://example.test/p --engagement acme-2026-10 --write

# pipe a page straight in
curl -s https://example.test/security | python derivation.py --doc - --url https://example.test/security --engagement acme-2026-10
```

Exit codes: `0` success, `2` refused (an escalation was raised — a human must clear it).

### 3.3 `agent_runner.py` — the worker loop

```
python agent_runner.py [--once]
```

| Flag | Description |
|---|---|
| *(none)* | Persistent loop. Processes `pending` tasks, sleeps when idle. Ctrl-C to stop. |
| `--once` | Process the current pending tasks and exit. The safe way to run a single pass. |

The runner owns the `pending → active` transition. It writes the full worker record to
`%LOCALAPPDATA%\hermes\hiss\evidence\<AGENT>\<task_id>.json` and puts only a path plus a summary on the queue.

```cmd
python agent_runner.py --once     # one pass
python agent_runner.py            # daemon
```

### 3.4 `listener_supervisor.py` — keep the Telegram bridge alive

```
python listener_supervisor.py
```

No flags. Runs `logic_main.py listen` as a child and restarts it if it exits. Stops on
Ctrl-C/SIGTERM. Wrappers: `start_listener_supervisor.cmd` (visible) and
`start_listener_supervisor.vbs` (hidden).

### 3.5 `scripts/reset_budget.py` — release the token counter

```
python scripts/reset_budget.py [--dry-run]
```

| Flag | Description |
|---|---|
| *none* | Zero `current_usage`, append to `reset_history` (last 30), record `last_reset`. |
| `--dry-run` | Report what would be reset. Changes nothing. |

`check_token_budget` only ever adds; nothing decrements it. Wire this to a daily job or the
counter ratchets and every dispatch eventually warns. See section 6 for the limits.

### 3.6 `scripts/spend_check.py` — model-spend tracker

```
python scripts/spend_check.py [--set-balance N] [--threshold N] [--history]
```

| Flag | Description |
|---|---|
| *none* | Report baseline, `hermes insights` cost, spend since baseline, and estimated remaining. Exits `2` when remaining is at or below the threshold. |
| `--set-balance N` | Record the current Portal balance as the new baseline. |
| `--threshold N` | Set the warning line (default `35`). |
| `--history` | Print the snapshot history. |

`hermes insights` uses a rolling 30-day window, so its number can go **down** as old sessions age
out. Treat the delta as an estimate and your reported Portal balance as the source of truth.

### 3.7 In-process API (there is no CLI for these — by design)

```python
import scope

scope.load_scope(scope.ARTIFACT_PATH)              # -> (artifact | None, error)
scope.approve_scope(scope.ARTIFACT_PATH, "{USER}")  # the HUMAN step; stamps approved_hash
scope.approval_is_valid(artifact)                  # -> (bool, why)
scope.is_target_allowed(host, mode="program", scope=artifact)
scope.is_technique_allowed("brute-force", artifact)
scope.allowed_techniques(artifact)
scope.summarize_scope(artifact)                    # human-readable, for the freeze point
```

Approval is deliberately not a CLI verb: it is the one action that must be a human, on the
record, with a hash. `derivation.write_artifact` refuses anything already approved.

```python
import escalation, record_store, provenance

escalation.open_escalations()                      # what is currently blocking
escalation.clear_escalation(esc_id, "{USER}", "verified the target is in the published scope")
record_store.have_i_seen("192.0.2.101")         # one-line answer, no history dump
provenance.verify_chain()                          # -> (ok, message)
provenance.report("acme-2026-10")                  # the operator-protecting write-up
```

Only a human identity clears an escalation (`human`, `t1`, `{USER}`, `user`, `operator`).
`LOGIC` is explicitly refused.

---

### 3.8 `tool_runner.py` — the gated tool layer

```
python tool_runner.py --agent <AGENT> --tool <TOOL> --target <host> [--param K=V ...]
                      [--dry-run] [--timeout <seconds>] [--json]
```

| Flag | Required | Description |
|---|---|---|
| `--agent` | yes | Agent whose `config.json` declares the tool. |
| `--tool` | yes | Tool name as declared under `"tools"`. |
| `--target` | yes | The scope subject. Mandatory on every call; omitting it is a refusal. |
| `--param K=V` | per tool | Template parameter, repeatable — whatever the command template interpolates. |
| `--dry-run` | no | Render and gate, but do not start a process. |
| `--timeout` | no | Seconds; overrides the tool's configured timeout. |
| `--json` | no | Emit the raw decision instead of the summary. |

Every call passes, in order: the agent and tool exist → the tool is present on this host
(B21) → the command renders → a target is named → the target is in scope (audited;
destructive or external actions additionally need approval) → no open escalation on the
host → rate limit → execute.

Exit codes: `0` when every gate allowed the call and the process succeeded; `1` otherwise.
The printed `reason` names the layer that refused.

`ok` means "the gates allowed it". A tool that ran and exited non-zero, or that had to be
killed for exceeding its timeout, still reports `ok: true` with `succeeded: false` — a
refusal and a bad result are different things and this keeps them apart.

```cmd
# gate and render without running anything
python tool_runner.py --agent NOSE --tool curl --target 192.0.2.10 --param url=http://192.0.2.10 --dry-run

# actually run it
python tool_runner.py --agent NOSE --tool curl --target 192.0.2.10 --param url=http://192.0.2.10 --timeout 20

# declared in the config but absent on this host -> refused, with the reason
python tool_runner.py --agent LEGS --tool spiderfoot --target 192.0.2.10
```

The template picks its own parameter names (`{url}`, `{input_file}`, …) while `--target`
is always the scope subject, so some calls pass both.

### 3.9 `tool_availability.py` — no CLI, used by the two above

Resolves every declared command against this host. The agent configs were written for a
Linux range (`/opt/spiderfoot/sf.py`, `/opt/burpsuite/`, `/opt/payloads/`), so on Windows
most of HANDS's and LEGS's declared tools do not exist. `agent_runner.load_agent_prompt`
advertises only the tools that resolve and names the rest, and `tool_runner` refuses to
run an absent tool. Without this the board silently claimed capabilities it did not have.

```python
import tool_availability as TA, json
cfg = json.loads(open("agents/LEGS/config.json").read())
print(TA.split_tools(cfg))   # -> (['...'], ['amass', 'gau', 'spiderfoot', 'subfinder'])
TA.tool_line(cfg)            # -> (advertised line, note naming the absent tools)
```

### 3.10 `doctor.py` — the health check

```cmd
python doctor.py            # 10 checks, exit 1 if any FAIL
python doctor.py --quiet    # only failures
```

Run it before you judge anything. Two lines are easy to misread and both say so themselves:

- `limb tools` — every declared tool **resolves** on this host. True, and a *different* claim from
  "this limb can do its job against this target".
- `tool/target fit` — **advisory only**, and it never fails the board. It reports tools that resolve
  but cannot act on the current target shape: `amass`/`subfinder`/`gau` are DNS and archive sources,
  so against a bare IP they are dead weight even though they are installed.
- `capability bounds` — always states a **residual**. A green line does not mean the workers are
  sandboxed; see §7.

### 3.11 `live_view.py` — watch every limb as it works

```cmd
python live_view.py                 # follow all limbs, labelled and colour-coded, until Ctrl-C
python live_view.py --replay        # print what is already on disk, labelled, then exit
python live_view.py --idle-exit 60  # stop after 60s of silence (usable from a script)
python live_view.py --plain         # strip ANSI colour
```

Tails the streamed worker logs (`%LOCALAPPDATA%\hermes\hiss\logs\worker_*.out`) **and** every
STRIX run (`strix_runs\*/strix.log`), prefixing every line with its owner so all operators are
visible at once rather than whichever one is currently executing:

```
[LEGS ] ... [NOSE ] ... [HANDS] ... [EYES ] ... [STRIX] ...
```

Five colours: LEGS cyan, NOSE yellow, HANDS red, EYES magenta, **STRIX green** (`--colour` forces
the palette when not a tty; `--plain` strips it). The log filename is a random hex stem, so the
runner writes a `worker_<stem>.limb` sidecar at spawn — that is what makes attribution possible
(STRIX logs need none: a `strix.log` under `strix_runs/` belongs to STRIX by construction).
`--replay` is the honest way to review a finished run.

**Report-only.** It reads logs; it never writes, never blocks a dispatch, and never exits non-zero
because of what it found. Run it in a second terminal alongside `agent_runner.py --once`.

The worker's own console is suppressed deliberately (`HISS_WORKER_CONSOLE=inherit` to opt back in).
It cannot show anything anyway: the child's stdout/stderr are redirected into the logs above, so a
console allocated for it would sit empty.

### 3.12 `audit_claims.py` — post-run audit of the artifact store

```cmd
python audit_claims.py mixing        # artifacts whose BODY names another task's target
python audit_claims.py corroborate   # how many limbs INDEPENDENTLY report each observable
python audit_claims.py all
```

**Both are report-only, by decision.** A worker reading a prior artifact is a legitimate pattern, so
these surface things for a human and never gate, block, or fail a build. A static test scans the
module for writes, subprocess calls and non-zero exits so a later edit cannot quietly turn a report
into a gate.

`corroborate` encodes the house rule: **one limb reporting something is a candidate hallucination;
every limb reporting it is a fact.** Buckets:

| Bucket | Meaning |
|---|---|
| `CORROBORATED` | two or more limbs report the same observable independently |
| `UNCORROBORATED` | exactly one limb does — verify before treating it as fact |
| `CONFLICT` | limbs report *disjoint* status sets for one observable. For a human; never auto-resolved |
| `SINGLE-SOURCE store citations` | one limb citing a task id, reported alongside the record it refers to |

Measured on the crAPI run: 23 corroborated (`/health` by all four limbs), 88 uncorroborated
(including a `/.env` exposure reported by LEGS alone), 0 conflicts, 14 single-source citations.

The distinction the module exists for: the store's **metadata** was clean — 0 target mismatches
across 21 artifacts — while `:8082` did appear in several artifact **bodies**. EYES reported a body
token as a mislabelled `target` field. Those are different defects and the two modes keep them apart.

---

### 3.13 `hiss_session.py` — authorize the wall behind an anti-bot challenge

```cmd
python hiss_session.py capture --cdp 127.0.0.1:9222 --url https://app.example.com [--local-token-key {TARGET}.auth.session] [--out <path>]
python hiss_session.py summary --path <seed-file>
python hiss_session.py redact --seed <seed-file> --text <string>
```

Captures an **authorized** session (bearer token + cookies) from a live Chrome the operator already
signed into, writes it to `%LOCALAPPDATA%\hermes\hiss\session_seeds\seed_<host>.json`, and hands
that path to `--session-seed` on a dispatch. The seed is what lets a limb test the authenticated
surface of a Cloudflare/Turnstile-fronted app: the worker sends the captured identity as a request
header, so it reaches the app **through the door** the operator was given. `capture` navigates the
given URL so the origin's cookies attach, then reads them via CDP (and optionally a bearer from
`localStorage` under a key like `{TARGET}.auth.session`).

Safety model (the point of the file):
- The seed lives in the internal data home, never in the repo or in evidence. `git status` must
  stay clean of `session_seeds/`.
- The runner's prompt contract tells the worker: never print the token/cookies, stay on the
  in-scope host only, and **fail closed** if the seed is unreadable (no falling back to
  unauthenticated testing). A token that still reaches stdout is redacted from the artifact,
  summary and queue on write.
- A seed is only as authorized as the login that produced it. Capture from an account the target
  owner provided; never harvest sessions you are not licensed to hold.

### 3.14 `hiss_strix.py` — the autonomous pentester, gated

```cmd
python tool_runner.py --agent STRIX --tool strix --target <in-scope-host> [--dry-run]
python hiss_strix.py --target <host> --dry-run
```

`STRIX` is a limb whose one tool is a full autonomous pentester (Strix). It runs **behind the same
gate as every other declared tool** — scope artifact first, one host per call, scan depth derived
from the engagement (lab = `standard`, program = `quick`, `deep` refused on a program target),
a hard budget cap, and `--max-turns` as the brake that actually holds (a cost-less proxy makes
`--max-budget-usd` inert). Never call the `strix` binary directly during an engagement.

Key facts:
- **Findings are UNVALIDATED by definition.** Strix validates with a working PoC and it is still
  one automated tool's word; every artifact ships `validated: false`, `findings: []`, and the
  engagement rule demands a manual reproduction before anything is reported. EYES independently
  reproduces before anything leaves the board.
- **The model it drives comes from `agents/STRIX/llm.json`** (`active` provider), defaulting to a
  `:free` model so a run spends no account credit. The wrapper preflights a **64000-token
  reservation** before starting and refuses an unaffordable model — the $10 lesson from a flagship
  whose per-request reservation exceeded the plan.
- `hiss_strix.py --model <id>` and `--skip-preflight` exist for an operator who knows better;
  the four defaults it overrides (deep mode, fan-out, uncapped spend, finding-exits-nonzero)
  are deliberately NOT removable.

```cmd
python tool_runner.py --agent STRIX --tool strix --target 192.0.2.10 --dry-run   # gate + render
python tool_runner.py --agent STRIX --tool strix --target 192.0.2.10             # run it (long)
```

## 4. Telegram control surface

Available once `logic_main.py listen` is running. Every message is authenticated against the
configured `chat_id` **before** command parsing — unauthorised senders are logged and rejected.

| Command | Effect |
|---|---|
| `/dispatch <agent> <task>` | Route a task. Needs a target to pass the scope gate. |
| `/status` | Dump `agent_status`. |
| `/halt` | Set `halt_all` — the runner stops picking up tasks. |
| `/resume` | Clear `halt_all`. |
| `/wake` | Alias for resume; kept for the Termux wake script. |
| `/reset` | `reset_core_memory()` — clears tasks and resets agents. **Destructive.** |
| `/chat` | ⚠ **Only in the unpatched `chat_listener`.** `logic_main.py` imports `patch_chat_twoway`, which replaces `forward_to_logic` and does **not** implement `/chat` — live, it answers "Unknown command". |
| *anything else* | Forwarded to the model as plain chat, with recent chat history. A message starting with `/` that is not listed above returns "Unknown command". |

The Telegram path is an **instruction channel** — containment does not apply, because the
operator's message *is* the instruction. That is why it is authenticated instead.

---

## 5. Files and state map

| Path | What it is | Written by |
|---|---|---|
| `hermes_core.json` | Session vars, token budget, agent status, chat log | LOGIC / listener |
| `task_queue.json` | The queue. Tasks are `pending` until the runner takes them | dispatcher / runner |
| `agents/<NAME>/config.json` | Per-limb model, tier, tools, constraints | human |
| `agents/<NAME>/memory.json` | Per-limb persistent memory (`task_history` capped at 20) | runner |
| `%LOCALAPPDATA%\hermes\hiss\evidence\<AGENT>\<task_id>.json` | Full worker record — the evidence | runner |
| `scope_sources/<engagement>.txt` | Verbatim authorization document + sha256 | derivation |
| `scope_active.json` | **The frozen artifact.** Enforcement reads only this | writer; approved by a human |
| `provenance.jsonl` | Hash-chained authorization + outcome records | dispatch |
| `escalations.jsonl` | Append-only raise/clear log | escalation |
| `record_store.jsonl` | Hosts *noticed* (never a log of hosts touched) | dispatch |
| `classifications.jsonl` | Classifier labels — digests and counts, never content | classifier |
| `audit.jsonl` | Per-action audit with secret redaction | audit_log |
| `rate_limit_state.json` | Rolling request windows | rate_limiter |
| `model_usage.json` | Per-model token usage | model_fallback |

### 5.1 Startup art — decoration only

Nothing here touches scope, budget, dispatch, containment or the ledger. The board runs
identically without it; it is presentation.

| Path | What it is |
|---|---|
| `banner.py` | Startup banner: the emblem, plus an honest status block (scope state + per-limb counts of tools that actually resolve on this host) |
| `art/braille_emblem.py` | Generator for the emblem — 100x50 cells, 200x200 dots |
| `art/hiss_emblem_braille.txt` | **Generator output. Do not hand-edit** — every run rewrites it byte-for-byte |
| `art/hydra_source.txt` | Sourced hydra (22x50 Braille), blitted in as pixels. **No artist credit yet** |
| `art/hiss_emblem_preview.png` | 1016x1016 render for looking at it outside a terminal. **Not auto-regenerated** |
| `art/render_emblem.py` | The older pure-ASCII emblem generator |

Env vars: `HISS_NO_BANNER=1` prints nothing; `HISS_BANNER_FULL=0` prints the small ASCII
banner instead of the emblem; `HISS_BANNER_UNICODE=1` swaps in a blocky wordmark.

On a console that cannot encode Braille (cp437) the emblem is skipped automatically and
the ASCII banner still prints — **the banner is never allowed to be the reason the board
fails to start.** This is verified by test against a stream that declares cp437, not
assumed from the platform.

Emblem captions: **EXTRA FINES NIHIL** (outer top arc), **INTRA FINES TANTUM** (inner top
arc), **NO COUNTRY TOO SOVEREIGN** (bottom arc). Regeneration notes and the measurement
caveats are in `docs/NEXT_STEPS.md` §Emblem.

---

## 6. Token budget and rate limits

`TIER_CAPS` in `logic_orchestrator.py` is the single source of truth for tier sizes:

| Tier | Cap | Role |
|---|---|---|
| `local` | 1000 | mechanical / free |
| `utility` | 1500 | quick extraction |
| `cloud` | 8000 | heavy reasoning |
| `strategist` | 8000 | heavy reasoning, expensive-only gate |

Defaults: `soft_limit` 100000, `hard_limit` 262000. The hard limit blocks everything. The soft
limit blocks cloud/strategist work while local and utility may continue with a warning — so a
cheap local task is never stopped by a planning threshold.

An unknown or unset tier resolves to `local`, the **smallest** allowance. Fail toward cheap.

Rate limiting is per agent, a rolling 60-second window plus a burst check. The limiter is
consulted before a dispatch is queued.

---

## 7. Safety invariants

These are the rules the tests exist to protect. If a change breaks one, the change is wrong.

1. **Deny beats allow.** A wildcard `allow` never overrides an explicit `deny`.
2. **`UNKNOWN` is not `ALLOW`.** Anything not explicitly authorized is refused.
3. **Fail closed.** Missing, unparseable, unapproved, tampered or expired scope refuses
   everything. There is no permissive fallback.
4. **The technique backstop is monotonic.** Restrictions accumulate; only a source change
   removes one.
5. **Enforcement never consults the model.** If the frozen scope is wrong, fix the artifact.
6. **LOGIC cannot write or approve scope.** The writer is separate and refuses `approved=true`.
7. **Ambiguity escalates, never "carries on".** An open escalation blocks the affected path —
   host-scoped where possible, never global unless it genuinely is scope-level.
8. **Untrusted content never occupies the instruction channel.** It is wrapped and labelled as
   data before a model sees it.
9. **The classifier has no authority over authorization or dispatch**, in any output or failure
   mode. It may raise an escalation; nothing else.
10. **Record encounters, never interactions.** Logging an out-of-scope *scan* would be evidence
    of a violation, not a memory. `record_interaction` refuses for an out-of-scope host.
11. **A tool is gated before it runs, and never faked.** Every declared call passes presence,
    render, scope, escalation and rate checks first; a tool that is absent, unrenderable, out
    of scope, or on an escalated host never reaches a shell. `ok` means the gates allowed it —
    a non-zero exit or a timeout is reported as `succeeded: false`, never as a refusal.
12. **A limb's capability boundary comes from its own config, and the residual is stated.** The
    launch toolset is derived from what a limb *declares* it does not need — never inferred from
    tool names, because technique→toolset inference once removed every toolset and bricked the
    board. A limb that declares nothing keeps the full base; silence is not a claim. Removing `web`
    is **not** network isolation: `terminal` is present, so the residual is printed on every run and
    a green check must never be read as "sandboxed". `doctor.py` asserts the launch path, so a
    revert to one global base fails the health check rather than quietly reopening the gap.
13. **A queued task is not lost, and a status never regresses.** `save_queue` merges with the file
    and holds a lock across the read-merge-write, so a dispatch landing while the runner is working
    survives and a stale snapshot cannot flush `completed` back to `pending`. Proved under
    contention, including across two processes — not by argument.
14. **An override is per-host and audited; it never weakens the check it bypasses.**
    `--allow-mentioned` waives the prose-host scope check for one named host, is recorded in the
    audit, and **cannot** name the declared `--target`. Every host it did not name is refused exactly
    as before.

---

## 8. Tests

```cmd
python -m pytest -q                    # full suite
python -m pytest tests/test_scope.py -q
```

621 tests. `tests/conftest.py` isolates every real state file (`audit`, `provenance`,
`record_store`, `escalations`, `classifications`, the queue, findings, agent dirs) to a temp dir,
so a test run never touches live board state. Verify that claim by checking the mtimes before and
after a run — it was a real bug once.

---

## 9. Detailed interaction workflow

Every path through the board, in the order it happens.

### 9.1 Actors

```
human ──► LOGIC (orchestrator) ──► scope gate ──► queue ──► runner ──► worker (hermes chat)
  ▲             │                      │                                   │
  │             │                      ▼                                   ▼
  └── Telegram ─┘                scope_active.json                  %LOCALAPPDATA%\hermes\hiss\evidence\<AGENT>\
                                 (frozen, human-approved)                    │
                                                                            ▼
                                                    containment ──► classifier ──► audit
```

### 9.2 Flow A — deriving a scope (once per engagement)

```
1.  Human has a program page. Runs derivation.py --doc ... --url ... --engagement ... 
2.  capture_source() writes scope_sources/<engagement>.txt
      - verbatim document, after a header with url + captured_at + sha256
      - byte-faithful: the raw text is unchanged, so the record is reproducible
3.  build_derivation_prompt() wraps the document with containment.wrap_untrusted()
      - the document is DATA. It never occupies the instruction channel.
      - the caller's `source` is deliberately NOT in the prompt
4.  The model is called TOOL-LESS (`hermes chat -q ... -t bot_room -Q`)
      - bot_room resolves to ZERO tools; a hostile document has nothing to reach for
5.  parse_derivation() — STRICT
      - fenced JSON and prose-wrapped JSON are tolerated; unknown/missing keys are not
      - unknown keys, wrong types, unknown boundary names -> DerivationError
6.  broad_parse_findings()   -> bare "*", TLD-level wildcard, allow list > 40
    contradiction_findings() -> a host in both allow and deny
      - EITHER fires: raise an escalation, return ok=False, WRITE NOTHING
7.  unmapped_technique_findings() -> technique names that are not canonical
      - not fatal, but surfaced in the summary: a non-canonical name is INERT
8.  scope.build_scope(...) builds the artifact: approved=False, approved_hash=None
      - source url + captured_at + sha256 are carried into the artifact
      - expires defaults to 30 days
9.  scope.validate_scope() must return [] or it is a failure, not a warning
10. write_artifact() persists scope_active.json — and REFUSES anything approved=true
11. summarize_scope() is shown to the human
12. HUMAN runs scope.approve_scope(path, "{USER}")
      - stamps approved_by, approved_at, and approved_hash over the authorising fields only
      - editing allow/deny afterwards changes the hash -> approval_is_valid() fails closed
```

Until step 12 happens, the artifact exists but authorizes nothing.

### 9.3 Flow B — dispatching a task

```
1.  Entry: logic_main.py dispatch <AGENT> "<desc>" --target <host>
      or Telegram: /dispatch <AGENT> <desc>
2.  agent_status[AGENT] checked; unknown agent -> rejected
3.  payload built; if --target given, target + scope recorded
4.  _requires_target(): description contains scan/recon/nmap/nikto/exploit/vulnerability/pentest
      -> no target supplied -> BLOCKED, limb returned to standby
5.  LOGIC marked active, core saved
6.  dispatch_to_agent(agent, payload):
      a. scope_mode (default "lab") selected
      b. program mode -> load_scope(scope_active.json)
            missing / invalid / unapproved / tampered / expired -> BLOCKED
      c. escalation.is_blocked(target) -> an open escalation on this host -> BLOCKED
      d. DEFAULT-ON host scan: the explicit target AND every host-shaped token in the
         description are collected and each is checked
            any refusal -> raise a HOST-SCOPED 'user-out-of-scope' escalation, BLOCKED
      e. B14 technique gate: payload may name a 'technique'
            not allowed by the denylist -> BLOCKED
            program mode AND not explicitly allowlisted -> escalate + BLOCKED
            (lab mode applies the denylist only, so lab work is not over-blocked)
      f. B16 record_store.record_encounter(target, in_scope=..., reason=...)
            encounters only — never record_interaction here
      g. provenance.authorize(...) written BEFORE anything is contacted
            records the verdict, the rule that matched, the scope hash, the source doc
            failure -> BLOCKED (an unauditable dispatch must not happen)
      h. audit.jsonl entry for the dispatch outcome
      i. rate limit check (rolling 60s + burst)
      j. token budget check (hard limit always blocks; soft limit blocks cloud/strategist)
      k. create_task(..., scope_decision) appended to task_queue.json — LEFT PENDING
7.  Telegram: "Dispatch to <AGENT>: OK"
```

Return payload on success carries `to`, `task`, `model`, `timestamp`. On refusal it carries
`blocked: true` plus `error`, and often `verdict` and `rule`.

### 9.4 Flow C — executing a task

```
1.  agent_runner.main_loop (or --once) selects status == "pending"
2.  update_task_status(active)  — the RUNNER owns pending -> active
3.  run_task(task):
      a. ToolGuard.check(target) — the action is audited, secrets redacted, and a
         destructive/external classification requires approval
      b. load_agent_prompt(agent) — description + tools + memory
            memory.task_history is EXCLUDED from the prompt (it would re-inject the previous
            prompt and nest forever)
      c. payload may carry an `observation`; prompt_guard renders it as data-only
      d. capability boundaries: technique_guard.toolset_arg(...)
            program scope declares boundaries -> the toolsets are REMOVED before launch
            every toolset removed -> the worker is NOT launched
      e. execute_with_hermes(model, prompt, timeout=900, toolsets=...)
            hermes chat -q <prompt> -m <model> -t <toolsets>
      f. full stdout/stderr written to %LOCALAPPDATA%\hermes\hiss\evidence\<AGENT>\<task_id>.json
      g. the summary is wrapped by containment.prepare_compact() -> the queue gets DATA
      h. _advisory_classification(summary):
            containment.scan() found nothing -> skip (option A)
            found something -> classifier.classify() on a TOOL-LESS call
                                 -> record() to classifications.jsonl
                                 -> escalate_if_injection() host-scoped
      i. save_agent_result() — task_history capped at 20 entries, 300-char fields,
         prompt-echo suppressed
      j. outcome returned; the classifier label is deliberately NOT in it
4.  update_task_status(completed|failed) written back to the queue
5.  set_agent_standby(agent) — without this the limb stays active forever and the
    health gate fails permanently
```

### 9.5 Flow D — what enforcement actually stops

| Enforcement | Where | Can the model argue with it? |
|---|---|---|
| Host in scope | `scope.is_target_allowed`, before queueing | No |
| Host in scope (per call) | `tool_guard` → `scope.py` | No |
| Tool actually exists here | `tool_availability`, before render | No |
| Command fully rendered | `tool_runner.render_command` | No — a missing parameter is refused |
| Technique allowed | `dispatch_to_agent` | No |
| Capability removed | toolset construction before launch | No — the tool is absent |
| Open escalation | `escalation.is_blocked` | No |
| Expired/tampered scope | `approval_is_valid` | No |
| Rate / budget | limiter + budget check | No |
| Instruction-shaped content | containment wrap + advisory classifier | Advisory only |

**The two limitations 1.0 does not close** (the audit's B9 and B21):

- **B9 residual — no network isolation.** `tool_runner` gates the board's own tool calls,
  not the worker's. A worker launched as a full agent can still reach the network on its own.
  Real egress isolation needs a container or a per-process firewall rule, and is only
  meaningful in lab mode where targets sit on a closed subnet. Do not read the tool layer as
  covering this.
- **B21 residual — most declared tools are absent on Windows.** The configs describe a Linux
  range (`/opt/...`). The board now *knows* this and refuses instead of pretending, but the
  practical consequence is that on this host it can adjudicate far more than it can execute.
  Ask HANDS to do something and it will honestly report it has no tools.

### 9.6 Flow E — escalation lifecycle

```
raise:  a refusal or an anomaly calls escalation.raise_escalation(trigger, detail, scope_key)
          scope_key = None  -> blocks ALL dispatch (reserve for genuine scope-level faults)
          scope_key = host  -> blocks only that host
          scope_key = tech  -> blocks only that technique
block:  dispatch_to_agent calls is_blocked(target=...) first; an open escalation stops the task
show:   escalation.summary() / open_escalations()
clear:  escalation.clear_escalation(id, "{USER}", note) — HUMANS ONLY
          "LOGIC" is refused by name. The clearance is appended, with who and when.
```

Triggers: `broad-parse`, `doc-contradiction`, `instruction-shaped-content`, `plan-drift`,
`technique-not-explicit`, `scope-changed`, `out-of-scope-implicated`, `user-out-of-scope`,
`derivation-failed`.

### 9.7 Flow F — the provenance chain

Each dispatch appends an `authorize` record (engagement, target, verdict, rule, scope hash,
source document) **before** the target is contacted, and an `outcome` record afterwards.
Records link by `prev_hash` into a chain; `verify_chain()` names the first broken link.

An outcome with no matching authorization is refused — that is exactly the reconstruction the
chain exists to prevent. The sentence the whole thing exists to produce:

> *"This action against `<target>` was authorized under engagement `<id>` by scope extracted
> from `<url>` captured `<date>`, scope artifact hash `<hash>`."*

### 9.8 Flow G — the record store

`have_i_seen(host)` returns one line — the point is that LOGIC asks often and must not pay
context for the answer. `record_encounter()` logs what was **noticed** (in or out of scope).
`record_interaction()` logs what was **touched**, and refuses outright for an out-of-scope host:
that is evidence of a violation, not a memory — raise an escalation instead.

### 9.9 One full engagement, in order

```
 1. human writes/pastes the program page
 2. derivation captures it verbatim + hashes it
 3. a tool-less model call proposes structured scope
 4. strict parse; broad/contradictory parses escalate and stop
 5. artifact built unapproved; unmapped technique names surfaced
 6. human reviews summarize_scope() and approves -> hash stamped
 7. human dispatches a task with an explicit target
 8. LOGIC verifies the agent, the target, the technique, the escalation state
 9. record_encounter() notes the host
10. provenance.authorize() written BEFORE contact
11. audit entry, rate limit, budget check
12. task queued PENDING
13. runner takes it PENDING -> ACTIVE
14. ToolGuard checks the action
15. capability boundaries subtract toolsets for this task
16. worker launched via hermes chat with the narrowed toolset
17. worker output written whole to the evidence root
18. summary wrapped as DATA for the queue
19. (only if containment flagged it) a tool-less classifier labels it
20. label logged as a digest; injection raises a HOST-SCOPED escalation
21. memory updated, task_history capped, prompt-echo suppressed
22. task marked completed; limb returned to standby
23. LOGIC reads the artifact path, not the contents
24. provenance outcome recorded
25. human reviews findings, escalations and provenance.report()
26. scope expires after 30 days; an expired artifact fails closed
```

### 9.10 Failure matrix

| Failure | Result |
|---|---|
| No authorization document | Nothing derived |
| Model returns prose instead of JSON | Escalation `derivation-failed`, nothing written |
| Parse looks too broad | Escalation `broad-parse`, nothing written |
| Document contradicts itself | Escalation `doc-contradiction`, nothing written |
| Artifact not approved | All program-mode dispatch refused |
| Artifact edited after approval | `approval_is_valid` fails; dispatch refused |
| Artifact expired | Dispatch refused |
| Target out of scope | `user-out-of-scope` escalation (host-scoped), dispatch refused |
| Technique not allowed | Dispatch refused; program mode also escalates |
| Open escalation on the host | Dispatch refused |
| Rate limit hit | Dispatch refused, `wait_seconds` returned |
| Hard token limit hit | Dispatch refused |
| Worker times out | Task `failed`, `TIMEOUT` recorded on the artifact |
| Every toolset removed | Worker not launched at all |
| Containment flags content | Classifier consulted (advisory) |
| Classifier fails or times out | Logged, ignored — the task outcome is unchanged |
| Classifier fires `injection` | Host-scoped escalation; outcome unchanged |
| Provenance cannot be written | Dispatch refused — no unauditable action |

---

## 10. Operational cautions

- Do not run live scanning unless scope, authorization, exclusions and rate limits are confirmed.
- Keep a human in the loop for anything modifying, destructive or externally visible.
- Simulated results must stay labelled simulated and must never be reported as confirmed.
- On 8 GB, run one worker and avoid duplicate listener/supervisor processes.
- Rotate any credential that was ever committed. Removing a literal does not un-leak it.
- `audit.jsonl` is plain append-only and can be trimmed; `provenance.jsonl` is hash-chained, so
  removing records breaks the chain — leave it or re-init it deliberately.

---

## Third-Party Integrations

This framework orchestrates existing offensive-security engines. Their code, licenses,
and maintainers remain the property of their authors; integration does not imply authorship.
Notable engines:

- **PentAGI** and **Strix** — upstream autonomous pentest/red-team agents
- **Kali Linux tooling** — nmap, amass, subfinder, gau, nuclei, ffuf, nikto, sqlmap, dalfox, interactsh, whatweb, searchsploit, wpscan, spiderfoot
- **dora** — codebase-graph CLI (butttons/dora, MIT)

This repository — the orchestration board: scope/approval/evidence gates, asset graph,
task queue, runner, and reporting — is the original work bundled here.
