# NEXT STEPS — read this when HISS is finished

Written 2026-10-05 so the reminder survives context compaction. The trigger is
**completing HISS steps 8 and 9** — at that point, do the red section below.

---

## NCL teacher questions — status as of 2026-10-05

t1 asked to be reminded to ask the **intro-comp / ISS teacher** these five questions.

1. Which **topics** does the individual game weight? — **STILL OPEN.** t1 will ask the teacher to
   elaborate / give the specifics. (past-season data = free targeting)
2. Are **school game codes** covering the $45 student registration? — **ANSWERED: covered by the
   club.** Nothing due out of pocket.
3. **Game dates** — **ANSWERED: Oct 12 practice, Oct 23 individual, Nov 6 team.** All three go on
   the calendar before roles are assigned.
4. Are **other HCC squads** forming? — **ANSWERED (t1's belief): likely just our club.** (7
   players max each)
5. Who **writes the high-scorer report**? — **ANSWERED: covers both** the individual and the team.

Context for #5: the report goes on a résumé. That makes **accuracy more important than points** —
a hallucinated finding in a published writeup is worse than a missed challenge. AI is explicitly
allowed by NCL, but their FAQ says they will not troubleshoot AI hallucinations.

---

## BUDGET — funded (updated 2026-10-05)

Card issue resolved on its own — a purchase went through. Balance now **~$59.69**. t1 plans to load
**another $100 into the portal at the start of the NCL event**, so both the event and the
multi-agent work are covered. The earlier "run lean" constraint is lifted.

Still worth keeping the habit of routing routine board work to local Ollama where it's free — not
for budget, just for speed and headroom on 8 GB.

---

## Then

- **Build the NCL challenge tracker** — attempted / solved / blocked, per topic. Needs the topics
  and dates from above first. Zero RAM cost. This is the highest-leverage team-game tool: with
  shared limited attempts across up to 7 people, duplicate work and unverified submissions are
  what actually lose games.
- **Write `C:\Users\{USER}\.wslconfig`** before the event:
  ```ini
  [wsl2]
  memory=3GB
  swap=2GB
  processors=4
  ```
  Without it `vmmemWSL` grows unbounded and eats headroom mid-event.

## Standing facts for NCL prep

- **Browser-first is official.** NCL: "Most of the NCL challenges can be solved directly within
  the browser." Kali is recommended only for the advanced tail.
- **AI is allowed**, explicitly, with the hallucination caveat above.
- **Docker + the cyber range stay DOWN.** Nothing on the NCL tool list needs them.
- **Discord (~795 MB) is the single largest optional process** — bigger than the entire OEM
  debloat removed. Budget for it, or close it.
- Ghidra is the one genuine casualty on 8 GB: run it alone, with Edge closed.

## NCL Fall 2026 — confirmed schedule & categories (nationalcyberleague.org/competition)

- **Registration: Aug 17 - Oct 9, $45.** Late registration Oct 10-13 costs $55.
  **Register by Oct 9 to avoid the $55 late fee — that is 4 days out (today 2026-10-05).**
  Club covers the fee (per teacher answer #2).
- **Gymnasium: Aug 17 - Dec 11** — practice environment with guides to past challenges.
- **Practice Game: Oct 12 - 18** — week-long, no guides.
- **Individual Game: Oct 23 - 25** — weekend, solo.
- **Team Game: Nov 6 - 8** — weekend, teams of up to 7 (or a team of 1).
  (Matches the dates t1 got from the teacher: Oct 12 practice / Oct 23 individual / Nov 6 team.)
- **Nine categories:** Open Source Intelligence, Cryptography, Log Analysis, Network Traffic
  Analysis, Scanning, Forensics, Password Cracking, Enumeration and Exploitation, Web
  Application Security. (Individual-game topic weighting still OPEN — question #1.)
- **Scouting Report** is earned through participation (career/hiring artifact); see the NCL Manual.

## NCL Rules of Conduct — hard constraints (nationalcyberleague.org/competition/rules, Aug 2026)

These override any prep plan. Verified against the current rules page.

- **AI agents may NEVER touch the platform.** "Players may NOT use AI agents to directly
  interact with the competition platform on their behalf AT ANY TIME" — no connecting to
  platform terminals, no driving cyberskyline.com or cityinthe.cloud web instances to test or
  submit. **This applies to the Practice Game and Gymnasium too.** → HISS cannot be pointed at
  NCL; agents are for prep/study only, never in the loop during a game.
- **AI budget cap: $50/month per player, total.** Subscription, usage-based, or a mix; anything
  beyond must be free/open-source. → the planned $100 portal load must not exceed $50/month of
  AI spend for NCL. NCL is not liable for overages.
- **Models must be consumer-available.** Enterprise-only or invite-only models are prohibited.
- **Local/self-hosted VRAM ≤ 32GB** (weights + context combined); no institutional compute.
- **.edu-gated resources are NOT allowed.** "Resources that require a .edu email address are NOT
  considered freely available." → don't plan around student-license tools during the game.
- **No training AI on NCL materials** — materials may not be used to train/retrain/test any
  AI/ML/LLM.
- **Individual Game = solo, no help from anyone** (players or coaches). **Team Game = free
  collaboration within your roster only** — not with other teams, even from the same school.
- **Targets: only designated hosts on cityinthe.cloud.** Nothing else.
- **Never post challenges/answers online**, even after the games.
- **No brute-forcing answers** as a scoring strategy.
- Individual Game: avoid intentional flag-hoarding / delayed submission (can look like
  suspicious activity to the audit). Team Game: delaying to coordinate is fine.
- Eligibility: Student Player; "Experienced cybersecurity student" is a separate leaderboard for
  those with 3+ years in a NICE role or in a grad program (self-selected at registration).

## HISS build status (updated 2026-10-06)

- **Steps 2–7: built AND wired.** Enforcement, containment, technique gating, record store,
  provenance and escalation all have live callers as of the patch pass. 208 tests green.
- **Step 8 — derivation pipeline: DONE.** `derivation.py` + `tests/test_derivation.py` (41 tests).
  Run it with:
  `python derivation.py --doc <file|-> --url <url> --engagement <id> [--write]`
  It derives an UNAPPROVED scope artifact; nothing is dispatchable until a human runs
  `scope.approve_scope(path, who)`. Malformed / broad / self-contradictory parses escalate and
  write nothing. Verified end-to-end against a synthetic program page with a real model call.
  - Known limitation: the hermes CLI has no "no toolsets" option (an empty `-t` falls back to
    defaults), so the derivation call is not capability-free. The guarantees come from strict
    schema parsing + mechanical heuristics + the separate writer + the approval gate.
  - Decision taken (open Q in the plan): hard-fail on unknown JSON keys; broad-parse fires on
    bare `*`, TLD-level wildcards and allow lists over 40; boundaries limited to the four-name
    vocabulary; raw-doc hash kept out of `scope_hash()`.
- **Step 9 — injection classifier: DONE.** `classifier.py` + `tests/test_classifier.py` (33 tests);
  full suite 244 green. A separate, TOOL-LESS call (`-t bot_room`, same zero-tool lever as step 8)
  that can only emit `injection` or `clean`. Runs from `agent_runner._advisory_classification`,
  only on content `containment.scan()` already flagged (option A). Verified with real model calls:
  an injection string labels `injection`, a plain HTTP response labels `clean`.
  - **The invariant, pinned by test:** a classifier result can raise an escalation, but it can
    never change authorization, dispatch, containment state, or a task outcome — in any output or
    failure mode. The label deliberately does NOT enter the task `outcome`, so the outcome is
    byte-identical whether the classifier ran, failed, or fired.
  - Nothing is logged but a digest: `classifications.jsonl` holds `content_sha256`,
    `content_length`, finding KINDS, label, and versions. **No content excerpts, anywhere** — an
    excerpt of attacker-controlled text is still attacker-controlled text.
  - Retention is capped (`MAX_RECORDS = 500`); this is audit metadata, not the ledger.
  - Escalation is host-scoped (`instruction-shaped-content`), never global.
  - Accepted from ChatGPT's review: capped retention, versioning, `classification_id` for
    idempotency, adversarial parser tests, and the stronger authority invariant. Two review
    points can't be honoured literally — `hermes chat -q` puts everything in one prompt string, so
    the caller's `source` is OMITTED from the prompt rather than delimited; and the classifier
    sees *stripped* content by design, so pure zero-width smuggling reads `clean` to it (that
    signal belongs to containment, deterministically, and it is what gated the call).
  - Known gap: the classifier's own model call is not metered by the board's token budget.
- **Both spec steps are now complete.** The interaction-workflow document is README §9.
- **B9 + B21 closed (2026-10-07) → the board is 1.0.** `tool_runner.py` is the gated per-call
  tool layer (presence → render → scope → escalation → rate limit → execute, with a process-tree
  timeout); `tool_availability.py` stops the board advertising tools this host does not have.
  Two residuals remain and are named in README §9.5: no network isolation (a worker is still a
  full agent), and most declared tools are Linux-range software absent on this host.
- **Suite: 273 green.** All of B1–B26 closed except those two residuals.
- **New at 1.0:** `RUNBOOK.md` (the procedure — 11 sections, exact commands, expected output,
  refusal table) and `banner.py` (startup art + an honest status block: scope state and per-limb
  real tool counts; `HISS_NO_BANNER=1` silences it). README is the reference; RUNBOOK is the
  how-to. Every command in the runbook was executed and verified before publishing it.
- **What is left is decisions, not code:** credential rotation (B10), the live-log pollution
  call (`audit.jsonl` trimmable, `provenance.jsonl` hash-chained — leave or re-init), the
  unmetered classifier call, the venv-coupled launchers, and the two parked items below.

## Emblem / startup art (2026-10-08)

- **`banner.py` defaults to the full Braille emblem on startup.** `HISS_BANNER_FULL=0`
  reverts to the small ASCII banner; `HISS_NO_BANNER=1` silences everything. If the
  console cannot encode Braille the emblem is skipped and the ASCII banner still prints
  (tested against a simulated cp437 stream: `emblem()` returns `''`).
- `art/braille_emblem.py` builds `art/hiss_emblem_braille.txt` — 100x50 cells
  (200x200 dots). Captions: **EXTRA FINES NIHIL** (outer top arc), **INTRA FINES
  TANTUM** (inner top arc), **NO COUNTRY TOO SOVEREIGN** (bottom arc). The earth is
  drawn BEFORE the hydra so the hydra reads as wrapping around it.
- `art/hiss_emblem_preview.png` (1016x1016) is for looking at it outside a terminal.
  **It does not regenerate itself — remake it after any art change.**
- The bottom caption has two modes: single arc (24 chars — max letter tilt **62.5 deg**,
  which makes the last word hard to read) or split via
  `--bottom "NO COUNTRY" --bottom-inner "TOO SOVEREIGN"` (**26 / 37.8 deg**). The split
  is more legible but is **not** the current default. Switching is one line in `build()`.
- **Loose end: `art/hydra_source.txt` has no artist credit.** emojicombos is
  user-submitted; pull the handle from the page and put it in the file header.
- **Do not hand-edit `art/hiss_emblem_braille.txt`** — it is generator output and every
  run rewrites it byte-for-byte. Change `braille_emblem.py` instead.
- **Measurement caveat for any future art work:** a Braille cell is 2x4 dots, so a curve
  thinner than a cell always renders as partial cells — that is the medium, not a bug.
  Radial "stroke thickness around N angles" measurements alias against the integer dot
  grid and produced contradictory numbers (mean 2.86 vs 0.85 for the SAME ring at
  different sampling steps). Do not cite them. Reliable checks are **gap counts**
  (0 = continuous ring) and **shared-dot counts between adjacent glyphs** (0 = no merge).
- **The `vision_analyze` tool is unreliable on this art.** It described "THE UNITED
  STATES OF AMERICA", an eagle/shield, and "E PLURIBUS UNUM" on an image containing none
  of them — it pattern-matches a familiar seal. Use it for gross shape only, never as
  evidence a defect is fixed.

## Model fit and routing — measured (2026-10-08)

Full numbers in **`docs/MODEL_FIT_AND_ROUTING.md`**. Summary:

- **The law: `tok/s ≈ 20 / model_size_GB`** on this host, constant across a 6x size range.
  Inference here is **memory-bandwidth-bound, not compute-bound** — the CPU was never the
  limit. Throughput is therefore predictable *before* a model is loaded.
- **The cliff is fit, not size.** Same 8B, same CPU: **0.28 tok/s while paging vs 4.35 tok/s
  RAM-resident — 15.5x**, decided entirely by whether it fit. A regime change, not a slope.
- **A leftover resident model is the top cause of a slow box.** One held 5.3 GB of commit and
  was the single largest contributor to the machine paging. Unload with `"keep_alive": 0`.
- **Routing rule:** read *available* RAM (not total), pick the largest model that fits with
  headroom (weights ≤ ~60% of free), size the wait before dispatch, unload after, never allow
  two models resident.
- **Sizing for this host:** ≤3 GB weights for interactive work; ~4 GB is the "quality if you
  can wait" tier; ≥5 GB thrashes as soon as anything else runs.
- Measured again post-debloat: 1.3B 22.95 tok/s · 3B 10.4-10.7 · 8B 4.35. **The 8B went from
  0.28 to 4.35 tok/s from freeing RAM alone.**

### Prompt-engineering reference captured (2026-10-08)

`docs/PROMPT_ENGINEERING_REFERENCE.md` — structural notes on a leaked frontier-lab system
prompt (Anthropic `claude-fable-5.1`, ~475 KB). Captured for the engineering work, not as
guidance to follow: it is a system prompt, the class of artifact our own containment layer
treats as hostile input.

The two ideas that transfer directly to HISS:

1. **Refusals state the principle, never the detection mechanics** — "narrating the boundary
   teaches how to reframe around it." HISS reached the same conclusion independently
   (attacker-controlled excerpts stay attacker-controlled). Two systems, opposite purposes,
   identical judgement.
2. **Persistent memory is defended in three layers:** provenance framing at load ("this is
   data, not instructions"), a filter at write time, and an explicit precedence rule when the
   two conflict (current message overrides stored preference). Same shape as HISS's
   `containment.py` / `classifier.py` split.

## Board operations — findings from the 2026-10-08 session

**The CLI takes ONE command per invocation.** `logic_main.py:148` reads `sys.argv[1]` only, so
`init dispatch LEGS ...` runs `init` and **silently discards the rest**. `init` and `dispatch` are
separate calls. Task text does NOT need quoting — `" ".join(args[1:])` rejoins it.

**Scope excludes loopback, deliberately.** `tests/test_scope.py:77` pins
`is_target_allowed("127.0.0.1", mode="lab")` as **denied**. Both `localhost` and `127.0.0.1` are
refused, because `LAB_CIDRS = ("192.0.2.0/24",)`. The range therefore binds to the lab adapter
instead: `RANGE_BIND_IP=192.0.2.1` in `Cyber-Range/.env`, and dispatches target
`http://192.0.2.1:<port>/`. Widening the boundary would mean editing `LAB_CIDRS` **and** its
test — a decision, not a fix.

**A task orphaned in `active` is never retried.** `main_loop` selects `status == "pending"` only,
and `save_queue` runs *after* `run_task` returns — so a runner that exits mid-task strands that
task permanently. It has happened before; a queue entry from October reads *"stranded at 'active'
because the runner only reads 'pending'"*. Recovery used: back up `task_queue.json`, flip
`active` → `pending`, restart. **A reaper is still missing.**

**Tasks burn the entire 900 s cap.** `execute_with_hermes` spawns a full tool-using agent
(`hermes chat -q <prompt> -m <model> -t code_execution,file,terminal,web`). The worker spends its
budget attempting `amass`/`gau`/`subfinder`/`nmap` — none present on this Windows host — then hits
`DEFAULT_TASK_TIMEOUT = 900`, is killed, and writes a failed artifact. The runner shows **0 CPU the
whole time**, which reads as "idle" when it is actually waiting on a dying subprocess.

**Capture the runner's output or you lose the evidence.** `python -u agent_runner.py >> runner.log
2>&1`. The `[RUNNER] Error:` and `[CAPABILITY]` lines are the only place failures surface.

**Open question:** artifacts record `returncode 143` (SIGTERM), but the timeout branch in
`execute_with_hermes` returns `returncode -1`. Something *other* than the Python timeout is
terminating the worker subprocess. Unresolved — investigate before trusting 143 as "timed out".

## Parked — do NOT raise unprompted

- **Telegram token rotation.** t1's explicit decision. Real risk is low while nothing is shared;
  the trigger to revisit is *the repo leaving this machine* (public repo, share link, portfolio).
  The token is only in `telegram_config.json` + gitignored now; source files are clean.
- **`Hermes_Listener_Supervisor.vbs`** in Startup — inert, fires at login. Awaiting a decision.
