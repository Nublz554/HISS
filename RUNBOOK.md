# HISS RUNBOOK

**Every command below is `cmd.exe` (Windows Command Prompt).** Copy-paste each block as-is.

- Line continuation in cmd is `^`, **not** `\`.
- Environment variables are `set "NAME=value"` on their own line, **never** `NAME=value command`.
  cmd reads `LISTEN_IP=... docker ...` as a command *called* `LISTEN_IP` and fails.
- Variables read as `%LOCALAPPDATA%`, not `$LOCALAPPDATA`.

PowerShell and git-bash equivalents are in §16. **This is the procedure; `README.md` is the
reference.** Read this top to bottom and stop when you've done the thing.

Last corrected against the working tree: the crAPI end-to-end run. Every command was run.

---

## Before anything

```cmd
cd /d "{REPO_ROOT}\HISS"
```

Two things must be true, or nothing else works:

1. **Use the right interpreter.** The board needs `requests` and `pytest`, which live in the Hermes
   venv. If `python` alone isn't that one, use the full path:
   ```cmd
   "C:\Users\{USER}\{HERMES_DATA}\hermes-agent\venv\Scripts\python.exe" logic_main.py init
   ```
2. **`hermes` must be on PATH.** The board shells out to `hermes chat` to run its workers. Check with
   `where hermes` — it must print a path.

Silence the banner when scripting (note: `set` on its own line):

```cmd
set "HISS_NO_BANNER=1"
python logic_main.py init
```

---

## 0. Health check first

```cmd
python doctor.py
```

Ten checks, all must read `[ok]`. Only failures:

```cmd
python doctor.py --quiet
```

Three lines are easy to misread and each says so itself:

- `limb tools` — every declared tool **resolves** on this host. True, and a *different* claim from
  "this limb can do its job against this target".
- `tool/target fit` — **advisory only**, never fails the board. Reports tools that resolve but cannot
  act on the current target shape: `amass`/`subfinder`/`gau` are DNS and archive sources, so against
  a bare IP they are dead weight even though they are installed.
- `capability bounds` — always states a **residual**. A green line does **not** mean the workers are
  sandboxed; `terminal` is present, so the network is reachable through the shell.

---

## 1. Start the board

```cmd
python logic_main.py init
```

The `limbs` line is `usable/declared` tools on this machine. A limb showing fewer usable than
declared is normal — see §0 and §14.

---

## 2. Pick a mode — do this before anything else

Every dispatch takes `--mode`. Getting it wrong is the most common refusal.

| Mode | Scope | When |
|---|---|---|
| `--mode lab` | the built-in lab range `192.0.2.0/24` | anything you host. **No approval needed.** |
| `--mode program` | the approved scope artifact | a real engagement, after §3–§5 |

Ask the real gate whether a host is reachable — don't guess:

```cmd
python -c "import scope; print(scope.is_target_allowed('192.0.2.1:8888', mode='lab'))"
```

A docker target bound to `127.0.0.1` is **invisible** to the board. Inside the lab range is the rule.

---

## 3–5. Program mode only: derive, write, approve a scope

Skip to §6 for lab work.

```cmd
python derivation.py --doc program.txt --url "https://example.test/program" --engagement acme-2026-10
```

Nothing is written without `--write`. Read the summary first. Exit `2` means refused and **nothing
was written** — that is the point. The message names the trigger (`broad-parse`,
`doc-contradiction`, `derivation-failed`).

```cmd
python derivation.py --doc program.txt --url "https://example.test/program" --engagement acme-2026-10 --write
python -c "import scope; scope.approve_scope(scope.ARTIFACT_PATH, 't1')"
```

The artifact is **always written unapproved**. There is deliberately no CLI verb for approval — you
approve it with the second command. Approval stamps a hash over the authorising fields; editing
`allow`/`deny` afterwards breaks the hash and everything fails closed.

---

## 6. Bring up a lab target (optional)

Only if you're testing against a local app rather than a program. This part is Docker, not HISS.

```cmd
cd /d {REPO_ROOT}\crapi\deploy\docker
```

**Set the bind address on its own line, then run compose.** The `LISTEN_IP` setting is what makes the
target visible to the board, and cmd cannot take it as a command prefix:

```cmd
set "LISTEN_IP=192.0.2.1"
docker compose -f docker-compose.yml -f docker-compose.minimal.yml -f docker-compose.lab.yml up -d
```

All three `-f` files are required. Without `docker-compose.lab.yml` crapi-web gets a degenerate port
binding, exits cleanly after a few seconds, and nginx reports `host not found in upstream
"crapi-community"` — which looks like a DNS oddity and is actually a networking failure.

Confirm it is up **on the lab address**, not on localhost:

```cmd
curl -s -o NUL -w "%{http_code}\n" http://192.0.2.1:8888/
netstat -ano | findstr ":8888"
```

Expect `200`, and a `LISTENING` line showing `192.0.2.1:8888`. If netstat shows `127.0.0.1:8888`,
the board will refuse the dispatch — that is by design, not a bug.

Free the RAM afterwards (a 10-container target on 8GB is tight):

```cmd
docker compose -p honcho-local stop
docker compose -f docker-compose.yml -f docker-compose.minimal.yml -f docker-compose.lab.yml down
```

---

## 7. Dispatch a task

One line — cmd wraps badly if you continue lines, so keep it whole:

```cmd
python logic_main.py dispatch NOSE "enumerate the service on 192.0.2.1:8888" --target 192.0.2.1:8888 --mode lab --db-scan
```

**Success looks like:** `[LOGIC] Task dispatched to NOSE (scope mode: lab)`

Any security task (`scan`, `recon`, `nmap`, `nikto`, `exploit`, `vulnerability`, `pentest`)
**requires** `--target`; omitting it is refused before anything is queued.

| Flag | What it does |
|---|---|
| `--db-scan` | hands the worker the local CVE database (412k CVEs, offline) for **this task only** |
| `--allow-mentioned <host>` | per-host waiver of the prose-host scope check. Repeatable. See the trap |

**The trap this exists for.** Every host-shaped token in your task *prose* is scope-checked, so the
`1.27.1.2` in `openresty 1.27.1.2` is read as a host, denied, and the **whole dispatch is refused**:

```
[LOGIC] BLOCKED: Target refused: DENY [lab-scope]: 1.27.1.2 is outside the lab network
```

- a version **written with a slash** (`openresty/1.27.1.2`) or ending a sentence (`1.27.1.2.`) is
  already ignored;
- one followed by a comma or end-of-string still trips it. Waive it by name:
  ```cmd
  python logic_main.py dispatch HANDS "test the API prefixes on the target" --target 192.0.2.1:8888 --mode lab --allow-mentioned 1.27.1.2
  ```

It waives **only that host**, is recorded in the audit, and cannot waive the declared `--target`.

---

## 8. Watch it work — second window

Open a **second** Command Prompt, `cd /d "{REPO_ROOT}\HISS"`, then:

```cmd
python live_view.py
```

Every limb, labelled and colour-coded, as it works:

```
[LEGS ] ... [NOSE ] ... [HANDS] ... [EYES ] ...
```

Other modes:

```cmd
python live_view.py --replay
python live_view.py --idle-exit 60
python live_view.py --plain
```

`--replay` prints what is already on disk, labelled, and exits — the honest way to review a finished
run. Run it **alongside** §9, not instead of it.

### Seeing the actual COMMANDS, not just activity

The plain view tails the worker's log, and that log only contains `hermes chat`'s **collapsed activity
lines** — `exec from hermes_tools import terminal  100.7s`. The command text and the response never
reach it: the worker's stdout is redirected to a file, and hermes not being on a terminal prints one
summary line per tool call.

Both *are* recorded in the session transcript, so ask for them:

```cmd
python live_view.py --tools
```

```
[NOSE ] CMD   curl -s -i -m 8 http://192.0.2.1:8888/ | head -50
[NOSE ] RES   HTTP/1.1 200 OK / Server: openresty/1.27.1.2 ...
[NOSE ] CMD   nmap -sV -Pn -p 8888 --version-all -T4 192.0.2.1
[NOSE ] CMD   ffuf -u http://192.0.2.1:8888/FUZZ -w .../raft-small-directories.txt
[NOSE ] SAY   crAPI confirmed behind openresty. Querying the CVE database.
```

Filtered on purpose: one line per command, one trimmed excerpt per response, and the limb's own
reasoning as `SAY`. The full output stays in the transcript.

`python live_view.py --tools --replay` reviews a finished run the same way.

**The two modes answer different questions — both are useful together:**

| Command | Answers |
|---|---|
| `python live_view.py` | is the limb working? (all limbs, live) |
| `python live_view.py --tools` | what did it actually run, and what came back? |

---

## 8b. Stopping a run early

**Ctrl-C in the window running `agent_runner.py --once`. That one window is the only one that
matters.** The worker is its child, so stopping the runner stops the worker.

- **Do not bother Ctrl-C-ing the `live_view.py` windows.** They only read; stopping them stops
  *viewing*, never the worker. If a view is open when a limb finishes it just sits there, which is
  why `--idle-exit` exists.
- **If Ctrl-C doesn't take**, in order: `Ctrl+Break` (Ctrl+Pause — a stronger signal than Ctrl-C), then
  from *any* window kill the worker by PID:
  ```cmd
  tasklist | findstr /I "hermes"
  taskkill /F /PID <worker-pid>
  ```
  Killing the worker is enough — the runner notices the child is gone, records the task as failed,
  and exits on its own.
- **Closing the window is the worst option**: it can leave the worker running with nothing reporting
  it. Prefer `taskkill`.
- **Stopping early is reported honestly.** The task lands as `failed`, not as a silent success, and
  the partial output is already on disk because it was streamed there as it ran (see §10).

A worker has its own ceiling regardless (§9), so a hung limb eventually stops by itself — but a
30-minute timeout is a long time to be paying for a run you already know is wrong.

---

## 9. Run the queued task

Back in the first window:

```cmd
python agent_runner.py --once
```

Processes pending tasks in order and exits. A limb's own ceiling applies (NOSE 1800s, HANDS 1200s,
LEGS 1800s, EYES 900s).

**Dispatch while this is running and the task can be LOST.** The queue now merges and locks, so an
append survives, but the habit is still: **dispatch, then run — not both at once.**

---

## 10. Read the evidence

The queue holds a *path*, not the content. Evidence lives **outside the repo**, deliberately:

```cmd
dir "%LOCALAPPDATA%\hermes\hiss\evidence\NOSE"
dir "%LOCALAPPDATA%\hermes\hiss\logs"
```

The newest worker record — status, model, returncode, and the log path:

```cmd
python -c "import json,glob,os; d=sorted(glob.glob(os.path.expandvars(r'%LOCALAPPDATA%\hermes\hiss\evidence\NOSE\*.json')))[-1]; r=json.load(open(d)); print(r['status'], r['returncode'], r['log_path'])"
```

`%LOCALAPPDATA%` is expanded by cmd before Python sees it, which is why it works with no `$`.

There is a stale empty `findings\` directory in the repo. It is legacy; **nothing writes to it.**

---

## 11. Check the record

```cmd
python -c "import provenance; print(provenance.verify_chain())"
```

Returns `(ok, message)` and names the first broken link:

> *This action against `<target>` was authorized under engagement `<id>` by scope extracted from
> `<url>` captured `<date>`, scope artifact hash `<hash>`.*

---

## 12. Audit the run

Two report-only scans over the artifact store. **They never gate, block, or fail anything** — a
worker reading a prior artifact is legitimate, so these surface things for you to judge.

```cmd
python audit_claims.py all
```

Or one at a time:

```cmd
python audit_claims.py mixing
python audit_claims.py corroborate
```

`corroborate` is the one to read. It encodes the house rule: **one limb reporting something is a
candidate hallucination; every limb reporting it is a fact.** Buckets are `CORROBORATED`,
`UNCORROBORATED`, `CONFLICT` (limbs disagree — for a human, never auto-resolved), and
`SINGLE-SOURCE store citations`.

Measured on the crAPI run: 23 corroborated (`/health` by all four limbs), 88 uncorroborated
(including a `/.env` exposure reported by LEGS alone — single-source, so verify it before calling it
fact), 0 conflicts, 14 single-source citations.

---

## 13. When it refuses — what it means

Every gate names itself. Nothing fails silently. A refusal naming a host is usually §2 (wrong mode)
or the §7 trap.

| Refusal text | Layer | What to do |
|---|---|---|
| `... is outside the lab network` | scope | Wrong `--mode`, or a version string in the prose — §7 |
| `Target refused: DENY` | scope | The host isn't in the approved artifact, or it's expired/tampered |
| `NOTHING IS DISPATCHABLE` | scope | No approved artifact. §3–§5. |
| `tool 'X' is not available on this host` | tool layer | Not installed here. §14. |
| `missing parameters: X` | render | A command template needs a parameter you didn't pass. Fails closed on purpose. |
| `a target is required for every tool call` | render | Add `--target` |
| `open escalation on <host>` | escalation | Something is unresolved on that host — clear it below |
| `rate limited: BURST_RPS_EXCEEDED` | limiter | Wait ~1s and retry |

```cmd
python -c "import escalation; print(escalation.summary())"
python -c "import escalation; print(escalation.open_escalations()[0].describe())"
```

Clear one — only a human identity works (`t1`, `{USER}`, `user`, `operator`; `LOGIC` is refused by
name):

```cmd
python -c "import escalation; escalation.clear_escalation('<id>', 't1', 'checked, target is in scope')"
```

---

## 14. Running a single tool directly

Gate and render, run nothing:

```cmd
python tool_runner.py --agent NOSE --tool curl --target 192.0.2.10 --param url=http://192.0.2.10 --dry-run
```

Actually run it:

```cmd
python tool_runner.py --agent NOSE --tool curl --target 192.0.2.10 --param url=http://192.0.2.10 --timeout 20
```

`--target` is always the scope subject; `--param` fills whatever the template interpolates. Exit `0`
means allowed *and* succeeded.

---

## 15. Limits on this machine — read before you judge a failure

- **Tools resolve, but may not fit the target.** The shelf at `C:\Users\{USER}\tools\bin` holds
  the real binaries and `doctor.py` confirms every declared tool resolves. What it cannot tell you is
  whether the tool suits the target *shape*: `amass`/`subfinder`/`gau` are DNS/archive sources and do
  nothing useful against a bare IP. `tool/target fit` reports that, advisory.
- **No network isolation.** `terminal` is present in every limb that does not declare otherwise, so a
  worker can reach the network through the shell regardless of which toolsets were removed. Keep
  everything inside the lab.
- **RAM is the binding constraint** (8GB host). A 10-container lab target leaves roughly 300–800MB
  free. The *controlling* stack and Docker Desktop dominate — honcho and crAPI do not comfortably
  coexist.
- **`hermes insights` is a 30-day rolling estimate.** Treat it as a floor, not a total.

---

## 16. PowerShell / git-bash equivalents

Only if you prefer those shells. The cmd commands above are the supported path.

| Task | PowerShell | git-bash |
|---|---|---|
| Go to the board | `cd {REPO_ROOT}\HISS` | `cd /c/hiss/HISS` |
| Set a variable | `$env:LISTEN_IP = "192.0.2.1"` | `export LISTEN_IP=192.0.2.1` |
| One-shot variable | `$env:X="v"; command` | `X=v command` |
| Local app data | `$env:LOCALAPPDATA` | `$LOCALAPPDATA` |
| List a directory | `Get-ChildItem $env:LOCALAPPDATA\hermes\hiss\evidence\NOSE` | `ls "$LOCALAPPDATA/hermes/hiss/evidence/NOSE"` |
| Continue a line | backtick `` ` `` | backslash `\` |

---

## 17. The cheat sheet

```cmd
cd /d "{REPO_ROOT}\HISS"
python doctor.py

REM second window:
python live_view.py
python live_view.py --tools

REM stopping early: Ctrl-C in the agent_runner window. If it will not take:
REM   tasklist | findstr /I "hermes"   then   taskkill /F /PID <worker-pid>

python logic_main.py dispatch NOSE "enumerate the service on 192.0.2.1:8888" --target 192.0.2.1:8888 --mode lab --db-scan
python agent_runner.py --once

REM evidence is OUTSIDE the repo:
REM   %LOCALAPPDATA%\hermes\hiss\evidence\<AGENT>\<task_id>.json   the worker record
REM   %LOCALAPPDATA%\hermes\hiss\logs\worker_*.out                  the streamed output

python audit_claims.py all
python -c "import provenance; print(provenance.verify_chain())"
python -c "import escalation; print(escalation.summary())"
```

**In order, once:** `doctor` → (`derivation` → `approve`, program mode only) → `dispatch` →
`agent_runner --once` → read the evidence → `audit_claims`. That's a complete engagement.
