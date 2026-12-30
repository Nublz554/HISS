#!/usr/bin/env python3
"""Live view of every limb's worker output. Makes all four limbs visible at once.

    python live_view.py              # follow output as it arrives, until Ctrl-C
    python live_view.py --replay     # print what is already on disk, labelled, then exit
    python live_view.py --idle-exit 20   # stop after 20s with no new output

WHY THIS EXISTS
The operator watched a console during the first full-pipeline run and asked to keep that: "i like
seeing each limb working, please make all limbs visible". What he saw was incidental --
`subprocess.run` was called with no console flags, so Windows allocated one for the child by
accident. It had three problems that this replaces:

  * it showed ONE limb (whichever was executing), never all of them;
  * it died with that worker;
  * a run driven by a backgrounded `agent_runner.py --once` produced no console at all -- and that
    is how runs are normally driven.

A child console cannot be made to show anything anyway: its stdout/stderr are redirected into the D1
log files, so the console would be empty. One stream cannot be in a file and on a console at once
without a tee. So this tails the files those workers already write.

LABELLING
Log filenames are a random hex stem and carry no limb identity, so the runner writes a
`worker_<stem>.limb` sidecar at spawn. Without it this view could show activity but not attribute it,
and an unattributed live feed is worse than none.

REPORT-ONLY. It reads logs; it never writes, never blocks a dispatch, and never exits non-zero
because of what it found.
"""
from __future__ import annotations

import os
import pathlib
import re
import sqlite3
import sys
import textwrap
import time

LOG_DIR = pathlib.Path(os.environ.get("LOCALAPPDATA", "")) / "hermes" / "hiss" / "logs"
#: Asset graph store root (must mirror asset_model.engagement_root).
ASSET_ROOT = pathlib.Path(os.environ.get("LOCALAPPDATA", "")) / "hermes" / "hiss" / "assets"
#: Where a worker's REAL tool activity lives. `hermes chat`'s stdout only carries collapsed activity
#: lines when it is not on a terminal -- `exec from hermes_tools import terminal  100.7s` -- so the
#: commands and their responses have to come from the session transcript instead.
SESSION_DB = pathlib.Path(os.environ.get("LOCALAPPDATA", "")) / "hermes" / "state.db"
ANSI = re.compile(r"\x1b\[[0-9;]*m")

#: Must equal `agent_runner.ABORT_SENTINEL`; a test asserts they agree, because a sentinel written
#: to one path and checked at another is a stop button that does nothing.
ABORT_SENTINEL = pathlib.Path(__file__).resolve().parent / ".abort"

CMD_W = 150          # how much of a command to show
OUT_W = 220          # how much of a response to show

#: One colour per limb so a glance attributes a line. Plain fallback when not a tty.
COLOURS = {"LEGS": "36", "NOSE": "33", "HANDS": "31", "EYES": "35", "STRIX": "32",
           "PENTAGI": "34"}
FALLBACK_COLOUR = "37"

#: STRIX runs write their own log (strix_runs/<host>_<id>/strix.log) and are NOT
#: dispatched through agent_runner, so they never get a worker_*.out or a .limb sidecar.
#: live_view must look for them separately and label them STRIX; otherwise the one
#: operator that fans out (a full autonomous pentester) is invisible on the live view.
STRIX_RUN_DIR = pathlib.Path(__file__).resolve().parent / "strix_runs"

#: PENTAGI runs are the same shape of problem, one stage further on: hiss_pentagi.py drives a
#: flow on the local PentAGI stack over its HTTP API, so there is no worker process and no
#: stdout log either. The wrapper writes its own tail-able line log at
#: pentagi_runs/flow-<id>/flow.log -- status, task titles as they appear, then the FINDING
#: lines it parsed -- and this view reads it so the exploitation stage is visible beside the
#: limbs instead of being a black box an operator can only see afterwards.
PENTAGI_RUN_DIR = pathlib.Path(__file__).resolve().parent / "pentagi_runs"


def limb_of(out_path: pathlib.Path) -> str:
    """The limb that wrote this log, from the sidecar the runner writes at spawn."""
    # A strix_runs/<host>_<id>/strix.log belongs to STRIX by construction.
    if out_path.name == "strix.log" and STRIX_RUN_DIR in out_path.parents:
        return "STRIX"
    # A pentagi_runs/flow-<id>/flow.log belongs to PENTAGI by construction.
    if out_path.name == "flow.log" and PENTAGI_RUN_DIR in out_path.parents:
        return "PENTAGI"
    side = out_path.with_suffix(".limb")
    try:
        return side.read_text(encoding="utf-8").strip() or "?"
    except OSError:
        return "?"


def discover():
    """Every worker log on disk, oldest first."""
    out = []
    if LOG_DIR.is_dir():
        out.extend(LOG_DIR.glob("worker_*.out"))
    # STRIX logs live under strix_runs/<host>_<id>/strix.log and carry no limb sidecar,
    # but they belong on the same live view -- an autonomous pentester mid-run must be
    # visible with the limbs it works beside. Discovered separately and labelled STRIX.
    if STRIX_RUN_DIR.is_dir():
        out.extend(STRIX_RUN_DIR.glob("*/strix.log"))
    # PENTAGI flows, same reasoning: no worker process, no sidecar, still work in progress.
    if PENTAGI_RUN_DIR.is_dir():
        out.extend(PENTAGI_RUN_DIR.glob("*/flow.log"))
    return sorted(out, key=lambda p: p.stat().st_mtime)


def _emit(lines, limb, colour, colour_on):
    for line in lines:
        text = line.rstrip("\r\n")
        if not colour_on:
            text = ANSI.sub("", text)
            print("[%-5s] %s" % (limb, text))
            continue
        print("\033[%sm[%-5s]\033[0m %s" % (COLOURS.get(limb, FALLBACK_COLOUR), limb, text))
    sys.stdout.flush()


def _tail_from(path, offset, colour_on):
    """Print whatever is new in `path` past `offset`. Returns the new offset.

    Reads with errors='replace' because a worker's output is arbitrary bytes and a decode error
    mid-run must not kill the view -- half a line is still evidence.
    """
    try:
        size = path.stat().st_size
    except OSError:
        return offset
    if size <= offset:
        return offset                      # nothing new, or the file was replaced
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            f.seek(offset)
            chunk = f.read()
    except OSError:
        return offset
    if chunk:
        _emit(chunk.splitlines(keepends=True), limb_of(path),
              COLOURS.get(limb_of(path)), colour_on)
    return size


def replay(colour_on=False):
    n = 0
    for path in discover():
        n += _tail_from(path, 0, colour_on)
    return n


def follow(idle_exit=None, colour_on=False, poll=0.4):
    """Announce only what STARTS while watching; tail only what GROWS.

    The logs directory accumulates over time -- it holds hundreds of files, including zero-byte
    leftovers from failed runs. Announcing every file present at startup buries the live work under
    stale lines, which is precisely what this view exists to prevent.

    So: a file already on disk is not announced (it was not started while watching), and a file that
    never grows is never printed. A worker that was already running still shows up, because its
    output grows and each new line is labelled.
    """
    offsets = {path: path.stat().st_size for path in discover() if path.stat().st_size}
    seen = set()
    last_output = time.time()
    while True:
        for path in discover():
            if path not in offsets:
                offsets[path] = 0
                if path not in seen:
                    seen.add(path)
                    # Announced the moment its log appears, so a quiet worker is visibly present
                    # rather than indistinguishable from one that never started.
                    _emit(["--- started (%s) ---" % path.name], limb_of(path),
                          COLOURS.get(limb_of(path)), colour_on)
            before = offsets[path]
            offsets[path] = _tail_from(path, before, colour_on)
            if offsets[path] != before:
                last_output = time.time()
        if idle_exit is not None and (time.time() - last_output) > idle_exit:
            return 0
        time.sleep(poll)


def abort(clear=False, colour_on=False):
    """Stop the board. The ONE thing in this module that acts rather than reports.

    Killing workers is not enough when something is restarting the board -- replacements respawn
    and keep spending, which is exactly what happened (5 killed, 4 back inside 30s, with no
    supervisor, listener or cron job to explain it). Writing the sentinel is the mechanism that
    works without knowing the respawner: `agent_runner` refuses to run any task while it exists, so
    every respawn exits immediately instead of starting work.

    The kill is still done, to end the workers that are already mid-flight. Their PIDs come from the
    `worker_<stem>.pid` files the runner writes, so this can only ever target processes the board
    started -- never a process found by matching a name.
    """
    import signal

    if clear:
        try:
            ABORT_SENTINEL.unlink()
            print("abort sentinel removed -- runners will accept work again")
        except FileNotFoundError:
            print("no abort sentinel was present")
        except OSError as exc:
            print("could not remove %s: %s" % (ABORT_SENTINEL, exc))
        return 0

    try:
        ABORT_SENTINEL.write_text("abort requested\n", encoding="utf-8")
        print("ABORT sentinel written: %s" % ABORT_SENTINEL)
        print("  every runner invocation now exits immediately -- whatever is respawning it")
    except OSError as exc:
        print("could NOT write the sentinel (%s): %s" % (ABORT_SENTINEL, exc))
        print("  killing workers only; something may restart them")
    print()

    killed, failed = [], []
    for pf in sorted(LOG_DIR.glob("worker_*.pid")):
        try:
            pid = int(pf.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            continue
        try:
            os.kill(pid, signal.SIGTERM)
            killed.append(pid)
        except OSError as exc:
            failed.append((pid, exc.strerror or str(exc)))

    if killed:
        print("killed %d live worker(s): %s" % (len(killed), ", ".join(map(str, killed))))
    else:
        print("no live workers recorded -- nothing mid-flight to kill")
    for pid, why in failed:
        print("  could not kill %d: %s" % (pid, why))

    print()
    print("To allow work again: python live_view.py --resume")
    return 0


USAGE = """live_view.py -- every limb's worker output, visible at once

  --tools             show the REAL commands and responses (from the session transcript)
  --graph             live asset-tree view of one engagement (run in a 2nd cmd beside --tools)
  --engagement <name> with --graph: which store to render (default: most recent)
  --progress          with --graph: live ASCII discovery bar (fills as recon lands)
  --replay            print what is already on disk, labelled, then exit
  --idle-exit <secs>  stop after this long with no new output (default: never, until Ctrl-C)
  --plain             strip ANSI colour
  --colour            force ANSI colour even when not a tty
  --help              this text

  --abort             STOP THE BOARD: write the runner's abort sentinel and kill live workers.
                      This is the only flag that acts; everything else only reads.
  --resume            remove the sentinel, allowing work again

Without --tools this tails the streamed worker logs. Those only carry `hermes chat`'s collapsed
activity lines when it is not attached to a terminal, so for the actual commands use --tools.
"""

KNOWN_FLAGS = {"--replay", "--plain", "--colour", "--tools", "--abort", "--resume",
               "--help", "-h", "--graph", "--engagement", "--progress"}


# -- tool activity, from the session transcript --------------------------------------
#
# WHY IT LOOKS HERE: a worker runs as a `hermes chat` subprocess with its stdout redirected to a
# log file. Not being a terminal, hermes prints one collapsed line per tool call -- the command
# text and the response never reach stdout. Both ARE recorded in state.db, so that is what a useful
# view reads. Filtered on purpose: one line per command, one excerpt per response. The full output
# stays in the transcript; a firehose is longer, not more informative.

def _session_conn():
    import sqlite3
    conn = sqlite3.connect("file:%s?mode=ro" % SESSION_DB, uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def working_session(conn):
    """The session of the worker CURRENTLY RUNNING.

    Not `last_activity_at DESC` -- that picks whichever session most recently ticked, which is the
    operator's own conversation. A worker is a subprocess that opens a session and leaves it open
    until it exits, so the newest STARTED, still-open, non-cron session is the running limb.
    """
    return conn.execute("""SELECT id, title, model, tool_call_count, message_count,
                                  last_activity_description
                             FROM sessions
                            WHERE id NOT LIKE 'cron_%' AND ended_at IS NULL
                            ORDER BY started_at DESC LIMIT 1""").fetchone()


def command_of(row):
    """The command out of a tool call, whichever shape it takes."""
    import json
    calls = row["tool_calls"]
    if not calls:
        return row["tool_name"] or "?"
    try:
        parsed = json.loads(calls)
    except Exception:                                          # noqa: BLE001
        return str(calls)[:CMD_W]
    out = []
    for call in (parsed if isinstance(parsed, list) else [parsed]):
        fn = (call or {}).get("function") or {}
        name = fn.get("name") or row["tool_name"] or "?"
        args = fn.get("arguments") or ""
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except Exception:                                  # noqa: BLE001
                pass
        if isinstance(args, dict):
            for key in ("command", "cmd", "code", "query", "path", "url"):
                if key in args:
                    args = args[key]
                    break
            else:
                args = json.dumps(args)
        out.append("%s: %s" % (name, str(args).replace("\n", " / ")[:CMD_W]))
    return " | ".join(out)


def _render_activity(rows, colour_on):
    limb = rows["limb"]
    colour = COLOURS.get(limb)
    for row in rows["messages"]:
        role = row["role"]
        if role == "assistant" and row["tool_calls"]:
            _emit(["CMD   %s" % command_of(row)], limb, colour, colour_on)
        elif role == "tool":
            body = " ".join(str(row["content"] or "").split())
            if body:
                _emit(["RES   %s" % textwrap.shorten(body, OUT_W, placeholder=" …")],
                      limb, colour, colour_on)
        elif role == "assistant":
            body = " ".join(str(row["content"] or "").split())
            if body:
                _emit(["SAY   %s" % textwrap.shorten(body, OUT_W, placeholder=" …")],
                      limb, colour, colour_on)


def _new_messages(conn, session_id, after_id):
    """Messages in a session newer than `after_id`, in order.

    Uses `id`, never `rowid`. `messages` has `id INTEGER PRIMARY KEY`, and for such a table
    `SELECT rowid` comes back as a column NAMED `id` -- so `row["rowid"]` raises
    `IndexError: No item with that key`. That crashed `--tools` in follow mode while
    `--tools --replay` worked, because replay never asks for the cursor.
    """
    conn.row_factory = sqlite3.Row
    return list(conn.execute(
        "SELECT id, role, tool_name, tool_calls, content FROM messages "
        "WHERE session_id=? AND id>? ORDER BY id", (session_id, after_id)))


def follow_tools(idle_exit=None, colour_on=False, poll=1.0):
    """Follow the running worker's real commands and responses. Report-only."""
    try:
        conn = _session_conn()
    except sqlite3.Error as exc:
        print("cannot read the session database (%s): %s" % (SESSION_DB, exc))
        return 0

    sess = working_session(conn)
    if sess is None:
        print("no worker session is open -- dispatch a task, then run this")
        conn.close()
        return 0
    print("watching session %s  (%s)" % (sess["id"], sess["title"] or "-"))

    last = 0
    last_output = time.time()
    try:
        while True:
            if working_session(conn) is None:
                print("worker session closed")
                return 0
            msgs = _new_messages(conn, sess["id"], last)
            if msgs:
                last = max(m["id"] for m in msgs)
                _render_activity({"limb": _limb_for_session(sess), "messages": msgs}, colour_on)
                last_output = time.time()
            if idle_exit is not None and (time.time() - last_output) > idle_exit:
                return 0
            time.sleep(poll)
    finally:
        # Close the read handle on every exit path. Leaving it open holds a lock on state.db on
        # Windows -- which is how this was found: the temp database could not be deleted.
        conn.close()


def _limb_for_session(sess):
    """Best-effort limb for a worker session, from its title, then its declared tools."""
    title = (sess["title"] or "").upper()
    for limb in ("LEGS", "NOSE", "HANDS", "EYES"):
        if limb in title:
            return limb
    return "?"


def replay_tools(colour_on=False):
    """Every tool exchange already recorded in the running (or last) worker session."""
    try:
        conn = _session_conn()
        sess = working_session(conn) or conn.execute(
            "SELECT id, title FROM sessions WHERE id NOT LIKE 'cron-%' "
            "ORDER BY started_at DESC LIMIT 1").fetchone()
    except Exception as exc:                                   # noqa: BLE001
        print("cannot read the session database: %s" % exc)
        return 0
    if sess is None:
        print("no sessions recorded")
        return 0
    msgs = _new_messages(conn, sess["id"], 0)
    try:
        _render_activity({"limb": _limb_for_session(sess), "messages": msgs}, colour_on)
    finally:
        conn.close()                 # do not hold a lock on state.db after a review
    return 0


def _list_engagements():
    """Engagement store files present, {engagement name: path}, most-recently-modified last."""
    engs = {}
    if ASSET_ROOT.is_dir():
        for p in sorted(ASSET_ROOT.glob("*.jsonl"), key=lambda p: p.stat().st_mtime):
            engs[p.stem] = p
    return engs


def _most_recent_engagement():
    # popitem() gives the LAST insertion = the most-recently-modified store. Sorting by
    # mtime (not name) matters: `lab` sorts AFTER `bracketlane-owner-webreview`, so a
    # name-sorted pop made `--graph` draw the stale lab store instead of the live one.
    return _list_engagements().popitem()[0] if _list_engagements() else None


def _render_tree(node, prefix="", is_last=True, out=None, colour_on=False,
                 depth=0, max_depth=8):
    """Breadth-first ASCII tree; each node shows kind + value + anchor count.

    Returns the list of rendered lines (accumulates into `out` across recursion);
    the caller prints them. The out list is the one thing returned -- a tree that
    built lines and dropped them is a tree you can see the header of but never
    the nodes (the exact bug this return fixed).
    """
    if out is None:
        out = []
    asset = node["asset"]
    kind = asset.get("kind", "?")
    value = asset.get("value", "?")
    anchors = asset.get("finding_ids") or []
    label = "[%s] %s" % (kind, value)
    if anchors:
        label += "  (%d finding)" % len(anchors)
    connector = "`-- " if is_last else "|-- "
    if depth == 0:
        out.append(label)
    else:
        out.append("    " * (depth - 1) + connector + label)
    if depth >= max_depth:
        if node.get("children"):
            out.append("    " * depth + "   ... (%d child nodes hidden)" % len(node["children"]))
        return out
    children = list(node.get("children", {}).values())
    for i, child in enumerate(children):
        _render_tree(child, prefix + "    ", is_last=(i == len(children) - 1),
                     out=out, colour_on=colour_on, depth=depth + 1, max_depth=max_depth)
    return out


def _clear_screen():
    # The ANSI escape (\x1b[H\x1b[2J) is ignored by plain cmd.exe, so a live redraw
    # would just APPEND frame after identical frame instead of replacing. `cls` is
    # the one clear that works on a real cmd host. No-op when not a real console.
    if os.name == "nt":
        os.system("cls")
        return
    sys.stdout.write("\x1b[H\x1b[2J")
    sys.stdout.flush()


def graph_view(engagement=None, idle_exit=None, poll=2.0, max_depth=8, progress=False):
    """Live-updating asset tree for one engagement. Report-only.

    Redraws the whole tree on a timer from the append-only JSONL store, so a
    second cmd window (or pane) runs `live_view.py --graph` beside `--tools`.
    If no store exists yet it WAITS and retries rather than exiting, so you can
    launch the view before a dispatch and it picks the store up as soon as one
    is seeded.

    progress=True renders a live discovery bar: it fills toward the highest
    endpoint/subdomain count seen this session, so it genuinely climbs while
    recon is landing and plateaus when discovery settles. Real counts, no
    invented target.
    """
    import asset_model as AM
    printed_wait = False
    while True:
        engs = _list_engagements()
        if not engs:
            if not printed_wait:
                print("no asset stores yet -- waiting for a dispatch to seed one (Ctrl-C to stop)")
                printed_wait = True
            time.sleep(poll)
            continue
        if engagement is not None and engagement not in engs:
            # Explicit name given but its store is missing yet: keep waiting.
            if not printed_wait:
                print("store %r not present yet -- waiting for it (Ctrl-C to stop)" % engagement)
                printed_wait = True
            time.sleep(poll)
            continue
        if engagement is None:
            engagement = _most_recent_engagement()
        path = engs[engagement]
        break
    print("asset graph: %s  (%s)   Ctrl-C to stop" % (engagement, path))
    last_output = time.time()
    seen_max = 0      # highest discovery count observed this session
    stable = 0        # consecutive polls with no growth (to label an idle plateau)
    try:
        while True:
            assets = AM.load_assets(engagement, path=path)
            cov = AM.coverage(assets)
            tree = AM.tree(assets)
            _clear_screen()
            anchors = {k: v for k, v in AM.anchored_findings(assets).items() if v}
            print("ASSET GRAPH  %s" % engagement)
            print("coverage: " + ", ".join("%s=%d" % (k, n) for k, n in cov.items() if n))
            print("anchored findings: %d" % sum(len(f) for f in anchors.values()))
            # Live discovery progress: fill toward the best count seen this session.
            if progress:
                n_now = cov.get("endpoint", 0) + cov.get("subdomain", 0)
                if n_now > seen_max:
                    seen_max = n_now
                    stable = 0
                else:
                    stable += 1
                frac = 0.0 if seen_max == 0 else n_now / seen_max
                _print_progress_bar(frac, n_now, seen_max, stable)
            if tree:
                print("-" * 50)
                for node in tree.values():
                    for line in _render_tree(node, max_depth=max_depth):
                        print(line)
            else:
                print("(empty tree -- scope seeds on dispatch; findings anchor as they file)")
            sys.stdout.flush()
            last_output = time.time()
            if idle_exit is not None:
                return 0
            time.sleep(poll)
    except KeyboardInterrupt:
        print("\nstopped")
        return 0


def _print_progress_bar(frac, n_now, seen_max, stable, width=46):
    """Draw an ASCII discovery bar: [####....] 64% (endpoint+subdomain discovery)."""
    width = max(10, int(width))
    filled = int(round(frac * width))
    bar = "#" * filled + "-" * (width - filled)
    pct = int(round(frac * 100))
    state = ""
    if stable >= 2 and seen_max and n_now >= seen_max:
        state = "  (plateau - discovery settled at %d)" % seen_max
    elif stable >= 2:
        state = "  (no new assets this poll set)" if seen_max else "  (waiting for discovery)"
    pad = (246 - len("discovery [%s] %d%%%s" % (bar, pct, state)))
    if pad > 0:
        pad = 0
    print("discovery [%s] %3d%%%s" % (bar, pct, state))



def main(argv):
    args = argv[1:]

    unknown = [a for a in args if a.startswith("-") and a not in KNOWN_FLAGS
               and a != "--idle-exit"]
    # An unrecognised flag must NOT fall through to following forever. It did once: a typo started
    # an endless tail that looked like a hang, which is the worst outcome for a monitoring tool.
    if unknown or "--help" in args or "-h" in args:
        print(USAGE)
        if unknown:
            print("unrecognised: %s" % ", ".join(unknown))
        return 0

    colour_on = "--colour" in args or (sys.stdout.isatty() and "--plain" not in args)

    # The only acting flags, and they must be asked for by name -- nothing here can fire implicitly.
    if "--abort" in args:
        return abort(colour_on=colour_on)
    if "--resume" in args:
        return abort(clear=True)

    # --tools reads the session transcript; everything else follows the streamed logs. They answer
    # different questions: the logs show that a limb is working, --tools shows WHAT it ran.
    if "--tools" in args:
        if "--replay" in args:
            return replay_tools(colour_on)
        idle = None
        if "--idle-exit" in args:
            try:
                idle = float(args[args.index("--idle-exit") + 1])
            except (IndexError, ValueError):
                print("--idle-exit needs a number of seconds")
                return 0
        try:
            return follow_tools(idle_exit=idle, colour_on=colour_on)
        except KeyboardInterrupt:
            print("\nstopped")
            return 0

    # --graph renders the asset tree live (run it in a second cmd pane beside --tools).
    if "--graph" in args:
        eng = None
        if "--engagement" in args:
            try:
                eng = args[args.index("--engagement") + 1]
            except IndexError:
                print("--engagement needs a store name")
                return 0
        try:
            return graph_view(engagement=eng, progress=("--progress" in args))
        except KeyboardInterrupt:
            print("\nstopped")
            return 0

    if "--replay" in args:
        replay(colour_on)
        return 0

    idle = None
    if "--idle-exit" in args:
        try:
            idle = float(args[args.index("--idle-exit") + 1])
        except (IndexError, ValueError):
            print("--idle-exit needs a number of seconds")
            return 0

    print("watching %s  (Ctrl-C to stop)" % LOG_DIR)
    try:
        return follow(idle_exit=idle, colour_on=colour_on)
    except KeyboardInterrupt:
        print("\nstopped")
        return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
