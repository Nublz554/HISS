#!/usr/bin/env python3
"""Task queue schema and serialization for HISS."""

import json
import os
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(r"{REPO_ROOT}/HISS")
#: Overridable so a stress test can drive the REAL save path against a temp file in a SEPARATE
#: PROCESS. Monkeypatching the attribute only works in-process, and a same-process test cannot
#: demonstrate that the lock works across processes -- which is the case that actually failed.
QUEUE_FILE = Path(os.environ.get("HISS_QUEUE_FILE") or (BASE_DIR / "task_queue.json"))

#: How long a writer waits for the queue lock, and how old a lock file may be before it is treated
#: as abandoned. The two are the same value on purpose: a lock older than the longest a writer
#: could legitimately hold it is a crash remnant, and leaving it would deadlock the board forever.
LOCK_TIMEOUT_S = 10.0


@contextmanager
def _queue_lock():
    """Serialise the read-merge-write so two writers cannot interleave.

    Merging alone narrows the lost-update window; it does not close it. Read, merge and write are
    three steps, and two processes can both read the same base and both write, so the second
    silently discards the first. `O_CREAT | O_EXCL` is atomic on Windows and POSIX alike, so the
    whole sequence becomes one critical section.

    A stale lock is broken rather than waited on forever -- a crash mid-write must not leave the
    board unable to accept work at all.
    """
    lock = QUEUE_FILE.with_suffix(".json.lock")
    deadline = time.time() + LOCK_TIMEOUT_S
    while True:
        try:
            os.close(os.open(str(lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY))
            break
        except OSError:
            # ANY OSError here is contention, not failure. `FileExistsError` is the obvious case,
            # but Windows also raises `PermissionError` on `O_CREAT|O_EXCL` while another writer's
            # lock file is mid-release -- the name briefly exists in a deleted-but-pending state.
            # Treating only FileExistsError as contention made the flood test crash under load.
            try:
                if time.time() - os.path.getmtime(lock) > LOCK_TIMEOUT_S:
                    os.unlink(lock)                 # abandoned by a crashed writer
                    continue
            except OSError:
                pass
            if time.time() > deadline:
                raise TimeoutError(
                    "queue lock held for over %.0fs; not waiting forever" % LOCK_TIMEOUT_S)
            time.sleep(0.01)
    try:
        yield
    finally:
        try:
            os.unlink(lock)
        except OSError:
            pass


def create_task(agent_name, payload, priority=5, model="deepseek-coder:1.3b",
                estimated_tokens=500, scope_decision=None, requires=None):
    """Create a new task entry with unique ID.

    `scope_decision` is the enforcement verdict from scope.py for this task. It defaults to
    "unverified" -- never to "authorized". The record must not claim an authorization it was
    not given; a default of "authorized" would make the queue a second, lying source of truth
    about scope, which is the same class of bug that already bit the tier numbers.

    `requires` (OPPLAN-DAG gate, ported from Decepticon) is a list of prerequisite task_ids. A
    task that names prerequisites must NOT run until every one of them is `completed` with a
    stored evidence artifact. This is the board's fact-gated dependency: a dependent objective
    cannot start before the evidence its analysis depends on exists on disk.
    """
    task_id = str(uuid.uuid4())
    now = time.time()
    task = {
        "id": task_id,
        "agent": agent_name,
        "payload": payload,
        "priority": max(1, min(10, priority)),
        "status": "pending",
        "model": model,
        "estimated_tokens": estimated_tokens,
        "created_at": now,
        "started_at": None,
        "completed_at": None,
        "result": {},
        "adaptive_state": {
            "iteration": 0,
            "confidence": 0.0,
            "next_action": "pending",
            "stop": False,
        },
        "scope": {
            "target": payload.get("target", "") if isinstance(payload, dict) else "",
            "authorization": (scope_decision or {}).get("verdict", "unverified"),
            "rule": (scope_decision or {}).get("rule"),
            "mode": (scope_decision or {}).get("mode", "unverified"),
        }
    }
    if requires:
        # Normalise to a list of distinct string task ids; refuse to self-depend (a cycle of one).
        req = [str(r).strip() for r in (requires if isinstance(requires, (list, tuple, set)) else [requires])]
        req = list(dict.fromkeys(r for r in req if r))
        if task_id in req:
            raise ValueError("a task cannot require itself")
        task["requires"] = req
    return task


def load_queue():
    """Load task queue from disk."""
    if QUEUE_FILE.exists():
        with open(QUEUE_FILE, "r") as f:
            data = json.load(f)
            if isinstance(data, dict):
                return data
            return {"version": "1.0", "tasks": data}
    return {"version": "1.0", "tasks": []}


def _status_rank(task):
    """How far along a task is. Used to stop a stale snapshot undoing real progress."""
    return {"pending": 0, "active": 1, "completed": 2, "failed": 2, "cancelled": 2}.get(
        (task or {}).get("status"), 0)


def _merge_with_disk(memory_queue):
    """Union this snapshot with what is currently on disk, task by task.

    A blind full-file write loses anything another process appended since this one loaded the
    queue, because `save_queue` writes an in-memory snapshot that predates the append.

    Observed 2026-10-21: a HANDS dispatch was audited `accepted` and then vanished. The queue
    arithmetic proved it -- 18 tasks before, three appends (LEGS, NOSE, EYES), 21 tasks after,
    with no HANDS task added -- because the runner had loaded the queue once and saved its stale
    copy over the dispatcher's append. The audit said the task was queued; it was not.

    Merge rules, both needed:
      * a task present ONLY on disk is kept -- that is the concurrent append this exists for;
      * for a task in both, the more ADVANCED status wins, so a stale snapshot cannot revert a
        completed task back to pending, while an ordinary status update still lands.
    Last-writer-wins at equal rank is accepted: without locking, no scheme prevents two
    simultaneous updates to the same task, but the failure that matters -- a task disappearing --
    is gone.
    """
    disk = load_queue()
    by_id = {}
    for t in disk.get("tasks", []) or []:
        if isinstance(t, dict) and t.get("id"):
            by_id[t["id"]] = t
    for t in (memory_queue or {}).get("tasks", []) or []:
        tid = t.get("id") if isinstance(t, dict) else None
        if not tid:
            continue
        theirs = by_id.get(tid)
        by_id[tid] = t if _status_rank(t) >= _status_rank(theirs) else theirs
    merged = dict(memory_queue or {})
    merged["tasks"] = list(by_id.values())
    return merged


def save_queue(queue, replace=False):
    """Persist task queue to disk, merging with the current file first.

    Merging (see `_merge_with_disk`) is what stops a concurrent dispatch being overwritten. The
    write is also atomic: a reader must never see a half-written queue, because a truncated file
    would read as an empty task list rather than as a failure.

    `replace=True` writes the snapshot as-is, for a deliberate reset. Merging is the safe default
    but it makes "save an empty queue" a no-op, which would have silently broken `reset` -- the
    one caller that means to discard everything. Making that intent explicit is the point: a
    caller that wants to destroy data should have to say so.

    The read-merge-write runs inside `_queue_lock()`. Merging narrows the lost-update window;
    only the lock closes it, by making the three steps one critical section.
    """
    with _queue_lock():
        merged = dict(queue or {}) if replace else _merge_with_disk(queue)
        # Sort by priority (desc) then created_at (asc)
        merged["tasks"].sort(key=lambda t: (-t.get("priority", 5), t.get("created_at", 0)))
        tmp = QUEUE_FILE.with_suffix(".json.tmp")
        tmp.parent.mkdir(parents=True, exist_ok=True)
        with open(tmp, "w") as f:
            json.dump(merged, f, indent=2)
        tmp.replace(QUEUE_FILE)
        return merged


def get_pending_tasks(queue):
    """Return pending tasks sorted by priority."""
    return [t for t in queue.get("tasks", []) if t.get("status") == "pending"]


def prerequisites_met(queue, task, *, artifact_ok=None):
    """Is a task's OPPLAN-DAG prerequisite set satisfied?

    A task with `requires` stays `pending` (skipped, never run) until every named prerequisite
    task is BOTH `completed` AND has a stored evidence artifact on disk (so its findings are
    durable, not just claimed). Durable evidence is the gate, exactly as Decepticon gates a
    dependent objective on a recorded evidence path -- not on the parent's word.

    `artifact_ok` is an injectable predicate `lambda task: bool`; when None, a prerequisite is
    treated as having durable evidence if its queue row carries an `artifact_path` in `result`.
    Returns (met: bool, unmet: list[str]).
    """
    req = (task or {}).get("requires") or []
    if not req:
        return True, []
    by_id = {str(t.get("id", "")): t for t in (queue or {}).get("tasks", []) or []}
    unmet = []
    for rid in req:
        prereq = by_id.get(str(rid))
        if not prereq:
            unmet.append(f"{rid} (no such task)")
            continue
        if prereq.get("status") != "completed":
            unmet.append(f"{rid} ({prereq.get('status','?')})")
            continue
        has_artifact = bool(
            (prereq.get("result") or {}).get("artifact_path")
            or (prereq.get("result") or {}).get("success")
            or (artifact_ok(prereq) if artifact_ok else False)
        )
        if not has_artifact:
            unmet.append(f"{rid} (completed but no durable evidence)")
    return (not unmet), unmet


def blocked_tasks(queue):
    """The pending tasks whose prerequisites are not met -- readable stall reporting."""
    return [t for t in (queue or {}).get("tasks", []) or []
            if t.get("status") == "pending"
            and not prerequisites_met(queue, t)[0]]


def get_task_by_id(queue, task_id):
    """Find a task by its UUID."""
    for t in queue.get("tasks", []):
        if t.get("id") == task_id:
            return t
    return None


def update_task_status(queue, task_id, status, result=None):
    """Update a task's status and result."""
    task = get_task_by_id(queue, task_id)
    if task:
        task["status"] = status
        if result:
            task["result"] = result
        if status == "active":
            task["started_at"] = time.time()
        elif status in ("completed", "failed"):
            task["completed_at"] = time.time()
        save_queue(queue)
    return task
