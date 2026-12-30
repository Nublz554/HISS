"""save_queue must not lose a task another process appended.

The observed failure: a HANDS dispatch was audited `accepted`, the queue briefly showed it pending,
then it vanished. 18 tasks before, three appends (LEGS, NOSE, EYES), 21 after -- no HANDS task.
The runner had loaded the queue once and wrote its stale snapshot over the dispatcher's append.

`save_queue` now merges with the file before writing. These tests hold that line: the concurrent
append survives, real progress is not undone, and the write stays atomic.
"""
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import task_queue as TQ  # noqa: E402


def task(tid, agent="NOSE", status="pending", priority=5, created=1.0):
    return {"id": tid, "agent": agent, "payload": {}, "priority": priority,
            "status": status, "created_at": created, "result": {}}


class ConcurrentAppendTest(unittest.TestCase):
    def setUp(self):
        self.qf = TQ.QUEUE_FILE
        self.qf.parent.mkdir(parents=True, exist_ok=True)
        TQ.save_queue({"version": "1.0", "tasks": [task("a"), task("b"), task("c")]})
        # The runner loads here and holds this snapshot.
        self.runner_snapshot = TQ.load_queue()

    def test_a_task_appended_by_another_process_survives(self):
        """THE regression: the dispatcher's task must not be overwritten."""
        # The dispatcher appends HANDS while the runner holds its snapshot.
        disk = TQ.load_queue()
        disk["tasks"].append(task("hands-1", agent="HANDS"))
        TQ.save_queue(disk)
        self.assertIn("hands-1", [t["id"] for t in TQ.load_queue()["tasks"]])

        # The runner now saves its stale snapshot, which never heard of hands-1.
        TQ.save_queue(self.runner_snapshot)

        ids = [t["id"] for t in TQ.load_queue()["tasks"]]
        self.assertIn("hands-1", ids, "the concurrent dispatch was lost -- the original bug")
        for expected in ("a", "b", "c"):
            self.assertIn(expected, ids)

    def test_the_exact_arithmetic_from_the_incident(self):
        """18 tasks, three appends, one stale save -> 21 tasks, not 18."""
        # replace=True: this test starts from a known queue, and the class setUp above already
        # wrote three tasks. Merging is the default now, so seeding needs to say "replace".
        TQ.save_queue({"version": "1.0", "tasks": [task("t%02d" % i) for i in range(18)]},
                      replace=True)
        runner = TQ.load_queue()

        for name in ("LEGS", "NOSE", "EYES"):
            d = TQ.load_queue()
            d["tasks"].append(task(name, agent=name))
            TQ.save_queue(d)

        TQ.save_queue(runner)                       # the stale save that did the damage
        ids = [t["id"] for t in TQ.load_queue()["tasks"]]
        self.assertEqual(len(ids), 21)
        for name in ("LEGS", "NOSE", "EYES"):
            self.assertIn(name, ids)


class ProgressIsNotUndoneTest(unittest.TestCase):
    def setUp(self):
        self.qf = TQ.QUEUE_FILE
        self.qf.parent.mkdir(parents=True, exist_ok=True)

    def test_memory_status_update_lands(self):
        TQ.save_queue({"version": "1.0", "tasks": [task("x")]})
        snap = TQ.load_queue()
        snap["tasks"][0]["status"] = "active"
        TQ.save_queue(snap)
        self.assertEqual(TQ.load_queue()["tasks"][0]["status"], "active")

    def test_a_stale_snapshot_cannot_revert_a_completed_task(self):
        """Ranking by progress: pending must never overwrite completed."""
        TQ.save_queue({"version": "1.0", "tasks": [task("x")]})
        stale = TQ.load_queue()                     # status pending

        disk = TQ.load_queue()
        disk["tasks"][0]["status"] = "completed"
        disk["tasks"][0]["result"] = {"status": "completed"}
        TQ.save_queue(disk)

        TQ.save_queue(stale)                        # stale pending snapshot
        got = TQ.load_queue()["tasks"][0]
        self.assertEqual(got["status"], "completed", "a stale snapshot undid real progress")
        self.assertEqual(got.get("result", {}).get("status"), "completed")

    def test_failed_is_not_downgraded_either(self):
        TQ.save_queue({"version": "1.0", "tasks": [task("x", status="failed")]})
        stale = TQ.load_queue()
        stale["tasks"][0]["status"] = "pending"
        TQ.save_queue(stale)
        self.assertEqual(TQ.load_queue()["tasks"][0]["status"], "failed")


class WriteIntegrityTest(unittest.TestCase):
    def setUp(self):
        self.qf = TQ.QUEUE_FILE
        self.qf.parent.mkdir(parents=True, exist_ok=True)

    def test_no_tmp_file_is_left_behind(self):
        TQ.save_queue({"version": "1.0", "tasks": [task("x")]})
        leftovers = list(self.qf.parent.glob("*.json.tmp"))
        self.assertEqual(leftovers, [], "atomic write left a temp file: %s" % leftovers)

    def test_the_file_is_valid_json_after_a_save(self):
        TQ.save_queue({"version": "1.0", "tasks": [task("x")]})
        json.loads(self.qf.read_text(encoding="utf-8"))

    def test_sorting_is_preserved_priority_then_age(self):
        TQ.save_queue({"version": "1.0", "tasks": [
            task("low", priority=1, created=1.0),
            task("high-new", priority=9, created=9.0),
            task("high-old", priority=9, created=2.0),
        ]})
        ids = [t["id"] for t in TQ.load_queue()["tasks"]]
        self.assertEqual(ids, ["high-old", "high-new", "low"])

    def test_malformed_entries_do_not_break_a_save(self):
        TQ.save_queue({"version": "1.0", "tasks": [task("x")]})
        disk = TQ.load_queue()
        disk["tasks"].append({"no_id": True})
        TQ.save_queue(disk)                          # must not raise
        self.assertIn("x", [t["id"] for t in TQ.load_queue()["tasks"]])


class ReplaceSemanticsTest(unittest.TestCase):
    """`reset` must still be able to clear the queue.

    Merge-by-default turns "save an empty queue" into a no-op. That is the correct default and it
    would have silently broken the one caller that means to discard everything, so replace is an
    explicit opt-in.
    """

    def setUp(self):
        self.qf = TQ.QUEUE_FILE
        self.qf.parent.mkdir(parents=True, exist_ok=True)

    def test_replace_true_clears_the_queue(self):
        TQ.save_queue({"version": "1.0", "tasks": [task("a"), task("b")]}, replace=True)
        TQ.save_queue({"version": "1.0", "tasks": []}, replace=True)
        self.assertEqual(TQ.load_queue()["tasks"], [])

    def test_default_merge_does_not_clear(self):
        """The behaviour change, stated: an empty save no longer empties the file."""
        TQ.save_queue({"version": "1.0", "tasks": [task("a"), task("b")]}, replace=True)
        TQ.save_queue({"version": "1.0", "tasks": []})
        self.assertEqual(len(TQ.load_queue()["tasks"]), 2)

    def test_the_reset_caller_passes_replace(self):
        """Guard the call site itself -- a silent revert here would break reset again."""
        src = (pathlib.Path(__file__).resolve().parents[1] / "logic_main.py").read_text(
            encoding="utf-8")
        self.assertIn("save_queue(queue, replace=True)", src)


if __name__ == "__main__":
    unittest.main()
