"""Stress the queue's write path. Defect #1 was closed by replaying one incident's arithmetic, which
is not the same as proving it -- these prove it.

The incident: a HANDS dispatch audited `accepted` was overwritten by the runner's stale snapshot and
vanished (18 tasks + 3 appends = 21, no HANDS). `a6474ac` added merge-on-write; merging alone only
NARROWS that window, because read-merge-write is three steps. `_queue_lock()` closes it. A merge
without a lock would pass the single-stale-save tests in test_queue_concurrency.py and still lose
data under real contention, which is why these exist separately.

Both a thread flood (many iterations, cheap) and a MULTI-PROCESS check: the failure was between two
processes, so a same-process test cannot demonstrate the fix for it.
"""
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import task_queue as TQ  # noqa: E402


def task(tid, status="pending"):
    return {"id": tid, "agent": "NOSE", "payload": {}, "priority": 5, "status": status,
            "created_at": time.time(), "result": {}}


class WriterFloodTest(unittest.TestCase):
    def setUp(self):
        self._old = TQ.QUEUE_FILE
        self.tmp = tempfile.TemporaryDirectory()
        TQ.QUEUE_FILE = pathlib.Path(self.tmp.name) / "task_queue.json"
        TQ.save_queue({"version": "1.0", "tasks": []}, replace=True)

    def tearDown(self):
        TQ.QUEUE_FILE = self._old
        self.tmp.cleanup()

    def test_concurrent_appenders_lose_nothing(self):
        """Four writers, 25 appends each, released together. All 100 must survive."""
        writers, per = 4, 25
        barrier = threading.Barrier(writers)
        errors = []

        def writer(n):
            try:
                barrier.wait(timeout=20)
                for i in range(per):
                    q = TQ.load_queue()
                    q["tasks"].append(task("w%d-%03d" % (n, i)))
                    TQ.save_queue(q)
            except Exception as exc:                       # noqa: BLE001
                errors.append("%s: %s" % (type(exc).__name__, exc))

        threads = [threading.Thread(target=writer, args=(n,)) for n in range(writers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=120)

        self.assertEqual(errors, [], "a writer raised: %s" % errors)
        ids = {t["id"] for t in TQ.load_queue()["tasks"]}
        expected = {"w%d-%03d" % (n, i) for n in range(writers) for i in range(per)}
        missing = expected - ids
        self.assertEqual(missing, set(), "%d of %d appends were LOST: %s"
                         % (len(missing), len(expected), sorted(missing)[:8]))

    def test_a_stale_saver_cannot_erase_work_under_contention(self):
        """The incident's shape: one writer holds a snapshot from before the appends."""
        stale = TQ.load_queue()                     # empty, taken before anything is added
        stop = threading.Event()
        errors = []

        def stale_saver():
            try:
                while not stop.is_set():
                    TQ.save_queue(dict(stale))
                    time.sleep(0.001)
            except Exception as exc:                    # noqa: BLE001
                errors.append(str(exc))

        saver = threading.Thread(target=stale_saver)
        saver.start()
        try:
            for i in range(60):
                q = TQ.load_queue()
                q["tasks"].append(task("keep-%03d" % i))
                TQ.save_queue(q)
        finally:
            stop.set()
            saver.join(timeout=30)

        self.assertEqual(errors, [])
        ids = {t["id"] for t in TQ.load_queue()["tasks"]}
        expected = {"keep-%03d" % i for i in range(60)}
        self.assertEqual(expected - ids, set(),
                         "a stale snapshot erased work despite the merge")

    def test_no_status_ever_regresses(self):
        """A stale snapshot flushing `pending` over `completed` would rewrite history."""
        TQ.save_queue({"version": "1.0", "tasks": [task("s%02d" % i) for i in range(20)]},
                      replace=True)
        stale = TQ.load_queue()
        stop = threading.Event()

        def stale_saver():
            while not stop.is_set():
                TQ.save_queue(dict(stale))
                time.sleep(0.001)

        saver = threading.Thread(target=stale_saver)
        saver.start()
        try:
            for i in range(20):
                q = TQ.load_queue()
                for t in q["tasks"]:
                    if t["id"] == "s%02d" % i:
                        t["status"] = "completed"
                TQ.save_queue(q)
        finally:
            stop.set()
            saver.join(timeout=30)

        statuses = {t["id"]: t["status"] for t in TQ.load_queue()["tasks"]}
        regressed = [k for k, v in statuses.items() if v != "completed"]
        self.assertEqual(regressed, [], "statuses regressed to %s" % regressed)

    def test_the_lock_is_released_after_every_save(self):
        for _ in range(20):
            TQ.save_queue({"version": "1.0", "tasks": [task("x")]})
        self.assertEqual(list(TQ.QUEUE_FILE.parent.glob("*.lock")), [],
                         "a lock file was left behind -- the next writer would have waited on it")

    def test_a_stale_lock_is_broken_rather_than_waited_on_forever(self):
        lock = TQ.QUEUE_FILE.with_suffix(".json.lock")
        lock.parent.mkdir(parents=True, exist_ok=True)
        lock.write_text("", encoding="utf-8")
        old = time.time() - (TQ.LOCK_TIMEOUT_S + 5)
        os.utime(lock, (old, old))
        start = time.time()
        TQ.save_queue({"version": "1.0", "tasks": [task("after-stale")]})
        self.assertLess(time.time() - start, TQ.LOCK_TIMEOUT_S,
                        "a crashed writer's lock blocked the board")
        self.assertIn("after-stale", [t["id"] for t in TQ.load_queue()["tasks"]])


class MultiProcessTest(unittest.TestCase):
    """The failure was between two PROCESSES. Demonstrate the fix there, not just in threads."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.qf = pathlib.Path(self.tmp.name) / "task_queue.json"
        self.env = dict(os.environ, HISS_QUEUE_FILE=str(self.qf))

    def tearDown(self):
        self.tmp.cleanup()

    def test_two_processes_appending_concurrently_lose_nothing(self):
        script = (
            "import sys, pathlib; sys.path.insert(0, %r); import task_queue as TQ\n"
            "tag = sys.argv[1]\n"
            "for i in range(30):\n"
            "    q = TQ.load_queue()\n"
            "    q['tasks'].append({'id': tag + '-%%03d' %% i, 'agent': 'NOSE', 'payload': {},\n"
            "                       'priority': 5, 'status': 'pending', 'created_at': 1.0, 'result': {}})\n"
            "    TQ.save_queue(q)\n"
        ) % str(pathlib.Path(TQ.__file__).resolve().parent)

        procs = [subprocess.Popen([sys.executable, "-c", script, tag], env=self.env,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                 for tag in ("p1", "p2")]
        for p in procs:
            out, err = p.communicate(timeout=180)
            self.assertEqual(p.returncode, 0, "writer process failed: %s" % (err or out)[-400:])

        ids = {t["id"] for t in json.loads(self.qf.read_text(encoding="utf-8"))["tasks"]}
        expected = {"%s-%03d" % (tag, i) for tag in ("p1", "p2") for i in range(30)}
        missing = expected - ids
        self.assertEqual(missing, set(),
                         "%d of %d cross-process appends were LOST: %s"
                         % (len(missing), len(expected), sorted(missing)[:8]))

    def test_no_lock_file_survives_the_processes(self):
        self.assertEqual(list(self.qf.parent.glob("*.lock")), [])


if __name__ == "__main__":
    unittest.main()
