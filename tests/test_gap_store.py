"""The capability-gap store must actually persist, and must not overstate.

Why this file exists: the assessment ran, printed 4 gaps, and left NOTHING on disk -- recording
was opt-in behind `--record` and the demo omitted it. The crawl half of `--serpent_search` reads
this store to learn what is missing, so a store that silently stays empty disarms the feature
while looking healthy.

Recording is now the default (a local append; no network, no target contact). The safety gate
belongs at crawl-and-install, which stays human-approved. `--dry-run` suppresses.

Because it is now the default, repeated runs must be idempotent -- otherwise the store would
overstate what is missing, which is the same class of error from the other direction.
"""
import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import capability_gap as CG  # noqa: E402

NMAP = """
PORT     STATE SERVICE        VERSION
22/tcp   open  ssh            OpenSSH 8.9p1
80/tcp   open  http           nginx 1.18.0
443/tcp  open  ssl/http       nginx 1.18.0
445/tcp  open  microsoft-ds   Windows Server 2008 R2
5432/tcp open  postgresql     PostgreSQL 13.4
6379/tcp open  redis          Redis key-value store
""".strip()

HTTP_ONLY = """
PORT     STATE SERVICE  VERSION
80/tcp   open  http     nginx 1.18.0
443/tcp  open  ssl/http nginx 1.18.0
""".strip()


class TestGapStore(unittest.TestCase):

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._tmp.name)
        self.store = self.tmp / "capability_gaps.jsonl"
        self.nmap = self.tmp / "scan.txt"
        self.nmap.write_text(NMAP, encoding="utf-8")
        # redirect the store, not the logic
        self._g = mock.patch.object(CG, "gaps_path", lambda: self.store)
        self._g.start()

    def tearDown(self):
        self._g.stop()
        self._tmp.cleanup()

    def _run(self, *args):
        return CG.main(list(args))

    # ---- the bug ----

    def test_from_nmap_persists_without_any_flag(self):
        self._run("from-nmap", str(self.nmap), "--host", "acme.test")
        self.assertTrue(self.store.exists(),
                        "assessment must leave a record: the crawl reads this store")
        gaps = CG.load_gaps()
        caps = {g["capability"] for g in gaps}
        self.assertEqual(caps, {"ssh-client", "sql-client", "redis-client", "smb-client"})

    def test_a_covered_service_is_never_recorded_as_a_gap(self):
        f = self.tmp / "http.txt"
        f.write_text(HTTP_ONLY, encoding="utf-8")
        self._run("from-nmap", str(f), "--host", "acme.test")
        self.assertEqual(CG.load_gaps(), [],
                         "http is covered; recording it would overstate what is missing")

    # ---- idempotence, now that writing is the default ----

    def test_running_twice_does_not_duplicate(self):
        self._run("from-nmap", str(self.nmap), "--host", "acme.test")
        first = len(CG.load_gaps())
        self._run("from-nmap", str(self.nmap), "--host", "acme.test")
        self.assertEqual(len(CG.load_gaps()), first,
                         "a repeated assessment must not inflate the store")

    def test_the_store_file_itself_stays_bounded(self):
        """Not just the deduped read -- the bytes on disk must not grow either.

        Observed live: two runs of one scan wrote 8 lines for 4 gaps. Reading through dedupe hid
        it, and a store that grows forever is a slow leak in a long-running tool.
        """
        self._run("from-nmap", str(self.nmap), "--host", "acme.test")
        size_one = self.store.stat().st_size
        self._run("from-nmap", str(self.nmap), "--host", "acme.test")
        lines = [l for l in self.store.read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertEqual(len(lines), 4, "the file must hold 4 rows, not 8")
        self.assertLess(abs(self.store.stat().st_size - size_one), 200,
                        "a repeat run must not append a second copy")

    def test_dedupe_keeps_the_latest_assessment(self):
        self.store.write_text(
            "\n".join(json.dumps(r) for r in [
                {"host": "h", "port": 22, "capability": "ssh-client", "assessed_at": "2026-01-01"},
                {"host": "h", "port": 22, "capability": "ssh-client", "assessed_at": "2026-10-10"},
            ]) + "\n", encoding="utf-8")
        gaps = CG.load_gaps()
        self.assertEqual(len(gaps), 1)
        self.assertEqual(gaps[0]["assessed_at"], "2026-10-10")

    def test_dry_run_writes_nothing(self):
        self._run("from-nmap", str(self.nmap), "--host", "acme.test", "--dry-run")
        self.assertFalse(self.store.exists(), "--dry-run must not touch the store")

    def test_usage_text_no_longer_advertises_the_old_flag(self):
        src = pathlib.Path(CG.__file__).read_text(encoding="utf-8")
        self.assertNotIn("[--record]", src,
                         "the opt-in flag is gone; usage text must not still offer it")


if __name__ == "__main__":
    unittest.main()