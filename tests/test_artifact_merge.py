#!/usr/bin/env python3
"""The artifact path is written by TWO producers, and one must not destroy the other.

The dispatcher's prompt tells the worker "your findings are persisted for you at <artifact_path>",
so the worker writes its assembled report there; the runner then writes its own task record to the
SAME path. Last writer wins, and on a run where the runner dies the worker's file is the only copy
(observed 2026-10-29: a 713 KB LEGS report overwritten by a 2.6 KB pointer record).

Contract these tests pin:
  * the runner's record keeps its keys at the TOP LEVEL -- doctor.py reads art["stdout"] and
    art["stderr"] from there, so nesting the record to make room would break every reader;
  * anything the worker had already written is preserved, under a reserved key;
  * re-writing never nests the preserved copy inside itself;
  * a prior file that cannot be parsed is still not silently destroyed;
  * a second runner record is not mistaken for a worker report.

Run: python -m pytest tests/test_artifact_merge.py -q
"""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import agent_runner as AR


WORKER_REPORT = {
    "agent": "LEGS",
    "role": "Passive reconnaissance and surface mapping",
    "parent": "LOGIC",
    "generated_at": "2026-10-29T00:19:44-04:00",
    "mode": "passive-only",
    "ranked_candidates": [{"host": "api.de.ins.mipay.com"}, {"host": "tw.api.miwifi.com"}],
    "takeover_candidates": [{"host": "a.sms.intl.{CLIENT}.com"}],
    "notes": ["wildcard-DNS contamination under shop.mi.com"],
}

RUNNER_RECORD = {
    "status": "completed",
    "description": "passive footprint",
    "target": "mi.com",
    "model": "deepseek/deepseek-v4.1-flash",
    "returncode": 0,
    "stdout": "worker prose report",
    "stderr": "",
    "truncated": False,
    "failure_reason": None,
}


@pytest.fixture()
def art(tmp_path, monkeypatch):
    findings = tmp_path / "findings"
    monkeypatch.setattr(AR, "FINDINGS_DIR", findings)
    task_id = "aaaa1111-2222-4333-8444-555566667777"
    return AR.artifact_path("LEGS", task_id), task_id


def _write(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2), encoding="utf-8")


def test_worker_report_is_preserved_not_clobbered(art):
    path, task_id = art
    _write(path, WORKER_REPORT)

    AR.write_artifact("LEGS", task_id, dict(RUNNER_RECORD))

    saved = json.loads(path.read_text(encoding="utf-8"))
    # the RUNNER's keys stay at the top level -- readers depend on this shape
    assert saved["status"] == "completed"
    assert saved["stdout"] == "worker prose report"
    assert saved["returncode"] == 0
    # and the worker's assembled report survived, intact
    assert "worker_report" in saved, "the worker's report was destroyed by the runner's write"
    assert saved["worker_report"]["ranked_candidates"] == WORKER_REPORT["ranked_candidates"]
    assert saved["worker_report"]["notes"] == WORKER_REPORT["notes"]


def test_shape_unchanged_when_nothing_preexisted(art):
    path, task_id = art

    AR.write_artifact("LEGS", task_id, dict(RUNNER_RECORD))

    saved = json.loads(path.read_text(encoding="utf-8"))
    assert "worker_report" not in saved
    assert "worker_report_unparsed" not in saved
    for key in ("status", "stdout", "stderr", "truncated", "failure_reason", "target"):
        assert key in saved, f"reader-visible key {key!r} missing from the runner record"
    assert saved["record_kind"] == "runner"


def test_retry_does_not_nest_worker_report(art):
    path, task_id = art
    _write(path, WORKER_REPORT)

    AR.write_artifact("LEGS", task_id, dict(RUNNER_RECORD))
    AR.write_artifact("LEGS", task_id, dict(RUNNER_RECORD))

    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["worker_report"]["ranked_candidates"] == WORKER_REPORT["ranked_candidates"]
    assert "worker_report" not in saved["worker_report"], "preserved report was nested inside itself"
    assert "record_kind" not in saved["worker_report"] or saved["worker_report"].get(
        "record_kind") != "runner"


def test_second_runner_record_is_not_mistaken_for_a_worker_report(art):
    path, task_id = art

    AR.write_artifact("LEGS", task_id, dict(RUNNER_RECORD))
    AR.write_artifact("LEGS", task_id, {**RUNNER_RECORD, "status": "failed", "returncode": -1})

    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["status"] == "failed"
    assert "worker_report" not in saved, "a runner record was stashed as a worker report"


def test_existing_worker_report_survives_a_runner_retry(art):
    path, task_id = art
    _write(path, WORKER_REPORT)

    AR.write_artifact("LEGS", task_id, dict(RUNNER_RECORD))
    AR.write_artifact("LEGS", task_id, {**RUNNER_RECORD, "status": "failed"})

    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["status"] == "failed"
    assert saved["worker_report"]["ranked_candidates"] == WORKER_REPORT["ranked_candidates"]


def test_unparsable_prior_file_is_not_silently_destroyed(art):
    path, task_id = art
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{not json at all", encoding="utf-8")

    AR.write_artifact("LEGS", task_id, dict(RUNNER_RECORD))       # must not raise

    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["status"] == "completed"
    assert "{not json at all" in json.dumps(saved), "unparsable prior content was destroyed"
