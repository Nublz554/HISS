#!/usr/bin/env python3
"""A SUCCESSFUL worker that reports a timeout must not be recorded as a failed task.

Observed 2026-10-29: a 20-request pass over {CLIENT}'s staging hosts exited 0, emitted a valid
handoff line and a full report -- and was recorded `failed` with
`failure_reason: connection-failure: connection timed out`, because its REPORT listed one staging
host that did not answer ("NO answer: connection timed out after 25 s"). The whole result would have
been discarded.

The function's own docstring already states the rule the caller was not honouring:

    "Only meaningful once a task has already failed -- a successful task may quote 'connection
     refused' from a sub-path while still returning findings. The caller applies this only on
     failure and only when no provider failure was found."

Provider markers must stay UNCONDITIONAL (a provider 404 exits 0 while meaning nothing ran, which is
why they are checked first). Network markers must be gated on the run having actually failed.

Run: python -m pytest tests/test_network_failure_gate.py -q
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import agent_runner as AR


#: text lifted from the real report that triggered the defect
TARGET_DATA_TIMEOUT = (
    "staging.api.jr.airstarfinance.net - same IP, NO answer: connection timed out after 25 s.\n"
    "DONE|NOSE-P6|20/40 requests; staging cluster unreachable from the public internet\n"
)
TARGET_DATA_DNS = (
    "staging.help.jr.mi.com - getaddrinfo failed: Name or service not known\n"
    "DONE|NOSE-P6|staging names do not resolve\n"
)


@pytest.fixture()
def wired(tmp_path, monkeypatch):
    """Point the runner's I/O at tmp and let the test supply the worker's return directly."""
    monkeypatch.setattr(AR, "LOG_DIR", tmp_path / "logs")
    monkeypatch.setattr(AR, "FINDINGS_DIR", tmp_path / "findings")
    (tmp_path / "logs").mkdir(parents=True, exist_ok=True)

    def fake_run(cmd, fo, fe, timeout, pidfile=None, env=None):
        # `env` arrives because the launcher now hands the worker a proxy environment; a stub
        # that has not kept up with the signature raises TypeError and reads as a gate failure.
        return fake_run.rc, fake_run.stdout, "", fake_run.timed_out

    fake_run.rc, fake_run.stdout, fake_run.timed_out = 0, "", False
    monkeypatch.setattr(AR, "_run_worker", fake_run)
    return fake_run


def test_successful_worker_quoting_a_timeout_is_still_a_success(wired):
    wired.rc, wired.stdout, wired.timed_out = 0, TARGET_DATA_TIMEOUT, False

    result = AR.execute_with_hermes("m", "task", timeout=5, agent="NOSE", task_id="t1")

    assert result["success"] is True, "a target-derived timeout flipped a successful run to failed"
    assert result["failure_reason"] is None
    assert result["returncode"] == 0


def test_successful_worker_quoting_dns_failure_is_still_a_success(wired):
    wired.rc, wired.stdout, wired.timed_out = 0, TARGET_DATA_DNS, False

    result = AR.execute_with_hermes("m", "task", timeout=5, agent="NOSE", task_id="t2")

    assert result["success"] is True
    assert result["failure_reason"] is None


def test_a_real_timeout_failure_is_still_named(wired):
    """The gate must not silence the D9 classification when the run genuinely failed."""
    wired.rc, wired.stdout, wired.timed_out = 1, TARGET_DATA_TIMEOUT, False

    result = AR.execute_with_hermes("m", "task", timeout=5, agent="NOSE", task_id="t3")

    assert result["success"] is False
    assert result["failure_reason"] == "connection-failure: connection timed out"


def test_a_real_dns_failure_is_still_named(wired):
    wired.rc, wired.stdout, wired.timed_out = 1, TARGET_DATA_DNS, False

    result = AR.execute_with_hermes("m", "task", timeout=5, agent="NOSE", task_id="t4")

    assert result["success"] is False
    assert result["failure_reason"] == "dns-failure: getaddrinfo failed"


def test_provider_markers_stay_unconditional(wired):
    """A provider 404 exits 0 while meaning nothing ran -- this check must NOT be gated on rc."""
    wired.rc, wired.timed_out = 0, False
    wired.stdout = "http 404: model does not exist in our configuration\n"

    result = AR.execute_with_hermes("m", "task", timeout=5, agent="NOSE", task_id="t5")

    assert result["success"] is False
    assert "model call failed" in result["failure_reason"]
