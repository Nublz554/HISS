#!/usr/bin/env python3
"""Gate for the fixes goal: the board's suite AND its own doctor must both pass.

Design rules this follows (from the goal-brief authoring notes):

  * It runs a REAL check. "The tests pass" is verified by running them, not by grepping a response
    for the word "passing".
  * It FAILS CLOSED. Any unexpected exception exits non-zero, because a gate that crashes must
    never read as a pass.
  * It NAMES THE LAYER. An environment problem (wrong interpreter, missing pytest) must report as
    an environment failure, not as "the board is broken" -- otherwise a broken gate reads as a
    broken system forever.
  * It is scoped to the goal. It checks the suite and the board's health checks; it does not check
    anything the goal is not responsible for, or it could never go green.

Standard library only: it shells out to the board's own interpreter rather than importing the board,
so a missing dependency under the wrong python cannot masquerade as a failing test.
"""
import pathlib
import subprocess
import sys

BOARD = pathlib.Path(r"{REPO_ROOT}/HISS")
TIMEOUT_S = 900


def run(label, args):
    """Run one check. Returns 0 on pass, 1 on a real failure, 2 on an environment failure."""
    try:
        proc = subprocess.run(args, cwd=str(BOARD), capture_output=True, text=True,
                              timeout=TIMEOUT_S)
    except FileNotFoundError as exc:
        print("GATE FAIL [environment] %s: %s is not runnable here (%s)" % (label, args[0], exc))
        return 2
    except Exception as exc:                                    # noqa: BLE001
        print("GATE FAIL [environment] %s could not run: %s: %s"
              % (label, type(exc).__name__, exc))
        return 2

    out = (proc.stdout or "") + (proc.stderr or "")
    tail = [ln for ln in out.strip().splitlines() if ln.strip()][-3:]
    if proc.returncode != 0:
        print("GATE FAIL [%s] exit=%d" % (label, proc.returncode))
        for line in tail:
            print("            %s" % line)
        # Distinguish "the board is broken" from "we could not test the board".
        if "No module named pytest" in out or "No module named 'pytest'" in out:
            print("            (this is an ENVIRONMENT failure: pytest is not importable here)")
            return 2
        return 1
    print("GATE OK   [%s] %s" % (label, tail[-1] if tail else "passed"))
    return 0


def main():
    rc = run("tests", [sys.executable, "-m", "pytest", "-q", "--no-header"])
    if rc == 0:
        rc = run("doctor", [sys.executable, "doctor.py"])
    return rc


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:                                    # noqa: BLE001
        print("GATE FAIL [environment] the gate itself raised: %s: %s"
              % (type(exc).__name__, exc))
        sys.exit(2)
