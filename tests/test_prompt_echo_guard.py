"""The prompt-echo guard was inert, so prompts were being stored as if they were findings.

`containment.wrap_compact` puts a marker line in front of a summary before it is stored, and
`save_agent_result` tested `summary.startswith("Query:")` against that wrapped text. It could
never match. NOSE's task_history had two of four entries holding the entire prompt verbatim --
which then re-enters the prompt on every future dispatch, the self-amplifying token sink the
guard was written to prevent.

These pin both halves: the unwrap, and the guard that depends on it.
"""
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import agent_runner as AR  # noqa: E402
import containment as C  # noqa: E402

PROMPT_ECHO = ("Query: You are NOSE - Enumeration and simple curl requests for endpoint "
               "discovery. Your tools: curl, ffuf, nikto, nmap, nuclei.")
FINDINGS = ("crAPI confirmed behind openresty/1.27.1.2. No version-matched CVEs apply to this "
            "host. Next: enumerate /identity, /community, /workshop.")


class UnwrapCompactTest(unittest.TestCase):
    def test_recovers_the_body_from_a_real_envelope(self):
        wrapped = C.wrap_compact(PROMPT_ECHO, source="worker:NOSE task:abc123")
        self.assertTrue(wrapped.startswith(C._BEGIN_COMPACT))
        self.assertEqual(C.unwrap_compact(wrapped).strip(), PROMPT_ECHO)

    def test_body_is_recovered_when_findings_were_present(self):
        wrapped = C.wrap_compact(FINDINGS, source="worker:NOSE task:abc123",
                                 findings=[C.Finding("invisible-chars", "1 removed")])
        self.assertEqual(C.unwrap_compact(wrapped).strip(), FINDINGS)

    def test_unwrapped_text_passes_through_unchanged(self):
        self.assertEqual(C.unwrap_compact(PROMPT_ECHO), PROMPT_ECHO)
        self.assertEqual(C.unwrap_compact(FINDINGS), FINDINGS)

    def test_marker_with_no_body_yields_empty(self):
        self.assertEqual(C.unwrap_compact(C._BEGIN_COMPACT + " | scan clean]"), "")

    def test_handles_none_and_non_str(self):
        self.assertEqual(C.unwrap_compact(None), "")
        self.assertEqual(C.unwrap_compact(""), "")


class SummaryEchoGuardTest(unittest.TestCase):
    """The regression: a WRAPPED echo must be detected, not just a bare one."""

    def test_wrapped_prompt_echo_is_detected(self):
        wrapped = C.wrap_compact(PROMPT_ECHO, source="worker:NOSE task:abc123")
        self.assertTrue(AR._summary_is_echo(wrapped),
                        "this is the case that silently failed in production")

    def test_bare_prompt_echo_is_still_detected(self):
        self.assertTrue(AR._summary_is_echo(PROMPT_ECHO))
        self.assertTrue(AR._summary_is_echo("You are NOSE - something"))

    def test_genuine_findings_are_not_mistaken_for_an_echo(self):
        self.assertFalse(AR._summary_is_echo(C.wrap_compact(FINDINGS, source="worker:NOSE")))
        self.assertFalse(AR._summary_is_echo(FINDINGS))

    def test_a_timeout_summary_survives(self):
        """The real second entry in NOSE's memory -- a failure notice, not an echo."""
        wrapped = C.wrap_compact("TIMEOUT", source="worker:NOSE task:4e5ee827")
        self.assertFalse(AR._summary_is_echo(wrapped))
        self.assertEqual(C.unwrap_compact(wrapped).strip(), "TIMEOUT")

    def test_empty_and_none_are_not_echoes(self):
        self.assertFalse(AR._summary_is_echo(""))
        self.assertFalse(AR._summary_is_echo(None))

    def test_a_realistic_hermes_chat_stdout_is_recognised_as_an_echo(self):
        """`hermes chat` prints the query before answering, so stdout OPENS with the prompt.

        That is why the queue's `_summarize(stdout)` produced an echo dressed as a result, on a
        path separate from the memory guard.
        """
        stdout = PROMPT_ECHO + "\n\n╭─ Hermes ─╮\ncrAPI is up behind openresty.\n"
        self.assertTrue(AR._summary_is_echo(stdout))
        # And once wrapped for the queue, it must still be recognised.
        self.assertTrue(AR._summary_is_echo(C.wrap_compact(stdout, source="worker:NOSE task:x")))

    def test_stdout_that_opens_with_findings_is_not_an_echo(self):
        stdout = "crAPI is up behind openresty/1.27.1.2. No version-matched CVEs apply.\n"
        self.assertFalse(AR._summary_is_echo(stdout))
        self.assertFalse(AR._summary_is_echo(C.wrap_compact(stdout, source="worker:NOSE")))


class SaveAgentResultTest(unittest.TestCase):
    """End-to-end: what actually lands in the limb's memory file."""

    def setUp(self):
        limb = AR.AGENTS_DIR / "NOSE"
        limb.mkdir(parents=True, exist_ok=True)
        self.mem = limb / "memory.json"

    def _stored(self):
        return json.loads(self.mem.read_text(encoding="utf-8"))["task_history"][-1]

    def test_a_wrapped_echo_is_suppressed_in_memory(self):
        AR.save_agent_result("NOSE", {"id": "t1", "payload": "do a thing"},
                             {"status": "completed",
                              "summary": C.wrap_compact(PROMPT_ECHO, source="worker:NOSE")})
        self.assertEqual(self._stored()["summary"], "prompt echo suppressed")

    def test_real_findings_are_stored_with_their_envelope_intact(self):
        AR.save_agent_result("NOSE", {"id": "t2", "payload": "do a thing"},
                             {"status": "completed",
                              "summary": C.wrap_compact(FINDINGS, source="worker:NOSE")})
        stored = self._stored()["summary"]
        self.assertIn("openresty", stored)
        self.assertIn(C._BEGIN_COMPACT, stored, "the untrusted-data marker must be preserved")


if __name__ == "__main__":
    unittest.main()
