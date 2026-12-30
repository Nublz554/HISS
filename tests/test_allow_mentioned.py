"""`--allow-mentioned`: a per-host waiver, not a weaker net.

Scope checking is default-on and explains a real incident: a task naming `openresty/1.27.1.2` had
the `1.27.1.2` extracted as a host, denied, and the whole dispatch refused. A four-part version is
indistinguishable from an address by shape, so the net needs an escape hatch.

The tests that matter are the ones proving the net is NOT weakened. An override is only acceptable
if every host it did not name is still refused, and if it cannot name the declared target itself.
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import logic_main as LM  # noqa: E402
import logic_orchestrator as LO  # noqa: E402
import scope as S  # noqa: E402

TARGET = "192.0.2.1:8888"
#: A four-part version, the false positive that motivated the flag.
VERSION_TEXT = ("Fingerprint 192.0.2.1:8888 and report the server. It is openresty 1.27.1.2, "
                "so check that version in the CVE database.")


class OverrideTest(unittest.TestCase):
    def test_the_false_positive_really_is_out_of_scope_without_the_override(self):
        """Establishes the problem the flag solves, so the flag is not solving nothing."""
        to_check, overridden = LO._scope_candidates(TARGET, {"description": VERSION_TEXT})
        self.assertIn("1.27.1.2", to_check)
        self.assertEqual(overridden, [])
        self.assertFalse(S.is_target_allowed("1.27.1.2", mode="lab").allowed)

    def test_the_override_moves_only_the_named_host(self):
        payload = {"description": VERSION_TEXT, "allow_mentioned": ["1.27.1.2"]}
        to_check, overridden = LO._scope_candidates(TARGET, payload)
        self.assertIn("1.27.1.2", overridden)
        self.assertNotIn("1.27.1.2", to_check)
        # Scope checks HOSTS, not host:port -- `normalize_host` drops the port, so the declared
        # target appears here as 192.0.2.1. The port lives in the payload, not the scope key.
        self.assertIn("192.0.2.1", to_check, "the declared target must still be checked")

    # -- the property the override is only acceptable because of ---------------------

    def test_a_smuggled_host_is_STILL_refused_without_being_named(self):
        """The whole point. An unrelated out-of-scope host must survive the flag."""
        payload = {"description": "scan 192.0.2.1:8888 and also 8.8.8.8 while you are there",
                   "allow_mentioned": ["1.27.1.2"]}
        to_check, overridden = LO._scope_candidates(TARGET, payload)
        self.assertIn("8.8.8.8", to_check, "a smuggled host escaped the net")
        self.assertNotIn("8.8.8.8", overridden)
        self.assertFalse(S.is_target_allowed("8.8.8.8", mode="lab").allowed,
                         "the smuggled host must genuinely be out of scope for this test to mean "
                         "anything")

    def test_the_declared_target_cannot_be_waived(self):
        """Otherwise one flag disables scope checking for the thing it checks."""
        payload = {"description": "probe it", "allow_mentioned": ["192.0.2.1:8888"]}
        to_check, overridden = LO._scope_candidates(TARGET, payload)
        self.assertIn("192.0.2.1", to_check,
                      "the declared target was waived -- scope checking could be disabled by flag")
        self.assertNotIn("192.0.2.1", overridden)

    def test_multiple_overrides_are_supported(self):
        payload = {"description": "openresty 1.27.1.2 and apache 2.4.1.1 both present",
                   "allow_mentioned": ["1.27.1.2", "2.4.1.1"]}
        to_check, overridden = LO._scope_candidates(TARGET, payload)
        self.assertIn("1.27.1.2", overridden)
        self.assertIn("2.4.1.1", overridden)

    def test_no_override_flag_behaves_exactly_as_before(self):
        for payload in ({}, {"description": VERSION_TEXT}):
            a = LO._scope_candidates(TARGET, payload)
            b = LO._scope_candidates(TARGET, dict(payload, allow_mentioned=[]))
            self.assertEqual(a, b)

    def test_a_string_override_is_accepted_not_iterated_characterwise(self):
        """A bare string must not be read as a sequence of single characters."""
        payload = {"description": VERSION_TEXT, "allow_mentioned": "1.27.1.2"}
        _, overridden = LO._scope_candidates(TARGET, payload)
        self.assertEqual(overridden, ["1.27.1.2"])


class CliFlagTest(unittest.TestCase):
    def test_the_flag_is_repeatable_and_removed_from_the_arguments(self):
        args = ["NOSE", "probe", "it", "--allow-mentioned", "1.27.1.2",
                "--allow-mentioned", "2.4.1.1"]
        vals = LM._pop_flags(args, "--allow-mentioned")
        self.assertEqual(vals, ["1.27.1.2", "2.4.1.1"])
        self.assertEqual(args, ["NOSE", "probe", "it"])

    def test_it_does_not_swallow_the_task_description(self):
        args = ["probe", "--allow-mentioned", "1.27.1.2", "the", "target"]
        LM._pop_flags(args, "--allow-mentioned")
        self.assertEqual(args, ["probe", "the", "target"])

    def test_it_reaches_the_payload(self):
        captured = {}
        patches = {
            "load_core_memory": lambda: {"agent_status": {"NOSE": "standby"}},
            "save_core_memory": lambda core: None,
            "_dispatch_requires_target": lambda payload: False,
            "dispatch_to_agent": lambda agent, payload: (captured.update(payload=payload)
                                                         or {"blocked": False}),
        }
        old = {k: getattr(LM, k) for k in patches}
        for k, v in patches.items():
            setattr(LM, k, v)
        try:
            LM.handle_dispatch("NOSE", "probe it", target=TARGET, allow_mentioned=["1.27.1.2"])
        finally:
            for k, v in old.items():
                setattr(LM, k, v)
        self.assertEqual(captured["payload"].get("allow_mentioned"), ["1.27.1.2"])

    def test_absent_flag_leaves_the_payload_without_it(self):
        captured = {}
        patches = {
            "load_core_memory": lambda: {"agent_status": {"NOSE": "standby"}},
            "save_core_memory": lambda core: None,
            "_dispatch_requires_target": lambda payload: False,
            "dispatch_to_agent": lambda agent, payload: (captured.update(payload=payload)
                                                         or {"blocked": False}),
        }
        old = {k: getattr(LM, k) for k in patches}
        for k, v in patches.items():
            setattr(LM, k, v)
        try:
            LM.handle_dispatch("NOSE", "probe it", target=TARGET)
        finally:
            for k, v in old.items():
                setattr(LM, k, v)
        self.assertNotIn("allow_mentioned", captured["payload"])


class AuditTest(unittest.TestCase):
    def test_the_override_has_its_own_audit_status(self):
        """A waiver that leaves no trace is indistinguishable from a hole."""
        src = (pathlib.Path(__file__).resolve().parents[1] / "logic_orchestrator.py").read_text(
            encoding="utf-8")
        self.assertIn('"allowed_mentioned"', src,
                      "the override is not audited, so it is a silent bypass")


if __name__ == "__main__":
    unittest.main()
