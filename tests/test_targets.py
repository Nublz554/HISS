"""The target registry: a spelling aid that VALIDATES, never an authorisation bypass.

The property under test is the one that matters: an unauthorised host cannot be registered, and
resolution returns the real host so the normal scope check still runs on it.
"""
import importlib
import json
import os
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import scope as S  # noqa: E402


class TestTargetRegistry(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["HISS_FINDINGS_HOME"] = self.tmp.name
        import findings_model as FM
        importlib.reload(FM)
        import targets
        importlib.reload(targets)
        self.T = targets
        self.FM = FM

        self._orig_art = S.ARTIFACT_PATH
        S.ARTIFACT_PATH = pathlib.Path(self.tmp.name) / "scope_active.json"

    def tearDown(self):
        S.ARTIFACT_PATH = self._orig_art
        os.environ.pop("HISS_FINDINGS_HOME", None)
        self.tmp.cleanup()

    def _approve(self, allow, engagement="acme"):
        art = S.build_scope(engagement=engagement, allow=allow, deny=[])
        S.ARTIFACT_PATH.write_text(json.dumps(art), encoding="utf-8")
        S.approve_scope(S.ARTIFACT_PATH, "t1")

    # ---- declaration validates, which is the whole point ----

    def test_an_unauthorised_host_cannot_be_registered(self):
        self._approve(["acme.test"])
        ok, msg = self.T.declare("evil", "evil.test", mode="program")
        self.assertFalse(ok)
        self.assertIn("not authorised", msg)
        self.assertEqual(self.T.load(), {}, "a refused declaration must store nothing")

    def test_an_authorised_host_registers_with_its_scope_hash(self):
        self._approve(["acme.test"])
        ok, msg = self.T.declare("a", "acme.test", mode="program", note="test")
        self.assertTrue(ok, msg)
        entry = self.T.load()["a"]
        self.assertEqual(entry["host"], "acme.test")
        self.assertEqual(entry["mode"], "program")
        self.assertTrue(entry["scope_hash_at_declaration"], "the hash in force is recorded")
        self.assertEqual(entry["note"], "test")

    def test_program_mode_without_an_approved_artifact_refuses(self):
        ok, msg = self.T.declare("a", "acme.test", mode="program")
        self.assertFalse(ok)
        self.assertIn("approved artifact", msg)

    def test_lab_mode_accepts_the_lab_network_and_refuses_public_hosts(self):
        ok, _ = self.T.declare("lab1", "192.0.2.101", mode="lab")
        self.assertTrue(ok)
        ok, msg = self.T.declare("pub", "acme.test", mode="lab")
        self.assertFalse(ok)
        self.assertIn("not authorised", msg)

    def test_repointing_an_existing_name_is_refused(self):
        self._approve(["acme.test", "other.test"])
        self.T.declare("a", "acme.test", mode="program")
        ok, msg = self.T.declare("a", "other.test", mode="program")
        self.assertFalse(ok)
        self.assertIn("already registered", msg)
        self.assertEqual(self.T.load()["a"]["host"], "acme.test", "the original stands")

    # ---- resolution: the alias becomes a host, literals pass through untouched ----

    def test_resolution_returns_the_real_host(self):
        self._approve(["acme.test"])
        self.T.declare("a", "acme.test", mode="program")
        host, why = self.T.resolve("@a")
        self.assertEqual(host, "acme.test")
        self.assertEqual(why, "")

    def test_a_literal_hostname_passes_straight_through(self):
        host, why = self.T.resolve("literal.test")
        self.assertEqual(host, "literal.test")
        self.assertEqual(why, "")

    def test_an_unknown_alias_names_what_is_registered(self):
        self._approve(["acme.test"])
        self.T.declare("a", "acme.test", mode="program")
        host, why = self.T.resolve("@nope")
        self.assertIsNone(host)
        self.assertIn("unknown target alias", why)
        self.assertIn("a", why, "the error lists the names that DO exist")

    def test_a_bare_at_sign_is_refused(self):
        host, why = self.T.resolve("@")
        self.assertIsNone(host)
        self.assertIn("empty", why)

    # ---- the store is engagement data and belongs outside OneDrive ----

    def test_the_store_lives_in_the_data_home(self):
        self.assertEqual(self.T.registry_path().parent, pathlib.Path(self.tmp.name))
        self.assertNotIn("OneDrive", str(self.T.registry_path()))

    def test_remove_clears_the_entry(self):
        self._approve(["acme.test"])
        self.T.declare("a", "acme.test", mode="program")
        ok, _ = self.T.remove("a")
        self.assertTrue(ok)
        self.assertEqual(self.T.load(), {})


if __name__ == "__main__":
    unittest.main()
