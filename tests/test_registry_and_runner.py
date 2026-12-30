"""Regression tests for the D3 / D4 / D5 / D8 patches.

  D3  the registry must not advertise a model that no provider catalog knows
  D4  registry tier names and TIER_CAPS keys must be the same set
  D5  first-run memory defaults must name models that exist in the registry
  D8  a worker's exit must be classified (signal vs clean exit vs timeout), and the
      memory pressure at spawn must be recorded
"""
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import agent_runner as AR            # noqa: E402
import logic_orchestrator as LO      # noqa: E402

PHANTOM = "nemotron-3.5-lightning-free"


class TestD3RegistryDoesNotAdvertiseThePhantom(unittest.TestCase):
    """D3: this id sat at the head of the `utility` chain and 404'd on the provider side."""

    def _registry(self):
        return json.loads((ROOT / "model_registry.json").read_text(encoding="utf-8"))

    def test_no_tier_chain_names_the_phantom(self):
        reg = self._registry()
        for tier, chain in reg["conglomerate"].items():
            self.assertNotIn(PHANTOM, chain, f"{tier} chain still advertises the dead model")

    def test_the_phantom_is_gone_from_caps_and_weekly_limits(self):
        reg = self._registry()
        self.assertNotIn(PHANTOM, reg["caps"])
        self.assertNotIn(PHANTOM, reg["weekly_limits"])

    def test_every_tier_still_has_at_least_one_model(self):
        # The fix removed a chain entry; an emptied chain would be a worse bug than the one
        # it replaced (a dispatch routed there would have nothing to try).
        for tier, chain in self._registry()["conglomerate"].items():
            self.assertTrue(chain, f"{tier} chain is empty")

    def test_shipped_registry_validates_clean(self):
        self.assertEqual(LO.validate_registry(), [],
                         "the shipped registry has structural drift")

    def test_validator_catches_an_id_no_catalog_knows(self, ):
        tmp = pathlib.Path(self._tmpdir())
        reg = self._registry()
        reg["conglomerate"]["utility"].append("totally-made-up-model-free")
        (tmp / "registry.json").write_text(json.dumps(reg), encoding="utf-8")
        problems = LO.validate_registry(registry_path=tmp / "registry.json")
        self.assertTrue(any("totally-made-up-model-free" in p for p in problems),
                        "a never-existed id must be reported")

    def test_the_validators_honest_limit_is_real(self):
        """Documented limit: cache membership is NOT proof a model resolves.

        The provider cache still listed the phantom after the provider had dropped it, so
        a registry entry checked only against the cache passes while the id 404s. This test
        pins that limit so nobody mistakes a clean validate_registry() for a live check.
        """
        tmp = pathlib.Path(self._tmpdir())
        reg = self._registry()
        reg["conglomerate"]["utility"].append(PHANTOM)
        (tmp / "registry.json").write_text(json.dumps(reg), encoding="utf-8")
        # A fake cache that knows EVERY registry id *and* the phantom -- which is precisely
        # the real situation: the provider cache still listed it after the provider dropped it.
        ids = set()
        for chain in reg["conglomerate"].values():
            ids.update(chain)
        ids.update(reg["caps"])
        ids.update(reg["weekly_limits"])
        (tmp / "cache.json").write_text(
            json.dumps({"catalog": {"models": sorted(ids)}}), encoding="utf-8")
        self.assertEqual(
            LO.validate_registry(registry_path=tmp / "registry.json",
                                 cache_path=tmp / "cache.json"),
            [],
            "a stale cache makes a dead id look fine -- that is the known limit")

    def test_unreadable_cache_is_reported_not_silently_clean(self):
        tmp = pathlib.Path(self._tmpdir())
        (tmp / "registry.json").write_text(json.dumps(self._registry()), encoding="utf-8")
        problems = LO.validate_registry(registry_path=tmp / "registry.json",
                                        cache_path=tmp / "nope.json")
        self.assertTrue(any("cache" in p for p in problems))

    def _tmpdir(self):
        import shutil
        import tempfile
        d = pathlib.Path(tempfile.mkdtemp(prefix="hiss_reg_"))
        # mkdtemp leaves the directory behind; 198 of these had accumulated in %LOCALAPPDATA%\Temp.
        self.addCleanup(shutil.rmtree, d, True)
        return d


class TestD4TierKeysMatch(unittest.TestCase):
    """D4: `operator` was configured in the registry but absent from TIER_CAPS."""

    def test_registry_tier_names_equal_tier_caps_keys(self):
        reg = json.loads((ROOT / "model_registry.json").read_text(encoding="utf-8"))
        self.assertEqual(set(reg["conglomerate"]), set(LO.TIER_CAPS),
                         "registry tiers and TIER_CAPS keys must be the same set")

    def test_operator_resolves_as_itself_not_as_local(self):
        self.assertEqual(LO.resolve_tier("operator"), "operator")
        self.assertIn("operator", LO.TIER_CAPS)

    def test_operator_shares_locals_allowance(self):
        # The registry gives `operator` the same model list as `local`, so the cap must
        # match -- otherwise the tier is silently re-priced, which is the bug in reverse.
        self.assertEqual(LO.TIER_CAPS["operator"], LO.TIER_CAPS["local"])

    def test_an_unknown_tier_still_gets_the_smallest_allowance(self):
        self.assertEqual(LO.resolve_tier("nonexistent-tier"), LO.DEFAULT_TIER)
        self.assertEqual(LO.resolve_tier(None), LO.DEFAULT_TIER)
        self.assertEqual(LO.resolve_tier(""), LO.DEFAULT_TIER)

    def test_tier_names_are_case_insensitive(self):
        self.assertEqual(LO.resolve_tier("CLOUD"), "cloud")


class TestD5MemoryDefaultsExist(unittest.TestCase):
    """D5: the first-run default seeded a model in neither the registry nor caps."""

    def test_default_routing_names_are_all_known(self):
        reg = json.loads((ROOT / "model_registry.json").read_text(encoding="utf-8"))
        known = set(reg["caps"]) | set(reg["weekly_limits"])
        for tier, chain in reg["conglomerate"].items():
            known.update(chain)

        core = LO.load_core_memory()          # conftest isolates CORE_MEMORY to a temp path
        routing = core["session_vars"]["model_routing"]
        for tier, model in routing.items():
            self.assertIn(model, known,
                          f"first-run routing for {tier!r} names {model!r}, which the "
                          f"registry does not know")

    def test_the_dead_default_is_gone(self):
        core = LO.load_core_memory()
        self.assertNotIn("deepseek-coder:1.3b",
                         json.dumps(core["session_vars"]["model_routing"]))
        # And not in the live code either. Comment lines are excluded deliberately: the D5
        # fix documents the old value in a comment, and a blanket grep flags that.
        src = (ROOT / "logic_orchestrator.py").read_text(encoding="utf-8")
        lines = [x for x in src.splitlines() if not x.lstrip().startswith("#")]
        self.assertNotIn("deepseek-coder:1.3b", chr(10).join(lines))


class TestD8ExitClassification(unittest.TestCase):
    """D8: a signal death looked identical to an ordinary model failure."""

    def test_clean_exit_is_ok(self):
        self.assertEqual(AR._exit_reason(0), "ok")

    def test_sigterm_is_named(self):
        # 143 = 128 + 15, exactly what LEGS b0a6aab9 returned when something outside the
        # runner killed it. The runner used to report this as a bare non-zero exit.
        self.assertEqual(AR._exit_reason(143), "signal:15")

    def test_negative_returncode_is_named(self):
        self.assertEqual(AR._exit_reason(-15), "signal:15")

    def test_ordinary_failure_is_not_called_a_signal(self):
        self.assertEqual(AR._exit_reason(1), "exit:1")
        self.assertEqual(AR._exit_reason(2), "exit:2")

    def test_timeout_wins_over_returncode(self):
        self.assertEqual(AR._exit_reason(-1, timed_out=True), "timeout")

    def test_free_ram_is_measured(self):
        v = AR._free_ram_mb()
        if v is None:
            self.skipTest("no memory query available on this host")
        self.assertIsInstance(v, int)
        self.assertGreater(v, 0, "free RAM should be a positive MB number")

    def test_runner_reports_exit_reason_and_spawn_ram_on_timeout(self):
        import subprocess
        from unittest import mock
        exc = subprocess.TimeoutExpired("hermes", 900)
        with mock.patch.object(AR, "_run_worker", side_effect=exc):
            r = AR.execute_with_hermes("some/model", "prompt")
        self.assertEqual(r["exit_reason"], "timeout")
        self.assertIn("spawn_free_ram_mb", r)
        self.assertIn("post_free_ram_mb", r)

    def test_runner_names_a_signal_kill_in_failure_reason(self):
        import subprocess
        from unittest import mock
        with mock.patch.object(AR, "_run_worker",
                               return_value=(143, "partial work", "", False)):
            r = AR.execute_with_hermes("some/model", "prompt")
        self.assertFalse(r["success"])
        self.assertEqual(r["exit_reason"], "signal:15")
        self.assertIn("killed by", r["failure_reason"])
        self.assertIn("free RAM at spawn", r["failure_reason"])


if __name__ == "__main__":
    unittest.main()
