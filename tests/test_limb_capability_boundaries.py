"""D12: capability boundaries must be PER-LIMB, and the residual must be named.

The gap D12 records is that `BASE_WORKER_TOOLSETS` is one global set handed to every limb, so
the per-limb tool configs are advisory. The narrowing added here is deliberately conservative:

  * a limb is narrowed ONLY by a constraint its own config literally declares, because
    inferring a need from a tool name is exactly what removed every toolset and bricked the
    board (see technique_guard's module docstring);
  * silence is not a claim -- a limb with no constraints keeps the full base;
  * nothing can ever ADD a toolset back, so a boundary only ever narrows.

And the honest part: removing `web` does NOT isolate the network, because `terminal` can still
reach it. The explanation must say so, or the removal reads as a guarantee it is not.
"""
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import technique_guard as TG  # noqa: E402

BOARD = pathlib.Path(__file__).resolve().parents[1]


class LimbBoundaryTest(unittest.TestCase):
    def test_declared_no_active_requests_removes_network_egress_only(self):
        cfg = {"constraints": {"no_active_requests": True}}
        base = TG.limb_base_toolsets(cfg)
        self.assertNotIn("web", base)
        self.assertIn("terminal", base)          # its tools are run through the shell
        self.assertIn("file", base)
        self.assertIn("code_execution", base)

    def test_silence_is_not_a_claim(self):
        """A limb that declares no constraints keeps the full base -- no inference."""
        self.assertEqual(TG.limb_base_toolsets({}), TG.BASE_WORKER_TOOLSETS)
        self.assertEqual(TG.limb_base_toolsets({"constraints": {}}), TG.BASE_WORKER_TOOLSETS)
        self.assertEqual(TG.limb_base_toolsets(None), TG.BASE_WORKER_TOOLSETS)

    def test_declared_no_shell_removes_terminal(self):
        base = TG.limb_base_toolsets({"constraints": {"no_shell": True}})
        self.assertNotIn("terminal", base)
        self.assertIn("web", base)

    def test_falsey_constraint_removes_nothing(self):
        """`no_active_requests: false` is a statement that it IS needed."""
        self.assertEqual(TG.limb_base_toolsets({"constraints": {"no_active_requests": False}}),
                         TG.BASE_WORKER_TOOLSETS)

    def test_unknown_constraint_names_are_not_guessed_at(self):
        base = TG.limb_base_toolsets({"constraints": {"read_mode_only": True, "whatever": True}})
        self.assertEqual(base, TG.BASE_WORKER_TOOLSETS)

    def test_limb_and_engagement_boundaries_intersect(self):
        """Both narrow; neither can widen. The result is the intersection of what is allowed."""
        cfg = {"constraints": {"no_active_requests": True}}          # removes web
        base = TG.limb_base_toolsets(cfg)
        allowed = TG.allowed_toolsets(["shell"], base)               # engagement also denies shell
        self.assertNotIn("web", allowed)
        self.assertNotIn("terminal", allowed)
        self.assertIn("file", allowed)

    def test_narrowing_can_never_add_a_toolset_back(self):
        cfg = {"constraints": {"no_active_requests": True}}
        self.assertTrue(TG.limb_base_toolsets(cfg) <= TG.BASE_WORKER_TOOLSETS)

    def test_boundaries_that_empty_the_set_still_refuse_to_launch(self):
        """The existing guarantee must survive per-limb narrowing."""
        cfg = {"constraints": {"no_active_requests": True, "no_shell": True}}
        base = TG.limb_base_toolsets(cfg)
        self.assertIsNone(TG.toolset_arg(["code-execution", "local-file-access"], base))

    # -- the residual must be stated, not implied ----------------------------

    def test_explanation_names_the_network_residual(self):
        """With `terminal` present, network isolation is NOT achieved. Say it."""
        text = TG.residual_note(TG.limb_base_toolsets({"constraints": {"no_active_requests": True}}))
        self.assertIn("terminal", text)
        self.assertIn("not isolated", text.lower())

    def test_no_residual_claimed_when_terminal_is_absent(self):
        text = TG.residual_note(TG.limb_base_toolsets({"constraints": {"no_shell": True}}))
        self.assertNotIn("not isolated", text.lower())

    def test_explain_reports_the_limb_derivation(self):
        cfg = {"constraints": {"no_active_requests": True}}
        base = TG.limb_base_toolsets(cfg)
        text = TG.explain([], base=base)
        self.assertNotIn("no capability boundaries", text)   # it is NOT unbounded any more
        self.assertIn("web", text)


class RealLimbConfigTest(unittest.TestCase):
    """Against the board's actual limb configs, not fixtures."""

    def _cfg(self, name):
        return json.loads((BOARD / "agents" / name / "config.json").read_text(encoding="utf-8"))

    def test_eyes_is_narrowed_because_it_declares_no_active_requests(self):
        cfg = self._cfg("EYES")
        self.assertTrue(cfg["constraints"].get("no_active_requests"))
        base = TG.limb_base_toolsets(cfg)
        self.assertNotIn("web", base, "EYES declares no_active_requests and must not get web")
        self.assertIn("terminal", base)

    def test_limbs_that_declare_nothing_keep_the_full_base(self):
        for name in ("LEGS", "NOSE", "HANDS"):
            cfg = self._cfg(name)
            if cfg.get("constraints", {}).get("no_active_requests"):
                continue
            self.assertEqual(TG.limb_base_toolsets(cfg), TG.BASE_WORKER_TOOLSETS,
                             "%s declares no boundary and must not be silently narrowed" % name)


class DoctorCheckHasTeethTest(unittest.TestCase):
    """The health check must be able to FAIL.

    A check computed the same way as the thing it verifies is a tautology: it cannot fail, so it
    cannot catch the regression it exists for. The autouse conftest fixture redirects
    `agent_runner.AGENTS_DIR` to a temp board, so these write a limb that DECLARES a boundary
    into that same directory and require the check to notice when enforcement disappears.
    """

    def setUp(self):
        import agent_runner as AR
        self.AR = AR
        limb = AR.AGENTS_DIR / "EYES"
        limb.mkdir(parents=True, exist_ok=True)
        (limb / "config.json").write_text(json.dumps({
            "agent_name": "EYES",
            "constraints": {"no_active_requests": True},
        }, indent=2), encoding="utf-8")

    def test_passes_when_enforced_and_states_the_residual(self):
        import doctor
        ok, detail = doctor.check_capability_boundaries()
        self.assertTrue(ok, detail)
        self.assertIn("EYES", detail)             # the narrowed limb is named
        self.assertIn("-web", detail)             # and what it lost
        self.assertIn("NOT isolated", detail)     # and the residual, on every run

    def test_fails_if_the_runner_reverts_to_one_global_base(self):
        import doctor
        old = self.AR._capability_toolsets
        self.AR._capability_toolsets = lambda agent, denials: ",".join(
            sorted(self.AR.TG.BASE_WORKER_TOOLSETS))
        try:
            ok, detail = doctor.check_capability_boundaries()
        finally:
            self.AR._capability_toolsets = old
        self.assertFalse(ok, "a revert to the global base MUST fail the check")
        self.assertIn("NOT enforced", detail)
        self.assertIn("EYES", detail)

    def test_fails_if_a_bounded_limb_could_not_launch(self):
        import doctor
        old = self.AR._capability_toolsets
        self.AR._capability_toolsets = lambda agent, denials: None
        try:
            ok, detail = doctor.check_capability_boundaries()
        finally:
            self.AR._capability_toolsets = old
        self.assertFalse(ok)
        self.assertIn("could not launch", detail)


if __name__ == "__main__":
    unittest.main()
