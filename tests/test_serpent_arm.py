"""serpent_arm: the wiring half must adopt only what is already here.

The properties under test are the ones that keep this from being a supply-chain hole:
no download/exec primitives in the module at all, a tool that does not resolve on this host
cannot be wired, auto-wiring cannot leave the local shelf, and every change is reversible.
"""
import ast
import json
import os
import pathlib
import re
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import serpent_arm as SA  # noqa: E402


class StaticScanTest(unittest.TestCase):
    """The module may not contain a way to fetch or run code.

    Scanned via the AST rather than by regex over the source text. This module's own docstring
    *describes* the primitives it refuses to use, so a text search flags the explanation and
    reports a hole that is not there. Parsing the tree looks at code and only code.
    """

    FORBIDDEN_MODULES = {"subprocess", "socket", "urllib", "requests", "httplib",
                         "ftplib", "telnetlib", "pty"}
    #: BARE calls only. `re.compile` is a regex; the builtin `compile` executes source. Matching
    #: on the attribute name alone would flag the former and hide a real hole in the noise.
    FORBIDDEN_BUILTINS = {"eval", "exec", "compile", "__import__"}
    FORBIDDEN_ATTR_PAIRS = {("os", "system"), ("os", "popen"), ("os", "execv"),
                            ("os", "execve"), ("os", "spawn"), ("os", "spawnv"),
                            ("os", "spawnl"), ("os", "startfile")}
    FORBIDDEN_ATTR_NAMES = {"popen", "system"}

    def _tree(self):
        return ast.parse(pathlib.Path(SA.__file__).read_text(encoding="utf-8"))

    def test_no_execution_or_network_primitives(self):
        imports, bare, attrs = set(), set(), set()
        for node in ast.walk(self._tree()):
            if isinstance(node, ast.Import):
                for a in node.names:
                    imports.add(a.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    imports.add(node.module.split(".")[0])
            elif isinstance(node, ast.Call):
                f = node.func
                if isinstance(f, ast.Name):
                    bare.add(f.id)
                elif isinstance(f, ast.Attribute):
                    if isinstance(f.value, ast.Name):
                        attrs.add((f.value.id, f.attr))
        self.assertFalse(imports & self.FORBIDDEN_MODULES,
                         "forbidden imports: %s" % sorted(imports & self.FORBIDDEN_MODULES))
        self.assertFalse(bare & self.FORBIDDEN_BUILTINS,
                         "forbidden builtin calls: %s" % sorted(bare & self.FORBIDDEN_BUILTINS))
        bad = {p for p in attrs if p in self.FORBIDDEN_ATTR_PAIRS}
        bad |= {a for _, a in attrs if a in self.FORBIDDEN_ATTR_NAMES}
        self.assertFalse(bad, "forbidden calls: %s" % sorted(bad))

    def test_no_urls_in_code(self):
        """A URL in code is the first half of a download path."""
        tree = self._tree()
        doc = ast.get_docstring(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if node.value == doc:
                    continue
                self.assertNotIn("://", node.value,
                                 "URL in code: %s" % node.value[:70])


class WiringGateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(self.tmp.name)
        self.shelf = root / "shelf"
        self.shelf.mkdir()
        (self.shelf / "gobuster.exe").write_bytes(b"MZ fake")
        self.agents = root / "agents"
        (self.agents / "NOSE").mkdir(parents=True)
        (self.agents / "NOSE" / "config.json").write_text(json.dumps({
            "agent_name": "NOSE",
            "tools": {"nuclei": {"command": "C:/tools/nuclei.exe -u {url}",
                                 "output_format": "jsonl"}},
        }, indent=2), encoding="utf-8")

        self._old_agents = SA.AGENTS_DIR
        self._old_shelf = os.environ.get(SA.SHELF_ENV)
        self._old_home = os.environ.get("HISS_FINDINGS_HOME")
        SA.AGENTS_DIR = self.agents
        os.environ[SA.SHELF_ENV] = str(self.shelf)
        os.environ["HISS_FINDINGS_HOME"] = str(root / "home")

    def tearDown(self):
        SA.AGENTS_DIR = self._old_agents
        for k, v in ((SA.SHELF_ENV, self._old_shelf), ("HISS_FINDINGS_HOME", self._old_home)):
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.tmp.cleanup()

    def _cfg(self):
        return json.loads((self.agents / "NOSE" / "config.json").read_text(encoding="utf-8"))

    # -- the download gate ---------------------------------------------------

    def test_refuses_tool_not_present_on_host(self):
        with self.assertRaises(ValueError) as ctx:
            SA.wire("NOSE", "ghost", spec={"command": "C:/nope/ghost.exe {args}"}, approve=True)
        self.assertIn("does not exist on this host", str(ctx.exception))

    def test_absolute_path_must_resolve(self):
        with self.assertRaises(ValueError):
            SA.wire("NOSE", "ghost", spec={"command": "C:/nope/ghost.exe {args}"},
                    approve=True, auto=False)

    # -- authorisation -------------------------------------------------------

    def test_no_authorisation_refuses(self):
        with self.assertRaises(ValueError) as ctx:
            SA.wire("NOSE", "gobuster")
        self.assertIn("needs authorisation", str(ctx.exception))

    def test_auto_cannot_leave_the_shelf(self):
        with self.assertRaises(ValueError) as ctx:
            SA.wire("NOSE", "offshelf", spec={"command": "C:/windows/system32/curl.exe {args}"},
                    auto=True)
        self.assertIn("limited to the local shelf", str(ctx.exception))

    def test_auto_accepts_shelf_tool(self):
        rec = SA.wire("NOSE", "gobuster", auto=True)
        self.assertEqual(rec["authorised_by"], "auto-shelf")
        self.assertIn("gobuster", self._cfg()["tools"])

    # -- spec validation -----------------------------------------------------

    def test_command_without_placeholder_is_rejected(self):
        with self.assertRaises(ValueError) as ctx:
            SA.wire("NOSE", "gobuster", spec={"command": "C:/x/gobuster.exe"}, approve=True)
        self.assertIn("placeholder", str(ctx.exception))

    def test_unknown_output_format_is_rejected(self):
        with self.assertRaises(ValueError) as ctx:
            SA.wire("NOSE", "gobuster",
                    spec={"command": "C:/x/gobuster.exe {args}", "output_format": "yaml"},
                    approve=True)
        self.assertIn("output_format", str(ctx.exception))

    # -- dry run -------------------------------------------------------------

    def test_dry_run_writes_nothing(self):
        rec = SA.wire("NOSE", "gobuster", dry_run=True)
        self.assertTrue(rec["dry_run"])
        self.assertNotIn("gobuster", self._cfg()["tools"])
        self.assertEqual(SA.load_wiring_log(), [])

    # -- reversibility -------------------------------------------------------

    def test_unwire_removes_and_logs(self):
        SA.wire("NOSE", "gobuster", auto=True)
        SA.unwire("NOSE", "gobuster")
        self.assertNotIn("gobuster", self._cfg()["tools"])
        actions = [r["action"] for r in SA.load_wiring_log()]
        self.assertEqual(actions, ["wire", "unwire"])

    def test_unwire_restores_shadowed_spec(self):
        """Wiring over an existing tool must not destroy it -- unwire puts it back."""
        real = pathlib.Path(self.tmp.name) / "new" / "gobuster.exe"
        real.parent.mkdir(parents=True, exist_ok=True)
        real.write_bytes(b"MZ fake")
        original = {"command": "C:/old/gobuster.exe {args}", "output_format": "text"}
        cfg = self._cfg()
        cfg["tools"]["gobuster"] = original
        (self.agents / "NOSE" / "config.json").write_text(json.dumps(cfg, indent=2),
                                                          encoding="utf-8")
        SA.wire("NOSE", "gobuster",
                spec={"command": "%s {args}" % str(real).replace("\\", "/"),
                      "output_format": "json"}, approve=True)
        self.assertEqual(self._cfg()["tools"]["gobuster"]["output_format"], "json")
        SA.unwire("NOSE", "gobuster")
        self.assertEqual(self._cfg()["tools"]["gobuster"], original)

    def test_unwire_unknown_tool_refuses(self):
        with self.assertRaises(ValueError):
            SA.unwire("NOSE", "never_existed")

    # -- provenance ----------------------------------------------------------

    def test_record_carries_provenance_and_evidence(self):
        SA.wire("NOSE", "gobuster", auto=True,
                evidence={"cve": "CVE-2026-0001", "signal": "KEV"})
        rec = SA.load_wiring_log()[-1]
        self.assertEqual(rec["limb"], "NOSE")
        self.assertEqual(rec["tool"], "gobuster")
        self.assertEqual(rec["evidence"]["cve"], "CVE-2026-0001")
        self.assertTrue(rec["resolved"])
        self.assertTrue(rec["at"])

    def test_backup_written_once(self):
        SA.wire("NOSE", "gobuster", auto=True)
        SA.wire("NOSE", "gobuster", auto=True)
        self.assertTrue((self.agents / "NOSE" / "config.json.bak").is_file())

    # -- inventory -----------------------------------------------------------

    def test_inventory_separates_declared_from_undeclared(self):
        inv = SA.inventory()
        self.assertIn("gobuster", inv["on_shelf"])
        self.assertIn("gobuster", inv["undeclared"])
        self.assertIn("nuclei", inv["declared"])
        self.assertNotIn("nuclei", inv["undeclared"])

    def test_missing_shelf_is_reported_not_crashed(self):
        os.environ[SA.SHELF_ENV] = str(self.shelf / "nope")
        inv = SA.inventory()
        self.assertFalse(inv["shelf_exists"])
        self.assertEqual(inv["on_shelf"], [])


if __name__ == "__main__":
    unittest.main()
