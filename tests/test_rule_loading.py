"""The rule loaders in maisecrets/detection/rule_loading.py act as they did inside core.py.

They moved out of core.py with no change of behaviour: each moved function reads every name it needs through core at
call time, so a patch or a rebinding of a core name reaches it; typing.get_type_hints works on each of them through
core; and a reload of core starts their tables over, as it did when they were core's.

Run: python3 -m unittest tests.test_rule_loading -v
"""
from __future__ import annotations

import ast
import builtins
import dis
import os
import subprocess
import sys
import tempfile
import types
import typing
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets.detection import core, rule_loading  # noqa: E402
from maisecrets.detection.regions import Active  # noqa: E402

MOVED = [n.name for n in ast.parse((ROOT / "maisecrets" / "detection" / "rule_loading.py").read_text(encoding="utf-8"))
         .body if isinstance(n, ast.FunctionDef)]
GENERIC = Active(regions=("generic",), languages=("en",), source="test")


def _global_reads(code: types.CodeType) -> set:
    out = {i.argval for i in dis.get_instructions(code) if i.opname in ("LOAD_GLOBAL", "LOAD_NAME")}
    for c in code.co_consts:
        if isinstance(c, types.CodeType):
            out |= _global_reads(c)
    return out


class MovedLoadersReadCoreTests(unittest.TestCase):
    def test_the_list_of_moved_functions_is_not_empty(self):
        self.assertIn("_load_presidio", MOVED)
        self.assertIn("rule_specs", MOVED)

    def test_each_moved_function_is_the_core_name(self):
        for name in MOVED:
            self.assertIs(getattr(core, name), getattr(rule_loading, name), name)

    def test_a_moved_function_reads_no_global_of_its_own_module(self):
        # a bare global would resolve in rule_loading, not in core: a patch of core.<name> would no longer reach it
        allowed = {"core"} | set(dir(builtins))
        for name in MOVED:
            with self.subTest(name=name):
                self.assertEqual(sorted(_global_reads(getattr(core, name).__code__) - allowed), [])

    def test_type_hints_resolve_for_each_moved_function(self):
        for name in MOVED:
            with self.subTest(name=name):
                typing.get_type_hints(getattr(core, name))
        self.assertEqual(typing.get_type_hints(core._load_presidio)["return"], list[core.Rule])


class PatchThroughCoreTests(unittest.TestCase):
    def test_a_rebound_core_json_reaches_the_betterleaks_config(self):
        stub = types.SimpleNamespace(loads=lambda text: {"rules": []})
        with mock.patch.object(core, "json", stub):
            self.assertEqual(core.betterleaks_config(), {"rules": []})

    def test_a_patched_core_rules_dir_reaches_the_loaders(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(core, "RULES_DIR", Path(tmp)):
            with self.assertRaises(FileNotFoundError):
                core.betterleaks_config()

    def test_a_patched_core_loader_reaches_the_rule_sources(self):
        with mock.patch.object(core, "_load_betterleaks", lambda: []):
            sources = dict(core._rule_sources(GENERIC))
        self.assertEqual(sources["betterleaks"], [])
        self.assertTrue(dict(core._rule_sources(GENERIC))["betterleaks"])

    def test_a_rebound_core_presidio_skip_reaches_the_presidio_loader(self):
        every = {r.id.split("#", 1)[0] for r in core._load_presidio(("generic",))}
        self.assertTrue(every)
        with mock.patch.object(core, "PRESIDIO_SKIP", set(core.PRESIDIO_SKIP) | every):
            self.assertEqual(core._load_presidio(("generic",)), [])


class ReloadTests(unittest.TestCase):
    def _run(self, code: str) -> str:
        # a child process: a reload of core in this one would give later tests new classes
        r = subprocess.run([sys.executable, "-c", code], cwd=str(ROOT), capture_output=True, text=True, timeout=300,
                           env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        return r.stdout.strip()

    def test_a_reload_of_core_starts_the_moved_tables_over(self):
        out = self._run(
            "import importlib\n"
            "from maisecrets.detection import core\n"
            "ids = lambda: sorted(r.id for r in core._load_presidio(('generic', 'de', 'us')))\n"
            "before = ids()\n"
            "core.PRESIDIO_SKIP.add('credit-card')\n"
            "changed = ids()\n"
            "importlib.reload(core)\n"
            "print(before == ids(), before != changed)\n")
        self.assertEqual(out, "True True")

    def test_the_module_imports_alone_first(self):
        out = self._run("import maisecrets.detection.rule_loading as r\n"
                        "from maisecrets.detection import core\n"
                        "print(core._ranked is r._ranked, r.Rule is core.Rule)\n")
        self.assertEqual(out, "True True")


if __name__ == "__main__":
    unittest.main()
