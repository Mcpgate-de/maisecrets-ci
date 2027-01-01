"""The Cloakroom adapter (bench/adapters/cloakroom.py): what its worker calls and how it maps the answer.

Run: python3 -m unittest tests.test_bench_cloakroom_adapter -v
A small package stands in for cloakroom 1.7.1, installed into a venv of its own (the worker runs with `python -I`,
which reads no PYTHONPATH). Its engine.fresh() reports each "KEY" in the text as SECRET and each "MAIL" as EMAIL, and
records what the worker set up.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp home, never the real one

from bench.adapters import _proc, cloakroom  # noqa: E402

_ENGINE = '''import json, os
MODEL = []
def load_model():
    MODEL.append(1)
def fresh(text, mode):
    if "BOOM" in text:
        raise IndexError("stand-in")
    home = os.environ.get("CLOAKROOM_HOME") or ""
    seen = {"mode": mode, "model": len(MODEL), "home_empty": os.path.isdir(home) and not os.listdir(home),
            "env": {k: os.environ.get(k) for k in ("HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE", "PYTHON_KEYRING_BACKEND")}}
    out = []
    for word, kind in (("KEY", "SECRET"), ("PASS", "PASSWORD"), ("MAIL", "EMAIL"), ("LINK", "URL"),
                       ("WHEN", "DATE"), ("ODD", "NEWKIND")):
        i = text.find(word)
        while i >= 0:
            out.append((i, i + len(word), kind, json.dumps(dict(seen, rule=word.lower()))))
            i = text.find(word, i + 1)
    return out
'''


def _venv(version: str = "1.7.1") -> tuple[str, str]:
    """A venv with the stand-in package; (its python, the folder to remove)."""
    tmp = tempfile.mkdtemp(prefix="bench-cloak-test-")
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", os.path.join(tmp, "v")], check=True)
    py = os.path.join(tmp, "v", "Scripts", "python.exe") if os.name == "nt" else os.path.join(tmp, "v", "bin", "python")
    site = subprocess.run([py, "-I", "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"],
                          capture_output=True, text=True, check=True).stdout.strip()
    pkg = Path(site) / "cloakroom"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "engine.py").write_text(_ENGINE, encoding="utf-8")
    meta = Path(site) / f"cloakroom-{version}.dist-info"
    meta.mkdir()
    (meta / "METADATA").write_text(f"Metadata-Version: 2.1\nName: cloakroom\nVersion: {version}\n", encoding="utf-8")
    return py, tmp


def _case(text: str) -> dict:
    return {"id": "x", "text": text, "channel": "tool", "context": {}, "spans": []}


class CloakroomAdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.py, cls.tmp = _venv()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def env(self, **more):
        return mock.patch.dict(os.environ, {"BENCH_CLOAKROOM_PYTHON": self.py, **more})

    @staticmethod
    def seen(found):
        """What the stand-in saw, from the rule field of each finding."""
        return [json.loads(f[3]) for row in found for f in row]

    def test_kinds_map_to_classes_and_url_and_date_are_left_out(self):
        text = "a KEY b PASS c MAIL d LINK e WHEN f ODD"
        with self.env():
            found, timing = cloakroom.scan([_case(text)])
        got = [(text[s:e], cls, json.loads(rule)["rule"]) for s, e, cls, rule in found[0]]
        self.assertEqual(got, [("KEY", "secret", "key"), ("PASS", "secret", "pass"), ("MAIL", "pii.email", "mail"),
                               ("ODD", "pii.other", "odd")])
        self.assertEqual(timing["kinds_seen"], ["DATE", "EMAIL", "NEWKIND", "PASSWORD", "SECRET", "URL"])
        self.assertEqual(timing["version"], "1.7.1")

    def test_the_worker_runs_offline_with_an_empty_home_and_the_null_keyring(self):
        before = set(os.listdir(tempfile.gettempdir()))
        with self.env():
            found, _timing = cloakroom.scan([_case("one KEY"), _case("two KEY")])
        rows = self.seen(found)
        self.assertEqual(len(rows), 2)
        for r in rows:
            self.assertEqual(r["env"], {"HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1",
                                        "PYTHON_KEYRING_BACKEND": "keyring.backends.null.Keyring"})
            self.assertTrue(r["home_empty"])
        left = {n for n in set(os.listdir(tempfile.gettempdir())) - before if "cloak" in n}
        self.assertEqual(left, set(), "the run leaves no folder behind")

    def test_the_mode_is_rules_by_default_and_full_loads_the_model_once(self):
        with self.env():
            rules = self.seen(cloakroom.scan([_case("KEY")])[0])
        with self.env(BENCH_CLOAKROOM_MODE="full"):
            found, timing = cloakroom.scan([_case("KEY"), _case("KEY")])
        full = self.seen(found)
        self.assertEqual([(r["mode"], r["model"]) for r in rules], [("rules", 0)])
        self.assertEqual([(r["mode"], r["model"]) for r in full], [("full", 1), ("full", 1)])
        self.assertEqual(timing["api"], "cloakroom.engine.fresh(text, 'full')")

    def test_an_unknown_mode_is_refused_before_any_run(self):
        with self.env(BENCH_CLOAKROOM_MODE="fast"):
            with self.assertRaisesRegex(_proc.AdapterError, "BENCH_CLOAKROOM_MODE"):
                cloakroom.scan([_case("KEY")])
            with self.assertRaisesRegex(_proc.AdapterError, "BENCH_CLOAKROOM_MODE"):
                cloakroom.describe()

    def test_a_case_whose_scan_raises_counts_as_nothing_found_and_is_counted(self):
        with self.env():
            found, timing = cloakroom.scan([_case("KEY"), _case("BOOM KEY"), _case("")])
        self.assertEqual([len(f) for f in found], [1, 0, 0])
        self.assertEqual(timing["errors"], {"IndexError": 1})

    def test_describe_pins_the_version_and_names_the_mode(self):
        with self.env(BENCH_CLOAKROOM_MODE="full"):
            d = cloakroom.describe()
        self.assertEqual((d["scanner"], d["version"], d["mode"]), ("cloakroom", "1.7.1", "full"))
        self.assertIn("PII-Tracer", d["detectors"])
        self.assertIn("cloakroom==1.7.1", d["installed"])
        other, tmp = _venv("1.7.2")
        try:
            with mock.patch.dict(os.environ, {"BENCH_CLOAKROOM_PYTHON": other}):
                with self.assertRaisesRegex(_proc.AdapterError, "1.7.2 installed, 1.7.1 pinned"):
                    cloakroom.describe()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_the_adapter_is_listed_where_the_runner_looks(self):
        from bench import manifest, run
        self.assertIn("cloakroom", run.ADAPTERS)
        self.assertEqual(manifest.SCANNER_ENVS["cloakroom"], "BENCH_CLOAKROOM_PYTHON")


if __name__ == "__main__":
    unittest.main()
