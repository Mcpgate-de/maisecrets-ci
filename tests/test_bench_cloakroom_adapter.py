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
BACKEND = None
def load_model():
    global BACKEND
    MODEL.append(1)
    BACKEND = os.environ.get("CLOAKROOM_BACKEND") if os.environ.get("STANDIN_BACKEND_OK", "1") == "1" else "torch"
def fresh(text, mode):
    if "BOOM" in text:
        raise IndexError("stand-in")
    home = os.environ.get("CLOAKROOM_HOME") or ""
    seen = {"mode": mode, "model": len(MODEL), "home_empty": os.path.isdir(home) and not os.listdir(home),
            "home": os.path.realpath(home), "cwd": os.path.realpath(os.getcwd()),
            "env": {k: os.environ.get(k) for k in ("HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE", "PYTHON_KEYRING_BACKEND")},
            "onnx": {k: os.environ.get(k) for k in ("CLOAKROOM_BACKEND", "CLOAKROOM_ONNX", "CLOAKROOM_ONNX_DIR")}}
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
        cls.onnx = os.path.join(cls.tmp, "onnx")
        os.mkdir(cls.onnx)
        for n in ("model-fp32.onnx", "tokenizer.json", "decoder.json"):
            Path(cls.onnx, n).write_text("stand-in " + n, encoding="utf-8")

    def setUp(self):
        cloakroom._SNAPSHOT.clear()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def env(self, **more):
        base = {"BENCH_CLOAKROOM_PYTHON": self.py, "BENCH_CLOAKROOM_ONNX_DIR": self.onnx}
        return mock.patch.dict(os.environ, {**base, **more})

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

    def test_the_worker_runs_offline_with_an_empty_home_inside_its_run_folder(self):
        before = set(os.listdir(tempfile.gettempdir()))
        with self.env():
            one = self.seen(cloakroom.scan([_case("one KEY"), _case("two KEY")])[0])
            two = self.seen(cloakroom.scan([_case("three KEY")])[0])
        self.assertEqual(len(one), 2)
        for r in one + two:
            self.assertEqual(r["env"], {"HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1",
                                        "PYTHON_KEYRING_BACKEND": "keyring.backends.null.Keyring"})
            self.assertTrue(r["home_empty"])
            self.assertEqual(os.path.dirname(r["home"]), r["cwd"], "the home lies in the run folder")
        self.assertNotEqual(one[0]["home"], two[0]["home"], "each run has its own home")
        self.assertFalse(os.path.exists(one[0]["home"]) or os.path.exists(two[0]["home"]))
        left = {n for n in set(os.listdir(tempfile.gettempdir())) - before if "cloak" in n}
        self.assertEqual(left, set(), "the run leaves no folder behind")

    @unittest.skipUnless(sys.platform == "darwin", "sandbox-exec is macOS only")
    def test_on_macos_the_worker_runs_under_sandbox_exec(self):
        calls = []
        real = _proc.run

        def spy(cmd, *a, **k):
            calls.append(list(cmd))
            return real(cmd, *a, **k)
        with self.env(), mock.patch.object(_proc, "run", spy):
            cloakroom.scan([_case("KEY")])
        self.assertEqual(calls[-1][0], "sandbox-exec")
        self.assertIn("(deny network*)", calls[-1][2])

    def test_the_mode_is_rules_by_default_and_full_runs_onnx_on_the_named_model(self):
        with self.env():
            rules = self.seen(cloakroom.scan([_case("KEY")])[0])
        with self.env(BENCH_CLOAKROOM_MODE="full"):
            found, timing = cloakroom.scan([_case("KEY"), _case("KEY")])
        full = self.seen(found)
        self.assertEqual([(r["mode"], r["model"]) for r in rules], [("rules", 0)])
        self.assertEqual(rules[0]["onnx"], {"CLOAKROOM_BACKEND": None, "CLOAKROOM_ONNX": None,
                                            "CLOAKROOM_ONNX_DIR": None})
        self.assertEqual([(r["mode"], r["model"]) for r in full], [("full", 1), ("full", 1)])
        self.assertEqual(full[0]["onnx"], {"CLOAKROOM_BACKEND": "onnx", "CLOAKROOM_ONNX": "fp32",
                                           "CLOAKROOM_ONNX_DIR": os.path.realpath(self.onnx)})
        self.assertEqual((timing["api"], timing["backend"]), ("cloakroom.engine.fresh(text, 'full')", "onnx"))

    def test_the_full_mode_needs_the_model_folder_and_the_onnx_backend(self):
        half = os.path.join(self.tmp, "half")
        os.makedirs(half, exist_ok=True)
        shutil.copy(os.path.join(self.onnx, "model-fp32.onnx"), half)    # a folder without its tokenizer
        shutil.copy(os.path.join(self.onnx, "tokenizer.json"), os.path.join(self.tmp, "nodecoder.json"))
        nodec = os.path.join(self.tmp, "nodec")
        os.makedirs(nodec, exist_ok=True)
        for n in ("model-fp32.onnx", "tokenizer.json"):                   # and one without its decoder
            shutil.copy(os.path.join(self.onnx, n), nodec)
        for folder in (self.tmp, half, nodec):
            with self.env(BENCH_CLOAKROOM_MODE="full", BENCH_CLOAKROOM_ONNX_DIR=folder):
                with self.assertRaisesRegex(_proc.AdapterError, "BENCH_CLOAKROOM_ONNX_DIR"):
                    cloakroom.describe()
        with self.env(BENCH_CLOAKROOM_MODE="full", BENCH_CLOAKROOM_ONNX_DIR=self.tmp):
            with self.assertRaisesRegex(_proc.AdapterError, "BENCH_CLOAKROOM_ONNX_DIR"):
                cloakroom.scan([_case("KEY")])
        with self.env(BENCH_CLOAKROOM_MODE="full"):
            with mock.patch.object(_proc, "KEEP_ENV", _proc.KEEP_ENV + ("STANDIN_BACKEND_OK",)), \
                    mock.patch.dict(os.environ, {"STANDIN_BACKEND_OK": "0"}):
                with self.assertRaisesRegex(_proc.AdapterError, "backend torch, not onnx"):
                    cloakroom.scan([_case("KEY")])

    def test_an_unknown_mode_is_refused_before_any_run(self):
        with self.env(BENCH_CLOAKROOM_MODE="fast"):
            with self.assertRaisesRegex(_proc.AdapterError, "BENCH_CLOAKROOM_MODE"):
                cloakroom.scan([_case("KEY")])
            with self.assertRaisesRegex(_proc.AdapterError, "BENCH_CLOAKROOM_MODE"):
                cloakroom.describe()

    def test_scan_refuses_a_configuration_other_than_the_described_one(self):
        with self.env():
            cloakroom.describe()
        with self.env(BENCH_CLOAKROOM_MODE="full"):
            with self.assertRaisesRegex(_proc.AdapterError, "changed after describe"):
                cloakroom.scan([_case("KEY")])

    def test_a_raising_case_is_counted_and_kept_in_the_result_and_all_raising_is_an_error(self):
        with self.env():
            found, timing = cloakroom.scan([_case("KEY"), _case("BOOM KEY"), _case("")])
            self.assertEqual([len(f) for f in found], [1, 0, 0])
            self.assertEqual((timing["errors"], timing["scanned"]), ({"IndexError": 1}, 2))
            from bench import run
            self.assertEqual(run.timing_summary(timing, 100)["errors"], {"IndexError": 1})
            with self.assertRaisesRegex(_proc.AdapterError, "every scanned text raised"):
                cloakroom.scan([_case("BOOM"), _case(""), _case("BOOM again")])

    def test_describe_pins_the_version_the_mode_and_the_model_file(self):
        with self.env(BENCH_CLOAKROOM_MODE="full"):
            d = cloakroom.describe()
        self.assertEqual((d["scanner"], d["version"], d["mode"]), ("cloakroom", "1.7.1", "full"))
        self.assertIn("PII-Tracer", d["detectors"])
        self.assertIn("cloakroom==1.7.1", d["installed"])
        import hashlib
        want = hashlib.sha256(Path(self.onnx, "model-fp32.onnx").read_bytes()).hexdigest()
        self.assertEqual(d["model_sha256"], want)
        for n, key in (("tokenizer.json", "tokenizer_sha256"), ("decoder.json", "decoder_sha256")):
            self.assertEqual(d[key], hashlib.sha256(Path(self.onnx, n).read_bytes()).hexdigest())
        self.assertIn(d["network_guard"], ("sandbox-exec, network denied", "the tool's offline flags only"))
        other, tmp = _venv("1.7.2")
        try:
            with mock.patch.dict(os.environ, {"BENCH_CLOAKROOM_PYTHON": other}):
                with self.assertRaisesRegex(_proc.AdapterError, "1.7.2 installed, 1.7.1 pinned"):
                    cloakroom.describe()
                cloakroom._SNAPSHOT.clear()
                with self.assertRaisesRegex(_proc.AdapterError, "ran 1.7.2"):
                    cloakroom.scan([_case("KEY")])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_the_adapter_is_listed_where_the_runner_looks(self):
        from bench import manifest, run
        self.assertIn("cloakroom", run.ADAPTERS)
        self.assertEqual(manifest.SCANNER_ENVS["cloakroom"], "BENCH_CLOAKROOM_PYTHON")


if __name__ == "__main__":
    unittest.main()
