"""bench/creddetx.py: the pinned fetch, the checks, the sample, the two prediction files and the authors' scorer.

Run: python3 -m unittest tests.test_bench_creddetx -v
A made-up set in a temp folder stands in for CredDetX (its data never enters this repository); its score.py is a small
stand-in that counts what it got, so a test can see which texts and spans reached the scorer.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp home, never the real one

from bench import creddetx  # noqa: E402

_SCORE = r'''import argparse, json
ap = argparse.ArgumentParser()
for a in ("--gold", "--pred", "--policy", "--boot", "--out"):
    ap.add_argument(a)
x = ap.parse_args()
if x.boot != "0" or x.policy != "strict":
    raise SystemExit(2)          # the run must ask for the headline without the bootstrap, policy strict
gold = [json.loads(l)["id"] for l in open(x.gold)]
pred = [json.loads(l) for l in open(x.pred)]
spans = sum(len(p["spans"]) for p in pred)
labels = sorted({s["label"] for p in pred for s in p["spans"]})
res = {"texts": len(gold), "policy": x.policy, "cap": 5, "boot": x.boot, "gold_ids": gold, "labels": labels,
       "overlap": {"recall": 0.5, "precision_capped": 0.25, "f1_capped": 1 / 3, "spans": spans},
       "false_alarm_negatives_all": {"rate": 0.1}, "no_secret_texts_flagged": {"rate": 0.2}}
open(x.out, "w").write(json.dumps(res))
'''


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_set(root: Path) -> str:
    """A made-up set; returns the sha256 of its checksums.sha256."""
    rows = {"dev": [{"id": f"d{i}", "text": f"dev text {i}"} for i in range(5)],
            "test": [{"id": f"t{i}", "text": f"test KEY {i} MAIL"} for i in range(40)]}
    files = {f"data/{k}.jsonl": "".join(json.dumps(r) + "\n" for r in v).encode() for k, v in rows.items()}
    files["score.py"] = _SCORE.encode()
    for rel, data in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(data)
    sums = "".join(f"{_sha(data)}  {rel}\n" for rel, data in sorted(files.items())).encode()
    (root / "checksums.sha256").write_bytes(sums)
    return _sha(sums)


def _stub_adapter(calls: list):
    def scan(cases):
        calls.append([c["id"] for c in cases])
        found = []
        for c in cases:
            t = c["text"]
            found.append([[t.index("KEY"), t.index("KEY") + 3, "secret", "r1"],
                          [t.index("MAIL"), t.index("MAIL") + 4, "pii.email", "r2"]] if "KEY" in t else [])
        return found, {"api": "stub", "times_s": [0.001] * len(cases)}
    return types.SimpleNamespace(SCOPE=("secret.", "pii."), describe=lambda: {"scanner": "stub", "version": "9"},
                                 scan=scan)


class CredDetXTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="cdx-test-"))
        self.src = self.tmp / "src"
        self.pin = _make_set(self.src)
        self.patch = mock.patch.object(creddetx, "CHECKSUMS_SHA256", self.pin)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def fetch(self, dest: Path):
        got = []

        def get(rel, path):
            got.append(rel)
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(self.src / rel, path)
        with mock.patch.object(creddetx, "_get", get):
            creddetx.fetch(dest)
        return got

    def run_cli(self, *args, adapter_calls=None):
        calls = adapter_calls if adapter_calls is not None else []
        real = creddetx.importlib.import_module
        with mock.patch.object(creddetx.importlib, "import_module",
                               lambda n: _stub_adapter(calls) if n == "bench.adapters.cloakroom" else real(n)):
            a = creddetx.main(["run", "--scanner", "cloakroom", *args])
        return a, calls

    def test_fetch_takes_the_pinned_files_and_a_second_fetch_takes_only_the_checksums(self):
        dest = self.tmp / "d"
        self.assertEqual(self.fetch(dest), ["checksums.sha256", *creddetx.FILES])
        self.assertEqual(self.fetch(dest), ["checksums.sha256"])
        self.assertTrue(creddetx.REVISION and len(creddetx.REVISION) == 40)

    def test_a_checksum_file_of_another_revision_is_refused(self):
        with mock.patch.object(creddetx, "CHECKSUMS_SHA256", "0" * 64):
            with self.assertRaisesRegex(SystemExit, "not the checksums of revision"):
                creddetx.verify(self.src)

    def test_a_changed_or_missing_data_file_is_refused(self):
        (self.src / "data" / "test.jsonl").write_text('{"id": "x", "text": "changed"}\n', encoding="utf-8")
        with self.assertRaisesRegex(SystemExit, "test.jsonl: missing or not the file"):
            creddetx.verify(self.src)
        (self.src / "score.py").unlink()
        with self.assertRaisesRegex(SystemExit, "missing or not the file"):
            creddetx.verify(self.src)

    def test_every_keeps_the_fixed_sample_of_bench_run(self):
        from bench.run import in_sample
        every = creddetx.cases(self.src, "test", 4)
        self.assertEqual([c["id"] for c in every], [f"t{i}" for i in range(40) if in_sample(f"t{i}", 4)])
        self.assertTrue(0 < len(every) < 40)
        self.assertEqual(len(creddetx.cases(self.src, "test")), 40)

    def test_a_run_scores_secret_findings_and_all_findings_and_keeps_only_totals(self):
        out = self.tmp / "res.json"
        before = set(os.listdir(tempfile.gettempdir()))
        rc, calls = self.run_cli("--data", str(self.src), "--every", "4", "--out", str(out))
        self.assertEqual(rc, 0)
        res = json.loads(out.read_text(encoding="utf-8"))
        sample = calls[0]
        self.assertEqual(res["texts"], len(sample))
        self.assertEqual(res["scores"]["secret"]["overlap"]["spans"], len(sample))
        self.assertEqual(res["scores"]["all"]["overlap"]["spans"], 2 * len(sample))
        self.assertEqual(res["scores"]["secret"]["policy"], "strict")
        self.assertEqual(set(res["scores"]["secret"]), set(creddetx.KEEP), "ids and labels of the scorer are dropped")
        self.assertEqual(res["source"]["revision"], creddetx.REVISION)
        self.assertEqual(res["ids_sha256"], hashlib.sha256("\n".join(sorted(sample)).encode()).hexdigest())
        self.assertNotIn("times_s", res["timing"])
        self.assertNotIn("test KEY", out.read_text(encoding="utf-8"), "no text of the set in the result")
        left = {n for n in set(os.listdir(tempfile.gettempdir())) - before if n.startswith("creddetx-")}
        self.assertEqual(left, set(), "predictions and gold copies are deleted")

    def test_the_scorer_gets_the_gold_of_the_sample_only_and_boot_zero(self):
        seen = {}
        real = creddetx.score

        def spy(data, split, selected, rows, tmp, tag):
            r = real(data, split, selected, rows, tmp, tag)
            gold = [json.loads(x)["id"] for x in (tmp / f"gold-{split}.jsonl").read_text().splitlines()]
            labels = sorted({s["label"] for row in rows for s in row["spans"]})
            seen[tag] = (gold, [c["id"] for c in selected], labels)
            return r
        with mock.patch.object(creddetx, "score", spy):
            self.run_cli("--data", str(self.src), "--every", "4")
        for tag in ("secret", "all"):
            self.assertEqual(seen[tag][0], seen[tag][1])
        self.assertEqual(seen["secret"][2], ["secret"])
        self.assertEqual(seen["all"][2], ["pii.email", "secret"])

    def test_a_scanner_that_returns_the_wrong_count_is_an_error(self):
        bad = types.SimpleNamespace(SCOPE=("secret.",), describe=lambda: {}, scan=lambda cases: ([[]], {}))
        with mock.patch.object(creddetx.importlib, "import_module", lambda n: bad):
            with self.assertRaisesRegex(SystemExit, "results for"):
                creddetx.main(["run", "--scanner", "cloakroom", "--data", str(self.src)])


if __name__ == "__main__":
    unittest.main()
