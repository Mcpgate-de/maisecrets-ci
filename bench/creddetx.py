"""CredDetX with the bench adapters: fetch the set at a pinned revision, run a scanner, score with the authors' scorer.

CredDetX (CobuildX AI, CC BY 4.0, https://huggingface.co/datasets/CobuildX-AI/CredDetX) is a span-level set of texts
with secrets and look-alikes. Its card asks that the data never enters a training corpus, so nothing of it goes into
this repository: `fetch` downloads it into a folder you name, and a run keeps only totals.

    python3 bench/creddetx.py fetch DIR
    python3 bench/creddetx.py run --scanner cloakroom --data DIR [--split test] [--every N] [--out FILE]

`fetch` takes the files of revision REVISION and checks each against the set's checksums.sha256, whose own sha256 is
pinned here. `run` gives each text to the adapter of bench/run.py (channel `tool`, no path), writes two prediction
files (secret findings only, and every finding), scores both with the set's own score.py (`--policy strict
--boot 0`; its headline is recall and precision per text with false positives capped at 5) and prints and stores
the scorer's totals with the adapter's description. The predictions and the scores per text are deleted. `--every N`
keeps a text when sha256 of its id is a multiple of N (bench/run.py in_sample): a fixed sample for a slow scanner.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import importlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from bench.run import ADAPTERS, in_sample  # noqa: E402

NAME = "creddetx"
URL = "https://huggingface.co/datasets/CobuildX-AI/CredDetX"
REVISION = "9e2e4e14c25e98395b0a7c1dff1c6e2390e98b69"   # v0.2, 2026-12-24
CHECKSUMS_SHA256 = "ba59d0d7ed259d6e5a93a02a7a1c378558bb7643b835c46002ceaddd20fc7964"
LICENCE = "CC BY 4.0 (data), Apache-2.0 (score.py)"
FILES = ("data/dev.jsonl", "data/test.jsonl", "score.py")   # score.py holds its policies
SPLITS = ("dev", "test")
POLICY = "strict"
KEEP = ("texts", "policy", "cap", "overlap", "false_alarm_negatives_all", "no_secret_texts_flagged")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _get(rel: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")
    with urllib.request.urlopen(f"{URL}/resolve/{REVISION}/{rel}", timeout=120) as r, open(part, "wb") as f:
        shutil.copyfileobj(r, f)
    os.replace(part, dest)


def checksums(data: Path) -> dict:
    """The set's checksums.sha256, when its own hash is the pinned one: {path: sha256}."""
    path = data / "checksums.sha256"
    if _sha256(path) != CHECKSUMS_SHA256:
        raise SystemExit(f"{path}: not the checksums of revision {REVISION[:12]}")
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            digest, rel = line.split(None, 1)
            out[rel.strip()] = digest
    return out


def verify(data: Path) -> None:
    sums = checksums(data)
    for rel in FILES:
        if rel not in sums:
            raise SystemExit(f"{rel}: not in checksums.sha256")
        if not (data / rel).is_file() or _sha256(data / rel) != sums[rel]:
            raise SystemExit(f"{data / rel}: missing or not the file of revision {REVISION[:12]} (run fetch)")


def fetch(data: Path) -> None:
    _get("checksums.sha256", data / "checksums.sha256")
    sums = checksums(data)
    for rel in FILES:
        if not ((data / rel).is_file() and _sha256(data / rel) == sums.get(rel)):
            _get(rel, data / rel)
    verify(data)


def cases(data: Path, split: str, every: int = 1) -> list:
    """The texts of a split as bench cases: id and text only, no gold (the scorer reads the gold itself)."""
    out = []
    with open(data / "data" / f"{split}.jsonl", encoding="utf-8") as f:
        for line in f:
            row = json.loads(line)
            if in_sample(row["id"], every):
                out.append({"id": row["id"], "text": row["text"], "channel": "tool", "context": "doc", "path": None,
                            "spans": [], "split": split, "tags": [], "region": "us", "lang": "en"})
    return out


def predictions(selected: list, found: list, secret_only: bool) -> list:
    rows = []
    for c, fs in zip(selected, found):
        spans = [{"start": int(f[0]), "end": int(f[1]), "label": str(f[2])} for f in fs
                 if not secret_only or str(f[2]).split(".", 1)[0] == "secret"]
        rows.append({"id": c["id"], "spans": spans})
    return rows


def score(data: Path, split: str, selected: list, rows: list, tmp: Path, tag: str) -> dict:
    """The authors' score.py on the texts of the run (a sample gets a gold file of its texts only)."""
    ids = {c["id"] for c in selected}
    gold = tmp / f"gold-{split}.jsonl"
    if not gold.exists():
        with open(data / "data" / f"{split}.jsonl", encoding="utf-8") as fin, open(gold, "w", encoding="utf-8") as g:
            for line in fin:
                if json.loads(line)["id"] in ids:
                    g.write(line)
    pred, out = tmp / f"pred-{tag}.jsonl", tmp / f"score-{tag}.json"
    with open(pred, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    p = subprocess.run([sys.executable, "-I", str(data / "score.py"), "--gold", str(gold), "--pred", str(pred),
                        "--policy", POLICY, "--boot", "0", "--out", str(out)],
                       capture_output=True, text=True, cwd=str(tmp), timeout=3600)
    if p.returncode:
        raise SystemExit(f"score.py failed (exit code {p.returncode})")
    res = json.loads(out.read_text(encoding="utf-8"))
    return {k: res[k] for k in KEEP if k in res}


def run(a) -> dict:
    verify(a.data)
    selected = cases(a.data, a.split, a.every)
    adapter = importlib.import_module(f"bench.adapters.{a.scanner}")
    if a.scanner in ("maisecrets", "maisecrets_ner", "maisecrets_remote"):
        desc = adapter.describe(a.maisecrets.resolve(), a.regions)
        found, timing = adapter.scan(selected, a.maisecrets.resolve(), a.regions)
    else:
        desc = adapter.describe()
        found, timing = adapter.scan(selected)
    if len(found) != len(selected):
        raise SystemExit(f"{a.scanner}: {len(found)} results for {len(selected)} texts")
    tmp = Path(tempfile.mkdtemp(prefix="creddetx-"))
    try:
        scores = {"secret": score(a.data, a.split, selected, predictions(selected, found, True), tmp, "secret"),
                  "all": score(a.data, a.split, selected, predictions(selected, found, False), tmp, "all")}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ids = hashlib.sha256("\n".join(sorted(c["id"] for c in selected)).encode()).hexdigest()
    times = timing.get("times_s") if isinstance(timing, dict) else None
    timing = {k: v for k, v in (timing or {}).items() if k != "times_s"}
    if times:
        timing["total_s"] = round(sum(times), 2)
    return {"source": {"name": NAME, "url": URL, "revision": REVISION, "licence": LICENCE},
            "date": datetime.date.today().isoformat(), "split": a.split, "every": a.every, "texts": len(selected),
            "ids_sha256": ids, "scanner": desc, "timing": timing, "scores": scores}


def line(label: str, s: dict) -> str:
    h = s["overlap"]
    return (f"{label}: recall {h['recall']:.4f}, precision (capped) {h['precision_capped']:.4f}, "
            f"F1 {h['f1_capped']:.4f}, negatives hit {s['false_alarm_negatives_all']['rate']:.4f}, "
            f"no-secret texts flagged {s['no_secret_texts_flagged']['rate']:.4f}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch", help="download the set at the pinned revision and check it")
    f.add_argument("data", type=Path)
    r = sub.add_parser("run", help="run one scanner on a split and score it")
    r.add_argument("--scanner", choices=ADAPTERS, default="maisecrets")
    r.add_argument("--maisecrets", type=Path, default=ROOT, help="the checkout the maisecrets adapter scans with")
    r.add_argument("--regions", default="de,us")
    r.add_argument("--data", type=Path, required=True)
    r.add_argument("--split", choices=SPLITS, default="test")
    r.add_argument("--every", type=int, default=1)
    r.add_argument("--out", type=Path)
    a = ap.parse_args(argv)
    if a.cmd == "fetch":
        fetch(a.data)
        print(f"CredDetX {REVISION[:12]} in {a.data}: {len(FILES)} files checked")
        return 0
    res = run(a)
    d = res["scanner"]
    print(f"{d.get('scanner')} {d.get('version')} on CredDetX {a.split} ({res['texts']} texts, every {a.every}, "
          f"policy {POLICY}):")
    print("  " + line("secret findings", res["scores"]["secret"]))
    print("  " + line("all findings", res["scores"]["all"]))
    if a.out:
        a.out.write_text(json.dumps(res, indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
