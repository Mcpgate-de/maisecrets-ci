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
import signal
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


def _outside_checkout(path: Path) -> Path:
    """The folder resolved; one inside this checkout or any git working tree is refused: the set must never land in a
    repository. The folders are compared by identity, so a path in another case (macOS) is refused too."""
    path = path.resolve()
    for d in (path, *path.parents):
        if not d.exists():
            continue
        if os.path.samefile(d, ROOT) or (d / ".git").exists():
            raise SystemExit(f"{path}: inside a git working tree; keep CredDetX outside every repository")
    return path


def _get(rel: str, dest: Path, want: str) -> None:
    """Download one file of the revision; it takes its place only when its sha256 is `want`."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")
    try:
        with urllib.request.urlopen(f"{URL}/resolve/{REVISION}/{rel}", timeout=120) as r, open(part, "wb") as f:
            shutil.copyfileobj(r, f)
    except BaseException:
        if part.exists():
            part.unlink()
        raise
    if _sha256(part) != want:
        part.unlink()
        raise SystemExit(f"{rel}: the download is not the file of revision {REVISION[:12]}")
    os.replace(part, dest)


def _parse_checksums(raw: bytes, where: str) -> dict:
    """{path: sha256} of the set's checksums.sha256, read from the bytes whose hash was checked."""
    if hashlib.sha256(raw).hexdigest() != CHECKSUMS_SHA256:
        raise SystemExit(f"{where}: not the checksums of revision {REVISION[:12]}")
    out = {}
    for line in raw.decode("utf-8").splitlines():
        if line.strip():
            digest, rel = line.split(None, 1)
            out[rel.strip()] = digest
    return out


def checksums(data: Path) -> dict:
    path = data / "checksums.sha256"
    return _parse_checksums(path.read_bytes(), str(path))


def verify(data: Path) -> dict:
    sums = checksums(data)
    for rel in FILES:
        if rel not in sums:
            raise SystemExit(f"{rel}: not in checksums.sha256")
        if not (data / rel).is_file() or _sha256(data / rel) != sums[rel]:
            raise SystemExit(f"{data / rel}: missing or not the file of revision {REVISION[:12]} (run fetch)")
    return sums


def fetch(data: Path) -> None:
    data = _outside_checkout(data)
    _get("checksums.sha256", data / "checksums.sha256", CHECKSUMS_SHA256)
    sums = checksums(data)
    for rel in FILES:
        if rel not in sums:
            raise SystemExit(f"{rel}: not in checksums.sha256")
        if not ((data / rel).is_file() and _sha256(data / rel) == sums[rel]):
            _get(rel, data / rel, sums[rel])
    verify(data)


def snapshot(data: Path, tmp: Path) -> Path:
    """A private copy of the checked files: the scanner, the gold and the scorer read the same bytes."""
    sums = verify(data)
    snap = tmp / "set"
    for rel in FILES:
        (snap / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(data / rel, snap / rel)
        if _sha256(snap / rel) != sums[rel]:
            raise SystemExit(f"{data / rel}: changed while it was copied")
    return snap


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


_DROP = object()


def _totals(v):
    """Numbers only, in dicts and short lists (a confidence interval): no text or id of the set reaches --out."""
    if isinstance(v, bool) or v is None or isinstance(v, (int, float)):
        return v
    if isinstance(v, dict):    # a key is a field name of the scorer or the adapter; a long key may be a text or an id
        kept = {str(k): _totals(x) for k, x in v.items() if len(str(k)) <= 40 and "/" not in str(k)}
        return {k: x for k, x in kept.items() if x is not _DROP}
    if isinstance(v, list) and len(v) <= 4 and all(isinstance(x, (int, float)) for x in v):
        return list(v)
    return _DROP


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
    kept = {k: _totals(res[k]) for k in KEEP if k in res and k != "policy"}
    kept = {k: v for k, v in kept.items() if v is not _DROP}
    kept["policy"] = POLICY if res.get("policy") == POLICY else "?"
    return kept


def _remove(tmp: Path) -> None:
    shutil.rmtree(tmp, ignore_errors=True)
    if tmp.exists():
        raise SystemExit(f"{tmp}: could not be deleted; it holds texts of the set, delete it by hand")


def run(a) -> dict:
    data = a.data.resolve()
    if a.every < 1:
        raise SystemExit("--every must be 1 or more")
    if a.scanner in ("maisecrets_ner", "maisecrets_remote") and os.environ.get("BENCH_NER_SIDECAR"):
        raise SystemExit("BENCH_NER_SIDECAR is set: it would keep spans of the set; unset it for CredDetX")
    tmp = Path(tempfile.mkdtemp(prefix="creddetx-"))
    old_term = signal.getsignal(signal.SIGTERM)

    def _stop(signum, frame):
        raise SystemExit(f"stopped by signal {signum}")
    signal.signal(signal.SIGTERM, _stop)     # a SIGTERM runs the cleanup below: the copy of the set goes
    try:
        snap = snapshot(data, tmp)
        selected = cases(snap, a.split, a.every)
        if not selected:
            raise SystemExit(f"no text of {a.split} in the sample (--every {a.every})")
        adapter = importlib.import_module(f"bench.adapters.{a.scanner}")
        if a.scanner in ("maisecrets", "maisecrets_ner", "maisecrets_remote"):
            desc = adapter.describe(a.maisecrets.resolve(), a.regions)
            found, timing = adapter.scan(selected, a.maisecrets.resolve(), a.regions)
        else:
            desc = adapter.describe()
            found, timing = adapter.scan(selected)
        if len(found) != len(selected):
            raise SystemExit(f"{a.scanner}: {len(found)} results for {len(selected)} texts")
        scores = {"secret": score(snap, a.split, selected, predictions(selected, found, True), tmp, "secret"),
                  "all": score(snap, a.split, selected, predictions(selected, found, False), tmp, "all")}
    finally:
        signal.signal(signal.SIGTERM, old_term)
        _remove(tmp)
    ids = hashlib.sha256("\n".join(sorted(c["id"] for c in selected)).encode()).hexdigest()
    timing = timing if isinstance(timing, dict) else {}
    times = timing.get("times_s")
    kept = _totals({k: v for k, v in timing.items() if k != "api"})
    timing = {"api": str(timing.get("api", "")), **(kept if isinstance(kept, dict) else {})}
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
