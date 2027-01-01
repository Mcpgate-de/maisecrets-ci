"""The redact adapter (skyhook-io/redact, Apache-2.0): its `evaluate` command, built from source at a pinned commit,
that BENCH_REDACT names.

redact ships no release binary for this. Build it once (Go 1.27.4 or newer, no network at run time):

    git clone https://github.com/skyhook-io/redact && cd redact && git checkout 3a6e203c11ee3515067a7eafda71b0ceb456f25f
    cd compare && go build -o evaluate ./cmd/evaluate
    export BENCH_REDACT=$PWD/evaluate

`evaluate -creddetx` reads one JSON object per line with `id` and `text` on its standard input and writes one line
per row: `{"id": ..., "spans": [{"start": s, "end": e}, ...]}`, offsets in Unicode code points, end exclusive, one
span per finding (compare/cmd/evaluate/main.go at the pinned commit). It refuses a row with an empty id or text, so a
case with no text is not sent and has no finding. Its engine masks secrets, so its scope is `secret.`."""
from __future__ import annotations

import json

from bench.adapters import _filescan, _proc

NAME = "redact"
SCOPE = ("secret.",)
COMMIT = "3a6e203c11ee3515067a7eafda71b0ceb456f25f"
ENV = "BENCH_REDACT"


def _binary() -> str:
    return _filescan.binary(ENV, "evaluate")


def describe() -> dict:
    path = _binary()
    return {"scanner": NAME, "version": COMMIT[:7], "commit": COMMIT, "binary": path,
            "binary_sha256": _filescan.sha256_file(path),
            "configuration": "`compare/cmd/evaluate -creddetx`, built from source at the commit, cases on stdin",
            "detectors": "the redact engine at the commit", "network": False,
            "network_guard": _filescan.network_guard(), "region": "none", "scope": list(SCOPE)}


def parse(cases: list, out: str) -> list:
    """The findings per case from the tool's output lines; an id it did not get or a missing row is an error."""
    found = [[] for _ in cases]
    seen = set()
    for line in out.splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        rid = row.get("id", "")
        if not (isinstance(rid, str) and rid.startswith("c") and rid[1:].isdigit()) or int(rid[1:]) >= len(cases):
            raise _proc.AdapterError(f"{NAME}: an output row names no case it was given")
        n = int(rid[1:])
        if n in seen:
            raise _proc.AdapterError(f"{NAME}: two output rows for one case")
        seen.add(n)
        for s in row.get("spans") or []:
            found[n].append([int(s["start"]), int(s["end"]), "secret", "redact"])
    sent = {i for i, c in enumerate(cases) if c["text"]}
    if seen != sent:
        raise _proc.AdapterError(f"{NAME}: {len(seen)} output rows for {len(sent)} cases sent")
    return found


def scan(cases):
    import os
    import shutil
    import tempfile
    import time
    path = _binary()
    # the ids are the case numbers: a case id never reaches the tool, and its output maps back by number
    rows = "".join(json.dumps({"id": f"c{i}", "text": c["text"]}, ensure_ascii=False) + "\n"
                   for i, c in enumerate(cases) if c["text"])
    tmp = tempfile.mkdtemp(prefix="bench-redact-")
    try:
        home = os.path.join(tmp, "home")
        os.mkdir(home)
        t = time.perf_counter()
        p = _proc.run(_filescan.offline([path, "-creddetx"]), NAME, env=_proc.minimal_env(home), cwd=tmp,
                      stdin_text=rows)
        seconds = time.perf_counter() - t
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if p.returncode != 0:
        raise _proc.AdapterError(f"{NAME}: exit code {p.returncode} (its output is not shown: it can hold a case "
                                 f"value)")
    found = parse(cases, p.stdout)
    n = max(1, len(cases))
    timing = {"api": "evaluate -creddetx, one run over all cases", "cold_start_s": seconds,
              "times_s": [seconds / n] * n, "findings": sum(len(f) for f in found), "unlocated": 0}
    return _proc.check(NAME, cases, found), timing
