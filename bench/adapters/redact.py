"""The redact adapter (skyhook-io/redact, Apache-2.0): its `evaluate` command, built from source at a pinned commit,
that BENCH_REDACT names.

redact ships no release binary for this. Build it once (Go 1.27.4 or newer, no network at run time), with the output
outside the checkout, so that Go records a clean tree:

    git clone https://github.com/skyhook-io/redact && cd redact && git checkout 3a6e203c11ee3515067a7eafda71b0ceb456f25f
    cd compare && go build -o "$HOME/redact-evaluate" ./cmd/evaluate
    export BENCH_REDACT=$HOME/redact-evaluate

Go writes the commit and whether the tree had changes into the binary (`go version -m`). The adapter reads both: a
binary of another commit or of a changed tree is refused, and a binary without the record (built with
-buildvcs=false or outside a checkout) runs with the commit reported as unchecked.

`evaluate -creddetx` reads one JSON object per line with `id` and `text` on its standard input and writes one line
per row: `{"id": ..., "spans": [{"start": s, "end": e}, ...]}`, offsets in Unicode code points, end exclusive, one
span per finding (compare/cmd/evaluate/main.go at the pinned commit). It refuses a row with an empty id or text, so a
case with no text is not sent and has no finding. Its engine masks secrets, so its scope is `secret.`."""
from __future__ import annotations

import json
import re

from bench.adapters import _filescan, _proc

NAME = "redact"
SCOPE = ("secret.",)
COMMIT = "3a6e203c11ee3515067a7eafda71b0ceb456f25f"
ENV = "BENCH_REDACT"
_SURROGATE = re.compile("[\ud800-\udfff]")
_DESCRIBED: dict = {}      # path -> sha256 that describe() reported; scan() runs only that file


def _binary() -> str:
    return _filescan.binary(ENV, "evaluate")


def build_commit(path: str):
    """The commit the binary was built from, from Go's build record; None when it has none. A record of another
    commit or of a tree with changes is an error."""
    with open(path, "rb") as fh:
        data = fh.read()
    revs = set(re.findall(rb"\tvcs\.revision=([0-9a-f]{40})", data))
    dirty = set(re.findall(rb"\tvcs\.modified=(true|false)", data))
    if not revs:
        return None
    if revs != {COMMIT.encode()}:
        raise _proc.AdapterError(f"{NAME}: the binary was built from another commit, {COMMIT[:12]} is pinned")
    if dirty != {b"false"}:
        raise _proc.AdapterError(f"{NAME}: the binary was built from a tree with changes (build it with the output "
                                 f"outside the checkout)")
    return COMMIT


def _describe(path: str) -> dict:
    commit = build_commit(path)
    _DESCRIBED[path] = sha = _filescan.sha256_file(path)
    return {"scanner": NAME, "version": COMMIT[:7], "commit": commit, "binary": path,
            "binary_sha256": sha,
            "configuration": "`compare/cmd/evaluate -creddetx`, built from source at the commit, cases on stdin"
                             + ("" if commit else f"; the binary has no build record, {COMMIT[:7]} is not checked"),
            "detectors": "the redact engine at the commit", "network": False,
            "network_guard": _filescan.network_guard(), "region": "none", "scope": list(SCOPE)}


def describe() -> dict:
    return _describe(_binary())


def _offset(x) -> int:
    if not isinstance(x, int) or isinstance(x, bool):
        raise _proc.AdapterError(f"{NAME}: an offset in its output is not a whole number")
    return x


def parse(cases: list, out: str) -> list:
    """The findings per case from the tool's output lines. Each error has a fixed text: the output can hold a case
    value."""
    ids = {f"c{i}": i for i, c in enumerate(cases) if c["text"]}
    found = [[] for _ in cases]
    seen = set()
    for line in out.splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError:
            raise _proc.AdapterError(f"{NAME}: an output line is not JSON") from None
        if not isinstance(row, dict) or not isinstance(row.get("spans"), list):
            raise _proc.AdapterError(f"{NAME}: an output row is not an object with a list of spans")
        n = ids.get(row.get("id")) if isinstance(row.get("id"), str) else None
        if n is None:
            raise _proc.AdapterError(f"{NAME}: an output row names no case it was given")
        if n in seen:
            raise _proc.AdapterError(f"{NAME}: two output rows for one case")
        seen.add(n)
        for s in row["spans"]:
            if not isinstance(s, dict):
                raise _proc.AdapterError(f"{NAME}: a span in its output is not an object")
            found[n].append([_offset(s.get("start")), _offset(s.get("end")), "secret", "redact"])
    if len(seen) != len(ids):
        raise _proc.AdapterError(f"{NAME}: no output row for {len(ids) - len(seen)} of {len(ids)} cases sent")
    return found


def scan(cases):
    import os
    import shutil
    import tempfile
    import time
    path = _binary()
    build_commit(path)
    if path in _DESCRIBED and _filescan.sha256_file(path) != _DESCRIBED[path]:
        raise _proc.AdapterError(f"{NAME}: the binary changed after its description was written")
    if any(_SURROGATE.search(c["text"]) for c in cases):
        raise _proc.AdapterError(f"{NAME}: a case text holds a lone surrogate, which is no UTF-8")
    # the ids are the case numbers: a case id never reaches the tool, and its output maps back by number
    rows = "".join(json.dumps({"id": f"c{i}", "text": c["text"]}, ensure_ascii=False) + "\n"
                   for i, c in enumerate(cases) if c["text"])
    seconds, out = 0.0, ""
    if rows:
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
        out = p.stdout
    found = parse(cases, out)
    n = max(1, len(cases))
    timing = {"api": "evaluate -creddetx, one run over all cases", "cold_start_s": seconds,
              "times_s": [seconds / n] * n, "findings": sum(len(f) for f in found), "unlocated": 0}
    return _proc.check(NAME, cases, found), timing
