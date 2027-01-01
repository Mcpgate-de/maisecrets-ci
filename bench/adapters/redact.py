"""The redact adapter (skyhook-io/redact, Apache-2.0): its `evaluate` command, built from source at a pinned commit,
that BENCH_REDACT names.

redact ships no release binary for this. Build it once (Go 1.27.4 or newer, no network at run time), with the output
outside the checkout, so that Go records a clean tree:

    git clone https://github.com/skyhook-io/redact && cd redact && git checkout 3a6e203c11ee3515067a7eafda71b0ceb456f25f
    cd compare && go build -o "$HOME/redact-evaluate" ./cmd/evaluate
    export BENCH_REDACT=$HOME/redact-evaluate

Go writes a build record into the binary (what `go version -m` shows): the main package, the commit and whether the
tree had changes. The adapter reads it as Go's debug/buildinfo does. A binary of another package, another commit or a
changed tree is refused, and so is one with several records; a binary without the record (built with
-buildvcs=false or outside a checkout) runs, and its result names the commit as not checked. The adapter copies the
binary once: the record, the sha256 in the description and the run all use that copy. The reader looks for the record
in the whole file, not in the section of the executable format: it proves the build of an ordinary binary, and a file
made to fake a record can pass it; the sha256 names the binary in either case.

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
PACKAGE = "github.com/skyhook-io/redact/compare/cmd/evaluate"
ENV = "BENCH_REDACT"
_SURROGATE = re.compile("[\ud800-\udfff]")
_MAGIC = b"\xff Go buildinf:"       # debug/buildinfo: 14 bytes, then pointer size and flags; at a 16-byte boundary
_SNAPSHOT: dict = {}                 # the copy that describe() made: scan() runs it, whatever BENCH_REDACT says later


def _err(text: str) -> _proc.AdapterError:
    return _proc.AdapterError(f"{NAME}: {text}")


def _uvarint(data: bytes, pos: int):
    x = shift = 0
    while pos < len(data) and shift < 64:
        c = data[pos]
        pos += 1
        x |= (c & 0x7F) << shift
        if c < 0x80:
            if x > len(data) - pos:
                raise _err("the build record of the binary is cut off")
            return x, pos
        shift += 7
    raise _err("the build record of the binary is cut off")


def build_record(data: bytes) -> dict | None:
    """The build settings of a Go binary (`build KEY=VALUE` lines) and its main package, or None without a record."""
    found, i = [], data.find(_MAGIC)
    while i >= 0:
        if i % 16 == 0:
            found.append(i)
        i = data.find(_MAGIC, i + 1)
    if not found:
        return None
    if len(found) > 1:
        raise _err("the binary holds several build records (a universal or an embedded binary)")
    start = found[0]
    if len(data) < start + 32 or not data[start + 15] & 2:      # before Go 1.18 the strings were pointers
        return None
    n, pos = _uvarint(data, start + 32)
    pos += n                                                     # the Go version
    n, pos = _uvarint(data, pos)
    mod = data[pos:pos + n]
    if len(mod) < 33 or mod[-17:-16] != b"\n":                  # 16 sentinel bytes on each side, as Go checks
        return None
    rec = {"settings": {}, "path": None}
    for line in mod[16:-16].decode("utf-8", "replace").split("\n"):
        key, _, rest = line.partition("\t")
        if key == "path":
            rec["path"] = rest
        elif key == "build":
            k, _, v = rest.partition("=")
            if k in rec["settings"]:
                raise _err("the build record of the binary names a setting twice")
            rec["settings"][k] = v
    return rec


def build_commit(data: bytes):
    """The pinned commit when the build record proves it; None when the binary has no record; else an error."""
    rec = build_record(data)
    if rec is not None and rec["path"] != PACKAGE:
        raise _err(f"the binary is not {PACKAGE}")
    if rec is not None and rec["settings"].get("vcs.modified", "false") != "false":
        raise _err("the binary was built from a tree with changes (build it with the output outside the checkout)")
    if rec is None or "vcs.revision" not in rec["settings"]:
        return None
    if rec["settings"]["vcs.revision"] != COMMIT:
        raise _err(f"the binary was built from another commit, {COMMIT[:12]} is pinned")
    if rec["settings"].get("vcs.modified") != "false":
        raise _err("the binary was built from a tree with changes (build it with the output outside the checkout)")
    return COMMIT


def _snapshot() -> dict:
    """A private copy of the binary, its sha256 and its checked commit, from one read."""
    import atexit
    import hashlib
    import os
    import shutil
    import tempfile
    path = _binary()
    with open(path, "rb") as fh:
        data = fh.read()
    commit = build_commit(data)
    tmp = tempfile.mkdtemp(prefix="bench-redact-bin-")
    atexit.register(shutil.rmtree, tmp, True)
    copy = os.path.join(tmp, "evaluate")
    with open(copy, "wb") as fh:
        fh.write(data)
    os.chmod(copy, 0o700)
    return {"path": path, "copy": copy, "sha256": hashlib.sha256(data).hexdigest(), "commit": commit}


def _binary() -> str:
    return _filescan.binary(ENV, "evaluate")


def describe() -> dict:
    snap = _SNAPSHOT["last"] = _snapshot()
    short = COMMIT[:7]
    checked = snap["commit"] is not None
    return {"scanner": NAME, "version": short if checked else f"{short} (not checked)", "commit": snap["commit"],
            "binary": snap["path"], "binary_sha256": snap["sha256"],
            "configuration": ("`compare/cmd/evaluate -creddetx`, built from source at the commit, cases on stdin"
                              if checked else f"`evaluate -creddetx` of a binary without commit data in its Go build "
                                              f"record (expected source {short}, not checked), cases on stdin"),
            "detectors": "the redact engine at the commit" if checked else "the redact engine of the binary",
            "network": False, "network_guard": _filescan.network_guard(), "region": "none", "scope": list(SCOPE)}


def _no_twice(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("a key twice")
    return dict(pairs)


def _offset(x) -> int:
    if not isinstance(x, int) or isinstance(x, bool):
        raise _err("an offset in its output is not a whole number")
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
            row = json.loads(line, object_pairs_hook=_no_twice)
        except (ValueError, RecursionError):
            raise _err("an output line is not JSON with each key once") from None
        if not isinstance(row, dict) or not isinstance(row.get("spans"), list):
            raise _err("an output row is not an object with a list of spans")
        n = ids.get(row.get("id")) if isinstance(row.get("id"), str) else None
        if n is None:
            raise _err("an output row names no case it was given")
        if n in seen:
            raise _err("two output rows for one case")
        seen.add(n)
        for s in row["spans"]:
            if not isinstance(s, dict):
                raise _err("a span in its output is not an object")
            found[n].append([_offset(s.get("start")), _offset(s.get("end")), "secret", "redact"])
    if len(seen) != len(ids):
        raise _err(f"no output row for {len(ids) - len(seen)} of {len(ids)} cases sent")
    return found


def scan(cases):
    import os
    import shutil
    import tempfile
    import time
    snap = _SNAPSHOT.get("last") or _snapshot()
    if any(_SURROGATE.search(c["text"]) for c in cases):
        raise _err("a case text holds a lone surrogate, which is no UTF-8")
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
            try:
                p = _proc.run(_filescan.offline([snap["copy"], "-creddetx"]), NAME, env=_proc.minimal_env(home),
                              cwd=tmp, stdin_text=rows)
            except OSError as e:          # such as a temp folder mounted noexec
                raise _err(f"its copy in the temp folder does not start ({type(e).__name__}); set TMPDIR to a "
                           f"folder that allows programs") from None
            seconds = time.perf_counter() - t
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        if p.returncode != 0:
            raise _err(f"exit code {p.returncode} (its output is not shown: it can hold a case value)")
        out = p.stdout
    found = parse(cases, out)
    n = max(1, len(cases))
    timing = {"api": "evaluate -creddetx, one run over all cases", "cold_start_s": seconds,
              "times_s": [seconds / n] * n, "findings": sum(len(f) for f in found), "unlocated": 0}
    return _proc.check(NAME, cases, found), timing
