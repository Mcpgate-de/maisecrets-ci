#!/usr/bin/env python3
"""Run the unit suite one test file per process, side by side, and print one log of all their -v output.

    python scripts/run_tests_parallel.py [-j N] [--log unit.log] [--shard N --shards N]
                                         [--serial-first TEST_FILE_STEM]

Each tests/test_*.py runs as `python -m unittest discover -s tests -p <file> -v` in its own process (the command of a
serial run, cut to one file: the same import path and the same test names), N at once (default: one per usable CPU), the
slowest files first. With --shards, each machine runs its share of the files. It runs in the current folder, as
`unittest discover` does. The log holds every file's -v
output (its test lines, failures and its own Ran/OK lines) in file order, then one summary for all, so
scripts/no_unexpected_skips.py and the annotations of scripts/github_matrix.py read it as before. The exit is 1 when
a file failed or a file found no test.

A file's tests still share one process, as in a serial run; two files never do. A test that needs another file's
state in the same process was never safe: unittest runs the files in name order, and -k or a single file breaks
that order too.

A file that runs longer than --file-timeout seconds (default 900: the slowest file took up to 215 s in CI, 2026-11-23)
prints the stack of each of its threads and fails, and each finished file prints one line to stderr: a hang names
its file and line, and the job log shows progress while the run lasts."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _cpus  # noqa: E402

# the files that took longest on the reference host (2026-11-01, 25 s and more), slowest first: started first, so the
# run ends with short ones
SLOW_FIRST = ("test_cli_matrix", "test_vault_refs", "test_label_languages", "test_rules_from_the_catalogs",
              "test_word_values_not_hunted", "test_invariant_model_output", "test_rules_from_other_detectors",
              "test_skill")


# Files of at least 25 s on macOS, measured in Actions runs 49133735750 and 49143335153.
# The same split balances Windows as well. Files without a measurement also run.
MACOS_SECONDS = {
    "test_allow_list_name_service": 36,
    "test_bench_ner_load": 43,
    "test_cli_matrix": 73,
    "test_codex_vault": 47,
    "test_cowork": 83,
    "test_demo": 39,
    "test_deposit": 75,
    "test_destinations": 36,
    "test_gate_pass": 45,
    "test_guard": 25,
    "test_hooks_paths": 25,
    "test_invariant_model_output": 32,
    "test_keychain_process": 73,
    "test_keyword_positions": 33,
    "test_label_number": 55,
    "test_label_places": 83,
    "test_label_starts": 101,
    "test_line_cache": 36,
    "test_name_spans_that_are_no_person": 36,
    "test_ner_gateway": 74,
    "test_ner_health": 39,
    "test_ner_metrics": 41,
    "test_ner_service": 108,
    "test_ner_setup": 43,
    "test_not_a_secret": 37,
    "test_one_detector_many_threads": 25,
    "test_personal_data": 26,
    "test_promises": 26,
    "test_remote_detector": 77,
    "test_remote_layer": 70,
    "test_rules_from_other_detectors": 34,
    "test_rules_from_the_catalogs": 56,
    "test_scan_bounds": 77,
    "test_scan_timing": 45,
    "test_sref_client": 162,
    "test_sref_hooks": 103,
    "test_vault": 31,
    "test_vault_config_path": 41,
    "test_vault_refs": 60,
    "test_vault_server": 35,
    "test_vault_states": 42,
    "test_word_values_not_hunted": 28,
}


UNIT_FILE = Path(__file__).resolve().parent / "_unit_file.py"
FILE_TIMEOUT = 900.0


def run(name: str, limit: float = FILE_TIMEOUT) -> tuple:
    """(name, exit, console text, seconds, tests run). The count comes from the file's own result, not from its text:
    a test that runs unittest in a child prints a second "Ran ..." line, before or after the file's own."""
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory() as d:
        result = Path(d, "result.json")
        # UTF-8 both ways: a Windows console code page cannot hold every test name and value
        cmd = [sys.executable, str(UNIT_FILE), f"{name}.py", str(result)]
        env = dict(os.environ, PYTHONIOENCODING="utf-8", MAISECRETS_UNIT_FILE_TIMEOUT=str(limit))
        try:
            p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8",
                               errors="replace", env=env, timeout=limit + 60)
        except subprocess.TimeoutExpired as exc:
            # the file's own stack dump did not end it (a child it started holds the pipe): the run still ends
            out = exc.stdout if isinstance(exc.stdout, str) else (exc.stdout or b"").decode("utf-8", "replace")
            p = subprocess.CompletedProcess(cmd, 1, out + f"\n{name}: killed after {limit + 60:.0f} s\n")
        try:
            ran = int(json.loads(result.read_text(encoding="utf-8"))["ran"])
        except (OSError, ValueError, KeyError, TypeError):
            ran = 0                     # the file did not get as far as its result: a crash or a kill
    return name, p.returncode, p.stdout, time.monotonic() - t0, ran


def workers(j: int) -> int:
    """-j when given, else one per usable CPU: the cgroup quota, not the host's CPUs (#122)."""
    return j if j > 0 else _cpus.usable()


def split_files(names: list[str], count: int) -> list[list[str]]:
    """Place each file once, longest first, on the shard with the least estimated work."""
    shards: list[list[str]] = [[] for _ in range(count)]
    totals = [0] * count
    for name in sorted(names, key=lambda n: (-MACOS_SECONDS.get(n, 4), n)):
        index = min(range(count), key=totals.__getitem__)
        shards[index].append(name)
        totals[index] += MACOS_SECONDS.get(name, 4)
    return shards


def main(argv: list) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("-j", type=int, default=0)
    ap.add_argument("--log", default="")
    ap.add_argument("--file-timeout", type=float, default=FILE_TIMEOUT)
    ap.add_argument("--shard", type=int, default=1, help="one-based shard index")
    ap.add_argument("--shards", type=int, default=1, help="number of shards across all workers")
    ap.add_argument("--serial-first", help="run this file alone before starting the parallel suite")
    a = ap.parse_args(argv)
    if not 1 <= a.shard <= a.shards:
        ap.error("expected 1 <= --shard <= --shards")
    names = sorted(p.stem for p in Path("tests").glob("test_*.py"))
    order = sorted(names, key=lambda n: (SLOW_FIRST.index(n) if n in SLOW_FIRST else len(SLOW_FIRST), n))
    if a.serial_first and a.serial_first not in names:
        ap.error(f"test file not found: {a.serial_first}")
    if a.shards > 1:
        order = split_files(names, a.shards)[a.shard - 1]
        names = sorted(order)
        if not names:
            ap.error("the selected shard has no test files")
    n = workers(a.j)
    t0 = time.monotonic()
    count = []

    def one(name: str) -> tuple:
        r = run(name, a.file_timeout)
        count.append(name)
        print(f"{len(count)}/{len(order)} {name} {r[3]:.0f} s" + ("" if r[1] == 0 and r[4] else " FAILED"),
              file=sys.stderr, flush=True)
        return r

    done = {}
    if a.serial_first in names:
        print(f"running {a.serial_first} alone before the parallel suite", file=sys.stderr, flush=True)
        name, rc, out, sec, ran = one(a.serial_first)
        done[name] = (rc, out, sec, ran)
    with ThreadPoolExecutor(max_workers=n) as pool:
        remaining = [name for name in order if name != a.serial_first]
        done.update((name, (rc, out, sec, ran)) for name, rc, out, sec, ran in pool.map(one, remaining))
    total, bad, lines = 0, [], []
    for name in names:
        rc, out, sec, ran = done[name]
        lines.append(out)
        total += ran
        if rc != 0 or ran == 0:
            bad.append(f"{name} (exit {rc}, {ran} tests)")
    slowest = sorted(names, key=lambda x: -done[x][2])[:8]
    print("slowest files: " + ", ".join(f"{x} {done[x][2]:.0f} s" for x in slowest), file=sys.stderr)
    summary = (f"\n{len(names)} files, {n} at once, {time.monotonic() - t0:.0f} s\nRan {total} tests\n"
               + ("OK\n" if not bad else "FAILED: " + ", ".join(bad) + "\n"))
    text = "".join(lines) + summary
    if a.log:
        Path(a.log).write_text(text, encoding="utf-8")
    sys.stdout.buffer.write(text.replace("\r\n", "\n").encode("utf-8", "replace"))
    sys.stdout.flush()
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
