"""The Cloakroom adapter (shanjeevrajendran/cloakroom, Apache-2.0), version 1.7.1 from PyPI. It runs in a new process
of the Python that BENCH_CLOAKROOM_PYTHON names (an environment with `cloakroom==1.7.1`; for the full mode also its
extras `model,torch` and the model exported to ONNX, requirements/cloakroom.txt).

Each case is one `cloakroom.engine.fresh(text, mode)`: what the text itself shows, with nothing remembered and
nothing stored. It calls Cloakroom's `detect()` without a vault, known values or working folders, so Cloakroom's own
code asks for no keyring, no stored value and no working folder; only the guard below keeps the network away. `network`
in the description is what the adapter asks for, `network_guard` what enforces it. This measures Cloakroom's
detector, not the product: the hook adds remembered values, the person's allowlist and checks that read the working
folder. BENCH_CLOAKROOM_MODE picks the mode: `rules` (the default, its rules only) or `full` (rules and the model
perplexity-ai/PII-Tracer, Cloakroom's default; slow on a CPU, about 4 s per CredDetX text on 8 cores).

The full mode runs the ONNX backend (CLOAKROOM_BACKEND=onnx) on the model in the folder that BENCH_CLOAKROOM_ONNX_DIR
names (Cloakroom's `export-onnx` output: model-fp32.onnx, tokenizer.json, decoder.json); the description pins the
sha256 of each, and the worker reports the backend it loaded. On macOS the worker runs under sandbox-exec with the
network denied; elsewhere HF_HUB_OFFLINE, TRANSFORMERS_OFFLINE and the null keyring backend are the only guard (the
description says which). CLOAKROOM_HOME is an empty folder of the run, removed with it. A case whose scan raises
counts as "nothing found"; the result keeps the count per exception type (1.7.1 in full mode raised IndexError on 3
of 764 CredDetX texts), and a run in which every scanned text raised is an error.

Kinds map to the classes of Benchmark V1. Only SECRET and PASSWORD are secrets (1.7.1 emits only SECRET for them).
URL and DATE have no class there and are left out, as for Presidio; the other kinds map to their PII class or to
pii.other. The mapping is part of the configuration. The scope is secrets and PII, as for the maisecrets adapter, so
bench/score.py counts a true secret as found when any finding covers it; `family_right` counts those found by a
secret finding (ghissues dev, rules mode: 2,724 of 2,727), and ghissues' `precision_secret_findings` counts only the
secret findings as wrong on a false candidate."""
from __future__ import annotations

import os
import sys

from bench.adapters import _filescan, _proc

NAME = "cloakroom"
SCOPE = ("secret.", "pii.")
VERSION = "1.7.1"
MODES = ("rules", "full")
ONNX_FILES = ("model-fp32.onnx", "tokenizer.json", "decoder.json")
_SNAPSHOT: dict = {}                 # the configuration that describe() read: scan() refuses another one

_WORKER = r'''
import json, os, sys, time
home = os.path.join(os.path.dirname(os.path.abspath(sys.argv[1])), "cloakroom-home")   # removed with the run folder
os.mkdir(home)
os.environ.update({"HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1", "CLOAKROOM_HOME": home,
                   "PYTHON_KEYRING_BACKEND": "keyring.backends.null.Keyring"})
mode = sys.argv[3]
if mode == "full":
    os.environ.update({"CLOAKROOM_BACKEND": "onnx", "CLOAKROOM_ONNX": "fp32", "CLOAKROOM_ONNX_DIR": sys.argv[4]})
t0 = time.perf_counter()
from importlib.metadata import version
from cloakroom import engine
if mode == "full":
    engine.load_model()
CLS = {"SECRET": "secret", "PASSWORD": "secret", "EMAIL": "pii.email", "PHONE": "pii.phone", "PERSON": "pii.name",
       "ADDRESS": "pii.address", "CARD": "pii.card", "SSN": "pii.national_id", "IBAN": "pii.iban",
       "BANK": "pii.bank_account", "ACCOUNT": "pii.other", "USERNAME": "pii.other"}
DROPPED = {"URL", "DATE"}
first, times, seen, errors, scanned = None, [], set(), {}, 0
with open(sys.argv[1], encoding="utf-8") as fin, open(sys.argv[2], "w", encoding="utf-8") as fout:
    for line in fin:
        text = json.loads(line)["text"] or ""
        t = time.perf_counter()
        scanned += bool(text)
        try:
            found = list(engine.fresh(text, mode)) if text else []
        except Exception as e:
            found = []
            errors[type(e).__name__] = errors.get(type(e).__name__, 0) + 1
        times.append(time.perf_counter() - t)
        if first is None:
            first = time.perf_counter() - t0
        out = []
        for start, end, kind, source in found:
            seen.add(kind)
            if kind in DROPPED:
                continue
            out.append([start, end, CLS.get(kind, "pii.other"), str(source)])
        fout.write(json.dumps(out) + "\n")
json.dump({"api": "cloakroom.engine.fresh(text, %r)" % mode, "version": version("cloakroom"), "mode": mode,
           "backend": getattr(engine, "BACKEND", None), "kinds_seen": sorted(seen), "errors": errors,
           "scanned": scanned, "cold_start_s": first, "times_s": times}, sys.stdout)
'''


def _python() -> str:
    return os.environ.get("BENCH_CLOAKROOM_PYTHON") or sys.executable


def _mode() -> str:
    mode = os.environ.get("BENCH_CLOAKROOM_MODE") or "rules"
    if mode not in MODES:
        raise _proc.AdapterError(f"{NAME}: BENCH_CLOAKROOM_MODE is {mode!r}, not one of {', '.join(MODES)}")
    return mode


def _onnx_dir() -> str:
    d = os.environ.get("BENCH_CLOAKROOM_ONNX_DIR") or ""
    if not (d and all(os.path.isfile(os.path.join(d, n)) for n in ONNX_FILES)):
        raise _proc.AdapterError(f"{NAME}: the full mode needs BENCH_CLOAKROOM_ONNX_DIR, a folder with "
                                 f"{', '.join(ONNX_FILES)} (cloakroom export-onnx)")
    return os.path.realpath(d)


def _config() -> dict:
    """One reading of the environment for describe() and scan(): a run names the configuration it ran."""
    mode = _mode()
    return {"python": _python(), "mode": mode, "onnx_dir": _onnx_dir() if mode == "full" else None}


def describe() -> dict:
    cfg = _SNAPSHOT["cfg"] = _config()
    mode = cfg["mode"]
    ident = _proc.identity(cfg["python"], "cloakroom", version=VERSION)
    detectors = "Cloakroom's rules" + (" and the model perplexity-ai/PII-Tracer (ONNX fp32)" if mode == "full" else "")
    out = {"scanner": NAME, "version": ident["version"], "commit": ident["commit"], "mode": mode,
           "configuration": f"cloakroom.engine.fresh(text, {mode!r}): nothing remembered, nothing stored, offline; "
                            "SECRET and PASSWORD as secret, URL and DATE left out",
           "detectors": detectors, "network": False, "network_guard": _filescan.network_guard(),
           "dependencies": "cloakroom==1.7.1" + ("[model,torch], CPU PyTorch, onnxruntime" if mode == "full" else "")
                           + " (bench/adapters/requirements/cloakroom.txt)",
           "region": "en", "scope": list(SCOPE), "python": cfg["python"], "python_version": ident["python_version"],
           "installed": _proc.installed(cfg["python"])}
    if mode == "full":
        for n in ONNX_FILES:    # the network, its tokenizer, and the labels and biases of its decoder
            out[n.split("-")[0].split(".")[0] + "_sha256"] = _filescan.sha256_file(os.path.join(cfg["onnx_dir"], n))
    return out


def scan(cases):
    cfg = _SNAPSHOT.get("cfg") or _config()
    if cfg != _config():
        raise _proc.AdapterError(f"{NAME}: the configuration changed after describe()")
    argv = (cfg["mode"],) + ((cfg["onnx_dir"],) if cfg["mode"] == "full" else ())
    found, timing = _proc.run_worker(NAME, cfg["python"], _WORKER, cases, fields=("text",), argv=argv,
                                     wrap=_filescan.offline)
    if timing.get("version") != VERSION or timing.get("mode") != cfg["mode"]:
        raise _proc.AdapterError(f"{NAME}: the worker ran {timing.get('version')} in mode {timing.get('mode')}, "
                                 f"not {VERSION} in mode {cfg['mode']}")
    if cfg["mode"] == "full" and timing.get("backend") != "onnx":
        raise _proc.AdapterError(f"{NAME}: the full mode loaded the backend {timing.get('backend')}, not onnx")
    if timing.get("scanned") and sum((timing.get("errors") or {}).values()) >= timing["scanned"]:
        raise _proc.AdapterError(f"{NAME}: every scanned text raised ({timing['errors']})")
    return found, timing
