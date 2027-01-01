"""The Cloakroom adapter (shanjeevrajendran/cloakroom, Apache-2.0), version 1.7.1 from PyPI. It runs in a new process
of the Python that BENCH_CLOAKROOM_PYTHON names (an environment with `cloakroom==1.7.1`; for the full mode also its
extras `model,torch` and the model, requirements/cloakroom.txt).

Each case is one `cloakroom.engine.fresh(text, mode)`: what the text itself shows, with nothing remembered and
nothing stored. It calls Cloakroom's `detect()` without a vault, known values or working folders, so no keyring, file,
network or git call happens. This measures Cloakroom's detector, not the product: the hook adds remembered values,
the person's allowlist and checks that read the working folder. BENCH_CLOAKROOM_MODE picks the mode: `rules` (the
default, its rules only) or `full` (rules and the model perplexity-ai/PII-Tracer, Cloakroom's default; slow on a CPU,
about 4 s per CredDetX text on 8 cores).

The worker runs offline: HF_HUB_OFFLINE and TRANSFORMERS_OFFLINE are set, the keyring backend is the null backend and
CLOAKROOM_HOME is an empty folder of the run, removed with it. A case whose scan raises counts as "nothing found", and
the timing names how many did (1.7.1 in full mode raised IndexError on 3 of 764 CredDetX texts).

Kinds map to the classes of Benchmark V1. Only SECRET and PASSWORD are secrets (1.7.1 emits only SECRET for them).
URL and DATE have no class there and are left out, as for Presidio; the other kinds map to their PII class or to
pii.other. The mapping is part of the configuration. The scope is secrets and PII, as for the maisecrets adapter, so
bench/score.py counts a true secret as found when any finding covers it; `family_right` counts those found by a
secret finding (ghissues dev, rules mode: 2,724 of 2,727), and ghissues' `precision_secret_findings` counts only the
secret findings as wrong on a false candidate."""
from __future__ import annotations

import os
import sys

from bench.adapters import _proc

NAME = "cloakroom"
SCOPE = ("secret.", "pii.")
VERSION = "1.7.1"
MODES = ("rules", "full")

_WORKER = r'''
import json, os, sys, time
home = os.path.join(os.path.dirname(os.path.abspath(sys.argv[1])), "cloakroom-home")   # removed with the run folder
os.mkdir(home)
os.environ.update({"HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1", "CLOAKROOM_HOME": home,
                   "PYTHON_KEYRING_BACKEND": "keyring.backends.null.Keyring"})
mode = sys.argv[3]
t0 = time.perf_counter()
from importlib.metadata import version
from cloakroom import engine
if mode == "full":
    engine.load_model()
CLS = {"SECRET": "secret", "PASSWORD": "secret", "EMAIL": "pii.email", "PHONE": "pii.phone", "PERSON": "pii.name",
       "ADDRESS": "pii.address", "CARD": "pii.card", "SSN": "pii.national_id", "IBAN": "pii.iban",
       "BANK": "pii.bank_account", "ACCOUNT": "pii.other", "USERNAME": "pii.other"}
DROPPED = {"URL", "DATE"}
first, times, seen, errors = None, [], set(), {}
with open(sys.argv[1], encoding="utf-8") as fin, open(sys.argv[2], "w", encoding="utf-8") as fout:
    for line in fin:
        text = json.loads(line)["text"] or ""
        t = time.perf_counter()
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
           "kinds_seen": sorted(seen), "errors": errors, "cold_start_s": first, "times_s": times}, sys.stdout)
'''


def _python() -> str:
    return os.environ.get("BENCH_CLOAKROOM_PYTHON") or sys.executable


def _mode() -> str:
    mode = os.environ.get("BENCH_CLOAKROOM_MODE") or "rules"
    if mode not in MODES:
        raise _proc.AdapterError(f"{NAME}: BENCH_CLOAKROOM_MODE is {mode!r}, not one of {', '.join(MODES)}")
    return mode


def describe() -> dict:
    mode = _mode()
    ident = _proc.identity(_python(), "cloakroom", version=VERSION)
    detectors = "Cloakroom's rules" + (" and the model perplexity-ai/PII-Tracer" if mode == "full" else "")
    return {"scanner": NAME, "version": ident["version"], "commit": ident["commit"], "mode": mode,
            "configuration": f"cloakroom.engine.fresh(text, {mode!r}): nothing remembered, nothing stored, offline; "
                             "SECRET and PASSWORD as secret, URL and DATE left out",
            "detectors": detectors, "network": False,
            "dependencies": "cloakroom==1.7.1" + ("[model,torch], CPU PyTorch" if mode == "full" else "")
                            + " (bench/adapters/requirements/cloakroom.txt)",
            "region": "en", "scope": list(SCOPE), "python": _python(), "python_version": ident["python_version"],
            "installed": _proc.installed(_python())}


def scan(cases):
    return _proc.run_worker(NAME, _python(), _WORKER, cases, fields=("text",), argv=(_mode(),))
