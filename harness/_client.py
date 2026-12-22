"""The version of the claude client on PATH, for the harnesses (run.py, background_move_screen.py).

A harness that skips or changes what it checks by version must know the version: a failed `claude --version` or one
that names no version is None, never an old version, and the caller fails on it (#242). One probe per process.
"""
from __future__ import annotations

import functools
import re
import shutil
import subprocess


@functools.lru_cache(maxsize=None)
def version() -> tuple | None:
    """(major, minor, patch) of the claude on PATH, or None when `claude --version` fails or names none."""
    try:
        r = subprocess.run([shutil.which("claude") or "claude", "--version"], capture_output=True, text=True,
                           timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.match(r"\s*(\d+)\.(\d+)\.(\d+)\b", r.stdout)
    return tuple(int(x) for x in m.groups()) if r.returncode == 0 and m else None
