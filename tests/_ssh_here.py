"""What a route of C21 part D gives where the ssh files are not checked (#231).

On Windows ssh_files.checks_here is False: every path counts as one ssh reads (ssh_files.ssh_reads), so a route that
writes a file asks there, as before #231. A route that writes no file (a commit message, a request body) passes on
every system. MAISECRETS_TEST_WINDOWS_MODE=1 (tests/_isolate.py) shows the same on Linux and macOS."""
from __future__ import annotations

import contextlib
from unittest import mock

from maisecrets import ssh_files


def assert_here(tc, run, posix, asks, msg=None) -> None:
    """With the check (Linux, macOS): run() gives `posix`. Without it (Windows): run() gives `posix` or `asks`, and
    `posix` again when ssh_reads alone is False, so the ssh_reads rule is the only difference."""
    if ssh_files.checks_here():
        tc.assertEqual(run(), posix, msg)
        return
    tc.assertIn(run(), (posix, asks), msg)
    with as_with_the_check():
        tc.assertEqual(run(), posix, f"{msg or ''}: on Windows only the ssh_reads rule differs")


def as_with_the_check():
    """Where the ssh files are not checked: ssh_reads False for every path, as with the check and no baseline."""
    if ssh_files.checks_here():
        return contextlib.nullcontext()
    return mock.patch.object(ssh_files, "ssh_reads", return_value=False)
