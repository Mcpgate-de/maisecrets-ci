"""#184: a hint when an ssh command fails the way the Claude Code sandbox makes it fail.

From Claude Code 2.1.341 the Bash sandbox hides ~/.ssh/config and the private keys and refuses the agent socket
(docs/HOW-IT-WORKS.md). ssh then says "Could not resolve hostname <alias>", "Permission denied (publickey)", an
agent "Operation not permitted" or, for a Secure Enclave key, "device not found". None of these names the sandbox.
The hook cannot see whether the sandbox is on, so the hint says "if". Once per session; the text holds nothing of
the output or the command. The hint never waits: no lock, no thread, one exclusive file create; near the hook's
deadline it does nothing at all.
"""
from __future__ import annotations

import hashlib
import os
import re
import time

HINT = ("maisecrets: if the Claude Code sandbox is on, it hides ~/.ssh/config, the private keys and the ssh agent, "
        "which can cause this ssh error. Add the config and the key file to sandbox.filesystem.allowRead to open the "
        "files. A Secure Enclave key does not work in the sandbox.")

# a dotless name only: a full host name that does not resolve is a DNS error, an alias needs the config
_SIGNS = re.compile(r"Could not resolve hostname [\w-]+:|Permission denied \(publickey"
                    r"|(?i:sign_and_send_pubkey|identity_sign|sshkey_sign|\b(?:ecdsa|ed25519)-sk\b)"
                    r"[^\n]{0,200}device not found"
                    r"|agent[^\n]{0,80}Operation not permitted|\.ssh/[^\n]{0,200}Operation not permitted")
# the ssh names of ssh_consent._TOKEN_RE leave out ssh-add and ssh-keygen; git and gh reach ssh through a remote
_ARG = r"""(?:"[^"\n]*"|'[^'\n]*'|\S+)"""
_MORE = re.compile(r"(?<![\w.-])(?:ssh-(?:add|keygen)(?![\w-])|gh\s+repo\s+clone\b"
                   r"|git(?:\s+(?:-[cC]\s+" + _ARG + r"|--(?:git-dir|work-tree|namespace)\s+" + _ARG + r"|--\S+))"
                   r"{0,6}\s+(?:push|pull|fetch|clone|ls-remote|submodule|remote\s+update)\b)")
# exit_wrap.py: a wrapped command that failed ends with exit 0 and this last line (Claude Code puts it in stdout)
_WRAPPED_FAILURE = re.compile(r"\[maisecrets: the command ended with exit code [1-9]\d*\. ")
DIR = "ssh-sandbox-hints"
_MAX = 1000                  # marker files; at the cap the oldest tenth goes
MIN_LEFT = 1.0               # seconds before the hook's watchdog under which the hint does nothing


def _is_ssh(command: str) -> bool:
    from .ssh_consent import _TOKEN_RE
    return bool(_TOKEN_RE.search(command) or _MORE.search(command))


def _ends_wrapped(text) -> bool:
    if not isinstance(text, str):
        return False
    lines = [line for line in text.splitlines() if line.strip()]
    return bool(lines) and _WRAPPED_FAILURE.match(lines[-1].strip()) is not None


def _output(payload: dict, failed: bool) -> str:
    """The text of a failed call: PostToolUseFailure's error, or a wrapped command's output in PostToolUse."""
    if failed:
        error = payload.get("error")
        return error if isinstance(error, str) else ""
    resp = payload.get("tool_response")
    if not isinstance(resp, dict):
        return ""
    stdout, stderr = resp.get("stdout"), resp.get("stderr")
    if not (_ends_wrapped(stdout) or _ends_wrapped(stderr)):
        return ""
    return "\n".join(t for t in (stdout, stderr) if isinstance(t, str))


def _time_left() -> float | None:
    from .vault import hook_window
    window = hook_window()
    return None if window is None else window[0] + window[1] - time.monotonic()


def hint(payload: dict, failed: bool, codex: bool) -> str | None:
    """HINT for the first ssh-type Bash call of a session whose failure shows a sign of the sandbox, else None."""
    left = _time_left()
    if left is not None and left < MIN_LEFT:
        return None          # first, before any work: the answer must not reach the watchdog
    tool_input = payload.get("tool_input")
    if codex or payload.get("tool_name") != "Bash" or not isinstance(tool_input, dict):
        return None
    command = tool_input.get("command")
    if not isinstance(command, str) or tool_input.get("dangerouslyDisableSandbox") is True:
        return None          # a command that ran outside the sandbox failed for another reason
    if not _is_ssh(command):
        return None
    text = _output(payload, failed)
    if not text or not _SIGNS.search(text):
        return None
    return HINT if _claim(payload.get("session_id")) else None


def _claim(session) -> bool:
    """True once per session: this call created the session's marker file. Any error gives no hint."""
    if not isinstance(session, str) or not session:
        return False
    from .home import HOME
    folder = HOME / DIR
    try:
        if os.path.islink(folder):
            return False
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(folder, 0o700)
        names = os.listdir(folder)
        if len(names) >= _MAX:   # the oldest go, so that new sessions still get the hint
            paths = sorted((folder / n for n in names), key=lambda p: p.stat().st_mtime)
            for path in paths[:len(names) - _MAX + _MAX // 10]:
                path.unlink()
        fd = os.open(folder / hashlib.sha256(session.encode("utf-8")).hexdigest()[:16],
                     os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except (OSError, UnicodeError):          # FileExistsError: given in this session already
        return False
    os.close(fd)
    return True
