"""#184: a hint when an ssh command fails the way the Claude Code sandbox makes it fail.

From Claude Code 2.1.341 the Bash sandbox hides ~/.ssh/config and the private keys and refuses the agent socket
(docs/HOW-IT-WORKS.md). ssh then says "Could not resolve hostname <alias>", "Permission denied (publickey)", an
agent "Operation not permitted" or, for a Secure Enclave key, "device not found". None of these names the sandbox.
The hook cannot see whether the sandbox is on, so the hint says "if". Once per session; the text holds nothing of
the output or the command. The hint never waits: a busy lock, a slow disk or a near hook deadline costs the hint
only, never the answer the hook built.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time

HINT = ("maisecrets: if the Claude Code sandbox is on, it hides ~/.ssh/config, the private keys and the ssh agent, "
        "which can cause this ssh error. To open them, add the config and the key file to "
        "sandbox.filesystem.allowRead. A Secure Enclave key does not work in the sandbox.")

# a dotless name only: a full host name that does not resolve is a DNS error, an alias needs the config
_SIGNS = re.compile(r"Could not resolve hostname [\w-]+:|Permission denied \(publickey"
                    r"|(?i:sign_and_send_pubkey|\bsk-|ssh)[^\n]{0,200}device not found"
                    r"|agent[^\n]{0,80}Operation not permitted|\.ssh/[^\n]{0,200}Operation not permitted")
# the ssh names of ssh_consent._TOKEN_RE leave out ssh-add and ssh-keygen; git and gh reach ssh through a remote
_MORE = re.compile(r"(?<![\w.-])(?:ssh-(?:add|keygen)(?![\w-])|gh\s+repo\s+clone\b"
                   r"|git(?:\s+(?:-[cC]\s+\S+|--\S+)){0,6}\s+(?:push|pull|fetch|clone|ls-remote|submodule"
                   r"|remote\s+update)\b)")
# exit_wrap.py: a wrapped command that failed ends with exit 0 and this last line on stderr
_WRAPPED_FAILURE = re.compile(r"\[maisecrets: the command ended with exit code \d+\. ")
_SESSIONS = "ssh-sandbox-hints.json"
_MAX = 1000                  # sessions; an older one may get the hint once more
_MAX_BYTES = 65536           # 1000 keys take about 20 KB; a larger file is not parsed
BUDGET_SECONDS = 0.2         # the longest the hook waits for the record
MIN_LEFT = 1.0               # seconds before the hook's watchdog under which no record is tried


def _is_ssh(command: str) -> bool:
    from .ssh_consent import _TOKEN_RE
    return bool(_TOKEN_RE.search(command) or _MORE.search(command))


def _wrapped_failure(stderr: str) -> bool:
    lines = [line for line in stderr.splitlines() if line.strip()]
    return bool(lines) and _WRAPPED_FAILURE.match(lines[-1].strip()) is not None


def _output(payload: dict, failed: bool) -> str:
    """The text of a failed call: PostToolUseFailure's error, or a wrapped command's output in PostToolUse."""
    if failed:
        error = payload.get("error")
        return error if isinstance(error, str) else ""
    resp = payload.get("tool_response")
    stderr = resp.get("stderr") if isinstance(resp, dict) else None
    if not isinstance(stderr, str) or not _wrapped_failure(stderr):
        return ""
    stdout = resp.get("stdout")
    return f"{stdout}\n{stderr}" if isinstance(stdout, str) else stderr


def hint(payload: dict, failed: bool, codex: bool) -> str | None:
    """HINT for the first ssh-type Bash call of a session whose failure shows a sign of the sandbox, else None."""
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
    return HINT if _claim_bounded(payload.get("session_id")) else None


def _time_left() -> float | None:
    from .vault import hook_window
    window = hook_window()
    return None if window is None else window[0] + window[1] - time.monotonic()


def _claim_bounded(session) -> bool:
    """_claim in a daemon thread, waited for BUDGET_SECONDS at most; near the hook's deadline not tried at all."""
    if not isinstance(session, str) or not session:
        return False
    left = _time_left()
    if left is not None and left < MIN_LEFT:
        return False
    out: list = []

    def run():
        try:
            out.append(_claim(session))
        except Exception:  # noqa: BLE001 - any error costs the hint only
            pass

    worker = threading.Thread(target=run, name="maisecrets-ssh-sandbox-hint", daemon=True)
    worker.start()
    worker.join(BUDGET_SECONDS)
    return bool(out and out[0])


def _claim(session: str) -> bool:
    """True once per session. False when the lock is busy or the record cannot be written: no hint rather than one
    per call. The lock does not wait."""
    from .home import HOME, LockTimeout, _lock_for, atomic_write
    key = hashlib.sha256(session.encode("utf-8")).hexdigest()[:16]
    path = HOME / _SESSIONS
    try:
        with _lock_for(HOME / ".ssh-sandbox-hints.lock").held(0):
            try:
                raw = path.read_bytes() if path.stat().st_size <= _MAX_BYTES else b"[]"
                seen = json.loads(raw)
                seen = seen if isinstance(seen, list) else []
            except (OSError, ValueError):
                seen = []
            if key in seen:
                return False
            atomic_write(path, json.dumps((seen + [key])[-_MAX:]))
    except (OSError, LockTimeout):
        return False
    return True
