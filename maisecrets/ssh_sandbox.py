"""#184: a hint when an ssh command fails the way the Claude Code sandbox makes it fail.

From Claude Code 2.1.341 the Bash sandbox hides ~/.ssh/config and the private keys and refuses the agent socket
(docs/HOW-IT-WORKS.md). ssh then says "Could not resolve hostname <alias>", "Permission denied (publickey)", an
agent "Operation not permitted" or, for a Secure Enclave key, "device not found". None of these names the sandbox.
The hook cannot see whether the sandbox is on, so the hint says "if". Once per session; the text holds nothing of
the output or the command.
"""
from __future__ import annotations

import hashlib
import json
import re

HINT = ("maisecrets: if the Claude Code sandbox is on, it hides ~/.ssh/config, the private keys and the ssh agent, "
        "which can cause this ssh error. To open them, add the config and the key file to "
        "sandbox.filesystem.allowRead. A Secure Enclave key does not work in the sandbox.")

# a dotless name only: a full host name that does not resolve is a DNS error, an alias needs the config
_SIGNS = re.compile(r"Could not resolve hostname [\w-]+:|Permission denied \(publickey|device not found"
                    r"|agent[^\n]{0,80}Operation not permitted|\.ssh/[^\n]{0,200}Operation not permitted")
_GIT = re.compile(r"(?<![\w.-])git\s+(?:-C\s+\S+\s+)?(?:push|pull|fetch|clone|ls-remote|submodule)\b")
# exit_wrap.py: a wrapped command that failed reaches PostToolUse with exit 0 and this line
_WRAPPED_FAILURE = "[maisecrets: the command ended with exit code "
_SESSIONS = "ssh-sandbox-hints.json"
_MAX = 1000                  # sessions; an older one may get the hint once more


def _is_ssh(command: str) -> bool:
    from .ssh_consent import _TOKEN_RE
    return bool(_TOKEN_RE.search(command) or _GIT.search(command))


def _output(payload: dict, failed: bool) -> str:
    """The text of a failed call: PostToolUseFailure's error, or a wrapped command's output in PostToolUse."""
    if failed:
        error = payload.get("error")
        return error if isinstance(error, str) else ""
    resp = payload.get("tool_response")
    text = "\n".join(resp.get(k) for k in ("stdout", "stderr") if isinstance(resp.get(k), str)) \
        if isinstance(resp, dict) else resp if isinstance(resp, str) else ""
    return text if _WRAPPED_FAILURE in text else ""


def hint(payload: dict, failed: bool, codex: bool) -> str | None:
    """HINT for the first ssh-type Bash call of a session whose failure shows a sign of the sandbox, else None."""
    tool_input = payload.get("tool_input")
    if codex or payload.get("tool_name") != "Bash" or not isinstance(tool_input, dict):
        return None
    command = tool_input.get("command")
    if not isinstance(command, str) or tool_input.get("dangerouslyDisableSandbox") is True:
        return None          # a command that ran outside the sandbox failed for another reason
    text = _output(payload, failed)
    if not text or not _SIGNS.search(text) or not _is_ssh(command):
        return None
    return HINT if _claim(payload.get("session_id")) else None


def _claim(session) -> bool:
    """True once per session. False when the record cannot be written: no hint rather than one per call."""
    if not isinstance(session, str) or not session:
        return False
    from .home import HOME, LockTimeout, _lock_for, atomic_write
    key = hashlib.sha256(session.encode("utf-8")).hexdigest()[:16]
    path = HOME / _SESSIONS
    try:
        with _lock_for(HOME / ".ssh-sandbox-hints.lock"):
            try:
                seen = json.loads(path.read_text(encoding="utf-8"))
                seen = seen if isinstance(seen, list) else []
            except (OSError, ValueError):
                seen = []
            if key in seen:
                return False
            atomic_write(path, json.dumps((seen + [key])[-_MAX:]))
    except (OSError, LockTimeout):
        return False
    return True
