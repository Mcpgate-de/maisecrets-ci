"""#281: what a Claude Code agent learns about the ssh form the hook reads.

Claude Code shows the ssh consent question to the person only. The agent reads the readable form in the session text
(FORM_RULE), and after a question about a form the hook cannot read, in the result of that call: PreToolUse leaves a
record (pend), and the PostToolUse or PostToolUseFailure of the same call takes it once (take).

The records live in a file of their own, never in the consent store: a lesson that fails, a malformed record or a
file that cannot be read costs the lesson only, never an approval, a code or an ask count. Best effort: the post path
reads the file once with no retry, a lock waits LOCK_SECONDS at most, and a record lives LESSON_SECONDS. A record holds
the lesson's kind and its expiry; its key is a hash of session, agent and call id. No host, no command, no value.
"""
from __future__ import annotations

import hashlib
import json
import time

from .vault import HOME, _lock_for, atomic_write

STORE = "consent-lessons.json"
LESSON_SECONDS = 3600           # a call that never reports back (the person said no)
MAX_RECORDS = 64                # abandoned asks: the earliest expiry goes first
LOCK_SECONDS = 0.5

FORM_RULE = ("Start ssh as its own command, as ssh HOST 'remote command'. With . or source, an alias, eval or a "
             "variable as the program in the same command, maisecrets cannot read the call and asks the user.")
_ASKED = "maisecrets asked the user before this command ran: "
LESSONS = {
    "form": (_ASKED + "it starts ssh in a form the hook cannot read. " + FORM_RULE + " In that form maisecrets reads "
             "the call, and a read-only command gets no question about an unreadable ssh form; other approval rules "
             "still apply."),
    "length": (_ASKED + "the command is too long for maisecrets to read. Shorten the command, for example with the "
               "long text in a file."),
    "ssh-dir": (_ASKED + "its text names a path under ~/.ssh, so it could change where ssh connects. To change a "
                "file, use the client's file edit tool, not a shell script whose text names a path under ~/.ssh; a "
                "real change to ~/.ssh still asks."),
}
# the lesson of each reason category of ssh_consent (Call.cat); a category not listed here gets no lesson:
# a startup file, rsync's own remote shell, a transport setting (GIT_SSH_COMMAND), any new reason
BY_CATEGORY = {"form": "form", "length": "length", "ssh-dir": "ssh-dir"}

_now = time.time


def _path():
    return HOME / STORE


def _key(session: str, agent: str | None, call: str) -> str:
    return hashlib.sha256(json.dumps([session, agent or "", call]).encode()).hexdigest()


def kind_of(c: dict | None) -> str | None:
    """The lesson of a consent question (hooks._ssh_consent), or None: only for a form the hook cannot read, and only
    for a mapped reason category."""
    if not c or not (c.get("kind") == "unknown" or not c.get("hosts")):
        return None
    cat = c.get("cat")
    return BY_CATEGORY.get(cat) if isinstance(cat, str) else None


def _live(data: object) -> dict:
    """The valid, unexpired records of a parsed file; anything else is dropped."""
    now = _now()
    if not isinstance(data, dict):
        return {}
    return {k: v for k, v in data.items() if isinstance(k, str) and isinstance(v, dict)
            and isinstance(v.get("kind"), str) and v["kind"] in LESSONS
            and isinstance(v.get("until"), (int, float)) and v["until"] > now}


def _read() -> dict | None:
    """One read, no retry: the records, {} for a missing or malformed file, None for a file that cannot be read."""
    try:
        text = _path().read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except OSError:
        return None
    try:
        return _live(json.loads(text))
    except ValueError:
        return {}


def pend(session: str | None, agent: str | None, call: str | None, kind: str | None) -> None:
    """PreToolUse returned the question for this call: its lesson waits for the call's post event."""
    if not (isinstance(session, str) and session and isinstance(call, str) and call and isinstance(kind, str)
            and kind in LESSONS):
        return
    with _lock_for(HOME / ".consent-lessons.lock").held(LOCK_SECONDS):
        data = _read()
        if data is None:
            return                   # a file that cannot be read is left as it is
        data[_key(session, agent, call)] = {"kind": kind, "until": _now() + LESSON_SECONDS}
        if len(data) > MAX_RECORDS:
            data = dict(sorted(data.items(), key=lambda kv: kv[1]["until"])[-MAX_RECORDS:])
        atomic_write(_path(), json.dumps(data, sort_keys=True))


def take(session: str | None, agent: str | None, call: str | None) -> str | None:
    """The lesson of this call, once; None without one. A miss reads the file once: no lock, no write, no parse of
    the command."""
    if not (isinstance(session, str) and session and isinstance(call, str) and call):
        return None
    key = _key(session, agent, call)
    data = _read()
    if not data or key not in data:
        return None
    with _lock_for(HOME / ".consent-lessons.lock").held(LOCK_SECONDS):
        data = _read()
        rec = (data or {}).pop(key, None)
        if rec is None:
            return None
        atomic_write(_path(), json.dumps(data, sort_keys=True))
    return LESSONS[rec["kind"]]
