"""The files that decide where ssh connects, checked at every Bash command (#231, ssh_consent).

The person's `~/.ssh/config`, every file its `Include` lines name, and a system `ssh_config` that the person can
write (the one of the ssh on PATH, such as a Homebrew prefix) decide which host an alias reaches and which local
program ssh runs. A command can change them in a form the line does not show (a path built from parts, a program that
writes them), and a later ssh start reads them, also one that git push or rsync makes.

So maisecrets keeps one baseline per user: for each file its path, size, mtime, ctime, a hash of its content, and a
salted digest per Host or Match block and directive that decides the target or runs a program. No file content.
Before each Bash command it compares the files with the baseline; a difference asks (Claude Code) or refuses
(Codex), with a reason that names the file, the directive kinds and the Host patterns, never a directive's value.

The baseline moves only by commit: the PreToolUse that asked stores the fingerprint it saw under the tool_use_id, and
the PostToolUse or PostToolUseFailure of that id commits it (never the state of the files at that time, which the
command may have changed). On Codex the refusal names a sentence with a one-time code that commits the fingerprint of
that refusal. The baseline is made only at the start of a top-level session that is no compaction; until it exists,
the rules of ssh_consent.classify alone hold.

Limit: a program that runs as the user can write the baseline file too; the hook refuses commands that name the
maisecrets home.
"""
from __future__ import annotations

import errno
import glob
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import time

from .vault import HOME, _lock_for, atomic_write, read_text_retry

STORE = "ssh-files.json"
MAX_FILES = 64                       # files and Include results together; more counts as changed
MAX_BYTES = 1 << 20                  # a larger file is hashed, but its blocks are not read
PENDING_SECONDS = 3600               # a call that asked and never reported back
CODE_SECONDS = 10 * 60
# the directives whose change moves an alias to another host or runs a local program; Match exec is a criterion
DIRECTIVES = ("proxycommand", "proxyjump", "hostname", "localcommand", "knownhostscommand", "include",
              "identityagent")
_NAMES = {"proxycommand": "ProxyCommand", "proxyjump": "ProxyJump", "hostname": "HostName",
          "localcommand": "LocalCommand", "knownhostscommand": "KnownHostsCommand", "include": "Include",
          "identityagent": "IdentityAgent", "match exec": "Match exec"}
# the directives whose first word is a program the shell finds through PATH
RUNS = ("proxycommand", "localcommand", "knownhostscommand", "match exec")
GRANT_RE = re.compile(r"\A\s*maisecrets:\s*accept\s+ssh\s+files\s+(\d{6})\s*\Z", re.I)
SENTENCE_RE = re.compile(r"maisecrets:\s*accept\s+ssh\s+files|accept\s+ssh\s+files\s+\d{6}", re.I)


def home() -> str:
    """The person's home directory as ssh reads it. MAISECRETS_SSH_HOME is for the tests only (tests/_isolate.py):
    a test never reads the real ~/.ssh."""
    return os.environ.get("MAISECRETS_SSH_HOME") or os.path.expanduser("~")


def user_config() -> str:
    return os.path.join(home(), ".ssh", "config")


def system_configs() -> list[str]:
    """The system ssh_config files that the person can write: the one beside the ssh on PATH (a Homebrew prefix) and
    /etc/ssh/ssh_config. A root-owned file is out of reach of the agent and is not checked."""
    cands = []
    ssh = shutil.which("ssh")
    if ssh:
        prefix = os.path.dirname(os.path.dirname(os.path.realpath(ssh)))
        cands.append(os.path.join(prefix, "etc", "ssh", "ssh_config"))
    cands.append("/etc/ssh/ssh_config")
    out = []
    for c in dict.fromkeys(cands):
        if os.path.lexists(c):
            if os.access(c, os.W_OK):
                out.append(c)
        elif os.path.isdir(os.path.dirname(c)) and os.access(os.path.dirname(c), os.W_OK):
            out.append(c)            # it can be made: its absence is part of the fingerprint
    return out


def display(path: str) -> str:
    h = home().rstrip("/") + "/"
    return "~/" + path[len(h):] if path.startswith(h) else path


def _words(rest: str) -> list[str]:
    """The arguments of a config line: blanks separate, double quotes group (ssh's own rule)."""
    out, cur, quoted = [], "", False
    for ch in rest:
        if ch == '"':
            quoted = not quoted
        elif ch in " \t" and not quoted:
            if cur:
                out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur:
        out.append(cur)
    return out


def _parse(text: str):
    """(block label, directive, value) for each directive of DIRECTIVES and each Match exec; the Include patterns."""
    label = ""
    found: list[tuple[str, str, str]] = []
    includes: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"([A-Za-z]+)\s*(?:=\s*|\s+)(.*)\Z", line)
        if not m:
            continue
        key, rest = m.group(1).lower(), m.group(2).strip()
        if key in ("host", "match"):
            words = _words(rest)
            if key == "match":
                crit = []
                k = 0
                while k < len(words):
                    if words[k].lower() == "exec" and k + 1 < len(words):
                        found.append((f"Match {' '.join(crit) or '(exec)'}", "match exec", words[k + 1]))
                        k += 2
                        continue
                    crit.append(words[k])
                    k += 1
                label = "Match " + " ".join(w for w in crit)
            else:
                label = "Host " + " ".join(words)
            continue
        if key in DIRECTIVES:
            found.append((label or "(top)", key, rest))
            if key == "include":
                includes.extend(_words(rest))
    return found, includes


def _expand(pattern: str, base: str) -> str:
    if pattern.startswith("~"):
        pattern = home() + pattern[1:]
    elif not pattern.startswith("/"):
        pattern = os.path.join(base, pattern)
    return os.path.normpath(pattern)


def _digest(salt: str, value: str) -> str:
    return hashlib.sha256(f"{salt}\0{value}".encode()).hexdigest()[:32]


def fingerprint(salt: str, previous: dict | None = None) -> dict:
    """The files as they are now. A file whose size and mtime equal its entry in `previous` takes that entry (no
    hash). A loop of Includes, a symlink loop and more than MAX_FILES files set `limit`: that counts as changed."""
    prev_files = (previous or {}).get("files") or {}
    files: dict[str, dict] = {}
    patterns: list[str] = []
    limit = False
    todo: list[tuple[str, str]] = [(user_config(), os.path.join(home(), ".ssh"))]
    for sc in system_configs():
        todo.append((sc, os.path.dirname(sc)))
    seen_real: set[str] = set()
    while todo:
        path, base = todo.pop(0)
        if path in files:
            limit = True                                 # included twice: an Include loop (ssh stops there too)
            continue
        if len(files) >= MAX_FILES:
            limit = True
            break
        try:
            st = os.stat(path)
        except FileNotFoundError:
            files[path] = {"absent": True}
            continue
        except OSError as exc:
            if getattr(exc, "errno", None) == errno.ELOOP:    # a symlink loop
                limit = True
            files[path] = {"unreadable": True}
            continue
        if not stat.S_ISREG(st.st_mode):
            files[path] = {"unreadable": True}
            continue
        real = os.path.realpath(path)
        if real in seen_real:
            limit = True                                 # two names of one file: an Include loop
            continue
        seen_real.add(real)
        old = prev_files.get(path) or {}
        entry: dict
        if old.get("size") == st.st_size and old.get("mtime_ns") == st.st_mtime_ns \
                and old.get("ctime_ns") == st.st_ctime_ns and "sha256" in old:     # touch -d resets no ctime
            entry = old
        else:
            try:
                with open(path, "rb") as f:
                    data = f.read(MAX_BYTES + 1)
            except OSError:
                files[path] = {"unreadable": True}
                continue
            entry = {"size": st.st_size, "mtime_ns": st.st_mtime_ns, "ctime_ns": st.st_ctime_ns,
                     "sha256": hashlib.sha256(data).hexdigest(), "blocks": {}, "includes": [], "runs": []}
            if len(data) > MAX_BYTES:
                limit = True
            else:
                found, includes = _parse(data.decode("utf-8", "replace"))
                for lab, key, value in found:
                    k = f"{lab}\0{key}"
                    entry["blocks"][k] = _digest(salt, entry["blocks"].get(k, "") + value)
                    if key in RUNS:
                        first = _words(value)[:1]
                        if first:
                            entry["runs"].append(first[0])
                entry["includes"] = [_expand(p, base) for p in includes]
        files[path] = entry
        for pat in entry.get("includes", []):
            patterns.append(pat)
            if glob.has_magic(pat):
                hits = sorted(glob.glob(pat))
                if len(hits) > MAX_FILES:
                    limit = True
                    hits = hits[:MAX_FILES]
                todo.extend((h, base) for h in hits)
            else:
                todo.append((pat, base))
    return {"files": files, "patterns": sorted(set(patterns)), "limit": limit}


def _same(a: dict | None, b: dict | None) -> bool:
    a, b = a or {"absent": True}, b or {"absent": True}
    if a.get("absent") or b.get("absent"):
        return bool(a.get("absent")) and bool(b.get("absent"))
    if a.get("unreadable") or b.get("unreadable"):
        return bool(a.get("unreadable")) and bool(b.get("unreadable"))   # unreadable then and now: unchanged
    return a.get("sha256") == b.get("sha256")


def changes(base: dict, cur: dict, hosts: bool = True) -> list[str]:
    """What changed from the baseline, one phrase per file; [] when nothing did. With hosts=False no Host pattern is
    named (a refusal the model reads)."""
    if cur.get("limit"):
        return [f"the files that decide where ssh connects could not all be read (an Include loop, a link loop or "
                f"more than {MAX_FILES} files)"]
    out = []
    bf, cf = base.get("files") or {}, cur.get("files") or {}
    for path in sorted(set(bf) | set(cf)):
        b, c = bf.get(path), cf.get(path)
        if _same(b, c):
            continue
        name = display(path)
        if not b or b.get("absent"):
            out.append(f"{name} is new")
            continue
        if not c or c.get("absent"):
            out.append(f"{name} is gone")
            continue
        if c.get("unreadable"):
            out.append(f"{name} can no longer be read")
            continue
        if b.get("unreadable"):
            out.append(f"{name} can be read again and may differ")
            continue
        bb, cb = b.get("blocks") or {}, c.get("blocks") or {}
        moved = sorted(k for k in set(bb) | set(cb) if bb.get(k) != cb.get(k))
        if not moved:
            out.append(f"{name} changed, but no {', '.join(_NAMES[d] for d in DIRECTIVES)} or Match exec")
            continue
        parts = []
        for k in moved:
            label, key = k.split("\0", 1)
            how = "added" if k not in bb else "removed" if k not in cb else "changed"
            parts.append(f"{label}: {_NAMES.get(key, key)} {how}" if hosts else f"{_NAMES.get(key, key)} {how}")
        parts = list(dict.fromkeys(parts))
        out.append(f"{name} changed ({'; '.join(parts[:6])}{'; …' if len(parts) > 6 else ''})")
    return out


def _path():
    return HOME / STORE


def _load() -> dict:
    try:
        data = json.loads(read_text_retry(_path()))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _save(data: dict) -> None:
    atomic_write(_path(), json.dumps(data, sort_keys=True))


def baseline() -> dict | None:
    b = _load().get("baseline")
    return b if isinstance(b, dict) and isinstance(b.get("salt"), str) and isinstance(b.get("files"), dict) else None


def note_session_start(payload: dict) -> bool:
    """SessionStart: make the baseline when there is none, only at the start of a top-level session that is no
    compaction (an agent can bring one about) and no nested client (an agent can start one). True when made."""
    if payload.get("source") == "compact" or os.name == "nt":
        return False
    if baseline() is not None:
        return False
    from .file_reads import nested_client
    if nested_client():
        return False
    salt = secrets.token_hex(16)
    fp = fingerprint(salt)
    with _lock_for(HOME / ".ssh-files.lock"):
        data = _load()
        if isinstance(data.get("baseline"), dict):
            return False
        data["baseline"] = {"salt": salt, **fp}
        _save(data)
    return True


def check() -> tuple[dict, list[str], list[str]] | None:
    """None when there is no baseline (the rules of classify alone hold) or the files equal it; else (the current
    fingerprint, the changes for the person, the changes without Host patterns)."""
    base = baseline()
    if base is None:
        return None
    cur = fingerprint(base["salt"], base)
    found = changes(base, cur)
    if not found:
        return None
    return cur, found, changes(base, cur, hosts=False)


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _commit_fp(data: dict, fp: dict) -> None:
    base = data.get("baseline") or {}
    data["baseline"] = {"salt": base.get("salt") or secrets.token_hex(16),
                        "files": fp.get("files") or {}, "patterns": fp.get("patterns") or [], "limit": False}


def pend(call: str, fp: dict) -> None:
    """The PreToolUse that asked about a change: the fingerprint it named waits for the call to run."""
    now = time.time()
    with _lock_for(HOME / ".ssh-files.lock"):
        data = _load()
        pending = {k: v for k, v in (data.get("pending") or {}).items()
                   if isinstance(v, dict) and v.get("until", 0) > now}
        pending[_h(call)] = {"fp": fp, "until": now + PENDING_SECONDS}
        data["pending"] = pending
        _save(data)


def commit(call: str) -> bool:
    """PostToolUse or PostToolUseFailure of a call that asked: its fingerprint becomes the baseline. A call that
    asked nothing, or whose question the person declined (no Post), commits nothing. A fingerprint that hit a limit
    is never committed."""
    data = _load()
    rec = (data.get("pending") or {}).get(_h(call))
    if not isinstance(rec, dict):
        return False
    with _lock_for(HOME / ".ssh-files.lock"):
        data = _load()
        rec = (data.get("pending") or {}).pop(_h(call), None)
        if not isinstance(rec, dict) or rec.get("until", 0) <= time.time() or not isinstance(rec.get("fp"), dict) \
                or rec["fp"].get("limit"):
            _save(data)
            return False
        _commit_fp(data, rec["fp"])
        _save(data)
    return True


def new_code(session: str, fp: dict) -> str:
    """Codex: a code for the sentence that accepts the files this refusal named; six digits, ten minutes, one use."""
    code = f"{secrets.randbelow(10 ** 6):06d}"
    now = time.time()
    with _lock_for(HOME / ".ssh-files.lock"):
        data = _load()
        codes = {k: v for k, v in (data.get("codes") or {}).items() if isinstance(v, dict) and v.get("until", 0) > now}
        codes[_h(f"{session}|{code}")] = {"session": _h(session), "fp": fp, "until": now + CODE_SECONDS}
        data["codes"] = codes
        _save(data)
    return code


def grant_by_code(session: str, code: str) -> bool:
    """The person typed the sentence with the code of a refusal of this session: its fingerprint is the baseline."""
    with _lock_for(HOME / ".ssh-files.lock"):
        data = _load()
        rec = (data.get("codes") or {}).pop(_h(f"{session}|{code}"), None)
        ok = isinstance(rec, dict) and rec.get("until", 0) > time.time() and isinstance(rec.get("fp"), dict) \
            and not rec["fp"].get("limit")
        if ok:
            _commit_fp(data, rec["fp"])
        _save(data)
    return ok


def drop_codes(session: str) -> None:
    """A prompt that is not the sentence ends the open codes of its session."""
    data = _load()
    mine = _h(session)
    if not any(isinstance(v, dict) and v.get("session") == mine for v in (data.get("codes") or {}).values()):
        return
    with _lock_for(HOME / ".ssh-files.lock"):
        data = _load()
        data["codes"] = {k: v for k, v in (data.get("codes") or {}).items()
                         if not (isinstance(v, dict) and v.get("session") == mine)}
        _save(data)


def quiet_path(rest: str) -> bool:
    """A path below ~/.ssh (the part after `.ssh/`) that decides nothing about where ssh connects: there is a
    baseline, and the path is no config file (config, config.d, …), names no file of the baseline or a folder of one,
    and matches no Include pattern. Without a baseline nothing is quiet (C21 part 55 as before)."""
    base = baseline()
    if base is None or not rest or rest.lower().startswith("config"):
        return False
    if ".." in rest.split("/") or re.search(r"[*?\[{$`\\]", rest):
        return False
    target = os.path.normpath(os.path.join(home(), ".ssh", rest))
    for p in list(base.get("files") or {}) + list(base.get("patterns") or []):
        p = os.path.normpath(p)
        if target == p or p.startswith(target + "/") or target.startswith(p + "/"):
            return False
    import fnmatch
    return not any(fnmatch.fnmatchcase(target, p) for p in base.get("patterns") or [])


def config_programs() -> "set[str] | None":
    """The first words of ProxyCommand, LocalCommand, KnownHostsCommand and Match exec in the files as they are now
    (ssh runs them with $SHELL -c, so through PATH); None when the files cannot all be read."""
    fp = fingerprint(secrets.token_hex(4))
    if fp.get("limit") or any(e.get("unreadable") for e in fp["files"].values()):
        return None
    return {w for e in fp["files"].values() for w in e.get("runs", [])}
