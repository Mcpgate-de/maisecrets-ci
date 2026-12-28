"""C21 parts C and D and the joined pass, moved out of maisecrets/ssh_consent.py (a pure move, size limit).

Part C reads a sourced file of plain settings; part D finds text that its program keeps as data and the
closed list of parts that may stand beside such a route; the joined pass classifies the text with each
backslash-newline removed. The last part (#286, #287) finds a program that the parser does not show as its
command word and a zsh function table. _why_not_read names why a remote command is not a read; _copy_call
reads the hosts of a copy call. ssh_consent calls these through thin wrappers, so its import of this module
stays late."""
from __future__ import annotations

import bisect
import os
import re
import shlex
import stat
from typing import Callable

from .ssh_consent import (  # noqa: F401
    SSH_CMDS,
    Call,
    Parser,
    Verdict,
    _AWK_WORD,
    _FIND_EXEC,
    _FIND_LAUNCHERS,
    _FIND_WORK,
    _GH_RUNS,
    _HARMLESS_REDIRECT,
    _HEAD_ASSIGN,
    _LAUNCHERS,
    _LINE_JOINED,
    _NESTED,
    _VIEW,
    _RANK,
    _READ_WORDS,
    _RUN_TEXT,
    _SENSITIVE,
    _SETS_NAMES,
    _SHELLS,
    _SLEEP_MAX,
    _TEXT_SAFE_CMDS,
    _TOKEN_RE,
    _awk_fields,
    _bare_dollar,
    _base,
    _cd_dirs,
    _classify,
    classify,
    _dequote,
    _dynamic_word,
    _glob_ok,
    _globs_marked,
    _has_glob,
    _hooks,
    _marks,
    _part_text,
    _plain,
    _plain_env_file,
    _quoted_newlines_kept,
    _read_only,
    _runs_its_input,
    _su_code,
    _subst_placed,
    _substituted,
    _words_read,
    _work_dir,
    _writes_of,
)


def _in_substitution(command: str, ctxs: list[str], pos: int) -> bool:
    """True when a `$(` or a backtick (a possible substitution opener) comes before pos in the unquoted heredoc body
    that holds it: bash runs a substitution when it reads the body (Gate A round 10, H2: `cat <<EOF⏎$(ssh web9 ls)⏎EOF`
    was none on origin/next too). A conservative rule: the rest of the body counts as inside, since quotes, comments
    and `case x in x)` hide a `)` from a count (Gate B round 11, R11-1); so
    `$(printf '(') ssh` asks too (codex round 11, M1, not taken)."""
    a = pos
    while a > 0 and ctxs[a - 1] == "hdx":     # the parser marks such a body hdx (it holds `$(` or a backtick)
        a -= 1
    i = a
    while i < pos:
        if command[i] == "\\":
            i += 2
            continue
        if command[i] == "`" or command.startswith("$(", i):
            return True
        i += 1
    return False


def _data_mention(command: str, ctxs: list[str], pos: int, data_part: bool) -> bool:
    """pos stands in text that no command writes or runs (#231): a quoted word of a part that only prints data
    (data_part), or the body of a heredoc whose end is sure. A quoted argument of cp, ln, rm, tee or python -c is no
    data (Gate B of #231)."""
    cx = ctxs[pos]
    if cx in ("sq", "dq"):
        return data_part
    if cx in ("hd", "hdq"):
        from .shell_commands import heredoc_is_sure
        return heredoc_is_sure(command, ctxs, pos)
    return False


# #231 D: the options whose value a program sends or keeps as text, per program
_TEXT_OPTS = {"curl": re.compile(r"--data(?:-raw|-binary|-urlencode|-ascii)?|-d|--json"),
              "gh": re.compile(r"-b|--body|-t|--title|-f|--raw-field|-F|--field"),
              "glab": re.compile(r"-m|--message|-d|--description|-t|--title|-f|--raw-field|-F|--field"),
              "git": re.compile(r"-m|--message")}


_PY_STDIN_OPTS = {"-", "-u", "-I", "-B", "-E", "-s", "-S", "-q"}


def _python(cmd: str) -> bool:
    return bool(re.fullmatch(r"python(?:3(?:\.\d+)?)?", cmd))


def _sends_stdin(sg: dict) -> bool:
    """curl or gh sends what it reads on stdin as a request body: --data @-, --input -."""
    words = sg.get("words") or []
    cmd, rest = _base(sg.get("cmd", "")), " ".join(words[1:])
    if cmd == "curl":
        return bool(re.search(r"(?:^|\s)(?:--data(?:-raw|-binary|-urlencode|-ascii)?|-d|--json)[=\s]?@-(?:\s|$)", rest))
    if cmd in ("gh", "glab") and len(words) > 1 and words[1] not in _GH_RUNS:
        return bool(re.search(r"(?:^|\s)(?:--input|--body-file|-F|--field)[=\s](?:\w+=)?@?-(?:\s|$)", rest))
    return False


def _sent_on(segs: list[dict], k: int) -> bool:
    """The part k pipes its text through text filters into curl or gh, which send it as a request body."""
    chain, j = [], k
    while j + 1 < len(segs) and segs[j + 1].get("piped"):
        j += 1
        chain.append(segs[j])
    return bool(chain) and _sends_stdin(chain[-1]) and all(
        _base(x.get("cmd", "")) in _TEXT_SAFE_CMDS | {"jq"} and not x.get("heredoc") for x in chain[:-1])


_ENV_LIMIT = 256 * 1024                      # a sourced file larger than this asks (part C)


# why a sourced file asks when no line is named: its path, a failed open or read, no regular file, its size
_ENV_WHY = {-1: "its path is no literal absolute or ~ path", -2: "this hook cannot open or read it",
            -3: "it is no regular file", -4: f"it is larger than {_ENV_LIMIT // 1024} KiB, the limit of this check",
            -5: "this hook does not read a sourced file on Windows (the shell can see another file at that path)"}


# one setting: NAME=value or export NAME=value. The value is literal: 'single quoted' (no ' inside), "double quoted"
# with no $, backtick, backslash or ", or bare with no blank, quote, $, backtick, backslash, ; & | < > ( ). A blank and
# a # after the value start a comment (as in bash). A bare carriage return asks: bash keeps it in the value
_ENV_LINE = re.compile(r"[ \t]*(?:export[ \t]+)?([A-Za-z_]\w*)=('[^']*'|\"[^\"$`\\]*\"|"
                       r"[^\s'\"$`\\;&|<>()]*)(?:[ \t]+#[^\r]*|[ \t]*)")     # #292: one way to read the blanks


def _read_env_file(word: str) -> int:
    """#231 round 2 (#225): 0 when the file a line sources holds only blank lines, comments and plain settings (see
    _ENV_LINE) of names that change neither what ssh or git run nor where they look (CRITICAL_NAME); else the number
    of the first other line, or a negative code of _ENV_WHY. The file is read at the PreToolUse: a change between the
    check and the run is an accepted limit. It opens without waiting (a FIFO) and follows a symbolic link to a regular
    file only. It never returns a value from the file. On Windows it reads nothing (ssh_files.checks_here)."""
    from . import ssh_files
    from .inert_text import CRITICAL_NAME
    if not ssh_files.checks_here():
        return -5
    path = "~/" + word[6:] if word.startswith("$HOME/") else word
    if re.search(r"[$`*?\[{\\]", path):
        return -1
    path = os.path.expanduser(path)
    if not os.path.isabs(path):
        return -1
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return -2
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return -3
        with os.fdopen(fd, "rb") as f:
            fd = -1
            data = f.read(_ENV_LIMIT + 1)
    except OSError:
        return -2
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > _ENV_LIMIT:
        return -4
    for n, line in enumerate(data.decode("utf-8", "replace").split("\n"), 1):
        if not line.strip(" \t") or line.lstrip(" \t").startswith("#"):
            continue
        m = _ENV_LINE.fullmatch(line)
        if not m or re.fullmatch(CRITICAL_NAME, m.group(1), re.I):
            return n
    return 0


def _sourced(sg: dict) -> int | None:
    """None for a part that sources no file; else _plain_env_file of the one file it sources."""
    words = sg.get("words") or []
    if _base(sg.get("cmd", "")) not in ("source", ".") or not words:
        return None
    return _plain_env_file(words[1]) if len(words) == 2 else -1


def _source_note(segs: list[dict]) -> str:
    for sg in segs:
        n = _sourced(sg)
        if n:
            words = sg.get("words") or []
            if len(words) != 2:
                return "; the line sources a file with arguments, and this hook reads only a file sourced alone"
            return (f"; the line sources {words[1]}, and "
                    + (_ENV_WHY.get(n, "this hook cannot read it") if n < 0 else f"its line {n} is no plain setting"))
    return ""


def _line_vars(command: str, before: int, ctxs: "list[str] | None" = None) -> dict[str, str]:
    """The names a part of the line before `before` sets once to a literal (D=/tmp/x), for a write target $D/x.md.
    Only the plain shell text counts: a heredoc body or a quoted word that holds `for … D` is text (round 3 replay)."""
    if ctxs is not None:
        command = "".join(c if cx == "" else " " for c, cx in zip(command, ctxs))
    out = {}
    for m in re.finditer(r"(?:^|[;&|\n](?![^\S\n]*\n)\s*)([A-Za-z_]\w*)=([^\s;&|$`'\"()<>\\]+)(?=\s*(?:[;&|\n]|$))",
                         command[:before]):
        name = m.group(1)
        if len(re.findall(r"(?<![\w$])" + name + r"=", command)) == 1 and not re.search(
                r"\b(?:read|for|declare|typeset|local|export|unset)\b[^;&|\n]*\b" + name + r"\b", command):
            out[name] = m.group(2)
    return out


def _expand_targets(command: str, before: int, wrote: list[str], ctxs: "list[str] | None" = None) -> list[str]:
    names = _line_vars(command, before, ctxs) if wrote else {}      # no target: no names to read (#299)
    return [re.sub(r"\$\{?([A-Za-z_]\w*)\}?", lambda m: names.get(m.group(1), m.group(0)), w) for w in wrote]


def _closed_substitutions_only(command: str, ctxs: list[str], pos: int) -> bool:
    """The plain text before the heredoc at pos holds no ((, $[, {, [, backslash or backtick, and each ( opens a $(…)
    or a subshell at the start of a command that closes before the heredoc with no << in it (#231 round 2:
    git -C $D checkout $(git rev-parse HEAD); cat >; round 3 replay: (cd "$M" && python3 -m unittest …); git commit)."""
    k = pos
    while k > 0 and ctxs[k - 1] in ("hd", "hdq", "hdx"):
        k -= 1
    plain = "".join(c if cx == "" else " " for c, cx in zip(command[:k], ctxs[:k]))
    if re.search(r"\(\(|\$\[|[{}\[\]\\`]|\r", plain):
        return False
    depth = 0
    for i, c in enumerate(plain):
        if c == "(":
            j = i                            # #292: back over the blanks, not a search of plain[:i] per (
            while j and plain[j - 1] in " \t":
                j -= 1
            if plain[i - 1:i] != "$" and plain[j - 1:j] not in ("", ";", "&", "|", "(", "\n"):
                return False
            depth += 1
        elif c == ")":
            depth -= 1
            if depth < 0:
                return False
        elif depth and plain.startswith("<<", i):
            return False
    return depth == 0


def _sh_view() -> bool:
    from . import ssh_consent
    return ssh_consent._SHELL_VIEW


def _echo_inert(command: str, segs: list[dict], ctxs: list[str], seg: dict, k: int, words: list[str], cmd: str) -> bool:
    """Whether the text of an echo, printf or jq part is data (see _inert_text); the same for each word of the part."""
    if cmd == "printf" and any(w.startswith("-v") for w in words[1:]):
        return False
    wrote = _expand_targets(command, seg["start"], _writes_of(command, ctxs, seg), ctxs)
    # each argument as a line of the file, \n as printf and echo -e write it: the check of a critical setting
    text = "\n".join(words[1:]).replace("\\n", "\n")
    if wrote:
        base = _work_dir(command, segs, ctxs, seg["start"])
        return not (k + 1 < len(segs) and segs[k + 1].get("piped")) and all(
            _inert().text_file(w, text, base) for w in wrote) and base is not None
    return _sent_on(segs, k)


def _inert_text(command: str, segs: list[dict], ctxs: list[str], pos: int) -> bool:
    """#231 D (field data: 13 of 25 ssh questions in one day): the text at pos is data that its program never runs: the
    body of git commit -F -, text into a text file (cat, tee, echo, printf), a request body of curl or gh, a -k test
    filter, or a Python program on stdin that only edits files. A write target is never data. Not in a line that runs
    text it gets (gh issue view 1 | sh, $_, eval, a function or alias it defines): the text can come back as code."""
    if _per_line(segs, "runs", lambda: "$_" in command or bool(re.search(
            r"\w\s*\(\s*\)\s*\{|(?:^|[\s;&|(])(?:function|alias)\s", command)) or any(
                _dynamic_word(command, sg) or (_base(sg.get("cmd", "")) in _SHELLS | _RUN_TEXT | {"xargs", "parallel"}
                                               or _runs_its_input(sg)) and _sourced(sg) != 0 for sg in segs)):
        return False
    ctx = ctxs[pos] if pos < len(ctxs) else ""
    if ctx in ("hd", "hdq"):
        if not _hooks().heredoc_is_sure(command, ctxs, pos) and not _closed_substitutions_only(command, ctxs, pos):
            return False
        a, b = pos, pos
        while a > 0 and ctxs[a - 1] in ("hd", "hdq"):
            a -= 1
        while b < len(ctxs) and ctxs[b] in ("hd", "hdq"):
            b += 1
        body = command[a:b]
        owner = None
        for sg in segs:
            if sg.get("heredoc") and sg["start"] < a:
                owner = sg
        words = (owner.get("words") or []) if owner else []
        if owner is None or sum(w.startswith("<<") for w in words) != 1 or any("<<<" in w for w in words) \
                or owner.get("env_split") or _HEAD_ASSIGN.match(command, owner["start"]):
            return False
        if ctx == "hd" and re.search(r"[`\\]|\$\(", body):
            return False
        k, cmd = segs.index(owner), _base(owner.get("cmd", ""))
        if not _line_holds(command, segs, ctxs, k):
            return False
        piped = k + 1 < len(segs) and bool(segs[k + 1].get("piped"))
        wrote = _expand_targets(command, owner["start"], [w for w in _writes_of(command, ctxs, owner)
                                                          if not w.startswith("<<")], ctxs)     # tee FILE <<'EOF'
        base = _work_dir(command, segs, ctxs, owner["start"])
        if base is None and (wrote or _python(cmd)):           # a later part that runs a file is off the line list
            return False
        if not _python(cmd) and _inert().critical_text(body):
            return False                         # a setting in any spelling, also as a JSON key (Gate B round 5)
        if cmd == "git":
            return not piped and not wrote and _git_sub(words) == "commit" and bool(re.search(
                r"(?:^|\s)(?:-F\s*-|--file[=\s]-)(?:\s|$)", " ".join(words[1:])))
        if cmd in ("cat", "tee"):
            if piped:
                return cmd == "cat" and not wrote and _sent_on(segs, k)
            return bool(wrote) and all(_inert().text_file(w, body, base) for w in wrote)
        if _python(cmd):
            if piped or ctx == "hd" and "$" in body or not all(
                    w in _PY_STDIN_OPTS for w in words[1:] if not w.startswith("<<") and w not in wrote
                    and not re.fullmatch(r"\d?>>?|&>>?", w)) or not all(_inert().text_file(w, "", base) for w in wrote):
                return False
            ok, files = _inert().python_only_edits(body, base)
            return ok
        return False
    seg = _part_at(segs, pos)[1]
    if seg is None or ctx not in ("sq", "dq", "") or seg.get("env_split") or _HEAD_ASSIGN.match(command, seg["start"]):
        return False
    a, b = pos, pos
    while a > seg["start"] and ctxs[a - 1] == ctx and not (ctx == "" and command[a - 1].isspace()):
        a -= 1
    while b < seg["end"] and ctxs[b] == ctx and not (ctx == "" and command[b].isspace()):
        b += 1
    if ctx and b > a and command[b - 1] == command[a - 1]:
        b -= 1                               # the closing quote carries the context of the quoted text
    value = command[a:b]
    t = a - 1 if ctx else a
    while t > seg["start"] and ctxs[t - 1] == "" and not command[t - 1].isspace():
        t -= 1
    prefix = command[t:a - 1] if ctx else ""
    if ("value", ctx, value) not in _NESTED:     # a quoted text once, not once per ssh word in it (#299)
        _NESTED[("value", ctx, value)] = bool(re.search(r"[`]|\$\(", value) and ctx != "sq" or ctx == "" and re.search(
            r"[$'\"\\]", value)) or _inert().critical_text(value)
    if _NESTED[("value", ctx, value)]:
        return False                             # a commit message, a request body: a setting in any spelling asks
    words, cmd = seg.get("words") or [], _base(seg.get("cmd", ""))
    part = ("part", command, seg["start"], seg["end"], len(segs), _VIEW[0], _sh_view(), _DEPTH[0])   # once per part
    if part not in _NESTED:
        k = _part_index(segs, seg)
        holds = _line_holds(command, segs, ctxs, k)      # the echo check only where the line holds (codex r7)
        _NESTED[part] = (k, holds, _echo_inert(command, segs, ctxs, seg, k, words, cmd)
                         if holds and cmd in ("echo", "printf", "jq") else None)
    k, holds, echo = _NESTED[part]
    if not holds:
        return False
    if echo is not None:
        return echo
    j = t                                    # the word before, read back from t: no search of the part per word (r6)
    while j > seg["start"] and command[j - 1].isspace():
        j -= 1
    i = j
    while i > seg["start"] and not command[i - 1].isspace():
        i -= 1
    before = command[i:j] if j < t and i < j else ""
    opt = prefix[:-1] if prefix.endswith("=") and prefix.startswith("-") else before
    data = value if not prefix or prefix.startswith("-") else prefix + value
    if opt == "-k" and (_python(cmd) and re.search(r"\s-m\s+(?:unittest|pytest)\b", command[seg["start"]:t])
                        or cmd in ("pytest", "py.test")):
        return True                          # pytest and unittest match the filter, they never run it
    rule = _TEXT_OPTS.get(cmd)
    if not rule or not rule.fullmatch(opt):
        return False
    if cmd == "git":
        return _git_sub(words) == "commit"             # git takes -m as text, also "@docs …" (Gate A round 2, M2)
    if re.match(r"[\w.-]*=?@", data):
        return False                                     # curl -d @file, gh -F body=@file: a file, not this text
    return cmd == "curl" or len(words) > 1 and words[1] not in _GH_RUNS


def _git_sub_at(words: list[str]) -> int:
    """The index of git's subcommand: after the program, each `-C DIR` and `--no-pager`; any other option ends it."""
    j = 1
    while j < len(words) and (words[j] == "--no-pager" or words[j] == "-C" and j + 1 < len(words)):
        j += 1 if words[j] == "--no-pager" else 2
    return j


def _git_sub(words: list[str]) -> str:
    j = _git_sub_at(words)
    return words[j] if j < len(words) else ""


def _inert():
    from . import inert_text
    return inert_text


# the other parts that a line with a route of part D may hold: parts that cannot make, move or link a path, start a
# program from a file or reach a remote (Gate B round 6, R6-1). Each local read takes only the options on its list, in
# any position (GNU tools take an option after an operand); none of them writes a file (Gate B round 7, R7-2: uniq
# IN OUT writes OUT and file -C writes a .mgc file;
# Gate A round 7, B5: neither is here)
_N = r"\d+"


_LINE_READS = {
    "cat": r"-[benstuvAET]+",
    "head": rf"-[nqvc]+|-{_N}|-[nc]{_N}|--lines={_N}|--bytes={_N}",
    "tail": rf"-[nqvc]+|-{_N}|-[nc]{_N}|--lines={_N}|--bytes={_N}",
    "grep": r"-[EFGPivwxcLlnhHoqsrRzZaIUT]+|-[ABCm]\d*|-[ef]|--colou?r(?:=\w+)?|--(?:include|exclude|exclude-dir)=\S+",
    "ls": r"-[A-Za-z1@]+",
    "wc": r"-[lwcmL]+",
    "stat": r"-[LFlqsrx]+|-[cf]",
    "diff": r"-[uqrNyiwBbaEtTs]+|-U\d+|--brief|--recursive|--unified(?:=\d+)?",
    "cmp": r"-[slb]+",
    "md5sum": r"-[bct]+|--check",
    "sha256sum": r"-[bct]+|--check",
    "shasum": r"-[bct]+|-a|--check",
    "du": rf"-[shcakmLxH]+|-d{_N}|-d|--max-depth={_N}",
    "df": r"-[hHklPiT]+",
    "cut": r"-[dfcbs]\S*|--complement",
    "tr": r"-[dscC]+",
    "pgrep": r"-[lfaxnoiu]+",
    "pwd": r"-[LP]",
    "true": r"(?!)",
    ":": r"(?!)",
}


_LINE_READS["egrep"] = _LINE_READS["fgrep"] = _LINE_READS["grep"]


# the one option whose next word is its value, even when it starts with a dash: git commit -m/-F. Each other word
# that is no option is an operand, so no other option needs a value list (Gate B round 8, R8-1: a shared -m value
# list let `git log -m --output=FILE` pass)
_COMMIT_VALUE = r"-[qasv]*[mF]"


# echo and printf are builtins: an option counts only before the first operand (printf '%s' -x prints -x)
_LINE_PRINTS = {"echo": r"-[neE]+", "printf": r"(?!)"}


# git: the subcommands and their options; only -C DIR and --no-pager before the subcommand (_git_sub_at)
_LINE_GIT = {
    "status": r"-[sbuz]+|--short|--branch|--porcelain(?:=v\d)?|--untracked-files(?:=\w+)?|-u\w+|--ignored",
    "log": rf"--oneline|-{_N}|-n(?:{_N})?|--stat|--graph|--decorate|--all|-p|"
           rf"--(?:format|pretty|since|until|author|grep)"
           rf"(?:=.*)?|--name-only|--name-status|--no-merges|--reverse|--max-count={_N}",
    "show": r"--stat|--name-only|--name-status|--(?:format|pretty)(?:=.*)?|--oneline|-s|--no-patch|-p",
    "diff": rf"--stat|--cached|--staged|--name-only|--name-status|-U{_N}|--unified={_N}|--shortstat|--numstat|--check|"
            r"-w|--word-diff",
    "rev-parse": r"--short(?:=\d+)?|--abbrev-ref|--show-toplevel|--git-dir|--verify|-q|--quiet",
    "add": r"-[Auv]+|--all|--update|--verbose",
    "commit": r"-[qasv]*[mF]?|--(?:quiet|all|amend|no-edit|signoff|allow-empty|verbose)|--message=.*|--file=.+",
}


# the redirects a listed part may carry: output and errors to /dev/null, errors to output, input from a text file
_LINE_REDIRECT_OK = re.compile(r"(?:(?:[12&]?>\s*/dev/null|2>&1)(?=[\s<>]|&>|$)|<\s*(?P<src>[^\s<>&|;()]+))")


def _wrapped(command: str, segs: list[dict], k: int) -> bool:
    """Words before the command of part k that the parser keeps out of it: env -C DIR, nohup, exec, sudo, time …
    (Gate B round 6, R6-2). The text of the part must start with its first word."""
    words = segs[k].get("words") or []
    return bool(words) and not command[segs[k]["start"]:].lstrip().startswith(words[0])


def _options_ok(words: list[str], allowed: str, leading_only: bool = False, takes_value: str = "") -> bool:
    """Each option word is on the allowed pattern; `--` ends the options. A word after an option in takes_value is its
    value. With leading_only, the first operand ends the options (a builtin: echo, printf)."""
    rule, skip = re.compile(allowed), False
    for w in words:
        if skip:
            skip = False
            continue
        if w == "--":
            return True
        if not w.startswith("-") or w == "-":
            if leading_only:
                return True
            continue
        if not rule.fullmatch(w):
            return False
        skip = bool(takes_value) and bool(re.fullmatch(takes_value, w))
    return True


def _line_part_ok(command: str, segs: list[dict], ctxs: list[str], k: int, route: int) -> bool:
    """Whether part k may stand beside a route of part D that starts at `route` (an allow list, Gate B rounds 6 and 7):
    a literal cd or pushd (`_work_dir` follows it), `set -a` or `set +a`, before the route the source of one file of
    plain settings (part C), echo or printf with no file, git add, commit, status, diff, log, show or rev-parse with the
    options on their list, or a local read with the options on its list. An assignment asks. No program from a path
    (./cat), no wrapper word, no /dev/tcp or /dev/udp, no substitution (`$(`, `$[`, backtick, `${`) outside single
    quotes, and no redirect but >/dev/null, 2>/dev/null, &>/dev/null, 2>&1 and <FILE of a text file
    (so `<(` and `>(` ask as redirects)."""
    sg = segs[k]
    words, cmd, text = sg.get("words") or [], _base(sg.get("cmd", "")), command[sg["start"]:sg["end"]]
    live = "".join(" " if ctxs[i] == "sq" else command[i] for i in range(sg["start"], sg["end"]))
    if _wrapped(command, segs, k) or re.search(r"[`]|\$[({\[]", live) or "/dev/tcp/" in text or "/dev/udp/" in text:
        return False                             # single quotes keep `$(` as text (codex on b4f373a9, M3)
    plain = _plain(command, ctxs, sg)
    for m in _LINE_REDIRECT_OK.finditer(plain):
        if m.group("src") and not _inert()._quiet_name(m.group("src")):
            return False
    if re.search(r"[<>]", _LINE_REDIRECT_OK.sub(" ", plain)):
        return False
    if not words:
        return False                             # an assignment: it may reach a later program (Gate B round 9)
    if words[0] != cmd:
        return False                             # ./cat, /bin/ls, ../ls: a program from a path, not the listed one
    args = words[1:]
    if cmd in ("cd", "pushd"):
        return True                              # `_work_dir` reads the folder
    if cmd in ("source", "."):
        return sg["start"] < route               # part C's check above reads the file; never a file the route wrote
    if cmd == "set":
        return args in (["-a"], ["+a"])
    if cmd in _LINE_PRINTS:
        return _options_ok(args, _LINE_PRINTS[cmd], leading_only=True)
    if cmd == "git":
        j = _git_sub_at(words) - 1
        return j < len(args) and args[j] in _LINE_GIT and _options_ok(
            args[j + 1:], _LINE_GIT[args[j]], takes_value=_COMMIT_VALUE if args[j] == "commit" else "")
    return cmd in _LINE_READS and _options_ok(args, _LINE_READS[cmd])


def _in_heredoc(command: str, ctxs: list[str], sg: dict) -> bool:
    """A part that the parser made of a heredoc body or of its closing word."""
    i = sg["start"]
    return i < len(ctxs) and ctxs[i] in ("hd", "hdq") or i >= 2 and command[i - 1] == "\n" and ctxs[i - 2] in (
        "hd", "hdq")


_TARGET_ASSIGN = re.compile(r"[ \t]*([A-Za-z_]\w*)=([^\s;&|$`'\"()<>\\*?\[\]{}~!#][^\s;&|$`'\"()<>\\*?\[\]{}~!]*)"
                            r"[ \t]*(?:;|&&|\n)")       # a # inside the value is text (D=sub#1; codex round 11, M2)


_FOLDER_NAME = re.compile(r"[a-z_][a-z0-9_]*|[A-Z]")   # out, D: no name the shell or a tool may read


def _target_assignment(command: str, segs: list[dict], ctxs: list[str], j: int, k: int) -> bool:
    """Part j is `NAME=literal` that sets a folder for a write target of the route at part k (#231 field form:
    `D=sub; cat > $D/a.md <<'EOF'`). All must hold: NAME is no critical name and
    is lower case or one upper-case letter (_FOLDER_NAME; Gate A round 12, M1); the line sets it once, in a part of its
    own that runs before the route and after no && or ||; the value has no substitution, quote, glob or `$`; no `set`
    part is on the line (set -a exports); and NAME occurs only as $NAME or ${NAME} in the write targets of the route."""
    sg = segs[j]
    if sg.get("words") or sg.get("piped") or j + 1 < len(segs) and segs[j + 1].get("piped") or sg["start"] >= segs[k][
            "start"] or any(_base(x.get("cmd", "")) == "set" for x in segs):
        return False
    m = _TARGET_ASSIGN.match(command, sg["start"])
    if not m or command[:sg["start"]].rstrip(" \t")[-1:] not in ("", ";", "\n"):
        return False
    name = m.group(1)
    if _inert().sets_critical(f"{name}={m.group(2)}") or not _FOLDER_NAME.fullmatch(name):
        return False                             # TMPDIR, SHLVL, DIR …: the shell or a tool may read them
    between = "".join(c if cx == "" else " " for c, cx in zip(command[m.end():segs[k]["start"]],
                                                              ctxs[m.end():segs[k]["start"]]))
    if re.search(r"[)}]", between):
        return False                             # (D=x); route: the subshell ends and D is gone
    word = r"(?<!\w)" + name + r"(?!\w)"
    targets = _writes_of(command, ctxs, segs[k])
    used = sum(len(re.findall(r"\$" + name + r"(?!\w)|\$\{" + name + r"\}", w)) for w in targets)
    return (used > 0                             # a second NAME=, NAME+= or export NAME is a use outside the targets
            and all(len(re.findall(word, w)) == len(re.findall(r"\$" + name + r"(?!\w)|\$\{" + name + r"\}", w))
                    for w in targets)
            and len(re.findall(word, command)) == 1 + used)


def _line_holds(command: str, segs: list[dict], ctxs: list[str], k: int) -> bool:
    """Every part of the line other than the route at part k (and the parts it pipes into, which the route checks)
    is on the list of `_line_part_ok` (Gate B round 6, R6-1)."""
    own = {k}
    while max(own) + 1 < len(segs) and segs[max(own) + 1].get("piped"):
        own.add(max(own) + 1)
    route = segs[k]["start"]
    return not _wrapped(command, segs, k) and all(
        j in own or before and segs[j]["start"] < route or _target_assignment(command, segs, ctxs, j, k)
        for j, before in _per_line(segs, "off", lambda: _off_list(command, segs, ctxs)))


def _top_words(text: str, ctxs: list[str]) -> "list[tuple[int, int]] | None":
    """The words of a part as bash splits it, one walk: a space, tab or newline ends a word only outside quotes and
    $(…) (also a $(…) in double quotes), and not after a backslash (#299: the clauses of find are cut at these words,
    never inside code). None: a $(…) that does not close, so the words are not certain."""
    words, start, depth, i, n = [], None, 0, 0, len(text)
    while i < n:
        c, plain = text[i], ctxs[i] == ""
        if plain and depth == 0 and c in " \t\n":
            if start is not None:
                words.append((start, i))
                start = None
            i += 1
            continue
        if start is None:
            start = i
        if plain and c == "\\":
            i += 2
            continue
        if ctxs[i] in ("", "dq") and c == "(" and (depth or text[i - 1:i] == "$"):
            depth += 1
        elif ctxs[i] in ("", "dq") and c == ")" and depth:
            depth -= 1
        i += 1
    if start is not None:
        words.append((start, min(i, n)))
    return None if depth else words


def _find_clauses(text: str, ctxs: list[str], word: str, parse: Parser) -> bool:
    """A find -exec clause starts the word: its program is the word, or a shell or launcher whose clause starts it.
    The view of next (#299) finds the openers and the ends as next does, in the raw text; the new view reads whole
    words with their quotes removed: an end is ;, or + after {} (for -exec and -execdir only), and a part whose words
    are not certain asks. A clause with no end overlaps the next ones: when the clause spans this call reads pass 4
    times the part, the line asks (#295). No rest of the part is copied, and each scan for the word is charged too.
    The bound is on the spans charged in one call; the tests measure the growth of whole lines up to 8 KB."""
    budget = 4 * len(text)                   # charged clause spans of this call (one call for each view and word)
    _FIND_WORK[0] += len(text)
    clauses = _find_clause_list(text, ctxs)
    if clauses is None:
        return True
    for first, a, stop in clauses:
        program = _base(_bare(first))            # \ssh, s''sh, "ssh" and $'ssh' are ssh (Gate B on 26a62598)
        if program == word:
            return True
        if program in _SHELLS | _LAUNCHERS | {"eval"} and stop > a:
            budget -= stop - a                   # the scan for the word is work too
            _FIND_WORK[0] += stop - a
            if budget < 0:
                return True
            clause = text[a:stop].rstrip().rstrip("\\").rstrip()   # next ends the part before ;, after its \
            if word in clause and classify(clause, parse).kind != "none":
                return True
    return False


def _find_quoted_start(command: str, sg: dict, ctxs: list[str]) -> str:
    """The ssh-family program of a find clause whose name holds quotes or a backslash (find . -exec s''sh h \\;): the
    text shows no ssh word there, so the walk over the words does not reach it (Gate B on 26a62598)."""
    a, b = sg["start"], sg["end"]
    text = command[a:b]
    if not re.search(r"[\\'\"]", text):
        return ""
    # Gate B r7: no walk over the options of a launcher (sudo --user root, env -S '…', timeout --signal KILL 5): a
    # quoted word of a clause that is an ssh-family name, or starts with one and a space (sh -c 's''sh h'), asks.
    # One pass over the words of the part; a clause finds its first such word by a binary search.
    words = _top_words(text, ctxs[a:b]) or [(m.start(), m.end()) for m in re.finditer(r"\S+", text)]
    hits: list[tuple[int, str]] = []
    for s, e in words:
        w = text[s:e]
        if not re.search(r"[\\'\"]", w):
            continue                         # a plain ssh word: the walk over the words reads it
        if re.search(r"\$'[^']*\\", w):
            hits.append((s, "ssh"))          # $'\x73sh': an escape this check does not decode asks (Gate B r6)
            continue
        name = _base(_bare(w).strip().split(None, 1)[0]) if _bare(w).strip() else ""
        if name in SSH_CMDS:
            hits.append((s, name))
    if not hits:
        return ""
    k = 0
    for first, p, stop in _find_clause_list(text, ctxs[a:b]) or []:     # the clauses come in order of their start
        while k < len(hits) and hits[k][0] < p:
            k += 1                           # one cursor over the hits for all clauses (codex r8)
        if _base(_bare(first)) in _TEXT_SAFE_CMDS:
            continue                         # find . -exec grep 'ssh' {} +: a data command starts nothing
        if k < len(hits) and hits[k][0] < stop:
            return hits[k][1]
    return ""


def _shell_code(words: list[str], shell: str = "") -> list[str]:
    """The code of `sh -c CODE`, `bash -euo pipefail -c CODE`, `fish -C CODE`, `--command=CODE` (_shell_read), and
    the code of the reading before r9, each a text of its own (codex r10)."""
    code, _, _, alt = _shell_read(words, 0, len(words), shell)
    return [c for c in (code, alt) if c]


# the options that take the next word, as letters of a short option and as long options (bash -o, zsh --emulate)
_OPT_VALUE = {"sh": ("oO", ("--rcfile", "--init-file", "--emulate", "--command", "--init-command")),
              "fish": ("cCdofpD", ("--command", "--init-command", "--debug", "--debug-output", "--features",
                                   "--profile", "--rcfile", "--init-file")),
              "env": ("uCPS", ("--unset", "--chdir", "--split-string")),
              "su": ("cCsgGwu", ("--command", "--session-command", "--shell", "--group", "--supp-group",
                                 "--whitelist-environment", "--user"))}
_OPT_FLAGS = {"sh": "abcefhiklmnprstuvxBCDEHP", "fish": "ilnvhPN"}     # the letters without a value; ksh -T takes one


def _options(words: list[str], k: int, hi: int, kind: str, stop_at_word: bool = True):
    """Each option of the program before words[k], once, with its value: (letter or long name, value, next index).
    A value letter takes the rest of its word (env -S'x', su -cx, fish -c'x': r10) or the next word; a value letter
    of sh takes no word that starts with - (bash -xo -c is no -o value). -- ends the options; a word that is no option
    ends them (stop_at_word), or is passed as ("", word) for su, whose user may stand before its options (r9)."""
    letters, longs = _OPT_VALUE[kind]
    shell = kind in ("sh", "fish")
    while k < hi:
        w = words[k]
        k += 1
        if w == "--":
            yield w, "", k
            return
        if w.startswith("--"):
            name, eq, val = w.partition("=")
            if not eq and name in longs and k < hi:
                val, k = words[k], k + 1
            yield name, val, k
        elif w == "-":
            yield w, None, k                 # a shell ends its options here; su - root and env - go on
        elif w[:1] in ("-+" if shell else "-") and len(w) > 1:
            for m in range(1, len(w)):
                ch = w[m]
                if ch not in letters:
                    yield ch, None, k
                    continue
                glued = kind in ("env", "su") or kind == "fish" and ch in "cC"   # fish -oc x: -o takes x (r9)
                val = w[m + 1:] if glued else ""
                if not val and k < hi and not (kind == "sh" and words[k].startswith("-")):
                    val, k = words[k], k + 1
                yield ch, val, k
                if glued:
                    break
        elif stop_at_word:
            yield "", None, k - 1
            return
        else:
            yield "", w, k


def _shell_read(words: list[str], at: int, hi: int, shell: str = "") -> "tuple[str, int, bool, str]":
    """(code, end, sure, alt) for the shell at words[at]: each option once (bash -euo pipefail -c, -oc pipefail CODE,
    +O, -c - CODE, -c -- CODE); a c in an option word marks code, the first word after the options is the code.
    fish: -c and -C take their code as a value and run each of them. sure is False where code can run and is not
    found: bash -c at the end, fish -c --, an option letter this reader does not know (ksh -T 0 takes a value), a
    word with $ as an option or as the code (r10). alt: the code of the reading before r9, a candidate of its own."""
    kind = "fish" if shell == "fish" else "sh"
    has_c, parts, sure, k, glued = False, [], True, at + 1, False
    for name, val, k in _options(words, at + 1, hi, kind):
        if name in ("--command", "--init-command") or kind == "fish" and name in ("c", "C"):
            parts.append(val or "")
            sure = sure and val not in (None, "", "--", "-") and val[:1] != "$"
            glued = glued or bool(val) and words[k - 1][:1] == "-" and words[k - 1] != val     # fish -co/dev/null
        elif len(name) == 1 and name not in _OPT_FLAGS[kind] + _OPT_VALUE[kind][0] + "-" or \
                name == "" and not has_c and words[k][:1] == "$":
            return "", k, False, ""          # the exact read ends: fail closed
        has_c = has_c or name == "c" and kind == "sh"
        if name in ("", "--", "-"):
            break
    if parts:                                # the reading before r10 took the next word for a glued code
        return "\n".join(parts), k, sure, words[k] if glued and k < hi else ""
    code, end, sure = (words[k], k + 1, words[k][:1] != "$") if has_c and k < hi else ("", k, not has_c)
    j, alt = at + 1, False                   # the reading before r9 (-o alone takes a value) counts too: the
    while j < hi and words[j][:1] in "-+" and len(words[j]) > 1:     # stricter of both (bash -lc -okdir ssh h)
        alt = alt or words[j][1] != "-" and "c" in words[j]
        j += 2 if words[j] in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file") else 1
    return code, end, sure, words[j] if alt and j < hi and words[j] != code else ""


def _run_codes(words: list[str], lo: int = 0, hi: "int | None" = None) -> "list[tuple[int, str | None]]":
    """(index, code) for each code that the decoded words[lo:hi] run: the code of a shell (also after xargs, busybox
    or sudo), of env -S in any spelling (-iS, -P path -S, --split-string=), of su and runuser (-c after the user,
    su -s /bin/sh root -c) and of eval. code None: a program that runs code here and whose code this reader cannot
    find, from index on. Each word is read once: a program's reader takes its options, their values and its code,
    and the walk goes on after them, so a word inside an option value is never read as a program (codex r9). su
    reads its options also after a word that follows the user (su root foo -c CODE: GNU getopt) up to the next
    program; no reader copies the words after it, so a line of su words reads in linear time (r10)."""
    hi = len(words) if hi is None else hi
    out, i = [], lo
    while i < hi:
        name = _base(words[i].lower())
        if words[i][:1] == "$" and (i == lo or _base(words[i - 1].lower()) in _LAUNCHERS):
            out.append((i + 1, None))        # $SH -c CODE: a program this reader cannot name (r10)
        if name in _SHELLS:
            code, end, sure, alt = _shell_read(words, i, hi, name)
            out += [(i, c) for c in (code, alt) if c] + ([] if sure else [(i + 1, None)])
            i = max(end, i + 1)
            continue
        if name in ("env", "su", "runuser"):
            kind, code, user, end = "env" if name == "env" else "su", "", False, i + 1
            for opt, val, end in _options(words, i + 1, hi, kind, kind == "env"):
                if opt in (("S", "--split-string") if kind == "env" else ("c", "C", "--command", "--session-command")):
                    if not val or kind == "su" and val[:1] in "-+":
                        out.append((end, None))      # su -c -- CODE: the shell reads -- as an option (r10)
                    code = val or code
                    if kind == "env":
                        break
                elif kind == "su" and opt == "--":       # su root -- -c CODE: the shell gets the words after the
                    sub, _, sure, alt = _shell_read(words, end - user, hi, "sh")     # user; runuser -u x -- sh -c:
                    out += [(i, c) for c in (sub, alt) if c] + ([] if sure else [(end, None)])   # the walk goes on
                    break
                elif kind == "su" and opt == "" and user and _base(val.lower()) in _SHELLS | {"env", "su", "eval",
                                                                                              "runuser"}:
                    end -= 1                 # runuser -u x sh -c CODE: the walk goes on at sh
                    break
                elif opt == "" or opt == "u" and kind == "su":
                    user = True              # env: the first word that is no option (env A=1 sh -c: walk on)
                    if kind == "env":
                        break
            if code and kind == "env" and end < hi:      # env -S 'sh -c' CODE: the split words, then the rest
                code += "".join(" " + shlex.quote(w) for w in words[end:hi])
                end = hi
            if code:
                out.append((i, code))
            i = max(end, i + 1)
            continue
        if name == "eval" and i + 1 < hi:
            out.append((i, " ".join(words[i + 1:hi])))
            break                            # the code holds every later word: an eval after it is read there
        i += 1
    return out


def _unquote(word: str) -> str:
    """A shell word as the shell passes it on: '…' literal, "…" with its four escapes, $'…' with its escapes
    (\\x73, \\163, \\u0073), a backslash outside quotes. One walk (r9: the code that a clause runs, exactly)."""
    out, i, n = [], 0, len(word)
    while i < n:
        c = word[i]
        if c == "\\":
            out.append(word[i + 1:i + 2] if word[i + 1:i + 2] != "\n" else "")
            i += 2
        elif c == "'" or c == "$" and word[i + 1:i + 2] == "'":
            ansi, i = c == "$", i + (2 if c == "$" else 1)
            j = i
            while j < n and word[j] != "'":
                j += 2 if ansi and word[j] == "\\" else 1
            part = word[i:min(j, n)]
            if ansi:
                try:
                    part = part.encode("latin-1", "backslashreplace").decode("unicode_escape")
                except (UnicodeDecodeError, ValueError):
                    pass
            out.append(part)
            i = j + 1
        elif c == '"' or c == "$" and word[i + 1:i + 2] == '"':
            i += 2 if c == "$" else 1
            while i < n and word[i] != '"':
                if word[i] == "\\" and word[i + 1:i + 2] in ('"', "\\", "$", "`", "\n"):
                    out.append(word[i + 1] if word[i + 1] != "\n" else "")
                    i += 2
                else:
                    out.append(word[i])
                    i += 1
            i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _decode(word: str) -> str:
    """A shell word without its quotes, its backslashes and the $ of $'…' and $"…"; the case stays (Gate B r8)."""
    return _dequote(re.sub(r"\$(?=['\"])", "", word))


def _find_clause_code(command: str, sg: dict, ctxs: list[str], parse: Parser, deny_only: bool = False) -> \
        "Verdict | None":
    """The strictest verdict of the code that a find clause runs, where it is not none: sh -c 'true; s''sh h',
    env -S 'A=1 s''sh h', su - root -c '…', bash -c 'find . -exec s''sh h \\;'. The code is read as a command, at
    the next depth, not by its first word (r8); a deny in it stays a deny, and the search goes on after an unknown
    for a deny (r9). A program that runs code that _run_codes cannot find asks when a later word of its clause names
    the ssh family (fail closed, r9). deny_only: the line asks already, only a deny counts, so only a code that shows
    a deny pattern is read (r10). Once per part, view and depth; its text counts against the nested budget of the
    line (codex r10)."""
    key = ("clause-code", command, sg["start"], sg["end"], _VIEW[0], _sh_view(), _DEPTH[0], id(_root(parse)),
           deny_only)
    if key not in _NESTED:
        _NESTED[key] = _clause_code(command, sg, ctxs, parse, deny_only)
    return _NESTED[key]


def _clause_code(command: str, sg: dict, ctxs: list[str], parse: Parser, deny_only: bool) -> "Verdict | None":
    a, b = sg["start"], sg["end"]
    text = command[a:b]
    spans = _top_words(text, ctxs[a:b])
    clauses = _find_clause_list(text, ctxs[a:b]) if spans else None
    if not clauses:
        return None
    _DEPTH[2] += len(text)
    words = [_decode(text[s:e]) for s, e in spans]           # quotes removed, as r8 read them (stricter)
    exact = [_unquote(text[s:e]) for s, e in spans]          # as the shell passes them on
    best, k, seen = None, 0, set()
    for first, p, stop in clauses:
        while k < len(spans) and spans[k][0] < p:
            k += 1                           # one cursor over the words for all clauses
        lo = k
        while k < len(spans) and spans[k][0] < stop:
            k += 1
        hi = k - (k > lo and words[k - 1] in (";", "+", ""))      # the end word (\; is \ alone in one view)
        if _base(_bare(first)) in _TEXT_SAFE_CMDS:
            continue
        last = None                          # the last family word of the clause, found once (codex r10)
        for at, code in _run_codes(exact, lo, hi) + _run_codes(words, lo, hi):
            if code is None:
                if last is None:
                    last = next((j for j in range(hi - 1, lo - 1, -1) if _TOKEN_RE.search(words[j])), -1)
                v = Verdict("unknown", [], "") if not deny_only and last >= at else None
            elif code in seen or code == command or deny_only and not _deny_text(code, [None]):
                continue
            else:
                seen.add(code)
                v = classify(code, parse)
            if v and v.kind != "none" and (not best or _RANK[v.kind] > _RANK[best.kind]):
                best = v
                if v.kind == "deny":
                    return v
    return None if deny_only or not best else best


def _deny_text(command: str, memo: list) -> bool:
    """A deny pattern shows in the line with its quotes and backslashes removed, or in the line as the shell decodes
    it ($'\\x72m'), once per line (memo): only then can a nested text add a deny after an unknown, so only then is it
    read on (r9, codex r10)."""
    if memo[0] is None:
        memo[0] = bool(_deny_lines(_bare(command)) or "$'" in command and _deny_lines(_bare(_unquote(command))))
    return memo[0]


def _find_codes(command: str, segs: list[dict], ctxs: list[str]) -> list[str]:
    """The code that the line runs and that names find: the text in backticks (echo `find …`) and the code of a shell,
    env -S, su -c or eval (bash -lc "find . -exec s''sh h \\;"). The parser cuts $(…) into parts, not backticks or
    such code (r7, r8). Where a program runs code that the reader cannot find, each later word that names find is
    read as code (fail closed, r10). The text of each part counts against the nested budget (codex r10)."""
    from .ssh_consent import _FIND_WORD
    codes, i, n = [], 0, len(ctxs)
    while i < n:
        if ctxs[i] != "backtick":
            i += 1
            continue
        j = i
        while j < n and ctxs[j] == "backtick":
            j += 1
        inner = command[i:j].strip("`")
        if _FIND_WORD.search(inner):
            codes.append(inner)
        i = j
    for sg in segs:                          # bash -lc, xargs sh -c, busybox sh -c, env -S, su -c, eval (r8)
        a, b = sg["start"], sg["end"]
        key = ("find-codes", command, a, b, _VIEW[0], _sh_view())
        if key in _NESTED:                   # once per part and view (codex r10)
            codes += _NESTED[key]
            continue
        spans = _top_words(command[a:b], ctxs[a:b]) or []   # the words as written: the parser drops env -iS, sudo
        _DEPTH[2] += b - a
        _NESTED[key] = []
        for words in (sg.get("words") or [], [_unquote(command[a + s:a + e]) for s, e in spans],
                      [_decode(command[a + s:a + e]) for s, e in spans]):
            found = _run_codes(words)
            at = min((j for j, c in found if c is None), default=len(words))
            _NESTED[key] += [c for _, c in found if c and _FIND_WORD.search(c)] + [
                w for w in words[at:] if _FIND_WORD.search(w)]
        codes += _NESTED[key]
    return [c for c in dict.fromkeys(codes) if c != command]


def _bare(word: str) -> str:
    """A word without its quotes, backslashes and the $ of $'…' and $"…" (find . -exec $'ss'h h: Gate B r6)."""
    return _decode(word).lower()


def _find_clause_list(text: str, ctxs: list[str]) -> "list[tuple[str, int, int]] | None":
    """(the first word of a clause as written, its start, the end of the clause) for each clause of a find part, in
    the view that reads now (see _find_clauses); None where the new view cannot be sure of the words."""
    clauses: list[tuple[str, int, int]] = []
    if _VIEW[0] == "legacy":
        ends, k = [e.start() for e in _NEXT_END.finditer(text)], 0
        for m in _NEXT_OPENER.finditer(text):
            p = m.end()
            while k < len(ends) and ends[k] < p:     # a cursor over the sorted ends: the openers come in order
                k += 1
            clauses.append((_FIRST_WORD.match(text, p).group(0), p, ends[k] if k < len(ends) else len(text)))
    else:
        words = _top_words(text, ctxs)
        if words is None:
            return None
        vals = [_decode(text[a:b]) for a, b in words]      # $'-exec', $';' (codex r8)
        n = semi = any_end = len(words)
        to_semi, to_any = [n] * n, [n] * n       # the next end after each word, one walk from the back
        for i in range(n - 1, -1, -1):
            to_semi[i], to_any[i] = semi, any_end
            if vals[i] == ";":
                semi = any_end = i
            elif vals[i] == "+" and i and vals[i - 1] == "{}":
                any_end = i
        for i in range(n - 1):
            if vals[i] in _FIND_EXEC:
                e = to_semi[i] if vals[i] in ("-ok", "-okdir") else to_any[i]
                if i + 1 < e:
                    clauses.append((text[words[i + 1][0]:words[i + 1][1]], words[i + 1][0],
                                    words[e][0] if e < n else len(text)))
    return clauses


_NEXT_OPENER = re.compile(r"(?:^|\s)-(?:exec|execdir|ok|okdir)\s+")
_NEXT_END = re.compile(r"\s(?:\\;|';'|\";\"|;|\+)(?=\s|$)")
_FIRST_WORD = re.compile(r"\S*")


def _last_words(command: str, start: int, pos: int) -> int:
    """Where the option and the value before pos start (path, quote, = or blanks, the option word): _PROGRAM_OPTION
    can match there only, so it reads those words and not the whole part again for each ssh word (#299)."""
    i = pos
    while i > start and (command[i - 1].isalnum() or command[i - 1] in "_.~/-"):
        i -= 1
    i -= i > start and command[i - 1] in "'\""
    if i > start and command[i - 1] == "=":
        i -= 1
    while i > start and command[i - 1].isspace():
        i -= 1
    while i > start and not command[i - 1].isspace():
        i -= 1
    return max(start, i - 1)


def _per_line(segs: list[dict], name: str, compute: Callable[[], object]):
    """A fact of the whole line, worked out once per classify() call, not once per ssh word (#299: a word in each of
    400 parts read all 400 parts)."""
    hit = _NESTED.get((name, id(segs)))
    if hit is None or hit[0] is not segs:
        hit = _NESTED[(name, id(segs))] = (segs, compute())
    return hit[1]


def _off_list(command: str, segs: list[dict], ctxs: list[str]) -> list[tuple[int, bool]]:
    """The parts that are not on the list of `_line_part_ok` for any route; True: on it before the route only."""
    return [(j, _line_part_ok(command, segs, ctxs, j, len(command) + 1)) for j, sg in enumerate(segs)
            if not _in_heredoc(command, ctxs, sg) and not _line_part_ok(command, segs, ctxs, j, -1)]


def _with_joined(command: str, parse: Parser, quiet_path: "Callable[[str], bool] | None") -> Verdict:
    """The verdict of the text, and of the text with each backslash-newline removed (_joined) when that one has a
    different kind, or a call with a different tool, host (with user and port) or kind (`ssh web1\\<newline>9`
    connects to web19; Gate A round 11, H1), or holds more ssh-family words (`python3 -c '…"ss\\<newline>h …"'`, code
    no rule reads): then the command asks (codex on b4f373a9, M5; Gate B round 10, R10-1), unless it asks already
    for the same hosts. Both texts pass the length limit."""
    verdict = _classify(command, parse, quiet_path)
    joined = _joined(command)
    if joined == command:
        return verdict
    if len(_TOKEN_RE.findall(joined)) > len(_TOKEN_RE.findall(command)) and _RANK[verdict.kind] < _RANK["unknown"]:
        return Verdict("unknown", [Call("ssh", "", "unknown", _GLUED_WHY)], _GLUED_WHY)   # a word joins into ssh
    other = _classify(joined, parse, quiet_path)
    if other.kind == verdict.kind and [(c.tool, c.host, c.kind) for c in other.calls] == [
            (c.tool, c.host, c.kind) for c in verdict.calls]:
        return verdict                           # the same calls: hosts with user and port, kinds (Gate A round 11, H1)
    if verdict.kind in ("write", "unknown") and verdict.hosts == other.hosts and _RANK[other.kind] <= _RANK[
            verdict.kind]:
        return verdict                           # it asks already, for the same hosts
    kind = "deny" if "deny" in (other.kind, verdict.kind) else "unknown"
    return Verdict(kind, [Call("ssh", "", kind, _GLUED_WHY)] + other.calls, _GLUED_WHY)


_GLUED_WHY = ("with each backslash and line break removed (conservative: the hook joins also where bash does not), "
              "the command starts another ssh call, host or kind")


_CONTINUED = re.compile(r"(?<!\\)((?:\\\\)*)\\\n")


def _joined(command: str) -> str:
    """The text with each backslash-newline removed, in every context (Gate B round 10, R10-1). Bash removes the pair
    outside single quotes and joins the word (`ss\\<newline>h` is ssh); a later shell does it in the text it gets
    (`bash -c '…'`, `eval`, a heredoc into sh, a file it runs). A conservative pass: it also joins in single quotes
    and in comments, where bash does not. An even total number of consecutive backslashes keeps the newline."""
    return _CONTINUED.sub(lambda m: m.group(1), command) if "\\\n" in command else command


def _runs_args(code: str) -> bool:
    """The code of bash -c runs its arguments: "$@", or $1 as a command word (bash -c 'exec "$1"' _ ssh …). The text
    has one blank per run of blanks first: from each line break of a long run the search scanned the rest (#297)."""
    flat = re.sub(r"\s+", lambda m: "\n" if "\n" in m.group() else " ", code)
    return bool(re.search(r"\$\{?[@*]", flat) or _RUNS_ARG.search(flat))


_RUNS_ARG = re.compile(r"(?:^|[;&|(\n]|\b(?:exec|then|do|else|time|nohup|sudo|env|command))\s*\"?\$\{?[0-9]"
                       r"|\b[A-Za-z_]\w*=\"?\$\{?[0-9]")     # cmd=$1; "$cmd" h: a copy of an argument (r9)


def _deny_lines(text: str) -> str | None:
    """_deny_hit for the airbag _deep (#289 round 4): the patterns of _DENY_NEEDS run on parts of the text that are
    linear in total. On the joined line, a long line of mkfs words and a device after a `;` took 20 ms at 8 KB: each
    word scanned the rest of its command. The dd pattern itself still scans its line from each dd word (#292)."""
    from .ssh_consent import _DENY, _DENY_NEEDS
    for name, rx in _DENY:
        need = _DENY_NEEDS.get(name)
        if need is None and rx.search(text) or need and any(map(rx.search, _deny_parts(text, need))):
            return name
    return None


def _deny_parts(text: str, need: str):
    """The texts where a pattern of _DENY_NEEDS can match. Its match has no ; | & and a line break only after its
    command word: so each line up to its last `need` (7 characters more keep the look-ahead of dd), and the last
    word of a line with the next line. Each word then finds its device or stops at the end of its line."""
    keep = len(need) + 7
    for part in re.split(r"[;|&]", text) if need in text else ():
        lines = part.split("\n")
        for i, line in enumerate(lines):
            if (cut := line.rfind(need)) >= 0:
                yield line[:cut + keep]
            if i + 1 < len(lines) and (cut := lines[i + 1].rfind(need)) >= 0:
                word = _LAST_WORD.search(line)
                yield line[word.start() if word else 0:] + "\n" + lines[i + 1][:cut + keep]


_LAST_WORD = re.compile(r"[\s(`=][^\s(`=]*$")


# #286: a program word the parser does not show as its command word: "$C" beside a quoted "$(…)" (the parser keeps
# its masked words when the real words do not split, so the word reads "QQQ), and the program of xargs, parallel,
# find -exec and of a launcher there (env, sudo, timeout …). Each part is read once; every ssh word of a line asks
# again about every part, so the answers stay per part (Gate A and B round 2: a rescan per word was cubic).
# A launcher: its options with a value, its words before the program
_WRAP = {"env": ({"-u", "--unset", "-C", "--chdir", "-S", "--split-string", "-P"}, 0),
         "genv": ({"-u", "--unset", "-C", "--chdir", "-S", "--split-string", "-P"}, 0),
         "sudo": ({"-u", "-g", "-h", "-p", "-C", "-U", "-T", "-r", "-t", "-D", "--user", "--group", "--host"}, 0),
         "doas": ({"-u", "-C"}, 0), "timeout": ({"-s", "--signal", "-k", "--kill-after"}, 1),
         "gtimeout": ({"-s", "--signal", "-k", "--kill-after"}, 1), "nice": ({"-n", "--adjustment"}, 0),
         "ionice": ({"-c", "-n", "-p", "--class", "--classdata"}, 0), "stdbuf": ({"-i", "-o", "-e"}, 0),
         "exec": ({"-a"}, 0), "time": ({"-f", "-o", "--format", "--output"}, 0), "caffeinate": ({"-t", "-w"}, 0),
         "command": (set(), 0), "builtin": (set(), 0), "nohup": (set(), 0), "chronic": (set(), 0),
         "setsid": (set(), 0), "chrt": (set(), 1), "taskset": (set(), 1), "flock": ({"-w", "-E", "--timeout"}, 1),
         "watch": ({"-n", "--interval", "-d"}, 0), "unbuffer": (set(), 0)}
_XARGS_VALUED = {"-I", "-n", "-L", "-P", "-d", "-E", "-s", "-a", "-j", "-S", "-R", "--delimiter", "--max-args",
                 "--max-lines", "--max-procs", "--arg-file", "--eof", "--max-chars", "--process-slot-var", "--jobs",
                 "--sshlogin", "--joblog", "--results", "--colsep", "--timeout", "--delay", "--tagstring", "--halt",
                 "--env", "--workdir", "--wd", "--basefile", "--bf", "--return", "--transferfile", "--tf",
                 "--sshloginfile", "--slf", "--memfree", "--load", "--nice", "--retries", "-N"}
_FIND_RUNS = {"-exec", "-execdir", "-ok", "-okdir"}
_BODY = ("hd", "hdq", "hdx")            # the parser's contexts of a heredoc body
_PART_SEEN: dict = {}                   # id of a part: (part, ctxs, command, [spans, hidden program or None])


def _part_info(command: str, sg: dict, ctxs: list[str]) -> list:
    got = _PART_SEEN.get(id(sg))
    if got and got[0] is sg and got[1] is ctxs and got[2] is command:
        return got[3]
    info = [_word_spans(command, sg, ctxs), None]
    if len(_PART_SEEN) > 128:
        _PART_SEEN.clear()
    _PART_SEEN[id(sg)] = (sg, ctxs, command, info)
    return info


def _word_spans(command: str, sg: dict, ctxs: list[str]) -> "list[tuple[int, int] | None]":
    """Where each of the parser's words of the part stands in the text: the masked tokens when the parser kept them
    (split also at a quoted newline, as the masked text keeps it), else the tokens whose quotes removed give the
    word; None for each word when neither fits (a joined line: the joined pass reads it, _with_joined)."""
    words = sg.get("words") or []
    a, b = sg["start"], sg["end"]
    for nl in (True, False):
        toks, start = [], None
        for i in range(a, b):
            ch = command[i]
            if ch.isspace() and (ctxs[i] == "" or nl and ch == "\n"):
                if start is not None:
                    toks.append((start, i))
                    start = None
            elif start is None:
                start = i
        if start is not None:
            toks.append((start, b))
        off = len(toks) - len(words)
        if off < 0:
            continue
        toks = toks[off:]
        if nl and all("".join(c if ctxs[j] == "" else "Q" for j, c in enumerate(command[s:e], s)) == w
                      for (s, e), w in zip(toks, words)):
            return toks
        if not nl and all(_dequote(command[s:e]) == _dequote(w) for (s, e), w in zip(toks, words)):
            return toks
    return [None] * len(words)


def _expands_at(command: str, ctxs: list[str], s: int) -> bool:
    """The word at s, read on past a $(…) whose parenthesis ended the part (at most 512 characters): its program name,
    after the last / outside $(…), double quotes skipped, starts with $ or a backtick. So "$C" and "$(which x)" do;
    "$(pwd)/x.sh", "$HOME/bin/tool" and '$tool' do not."""
    depth, ticks, last, i, end = 0, False, s - 1, s, min(len(command), s + 512)
    while i < end:
        ch, cx = command[i], ctxs[i]
        if cx == "" and not ticks and not depth and (ch.isspace() or ch in ";&|<>)"):
            break
        if cx in ("", "dq"):
            if ch == "`" and command[i - 1:i] != "\\":
                ticks = not ticks
            elif ch == "(" and (depth or command[i - 1:i] == "$"):
                depth += 1
            elif ch == ")" and depth:
                depth -= 1
        if ch == "/" and not depth and not ticks:
            last = i
        i += 1
    k = last + 1
    while k < i and command[k] == '"':
        k += 1
    return k < i and command[k] in "$`"


def _cluster(w: str, valued: set) -> "tuple[str, bool]":
    """An option word as getopt reads it: the option that takes a value (or the word), and whether the value is glued
    on. -iu takes the next word for -u; -uroot holds it (#288)."""
    if w.startswith("--"):
        return w.split("=", 1)[0], "=" in w
    at = next((i for i in range(1, len(w)) if "-" + w[i] in valued), 0)
    return ("-" + w[at], at + 1 < len(w)) if at else (w, False)


def _launched_at(words: list[str], k: int, plain: Callable, memo: dict, getopt: bool = False,
                 splits: "set | None" = None) -> int:
    """The program after the launchers that start at k: env -u X sudo -u u timeout 5 "$C" gives the index of "$C".
    memo keeps the answer per launcher of the part: walks from each -exec overlap (env -u takes the next -exec as its
    value), and each launcher is walked once (Codex, final gate B1: quadratic). getopt (#288): an option cluster takes a
    value as getopt reads it (sudo -iu root), and env -S gives the word that holds its command line."""
    path = []
    while True:                                # each launcher moves k on by one word at least
        if k in memo or not 0 <= k < len(words) or _base(plain(k)) not in _WRAP:
            end = memo.get(k, k)
            for p in path:
                memo[p] = end
            return end
        path.append(k)
        name = _base(plain(k))
        valued, before = _WRAP[name]
        k += 1
        while k < len(words):
            w = plain(k)
            if w == "--":
                k += 1
                break
            if w.startswith("-") and len(w) > 1 and getopt:
                opt, glued = _cluster(w, valued)
                if name in ("env", "genv") and opt in ("-S", "--split-string"):
                    k += 0 if glued else 1
                    if splits is not None:
                        splits.add(k)         # the word that holds the command line of env -S
                    break
                k += 2 if opt in valued and not glued else 1
            elif w.startswith("-") and len(w) > 1:
                k += 2 if w in valued else 1
            elif name in ("env", "genv", "sudo", "doas") and re.match(r"[A-Za-z_]\w*=", w):
                k += 1
            else:
                break
        k += before


def _hidden_program(command: str, sg: dict, ctxs: list[str]) -> bool:
    """The part starts a program built at run time that its parser command word does not show (#286)."""
    info = _part_info(command, sg, ctxs)
    if info[1] is not None:
        return info[1]
    words, spans = sg.get("words") or [], info[0]
    if spans and spans[0] and ctxs[spans[0][0]] in _BODY:
        info[1] = False                       # heredoc text: the rules of heredocs read it
        return False
    # #288: the words before the parser's command word (wrappers it stripped, all of an env -S part), as written
    pre = _plain_tokens(command, ctxs, sg["start"], spans[0][0] if spans and spans[0] else sg["end"]) \
        if not words or spans[0] else []
    spans = pre + spans
    words = [_dequote(command[a:b]) for a, b in pre] + words

    def plain(j: int) -> str:                 # a masked word as written, its quotes removed
        return _dequote(command[spans[j][0]:spans[j][1]]) if "Q" in words[j] and spans[j] else words[j]

    n = len(pre)
    starts = [n] if len(words) > n else []
    name = _base(plain(n)) if len(words) > n else ""
    if name in ("xargs", "parallel"):
        k = n + 1
        while k < len(words) and (plain(k).startswith("-") or plain(k).isdigit() or plain(k) in ("{}", ":::")):
            k += 2 if plain(k) in _XARGS_VALUED else 1
        starts.append(k)
    if len(words) > n and (name == "find" or plain(n).startswith("-")):      # the parser starts a new part after \;
        starts += [j + 1 for j in range(n, len(words) - 1) if plain(j) in _FIND_RUNS]
    memo: dict = {}
    at = [_launched_at(words, k, plain, memo) for k in starts]
    first = next((j for j in range(n) if _base(words[j]) in _WRAP), -1)
    walks: dict = {}                          # #288: each launcher read with option clusters and env -S
    splits: set = set()
    more = [_launched_at(words, k, plain, walks, True, splits) for k in starts + [first] if k >= 0]

    def expands(j: int, glue: bool) -> bool:
        if not spans[j]:
            return words[j].lstrip('"').startswith(("$", "`"))
        return _expands_at(command, ctxs, spans[j][0] + (_split_glue(command, spans[j]) if glue else 0))

    info[1] = any(expands(j, False) for j in at if 0 <= j < len(words)) or any(
        expands(j, j in splits) for j in more if 0 <= j < len(words))
    return info[1]


_GLUED_SPLIT = re.compile(r"""["']?(?:-[A-Za-z]*S|--split-string=)""")


def _split_glue(command: str, span: "tuple[int, int]") -> int:
    """Where the command line of env -S"$C x" starts in its word (0 for any other word)."""
    m = _GLUED_SPLIT.match(command, span[0], span[1])
    return m.end() - span[0] if m and m.end() < span[1] else 0


def _plain_tokens(command: str, ctxs: list[str], a: int, b: int) -> "list[tuple[int, int]]":
    """The words of command[a:b], cut at whitespace outside quotes."""
    out, start = [], None
    for i in range(a, b):
        if command[i].isspace() and ctxs[i] == "":
            if start is not None:
                out.append((start, i))
            start = None
        elif start is None:
            start = i
    return out + [(start, b)] if start is not None else out


def _written_word(command: str, sg: dict, ctxs: list[str], k: int) -> str:
    """The parser's word k of the part as written, its quotes removed: \\ssh and "ssh" read ssh."""
    span = _part_info(command, sg, ctxs)[0][k]
    return _dequote(command[span[0]:span[1]]) if span else (sg.get("words") or [""])[k]


_RUNS_TEXT_LAST: dict = {}       # "last": (segs, ctxs, command, answer)


def _runs_text_parts(command: str, segs: list[dict], ctxs: list[str]) -> "tuple[bool, ...]":
    """For each part: its command word is built at run time (_dynamic_word with ctxs), or it is eval or fc."""
    last = _RUNS_TEXT_LAST.get("last")
    if last and last[0] is segs and last[1] is ctxs and last[2] is command:
        return last[3]
    out = tuple(_dynamic_word(command, sg, ctxs) or _base(sg.get("cmd", "")) in {"eval", "fc"} for sg in segs)
    _RUNS_TEXT_LAST["last"] = (segs, ctxs, command, out)
    return out


# #287: zsh defines a function or an alias through these tables: functions[ls]='…', functions+=( ls '…' ),
# ${functions[ls]::=…}, functions[${a[1]}]=…, read in the plain text (a quoted name is text); and a table name as an
# argument of a builtin that sets names (typeset -g "functions[ls]=…", set -A functions …, read -A functions)
_TABLES = r"(?:dis_)?(?:functions|aliases|galiases|saliases)"
_ZSH_TABLE = re.compile(r"(?:^|[\s;&|(){}])" + _TABLES + r"(?:\[(?:[^\[\]\n]|\[[^\[\]\n]*\])*\])?(?:\+|::?)?=")
_TABLE_WORD = re.compile(_TABLES + r"(?:\[.*\])?(?:\+?=.*)?", re.S)
_ZSH_LAST: dict = {}             # "last": (ctxs, command, answer)


def _zsh_table(command: str, ctxs: list[str], segs: list[dict]) -> bool:
    last = _ZSH_LAST.get("last")
    if last and last[0] is ctxs and last[1] is command:
        return last[2]
    hit = False
    if re.search(_TABLES, command):
        hit = bool(_ZSH_TABLE.search(command) and _ZSH_TABLE.search(
            "".join(ch if cx == "" else " " for ch, cx in zip(command, ctxs)))) or any(
            _base(sg.get("cmd", "")) in _SETS_NAMES | {"set"} and any(
                _TABLE_WORD.fullmatch(_written_word(command, sg, ctxs, k))
                for k in range(1, len(sg.get("words") or []))) for sg in segs)
    _ZSH_LAST["last"] = (ctxs, command, hit)
    return hit


_PLAIN_WORD = re.compile(r"[A-Za-z0-9._-]{1,32}")


def _why_not_read(remote: str, parse: Parser, tty: bool = False, local_dollar: bool = False,
                  root: bool = False, depth: int = 0) -> str:
    """The first reason _read_only gives no: for the person who approves, so the question names what to look at. The
    same checks in the same order; a command word that is no plain name is not shown."""
    if _AWK_WORD in remote:
        return f"the word {_AWK_WORD} (the hook's own stand-in for awk print)"
    if "\r" in remote:
        return "a carriage return (a CRLF line end; the remote shell keeps it in the word)"
    if _LINE_JOINED.search(remote):
        return "a backslash at the end of a line (the remote shell joins the two lines into one command)"
    substituted, why = _substituted(remote, parse, tty, local_dollar, root, depth)
    if substituted is None:
        return why
    remote = _awk_fields(_HARMLESS_REDIRECT.sub("", substituted), parse, local_dollar)
    segs, ctxs = _quoted_newlines_kept(parse, calls_only=False)(remote)
    unquoted = _marks(remote, segs, ctxs)
    if "$" in unquoted or "`" in remote or _bare_dollar(remote, ctxs):
        return "it uses $ or a backtick (a variable, or a command inside it)"
    if "<<" in unquoted:
        return "a heredoc or here-string (<<) in the remote command"
    marks = [c for c in "><()&[]{}~" if c in unquoted]
    if marks:
        return f"{' '.join(marks)} outside quotes (a redirect, a subshell, a pattern or a home path)"
    remote = _globs_marked(remote, unquoted)
    texts = [_part_text(remote, sg, ctxs) for sg in segs]
    if None in texts:
        return "a comment that does not follow a blank or holds a mark (csh and bash may read it in different ways)"
    try:
        words_of = [shlex.split(t or "") for t in texts]
    except ValueError:
        return "its quotes cannot be read"
    if not any(words_of):
        return "it has no command the hook can read"
    for sg, text, words, cwd in zip(segs, texts, words_of, _cd_dirs(remote, segs, words_of)):
        if not words:
            continue
        if not _subst_placed(words):
            return ("it uses $ or a backtick outside the arguments of echo (the output of a substitution would be a "
                    "command, a path or an option)")
        if any(_has_glob(w) for w in words) and (root or words[0] in ("sudo", "su", "doas")
                                                 or not all(_glob_ok(w) for w in words if _has_glob(w))):
            return ("* or ? outside quotes as root, or in another form than *.log, *.gz, *.log.gz at the end of a "
                    "literal absolute path or STEM* below /var/log, or where it can reach a sensitive name")
        code = None if root else _su_code(words, tty)
        if code is not None and "\\" in (text or ""):
            return "a backslash in the call of su -c"
        if code is None and any("\n" in w for w in words):
            return "a newline inside a quoted word (a csh or tcsh login shell runs the next line as a command)"
        if code is not None:
            if not _read_only(code, parse, False, local_dollar, root=True):
                return "in the code of su -c: " + _why_not_read(code, parse, False, local_dollar, root=True)
            continue
        plain_sudo = words[:1] == ["sudo"] and words[1:2] != ["-n"]
        if plain_sudo and tty and _words_read(words, bool(sg.get("piped"))):
            # only when the terminal is the one reason: a write or a sensitive path names its own (Gate B)
            return "sudo over ssh -t or -tt (with a terminal it can wait for a password until the call times out)"
        cmd = words[2] if words[:2] == ["sudo", "-n"] and len(words) > 2 else \
            words[1] if plain_sudo and len(words) > 1 else (words[0] if words else "")
        name = "awk" if cmd == _AWK_WORD else cmd if _PLAIN_WORD.fullmatch(cmd) else "a command"
        if cmd == "sudo" or cmd.startswith("-"):
            return "sudo with an option other than -n, or sudo twice"
        if _words_read(words, bool(sg.get("piped")), root=root, tty=tty, cwd=cwd):
            continue                         # #231: also a program with only its version option, off _READ_WORDS
        if not words or cmd not in _READ_WORDS:
            return name
        sensitive = next((w for w in words[1:] if w.startswith("/") and _SENSITIVE.search(w)), None)
        if cmd in ("awk", "gawk", "mawk", "sqlite3") and sensitive:
            return f"{name} of a sensitive path ({sensitive})"         # #231: the path, not the program, asks
        return _MODE_WHY.get("awk" if cmd in ("gawk", "mawk") else cmd, f"{name} with this option or path")
    return "the read list does not cover it"


# #141: the reason of a new read form that is not a read, named by its cause
_MODE_WHY = {"date": "date with an option or operand outside the display forms (one can set the clock or read a file)",
             "sleep": f"sleep longer than {_SLEEP_MAX} s or not one number",
             "true": "true with an operand or an option", "which": "which with an option, a path or no name",
             "command": "command without -v NAME (it runs the program)",
             "test": "test with more than one file test, or a path that is not literal or is sensitive",
             "dmesg": "dmesg with an operand, or an option that clears, sets the console, follows or reads a file, or "
                      "-H without -P",
             "printf": "printf with an option or a conversion other than %s (a number is evaluated, -v sets a name)",
             ":": ": with an operand (the shell expands it)",
             "set": "set with another option or an operand (fish lists or erases variables with it)",
             "[": "[ with more than one file test, a path that is not literal or is sensitive, or ] not last",
             "last": "last with -f, another option, or an operand that is no name",
             # #231
             "awk": "awk with an option other than -F, or a program that reads another file or the environment, "
                    "runs a command, or holds |, >>, or > in a statement with print or printf or next to a regex",
             "sqlite3": "sqlite3 with an option other than -readonly, without a read-only open or one SQL text, or "
                        "with a statement other than SELECT, a comment, or a function or table outside the plain "
                        "scalar and aggregate functions"}


_OPEN_QUOTE = {q: re.compile(q + r"((?:[^" + q + r"\\]|\\.)*)") for q in "\"'"}


def _quoted_strings(text: str) -> "list[tuple[str, str]]":
    """re.findall(r'"((?:[^"\\]|\\.)*)"|\'((?:[^\'\\]|\\.)*)\'', text) in linear time (#292: the search scanned the
    rest again from each quote that has no end, 0.6 s at 8 KB). Each later quote of its kind before the point where
    that scan stopped is escaped in it, so it fails the same way, and the search skips it."""
    out, k, ends = [], 0, {'"': 0, "'": 0}
    while k < len(text):
        q = text[k]
        if q in ends and k >= ends[q]:
            m = _OPEN_QUOTE[q].match(text, k)
            if text[m.end():m.end() + 1] == q:
                out.append((m.group(1), "") if q == '"' else ("", m.group(1)))
                k = m.end() + 1
                continue
            ends[q] = m.end()
        k += 1
    return out


from .ssh_consent import (  # noqa: E402
    _ALIAS_RE, _COPY_ARG, _COPY_PORT, _COPY_RETARGET, _DAEMON_RE, _HOST_RE, _SPEC_RE, _SSHFS_PROGRAM, _URI_RE, _USER_RE,
    _o_option, _one, _DEPTH, _root)


def _part_at(segs: list[dict], pos: int) -> "tuple[int, dict | None]":
    """(index, part) of the part that holds pos, (-1, None) for none: a binary search over the starts of the parts,
    indexed once per list of parts, not a walk of every part per word (Gate B r6)."""
    key = ("parts", id(segs))
    hit = _NESTED.get(key)
    if not hit or hit[0] is not segs or len(hit[1]) != len(segs):
        starts = [sg["start"] for sg in segs]
        ordered = all(segs[k]["end"] <= segs[k + 1]["start"] for k in range(len(segs) - 1))
        hit = _NESTED[key] = (segs, starts, {id(sg): k for k, sg in enumerate(segs)}, ordered)
    if not hit[3]:                           # parts that overlap: the first that holds pos, as before
        return next(((k, sg) for k, sg in enumerate(segs) if sg["start"] <= pos < sg["end"]), (-1, None))
    k = bisect.bisect_right(hit[1], pos) - 1
    return (k, segs[k]) if k >= 0 and pos < segs[k]["end"] else (-1, None)


def _run_starts(segs: list[dict]) -> dict:
    """{base name: the largest start of a part that runs a word with it}: its command word, and each word of a shell
    or a text runner (bash run.sh). Built once per list of parts, so that each writer looks up its files (r7)."""
    key = ("run-starts", id(segs))
    hit = _NESTED.get(key)
    if not hit or hit[0] is not segs or hit[1] != len(segs):
        runs: dict = {}
        for sg in segs:
            if sg.get("cmd", "").startswith("QQQ"):
                continue
            words = sg.get("words") or []
            for w in words[:1] + (words[1:] if _base(sg.get("cmd", "")) in _SHELLS | _RUN_TEXT else []):
                runs[_base(w)] = max(runs.get(_base(w), -1), sg["start"])
        hit = _NESTED[key] = (segs, len(segs), runs)
    return hit[2]


def _in_git_message(command: str, start: int, pos: int) -> bool:
    """command[start:pos] ends inside the quoted value of -m or --message: (^|\\s)(-m|--message)[=\\s]*['"][^'"]*$,
    read back from pos to the last quote, not a search of the part for each word (Gate B r6)."""
    q = max(command.rfind("'", start, pos), command.rfind('"', start, pos))
    if q < 0:
        return False
    j = q
    while j > start and (command[j - 1] == "=" or command[j - 1].isspace()):
        j -= 1
    for opt in ("-m", "--message"):
        if command.startswith(opt, j - len(opt)) and j - len(opt) >= start and (
                j - len(opt) == start or command[j - len(opt) - 1].isspace()):
            return True
    return False


def _part_index(segs: list[dict], sg: dict) -> int:
    """segs.index(sg), from the index of _part_at."""
    _part_at(segs, 0)
    k = _NESTED[("parts", id(segs))][2].get(id(sg))
    return k if k is not None else segs.index(sg)


def _alias_at(command: str, pos: int) -> "re.Match | None":
    """The alias NAME=value of the line whose value holds pos; the aliases of a text are found once (Gate B r6)."""
    key = ("alias", command)
    if key not in _NESTED:
        found = tuple(_ALIAS_RE.finditer(command))
        _NESTED[key] = (found, [a.start(2) for a in found])
    found, starts = _NESTED[key]
    i = bisect.bisect_right(starts, pos) - 1
    return found[i] if i >= 0 and pos < found[i].end(2) else None


def _open_substitution_runs(command: str, ctxs: list[str], pos: int, raw: str, parse: Parser) -> bool:
    """raw at pos stands in a $(…) or `…` that is still open at pos and that the parser keeps whole ("$(sh -c 'ssh
    …')"), and the text in it can start a program: the line runs what it prints. The openers, closers and backticks of
    a text are indexed once, so each word costs a binary search, not a scan of the text before it (Gate B r6)."""
    key = ("subst", command)
    if key not in _NESTED:
        openers = []
        for m in re.finditer(r"\$\(|`", command):
            b = m.start()
            while b and command[b - 1] == "\\":
                b -= 1
            if not (m.start() - b) % 2:      # an escaped \$( or \` in double quotes is text (field report, #16)
                openers.append(m.start())
        ticks, n = [0], 0
        for c in command:
            n += c == "`"
            ticks.append(n)
        _NESTED[key] = (openers, [p + (2 if command[p] == "$" else 1) for p in openers],
                        [i for i, c in enumerate(command) if c == ")"], [i for i, c in enumerate(command) if c == "`"],
                        ticks)
    openers, ends, closes, tick_at, ticks = _NESTED[key]
    i = bisect.bisect_right(ends, pos) - 1
    if i < 0:
        return False
    opener = openers[i]
    if command[opener] == "$":
        j = bisect.bisect_left(closes, opener)
        still_open = j == len(closes) or closes[j] >= pos
        close = closes[j] if j < len(closes) else -1          # the first ) after pos: none lies before it
    else:
        still_open = (ticks[pos] - ticks[opener + 1]) % 2 == 0
        j = bisect.bisect_left(tick_at, pos)
        close = tick_at[j] if j < len(tick_at) else -1
    if not still_open or ctxs[opener] == "sq":
        return False
    hit = ("subst-at", command, opener, close, raw, _DEPTH[0], id(_root(parse)), _VIEW[0], _sh_view())   # classify()
    if hit not in _NESTED:                   # once per substitution and word, not once per mention in it
        inner = command[opener + (2 if command[opener] == "$" else 1):close if close > 0 else len(command)]
        inner_head = _HEAD_ASSIGN.match(inner)
        # a data path in a substitution: the line runs what it prints (`TZ=… grep … environ` lb1; Gate B round 11)
        _NESTED[hit] = raw in inner and inner != command and (classify(inner, parse).kind != "none" or bool(
            inner_head) and raw in inner[:inner_head.end()])
    return _NESTED[hit]


def _copy_call(cmd: str, words: list[str]) -> "tuple[list[str], str]":
    """The host keys ([user@]host[:port]) of an scp/sftp/rsync/sshfs/ssh-copy-id call, or a reason it cannot be
    read. A URI host and a colon host are parsed apart, so scp://web1/ and scp://db1/ never share a key."""
    opt: dict = {}
    targets: list[str] = []
    i = 1
    while i < len(words):
        w = words[i]
        if w.startswith("--"):
            if cmd == "rsync" and w.startswith("--port"):
                if w.startswith("--port="):
                    opt.setdefault("ports", []).append(w.split("=", 1)[1])
                elif i + 1 < len(words):
                    opt.setdefault("ports", []).append(words[i + 1])
                    i += 1
            i += 1
            continue
        if w.startswith("-") and w != "-":
            flags = w[1:]
            for k, f in enumerate(flags):
                if f in _COPY_RETARGET.get(cmd, set()):
                    return [], f"the option -{f} sends the connection elsewhere or runs a program"
                if f in _COPY_ARG.get(cmd, set()):
                    val = flags[k + 1:] or (words[i + 1] if i + 1 < len(words) else "")
                    if f == "o":
                        for item in (val.split(",") if cmd == "sshfs" else [val]):
                            if cmd == "sshfs" and _SSHFS_PROGRAM.match(item.strip()):
                                return [], "an sshfs option runs another ssh program"
                            if cmd == "sshfs" and "=" not in item and " " not in item.strip():
                                continue     # an sshfs flag such as reconnect
                            why = _o_option(item, opt)
                            if why:
                                return [], why
                    if f == _COPY_PORT.get(cmd):
                        opt.setdefault("ports", []).append(val)
                    i += 1 if flags[k + 1:] else 2
                    break
            else:
                i += 1
            continue
        targets.append(w)
        i += 1
    if opt.get("fwd"):
        return [], f"the option {opt['fwd']} forwards or sends the environment"
    hosts = []
    for w in targets:
        if "[" in w and "]:" in w:
            return [], "a bracketed (IPv6) host this hook does not read"
        users, ports = list(opt.get("users", [])), list(opt.get("ports", []))
        m = _URI_RE.match(w)
        daemon = bool(m and w.startswith("rsync://")) or (cmd == "rsync" and bool(_DAEMON_RE.match(w)))
        if cmd == "rsync" and not daemon:
            ports = []                       # --port is the daemon's; host:path goes over ssh, port 22 (Gate B)
        if m:
            users.append(m.group(1) or "")
            ports.append(m.group(3) or "")
            host = m.group(2)
        elif cmd in ("sftp", "ssh-copy-id") and w is targets[-1] and not _SPEC_RE.match(w) and "/" not in w:
            u, _, host = w.rpartition("@")
            users.append(u)
        else:
            m = _SPEC_RE.match(w)
            if not m:
                continue                     # a local path
            users.append(m.group(1) or "")
            host = m.group(2)
        (user, two_users), (port, two_ports) = _one(users), _one(ports)
        if two_users or two_ports:
            return [], "two users or two ports for one connection"
        if not _HOST_RE.match(host) or (user and not _USER_RE.match(user)) or (port and not str(port).isdigit()):
            return [], "a host or user built at run time or with odd characters"
        hosts.append(f"{user + '@' if user else ''}{host}{':' + port if port else ''}")
    return hosts, ""
