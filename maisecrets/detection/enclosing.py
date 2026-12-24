"""A token inside a longer credential (#262): `password=abc.<token>.xyz`, `https://user:<token>!x@host`. The token rule
runs before the password and URL rules and takes the inner span first; the wider credential hit then overlapped it and
was dropped, so the rest of the password stayed in the clear. Each public entry point (core.scan, core.findings,
Detector.findings_with, leaves.findings_by_leaf) adds, as its last step, each part of the wider hit that no finding
covers: the text around a token is scanned once more, late rules included, with the token replaced by a neutral string
of the same length, and a hit of a credential rule there that holds the token and more is the wider hit. No finding
changes its span, rule or type. findings_with hides the parts from the name service as it hides the key parts."""
from __future__ import annotations

import bisect
import contextvars
import functools
import heapq
import re
import time

from . import late_rules as _late

_W = 200   # the characters read on each side of a token; a line start or end within _W more is taken in
# a shape rule that reads a value from the structure of a credential (a URL's user part, a connection string, a curl
# option); label and keyword rules read it after its label. Only these widen a token: no shape a neutral copy makes
CREDENTIAL_SHAPES = frozenset({"url-password-signs", "url-password-no-user", "ds-basic-auth", "curl-auth-user",
                               "curl-auth-header", "go-mysql-dsn-password", "odbc-braced-password",
                               "oracle-jdbc-thin-password", "nuget-config-password"})
# a word of a password, key, token or Authorization label, a curl user option, or a URL user part: a window without one
# holds no credential around its tokens, and is not scanned again (a URL path, the end of a sentence)
_HINT = re.compile(r"(?i)pass|pwd|\bpw|secret|token|auth|bearer|basic|cred|key|login|kennwort|contrase|senha|parol"
                   r"|\bpin\b|sig|session|cookie|dsn|-u\b|--user|://[^\s/?#@]*@")
_GUARD = contextvars.ContextVar("maisecrets_enclosing", default=False)   # a scan of the step: no step of its own


def _credential(kind: str) -> bool:
    from .registry import form_of
    return form_of(kind) != "shape" or kind in CREDENTIAL_SHAPES


def _candidate(m, text: str) -> bool:
    """A token hit that may lie inside a longer value: a shape rule's SECRET hit that is not alone on its line."""
    from .registry import form_of
    if m.type != "SECRET" or m.end <= m.start or form_of(m.kind) != "shape" or m.kind in CREDENTIAL_SHAPES:
        return False
    return not ((m.start == 0 or text[m.start - 1] in "\r\n") and (m.end == len(text) or text[m.end] in "\r\n"))


def _neutral(s: str) -> str:
    """s with each ASCII letter and digit rotated (13 and 5) and any other character as a digit: the same length, no
    prefix and no inner separator, as a random password of that length."""
    return "".join(chr((ord(c) - 97 + 13) % 26 + 97) if "a" <= c <= "z" else
                   chr((ord(c) - 65 + 13) % 26 + 65) if "A" <= c <= "Z" else
                   chr((ord(c) - 48 + 5) % 10 + 48) if "0" <= c <= "9" else "0123456789"[ord(c) % 10] for c in s)


def _hinted(text: str, fields=None, whole: bool = False) -> bool:
    """Whether the text or a field name holds a word of _HINT: else no window of it is scanned again (wide). `whole`:
    a text whose tokens are not yet neutral, where a / in a token can stand between `://` and `@`."""
    return (bool(_HINT.search(text)) or (whole and "://" in text and "@" in text)
            or any(_HINT.search(" ".join(map(str, f[2]))) for f in fields or ()))


def _late_now() -> None:
    from . import core
    until = core._deadline.current()
    if until is not None and time.monotonic() > until:
        raise core.ScanIncomplete([])


def wide(text: str, hits: list, rescan, lead: str = "", fields=None) -> list:
    """The wider credential hits around the token hits of `hits`, whole (Match, in text offsets). rescan(copy, fields)
    scans a copy of a window; `lead` (a label) goes before a window that starts the text; `fields`, (start, end, name)
    of the caller, reach the copy in its offsets. Past the deadline of the scan: ScanIncomplete."""
    from . import core
    todo = sorted((m for m in hits if _candidate(m, text)), key=lambda m: (m.start, m.end))
    if not todo:
        return []
    _late_now()
    n = len(text)
    windows: list = []
    for m in todo:
        a, b = max(0, m.start - _W), min(n, m.end + _W)
        ls = text.rfind("\n", max(0, a - _W), a)   # each search reads at most 2 * _W characters
        a = ls + 1 if ls >= 0 else a
        le = text.find("\n", b, min(n, b + _W))
        b = le if le >= 0 else b
        if windows and a <= windows[-1][1]:
            windows[-1][1] = max(windows[-1][1], b)
            windows[-1][2].append(m)
        else:
            windows.append([a, b, [m]])
    fs = sorted(fields or (), key=lambda f: f[0])
    fi, active = 0, []   # the caller's fields that reach the window: a sweep, each field enters once
    out = []
    for a, b, toks in windows:   # the windows do not overlap: each character is scanned at most once more
        parts, pos, inner = [], a, []
        for m in toks:
            if m.start >= pos:   # export rows may overlap a hit: the first one stands
                parts += [text[pos:m.start], _neutral(m.value)]
                pos = m.end
                inner.append(m)
        while fi < len(fs) and fs[fi][0] < b:
            heapq.heappush(active, (fs[fi][1], fi))
            fi += 1
        while active and active[0][0] <= a:
            heapq.heappop(active)
        pre = lead if a == 0 else ""
        shift = a - len(pre)
        moved = [(max(fs[j][0], a) - shift, min(fs[j][1], b) - shift, fs[j][2]) for _e, j in active] or None
        copy = pre + "".join(parts) + text[pos:b]
        if not _hinted(copy, moved):
            continue
        starts = [m.start for m in inner]
        for h in rescan(copy, moved):
            x, y = max(a, h.start + shift), min(b, h.end + shift)
            if h.type != "SECRET" or not _credential(h.kind):
                continue
            i = bisect.bisect_left(starts, x)   # the first token at or after x: it holds one only if this one fits
            # after `bearer` a DER body and its rest are the late auth rule's own case: it adds a long rest itself
            if i < len(inner) and inner[i].end <= y and y - x > inner[i].end - inner[i].start and not (
                    h.kind == _late.AUTH_ID and inner[i].kind == "private-key-der-base64"):
                out.append(core.Match(h.kind, h.type, text[x:y], x, y))
        _late_now()
    return out


def parts(text: str, hits: list, wides: list) -> list:
    """Each part of the wider hits that no hit of `hits` covers, as findings of the wider hit's rule. A wider value
    that the allow list names adds nothing."""
    if not wides:
        return []
    from . import core
    allowed = core.allow_list()[0]
    kept, end = [], -1
    for w in sorted(wides, key=lambda w: (w.start, -w.end)):   # no two overlap: a later one starts after the last
        x = max(w.start, end)
        if w.end > x and w.value not in allowed:
            kept.append(core.Match(w.kind, w.type, text[x:w.end], x, w.end))
            end = w.end
    # a part with no letter or digit is no part: a full stop beside a token is no value
    return [core.Match(m.kind, m.type, text[x:y], x, y) for m, x, y in _late.pieces(text, hits, kept)
            if any(c.isalnum() for c in text[x:y])]


def added(text: str, hits: list, rescan, lead: str = "", fields=None) -> list:
    """`hits` and the parts of the wider hits around its token hits (wide, parts)."""
    new = parts(text, hits, wide(text, hits, rescan, lead, fields))
    return sorted(list(hits) + new, key=lambda m: (m.start, m.end)) if new else hits


def _outer() -> bool:
    return not (_late.IN_SCAN.get() or _GUARD.get())


def _guarded(deadline, step):
    """step() under the deadline, with no step of its own in its scans. Its scans add time to the record of the entry
    point (ScanTiming), but no characters: they are nested in it. A cut raises ScanIncomplete, as in the late steps."""
    from . import core
    token, guard = core._deadline.set_for(deadline), _GUARD.set(True)
    try:
        with core._timing.entry(False):
            return step()
    finally:
        _GUARD.reset(guard)
        core._deadline.reset(token)


def for_scan(fn):
    @functools.wraps(fn)
    def scan(text, enabled=None, channel="prompt", path="", rule_list=None, *, fields=None):
        outer = _outer()
        hits = fn(text, enabled, channel, path, rule_list, fields=fields)
        if not outer or not hits or not _hinted(text, fields, True):
            return hits
        from . import core
        try:
            def rescan(t, f):   # the late rules too, but not the late steps that read the caller's fields again
                with _late.held():
                    got = fn(t, enabled, channel, path, rule_list, fields=f)
                return _late.added(t, got, enabled, rule_list, channel, path, _late.auth_spans(f))
            return _guarded(None, lambda: added(text, hits, rescan, fields=fields))
        except core.ScanIncomplete:
            raise core.ScanIncomplete(list(hits)) from None
    return scan


def for_findings(fn):
    @functools.wraps(fn)
    def findings(text, channel="prompt", path="", *, fields=None, deadline=None):
        outer = _outer()
        hits = fn(text, channel, path, fields=fields, deadline=deadline)
        if not outer or not hits or not _hinted(text, fields, True):
            return hits
        from . import core
        try:
            return _guarded(deadline, lambda: added(text, hits, _rescan(fn, channel, path, deadline), fields=fields))
        except core.ScanIncomplete:
            raise core.ScanIncomplete(list(hits)) from None
    return findings


def _rescan(findings, channel, path, deadline):
    """A scan of a copy for wide(): findings() with the late rules (late_rules.final), but without the late step that
    reads a span of the caller's fields at a line start once more (field_lines): the text read it already."""
    def rescan(t, f):
        with _late.held():
            got = findings(t, channel, path, fields=f, deadline=deadline)
        return _late.final(t, got, channel, path, deadline, _late.auth_spans(f))
    return rescan


def key_parts(detector, text: str, hits: list, channel: str, path: str, fields, deadline) -> list:
    """For Detector.findings_with: the parts that the step adds to `hits`, before the name service is asked, so they
    go out as filler (`hide`) and come after its answer, as the key parts (#236)."""
    if not _outer() or not hits or not _hinted(text, fields, True):
        return []
    return _guarded(deadline, lambda: parts(text, hits, wide(
        text, hits, _rescan(detector.findings, channel, path, deadline), fields=fields)))


def for_leaves(fn):
    @functools.wraps(fn)
    def findings_by_leaf(detector, obj, channel="tool", layout="lines", *, numbers=False, label=None, **kwargs):
        outer = _outer()
        if label is not None:   # one call of the caller's label per path, for the layout and for this step
            label = _memo(label)
        found = fn(detector, obj, channel, layout, numbers=numbers, label=label, **kwargs)
        if not outer or not found:
            return found
        return _leaves_step(detector, obj, channel, layout, numbers, label, kwargs, found)
    return findings_by_leaf


def _memo(label):
    seen: dict = {}

    @functools.wraps(label)
    def once(path):
        if path not in seen:
            seen[path] = label(path)
        return seen[path]
    return once


def _leaves_step(detector, obj, channel, layout, numbers, label, kwargs, found) -> list:
    """Per string: the parts of the wider hits after its key (the label of the layout), then each wider value spread
    to the strings that hold it as a whole word, as the values of the other findings spread (leaves._spread)."""
    from . import core, leaves
    mine: dict = {}
    for leaf, m in found:
        if leaf is not None:
            mine.setdefault(id(leaf), (leaf, []))[1].append(m)
    pending = {k: v for k, v in mine.items() if any(_candidate(m, v[0].value) for m in v[1])}
    if not pending:
        return found
    deadline = kwargs.get("deadline")
    lab = leaves._label if label is None or layout != "lines" else leaves._caller_label(label)
    run = getattr(detector, "_run", None) or (lambda f, *a: f(*a))
    memo: list = []

    def every():   # each string of obj, with the leaf objects of `found`: only for a spread or a cut
        if not memo:
            ours = {leaf.path: leaf for leaf, _m in found if leaf is not None}
            memo.append([ours.get(x.path, x) for x in leaves.json_text(leaves._numbers_as_text(obj) if numbers
                                                                       else obj)[1]])
        return memo[0]
    out, sources = list(found), []

    def read():   # the strings whose findings are complete at a cut: none that the step or its spread may change
        return [x for x in every() if id(x) not in pending and leaves._keeps(x)]
    try:
        for key, (leaf, hits) in list(pending.items()):
            name = lab(leaf.path)
            lead = f"{name}: " if name else ""
            if not _hinted(lead + leaf.value, whole=True):
                del pending[key]
                continue
            ws = _guarded(deadline, lambda: run(wide, leaf.value, hits, lambda t, _f: detector.findings(
                t, channel=channel, **kwargs), lead))
            new = run(parts, leaf.value, hits, ws)
            out += [(leaf, m) for m in new]
            mine[key][1].extend(new)
            sources += [(leaf, w) for w in ws]
            del pending[key]
        if not sources:
            return out
        token = core._deadline.set_for(deadline)
        try:
            places = leaves._spread([], every(), sources, deadline)   # every place of a wider value as a whole word
        finally:
            core._deadline.reset(token)
    except core.ScanIncomplete as e:
        done = read() if e.read is None else [x for x in e.read if id(x) not in pending]
        raise core.ScanIncomplete(out, e.reason, done) from None
    at: dict = {}
    for leaf, m in places:
        at.setdefault(id(leaf), (leaf, []))[1].append(m)
    for key, (leaf, ms) in at.items():
        have = mine.get(key, (leaf, []))[1]
        new = [core.Match(m.kind, m.type, leaf.value[x:y], x, y) for m, x, y in _late.pieces(leaf.value, have, ms)]
        out += [(leaf, m) for m in new]
    return out
