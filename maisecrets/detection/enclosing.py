"""A token inside a longer credential (#262): `password=abc.<token>.xyz`, `https://user:<token>!x@host`. The token rule
runs before the password and URL rules and takes the inner span first; the wider credential hit then overlaps it and
was dropped, so the rest of the password stayed in the clear. Each public entry point (core.scan, core.findings,
Detector.findings_with, leaves.findings_by_leaf) adds, as its last step, each part of the wider hit that no finding
covers: the text around a token that touches other value characters is scanned once more with the token replaced by
a neutral string of the same length and character classes, and a SECRET hit there that holds the token and more is
the wider hit. No finding changes its span, rule or type."""
from __future__ import annotations

import dataclasses
import functools
import time

from . import late_rules as _late

_W = 200   # the characters read on each side of a token, inside its line
_LEFT = frozenset("\"'`=:([{<>,;|")     # a value starts after these: no wider value before the token
_RIGHT = frozenset("\"'`)]}>,;|&@\\")    # a value ends at these (`\` starts an escape such as \n)


def _glued(text: str, a: int, b: int) -> bool:
    """Whether a value character touches text[a:b]: the token may be a part of a longer value."""
    return ((a > 0 and not text[a - 1].isspace() and text[a - 1] not in _LEFT)
            or (b < len(text) and not text[b].isspace() and text[b] not in _RIGHT))


def _neutral(s: str) -> str:
    """s with each ASCII letter and digit rotated (13 and 5) and any other character as a digit: the same length, no
    prefix and no inner separator, as a random password of that length."""
    return "".join(chr((ord(c) - 97 + 13) % 26 + 97) if "a" <= c <= "z" else
                   chr((ord(c) - 65 + 13) % 26 + 65) if "A" <= c <= "Z" else
                   chr((ord(c) - 48 + 5) % 10 + 48) if "0" <= c <= "9" else "0123456789"[ord(c) % 10] for c in s)


def added(text: str, hits: list, rescan, lead: str = "") -> list:
    """`hits` and each part of a wider SECRET hit around a glued token hit that no hit covers. rescan(copy, shift)
    scans a copy whose offset 0 is text offset `shift`; `lead` (a label) goes before a copy that starts the text."""
    from . import core
    from .registry import form_of
    todo = sorted((m for m in hits if m.type == "SECRET" and m.end > m.start and form_of(m.kind) == "shape"
                   and _glued(text, m.start, m.end)), key=lambda m: (m.start, m.end))
    if not todo:
        return hits
    windows: list = []
    for m in todo:
        ls = text.rfind("\n", 0, m.start) + 1
        le = text.find("\n", m.end)
        a, b = max(ls, m.start - _W), min(len(text) if le < 0 else le, m.end + _W)
        if windows and a <= windows[-1][1]:
            windows[-1][1] = max(windows[-1][1], b)
            windows[-1][2].append(m)
        else:
            windows.append([a, b, [m]])
    wide = []
    for a, b, toks in windows:   # windows do not overlap: each character is scanned at most once more
        parts, pos, inner = [], a, []
        for m in toks:
            if m.start >= pos:   # export rows may overlap a hit: the first one stands
                parts += [text[pos:m.start], _neutral(m.value)]
                pos = m.end
                inner.append(m)
        pre = lead if a == 0 else ""
        shift = a - len(pre)
        for h in rescan(pre + "".join(parts) + text[pos:b], shift):
            x, y = max(a, h.start + shift), min(b, h.end + shift)
            if h.type == "SECRET" and any(x <= m.start and m.end <= y and y - x > m.end - m.start for m in inner):
                wide.append((x, y, h))
    if not wide:
        return hits
    allowed = core.allow_list()[0]
    kept, end = [], -1
    for x, y, h in sorted(wide, key=lambda w: (w[0], -w[1])):   # no two overlap: a later one starts after the last
        x = max(x, end)
        if y > x and text[x:y] not in allowed:
            kept.append(core.Match(h.kind, h.type, text[x:y], x, y))
            end = y
    new = [core.Match(m.kind, m.type, text[x:y], x, y) for m, x, y in _late.pieces(text, hits, kept)]
    return sorted(list(hits) + new, key=lambda m: (m.start, m.end)) if new else hits


def _guarded(hits: list, deadline, step):
    """step() under the deadline; past it, or cut by it, `hits` as they are. Its scans add time to the record of the
    entry point (ScanTiming), but no characters: they are nested in it."""
    if deadline is not None and time.monotonic() > deadline:
        return hits
    from . import core
    token = core._deadline.set_for(deadline)
    try:
        with _late.held(), core._timing.entry(False):
            return step()
    except core.ScanIncomplete:
        return hits
    finally:
        core._deadline.reset(token)


def _moved(fields, shift: int, a: int, b: int):
    """The fields of a caller that reach into text[a:b], in the offsets of its copy."""
    if not fields:
        return fields
    return [(max(s, a) - shift, min(e, b) - shift, n) for s, e, n in fields if s < b and e > a]


def for_scan(fn):
    @functools.wraps(fn)
    def scan(text, enabled=None, channel="prompt", path="", rule_list=None, *, fields=None):
        outer = not _late.IN_SCAN.get()
        hits = fn(text, enabled, channel, path, rule_list, fields=fields)
        if not outer or not hits:
            return hits

        def rescan(t, shift):
            return fn(t, enabled, channel, path, rule_list, fields=_moved(fields, shift, shift, shift + len(t)))
        return _guarded(hits, None, lambda: added(text, hits, rescan))
    return scan


def for_findings(fn):
    @functools.wraps(fn)
    def findings(text, channel="prompt", path="", *, fields=None, deadline=None):
        outer = not _late.IN_SCAN.get()
        hits = fn(text, channel, path, fields=fields, deadline=deadline)
        if not outer or not hits:
            return hits

        def rescan(t, shift):
            return fn(t, channel, path, fields=_moved(fields, shift, shift, shift + len(t)), deadline=deadline)
        return _guarded(hits, deadline, lambda: added(text, hits, rescan))
    return findings


def for_findings_with(fn):
    @functools.wraps(fn)
    def findings_with(self, text, channel="prompt", path="", *, fields=None, remote=None, deadline=None):
        outer = not _late.IN_SCAN.get()
        res = fn(self, text, channel, path, fields=fields, remote=remote, deadline=deadline)
        if not outer or not res.findings:
            return res

        def rescan(t, shift):
            return self.findings(t, channel, path, fields=_moved(fields, shift, shift, shift + len(t)),
                                 deadline=deadline)
        got = _guarded(res.findings, deadline, lambda: self._run(added, text, res.findings, rescan))
        return res if got is res.findings else dataclasses.replace(res, findings=got)
    return findings_with


def for_leaves(fn):
    @functools.wraps(fn)
    def findings_by_leaf(detector, obj, channel="tool", layout="lines", *, numbers=False, label=None, **kwargs):
        outer = not _late.IN_SCAN.get()
        found = fn(detector, obj, channel, layout, numbers=numbers, label=label, **kwargs)
        if not outer or not found:
            return found
        from . import leaves
        lab = leaves._label if label is None or layout != "lines" else leaves._caller_label(label)
        mine: dict = {}
        for leaf, m in found:
            if leaf is not None:
                mine.setdefault(id(leaf), (leaf, []))[1].append(m)
        more = {k: v for k, v in kwargs.items() if k != "deadline"}
        run = getattr(detector, "_run", None) or (lambda f, *a: f(*a))

        def step():
            out = list(found)
            for leaf, hits in mine.values():
                name = lab(leaf.path)
                lead = f"{name}: " if name else ""
                got = run(added, leaf.value, hits, lambda t, _shift: detector.findings(
                    t, channel=channel, deadline=kwargs.get("deadline"), **more), lead)
                old = {id(m) for m in hits}
                out += [(leaf, m) for m in got if id(m) not in old]
            return out
        return _guarded(found, kwargs.get("deadline"), step)
    return findings_by_leaf
