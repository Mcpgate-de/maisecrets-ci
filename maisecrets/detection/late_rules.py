"""The rules marked `late` (#236): the ordinary steps of core._scan_steps skip them, and the outermost core.scan() or
core.findings() adds the parts of their hits that no other hit covers, after every other step (the fields, the rules
of your own, the titles). So no hit of another rule changes its span, rule or type."""
from __future__ import annotations

import bisect
import contextvars

from .lazy_regex import LazyRx as _LazyRx
from .own_rules import OWN_RULES

LATE_IDS = frozenset(d["id"] for d in OWN_RULES if d.get("late"))
LATE_PASS = contextvars.ContextVar("maisecrets_late_pass", default=False)   # the late rules run, and only they
IN_SCAN = contextvars.ContextVar("maisecrets_in_scan", default=False)       # a scan() or findings() holds the step
_HINT_RE = _LazyRx(r"M[A-I][A-Za-z0-9+/]{58}|b3BlbnNzaC1rZXktdjE")         # the starts of private-key-der-base64


def added(text: str, hits: list, enabled, rule_list, channel: str, path: str) -> list:
    """`hits` and each part of a hit of a `late` rule that no hit of `hits` covers (`enabled` and `rule_list` as for
    core.scan). A hit of `hits` keeps its span, rule and type; a scan cut by its deadline gives `hits`."""
    if not _HINT_RE.search(text):
        return hits
    from . import core
    if rule_list is not None:
        rule_list = [r for r in rule_list if r.id in LATE_IDS]
        on = None
    else:
        on = {r.id for r in core.rules() if r.id in LATE_IDS and (enabled is None or r.id in enabled
                                                                    or r.key in enabled)}
    if not (rule_list or on):
        return hits
    token = LATE_PASS.set(True)
    try:
        late = core._scan(text, on, rule_list=rule_list or None, channel="tool" if channel == "tool" else "prompt",
                          path=path or "")
    except core.ScanIncomplete:
        raise core.ScanIncomplete(list(hits)) from None
    finally:
        LATE_PASS.reset(token)
    new = [core.Match(m.kind, m.type, text[a:b], a, b) for m, a, b in pieces(text, hits, late)]
    return sorted(list(hits) + new, key=lambda m: (m.start, m.end)) if new else hits


def pieces(text: str, hits: list, late: list) -> list:
    """(hit, start, end) for each part of a `late` hit that no hit of `hits` covers. White space and an escaped line
    break at the ends of a part are no part of it."""
    starts, ends = [], []
    for a, b in sorted((m.start, m.end) for m in hits):   # the covered runs: hits may overlap (export rows add)
        if starts and a <= ends[-1]:
            ends[-1] = max(ends[-1], b)
        else:
            starts.append(a)
            ends.append(b)
    out = []
    for m in late:
        pos, i = m.start, bisect.bisect_right(ends, m.start)
        parts = []
        while i < len(starts) and starts[i] < m.end:
            if starts[i] > pos:
                parts.append((pos, starts[i]))
            pos = max(pos, ends[i])
            i += 1
        if pos < m.end:
            parts.append((pos, m.end))
        for a, b in parts:
            while a < b and (text[a].isspace() or text.startswith(("\\n", "\\r"), a)):
                a += 1 if text[a].isspace() else 2
            while b > a and (text[b - 1].isspace() or text[b - 2:b] in ("\\n", "\\r")):
                b -= 1 if text[b - 1].isspace() else 2
            if b > a:
                out.append((m, a, b))
    return out
