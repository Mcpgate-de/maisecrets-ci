"""A string with a line break that stands after its label starts a line there (#245): the last step of findings()
with fields= and of findings_by_leaf. It runs after the whole scan of before, which it never changes. It reads each
such string alone, as a text of its own, with the rules that read a line start (a regex that anchors at one, the
label and literal rules), the key/value and bank-block readers of the personal step and the table rows of
fields.md_key_value_hits. A hit that overlaps no finding is added. A hit reads only its own string: no
other field, no line break of another field, no lookaround past the string's ends."""
from __future__ import annotations

import bisect
import re

# a rule that anchors at a line start: ^ in multi-line mode, or a lookbehind that reads a line break, read from the
# parsed pattern (\n, \x0a, [^\n], \s all count: Gate A of #245)
try:
    from re import _parser as _sre_parse   # Python 3.11 and newer
except ImportError:   # pragma: no cover - Python 3.9 and 3.10
    import sre_parse as _sre_parse

_ANCHORED: dict = {}
_BREAK = ("\n", "\r")
_BREAK_RE = re.compile(r"[\r\n]")
# the readers of the personal step that read a line start: key/value lines and a name above a bank block
_PERSONAL = ("kv-personal-field", "name-after-label")
# a cap on the characters read for fields= spans that nest: a span from each position to the end of the text would
# read the text once per span. Past it a span is not read (its findings of before stay)
_NESTED_READS = 2


def _anchored(rx) -> bool:
    pattern, flags = getattr(rx, "pattern", None), getattr(rx, "flags", 0) or 0
    if not isinstance(pattern, str):
        return False
    try:
        tree = _sre_parse.parse(pattern, flags)
        return _reads_line_start(tree, bool(tree.state.flags & re.M))
    except Exception:   # a pattern the parser of this Python cannot read: read it on the string too
        return True


def _reads_line_start(items, multi: bool) -> bool:
    for op, av in items:
        name = str(op)
        if name == "AT" and str(av) == "AT_BEGINNING" and multi:
            return True
        if name in ("ASSERT", "ASSERT_NOT"):
            if av[0] < 0 and _reads_break(av[1], multi) or _reads_line_start(av[1], multi):
                return True
        elif name == "SUBPATTERN":
            if _reads_line_start(av[-1], (multi or bool(av[1] & re.M)) and not av[2] & re.M):
                return True
        elif name == "BRANCH":
            if any(_reads_line_start(alt, multi) for alt in av[1]):
                return True
        elif name.endswith("_REPEAT"):
            if _reads_line_start(av[2], multi):
                return True
        elif name == "ATOMIC_GROUP":
            if _reads_line_start(av, multi):
                return True
        elif name == "GROUPREF_EXISTS":
            if any(_reads_line_start(sub, multi) for sub in av[1:] if sub):
                return True
    return False


def _reads_break(items, multi: bool) -> bool:
    """Whether a lookbehind's body can tell a line break from the space after a label."""
    for op, av in items:
        name = str(op)
        if name in ("LITERAL", "NOT_LITERAL"):
            hit = av in (10, 32)
        elif name == "IN":
            hit = _holds(av, 10) != _holds(av, 32)
        elif name == "CATEGORY":
            hit = _holds([(op, av)], 10) != _holds([(op, av)], 32)
        elif name == "AT":
            hit = multi and str(av) in ("AT_BEGINNING", "AT_END")
        elif name == "ATOMIC_GROUP":
            hit = _reads_break(av, multi)
        elif name in ("SUBPATTERN", "ASSERT", "ASSERT_NOT") or name.endswith("_REPEAT"):
            hit = _reads_break(av[-1], multi)
        elif name == "BRANCH":
            hit = any(_reads_break(alt, multi) for alt in av[1])
        else:   # ANY (a dot holds no line break), a group reference: it can
            hit = True
        if hit:
            return True
    return False


_IN_CATEGORY = {"CATEGORY_SPACE": str.isspace, "CATEGORY_LINEBREAK": lambda c: c == "\n",
                "CATEGORY_DIGIT": str.isdigit, "CATEGORY_WORD": lambda c: c.isalnum() or c == "_"}


def _holds(items, code: int) -> bool:
    """Whether the class `items` (a parsed [...]) holds the character `code`."""
    c, neg, hit = chr(code), False, False
    for op, av in items:
        name = str(op)
        if name == "NEGATE":
            neg = True
        elif name == "LITERAL":
            hit = hit or av == code
        elif name == "RANGE":
            hit = hit or av[0] <= code <= av[1]
        elif name == "CATEGORY":
            cat = str(av).replace("_NOT_", "_")
            test = _IN_CATEGORY.get(cat)
            hit = hit or (test is None or test(c) != ("_NOT_" in str(av)))
    return hit != neg


def anchors(rx) -> bool:
    """Whether a rule's regex reads a line start; one parse per pattern and flags."""
    key = (getattr(rx, "pattern", None), getattr(rx, "flags", 0))
    a = _ANCHORED.get(key)
    if a is None:
        if len(_ANCHORED) > 8192:   # the rules of your own change with each reload: bounded
            _ANCHORED.clear()
        a = _ANCHORED[key] = _anchored(rx)
    return a


def _enabled() -> tuple:
    """(the rules that read a line start among the detector's rules now, the same with the personal readers): a rule of
    your own that its time budget took out during the scan is no longer among them."""
    from . import core
    from .key_values import KINDS
    from .value_checks import _LITERAL_IDS
    ids = frozenset(r.id for r in core.rules() if r.id in _LITERAL_IDS or anchors(r.regex))
    return ids, ids.union(_PERSONAL, KINDS)


# what the personal readers need in a string to find anything at its start: a key and its value on the first line
# (`SSN: …`, `SSN=…`, `[ssn] => …`), or a bank block under a name. Without it the step skips them: they cost the most
_KEY_ON_FIRST_LINE = re.compile(r"[^\r\n]*?[:=]")
_BANK_WORD = re.compile(r"(?i)iban|konto|account")


def _on(part: str, on: tuple) -> frozenset:
    return on[1] if _KEY_ON_FIRST_LINE.match(part) or _BANK_WORD.search(part) else on[0]


def _alone(part: str, on: frozenset, channel: str, path: str) -> list:
    """The hits of the string alone: the rules `on`, then the table rows (their label scan with every rule), without
    the fixtures of a pasted test."""
    from . import core
    from . import fields as _fields
    ch = "tool" if channel == "tool" else "prompt"
    held = core._IN_SCAN.set(True)   # a scan inside a scan: no late step of its own
    try:
        hits = core._scan(part, on, channel=ch, path=path or "")
        if ch == "tool" and "|" in part:
            hits = _fields.md_key_value_hits(part, hits, lambda t: core.scan(t, None, ch, ""))
    finally:
        core._IN_SCAN.reset(held)
    return [m for m in hits if not core.is_fixture(m, part, path)]


def _add(hits: list, a: int, found: list) -> list:
    """The hits of `found` (of a string alone that starts at `a`) that overlap no hit of `hits`, in the offsets of the
    text: a hit that a finding covers in part adds nothing, since a rule that the step does not run may have taken that
    part in the string alone too."""
    from . import core
    spans = sorted((m.start, m.end) for m in hits)
    starts, reach, top = [x for x, _y in spans], [], -1
    for _x, y in spans:
        top = max(top, y)
        reach.append(top)   # the furthest end up to here: an overlap test is one bisect
    out = []
    for m in found:
        x, y = m.start + a, m.end + a
        j = bisect.bisect_left(starts, max(y, x + 1))
        if j > 0 and reach[j - 1] > x:   # the hits of one string alone never overlap each other
            continue
        out.append(core.Match(m.kind, m.type, m.value, x, y, m.score, m.label))
    return out


def _starts_lines(text: str, spans) -> list:
    """The spans, each once and in order, whose string holds a line break and whose start no line break comes just
    before: one bisect each over the line breaks of the text, so nested spans cost linear time."""
    breaks = [m.start() for m in _BREAK_RE.finditer(text)]
    out = []
    for a, b in sorted(set(spans)):
        i = bisect.bisect_left(breaks, a)
        if 0 < a < b <= len(text) and text[a - 1] != "\n" and i < len(breaks) and breaks[i] < b:
            out.append((a, b))
    return out


def added(text: str, hits: list, spans, channel: str = "tool", path: str = "", deadline=None) -> list:
    """`hits` and each hit of a span of `spans` read alone that overlaps no hit, for each span that
    holds a line break and starts inside a line. Past the deadline the step stops and gives what it has."""
    from . import core
    spans = _starts_lines(text, spans)
    if not spans:
        return hits
    token = core._deadline.set_for(deadline)
    out, budget, seen = list(hits), _NESTED_READS * len(text) + 4096, {}
    try:
        on = _enabled()
        for a, b in spans:
            budget -= b - a
            if budget < 0 or core._deadline.passed():
                break
            part = text[a:b]
            if part not in seen:
                seen[part] = _alone(part, _on(part, on), channel, path)
            out += _add(out, a, seen[part])
    except core.ScanIncomplete:
        pass   # the findings of before are whole; the step adds what it read
    finally:
        core._deadline.reset(token)
    return sorted(out, key=lambda m: (m.start, m.end)) if len(out) > len(hits) else hits


def record_added(found: list, every: list, lab, channel: str, kwargs: dict) -> list:
    """findings_by_leaf (layout lines): each string with a line break after its label read alone, its hits added where
    no finding of that string lies."""
    from . import core
    mine: dict = {}
    for leaf, m in found:
        if leaf is not None:
            mine.setdefault(id(leaf), []).append(m)
    todo = [leaf for leaf in every if lab(leaf.path) and any(c in leaf.value for c in _BREAK)]
    if not todo:
        return found
    token = core._deadline.set_for(kwargs.get("deadline"))
    out, seen = list(found), {}
    try:
        on = _enabled()
        for leaf in todo:
            if core._deadline.passed():
                break
            if leaf.value not in seen:
                seen[leaf.value] = _alone(leaf.value, _on(leaf.value, on), channel, kwargs.get("path", ""))
            out += [(leaf, m) for m in _add(mine.get(id(leaf), []), 0, seen[leaf.value])]
    except core.ScanIncomplete:
        pass
    finally:
        core._deadline.reset(token)
    return out
