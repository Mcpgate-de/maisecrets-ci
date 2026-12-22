"""The index of a text (its line breaks and the positions of a few patterns, one per thread) and the check whether a
hit stands in test code.

maisecrets/detection/core.py imports each name of this module, so `core.<name>` (and `detect.<name>`) is the same
object. A patch of one of these names on the core does not reach the functions of this module: patch this module."""
from __future__ import annotations

import bisect
import contextlib
import contextvars
import itertools
import re
import threading

from . import registry as _registry
from .lazy_regex import LazyRx as _LazyRx


_NL_RE = _LazyRx("\n")
# the last text and its index (line breaks, lines, positions, literal hits), one per thread: scan() and is_fixture()
# ask about one text, and two scans in two threads must not read the index of each other's text
_TEXT_INDEX = threading.local()


def _text_index(text: str) -> dict:
    """The index of `text` in this thread, made at the first question about it."""
    t = _TEXT_INDEX
    if getattr(t, "text", None) is not text:
        if getattr(t, "other", None) is text and text is not None:   # the text and its line view take turns (#245)
            t.text, t.cache, t.other, t.other_cache = text, t.other_cache, t.text, t.cache
        else:
            t.other, t.other_cache = getattr(t, "text", None), getattr(t, "cache", None)
            t.text, t.cache = text, {"nl": [m.start() for m in _NL_RE.finditer(text)]}
    return t.cache


def _newlines(text: str) -> list:
    """The offsets of the line breaks of `text`, computed once per text. A search for the start or the end of a line
    at each keyword hit was one pass over the line, and a one-line text of 2 MB took 14.5 s (review of 3e5d53e,
    2026-09-30)."""
    return _text_index(text)["nl"]


def _line_start(text: str, pos: int) -> int:
    nl = _newlines(text)
    i = bisect.bisect_left(nl, pos)
    return nl[i - 1] + 1 if i else 0


def _line_end(text: str, pos: int) -> int:
    nl = _newlines(text)
    i = bisect.bisect_left(nl, pos)
    return nl[i] if i < len(nl) else len(text)


def _positions(text: str, name: str, rx: re.Pattern) -> list:
    """The start offsets of the matches of `rx` in `text`, computed once per text (see _newlines)."""
    cache = _text_index(text)
    if name not in cache:
        cache[name] = [m.start() for m in rx.finditer(text)]
    return cache[name]


# ------------------------------------------------------------- test fixtures --
# A label rule finds a value by its label alone, so a test password looks like a real one: `PASSWD = '<word>'` in the
# tests of the Python standard library (2026-09-29). In test code the value is a fixture, and a
# block or a placeholder there only stops the work. A token shape (glpat-, AKIA, a PEM key) and personal data stay
# hits in test code too: a real token or a copy of customer data in a test is a leak.
# The id prefixes of the label rules and of the keyword rules (the detect-secrets ones and maisecrets' own label rules
# with no `=` or `:`) live in maisecrets/detection/registry.py; a rule carries its form (Rule.form), a stored kind is
# read with
# registry.is_label. The names stay for the scripts and tests that read them.
LABEL_RULES = _registry.LABEL_PREFIXES
KEYWORD_RULES = _registry.KEYWORD_PREFIXES
_TEST_PATH_RE = _LazyRx(r"(?:^|[/\\])(?i:tests?|__tests__|spec|testdata|test_data|e2e)[/\\]"
                           r"|(?:^|[/\\]|[a-z])Tests?\.\w+$"
                           r"|(?:^|[/\\])[^/\\]*[._-]e2e[._-][^/\\]*$"
                           r"|(?:^|[/\\])(?:test_[^/\\]*|[^/\\]*_test\.\w+|[^/\\]*\.(?:test|spec)\.\w+|conftest\.py)$")
# a file of real values even under tests/: an .env, a recorded HTTP cassette (review, 2026-09-29)
_REAL_VALUE_FILE_RE = _LazyRx(r"(?i)(?:^|[/\\])(?:\.env[^/\\]*|[^/\\]*\.env(?:\.[^/\\]*)?|[^/\\]*\.har"
                                 r"|[^/\\]*\.har\.\w+|(?:cassettes?|(?:__)?recordings?(?:__)?|recorded|tapes|vcr"
                                 r"|__nock-fixtures__)[/\\].*)$")
_TEST_MARKER_RE = _LazyRx(
    r"(?m)^(?:(?:async[ \t]+)?def[ \t]+test_?\w*[ \t]*\(|[ \t]*class[ \t]+Tests?(?:[A-Z_(:]|$)|[ \t]*@pytest\."
    r"|[ \t]*@Test\b|[ \t]*#\[test\]"
    r"|[ \t]*(?:import|from)[ \t]+(?:pytest|unittest)\b|[ \t]*func[ \t]+Test\w*\("
    r"|[ \t]*(?:describe|it|test|beforeEach)[ \t]*\()")
_TEST_METHOD_RE = _LazyRx(r"(?m)^[ \t+-]+(?:async[ \t]+)?def[ \t]+test_?\w*[ \t]*\([ \t]*self\b")
_CLASS_LINE_RE = _LazyRx(r"(?m)^[ \t+-]*class[ \t]+\w|^@@[^\n]*\bclass[ \t]+\w")
_TEST_CLASS_LINE_RE = _LazyRx(r"[ \t+-]*class[ \t]+Tests?(?:[A-Z_(:]|$)|@@[^\n]*\bclass[ \t]+Tests?(?:[A-Z_(:]|\b)")
# `assert` alone is no marker: production code asserts too (review, 2026-09-29). A diff starts a new file here
_DIFF_FILE_RE = _LazyRx(r"(?m)^(?:diff --git |\+\+\+ |--- a/)")
_GREP_PATH_RE = _LazyRx(r"((?:[A-Za-z]:)?[^\s:]+):\d+[:-]")
_TEST_LOOKBACK_LINES = 40
# The fields of a JSON record that leaves.findings_by_leaf scans as one text, as the start of each field's line: a
# negative context (a test marker, a company word on the line before) counts only inside the field of the hit, so the
# record finds what each field alone after its label finds (gateway review, 2026-11-03). Only that exact text object
_FIELDS: contextvars.ContextVar = contextvars.ContextVar("maisecrets_record_fields", default=None)


def field_start(text: str, pos: int) -> int:
    """The start of the field of a record scan that holds `pos`, or 0 outside a record scan."""
    fields = _FIELDS.get()
    if fields is None or fields[0] is not text:
        return 0
    i = bisect.bisect_right(fields[1], pos) - 1
    return fields[1][i] if i >= 0 else 0


def field_end(text: str, pos: int) -> int:
    """The start of the next field of a record scan after `pos`, or len(text) outside a record scan."""
    fields = _FIELDS.get()
    if fields is None or fields[0] is not text:
        return len(text)
    i = bisect.bisect_right(fields[1], pos)
    return fields[1][i] if i < len(fields[1]) else len(text)


def in_record(text: str) -> bool:
    """Whether `text` is the text of a record scan of findings_by_leaf (record_fields)."""
    fields = _FIELDS.get()
    return fields is not None and fields[0] is text


def value_starts(text: str) -> tuple:
    """The start of each field's string after its label in a record scan, or () outside one or when the caller gave
    none. A rule that anchors at a line start counts these too: a scan of the string alone starts there (#94)."""
    fields = _FIELDS.get()
    if fields is None or fields[0] is not text:
        return ()
    return fields[2]


_SPACE_RE = _LazyRx(r"\s*")
_SPANS: contextvars.ContextVar = contextvars.ContextVar("maisecrets_field_spans", default=None)


@contextlib.contextmanager
def field_spans(text: str, spans: list):
    """In this block, spans_of(text) names the `fields=` spans of `text`, (start, end) pairs."""
    token = _SPANS.set((text, tuple(sorted(spans))))
    try:
        yield
    finally:
        _SPANS.reset(token)


def spans_of(text: str) -> tuple:
    """The `fields=` spans of `text`, or (). A rule that reads a table from a line start reads each span's text alone
    too, as a scan of that string alone would: a table that starts a field behind its label (#208, ai-gateway
    #2624). Cutting the whole text at span starts and ends broke tables a span did not own (Gate B of #208)."""
    spans = _SPANS.get()
    return spans[1] if spans is not None and spans[0] is text else ()


def field_cuts(text: str) -> list:
    """The positions strictly inside the text of a record scan where a field or its value starts, ascending; [] for
    any other text. A rule that reads each piece between two of them alone reads each field as a scan of its string
    would, and nothing across a field start (#232). Not the `fields=` spans: they only add (docs/DETECTION.md), and a
    span per cell inside a table must not cut the table."""
    fields = _FIELDS.get()
    if fields is None or fields[0] is not text:
        return []
    return sorted(c for c in set(fields[1]) | set(fields[2]) if 0 < c < len(text))


def line_starts_inside(text: str) -> list:
    """The value starts of a record scan that no line break comes just before, ascending. A table or an export that
    starts a field starts its line there, as a scan of the string alone sees it (#208, ai-gateway #2624)."""
    return sorted(s for s in set(value_starts(text)) if 0 < s < len(text) and text[s - 1] != "\n")


def field_line_starts(text: str) -> list:
    """The starts of a record field's string and of a `fields=` span that no line break comes just before, ascending,
    where that string holds a line break: it starts a line there, as after its label on a line of its own (#245). A
    string of one line keeps its reading, as in the gateway's second scan, which read only strings with a line break.
    Made once per text, record fields and spans in this thread: each rule that anchors asks."""
    return _field_lines(text)[0]


def _field_lines(text: str) -> tuple:
    """(the starts, {start: where a match from there must end}): a span's end, as a scan of the span's string alone; the
    end of the text for a record field's string."""
    v, fields, spans = _VIEW, _FIELDS.get(), _SPANS.get()
    if getattr(v, "s_text", None) is text and v.s_fields is fields and v.s_spans is spans:
        return v.lines
    breaks = [m.start() for m in _BREAK_RE.finditer(text)]   # once: a span's test is a bisect, nested spans too (M6)

    def holds(a: int, b: int) -> bool:
        i = bisect.bisect_left(breaks, a)
        return i < len(breaks) and breaks[i] < b
    ends: dict = {}
    for s in line_starts_inside(text):
        e = field_end(text, s)
        if holds(s, e - 1 if e < len(text) else e):   # not the line break before the next field
            ends[s] = len(text)   # the gateway's second scan is a record scan: a match may go on past the field
    for a, b in spans_of(text):
        if 0 < a < len(text) and text[a - 1] != "\n" and holds(a, b):
            ends[a] = max(b, ends.get(a, 0))
    v.s_text, v.s_fields, v.s_spans, v.lines = text, fields, spans, (sorted(ends), ends)
    return v.lines


_BREAK_RE = re.compile(r"[\r\n]")
_VIEW = threading.local()


def line_view(text: str, starts: list) -> str:
    """`text` with a line break in place of the character before each of `starts`: the same length and offsets, and
    each field starts a line, as after its label on a line of its own. Made once per text and starts in this thread."""
    v = _VIEW
    key = tuple(starts)
    if getattr(v, "text", None) is not text or v.key != key:
        parts, a = [], 0
        for s in starts:
            parts += (text[a:s - 1], "\n")
            a = s
        parts.append(text[a:])
        v.text, v.key, v.view = text, key, "".join(parts)
    return v.view


def own_string(text: str, a: int, b: int) -> bool:
    """Whether a match of the view from `a` to `b` reads what the gateway's second scan reads: no line break of the view
    that a field start after `a` put in (the second scan puts a line break before that string and keeps the character),
    and, from the start of a `fields=` span, nothing past its end (the second scan reads that string alone). A match
    that reads no changed character is one of the text as well (Gate A of #245)."""
    starts, ends = _field_lines(text)
    if b > ends.get(a, len(text)):
        return False
    i = bisect.bisect_right(starts, a)
    return i >= len(starts) or starts[i] > b + 1   # the break of a start s sits at s - 1


def with_field_lines(read, text: str, start=None, found=None) -> list:
    """read(text), and each result of read(line_view(text)) that it lacks and that overlaps none of read(text): what a
    reader that anchors at a line start finds where a field start counts as a line start (#245). One more pass of
    `read`, only over a text with such a start, never one per field. Only the match or the hit comes from the view: the
    checks after it (a test marker, a label, the field bounds) read `text`. `start`: the start of a result (a match: its
    start()); a match of the view counts only where it stays in the string that starts there (own_string), else (a list
    of hits) every new one counts. A result of the text is never displaced. The view is no record text, so no read of
    it reads a view again."""
    found = read(text) if found is None else found   # `found`: read(text), when the caller has it
    starts = field_line_starts(text)
    if not starts:
        return found
    more = read(line_view(text, starts))
    found = list(found)
    first = start or _hit_start
    last = _hit_end if start is None else _end
    spans = sorted((first(x), last(x)) for x in found)
    have = set(found) if start is None else set(spans)
    starts_of, reach, top = [a for a, _b in spans], [], -1
    for _a, b in spans:
        top = max(top, b)
        reach.append(top)   # the furthest end of the results up to here: an overlap test is one bisect

    def displaces(a: int, b: int) -> bool:
        j = bisect.bisect_left(starts_of, b)
        return j > 0 and reach[j - 1] > a
    extra = [x for x in more if not (x in have if start is None else (first(x), last(x)) in have)
             and not displaces(first(x), last(x)) and (start is None or own_string(text, first(x), last(x)))]
    return sorted(found + extra, key=first) if extra else found


def _hit_start(x) -> int:   # a hit of a list reader: (start, end, kind, type)
    return x[0]


def _hit_end(x) -> int:
    return x[1]


def _end(m) -> int:
    return m.end()


def table_end(text: str, pos: int) -> int:
    """Where a table whose header is at `pos` must end: the start of the next field of a record scan, else the end of
    the text. A header in one field read the next field as
    its rows, a finding that no field alone gives (Gate A of #208). A table that has a row already may go on there:
    next_value()."""
    return field_end(text, pos) if in_record(text) else len(text)


def at_field_end(text: str, pos: int, end: int) -> bool:
    """Whether only white space stands between `pos` and `end`, the end of a field before another one."""
    return end < len(text) and _SPACE_RE.match(text, pos).end() >= end


def next_value(text: str, pos: int) -> int:
    """The start of the string after the one that holds `pos` in a record scan, or len(text). A table with a row of its
    own goes on there when that string starts with a row of the same shape: an export split over two fields (#220)."""
    fields = _FIELDS.get()
    if fields is None or fields[0] is not text or len(fields[1]) != len(fields[2]):
        return len(text)
    i = bisect.bisect_right(fields[1], pos)
    return fields[2][i] if i < len(fields[2]) else len(text)


@contextlib.contextmanager
def record_fields(text: str, starts: list, values: list = ()):
    """In this block, field_start() knows the fields of `text` (the line start of each one, ascending) and
    value_starts() the start of each field's string after its label."""
    token = _FIELDS.set((text, tuple(starts), tuple(values)))
    try:
        yield
    finally:
        _FIELDS.reset(token)


def is_test_path(path: str) -> bool:
    return bool(path) and bool(_TEST_PATH_RE.search(path)) and not _REAL_VALUE_FILE_RE.search(path)


def in_test_code(text: str, start: int, path: str = "") -> bool:
    """Whether the hit at `start` sits in test code: the file is a test file, a grep line names one, or a test
    marker (`def test_`, `assert`, `describe(` …) stands in its line or in the 40 lines before it."""
    if is_test_path(path):
        return True
    line_start = _line_start(text, start)
    m = _GREP_PATH_RE.match(text, line_start)
    if m and is_test_path(m.group(1)):
        return True
    nl = _newlines(text)
    i = bisect.bisect_left(nl, line_start)       # the line of the hit is line i
    begin = nl[i - _TEST_LOOKBACK_LINES - 1] + 1 if i > _TEST_LOOKBACK_LINES else 0
    begin = max(begin, field_start(text, start))
    diffs = _positions(text, "diff", _DIFF_FILE_RE)
    j = bisect.bisect_left(diffs, line_start)
    if j and diffs[j - 1] >= begin:
        begin = diffs[j - 1]      # a marker of another file in the same diff does not count
    end = _line_end(text, start)
    markers = _positions(text, "marker", _TEST_MARKER_RE)
    k = bisect.bisect_left(markers, begin)
    if k < len(markers) and markers[k] < end:
        return True
    # an indented `def test_…(self` counts when no class other than a test class stands nearer above it: a test
    # method in a diff hunk or a paste, but not `def test_connection(self)` in class Db (reviews, 2026-09-30)
    defs = _positions(text, "defs", _TEST_METHOD_RE)
    k = bisect.bisect_left(defs, end) - 1
    if k < 0 or defs[k] < begin:
        return False
    classes = _positions(text, "classes", _CLASS_LINE_RE)
    c = bisect.bisect_left(classes, end) - 1   # the class nearest above the hit, also one after the method
    if c < 0 or classes[c] < begin:
        return True
    return bool(_TEST_CLASS_LINE_RE.match(text, classes[c]))


def copy_spans(text: str, starts) -> list | None:
    """The fields= spans of `text` (spans_of) in the offsets of its cleaned copy, or None without any: a header that
    starts a field in the copy starts it there too (#232)."""
    spans = spans_of(text)
    return [(bisect.bisect_left(starts, a), bisect.bisect_left(starts, b)) for a, b in spans] if spans else None


def window_spans(w: str, spans, wa: int, wb: int):
    """The fields= spans of one window of the copy, cut to the window, for its scan."""
    if not spans:
        return contextlib.nullcontext()
    inside = [(max(a, wa) - wa, min(b, wb) - wa) for a, b in spans if a < wb and b > wa]
    return field_spans(w, [sp for sp in inside if sp[0] < sp[1]]) if inside else contextlib.nullcontext()


# a rule that anchors at a line start: ^ in multi-line mode, or a lookbehind that reads a line break, read from the
# parsed pattern (\n, \x0a, [^\n], \s all count: Gate A of #245)
try:
    from re import _parser as _sre_parse   # Python 3.11 and newer
except ImportError:   # pragma: no cover - Python 3.9 and 3.10
    import sre_parse as _sre_parse
_ANCHORED: dict = {}
_BLIND = {"CATEGORY_DIGIT", "CATEGORY_WORD"}   # a class that never holds a line break and is no negation


def _anchored(rx) -> bool:
    pattern, flags = getattr(rx, "pattern", None), getattr(rx, "flags", 0) or 0
    if not isinstance(pattern, str):
        return False
    key = (pattern, flags)
    if key not in _ANCHORED:
        try:
            tree = _sre_parse.parse(pattern, flags)
            _ANCHORED[key] = _reads_line_start(tree, bool(tree.state.flags & re.M))
        except Exception:   # a pattern the parser of this Python cannot read: read it at field starts too
            _ANCHORED[key] = True
    return _ANCHORED[key]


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
    """Whether a lookbehind's body can tell the line break of the view from the space after a label that it replaces."""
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
        elif name in ("ATOMIC_GROUP",):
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
    """Whether a rule's regex reads a line start; one lookup per regex object."""
    a = _ANCHORED.get(rx)
    if a is None:
        if len(_ANCHORED) > 8192:   # the rules of your own change with each reload: bounded
            _ANCHORED.clear()
        a = _ANCHORED[rx] = _anchored(rx)
    return a


def _reads_lines(rule) -> bool:
    """A rule whose regex reads a line start, or a label and literal rule: its matches come from readers that anchor at
    a line start (a Kubernetes env entry)."""
    if not _LITERAL:
        from .value_checks import _LITERAL_IDS
        _LITERAL.append(_LITERAL_IDS)
    return rule.id in _LITERAL[0] or anchors(rule.regex)


_LITERAL: list = []


def rule_rounds(order, text: str):
    """(rule, False) for each step of the scan, then (rule, True) for each rule that reads a line start when a field
    of `text` starts a line inside (#245): those matches come after every rule, so they only add."""
    if not field_line_starts(text):
        return zip(order, itertools.repeat(False))   # most texts: no lookup per rule
    return _rounds(order, text)


def _rounds(order, text: str):
    again = []
    for rule in order:
        yield rule, False
        if getattr(rule, "regex", None) is not None and _reads_lines(rule):
            again.append(rule)
    for rule in again:
        yield rule, True


def late_hits(rule, text: str, channel: str, matches):
    """The matches of `rule` over the line view that stay in the string that starts a line there and whose secret
    span no match of the text has: lazy, so a rule of your own is timed for both passes (#245)."""
    have = {_secret_span(rule, m) for m in matches(rule, text, channel)}
    for m in matches(rule, line_view(text, field_line_starts(text)), channel):
        if own_string(text, m.start(), m.end()) and _secret_span(rule, m) not in have:
            yield m


def _secret_span(rule, m) -> tuple:
    n = rule.regex.groups or 0
    g = 0 if rule.whole_match else rule.secret_group if 0 < rule.secret_group <= n else next(
        (i for i in range(1, n + 1) if m.group(i)), 0)
    return m.start(g), m.end(g)


def late_pieces(found: list, starts: list, ends: list, kind: str, a: int, b: int) -> list:
    """Where a late match [a, b) of rule `kind` is taken: whole when nothing is taken there; the parts no span covers
    when only spans of the same rule overlap it (the text's match keeps its span, the view's adds the rest); none
    when a span of another rule overlaps it. `starts`/`ends`: the taken spans, ascending, never overlapping."""
    i = bisect.bisect_left(starts, a)
    if i > 0 and ends[i - 1] > a:
        i -= 1
    j = i
    while j < len(starts) and starts[j] < b:
        j += 1
    if i == j:
        return [(a, b)]
    o = _VIEW   # the rule of each taken span, read once from `found` per scan
    if getattr(o, "found", None) is not found:
        o.found, o.n, o.kind = found, 0, {}
    for f in found[o.n:]:
        o.kind[f.start] = f.kind
    o.n = len(found)
    if any(o.kind.get(starts[k]) != kind for k in range(i, j)):
        return []
    out, at = [], a
    for k in range(i, j):
        if starts[k] > at:
            out.append((at, starts[k]))
        at = max(at, ends[k])
    if at < b:
        out.append((at, b))
    return out
