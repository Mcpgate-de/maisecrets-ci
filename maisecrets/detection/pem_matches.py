"""The match objects of scan() other than re.Match, and the matcher of the private-key rule (#252).

The vendored private-key regex ends a key body at the first KEY----- after it. After a key cut short (a BEGIN line,
no END line) that is the BEGIN line of the next key: the match took that header, and the next key's body was never
matched. pem_matches() cuts the regex's matches into pieces and adds to them: past a match that ends on a next key's
BEGIN line with key material after it, the regex's match from that line, or that key's lines when the regex matches
nothing there. The union of the pieces holds the union of the regex's matches. Key material is checked by _material:
a name, a hash or prose after a header is none. In a record scan of findings_by_leaf each field is read alone, as a
scan of that string alone reads it: a match never takes a later field, and so never hides a finding there. Whether
a key cut short at its field end is masked depends on a KEY----- anywhere later in the record, as the regex on the
whole record reads it: the spans are bounded by the field, that one decision is not. core.py
stops this rule's token tail before a next BEGIN line (tail_end). Moved out of core.py (its size limit)."""
from __future__ import annotations

import re

from .lazy_regex import LazyRx as _LazyRx
from .text_index import field_end, in_record
from .value_checks import looks_like_placeholder


class _Spanned:
    """A tail match whose group 0 starts earlier, at its `curl`."""
    __slots__ = ("_m", "_start", "_text")

    def __init__(self, m: re.Match, start: int, text: str) -> None:
        self._m, self._start, self._text = m, start, text

    def group(self, i: int = 0):
        return self._text[self._start:self._m.end()] if i == 0 else self._m.group(i)

    def start(self, i: int = 0) -> int:
        return self._start if i == 0 else self._m.start(i)

    def end(self, i: int = 0) -> int:
        return self._m.end(i)


class _Shifted:
    """A match object whose offsets are shifted into the enclosing text."""
    __slots__ = ("_m", "_off")

    def __init__(self, m: re.Match, off: int) -> None:
        self._m, self._off = m, off

    def group(self, i: int = 0):
        return self._m.group(i)

    def start(self, i: int = 0) -> int:
        return self._m.start(i) + self._off

    def end(self, i: int = 0) -> int:
        return self._m.end(i) + self._off


class _Span:
    """A match of a regex without groups, from `start` to `end` of the text."""
    __slots__ = ("_text", "_start", "_end")

    def __init__(self, text: str, start: int, end: int) -> None:
        self._text, self._start, self._end = text, start, end

    def group(self, i: int = 0):
        return self._text[self._start:self._end] if i == 0 else None

    def start(self, i: int = 0) -> int:
        return self._start

    def end(self, i: int = 0) -> int:
        return self._end


_BEGIN_RE = _LazyRx(r"(?i)-----BEGIN")
# the shortest header: the regex may end one at its first PRIVATE KEY-----
_PRIVATE_RE = _LazyRx(r"(?i)-----BEGIN[ A-Z0-9_-]{0,100}?PRIVATE KEY(?: BLOCK)?-----")
_HEADER_MAX = 132   # -----BEGIN, 100 characters, PRIVATE KEY BLOCK-----
# a line break between key lines: also escaped, as HTML (<br>, </p><p>), as &#10;, URL-encoded, or " | "
_BREAK = r"\\+(?:[nrt]|u000[aAdD])|</?(?i:br|p|div)\s*/?>|&#(?:1[03]|x0?[aAdD]);|%0[aAdD]"
_SEP = rf"(?:\s|{_BREAK}|\|)"
_SEP_RE = _LazyRx(_SEP)
# key lines after a BEGIN line: chunks of 8 or more, then a last short line that ends the key
_LINES_RE = _LazyRx(rf"(?:{_SEP}*[A-Za-z0-9+/=]{{8,}})*"
                    rf"(?:{_SEP}*[A-Za-z0-9+/]{{1,7}}(?:={{1,2}}|(?={_SEP}*(?:$|-----|[\"']))))?")
_HEADER_RE = _LazyRx(r"[A-Za-z][A-Za-z0-9-]{1,30}: ")   # an armor header line: Proc-Type:, Version:, Comment:
_VALUE_MAX = 1024
# the end of an armor value, by the kind of line break before its header (a `<b>` or `|` in a value is text)
_VALUE_ENDS = {"lf": _LazyRx(r"[\n\r]"), "esc": _LazyRx(r"\\+(?:[nrt]|u000[aAdD])|[\n\r]"),
               "html": _LazyRx(r"</?(?i:br|p|div)\s*/?>|[\n\r]"), "ent": _LazyRx(r"&#(?:1[03]|x0?[aAdD]);|[\n\r]"),
               "pct": _LazyRx(r"%0[aAdD]|[\n\r]"), "pipe": _LazyRx(r" \| |[\n\r]"),
               "": _LazyRx(rf"{_BREAK}| \| |\s")}   # no line break yet (a key joined with spaces): one word
_HEX = frozenset("0123456789abcdefABCDEF")
_CHUNK_RE = _LazyRx(rf"{_SEP}*([A-Za-z0-9+/=]{{1,64}})")
# what may follow key material of under 64 characters: the end, a `-----` line, a quote, or a last short line
_AFTER_RE = _LazyRx(rf"{_SEP}*(?:[A-Za-z0-9+/]{{1,7}}={{0,2}}{_SEP}*)?(?:$|-----|[\"'])")
_TAIL_RE = _LazyRx(r"(?i)KEY(?: BLOCK)?-----")
_TAIL_MAX = 128     # the token tail of core.py (no GitLab prefix)


def tail_end(text: str, end: int) -> int:
    """Where the token tail of core.py stops after a private key: before a `-----BEGIN` (#252). It takes a token
    glued to the END line, as on next, but never the BEGIN line of a next key, which the overlap step would then
    drop. The window holds a whole `-----BEGIN` that starts inside the tail."""
    m = _BEGIN_RE.search(text, end, end + _TAIL_MAX + 10)
    return len(text) if m is None else m.start()


def _kind(sep: str) -> str:
    c = sep[0]
    return ("lf" if c in "\n\r" else "esc" if c == "\\" else "html" if c == "<" else "ent" if c == "&"
            else "pct" if c == "%" else "pipe" if c == "|" else "")


def _lead_end(text: str, pos: int, hi: int, memo: dict) -> int:
    """The end of the separators and armor header lines after a BEGIN line, not past hi (the end of the field in a
    record). An armor value runs to the next line break of the kind before its header, at most _VALUE_MAX characters.
    memo holds the end for each (position, kind) that a scan passed: an armor value can hold a later BEGIN line, and
    its scan stops where an earlier one went on. So all scans of one text read each line once: linear."""
    p, kind, seen = pos, "", []
    while p < hi:
        if (p, kind) in memo:
            p = memo[p, kind]
            break
        seen.append((p, kind))
        m = _SEP_RE.match(text, p, hi)
        if m is not None:
            k = _kind(m.group())
            kind = k or kind
            p = m.end()
            continue
        m = _HEADER_RE.match(text, p, hi)
        if m is None:
            break
        e = _VALUE_ENDS[kind].search(text, m.end(), min(hi, m.end() + _VALUE_MAX))
        if e is None:
            if m.end() + _VALUE_MAX < hi:
                break   # a value over the limit: no armor line
            p = hi
            break
        p = e.start()
    for k in seen:
        memo[k] = p
    return p


def _material(text: str, p: int, hi: int) -> bool:
    """Key material at p, after the lead of a BEGIN line: base64 lines of 8 characters or more, read up to 64
    characters, at least 40, not all hex digits, with an upper and a lower case letter and a digit, `+` or `/`. Under
    64 characters, only the end, a `-----` line, a quote or a last short line may follow. So a hash, a name (also
    with a version digit) or prose after a header in a document is no key body (#252)."""
    got = ""
    while len(got) < 64:
        c = _CHUNK_RE.match(text, p, hi)
        if c is None or len(c.group(1)) < 8:
            break
        got, p = got + c.group(1), c.end()
    return (len(got) >= 40 and not _HEX.issuperset(got) and any(x.isupper() for x in got)
            and any(x.islower() for x in got) and any(x.isdigit() or x in "+/" for x in got)
            and (len(got) >= 64 or _AFTER_RE.match(text, p, hi) is not None))


def _split(text: str, pieces: list, quote: int, at: int, end: int) -> None:
    """Ends the last piece after its last `"` and starts a piece there, up to `end`: the next JSON string, whose leaf
    then gets the key at `at`. If the text before the BEGIN line makes that piece a placeholder (example, your_key),
    it is a piece of its own, so the check drops it and not the key (Gate B round 3, #252)."""
    a = pieces[-1][1] = quote + 1
    if text[a:at].strip() and looks_like_placeholder(text[a:end]) and not looks_like_placeholder(text[at:end]):
        pieces.append([a, at])
        a = at
    pieces.append([a, end])


def _joined(rx, text: str, lo: int, hi: int):
    """The regex's matches in text[lo:hi], cut into pieces at the BEGIN line of a next private key that has key
    material after it. The regex ends a body cut short at the next key's BEGIN line: from that line a piece goes on
    to the end of the regex's match from there, or over that key's lines when the regex matches nothing there, so
    another finding before it (a password between the keys) keeps the next key masked. A BEGIN line inside a match
    starts a piece only after a `"` (its own JSON string, see _split). So a list of BEGIN lines stays one finding.
    The union of the pieces holds the union of the regex's matches. Each BEGIN line is tried once, and the leads
    share one memo (_lead_end): linear in the text, beside the regex's own matches."""
    pieces: list = []
    memo: dict = {}
    pos = lo
    quote, scanned = -1, lo     # the last `"` in the last piece, read up to `scanned`; -1: none
    for m in rx.finditer(text, lo, hi):
        if pieces and m.start() < pieces[-1][1]:
            # a match from a BEGIN line inside a piece that the piece did not take over: it joins the piece, or after
            # a `"` it starts one there (its own JSON string)
            last = pieces[-1]
            if m.end() <= last[1]:
                continue
            q = text.rfind('"', max(scanned, last[0]), m.start())
            quote, scanned = (q if q >= 0 else quote), max(scanned, m.start())
            if quote >= 0:
                _split(text, pieces, quote, m.start(), m.end())
                quote = -1
            else:
                last[1] = m.end()
        else:
            for a, e in pieces:
                if e > a:
                    yield _Span(text, a, e)
            pieces = [[m.start(), m.end()]]
            quote = -1
        while True:
            last = pieces[-1]
            h = _PRIVATE_RE.search(text, max(pos, last[0] + 1), last[1])
            if h is None:
                break
            q = text.rfind('"', max(scanned, last[0]), h.start())
            quote, scanned = (q if q >= 0 else quote), max(scanned, h.start())
            pos = h.end()
            at_end = h.end() == last[1]
            if not (at_end or quote >= 0):
                continue
            lead = _lead_end(text, h.end(), hi, memo)
            if not _material(text, lead, hi):
                continue
            nxt = rx.match(text, h.start(), hi)
            if nxt is not None:
                end = max(nxt.end(), last[1]) if at_end else last[1]
            elif at_end:    # a key cut short after the match: its key lines, which the body rules no longer take
                end = _LINES_RE.match(text, lead, hi).end()
            else:
                end = last[1]
            if quote >= 0:
                _split(text, pieces, quote, h.start(), end)
            else:   # its own piece: a placeholder word in the lines of a cut key B drops B, not the key before it
                pieces.append([h.start(), end])
                last[1] = h.start()
            quote = -1
            if nxt is None:     # then none from a later BEGIN line either: [\s\S-] takes any text
                break
    for a, e in pieces:
        if e > a:
            yield _Span(text, a, e)


def pem_matches(regex, text: str):
    """The private-key matches of the text (#252)."""
    rx = regex._for(text) if hasattr(regex, "_for") else regex
    if not in_record(text):
        yield from _joined(rx, text, 0, len(text))
        return
    tail = None
    for tail in _TAIL_RE.finditer(text):
        pass
    last = tail.start() if tail is not None else -1   # the regex needs a KEY----- 64 characters after the header
    pos = 0
    while True:
        b = _BEGIN_RE.search(text, pos)
        if b is None:
            return
        fe = field_end(text, b.start())
        done = b.start()
        for m in _joined(rx, text, b.start(), fe):
            done = m.end()
            yield m
        # a key cut short in its field, that the regex reads on into a later field (as on the whole text): up to the
        # end of its field. Each later private-key header of the field fails too, so the first one is enough. It may
        # be the BEGIN line the last match ends on (a body under 16 characters): then its body goes on from there
        h = next((h for h in _PRIVATE_RE.finditer(text, max(b.start(), done - _HEADER_MAX), fe) if h.end() >= done),
                 None)
        if h is not None and last >= h.end() + 64:
            yield _Span(text, max(h.start(), done), fe)
        pos = fe
