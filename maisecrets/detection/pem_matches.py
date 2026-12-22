"""The match objects of scan() other than re.Match, and the matcher of the private-key rule (#252).

The vendored private-key regex ends a key body at the first KEY----- after it. After a key cut short (a BEGIN line,
no END line) that is the BEGIN line of the next key: the match took that header, and the next key's body was never
matched. pem_matches() keeps each match of the regex and only makes it longer: over the next key, when the match
ends at that key's BEGIN line. In a text each span holds the span of the regex alone. In a record scan of
findings_by_leaf each field is read alone, as a scan of that string alone reads it: a match never takes a later
field, and so never hides a finding there. Moved out of core.py (its size limit)."""
from __future__ import annotations

import re

from .lazy_regex import LazyRx as _LazyRx
from .text_index import field_end, in_record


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
_PRIVATE_RE = _LazyRx(r"(?i)-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----")
_TAIL_RE = _LazyRx(r"(?i)KEY(?: BLOCK)?-----")
_BODY_RE = _LazyRx(r"(?:\s|\\[nrt])*(?:Proc-Type:|[A-Za-z0-9+/=]{16})")   # key material after a BEGIN line
_TOKEN_CHAR_RE = _LazyRx(r"[A-Za-z0-9_\-]")   # as core._TOKEN_CHAR_RE


def _cut_before(text: str, lo: int, b: int):
    """Where the piece before a key's BEGIN line at `b` ends: at `b` after a character that ends a token, before an
    escaped `\\n` (`\\r`, `\\t`), which stays whole in a JSON text. Else None. core.py runs a SECRET on over token
    characters: a piece that ended in the `n` of `\\n` took the next key's `-----BEGIN`, and that kept the next key
    out (Gate A of #252)."""
    if b - 1 > lo and not _TOKEN_CHAR_RE.match(text, b - 1):
        return b
    if b - 2 > lo and text[b - 2] == "\\" and text[b - 1] in "nrt":
        return b - 2
    return None


def _joined(rx, text: str, lo: int, hi: int):
    """The regex's matches in text[lo:hi], cut into pieces at the BEGIN line of a next private key where the regex
    matches from it too. The regex ends a body cut short at the next key's BEGIN line: from that line a piece goes on
    to the end of that key, so another finding before it (a password between the keys) or a JSON string border keeps
    the next key masked. A BEGIN line inside a match starts a piece only after a `"` (a next JSON string, whose leaf
    then gets it) and before key material, so a list of BEGIN lines stays one finding. No piece takes more of a match
    than the regex, except past the BEGIN line the match ends on. Each BEGIN line is tried once: linear."""
    pieces: list = []
    pos = lo
    quoted = False      # a `"` in the last piece before the BEGIN line looked at
    for m in rx.finditer(text, lo, hi):
        if pieces and m.start() < pieces[-1][1]:
            # a match from a BEGIN line inside a piece that the piece did not take over: it joins the piece
            if m.end() <= pieces[-1][1]:
                continue
            pieces[-1][1] = m.end()
        else:
            for a, e in pieces:
                yield _Span(text, a, e)
            pieces = [[m.start(), m.end()]]
            quoted = False
        while True:
            last = pieces[-1]
            h = _PRIVATE_RE.search(text, max(pos, last[0] + 1), last[1])
            if h is None:
                break
            quoted = quoted or text.find('"', max(pos, last[0]), h.start()) >= 0
            pos = h.end()
            at_end = h.end() == last[1]
            if not (at_end or quoted and _BODY_RE.match(text, h.end())):
                continue
            nxt = rx.match(text, h.start(), hi)
            if nxt is None:     # then none from a later BEGIN line either: [\s\S-] takes any text
                break
            end = max(last[1], nxt.end()) if at_end else last[1]
            t = _cut_before(text, last[0], h.start())
            if t is None:
                last[1] = end
            else:
                last[1] = t
                pieces.append([t, end])
                quoted = False
    for a, e in pieces:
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
        # end of its field. Each later private-key header of the field fails too, so the first one is enough
        h = _PRIVATE_RE.search(text, done, fe)
        if h is not None and last >= h.end() + 64:
            yield _Span(text, h.start(), fe)
        pos = fe
