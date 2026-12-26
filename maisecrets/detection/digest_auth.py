"""The response of an HTTP Digest credential (RFC 7616 3.4) after an Authorization or Proxy-Authorization label: the
rule auth-scheme-digest-response (#282). The response is a hash of the password, so it opens an offline guess of it; the
nonce, cnonce, opaque, uri and username stay text.

The list is read parameter by parameter from the word Digest. A response inside a quoted value (uri="/x?response=..")
is no parameter. The list ends at the end of its header or field: a line break that continues no header, the closing
quote of the value that holds the header (JSON, a quoted string), or a text that starts no parameter (a second label).
A quote of a parameter has the backslashes of its level: none in a header line, one in a JSON value, three in JSON
inside JSON; one with fewer ends the field. Each list is read once, and a list read is not read again from inside it:
linear in the text.

The response is 32, 40, 64 or 128 hex digits: MD5, SHA-1, SHA-256 or SHA-512-256, SHA-512. SHA-1 is no algorithm of
RFC 7616, but some servers send it, and the list after the label leaves no other reading. A shorter, longer or not hex
value is none. The filter words-not-token of the Bearer value does not apply: a hash has no words."""
from __future__ import annotations

from .lazy_regex import LazyRx as _LazyRx
from .own_rules import AUTH_LABEL

_DIGEST_RE = _LazyRx(r"(?<![\w-])(?ai:digest)[ \t]+")
# the label right before the word Digest, and the quote that opens the value
_LABEL_END_RE = _LazyRx(AUTH_LABEL + r"(\\?)([\"'`])?\Z")
_LOOKBACK = 96   # the longest label with its blanks: HTTP_PROXY_AUTHORIZATION, a HAR "value" key
_PARAM_RE = _LazyRx(r"([A-Za-z0-9_-]+)[ \t]*=[ \t]*")
_QUOTE_RE = _LazyRx(r"(\\*)\"")
_TOKEN_RE = _LazyRx(r"[^\s,\"'`\\]*")
# a comma, a continued header line (a line break and a blank, also escaped in JSON text), or both
_BREAK = r"(?:\r?\n|\\r\\n|\\n)(?:[ \t]|\\t)+"
_SEP_RE = _LazyRx(r"[ \t]*(?:,[ \t]*(?:" + _BREAK + r")?|" + _BREAK + r"(?:,[ \t]*)?)")
_HEX_RE = _LazyRx(r"[0-9A-Fa-f]+")
HEX_LENGTHS = frozenset((32, 40, 64, 128))


class _Hit:
    """A match object of the response: group 0 and group 1 are the value."""
    __slots__ = ("_a", "_b", "_text")

    def __init__(self, text: str, a: int, b: int) -> None:
        self._text, self._a, self._b = text, a, b

    def group(self, i: int = 0) -> str:
        return self._text[self._a:self._b]

    def start(self, i: int = 0) -> int:
        return self._a

    def end(self, i: int = 0) -> int:
        return self._b


def matches(text: str):
    """The response of each Digest list after a label in the text."""
    done = 0
    for d in _DIGEST_RE.finditer(text):
        if d.start() < done:
            continue   # inside the list before: a quoted value, never a parameter
        label = _LABEL_END_RE.search(text, max(0, d.start() - _LOOKBACK), d.start())
        if label is None:
            continue
        quote = label.group(2)
        # the backslashes of a parameter's quote: 2n+1 inside a value quoted with n, unknown in a header line
        level = 2 * len(label.group(1)) + 1 if quote == '"' else 0 if quote else None
        span, done = _response(text, d.end(), level, -1 if quote != '"' else len(label.group(1)))
        if span is not None:
            yield _Hit(text, *span)


def _response(text: str, i: int, level, outer: int) -> tuple:
    """((start, end) of the response or None, the end of what was read) for the list that starts at i."""
    while True:
        p = _PARAM_RE.match(text, i)
        if p is None:
            return None, i
        j = p.end()
        q = _QUOTE_RE.match(text, j)
        if q is not None:
            n = len(q.group(1))
            if level is None and n > outer:
                level = n
            if n != level:
                return None, j   # the end of the field (fewer backslashes) or no parameter
            a = q.end()
            b = _closing(text, a, level)
            if b < 0:
                return None, a
            end = b + level + 1
        else:
            a, b = j, _TOKEN_RE.match(text, j).end()
            end = b
        if p.group(1).lower() == "response":
            ok = b - a in HEX_LENGTHS and _HEX_RE.fullmatch(text, a, b) is not None
            return ((a, b) if ok else None), end
        s = _SEP_RE.match(text, end)
        if s is None:
            return None, end
        i = s.end()


def _closing(text: str, a: int, level: int) -> int:
    """The start of the backslashes before the quote that closes a quoted value opened at a, or -1: a line break, the
    end of the text or a quote with fewer backslashes (the end of the field) comes first. A quote with more is an
    escaped quote inside the value."""
    pos = a
    while True:
        j = text.find('"', pos)
        if j < 0 or text.find("\n", pos, j) >= 0:
            return -1
        k = j
        while k > pos and text[k - 1] == "\\":
            k -= 1
        n = j - k
        if n == level:
            return k
        if n < level:
            return -1
        pos = j + 1
