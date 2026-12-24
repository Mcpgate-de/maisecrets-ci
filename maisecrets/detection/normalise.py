"""A cleaned copy of a tool result for the detector, with a map back to the original.

A value the model reads can be split or disguised by what a terminal or a renderer hides: an ANSI colour code or a
zero-width space inside a token, an HTML entity, fullwidth letters, or a base64 or hex run around it. Each stage
removes or decodes one of them. Markdown bold around a label (`**Password:** <value>`) hides the label from
the label rules; the emphasis stage drops its stars.
The copy keeps, per character, the range of the original it came from, so a span
found in the copy redacts the true text, with whatever was hidden inside it. A value found in a decoded run takes the
whole run.

Only the tool channel uses it (detect.scan with channel "tool"): a typed prompt keeps its decisions. Bounded: a text
longer than MAX_TEXT is not cleaned, a run longer than MAX_RUN is not decoded (a whole file, an image), at most
MAX_CANDIDATES runs that decode to text or gzip and MAX_DECODED bytes of them per text. In one_gzip_pool (a record scan:
leaves.findings_by_leaf) the gzip output of all its texts shares one pool (#116). The bounds count work, not
time: a time slice (20 ms until 0.6.24) let a busy machine skip a run, and the key it held reached the model (1 of
503,860 fingerprint lines, under load). The work is linear in the text: under MAX_TEXT, 1 MB of runs costs about 25 ms
of CPU with or without it.

Adapted from a public fork of maisecrets (Apache License 2.0, see NOTICE). Changed: six stages (no carriage return,
gutter, escape or unwrap stage), one module, a budget per call. The standard library only.
"""
from __future__ import annotations

import base64
import binascii
import contextlib
import contextvars
import html
import re
import zlib

from .text_index import field_end, field_start, in_record

# entities first: `&#8203;` and `&#27;[1m` written as entities become a zero-width character and an ANSI code that the
# next stages remove (`&#27;` by _ESCAPE_ENTITIES: html.unescape drops it)
STAGES = ("unfold", "entity", "ansi", "invisible", "fullwidth", "emphasis", "decode")

# RFC 6350 3.2: a line break and one space or tab continue the line before it. Inside a vCard (BEGIN:VCARD to
# END:VCARD) the copy joins the parts, so the vCard rules read the whole property and the mask covers both parts. The
# indent of BEGIN:VCARD (a vCard in YAML or a heredoc) is part of each line. A binary property (PHOTO, LOGO, SOUND,
# KEY, ENCODING=b) stays folded: its base64 holds no field, and joined it is one more run to decode
_VCARD_BEGIN_RE = re.compile(r"(?im)^([ \t]*)BEGIN:VCARD[ \t]*\r?$")
_VCARD_END_RE = re.compile(r"(?im)^([ \t]*)END:VCARD[ \t]*\r?$")
_BINARY_PROP_RE = re.compile(r"(?i)[ \t]*(?:[a-z0-9-]{1,64}\.)?(?:PHOTO|LOGO|SOUND|KEY)[;:]"
                             r"|[^:\n]{0,200};ENCODING=(?:b|base64)[;:]")

# an OSC (ESC ] ... BEL, or ESC and a backslash) is removed only within one line, in every text; the record scan is the
# reason: it writes each field on a line, and across lines an OSC took the fields between an opening and a closing one
# out of the cleaned copy (#199). Unclosed on its line, its payload stays in the copy, as the model reads it
_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b\r\n]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")
# zero-width and format characters a terminal does not show: soft hyphen, zero-width space and joiners, direction
# marks and embeddings, word joiner and invisible operators, byte order mark. Tag characters and variation selectors
# leave every tool result before the detector (hooks.strip_hidden)
_INVISIBLE_RE = re.compile("[­​-‏‪-‮⁠-⁤⁦-⁩﻿]")
_ENTITY_RE = re.compile(r"&(?:#\d{1,7}|#[xX][0-9a-fA-F]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});")
_FULLWIDTH_RE = re.compile("[！-～]")
# a label in Markdown bold: **Label:** value, **Label**: value, __Label:__ value. The copy keeps the label and its colon
# without the stars, so every label rule reads the value after it. `__` needs a capital first and a colon, never `=`:
# __version__ = "1.2", __all__: list are Python names
_EMPHASIS_RE = re.compile(r"(?<![*\w])\*\*([^\W\d_][^*\n:]{0,48}?)(?:(:)\*\*(?=[ \t])|\*\*(?=[ \t]{0,3}[:=]))"
                          r"|(?<![_\w])__([A-ZÀ-Þ][^_*\n:]{0,48}?)(?:(:)__(?=[ \t])|__(?=[ \t]{0,3}:[ \t]))")

MIN_B64 = 24
MIN_HEX = 32
MAX_RUN = 16_384            # encoded characters
MAX_DECODED = 65_536        # bytes per text, over every run and depth: the copy scan reads at most this much more
MAX_CANDIDATES = 64         # runs per text
MAX_TEXT = 1_000_000        # characters: a larger text is not decoded (its offset map alone would cost more)
MAX_DEPTH = 2
# a record scan decodes each record with its own Budget, so a gzip run in base64 expanded to MAX_DECODED in each record:
# 100 records of 140 characters cost 5.5 s (#116). In one_gzip_pool a gzip run may inflate GZIP_OWN bytes per encoded
# character of its own; more comes from one pool of MAX_DECODED bytes for all texts. A record that empties the pool
# leaves a later gzip run its own part: a key file inflates to about one byte per encoded character (a service-account
# JSON: 1.06), but text that compresses more than 4:1 is read only to that point. Plain base64 shares nothing
GZIP_OWN = 4
_POOL: contextvars.ContextVar = contextvars.ContextVar("maisecrets_gzip_pool", default=None)
PRINTABLE = 0.9

# a run of the base64 alphabets (standard and URL-safe) with its padding; hex is a subset and is told apart in _bytes.
# The padding counts toward MIN_B64: 16 bytes are 22 characters and "==". A run starts after no run character, or
# after one "=" that follows a name or ":" (KEY=<run>, KEY:=<run>, an unquoted .env line, #113); after "==" or at a
# text start after "=" it does not start
RUN_RE = re.compile(r"(?:(?<![A-Za-z0-9+/=_-])|(?<=[A-Za-z0-9_:]=))[A-Za-z0-9+/_-]{%d,}={0,2}"
                    r"(?![A-Za-z0-9+/=_-])" % (MIN_B64 - 2))
_HEX_RE = re.compile(r"(?:[0-9a-fA-F]{2})+")


class Normalised:
    """The cleaned text; starts[i] and ends[i] are the original range of its character i (None: unchanged).
    before_decode: (source, text, starts, ends) of the same run just before the decode stage, or None."""
    __slots__ = ("text", "starts", "ends", "before_decode")

    def __init__(self, text: str, starts=None, ends=None, before_decode=None):
        self.text, self.starts, self.ends, self.before_decode = text, starts, ends, before_decode

    def span(self, a: int, b: int) -> tuple:
        """The original range under the cleaned span [a, b), b > a."""
        if self.starts is None:
            return a, b
        return self.starts[a], self.ends[b - 1]


def _sub(text: str, rx, repl, stop=None):
    """text with every match replaced by repl(match), and per output character its range in text; None: no change.
    stop(): no further match is looked at once it returns True."""
    out: list = []
    starts: list = []
    ends: list = []
    pos = 0
    for m in rx.finditer(text):
        if stop is not None and stop():
            break
        a, b = m.span()
        new = repl(m)
        if new == m.group(0):
            continue
        out.append(text[pos:a])
        starts.extend(range(pos, a))
        ends.extend(range(pos + 1, a + 1))
        out.append(new)
        starts.extend([a] * len(new))
        ends.extend([b] * len(new))
        pos = b
    if not out:
        return None
    out.append(text[pos:])
    starts.extend(range(pos, len(text)))
    ends.extend(range(pos + 1, len(text) + 1))
    return "".join(out), starts, ends


def _apply_cuts(text: str, cut: list):
    """text with each (a, b, rep) of cut, in order and apart, replaced by rep; per output character its range in text.
    A one-character rep takes the range of what it replaces."""
    out: list = []
    starts: list = []
    ends: list = []
    pos = 0
    for a, b, rep in cut:
        out.append(text[pos:a])
        starts.extend(range(pos, a))
        ends.extend(range(pos + 1, a + 1))
        if rep:
            out.append(rep)
            starts.append(a)
            ends.append(b)
        pos = b
    out.append(text[pos:])
    starts.extend(range(pos, len(text)))
    ends.extend(range(pos + 1, len(text) + 1))
    return "".join(out), starts, ends


def _drop_stars(text: str):
    """text without the stars of each bold label; the label and the rest keep their own ranges. Inside a line the
    opening stars become one space, so a value before the next bold label ends there (**Full name:** Dana Okafor
    **Role:** reviewer: the name rules join words with one space only)."""
    cut = []
    for m in _EMPHASIS_RE.finditer(text):
        g = 1 if m.group(1) is not None else 3
        a = m.start()
        cut.append((a, m.start(g), " " if a and text[a - 1] != "\n" else ""))
        cut.append((m.end(g) + (1 if m.group(g + 1) else 0), m.end(), ""))
    return _apply_cuts(text, cut) if cut else None


def _unfold(text: str):
    """text with the folded lines of each vCard joined: the line break and the one space or tab after the indent of
    BEGIN:VCARD go, each other character keeps its range. None: no folded line."""
    cut: list = []
    done = 0
    for b in _VCARD_BEGIN_RE.finditer(text):
        if b.start() < done:
            continue
        indent = b.group(1)
        k = len(indent)
        # the END:VCARD at the indent of its BEGIN: a folded line that starts with END:VCARD continues a value
        # a card opened in one field of a record ends with that field: an unclosed one folded the indented lines of
        # every later field into it (Gate B of #199, #204)
        limit = field_end(text, b.start()) if in_record(text) else len(text)
        e = next((x for x in _VCARD_END_RE.finditer(text, b.end(), limit) if x.group(1) == indent), None)
        done = e.start() if e else limit
        binary = False
        nl = text.find("\n", b.end(), done)
        while nl >= 0:
            line = nl + 1
            if line + k < done and text[line + k] in " \t" and text.startswith(indent, line):
                if not binary:
                    cut.append((nl - 1 if text[nl - 1] == "\r" else nl, line + k + 1, ""))
            else:
                binary = bool(_BINARY_PROP_RE.match(text, line))
            nl = text.find("\n", line, done)
    return _apply_cuts(text, cut) if cut else None


_ESCAPE_ENTITIES = frozenset({"&#27;", "&#027;", "&#x1b;", "&#x1B;", "&#X1b;", "&#X1B;"})


def _entity(m) -> str:
    if m.group(0) in _ESCAPE_ENTITIES:
        return "\x1b"   # html.unescape drops this control character; the ANSI stage removes the code it starts
    got = html.unescape(m.group(0))
    return got if len(got) == 1 else m.group(0)


class Budget:
    """What one text may still spend on decoding: candidates and decoded bytes. No clock: the copy must be the same
    on a busy machine. gz: a gzip run that is inflated (depth > 1) took bytes, its own and its output (#263).
    missed: the index of the first run of the text (cur, counted at the top) in which a run of text was refused or not
    looked at, or None (noted only where it can lead to a cut, _notes_missed). nogz: the same text read without the
    gzip runs it would inflate (_first_missed_without_gzip)."""
    __slots__ = ("candidates", "decoded", "gz", "missed", "nogz", "cur")

    def __init__(self, nogz: bool = False) -> None:
        self.candidates = MAX_CANDIDATES
        self.decoded = MAX_DECODED
        self.gz = False
        self.missed = None
        self.nogz = nogz
        self.cur = 0

    def spent(self) -> bool:
        return self.candidates <= 0 or self.decoded <= 0

    def take(self, n_bytes: int) -> bool:
        if self.candidates <= 0 or n_bytes > self.decoded:
            return False
        self.candidates -= 1
        self.decoded -= n_bytes
        return True

    def give_back(self, n_bytes: int) -> None:
        self.candidates += 1
        self.decoded += n_bytes

    def take_gzip(self, n_bytes: int) -> bool:
        """take() for the output of an inflate: its bytes, no candidate. The run took one already, with its base64 or
        hex bytes; a second one made a few small gzip runs use up the candidates of a later run of text (#263)."""
        if n_bytes > self.decoded:
            return False
        self.decoded -= n_bytes
        return True


def _bytes(run: str):
    if len(run) >= MIN_HEX and _HEX_RE.fullmatch(run):
        return bytes.fromhex(run)
    if len(run) < MIN_B64:
        return None
    body = run.rstrip("=")
    if ("+" in body or "/" in body) and ("-" in body or "_" in body):
        return None   # two alphabets mixed: an identifier or a path, not an encoding
    if len(body) % 4 == 1:
        return None
    try:
        return base64.b64decode(body.replace("-", "+").replace("_", "/") + "=" * (-len(body) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def _text(raw: bytes):
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not s:
        return None
    good = sum(1 for c in s if c.isprintable() or c in "\t\n\r")
    return s if good >= PRINTABLE * len(s) else None


@contextlib.contextmanager
def one_gzip_pool(size: int = MAX_DECODED):
    """The texts normalised inside share one pool of `size` bytes for the gzip output above GZIP_OWN per encoded
    character. Nested: the outer pool holds. pool_cuts() counts the gzip runs read only in part: an inflate a limit
    ended or never let start, or bytes after the first member (#214). The decode stage of a text (not a record scan)
    counts one more for a run of text that its gzip pushed out (#263, _stage). The field budgets of a record scan
    (findings_by_leaf) do not: no caller withholds on its cuts (#116)."""
    if _POOL.get() is not None:
        yield
        return
    # the pool, its cuts, the output of each run, read again, the inflates (_inflate_once)
    token = _POOL.set([size, 0, {}, False, {}])
    try:
        yield
    finally:
        _POOL.reset(token)


@contextlib.contextmanager
def read_again():
    """Inside a pool: a gzip run the pool inflated gives that output again, with no inflate and no charge. The last step
    of a record scan reads a string again (#245); a new inflate there made the pool bound of #116 hold no more."""
    pool = _POOL.get()
    if pool is None:
        yield
        return
    held, pool[3] = pool[3], True
    try:
        yield
    finally:
        pool[3] = held


def pool_cuts() -> int:
    """How many gzip runs the current pool cut short (0 outside a pool): a text read only in part. The result hook
    withholds such a text (#119), a record scan reads it to that point."""
    pool = _POOL.get()
    return 0 if pool is None else pool[1]


_PIECE = 4   # input bytes per inflate step; deflate makes at most 1032 bytes of one input byte


def _member_follows(rest: bytes) -> bool:
    """Whether anything but zero padding follows the first gzip member: a further member, or bytes that no inflate
    reads (a value there would reach the model unread, Gate B of #214)."""
    return bool(rest.lstrip(b"\x00"))


def _inflate(raw: bytes, cap: int):
    """(the gzip output up to cap or None when the stream is broken, the bytes inflated, whether the stream ended
    within the cap, whether another gzip member follows: only the first is inflated, #214). A broken stream is inflated
    again in small pieces, so a stream that breaks late (a wrong trailer) counts the work before the break; the output
    of the piece that breaks is lost, and counts at its most (deflate gives at most 1032 bytes per input byte; one
    more for the bits zlib holds). So a broken stream is inflated twice and counted once."""
    try:
        whole = zlib.decompressobj(16 + zlib.MAX_WBITS)
        got = whole.decompress(raw, cap)
        return got, len(got), whole.eof, whole.eof and _member_follows(whole.unused_data)
    except zlib.error:
        pass
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = bytearray()
    i, tail = 0, b""
    try:
        while (tail or i < len(raw)) and not d.eof and len(out) < cap:
            out += d.decompress(tail + raw[i:i + _PIECE], cap - len(out))
            i += _PIECE
            tail = d.unconsumed_tail
    except zlib.error:
        return None, len(out) + min(cap - len(out), (_PIECE + 1) * 1032), False, False
    return bytes(out), len(out), d.eof, d.eof and _member_follows(d.unused_data)


def _inflate_once(raw: bytes, cap: int, pool):
    """_inflate(raw, cap), from the pool's longest inflate of the same bytes whenever that output decides the answer
    for the new cap exactly: the late rules scan a hinted string again (#250). zlib runs again after a smaller first
    cap, and for a stream that breaks within the cap (no output to keep). The caller charges and counts it as an
    inflate, so what is withheld and what each scan decodes stay as before; only zlib's work is not done twice."""
    memo = None if pool is None else pool[4]
    got = None if memo is None else memo.get(raw)
    if got is not None:
        out, done, more = got
        if done and cap >= len(out):
            return out, len(out), True, more
        if cap <= len(out):
            return out[:cap], cap, False, False   # zlib fills its cap when more output follows
    res = _inflate(raw, cap)
    if memo is not None and res[0] is not None and (raw not in memo or len(res[0]) >= len(memo[raw][0])):
        memo[raw] = (res[0], res[2], res[3])
    return res


def _gunzip(raw: bytes, budget: Budget, own: int):
    if raw[:2] != b"\x1f\x8b":
        return None
    pool = _POOL.get()
    if pool is not None and pool[3] and raw in pool[2]:
        out = pool[2][raw]   # a prefix of an inflate is the inflate to that cap
        out = None if out is None or budget.candidates <= 0 else out[:max(0, budget.decoded)]
        return out if out is not None and budget.take_gzip(len(out)) else None
    cap = budget.decoded if pool is None else min(budget.decoded, own + pool[0])
    if budget.candidates <= 0 or cap <= 0:
        if pool is not None:
            pool[1] += 1   # a gzip run no limit lets inflate is a text read in part too (Gate B of #214)
        return None   # no candidate left after its own: not inflated, as before take_gzip (#263)
    out, n, done, more = _inflate_once(raw, cap, pool)
    if pool is not None:   # the work, also of a broken stream (its trailer fails after the inflate)
        pool[0] -= max(0, n - own)
        if out is not None and not done:
            pool[1] += 1   # the stream did not end: a limit ended it, or it is cut (base64 wrapped into lines, #214)
        elif out is not None and more:
            pool[1] += 1   # a further gzip member (cat a.gz b.gz) is not read: the text is read in part (#214)
        if raw not in pool[2] or len(out or b"") > len(pool[2][raw] or b""):
            pool[2][raw] = out
    if out is None or not budget.take_gzip(len(out)):
        return None
    return out


def _is_gzip_run(run: str) -> bool:
    """Whether a base64 or hex run starts with the gzip magic (1f 8b): base64 `H4sI`, hex `1f8b`."""
    return run.startswith("H4sI") or run[:4].lower() == "1f8b"


def _cut() -> None:
    """A gzip run that is not read in full: one cut of the current pool, if any (#214)."""
    pool = _POOL.get()
    if pool is not None:
        pool[1] += 1


def _notes_missed(budget: Budget) -> bool:
    """Whether a run of text that the budget refuses or does not look at is noted (#263). Read without gzip: always.
    Otherwise only inside a pool, after a gzip run was inflated, and while a candidate is left: past 64 runs a text is
    read in part, gzip or not (docs/KNOWN-GAPS.md), and no run after the last candidate is decoded for it."""
    if budget.missed is not None:
        return False
    return budget.nogz or (budget.candidates > 0 and budget.gz and _POOL.get() is not None)


def _note_missed(raw: bytes, budget: Budget) -> None:
    """A run the budget refused: missed if its bytes are text. Gzip bytes are no text (0x8b starts no UTF-8
    character)."""
    if _notes_missed(budget) and _text(raw) is not None:
        budget.missed = budget.cur


def _note_missed_after(text: str, pos: int, budget: Budget, index=None) -> None:
    """The runs at or after pos, which a spent budget does not look at: missed at the first one of text. index: the
    index of the first of them among the runs of the text (the top), else they lie inside the run budget.cur. A run
    over MAX_RUN is never decoded, with or without gzip; a gzip run there is a cut of its own (#214)."""
    if not _notes_missed(budget):
        return
    for k, m in enumerate(RUN_RE.finditer(text, pos)):
        raw = _bytes(m.group(0)) if len(m.group(0)) <= MAX_RUN else None
        if raw is not None and _text(raw) is not None:
            budget.missed = budget.cur if index is None else index + k
            return


def _first_missed_without_gzip(runs):
    """The index of the first run of runs (the runs of one text, in order) in which a run of text is missed when the
    gzip runs that would be inflated take nothing (no bytes, no candidate), or None. The caller compares it with the
    first run missed with gzip (#263, Gate B rounds 2 and 3)."""
    budget = Budget(nogz=True)
    for i, run in enumerate(runs):
        budget.cur = i
        decode_run(run, MAX_DEPTH, budget)
        if budget.missed is not None:
            return budget.missed
    return None


def decode_run(run: str, depth: int = MAX_DEPTH, budget=None):
    """The text a base64 or hex run encodes, with runs inside it decoded too while depth lasts; None: no text. Inside a
    pool, a gzip run that a bound keeps from being read in full is a cut (#214): too long, or no budget. A run of text
    that the budget refuses is noted as missed (Budget.missed); the caller of the text decides whether it is a cut
    (#263, _first_missed_without_gzip). Gzip inside a decoded run stays unread and is no cut: a Helm release secret
    (base64 of base64 gzip) would be withheld whole (Gate B round 3); its bytes are no gzip bytes of the budget (gz)."""
    budget = budget or Budget()
    if depth <= 0 or len(run) > MAX_RUN:
        if _is_gzip_run(run) and not budget.nogz:
            _cut()
        return None
    raw = _bytes(run)
    if raw is not None and budget.nogz and depth > 1 and raw[:2] == b"\x1f\x8b":
        return None   # read without gzip: a gzip run that would be inflated takes nothing
    if raw is None or not budget.take(len(raw)):
        if raw is not None and raw[:2] == b"\x1f\x8b":
            if not budget.nogz:
                _cut()
        elif raw is not None:
            _note_missed(raw, budget)
        return None
    if depth > 1:
        if raw[:2] == b"\x1f\x8b":
            budget.gz = True
        inner = _gunzip(raw, budget, GZIP_OWN * len(run))
        if inner is not None:
            return _text(inner)
    s = _text(raw)
    if s is None:
        # base64 or hex bytes that are no text and no gzip join no copy: they give back what they took, so 64 random
        # tokens of an .env file (KEY=<token>) do not use up the budget before a base64 key further down (#113). A gzip
        # run keeps its charge, also when its inflate was refused: its decompressed bytes cost the work
        if raw[:2] != b"\x1f\x8b":
            budget.give_back(len(raw))
        return None
    if depth <= 1:
        return s
    return _decode_text(s, depth - 1, budget)


def _decode_text(text: str, depth: int, budget: Budget) -> str:
    out: list = []
    pos = 0
    for m in RUN_RE.finditer(text):
        if budget.spent():
            _note_missed_after(text, m.start(), budget)
            break
        got = decode_run(m.group(0), depth, budget)
        if got is not None:
            out += [text[pos:m.start()], got]
            pos = m.end()
    return "".join(out) + text[pos:] if out else text


def _stage(name: str, text: str, field_of=None):
    """One stage as (text, starts, ends) relative to its input, or None when it changes nothing."""
    if name == "unfold":
        return _unfold(text) if "VCARD" in text.upper() else None
    if name == "ansi":
        return _sub(text, _ANSI_RE, lambda m: "") if "\x1b" in text else None
    if name == "invisible":
        return None if text.isascii() else _sub(text, _INVISIBLE_RE, lambda m: "")
    if name == "entity":
        return _sub(text, _ENTITY_RE, _entity) if "&" in text else None
    if name == "emphasis":
        if "**" not in text and "__" not in text:
            return None
        return _drop_stars(text)
    if name == "fullwidth":
        return None if text.isascii() else _sub(text, _FULLWIDTH_RE, lambda m: chr(ord(m.group(0)) - 0xFEE0))
    if name == "decode":
        if field_of is None:
            budget = Budget()
            looked = [0, 0]   # the end of the last run looked at, the runs looked at

            def one(m):
                looked[0] = m.end()
                budget.cur = looked[1]
                looked[1] += 1
                return decode_run(m.group(0), MAX_DEPTH, budget) or m.group(0)
            out = _sub(text, RUN_RE, one, budget.spent)
            if budget.spent():
                if any(_is_gzip_run(m.group(0)) for m in RUN_RE.finditer(text, looked[0])):
                    _cut()                    # a gzip run after the spent budget is not read (Gate B of #214)
                    return out
                _note_missed_after(text, looked[0], budget, looked[1])
            if budget.missed is not None:
                # a run of text missed with gzip: a cut if the read without gzip misses none, or misses its first run
                # of text later than the run after it; the run right before that edge stays unread (KNOWN-GAPS, #263)
                edge = _first_missed_without_gzip(m.group(0) for m in RUN_RE.finditer(text))
                if edge is None or budget.missed < edge - 1:
                    _cut()
            return out
        # a record scan: each field spends its own budget, as a scan of the field alone would (gateway review,
        # 2026-11-03: 70 hashes in one record kept a base64 secret in a later field from being decoded)
        # no #263 cut here: the result hook scans each string alone (docs/KNOWN-GAPS.md, #116)
        budgets: dict = {}

        def repl(m):
            key = field_of(m.start())
            if key not in budgets:
                budgets[key] = Budget()
            return decode_run(m.group(0), MAX_DEPTH, budgets[key]) or m.group(0)
        return _sub(text, RUN_RE, repl)
    raise ValueError(f"unknown normaliser stage {name!r}")


def _fields_of(text: str, starts):
    """A position of the current text -> the start of its field in `text` (the starts map leads back to it)."""
    return lambda p: field_start(text, starts[min(p, len(starts) - 1)] if starts else p)


def normalise(text: str, stages=STAGES) -> Normalised:
    """The text after the named stages, in the order of STAGES, with its map back to text. A text that no stage
    changes comes back as the same object."""
    unknown = set(stages) - set(STAGES)
    if unknown:
        raise ValueError(f"unknown normaliser stage {sorted(unknown)[0]!r}")
    if len(text) > MAX_TEXT:
        return Normalised(text)   # a larger text is scanned as it is: its offset map and a second scan cost too much
    cur = text
    starts = ends = None
    before = None
    # only while decode is the last stage: a stage after it would be missing from the state before it
    # and only for a str itself: a subclass may answer differently in a second run, which then decides
    # and only for a run with decode: the run without it (the second run of without_decode) keeps no state
    every_other = (STAGES[-1] == "decode" and "decode" in stages and type(text) is str
                   and all(s in stages for s in STAGES if s != "decode"))
    for name in STAGES:
        if name == "decode" and every_other:
            before = (text, cur, starts, ends)   # decode is the last stage: without_decode reads this
        if name not in stages:
            continue
        step = _stage(name, cur, _fields_of(text, starts) if name == "decode" and in_record(text) else None)
        if step is None:
            continue
        new, s, e = step
        if starts is None:
            starts, ends = s, e
        else:
            starts, ends = [starts[i] for i in s], [ends[j - 1] for j in e]
        cur = new
    return Normalised(cur, starts, ends, before)


def without_decode(text: str, full: Normalised):
    """The copy of text without the decode stage, or None when it equals text or the full copy. A decoded run replaces
    its encoding in the full copy, so a value that only the other stages show and a rule takes in its encoding
    (AUTH=<base64> in colour) is read in this copy (#113, Gate B)."""
    got = full.before_decode
    if got is not None and got[0] is text:   # the full run's state before decode: no second run of the stages
        # handed over once: the copy owns the offset maps, and a later call runs the stages again (codex review)
        full.before_decode = None
        plain = Normalised(got[1], got[2], got[3])
    else:
        plain = normalise(text, tuple(s for s in STAGES if s != "decode"))
    return None if plain.text is text or plain.text == full.text else plain


def decodes(line: str) -> bool:
    """Whether the decode stage changes the line: the second copy reads only such lines (a coloured log line without a
    run holds the hits of the full copy). A line with a gzip run counts without an inflate: the full copy inflated the
    run already, and a second inflate would take the run's own gzip part twice (#116, Gate A)."""
    for m in RUN_RE.finditer(line):
        raw = _bytes(m.group(0)) if len(m.group(0)) <= MAX_RUN else None
        if raw is not None and raw[:2] == b"\x1f\x8b":
            return True
    return normalise(line, ("decode",)).text is not line
