"""The checks that let the scan skip a rule before its regex runs: a keyword of the rule in the text, or the literal
that every match of the rule starts with. They never change a finding; they only spare regexes that cannot match.

The literal of a rule is worked out once, when the rules load (core._ranked writes it into Rule.prefix): a scan only
reads it. 448 of 923 rules have no keyword, and 367 of those start with a literal of 3 characters or more (ghp_, xox,
sk-); a text without it cannot hold a match (2026-11-02: no finding changed in 2,553 texts, a short text took 16 %
less time). Only the built-in rules that run as one regex over the text take part, never a rule of your own."""
from __future__ import annotations

import contextlib
import functools
import contextvars
import hashlib
import json
import re
import threading
import time
from pathlib import Path

from . import registry as _registry

MIN = 3
NONE = ("", False)
LITERAL_MATCHERS = ("", "regex", "digest")   # the matchers whose every hit holds the literals of the regex


def any_keyword(keywords: tuple, low: str, known: dict) -> bool:
    """Whether the lower-case text holds one of the keywords. Each keyword is searched once per text: a search runs
    over the whole text, and the same keyword gates several rules."""
    for k in keywords:
        hit = known.get(k)
        if hit is None:
            hit = known[k] = k in low
        if hit:
            return True
    return False


# the literal of each built-in pattern, worked out ahead (scripts/gen_leading_literals.py): parsing 920 patterns took
# ~20 ms of each hook process (netcup, 2026-11-03). The key is a hash of the flags and the pattern, so a changed pattern
# misses and is parsed as before; tests/test_leading_literals.py recomputes every entry
LITERALS_FILE = Path(__file__).parent / "rules" / "leading_literals.json"


def literal_key(pattern: str, flags: int) -> str:
    return hashlib.sha256(f"{int(flags)}\n{pattern}".encode("utf-8", "surrogatepass")).hexdigest()[:24]


def _read_literals() -> dict:
    try:
        return json.loads(LITERALS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


# read once at import (26 KB, under 1 ms): a scan then writes no module state (tests/test_scan_context.py)
_LITERALS = _read_literals()


def _known() -> dict:
    return _LITERALS


def leading_literal(regex, matcher: str, keywords: tuple, source: str) -> tuple:
    """(literal, ignore_case) that every match of the regex starts with, or NONE: the leading literal characters of
    the pattern, at least MIN. NONE for a rule with keywords (they gate it already), a rule of your own, a rule that
    does not run as one regex, and a pattern the parser cannot read (never a lost hit). The Digest matcher reads a
    list whose response its regex names, so the literals of the regex hold for it too."""
    pattern = getattr(regex, "pattern", None)
    if keywords or source == "user" or matcher not in LITERAL_MATCHERS or not isinstance(pattern, str):
        return NONE
    hit = _known().get(literal_key(pattern, regex.flags))
    if isinstance(hit, list) and len(hit) in (2, 3, 4) and isinstance(hit[0], str):
        return (hit[0], bool(hit[1])) if hit[0] else NONE
    return parsed_literal(regex)


def parsed_literal(regex) -> tuple:
    """leading_literal by parsing the pattern: the reference of the file and the way for a pattern it lacks."""
    pattern = regex.pattern
    try:
        try:
            import re._parser as parser
        except ImportError:            # Python before 3.11
            import sre_parse as parser
        lit = []
        for op, av in parser.parse(pattern, regex.flags):
            if op is not parser.LITERAL:
                break
            lit.append(chr(av))
    except Exception:  # noqa: BLE001
        return NONE
    return ("".join(lit), bool(regex.flags & re.IGNORECASE)) if len(lit) >= MIN else NONE


# --------------------------------------------------------------------------- required literals --
# A rule with no keyword, no leading literal and no context gate ran its regex over every text: 58 rules, a third of the
# time of a Slack-shaped response on the reference host (2026-11-03). Most of them still need one of a few literals
# somewhere in each match (%40, the password label words, x-amz-security-token). In an ASCII text str.lower() folds as
# re.IGNORECASE does, so a text whose lower case holds none of them cannot hold a match; any other text runs the rule
# (dotless i and long s fold to i and s only under the regex)
_MAX_ALTS, _MAX_CLASS, _MIN_LEN = 64, 4, 3
# a rule that gets no such literal gets one of 1 character or more if the pattern names one (`@` of an e-mail address,
# `::` of an IPv6 address): 15 of the 21 rules that ran on every text (#324)
_SHORT = (256, 1)      # (most alternatives, shortest literal)
_SHORT_COUNT = 16      # a short gate of more literals than this spares little
_LIMITS = (_MAX_ALTS, _MIN_LEN)


def _parser():
    try:
        import re._constants as constants
        import re._parser as parser
    except ImportError:            # Python before 3.11
        import sre_constants as constants
        import sre_parse as parser
    return parser, constants


def _alternatives(items, C, repeats, lim=_LIMITS) -> set | None:
    """Every string an all-literal piece can be, or None when it is not all-literal (a class of at most _MAX_CLASS
    literals counts). `lim`: (most alternatives, shortest literal)."""
    cur = {""}
    for op, av in items:
        if op is C.LITERAL:
            cur = {c + chr(av) for c in cur}
        elif op is C.IN:
            if len(av) > _MAX_CLASS or any(o is not C.LITERAL for o, _ in av):
                return None
            cur = {c + chr(v) for c in cur for _, v in av}
        elif op is C.AT:
            continue
        elif op is C.SUBPATTERN:
            sub = _alternatives(av[3], C, repeats, lim)
            if sub is None:
                return None
            cur = {c + x for c in cur for x in sub}
        elif op is C.BRANCH:
            alts: set = set()
            for b in av[1]:
                sub = _alternatives(b, C, repeats, lim)
                if sub is None:
                    return None
                alts |= sub
            cur = {c + x for c in cur for x in alts}
        elif op in repeats and av[0] == av[1] and av[0] >= 1:
            sub = _alternatives(av[2], C, repeats, lim)
            if sub is None:
                return None
            for _ in range(av[0]):
                cur = {c + x for c in cur for x in sub}
        else:
            return None
        if len(cur) > lim[0]:
            return None
    return cur


def _strong(x: str, lim=_LIMITS) -> bool:
    """A literal rare enough to gate on: 3 characters, or 2 that are not ASCII (密码, 암호)."""
    return len(x) >= lim[1] or (len(x) >= 2 and not x.isascii())


def _required(items, C, repeats, lim=_LIMITS) -> set | None:
    """A set of strings one of which every match contains, or None. A zero-width item continues a literal run; the
    content of a positive lookaround stands in the text too."""
    cands: list = []
    run = {""}

    def flush():
        nonlocal run
        if run != {""}:
            cands.append(set(run))
        run = {""}

    for op, av in items:
        alts = _alternatives([(op, av)], C, repeats, lim)
        if alts is not None:
            new = {c + x for c in run for x in alts}
            if len(new) <= lim[0]:
                run = new
                continue
        if op is C.AT or op is C.ASSERT_NOT:
            continue
        if op is C.ASSERT:
            s = _required(av[1], C, repeats, lim)
            if s:
                cands.append(s)
            continue
        flush()
        s = None
        if op is C.SUBPATTERN:
            s = _required(av[3], C, repeats, lim)
        elif op is C.BRANCH:
            parts = [_required(b, C, repeats, lim) for b in av[1]]
            s = set().union(*parts) if all(parts) else None
        elif op in repeats:
            s = _required(av[2], C, repeats, lim) if av[0] >= 1 else None
        elif op is getattr(C, "ATOMIC_GROUP", object()):
            s = _required(av, C, repeats, lim)
        if s:
            cands.append(s)
    flush()
    usable = [s for s in cands if s and len(s) <= lim[0] and all(_strong(x, lim) for x in s)]
    return max(usable, key=lambda s: (min(len(x) for x in s), -len(s))) if usable else None


def _folds_to_ascii(ch: str) -> bool:
    """Whether re.IGNORECASE matches this non-ASCII character against an ASCII one (long s and s, Kelvin and k)."""
    return any(re.fullmatch(re.escape(ch), a, re.IGNORECASE) for a in "abcdefghijklmnopqrstuvwxyz")


def parsed_required(regex, lim=_LIMITS) -> tuple:
    """required_literals by parsing the pattern: the reference of the file and the way for a pattern it lacks."""
    parser, C = _parser()
    repeats = tuple(getattr(C, n) for n in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT") if hasattr(C, n))
    try:
        found = _required(parser.parse(regex.pattern, regex.flags), C, repeats, lim)
    except Exception:  # noqa: BLE001 - a pattern the parser cannot read gets no gate
        return ()
    if not found or any(_folds_to_ascii(ch) for x in found for ch in x if not ch.isascii()):
        return ()
    return tuple(sorted({x.lower() for x in found}))


def parsed_short(regex) -> tuple:
    """short_literals by parsing the pattern: the literals of _SHORT, at most _SHORT_COUNT of them, else ()."""
    got = parsed_required(regex, _SHORT)
    return got if len(got) <= _SHORT_COUNT else ()


def required_literals(rule, source: str) -> tuple:
    """The literals one of which every match of the rule holds, lower case, or (): only for a built-in rule that runs as
    one regex and has no other gate (a keyword, a leading literal or a context word that it needs)."""
    regex, pattern = rule.regex, getattr(rule.regex, "pattern", None)
    gated = rule.keywords or rule.prefix[0] or (rule.context and (rule.require_context or rule.score < 0.5))
    if gated or source == "user" or rule.matcher not in LITERAL_MATCHERS or not isinstance(pattern, str):
        return ()
    hit = _known().get(literal_key(pattern, regex.flags))
    if isinstance(hit, list) and len(hit) in (3, 4) and isinstance(hit[2], list):
        return tuple(hit[2])
    return parsed_required(regex)


def short_literals(rule, source: str) -> tuple:
    """The short literals of a rule that required_literals gives nothing (#324), or (). Apart from `need`: the fast tier
    of the session audit reads `need` as anchors, where a literal such as `.` or `:` would stand on every line."""
    regex, pattern = rule.regex, getattr(rule.regex, "pattern", None)
    gated = rule.keywords or rule.prefix[0] or rule.need or (
        rule.context and (rule.require_context or rule.score < 0.5))
    if gated or source == "user" or rule.matcher not in LITERAL_MATCHERS or not isinstance(pattern, str):
        return ()
    hit = _known().get(literal_key(pattern, regex.flags))
    if isinstance(hit, list) and len(hit) == 4 and isinstance(hit[3], list):
        return tuple(hit[3])
    return parsed_short(regex)


def lacks_required(need: tuple, text: str, low: str) -> bool:
    """The text cannot hold a match of a rule that needs one of `need`: it is ASCII and its lower case holds none."""
    return bool(need) and text.isascii() and not any(x in low for x in need)


def lacks_prefix(prefix: tuple, text: str, low: str) -> bool:
    """The rule's literal is not in the text, so its regex cannot match."""
    need, icase = prefix
    return bool(need) and (need.lower() not in low if icase else need not in text)


# ------------------------------------------------------------------------------- the rules of a response --
# findings_by_leaf scans each record of a response apart, and each scan walked all 920 rules with their keyword and
# literal checks. A rule whose keyword, literal and required literals occur nowhere in the whole response cannot fire in
# any of its records (each check is a substring test, so it holds for the joined text): the response decides once, and
# each record scan walks only the rules left (a fifth of the time of a Slack-shaped response on the reference host,
# 2026-11-03). Only for that exact text object: the cleaned copy and a nested scan take every rule
_RESPONSE: contextvars.ContextVar = contextvars.ContextVar("maisecrets_response_rules", default=None)


def response_rules(text: str):
    """The rules in scan order for this text of a response scan, or None (then every rule)."""
    got = _RESPONSE.get()
    return got[1] if got is not None and got[0] is text else None


@contextlib.contextmanager
def with_response_rules(text: str, order: tuple):
    token = _RESPONSE.set((text, order))
    try:
        yield
    finally:
        _RESPONSE.reset(token)


@functools.lru_cache(maxsize=8192)
def _trigrams(word: str) -> frozenset:
    return frozenset(word[i:i + 3] for i in range(len(word) - 2))


class _Grams(dict):
    """A dict of `word in low`, answered first by the three-letter pieces of `low`: a word with a piece the text lacks
    cannot be in it. A response holds a few of the 553 keywords, and a search of the whole text for each of them was
    most of the time of rules_for."""

    def __init__(self, low: str) -> None:
        super().__init__()
        self.low = low
        self.grams = {low[i:i + 3] for i in range(len(low) - 2)}

    def __missing__(self, word: str) -> bool:
        hit = self[word] = (len(word) < 3 or _trigrams(word) <= self.grams) and word in self.low
        return hit


# the rules that fire without a context word in the tool channel (core.CARD_ALONE_IN_TOOL is this set)
CARD_ALONE_IN_TOOL = frozenset({"credit-card"})


# ------------------------------------------------------------------------------- the word pass --
# The rule loop asked each rule's keywords, literal and required literals of the text: some 450 searches of a log line
# (#324). One pass finds which of all those gate words stand in the text, and the rules whose gates they pass are kept
# per set of found words. The loop still asks each gate, so the pass only spares the rules a gate would refuse
WORDS_SHORT = 4096   # up to this length any scan takes the pass; above it only a scan of every rule (core._scan_steps)
# found sets kept per detector; at the cap the lists start again. 32,000 log lines of 16 systems gave 1,185 sets
# (1.8 MB); 2,048 sets of random gate words held 12 to 25 MB
WORDS_KEPT = 2048
_WORDS_CHUNK = 65536  # a long text is read in pieces of this many characters, with a look at the deadline after each


class _Words:
    """One set of words and which of them stand in a string: a word stands only where its first three letters do."""
    __slots__ = ("short", "by_gram", "grams")

    def __init__(self, words) -> None:
        self.short = tuple(sorted(w for w in words if len(w) < 3))   # asked one by one
        by: dict = {}
        for w in words:
            if len(w) >= 3:
                by.setdefault(tuple(w[:3]), []).append(w)
        self.by_gram = {k: tuple(v) for k, v in by.items()}
        self.grams = frozenset(self.by_gram)

    def found(self, s: str, until) -> frozenset | None:
        """The words that stand in s, or None when the deadline `until` passed: it is asked before the pass, after each
        piece and between the searches of the whole string."""
        if until is not None and time.monotonic() > until:
            return None
        got = [w for w in self.short if w in s]
        n, grams = len(s), self.grams
        if n <= _WORDS_CHUNK:
            seen = grams.intersection(zip(s, s[1:], s[2:]))
        else:
            seen = set()
            for pos in range(0, n, _WORDS_CHUNK):
                if until is not None and time.monotonic() > until:
                    return None
                piece = s[pos:pos + _WORDS_CHUNK + 2]
                seen |= grams.intersection(zip(piece, piece[1:], piece[2:]))
        by = self.by_gram
        for g in seen:
            if until is not None and time.monotonic() > until:
                return None
            got += [w for w in by[g] if w in s]
        if until is not None and time.monotonic() > until:
            return None
        return frozenset(got)


class WordIndex:
    """The gate words of a scan order, and per set of words found in a text the rules of the order that pass their
    keyword, literal and required-literal gates. The steps that are no rule and the rules of your own always stay."""
    __slots__ = ("order", "low", "case", "lists", "shared", "_lock")

    def __init__(self, order) -> None:
        self.order = order
        low, case = set(), set()
        for rule in order:
            # a rule of your own keeps its own questions, as in _Vocab
            if not hasattr(rule, "keywords") or _registry.runs_after_personal(rule):
                continue
            low.update(k for k in rule.keywords or () if k)
            need, icase = rule.prefix or NONE
            if need:
                (low if icase else case).add(need.lower() if icase else need)
            low.update(x for x in rule.need or rule.short_need if x)
        self.low, self.case = _Words(low), _Words(case)
        self.lists: dict = {}    # (words in the lower case, words in the text, ASCII) -> the rules
        self.shared: dict = {}   # one tuple for each list of rules: many found sets give the same list
        self._lock = threading.Lock()   # a new list goes in whole: threads never hold more than WORDS_KEPT

    def rules(self, text: str, low: str, until=None) -> tuple | None:
        """The rules of the order for this text, or None when the deadline passed during the pass."""
        a = self.low.found(low, until)
        b = None if a is None else self.case.found(text, until)
        if b is None:
            return None
        key = (a, b, text.isascii())
        got = self.lists.get(key)
        if got is None:
            ids = self._passing(a, b, key[2])
            with self._lock:
                if len(self.lists) >= WORDS_KEPT:
                    self.lists.clear()
                    self.shared.clear()
                got = self.shared.get(ids)
                if got is None:
                    got = self.shared[ids] = tuple(self.order[i] for i in ids)
                self.lists[key] = got
        return got

    def _passing(self, in_low: frozenset, in_text: frozenset, ascii_: bool) -> tuple:
        """The gates of core._scan_steps asked of the found words: a word is a substring of the text exactly when it
        is in the found set (a keyword or required literal of no character stands in every text)."""
        keep = []
        for i, rule in enumerate(self.order):
            if not hasattr(rule, "keywords") or _registry.runs_after_personal(rule):
                keep.append(i)
                continue
            if rule.keywords and not any(not k or k in in_low for k in rule.keywords):
                continue
            need, icase = rule.prefix or NONE
            if need and (need.lower() not in in_low if icase else need not in in_text):
                continue
            lits = rule.need or rule.short_need
            if lits and ascii_ and not any(not x or x in in_low for x in lits):
                continue
            keep.append(i)
        return tuple(keep)


def word_order(det, order: tuple, text: str, low: str, until=None) -> tuple | None:
    """The rules of `order` (the detector's whole scan order) whose gates the words of the text pass, or None when the
    deadline `until` passed (the loop then stops at its first rule, as before). The index is built once per detector
    and order: a detector of another configuration has its own rules and so its own index."""
    got = det._word_index
    if got[0] is not order:
        got = det._word_index = (order, WordIndex(order))
    return got[1].rules(text, low, until)


def rules_for(order: tuple, joined: str, low: str) -> tuple:
    """The rules of `order` that can fire somewhere in `joined` (its lower case is `low`); the steps that are no rule
    (the personal data, the terms, the imported values) stay in their place."""
    known = _Grams(low)
    out = []
    for rule in order:
        if not hasattr(rule, "keywords"):
            out.append(rule)
            continue
        if rule.keywords and not any(known[k] for k in rule.keywords):
            continue
        need, icase = rule.prefix or NONE
        if need and (not known[need.lower()] if icase else need not in joined):
            continue
        lits = rule.need or getattr(rule, "short_need", ())
        if lits and joined.isascii() and not any(known[x] for x in lits):
            continue
        out.append(rule)
    return tuple(out)


# ------------------------------------------------------------------------------- the lines of prefixes.txt --
_PREFIX_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.:/-")


def prefix_line(line: str) -> tuple[str, str] | None:
    """(id, regex) of one line of rules/prefixes.txt, or None for a comment or an empty line. The short form
    `id  PREFIX  REST` names the literal prefix apart (4 characters or more, no regex syntax): the token starts at
    the prefix only when no token character stands before it (or an escaped \\n, \\r, \\t of a JSON string), and it
    ends where no token character follows. The long form `id  regex` writes all of that itself."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    parts = line.split(None, 2)
    if len(parts) == 3 and len(parts[1]) >= 4 and _PREFIX_CHARS.issuperset(parts[1]):
        p = re.escape(parts[1])
        return parts[0], f"{p}(?:(?<![A-Za-z0-9_-]{p})|(?<=\\\\[nrt]{p})){parts[2]}(?![A-Za-z0-9_-])"
    rule_id, regex = line.split(None, 1)
    return rule_id, regex.strip()


# ------------------------------------------------------------------------------- the gates of a long text --
# The rule loop asks each rule's gate words of the text: a keyword in the lower case, the rule's literal, a context word
# as a whole word. Each question was a search of the whole text: on 1 MB the gates were 11 % of the scan (#129). For a
# long text one search of a tree of all the gate words of the rule order (and one of the text for the literals that
# keep their case) answers each question; the required literals keep their own check, it is cheap. A word stands in
# the text exactly when it starts the longest gate word that the tree finds at some place. A short text asks as
# before: the tree costs more there than it saves. A scan of chosen rules (`enabled`) asks as before too
GATES_MIN = 131072   # below it the first compile of the tree in a hook process costs more than it saves
_BOUND = frozenset("abcdefghijklmnopqrstuvwxyz0123456789äöüß")   # core._has_context_word


def _trie(words) -> str:
    """One regex of the words as a tree: at each place it matches the longest of them that stands there."""
    tree: dict = {}
    for w in words:
        node = tree
        for ch in w:
            node = node.setdefault(ch, {})
        node[""] = {}

    def emit(node: dict) -> str:
        alts = [re.escape(ch) + emit(sub) for ch, sub in sorted(node.items()) if ch]
        if not alts:
            return ""
        body = alts[0] if len(alts) == 1 else "(?:" + "|".join(alts) + ")"
        if "" in node:      # a word ends here: the longer ones first, then this one
            return ("(?:" + body + ")" if len(alts) == 1 else body) + "?"
        return body
    return emit(tree)


class _Vocab:
    """The gate words of a rule order: those searched in the lower case (keywords, literals without case, context
    words) and the literals with case."""
    __slots__ = ("low", "case", "context", "_rx")

    def __init__(self, order) -> None:
        low, case, context = set(), set(), set()
        for rule in order:
            # a rule of your own keeps its own questions: its words can be of any shape (one letter 64 times on a
            # text of that letter cost the pass 39 times the questions, codex review); the built-in words are known
            if not hasattr(rule, "keywords") or _registry.runs_after_personal(rule):
                continue
            low.update(k for k in rule.keywords or () if k)
            need, icase = rule.prefix or NONE
            if need:
                (low if icase else case).add(need.lower() if icase else need)
            context.update(c for c in rule.context or () if c)
        low |= context
        # a word longer than _WORD_MAX stays outside (each gate asks it as before): the tree is built by recursion
        # per letter, and a rule of your own may name a keyword of any length (codex review)
        low, case, context = ({w for w in x if len(w) <= _WORD_MAX} for x in (low, case, context))
        self.low, self.case, self.context = frozenset(low), frozenset(case), frozenset(context)
        self._rx = None

    def finders(self) -> tuple:
        if self._rx is None:
            self._rx = tuple(re.compile(_trie(w)) if w else None for w in (self.low, self.case))
        return self._rx


_WORD_MAX = 64   # the longest gate word in the tree; a built-in gate word has at most 48 characters
_DENSE = 16      # more places than one per this many characters: the pass gives up, each gate asks as before
_SLACK = 256     # the places a piece may hold beyond that before it counts as dense
DENSE = "dense"  # what _found gives for a dense text
_CHUNK = 65536   # the pass looks at the deadline after each piece of this many characters


def _found(rx, s: str, words: frozenset, context: frozenset, until) -> tuple | None:
    """(the words that stand in s, the context words that stand there as a whole word); None when the deadline
    `until` (time.monotonic) passed during the pass; DENSE when gate words stand at more than one place per _DENSE
    characters of a piece (a text of one letter or of one gate word: each place costs Python, the questions run in C;
    codex review). The text is searched in pieces: a word that starts in a piece is matched to its end (the search
    may read past the piece by the longest word)."""
    seen: set = set()
    whole: set = set()
    if rx is None:
        return seen, whole
    longest = max(map(len, words))
    pos, n, search = 0, len(s), rx.search
    while pos < n:
        if until is not None and time.monotonic() > until:
            return None
        stop = min(n, pos + _CHUNK)
        pos = _found_in(search, s, pos, stop, min(n, stop + longest), words, context, seen, whole)
        if pos < 0:
            return DENSE
    if until is not None and time.monotonic() > until:
        return None             # also after the last piece (codex review)
    return seen, whole


def _found_in(search, s, pos, stop, end, words, context, seen, whole) -> int:
    """The places of the piece from pos to stop (each word read up to `end`); the next start, or -1 as soon as more
    than one place per _DENSE characters (and _SLACK more) stood since the start of the piece: a dense text stops the
    pass after a few hundred places, whatever its length (codex review)."""
    n, first, count = len(s), pos, 0
    while True:
        m = search(s, pos, end)
        if m is None or m.start() >= stop:
            return stop
        count += 1
        if count > (m.start() - first) // _DENSE + _SLACK:
            return -1
        p, w = m.start(), m.group()
        # each gate word that starts at p is a start of the longest one: the tree took the longest
        for i in range(1, len(w) + 1):
            x = w[:i]
            if x in words:
                seen.add(x)
                if (x in context and x not in whole and (p == 0 or s[p - 1] not in _BOUND)
                        and (p + i >= n or s[p + i] not in _BOUND)):
                    whole.add(x)
        pos = p + 1
        if pos >= stop:
            return stop


class Gates:
    """The answers of the gates of the rule loop for one long text (core._scan_steps)."""
    __slots__ = ("vocab", "in_low", "in_text", "whole", "keywords")

    def __init__(self, vocab: _Vocab, low_found: tuple, text_found: tuple) -> None:
        self.vocab = vocab
        self.in_low, self.whole = low_found
        # None: the text was dense with literals that keep their case; each of them is asked as before
        self.in_text = None if text_found is DENSE else text_found[0]
        # the map that any_keyword reads: a keyword outside it is searched as before
        self.keywords = {w: w in self.in_low for w in vocab.low}

    def lacks_prefix(self, prefix: tuple, text: str, low: str) -> bool:
        """lacks_prefix, answered from the pass."""
        need, icase = prefix
        if not need:
            return False
        if icase:
            w = need.lower()
            return w not in self.in_low if w in self.vocab.low else w not in low
        return need not in self.in_text if self.in_text is not None and need in self.vocab.case else need not in text

    def has_context_word(self, context: tuple, low: str, ask) -> bool:
        """core._has_context_word, answered from the pass; `ask` for a context word outside the gate words."""
        if not context or not all(c in self.vocab.context for c in context):
            return ask(low, context)
        return any(c in self.whole for c in context)


def gates(det, order, text: str, low: str, until=None):
    """The Gates of a text of GATES_MIN characters and more, else None (each gate asks the text): also None when the
    deadline `until` passed before, during or after the pass, so the loop stops at its first rule as before. `order`
    is the detector's whole scan order: its gate words are built and compiled once per detector (a word outside them,
    of a caller's own rule, is asked as before)."""
    if len(text) < GATES_MIN or (until is not None and time.monotonic() > until):
        return None
    got = det._gate_words
    if got[0] is not order:
        got = det._gate_words = (order, _Vocab(order))
    vocab = got[1]
    rx_low, rx_case = vocab.finders()
    if until is not None and time.monotonic() > until:
        return None             # the first compile of a process took 30 to 40 ms (Gate B)
    low_found = _found(rx_low, low, vocab.low, vocab.context, until)
    if low_found is None or low_found is DENSE:
        return None             # past the deadline, or dense with gate words: each gate asks as before
    # a text dense only with literals that keep their case (1 MB of `A`, a gate `AAAA`) keeps the lower-case answers
    text_found = _found(rx_case, text, vocab.case, frozenset(), until)
    return None if text_found is None else Gates(vocab, low_found, text_found)
