"""The redaction of a tool result or a prompt (#260): one discovery on the text as it came, one union, one
replacement from right to left.

Before, the hook found values on the text, then found them again on text it had already changed: the rule hits were
replaced first, then the values this session resolved, then each stored value found by its fingerprint, each as a
global replace in the order of its candidates. A replacement could destroy the evidence for a later one: a rule hit
inside `AUTH <user> <password>` (one stored value) cut the value and the user stayed in clear, and a shorter stored
value replaced first cut a longer one that held it (`X` before `X/otherpiece`).

Now every place is found on the text as it came: each rule hit, each form of a resolved value, each short resolved
value and resolved full name, and each stored value found by its fingerprint, at every place it stands. The places
that overlap make one component, and each component is replaced once. A component that a rule hit reaches beyond its
stored values becomes one new value; a component of stored values only gets their placeholders, as before. Each rule
hit inside a component is stored as its own entry as well, so a later result that holds it alone is masked. A value
this result stores is then masked at its other places outside every component, as the fingerprint search of the
release before found it there."""
from __future__ import annotations

import bisect
import dataclasses
import json
import re

from . import term_files, value_files, value_origin
from .tool_output import (_EXACT_MIN_LEN, _FINE_SPLIT_RE, _TOKEN_SPLIT_RE, _a_full_name, _candidates, _decoded,
                          _resolved_forms, _trusted_reference_spans)

_ALNUM = re.compile(r"[^\W_]")     # a letter or a digit
_WORD = re.compile(r"\w")
_BIG_COMPONENT = 64                # above this many places and hits, no per-hit union of the release before
_JOINED_MAX = 512                  # a joined value longer than this, and than twice its longest part, is split


@dataclasses.dataclass
class Place:
    """A stored value at one place of the text: its reference, the key to admit (a value found by its fingerprint),
    and whether a server gave it (a Sensitive Reference)."""
    start: int
    end: int
    ref: str
    key: str | None = None
    server: bool = False


class _Guard:
    """The kind and the id of each trusted reference (tool_output._trusted_reference_spans): sorted, disjoint, so
    one bisect tells whether a span touches one."""

    def __init__(self, text: str) -> None:
        self.spans = sorted(_trusted_reference_spans(text))
        self.starts = [a for a, _b in self.spans]

    def hits(self, a: int, b: int) -> bool:
        i = bisect.bisect_left(self.starts, b) - 1
        return i >= 0 and self.spans[i][1] > a

    def limit(self, a: int) -> int:
        """The end a span that starts at `a` must not pass to touch no trusted reference (`a` itself inside one)."""
        i = bisect.bisect_right(self.starts, a) - 1
        if i >= 0 and self.spans[i][1] > a:
            return a
        return self.starts[i + 1] if i + 1 < len(self.starts) else 1 << 62


def occurrences(text: str, needles, limit=None) -> list:
    """(start, needle) for each place of each needle in `text`, in the order of the places; at a place where several
    start, the longest one that may stand there: `limit(start)` is the end a needle at that start must not pass (a
    trusted reference, a component), and a shorter needle takes the place of a longer one that passes it (codex
    review of #260, round 8). The needle is the object from `needles`, not a copy out of the text.

    Up to 128 needles: a find per needle, the longest first, as the release before searched (Gate B of #260,
    round 7: below it the finds in C cost less than a walk or an automaton in Python, also on ordinary text); when
    their places pass twice the length of the text (`q`, `qq` ... on a run of `q`), the automaton. More: a walk
    through a tree of their characters from each place where one starts (_walk, the places by _starts); a walk that
    does more than 1 step per character read (a deep tree of branches, `ab`, `aab` ... on a long run of `a`, or
    the prefixes of a periodic text) gives way to the finds up to 512 needles, and above to an automaton that reads
    the text once (_by_automaton): it costs less than 512 finds. A pattern
    of the regular expression engine shaped as that tree took 1.8 s to build for 4,000 resolved values in each hook
    (round 6), and a table of starts tried each length at each place (round 7)."""
    needles = sorted({n for n in needles if n}, key=lambda n: (-len(n), n))
    out = _walk(text, needles, limit) if len(needles) > _FIND_EACH else None
    if out is None and len(needles) <= _FIND_MOST:
        out = _by_finds(text, needles, limit)
    return out if out is not None else _by_automaton(text, needles, limit)


_FIND_EACH = 128  # needles: up to here a find per needle
_FIND_MOST = 512  # needles: up to here a find per needle also after a walk that gave way; above, the automaton


def _by_finds(text: str, needles: list, limit=None):
    """occurrences() by a find per needle, the longest first; None when the places (and the characters compared at
    them / 64) pass twice the text."""
    best: dict = {}
    room = 2 * len(text) + 4096
    for n in needles:
        cost = 1 + len(n) // 64
        at = text.find(n)
        while at >= 0:
            room -= cost
            if room < 0:
                return None
            if at not in best and (limit is None or at + len(n) <= limit(at)):
                best[at] = n
            at = text.find(n, at + 1)
    return sorted(best.items())


def _walk(text: str, needles: list, limit=None):
    """occurrences() for more than 128 needles: a tree of the needles' characters in which each way without a branch
    is one literal, with the places in it where a needle ends. From each place whose first characters start a
    needle, the walk compares one literal per branch point (a literal it leaves halfway: a binary search over the
    ends in it). A place costs one step per branch point on the way of the longest prefix of a needle that the text
    follows there, also when no needle ends there; not one try per length of a needle with the same start (round 7:
    294 needles of one start and many lengths took 1.46 s), and not one step per needle that ends on the way (`a`,
    `aa`, `aaa` ...). None as soon as the steps pass 1 per character read (and 1,024): the caller then reads the
    text once with an automaton (Gate B, round 7: the prefixes of a periodic text, 4.7 s for 500 values on 400 kB in
    the walk, 0.05 s in the automaton)."""
    root: list = [None, {}]
    for n in needles:                               # a tree of literals, split where two needles part
        node, i = root, 0
        while i < len(n):
            edge = node[1].get(n[i])
            if edge is None:
                node[1][n[i]] = [n[i:], [None, {}]]
                node, i = node[1][n[i]][1], len(n)
                break
            lit = edge[0]
            if n.startswith(lit, i):
                node, i = edge[1], i + len(lit)
                continue
            j = 1
            while j < len(lit) and i + j < len(n) and lit[j] == n[i + j]:
                j += 1
            mid = [None, {lit[j]: [lit[j:], edge[1]]}]
            edge[0], edge[1] = lit[:j], mid
            node, i = mid, i + j
        node[0] = n                                 # the needle that ends here
    top: dict = {}
    todo = [(root[1], top)]                         # each way without a branch joined: (literal, ends, needles, next)
    while todo:
        src, dst = todo.pop()
        for ch, (lit, child) in src.items():
            parts, ends, names, size = [lit], [], [], len(lit)
            while True:
                if child[0] is not None:
                    ends.append(size)
                    names.append(child[0])
                if len(child[1]) != 1:
                    break
                (more, child), = child[1].values()
                parts.append(more)
                size += len(more)
            nxt: dict = {}
            dst[ch] = ("".join(parts), ends, names, nxt)
            todo.append((child[1], nxt))
    m = min(8, min(map(len, needles)))
    firsts = {n[:m] for n in needles}
    steps, out = 0, []                              # steps, and characters compared / 64
    for p in _starts(text, firsts, m):
        stop = len(text) if limit is None else min(len(text), limit(p))
        kids, at, best = top, p, None
        while at < stop:
            edge = kids.get(text[at])
            if edge is None:
                break
            lit, ends, names, kids = edge
            steps += 1 + len(lit) // 64
            whole = text.startswith(lit, at)
            if whole:
                k = len(ends)
            else:
                k, hi = 0, len(ends)                # the ends of the literal the text still follows
                while k < hi:
                    mid = (k + hi) // 2
                    if text.startswith(lit[:ends[mid]], at):
                        k = mid + 1
                    else:
                        hi = mid
            if k and at + ends[k - 1] > stop:       # and that end before the limit
                k = bisect.bisect_right(ends, stop - at, 0, k)
            if k:
                best = names[k - 1]
            if not whole:
                break
            at += len(lit)
        if steps > _WALK_STEPS * (p + 1024):        # more than a few steps per character read so far
            return None
        if best is not None:
            out.append((p, best))
    return out


_WALK_STEPS = 1  # steps per character read (and 1,024 characters) for the walk; above it the finds or the automaton


def _by_automaton(text: str, needles: list, limit=None) -> list:
    """occurrences() in one reading of the text, for any tree: the needles reversed in an automaton of Aho and
    Corasick, read over the text from its end. After a character, the state is the longest suffix of what was read
    that starts a reversed needle; its longest needle is the longest needle that starts at that place of the text,
    and the shorter ones follow by the links to the next shorter needle (for a limit)."""
    goto: list = [{}]
    term: list = [None]
    for n in needles:
        node = 0
        for ch in reversed(n):
            nxt = goto[node].get(ch)
            if nxt is None:
                goto.append({})
                term.append(None)
                nxt = len(goto) - 1
                goto[node][ch] = nxt
            node = nxt
        term[node] = n
    fail = [0] * len(goto)
    link = [0] * len(goto)                          # the longest proper suffix that is a needle
    order = list(goto[0].values())
    for node in order:                              # breadth first: a node after every shorter one
        for ch, child in goto[node].items():
            f = fail[node]
            while f and ch not in goto[f]:
                f = fail[f]
            back = goto[f].get(ch, 0) if node else 0
            fail[child] = back if back != child else 0
            link[child] = fail[child] if term[fail[child]] is not None else link[fail[child]]
            order.append(child)
    out: list = []
    state, last = 0, len(text) - 1
    for j in range(last, -1, -1):
        ch = text[j]
        while state and ch not in goto[state]:
            state = fail[state]
        state = goto[state].get(ch, 0)
        node = state if term[state] is not None else link[state]
        stop = len(text) if limit is None else limit(j)
        while node:
            if j + len(term[node]) <= stop:
                out.append((j, term[node]))
                break
            node = link[node]
    out.reverse()
    return out


_FEW_STARTS = 48       # distinct first characters of the needles: up to here a pattern finds the places faster


def _starts(text: str, firsts: set, m: int):
    """The places of `text` where one of `firsts` (each m characters) starts, in order. For a few of them the regular
    expression engine finds the places (1 MB: 0.01 s for 9, 0.07 s for 48); for more, a lookup at each place costs
    about the same for any number (0.08 s for 49 and 62). Gate B of #260, round 6: a lookup at each place made every
    long output slower."""
    if len(firsts) <= _FEW_STARTS:
        search = re.compile("|".join(sorted(map(re.escape, firsts)))).search
        found = search(text)
        while found is not None:
            yield found.start()
            found = search(text, found.start() + 1)
        return
    for p in range(len(text) - m + 1):
        if text[p:p + m] in firsts:
            yield p


def forms_of(resolved: list | None) -> dict:
    """{form: reference} of the values this session resolved; a form of two values keeps the first one's."""
    by_form: dict = {}
    for value, ref in resolved or []:
        for form in _resolved_forms(value):
            by_form.setdefault(form, ref)
    return by_form


def _plain(refs: str, leaks) -> str:
    """`refs` with the display part taken out of each reference whose display shows a value of this text (`leaks`):
    the display of an IP grown over a server value showed the server value. The release before found such a value
    again in the display, after the replacement."""
    from .placeholder import CLOSE, OPEN, REF_RE
    if ":" not in refs:
        return refs

    def one(m):
        d = m.group("display") or m.group("ldisplay")
        if d and leaks(d):
            return f"{OPEN}{m.group('type')}_{m.group('key')}{CLOSE}" if m.group("type") else \
                f"<{m.group('ltype')}_{m.group('lkey')}>"
        return m.group(0)
    return REF_RE.sub(one, refs)


def _bounded(text: str, a: int, b: int, inside, letter) -> bool:
    """No `letter` next to text[a:b], or the one next to it lies in a span that is replaced too (the release before
    replaced that span first, and its placeholder ends in a bracket)."""
    return ((a == 0 or not letter.match(text, a - 1) or inside(a - 1))
            and (b == len(text) or not letter.match(text, b) or inside(b)))


class _Cover:
    """Whether a position lies in one of the given spans: sorted, joined, one bisect."""

    def __init__(self, spans) -> None:
        joined: list = []
        for a, b in sorted(spans):
            if joined and a <= joined[-1][1]:
                joined[-1][1] = max(joined[-1][1], b)
            else:
                joined.append([a, b])
        self.spans = joined
        self.starts = [a for a, _b in joined]

    def __call__(self, p: int) -> bool:
        i = bisect.bisect_right(self.starts, p) - 1
        return i >= 0 and p < self.spans[i][1]


def places(text: str, vault, resolved: list | None, prompt: bool = False, hits: list = ()) -> list:
    """Every place of `text` that holds a stored value, found on the text as it came (sorted by start). `hits`: the
    rule hits, which bound a short value or a name next to them as the release before did."""
    guard = _Guard(text)
    found: list = []
    by_form = forms_of(resolved)
    for at, form in occurrences(text, by_form, guard.limit if guard.spans else None):   # touches no trusted reference
        ref = by_form[form]
        found.append(Place(at, at + len(form), ref, None, ref.startswith("\u27e6sref:")))
    inside = _Cover([(m.start, m.end) for m in hits] + [(p.start, p.end) for p in found])
    for value, ref in resolved or []:
        if _a_full_name(value, ref):
            # a name of two words or more in any case, as whole words: `joachim demo` is the stored Joachim Demo (#39)
            for m in re.finditer(re.escape(value), text, re.IGNORECASE):
                if (m.group(0) != value and _bounded(text, m.start(), m.end(), inside, _WORD)
                        and not guard.hits(m.start(), m.end())):
                    found.append(Place(m.start(), m.end(), ref, None, ref.startswith("\u27e6sref:")))
        elif value and len(value) < 4:
            # under 4 characters only where no letter or digit stands next to it: a plain substring replace of `a`
            # broke every word of the output (Codex review, 2026-09-28)
            at = text.find(value)
            while at >= 0:
                end = at + len(value)
                if _bounded(text, at, end, inside, _ALNUM) and not guard.hits(at, end):
                    found.append(Place(at, end, ref, None, ref.startswith("\u27e6sref:")))
                at = text.find(value, at + 1)
    found += _fingerprint_places(text, vault, prompt, guard)
    found.sort(key=lambda p: (p.start, -p.end))
    return found


def _tokens(text: str) -> list:
    """The tokens whose candidates the fingerprint search tries: a value with spaces or quotes survives no tokenizer;
    the rest of a KEY=value line does."""
    tokens = list(_TOKEN_SPLIT_RE.split(text))
    for line in text.splitlines():
        line = line.strip()
        tokens.append(line)
        for sep in ("=", ":"):
            if sep in line:
                tokens.append(line.split(sep, 1)[1].strip())
    return tokens


def _short(s: str, folds) -> bool:
    """Too short for the search: under 8 characters, also in its case fold for a name of two words (`Al Groß` folds
    to the 8 characters of a stored `Al Gross`)."""
    return len(s) < _EXACT_MIN_LEN and not (folds and " " in s and len(s.casefold()) >= _EXACT_MIN_LEN)


_HEX = set("0123456789abcdefABCDEF")


def _percent_decoded(token: str) -> tuple:
    """(the bytes of `token` with each %XX decoded, in either case, and the start in the token of each byte, plus the
    end of the token): a value is then found in it with one find, and its place in the token read back."""
    out = bytearray()
    at: list = []
    i = 0
    while i < len(token):
        c = token[i]
        if c == "%" and i + 2 < len(token) and token[i + 1] in _HEX and token[i + 2] in _HEX:
            out.append(int(token[i + 1:i + 3], 16))
            at.append(i)
            i += 3
            continue
        for b in c.encode("utf-8", "surrogatepass"):
            out.append(b)
            at.append(i)
        i += 1
    at.append(len(token))
    return bytes(out), at


class _Encodings:
    """The encoded copies in one token, worked out once for the token and not once per candidate: a token of many
    pieces made the search quadratic (codex review of #260, round 5)."""

    def __init__(self, token: str) -> None:
        self.token = token
        self.by_value: dict | None = None
        self.decoded: tuple = (b"", [0])

    def _build(self) -> None:
        token = self.token
        pieces = [token, token.rstrip(".,;:)")] + ([token.split("=", 1)[1]] if "=" in token else [])
        pieces += _FINE_SPLIT_RE.split(token)
        self.by_value = {}
        for p in sorted(set(pieces), key=len):      # the shortest JSON-escaped piece
            if "\\" in p:
                try:
                    self.by_value.setdefault(json.loads('"' + p + '"'), p)
                except ValueError:
                    pass
        for d in _decoded(token):
            self.by_value.setdefault(d, token.rstrip(".,;:)"))
        if "%" in token:
            self.decoded = _percent_decoded(token)

    def forms(self, cand: str) -> list:
        """The pieces of the token that are an encoded copy of `cand`: each percent-encoded one (Gate B of #260, round
        4: `?u=<v>&next=%2Fp%2F<v encoded>`), the JSON-escaped one, or the whole token as base64 or hex. Never the
        whole token: a line is a token too, and a copy that no piece showed masked the whole line (Gate B, round 4)."""
        if self.by_value is None:
            self._build()
        out = []
        data, at = self.decoded
        if data:
            want = cand.encode("utf-8", "surrogatepass")
            i = data.find(want)
            while i >= 0:
                a = at[i]
                b = at[i + len(want)]
                out.append(self.token[a:b])      # the plain value too: it stands in the text, and is masked anyway
                i = data.find(want, i + len(want))
        enc = self.by_value.get(cand)
        if enc is not None and enc != cand:
            out.append(enc)
        return out


def _fingerprint_places(text: str, vault, prompt: bool, guard: _Guard) -> list:
    """The places of the live stored values found by the keyed fingerprint of each token (no value is read from the
    store): every place of each, not only the token it was found in."""
    if vault is None:
        return []
    live = vault.live_fingerprints(prompt)   # a typed prompt does not hunt a quiet entry (Entry.quiet)
    if not live:
        return []
    folds = vault.live_folds(prompt)
    tokens = _tokens(text)
    raws: dict = {}
    seen: dict = {}            # candidate -> key: one fingerprint per candidate
    from .vault import Entry
    for token in tokens:
        if _short(token, folds):
            continue
        encodings = _Encodings(token)
        for cand in dict.fromkeys(_candidates(token)):      # each candidate once per token
            if _short(cand, folds):
                continue
            if cand not in seen:
                key = live.get(vault.fingerprint(cand)) if len(cand) >= _EXACT_MIN_LEN else None
                if key is None and folds and " " in cand:
                    key = folds.get(vault.fold_fingerprint(cand))    # a stored name of two words, in another case
                seen[cand] = key
            key = seen[cand]
            if key is None:
                continue
            # the encoded copy (base64, hex, URL, JSON escape) of the value in this token, also when the plain value
            # stands in the same token or elsewhere (Gate B of #260, rounds 2 and 3); the plain value is searched
            # where it stands
            ref = Entry.from_meta(vault._index["entries"][key]).ref
            for enc in encodings.forms(cand):
                raws.setdefault(enc, (key, ref))
            # the plain value where it stands; one that is absent from the text is found nowhere, at no scan of its
            # own (codex review of #260, round 6: a scan per distinct value was quadratic in their number)
            raws.setdefault(cand, (key, ref))
    out = []
    for at, raw in occurrences(text, raws, guard.limit if guard.spans else None):
        key, ref = raws[raw]
        out.append(Place(at, at + len(raw), ref, key))
    return out


def _import_rest(text: str, m, cover: list) -> list:
    """The parts of an import hit outside the stored spans `cover`, each a hit of the import when it holds a word
    character: an import only adds masking, and a stored value keeps its own placeholder, so one that resolves still
    resolves (as detect._term_rest for a span that a rule took)."""
    out, pos = [], m.start
    for a, b in sorted(cover) + [(m.end, m.end)]:
        words = [w.span() for w in _WORD.finditer(text, pos, min(a, m.end))]
        if words:
            # from its first to its last word character: the separators next to a stored value stay
            lo, hi = words[0][0], words[-1][1]
            out.append(dataclasses.replace(m, value=text[lo:hi], start=lo, end=hi))
        pos = max(pos, b)
    return out


def _dropped(text: str, m, inside: list) -> bool:
    """A rule hit inside a stored value: the value is masked whole by its own placeholder. A term that a stored value
    only equals stays a term (no word character between it and the edges of each value it is in): an address stored
    before the list named it kept its resolvable placeholder (Gate A, round 2)."""
    if not inside:
        return False
    return not (term_files.is_term_kind(m.kind) and not any(
        _WORD.search(text, a, m.start) or _WORD.search(text, m.end, b) for a, b in inside))


def _over_budget(m) -> bool:
    """Whether the note of a failed call counts the shown hit `m` that the store left without a key. Not a term and
    not an imported value: the budget applies to them too, but their list finds a repeat again, not only its format.
    Not a name a service gave that is never stored: the store never keeps it (Vault._reserve_many)."""
    from .detection.remote import is_never_stored_name
    return not (term_files.is_term_kind(m.kind) or value_files.is_import_kind(m.kind)
                or (m.type == "NAME" and m.kind.startswith("remote:") and is_never_stored_name(m.value)))


def _store_value(m) -> str:
    # a term goes into the store as its entity id (every spelling gets the entity's one placeholder, and the store
    # never holds the term); an imported value goes in as its import id and value id
    return (term_files.store_value(m.kind) if term_files.is_term_kind(m.kind)
            else value_files.store_value(m.kind) if value_files.is_import_kind(m.kind) else m.value)


def redact(text: str, matches: list, vault, session: str | None, resolved: list | None, *, prompt: bool = False,
           tool: bool = False, found_in: str = "", short_server: list = (), exact: bool = True,
           hit: dict | None = None, entries: list | None = None, values: list | None = None) -> tuple:
    """(text with each rule hit and each stored value replaced, the hits as they were replaced). `matches`: the rule
    hits (fixtures already out). `exact`: hunt the stored values too (resolved forms, fingerprints). `short_server`:
    (value, token) of the server values the exact redaction does not hunt; a rule hit that is one of them alone gets
    the token. Keys are minted in one vault transaction, under one budget for the result."""
    hit = {"n": 0} if hit is None else hit
    entries = [] if entries is None else entries
    values = [] if values is None else values
    seen = set(values)

    def add(v: str) -> None:       # a set beside the list: a membership test in the list was quadratic in the hits
        if v not in seen:
            seen.add(v)
            values.append(v)
    found = places(text, vault, resolved, prompt, matches) if exact and vault is not None else []
    by_start = [p.start for p in found]
    # the largest end of the places that start at or before each place, for the containment of a hit
    reach: list = []
    for p in found:
        reach.append(max(reach[-1], p.end) if reach else p.end)
    server_reach: list = []
    for p in found:
        server_reach.append(max(server_reach[-1] if server_reach else -1, p.end if p.server else -1))

    def within(m, ends) -> bool:
        i = bisect.bisect_right(by_start, m.start) - 1
        return i >= 0 and ends[i] >= m.end

    longest = max((p.end - p.start for p in found), default=0)

    def near(a: int, b: int) -> list:
        # the places that overlap [a, b): only those that start in [a - longest, b), found by bisect (a scan of every
        # place for each hit was quadratic, codex review of #260)
        lo, hi = bisect.bisect_left(by_start, a - longest), bisect.bisect_left(by_start, b)
        return [found[i] for i in range(lo, hi) if found[i].end > a]

    hits: list = []
    for m in matches:
        if found and value_files.is_import_kind(m.kind):
            cover = [(p.start, p.end) for p in near(m.start, m.end)]
            hits += _import_rest(text, m, cover) if cover else [m]
        else:
            hits.append(m)
    live = []
    for m in hits:
        inside = within(m, reach)
        if inside and term_files.is_term_kind(m.kind):
            inside = _dropped(text, m, [(p.start, p.end) for p in near(m.start, m.end)
                                        if p.start <= m.start and m.end <= p.end])
        live.append(not inside)
    tokens = dict(short_server)

    # a dropped hit lies inside a place: it never widens a component, and the place comes first at the same span
    items = sorted([(m.start, m.end, 0, i) for i, m in enumerate(hits)]
                   + [(p.start, p.end, 1, i) for i, p in enumerate(found)],
                   key=lambda x: (x[0], -x[1], not (x[2] or live[x[3]])))
    groups: list = []
    for item in items:
        end = item[1] if item[2] or live[item[3]] else item[0]
        if groups and item[0] < groups[-1][1]:
            groups[-1][1] = max(groups[-1][1], end)
            groups[-1][2].append(item)
        else:
            groups.append([item[0], end, [item]])

    pieces: list = []          # (start, end, text or the match whose entry goes there)
    shown: list = []           # the hits as replaced
    before: list = []          # the union of each hit with the values it overlaps, as the release before stored it
    inner: list = []           # each hit inside a shown one, stored as its own entry
    admit: list = []
    for a, b, members in groups:
        mine = [hits[i] for kind, i in ((x[2], x[3]) for x in members) if kind == 0 and live[i]]
        own = [found[i] for kind, i in ((x[2], x[3]) for x in members) if kind == 1]
        if not mine:
            outer = _outer(own)
            first: dict = {}
            for p in outer:          # two values with the same text at one place: the first one's reference
                first.setdefault((p.start, p.end), p.ref)
            refs = list(dict.fromkeys(first.values()))
            pieces.append((a, b, "".join(refs)))
            hit["n"] += 1
            admit += [p.key for p in outer if p.key and p.ref in refs]
            for v in [text[a:b]] + [text[p.start:p.end] for p in outer]:
                add(v)
            for kind, i in ((x[2], x[3]) for x in members):
                if kind == 0 and not within(hits[i], server_reach):
                    inner.append(hits[i])
            continue
        one = len(members) == 1
        if one and mine[0].value in tokens:
            # an unhunted server value (short, or a word) only at the place a rule found it
            pieces.append((a, b, tokens[mine[0].value]))
            hit["n"] += 1
            add(mine[0].value)
            continue
        if not one and b - a > max(_JOINED_MAX, 2 * max(x[1] - x[0] for x in members)):
            # a long chain of values and hits (Gate B of #260: one entry of 1,827 characters): each union of the
            # release before is a value of its own, and the rest of each place between them shows its reference
            us = _unions(text, mine, own)
            pos = a
            for lo, hi, u in [(u.start, u.end, u) for u in us] + [(b, b, None)]:
                if pos < lo:
                    outer = _outer([p for p in own if p.start < lo and pos < p.end])
                    first = {}
                    for p in outer:
                        first.setdefault((p.start, p.end), p.ref)
                    refs = list(dict.fromkeys(first.values()))
                    pieces.append((pos, lo, "".join(refs)))
                    hit["n"] += 1
                    admit += [p.key for p in outer if p.key and p.ref in refs]
                    add(text[pos:lo])
                if u is not None:
                    shown.append(u)
                    pieces.append((lo, hi, u))
                pos = max(pos, hi)
            for kind, i in ((x[2], x[3]) for x in members):
                if kind == 0 and not within(hits[i], server_reach):
                    inner.append(hits[i])
            continue
        if one:
            m = mine[0]
        else:
            terms = [x for x in mine if term_files.is_term_kind(x.kind)]
            first_hit = terms[0] if terms else mine[0]
            m = dataclasses.replace(first_hit, value=text[a:b], start=a, end=b)
            if len(members) <= _BIG_COMPONENT:
                before += _unions(text, mine, own)
            for kind, i in ((x[2], x[3]) for x in members):
                if kind == 0 and not within(hits[i], server_reach):
                    inner.append(hits[i])
        shown.append(m)
        pieces.append((a, b, m))
    stored, kept = _store(text, before, shown, inner, vault, session, tool, found_in)
    for a, b, own in _again(text, pieces, kept, prompt) if exact else ():
        outer = _outer(own)
        first = {}
        for p in outer:
            first.setdefault((p.start, p.end), p.ref)
        refs = list(dict.fromkeys(first.values()))
        pieces.append((a, b, "".join(refs)))
        hit["n"] += 1
        admit += [p.key for p in outer if p.key and p.ref in refs]
        add(text[a:b])
    unkeyed: set = set()
    for a, b, what in pieces:
        if not isinstance(what, str):
            e = stored.get(id(what))
            if e is not None:
                entries.append(e)
            elif vault is not None and _over_budget(what):
                unkeyed.add(what.value)     # masked as ⟦TYPE⟧ without a key; one value, as the store counts it
            hit["n"] += 1
            add(what.value)
    if unkeyed:
        hit["unkeyed"] = hit.get("unkeyed", 0) + len(unkeyed)       # each value once, not each place of it
    for m in inner:
        add(m.value)
    if admit and vault is not None:
        from .vault import Entry
        keys = list(dict.fromkeys(admit))
        entries.extend(Entry.from_meta(vault._index["entries"][k]) for k in keys)
        vault.admit_many(keys, session)
    # the values of this text only: a resolved form that is not in it is no reason to strip a display (Gate B of #260).
    # A resolved form that a longer value at the same place hides is in the text too (Gate B of #260, round 3)
    shown_values = {text[p.start:p.end]: True for p in found}
    hidden = {f: None for f in forms_of(resolved) if f not in shown_values} if found else {}
    by_len = sorted({len(v) for v in (*shown_values, *hidden) if len(v) >= 4})

    def of_text(piece: str) -> bool:
        if piece in shown_values:
            return True
        if piece in hidden:
            if hidden[piece] is None:            # one scan of the text per form, only for a form a display holds
                hidden[piece] = piece in text
            return hidden[piece]
        return False

    def leaks(d: str) -> bool:
        # a display that holds a value of this text: each piece of the display of a length some value has
        return any(of_text(d[i:i + n]) for n in by_len for i in range(len(d) - n + 1))

    parts: list = []
    at = len(text)
    for a, b, what in sorted(pieces, key=lambda x: x[0], reverse=True):
        if isinstance(what, str):
            ref = what
        else:
            e = stored.get(id(what))
            ref = e.ref if e is not None else f"\u27e6{what.type}\u27e7"
        ref = _plain(ref, leaks) if by_len else ref
        parts.append(text[b:at])
        parts.append(ref)
        at = a
    parts.append(text[:at])
    out = "".join(reversed(parts))
    return out, shown


def _outer(own: list) -> list:
    """The places that no other place of the list holds (a place of the same span is no other place). `own` is sorted
    by start, the longest first."""
    out = []
    end = end_before = ends_here = -1    # the largest end: of all so far, of the earlier starts, at this start
    start = None
    for p in own:
        if p.start != start:
            start, end_before, ends_here = p.start, end, -1
        if end_before < p.end and ends_here <= p.end:
            out.append(p)
        ends_here = max(ends_here, p.end)
        end = max(end, p.end)
    return out


def _unions(text: str, mine: list, own: list) -> list:
    """Each hit grown over the places it overlaps, joined where two overlap: the values the release before stored
    for these hits, so a later result that holds one of them alone is masked as before."""
    out: list = []
    for m in sorted(mine, key=lambda x: x.start):
        cover = [(p.start, p.end) for p in own if p.start < m.end and m.start < p.end]
        a = min([m.start] + [x for x, _ in cover])
        b = max([m.end] + [y for _, y in cover])
        if out and a < out[-1].end:
            last = out.pop()
            a, b = min(a, last.start), max(b, last.end)
            m = m if term_files.is_term_kind(m.kind) and not term_files.is_term_kind(last.kind) else last
        out.append(m if (a, b) == (m.start, m.end) else dataclasses.replace(m, value=text[a:b], start=a, end=b))
    return out


def _store(text: str, before: list, shown: list, inner: list, vault, session, tool: bool, found_in: str) -> tuple:
    """({id(match): entry} for the shown hits, [(value, entry)] of each plain value stored), in one put_many with
    one budget for the result: the shown values first, then the values the release before stored, then each hit
    inside a shown one. Above the budget a value is not stored (a shown one is masked as ⟦TYPE⟧ without a key)."""
    rows: list = []
    index: dict = {}
    owner: dict = {}
    for m in shown + before + inner:
        k = (_store_value(m), m.type, m.kind)
        if k not in index:
            index[k] = len(rows)
            rows.append(m)
        owner[id(m)] = index[k]
    if not rows or vault is None:
        return {}, []
    got = vault.put_many([(_store_value(m), m.type, m.kind) for m in rows], session=session, tool=tool,
                         found=value_origin.found(text, rows, found_in) if found_in else None)
    kept = [(m.value, got[j]) for j, m in enumerate(rows) if got[j] is not None and _store_value(m) == m.value]
    return {i: got[j] for i, j in owner.items()}, kept


def _again(text: str, pieces: list, kept: list, prompt: bool) -> list:
    """The other places of the values this result just stored, outside every component: (start, end, [entries]) of
    each, joined where they overlap. The release before stored the rule hits first and then found the new values
    again by their fingerprint, in the rest of the text: `token=<v>` and later `user <v>` masked both, and so did a
    base64, hex, URL-encoded or JSON-escaped copy of <v>. This search takes the same candidates of each token."""
    needles: dict = {}
    for value, e in kept:
        # as the fingerprint search: from 8 characters, a live entry, in a typed prompt not a quiet one
        if len(value) >= _EXACT_MIN_LEN and not e.weak and not (prompt and e.quiet):
            needles.setdefault(value, e)
    if not needles:
        return []
    taken = sorted((a, b) for a, b, _w in pieces)
    # the fingerprint search of the release before, on the text with the components replaced: each candidate of a
    # token outside every component (also base64, hex, URL-encoded or JSON-escaped, Gate B of #260) that is a value
    # stored here, and the raw form it has in the text. A stored `bluebird` alone masks no part of `bluebirdhouse`
    # (codex review of #260). Each component is one character here, which no tokenizer splits at; no place crosses it
    rest, at, n = [], 0, 0
    seg_rest, seg_text = [], []            # where each part outside the components starts, in rest_text and in text
    for a, b in taken:
        seg_rest.append(n)
        seg_text.append(at)
        part = text[at:a]
        rest += [part, "\0"]
        n += len(part) + 1
        at = max(at, b)                    # a piece inside the one before (the components never overlap)
    seg_rest.append(n)
    seg_text.append(at)
    rest.append(text[at:])
    rest_text = "".join(rest)
    # a stored name of two words is found in another case too (Vault.fold_of)
    folds = {v.casefold(): v for v, e in needles.items() if e.type == "NAME" and len(v.split()) >= 2}
    raws: dict = {}
    for token in _tokens(rest_text):
        if _short(token, folds):
            continue
        encodings = _Encodings(token)
        for cand in dict.fromkeys(_candidates(token)):
            v = cand if cand in needles else folds.get(cand.casefold()) if folds and " " in cand else None
            if v is None:
                continue
            # the encoded copy and the plain value, as above
            for enc in encodings.forms(cand):
                raws.setdefault(enc, needles[v])
            raws.setdefault(cand, needles[v])
    needles = raws
    if not needles:
        return []
    guard = _Guard(text)
    ends = [n - 1 for n in seg_rest[1:]] + [len(rest_text)]      # where each part ends: a component, or the end

    def limit(at: int) -> int:
        # the longest value that stays in its part of rest_text and touches no trusted reference: a longer value
        # across a component does not hide a shorter one at the same place, also one that holds a real "\0" (codex
        # review of #260, rounds 6 and 8)
        i = bisect.bisect_right(seg_rest, at) - 1
        if not guard.spans:
            return ends[i]
        here = seg_text[i] + at - seg_rest[i]
        return min(ends[i], at + guard.limit(here) - here)
    out: list = []
    found = []
    for at, v in occurrences(rest_text, needles, limit):    # a value absent outside the components costs no scan
        i = bisect.bisect_right(seg_rest, at) - 1
        found.append((seg_text[i] + at - seg_rest[i], v))
    for at, v in sorted(found, key=lambda x: (x[0], -len(x[1]))):
        end = at + len(v)
        if out and at < out[-1][1]:
            out[-1][1] = max(out[-1][1], end)
            out[-1][2].append(Place(at, end, needles[v].ref, needles[v].key))
        else:
            out.append([at, end, [Place(at, end, needles[v].ref, needles[v].key)]])
    return out
