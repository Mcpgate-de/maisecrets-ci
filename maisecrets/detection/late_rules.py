"""The rules marked `late` (#236): the ordinary steps of core._scan_steps skip them, and each public entry point adds
the parts of their hits that no other hit covers as its last step, against its final findings (also the added parts
of a private key, pem_matches.pem_added, #252): core.scan() after the
titles, core.findings() after the fields and the check of the fixtures, leaves.findings_by_leaf() per string after the
copies, the sentences and the spread. So no hit of another rule changes its span, rule or type. Detector.findings_with()
sends the name service the text with filler at the key parts too (keys(), ask()), reads its answer against the
findings without them, as before the rule, and adds the key parts after the answer (last()). The hook layer
(remote_layer.layer) does the same."""
from __future__ import annotations

import bisect
import contextlib
import contextvars
import heapq

from .lazy_regex import LazyRx as _LazyRx
from .own_rules import OWN_RULES

LATE_IDS = frozenset(d["id"] for d in OWN_RULES if d.get("late"))
LATE_PASS = contextvars.ContextVar("maisecrets_late_pass", default=False)   # the late rules run, and only they
IN_SCAN = contextvars.ContextVar("maisecrets_in_scan", default=False)       # a scan() or findings() holds the step
# the starts of private-key-der-base64; the word authorization of auth-scheme-any-case (not preauthorization or
# authorizationStatus), in the tool channel also in the copy without disguises (normalise.py), as the ordinary rules
# read it; a scheme word in the value of an Authorization field
_DER_HINT_RE = _LazyRx(r"M[A-I][A-Za-z0-9+/]{58}|b3BlbnNzaC1rZXktdjE")
PEM_ID = "private-key"   # its added parts (pem_matches.pem_added) come last too (#252)
_PEM_HINT_RE = _LazyRx(r"(?i)-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY")
# an escaped line break or tab of JSON text: an odd run of 1, 3 or 5 backslashes before n, r or t (as the rule)
_AUTH_ESC = r"(?<=(?<!\\)\\[nrt])|(?<=(?<!\\)\\\\\\[nrt])|(?<=(?<!\\)\\\\\\\\\\[nrt])"
_AUTH_HINT_RE = _LazyRx(r"(?:(?<![A-Za-z0-9_])|" + _AUTH_ESC + r")(?ai:authorization)(?![A-Za-z0-9_])")
_SCHEME_RE = _LazyRx(r"(?ai:bearer|basic)")   # ASCII case only, as the rule
# a scheme word anywhere in the value of an Authorization field, as auth-scheme reads the exact word anywhere: the
# matches of auth-scheme's own regex in ASCII case, found as finditer finds them (a scheme word inside a match is not
# read again, `basic /bearer <value>` fails at basic and matches at bearer); each, with the run up to the next white
# space after it (_FIELD_TAIL_RE, the context the filters read), is scanned after _AUTH_LABEL
_FIELD_SCHEME_RE = _LazyRx(r"(?<![\w-])(?ai:bearer|basic)[ \t]+[A-Za-z0-9._~+/=-]{16,}")
_FIELD_TAIL_RE = _LazyRx(r"\S*")
_DISGUISE_RE = _LazyRx(r"[^\x00-\x7f]|[&\x1b]")   # a character that normalise.py can take out or change
AUTH_ID = "auth-scheme-any-case"
_MIN_REST = 16   # the minimum length of the value of auth-scheme and auth-scheme-any-case
# the names of an Authorization field, compared in ASCII case and whole (aUtHoRiZaTiOn, not -authorization)
_AUTH_NAMES = frozenset(("authorization", "proxy-authorization", "proxy_authorization", "proxyauthorization"))


# the label that a field named Authorization or Proxy-Authorization puts before its value for the late scan (#243):
# a caller's fields=, a JSON key of findings_by_leaf
_AUTH_LABEL = "authorization: "



# a rule that the allow list switches off with another one: auth-scheme in any case with auth-scheme (#243)
SWITCHED_WITH = {AUTH_ID: "auth-scheme"}


def switched_off(rule_id: str, ids: frozenset) -> bool:
    """A rule id on the allow list, also with the `#n` of one of several patterns of a Presidio rule (core.py
    exports it as switched_off)."""
    return rule_id in ids or rule_id.split("#", 1)[0] in ids or SWITCHED_WITH.get(rule_id) in ids


def listed(rule_id: str, ids: frozenset) -> str:
    """The id on the allow list that switches the rule off: auth-scheme for auth-scheme-any-case."""
    return rule_id if rule_id in ids or rule_id.split("#", 1)[0] in ids else SWITCHED_WITH[rule_id]


def auth_field(path) -> bool:
    """Whether a field path names an Authorization or Proxy-Authorization value, in any case (aUtHoRiZaTiOn,
    proxy_authorization, proxyAuthorization): its last str part, after any list index (headers.0.authorization,
    authorization.0), in ASCII case only (no dotless i) and whole. One answer for every entry point: a caller's
    fields= and the key of findings_by_leaf. The part names the value itself; authorization.value and
    authorization.id are fields of their own (the gateway's label of such a string is its last key too)."""
    name = next((p for p in reversed(path) if isinstance(p, str)), "") if isinstance(path, (list, tuple)) else ""
    return name.isascii() and name.lower() in _AUTH_NAMES


def auth_spans(fields) -> list:
    """(start, end) of each field of a caller's fields= ((start, end, path), ...) that auth_field names."""
    return [(f[0], f[1]) for f in fields or () if auth_field(f[2])]


def _plain_stages():
    """The normaliser stages without decode, or None: a copy of detect.py without its sibling modules."""
    try:
        from .normalise import STAGES
    except ImportError:
        return None
    return tuple(s for s in STAGES if s != "decode")


def _plain(text: str):
    """The tool channel's copy of the text without disguises, but without the decode stage: a label or a scheme word in
    another case inside a base64, hex or gzip run is not read, also in the value of an Authorization field
    (docs/KNOWN-GAPS.md), and the late auth scan adds no inflate of a gzip run (#116).
    None: a copy of detect.py without its sibling modules."""
    stages = _plain_stages()
    if stages is None:
        return None
    from .normalise import normalise
    return normalise(text, stages)


def _auth_hinted(text: str, channel: str) -> bool:
    """Whether the word authorization is in the text, or in the tool channel in its copy without disguises."""
    if _AUTH_HINT_RE.search(text):
        return True
    if channel != "tool" or not _DISGUISE_RE.search(text):
        return False
    n = _plain(text)
    return n is not None and n.text is not text and bool(_AUTH_HINT_RE.search(n.text))


def _field_hinted(text: str, a: int, b: int, channel: str) -> bool:
    """Whether the field text[a:b] can hold a scheme word: in the text, or in the tool channel a character that the
    copy without disguises can change (the scan after _AUTH_LABEL reads that copy, as the ordinary rules do)."""
    return bool(_SCHEME_RE.search(text, a, b) or (channel == "tool" and _DISGUISE_RE.search(text, a, b)))


def _scheme_parts(text: str, a: int, b: int, channel: str = "prompt") -> list:
    """(start, end) of each match of auth-scheme's regex (any ASCII case) in the field text[a:b], as next's finditer
    takes them for the exact word: after a line break, a no-break space or a word, and never inside an earlier match.
    In the tool channel also each match in the field's copy without disguises, at its original range, as the ordinary
    scan reads that copy too (a zero-width character or an entity inside the value); the run after such a match ends
    at white space in the copy (`&#32;` is a blank there). A part overlaps the next one of its list at most by the run
    after its match: no quadratic step. The whole field is scanned too: a scheme word with
    a disguise in it is read there, at its start."""
    parts = [(m.start(), _FIELD_TAIL_RE.match(text, m.end(), b).end()) for m in _FIELD_SCHEME_RE.finditer(text, a, b)]
    if channel == "tool" and _DISGUISE_RE.search(text, a, b):
        field = text[a:b]
        n = _plain(field)
        if n is not None and n.text is not field:
            copy = []
            for m in _FIELD_SCHEME_RE.finditer(n.text):
                x, y = n.span(m.start(), _FIELD_TAIL_RE.match(n.text, m.end()).end())   # its run ends in the copy
                copy.append((a + x, a + y))
            merged: list = []
            for p in heapq.merge(parts, copy):   # both in order: one pass; one part for each start, the longer run
                if merged and merged[-1][0] == p[0]:
                    merged[-1] = p
                else:
                    merged.append(p)
            parts = merged
    return parts


def auth_fields(text: str, auth, channel: str) -> list:
    """The distinct (start, end) of the Authorization fields that can hold a scheme word. Each one is scanned once
    after _AUTH_LABEL, so n fields cost what the ordinary step of next pays for them: the caller's fields are the
    disjoint strings of a response (the gateway's leaves), and identical spans are scanned once. A field that ends
    inside a value gives a hit up to its end only."""
    return [(a, b) for a, b in sorted(set(auth)) if _field_hinted(text, a, b, channel)]


def hinted(text: str, auth: bool = False, channel: str = "prompt") -> bool:
    """Whether a late rule can fire in the text (a fast test before a scan); `auth`: the text is the value of an
    Authorization field."""
    return bool(_DER_HINT_RE.search(text) or _PEM_HINT_RE.search(text) or _auth_hinted(text, channel)
                or (auth and _field_hinted(text, 0, len(text), channel)))


def _hints(text: str, ch: str, auth=()) -> tuple:
    """(der, pem, label, values): what each late step of added() reads. keys() asks the same, so findings_with()
    adds the parts that findings() adds (round 10, #252)."""
    return (bool(_DER_HINT_RE.search(text)), bool(_PEM_HINT_RE.search(text)), _auth_hinted(text, ch),
            auth_fields(text, auth, ch) if auth else [])


@contextlib.contextmanager
def held():
    """A block whose scans add no late hits: the entry point around it adds them last (final)."""
    token = IN_SCAN.set(True)
    try:
        yield
    finally:
        IN_SCAN.reset(token)


def final(text: str, hits: list, channel: str, path: str, deadline=None, auth=(), where=None) -> list:
    """The last step of an entry point: `added` with every late rule of the detector, under the deadline (past it,
    ScanIncomplete with `hits` and the parts of the late passes that ran to their end). auth-scheme-any-case is a
    label rule like auth-scheme: a part of it in test code goes
    through the check of the fixtures (core.is_fixture), as findings() checks `hits` before this step. `where`: for
    one string of findings_by_leaf, a function of a part that gives (the text, start, end) where the scan of its
    layout read it, so the check reads the part where it read the hits of the other rules."""
    from . import core
    old = {id(m) for m in hits}
    token = core._deadline.set_for(deadline)
    try:
        try:
            got = added(text, hits, None, None, channel, path, auth)
        except core.ScanIncomplete as e:
            cut = e
        else:
            if got is hits:
                return hits
            return [m for m in got if id(m) in old or not _fixture(m, text, path, where)]
    finally:
        core._deadline.reset(token)
    # the parts of the passes before the cut, under the same check, which runs whole (as in findings()) (codex round 10)
    raise core.ScanIncomplete([m for m in cut.findings if id(m) in old or not _fixture(m, text, path, where)],
                              cut.reason) from None


def _fixture(m, text: str, path: str, where) -> bool:
    from . import core
    if where is None:
        return core.is_fixture(m, text, path)
    if not (m.type == "SECRET" and core._registry.is_label(m.kind)):   # the check reads no place for it
        return False
    at, a, b = where(m)
    return core.is_fixture(core.Match(m.kind, m.type, m.value, a, b), at, path)


def added(text: str, hits: list, enabled, rule_list, channel: str, path: str, auth=()) -> list:
    """`hits` and each part of a hit of a `late` rule that no hit of `hits` covers (`enabled` and `rule_list` as for
    core.scan). A hit of `hits` keeps its span, rule and type; a scan cut by its deadline raises ScanIncomplete with
    `hits` and the parts of the passes before the cut. `auth`: the
    (start, end) of each value of an Authorization field, scanned once more after the label _AUTH_LABEL.
    auth-scheme-any-case runs on its own after the other late rules: a DER body that next finds after `bearer` keeps
    its hit (a whole span would change its kind), and a rest of 16 characters and more is added."""
    ch = "tool" if channel == "tool" else "prompt"
    der, pem, label, values = _hints(text, ch, auth)
    if not (der or pem or label or values):
        return hits
    from . import core
    from . import pem_matches as _pem
    if rule_list is not None:
        late_rules = [r for r in rule_list if r.id in LATE_IDS]
        other = [r for r in late_rules if r.id != AUTH_ID]
        mine = [r for r in late_rules if r.id == AUTH_ID]
        keys = [r for r in rule_list if r.id == PEM_ID]
        other_on = mine_on = keys_on = None
    else:
        on = {r.id for r in core.rules() if r.id in LATE_IDS | {PEM_ID} and (enabled is None or r.id in enabled
                                                                             or r.key in enabled)}
        other_on, mine_on, keys_on = on - {AUTH_ID, PEM_ID}, on & {AUTH_ID}, on & {PEM_ID}
        other = mine = keys = None

    def run(t: str, on, rl, stages=None) -> list:
        return core._scan(t, on, rule_list=rl or None, channel=ch, path=path or "", stages=stages)
    token = LATE_PASS.set(True)
    firsts, found, added_keys, cut = [], [], [], False   # each is set when its pass ran to its end
    try:
        if der and (other or other_on):
            firsts = run(text, other_on, other)
        if mine or mine_on:
            plain = _plain_stages()   # the late auth scans' own copies only, not a scan that a callback starts
            got = run(text, mine_on, mine, plain) if label else []
            for a, b in values:   # the ordinary scan of the field after the label, with its copy and offsets
                for x, y in [(a, b)] + _scheme_parts(text, a, b, ch):
                    shift = x - len(_AUTH_LABEL)
                    got += [core.Match(m.kind, m.type, m.value, m.start + shift, m.end + shift)
                            for m in run(_AUTH_LABEL + text[x:y], mine_on, mine, plain)
                            if m.start >= len(_AUTH_LABEL)]
            found = got
        if pem and (keys or keys_on):
            with _pem.adding():
                got = run(text, keys_on, keys)
            rule = next(r for r in (keys or core.rules()) if r.id == PEM_ID)
            added_keys = _pem.taken_out(rule.regex, text, hits, got, PEM_ID)
    except core.ScanIncomplete:   # the passes before the cut keep their parts (codex round 10)
        cut = True
    finally:
        LATE_PASS.reset(token)
    new = [core.Match(m.kind, m.type, text[a:b], a, b) for m, a, b in pieces(text, hits, firsts)]
    # where a shape rule or the DER rule took a part of the value first (as on next), the rest is a hit only with the
    # rule's own minimum length: a full stop or `v1.` beside a token is no value to store
    new += [core.Match(m.kind, m.type, text[a:b], a, b) for m, a, b in pieces(text, list(hits) + new, _outer(found))
            if b - a >= _MIN_REST]
    # the parts of a private key that the regex of next misses (a key after a key cut short): only where no hit is,
    # so each hit keeps its span and every character next masks stays masked (#252)
    new += [core.Match(m.kind, m.type, text[a:b], a, b)
            for m, a, b in pieces(text, list(hits) + new, added_keys, False)]
    out = sorted(list(hits) + new, key=lambda m: (m.start, m.end)) if new else hits
    if cut:
        raise core.ScanIncomplete(list(out))
    return out


def _outer(found: list) -> list:
    """The hits that no other hit contains: the label in the text and a field (or a field that ends inside the value)
    find one value twice; the whole match stays."""
    out: list = []
    for m in sorted(found, key=lambda m: (m.start, -m.end)):
        if not (out and out[-1].start <= m.start and m.end <= out[-1].end):
            out.append(m)
    return out


def keys(text: str, hits: list, channel: str, path: str, deadline=None, auth=()) -> list:
    """The key parts that final() adds to `hits`."""
    ch = "tool" if channel == "tool" else "prompt"
    if not any(_hints(text, ch, auth)):
        return []
    have = {(m.start, m.end, m.kind) for m in hits}
    return [m for m in final(text, hits, channel, path, deadline, auth) if (m.start, m.end, m.kind) not in have]


def takes_hide(remote) -> bool:
    """Whether the ask() of `remote` names a `hide` parameter (RemoteDetector since #236). `**kwargs` does not count:
    such a detector may drop what it does not know and send the key. Read on each call (about 7 us, only for a text
    with key parts): an instance may carry its own ask(), so no answer holds for its class."""
    import inspect
    try:
        params = inspect.signature(remote.ask).parameters.values()
    except (TypeError, ValueError, AttributeError):
        return False
    return any(p.name == "hide" and p.kind in (p.POSITIONAL_OR_KEYWORD, p.KEYWORD_ONLY) for p in params)


def ask_args(remote, occupied: list, hidden: list) -> tuple:
    """(occupied, keyword arguments) for remote.ask(): the key parts as `hide` where ask() names it. Any other detector
    gets the call of the last release, with the same occupied spans, so its answer is as before; it then sees the key
    text, as before the rule. The key parts come after its answer (last())."""
    if hidden and takes_hide(remote):
        return occupied, {"hide": hidden}
    return occupied, {}


def ask(remote, text: str, hits: list, parts: list, deadline=None, **kw) -> tuple:
    """remote.ask() with the key parts as filler where ask() names `hide`; the answer is read against `hits` alone, as
    before the rule, so a name over a key keeps its span (ask_args)."""
    occupied, more = ask_args(remote, [(m.start, m.end) for m in hits], [(m.start, m.end) for m in parts])
    return remote.ask(text, occupied, deadline, **kw, **more)


def last(text: str, hits: list, parts: list) -> list:
    """`hits` and each part of `parts` that no hit of `hits` covers: the key parts after the name service. A part
    of auth-scheme-any-case that the name service cut needs the rule's minimum length, as in added()."""
    from . import core
    new = [core.Match(m.kind, m.type, text[a:b], a, b) for m, a, b in pieces(text, hits, parts)
           if m.kind != AUTH_ID or b - a >= _MIN_REST] if parts else []
    keys = [m for m in parts if m.kind == PEM_ID]   # a key part keeps its edges, as in added()
    if keys:
        new = [m for m in new if m.kind != PEM_ID]
        new += [core.Match(m.kind, m.type, text[a:b], a, b) for m, a, b in pieces(text, list(hits) + new, keys, False)]
    return sorted(list(hits) + new, key=lambda m: (m.start, m.end)) if new else hits


def pieces(text: str, hits: list, late: list, strip: bool = True) -> list:
    """(hit, start, end) for each part of a `late` hit that no hit of `hits` covers. White space and an escaped line
    break at the ends of a part are no part of it (`strip`; the parts of a private key keep them, as its match)."""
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
        for a, b in parts if strip else ():
            while a < b and (text[a].isspace() or text.startswith(("\\n", "\\r"), a)):
                a += 1 if text[a].isspace() else 2
            while b > a and (text[b - 1].isspace() or text[b - 2:b] in ("\\n", "\\r")):
                b -= 1 if text[b - 1].isspace() else 2
            if b > a:
                out.append((m, a, b))
        out += [] if strip else [(m, a, b) for a, b in parts]
    return out
