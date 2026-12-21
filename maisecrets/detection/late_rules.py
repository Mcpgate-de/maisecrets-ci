"""The rules marked `late` (#236): the ordinary steps of core._scan_steps skip them, and each public entry point adds
the parts of their hits that no other hit covers as its last step, against its final findings: core.scan() after the
titles, core.findings() after the fields and the check of the fixtures, leaves.findings_by_leaf() per string after the
copies, the sentences and the spread. So no hit of another rule changes its span, rule or type. Detector.findings_with()
sends the name service the text with filler at the key parts too (keys(), ask()), reads its answer against the
findings without them, as before the rule, and adds the key parts after the answer (last()). The hook layer
(remote_layer.layer) does the same."""
from __future__ import annotations

import bisect
import contextlib
import contextvars

from .lazy_regex import LazyRx as _LazyRx
from .own_rules import OWN_RULES

LATE_IDS = frozenset(d["id"] for d in OWN_RULES if d.get("late"))
LATE_PASS = contextvars.ContextVar("maisecrets_late_pass", default=False)   # the late rules run, and only they
IN_SCAN = contextvars.ContextVar("maisecrets_in_scan", default=False)       # a scan() or findings() holds the step
# the starts of private-key-der-base64; the word authorization of auth-scheme-any-case (not preauthorization or
# authorizationStatus), in the tool channel also in the copy without disguises (normalise.py), as the ordinary rules
# read it; in the value of an Authorization field its start, blanks, a quote and the scheme word (_FIELD_VALUE_RE)
_DER_HINT_RE = _LazyRx(r"M[A-I][A-Za-z0-9+/]{58}|b3BlbnNzaC1rZXktdjE")
_AUTH_HINT_RE = _LazyRx(r"(?<![A-Za-z0-9_])(?i:authorization)(?![A-Za-z0-9_])")
_FIELD_VALUE_RE = _LazyRx(r"[ \t]*(?:\\?[\"'`])?((?i:bearer|basic)[ \t]+[A-Za-z0-9._~+/=-]*)")
_SCHEME_AT_RE = _LazyRx(r"(?i:bearer|basic)[ \t]")
_DISGUISE_RE = _LazyRx(r"[^\x00-\x7f]|[&\x1b]")   # a character that normalise.py can take out or change
AUTH_ID = "auth-scheme-any-case"
_MIN_REST = 16   # the minimum length of the value of auth-scheme and auth-scheme-any-case
# the names of an Authorization field, compared casefolded and whole (aUtHoRiZaTiOn, not -authorization)
_AUTH_NAMES = frozenset(("authorization", "proxy-authorization", "proxy_authorization", "proxyauthorization"))


# the label that a field named Authorization or Proxy-Authorization puts before its value for the late scan (#243):
# a caller's fields=, a JSON key of findings_by_leaf
_AUTH_LABEL = "authorization: "


def auth_field(path) -> bool:
    """Whether a field path names an Authorization or Proxy-Authorization value, in any case (aUtHoRiZaTiOn,
    proxy_authorization, proxyAuthorization): its last str part, after any list index (headers.0.authorization,
    authorization.0), casefolded and whole. One answer for every entry point: a caller's fields= and the key of
    findings_by_leaf. The part names the value itself; authorization.value and authorization.id are fields of their
    own (the gateway's label of such a string is its last key too)."""
    name = next((p for p in reversed(path) if isinstance(p, str)), "") if isinstance(path, (list, tuple)) else ""
    return name.casefold() in _AUTH_NAMES


def auth_spans(fields) -> list:
    """(start, end) of each field of a caller's fields= ((start, end, path), ...) that auth_field names."""
    return [(f[0], f[1]) for f in fields or () if auth_field(f[2])]


def _normalised(text: str) -> str:
    """The tool channel's copy of the text without disguises (core._scan_cleaned_copy reads the same)."""
    try:
        from .normalise import normalise
    except ImportError:   # a copy of detect.py without its sibling modules: the raw text alone
        return text
    return normalise(text).text


def _auth_hinted(text: str, channel: str) -> bool:
    """Whether the word authorization is in the text, or in the tool channel in its copy without disguises."""
    if _AUTH_HINT_RE.search(text):
        return True
    if channel != "tool" or not _DISGUISE_RE.search(text):
        return False
    n = _normalised(text)
    return n is not text and bool(_AUTH_HINT_RE.search(n))


def _field_values(text: str, auth, channel: str) -> list:
    """(start, value) for the late scan after _AUTH_LABEL, one for each distinct value of the Authorization fields:
    the scheme word and the run after it, read from the start of the field. Fields that reach the same scheme word
    share one read of the value, up to the furthest field end; a run of blanks is skipped once. So n fields over one
    value cost one read of it, not n. A field whose scheme word is disguised (tool channel) is read whole."""
    ends: dict = {}
    whole, skip = [], {}
    for a, b in sorted(set(auth), reverse=True):   # the later starts first: a run of blanks is skipped once
        j = a
        while j < b and text[j] in " \t":
            if j in skip:
                j = skip[j]
                break
            j += 1
        skip[a] = j
        if text.startswith(("\\\"", "\\'"), j, b):
            j += 2
        elif j < b and text[j] in "\"'`":
            j += 1
        if _SCHEME_AT_RE.match(text, j, b):
            ends[j] = max(ends.get(j, 0), b)
        elif (channel == "tool" and _DISGUISE_RE.search(text, j, min(b, j + 64))   # in the scheme word only
              and _FIELD_VALUE_RE.match(_normalised(text[a:b]))):
            whole.append((a, b))
    out = []
    for j, b in sorted(ends.items()):
        m = _FIELD_VALUE_RE.match(text, j, b)
        out.append((j, text[j:m.end(1)]))
    out += [(a, text[a:b]) for a, b in sorted(set(whole))]
    return out


def hinted(text: str, auth: bool = False, channel: str = "prompt") -> bool:
    """Whether a late rule can fire in the text (a fast test before a scan); `auth`: the text is the value of an
    Authorization field."""
    return bool(_DER_HINT_RE.search(text) or _auth_hinted(text, channel)
                or (auth and _field_values(text, [(0, len(text))], channel)))


@contextlib.contextmanager
def held():
    """A block whose scans add no late hits: the entry point around it adds them last (final)."""
    token = IN_SCAN.set(True)
    try:
        yield
    finally:
        IN_SCAN.reset(token)


def final(text: str, hits: list, channel: str, path: str, deadline=None, auth=(), markers: bool = True) -> list:
    """The last step of an entry point: `added` with every late rule of the detector, under the deadline (past it,
    ScanIncomplete with `hits`). auth-scheme-any-case is a label rule like auth-scheme: a part of it in test code goes
    through the check of the fixtures (core.is_fixture), as findings() checks `hits` before this step. With
    `markers` False (one string of findings_by_leaf, read alone here but in its layout by the scan) only a test path
    makes a part a fixture: a marker such as `def test_` at the start of the string stands after its key in the
    layout, where the check does not take it."""
    from . import core
    token = core._deadline.set_for(deadline)
    try:
        got = added(text, hits, None, None, channel, path, auth)
        if got is hits:
            return hits
        old = {id(m) for m in hits}
        tests_here = markers or bool(path and core.is_test_path(path))
        return [m for m in got if id(m) in old or not (tests_here and core.is_fixture(m, text, path))]
    finally:
        core._deadline.reset(token)


def added(text: str, hits: list, enabled, rule_list, channel: str, path: str, auth=()) -> list:
    """`hits` and each part of a hit of a `late` rule that no hit of `hits` covers (`enabled` and `rule_list` as for
    core.scan). A hit of `hits` keeps its span, rule and type; a scan cut by its deadline gives `hits`. `auth`: the
    (start, end) of each value of an Authorization field, scanned once more after the label _AUTH_LABEL.
    auth-scheme-any-case runs on its own after the other late rules: a DER body that next finds after `bearer` keeps
    its hit (a whole span would change its kind), and a rest of 16 characters and more is added."""
    ch = "tool" if channel == "tool" else "prompt"
    der = bool(_DER_HINT_RE.search(text))
    label = _auth_hinted(text, ch)
    values = _field_values(text, auth, ch) if auth else []
    if not (der or label or values):
        return hits
    from . import core
    if rule_list is not None:
        late_rules = [r for r in rule_list if r.id in LATE_IDS]
        other = [r for r in late_rules if r.id != AUTH_ID]
        mine = [r for r in late_rules if r.id == AUTH_ID]
        other_on = mine_on = None
    else:
        on = {r.id for r in core.rules() if r.id in LATE_IDS and (enabled is None or r.id in enabled
                                                                    or r.key in enabled)}
        other_on, mine_on = on - {AUTH_ID}, on & {AUTH_ID}
        other = mine = None

    def run(t: str, on, rl) -> list:
        return core._scan(t, on, rule_list=rl or None, channel=ch, path=path or "")
    token = LATE_PASS.set(True)
    try:
        firsts = run(text, other_on, other) if der and (other or other_on) else []
        found = []
        if mine or mine_on:
            if label:
                found = run(text, mine_on, mine)
            for start, value in values:
                shift = start - len(_AUTH_LABEL)
                found += [core.Match(m.kind, m.type, m.value, m.start + shift, m.end + shift)
                          for m in run(_AUTH_LABEL + value, mine_on, mine) if m.start >= len(_AUTH_LABEL)]
    except core.ScanIncomplete:
        raise core.ScanIncomplete(list(hits)) from None
    finally:
        LATE_PASS.reset(token)
    new = [core.Match(m.kind, m.type, text[a:b], a, b) for m, a, b in pieces(text, hits, firsts)]
    # where a shape rule or the DER rule took a part of the value first (as on next), the rest is a hit only with the
    # rule's own minimum length: a full stop or `v1.` beside a token is no value to store
    new += [core.Match(m.kind, m.type, text[a:b], a, b) for m, a, b in pieces(text, list(hits) + new, _outer(found))
            if b - a >= _MIN_REST]
    return sorted(list(hits) + new, key=lambda m: (m.start, m.end)) if new else hits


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
    if not (_DER_HINT_RE.search(text) or _auth_hinted(text, ch) or (auth and _field_values(text, auth, ch))):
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
    """`hits` and each part of `parts` that no hit of `hits` covers: the key parts after the name service."""
    from . import core
    new = [core.Match(m.kind, m.type, text[a:b], a, b) for m, a, b in pieces(text, hits, parts)] if parts else []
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
