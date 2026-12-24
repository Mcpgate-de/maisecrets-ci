"""The vendored rules end a token at sentence punctuation too (0.7.11).

Run: python3 -m unittest tests.test_vendored_sentence_end -v
336 vendored rules end with a terminator for an assignment (a quote, a space, ";" or a line end). Before 0.7.11 a
token before ". , : ) ! ?" in a sentence lost the whole hit. Values are built at run time from pieces.
betterleaks after v1.10.1 (891f99f) writes two other end forms; tests/data holds its rules, and the next sync must keep
the same sentence end (#248).
"""
from __future__ import annotations

import json
import os
import random
import re
import string
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import detect  # noqa: E402
from maisecrets.detection.vendored_patches import _UPSTREAM_ENDS as UPSTREAM_ENDS  # noqa: E402

R = random.Random(711)
LOW = string.ascii_lowercase + string.digits
ALNUM = string.ascii_letters + string.digits
TOKENS = {
    "npm-access-token": "np" + "m_" + "".join(R.choice(LOW) for _ in range(36)),
    "notion-api-token": "nt" + "n_" + "".join(R.choice(string.digits) for _ in range(11))
                        + "".join(R.choice(ALNUM) for _ in range(35)),
}


def hits(text: str, channel: str = "prompt") -> list[tuple[str, str]]:
    return [(m.kind, m.value) for m in detect.scan(text, channel=channel)]


class SentenceEndTests(unittest.TestCase):
    def test_a_token_before_sentence_punctuation_is_found_whole(self):
        for rule_id, tok in TOKENS.items():
            for end in (".", ",", ":", ")", "!", "?"):
                for tail in (" thanks", ""):
                    with self.subTest(rule=rule_id, end=end, tail=tail):
                        self.assertIn((rule_id, tok), hits(f"my key is ({tok}{end}{tail}"))

    def test_an_azure_client_secret_before_a_full_stop_or_colon_is_found(self):
        # this rule has a terminator of its own, which refused "." and ":"; the 336 rules above share another
        r = random.Random(713)
        body = string.ascii_letters + string.digits + "_~."
        value = ("".join(r.choice(ALNUM) for _ in range(3)) + "8" + "Q~"
                 + "".join(r.choice(body) for _ in range(33)) + r.choice(ALNUM))
        for end in (".", ":", ".\n"):
            with self.subTest(end=repr(end)):
                self.assertIn(("azure-ad-client-secret", value), hits(f"the client secret is {value}{end} thanks"))
        self.assertNotIn("azure-ad-client-secret", [k for k, _v in hits(f"see {value}.example there")])

    def test_a_dot_before_a_letter_is_no_end(self):
        # a host name or a file name: the vendored terminator never took it, and still does not
        for rule_id, tok in TOKENS.items():
            with self.subTest(rule=rule_id):
                self.assertNotIn(rule_id, [k for k, _v in hits(f"see {tok}.example there")])

    def test_punctuation_next_to_a_quote_is_code_not_a_sentence(self):
        # a map key `<value>: "x"` and a list item `<value>, "y"` are no sentence end (two FP bank alarms)
        for rule_id, tok in TOKENS.items():
            for text in (f'm := map[string]string{{{tok}: "x"}}\n', f"names = [{tok}, 'y']\n"):
                with self.subTest(rule=rule_id, text=text[:4]):
                    self.assertNotIn(rule_id, [k for k, _v in hits(text, "tool")])


# betterleaks main after v1.10.1 (891f99f, 2026-12-18) ends 367 rules with one of two new forms (#248)
UPSTREAM_PAREN_END = r"""(?:\\?['"\x60]|[\s;)]|\\[nr]|$)"""
UPSTREAM_TOKEN_END = r"""(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])"""
# the assignment end of v1.10.1, and the end and the label run each upstream end must load as. Written out here, not
# read from vendored_patches: a change of the production text goes red in the tests below
VENDORED_V1_END = r"""(?:\\?['"\x60]|[\s;]|\\[nr]|$)"""
SENTENCE_END = r"""(?:\\?['"\x60]|[\s;]|\\[nr]|$|(?<!['"\x60])[.,:!?)](?=\s|$)(?!\s*['"\x60]))"""
# the start of the block and name forms of a v2 label (a client, a TOML section, a YAML block; `name: …` then
# `value: …`), which _patched() cuts out up to the group of the value (#248)
LABEL_FORMS = '|(?i:(?:(?:(?:(?m:^)|[^=!\\s"\'\\x60]|[^=!]=)'
LABEL_FORM_RUNS = (r"[^\n(){}\[\];,]*", r"(?m:^)[ \t]*\[\[?", "\\b(?:name|key)[\"']?")


def _group_alternatives(rx: str, open_at: int) -> tuple[int, list]:
    """(index of the ")" that closes the group opened at rx[open_at], the spans of its top-level alternatives), read by
    nesting depth: an escape and a character class open no group."""
    head = next((len(h) for h in ("(?:", "(?i:", "(?") if rx.startswith(h, open_at)), 1)
    depth, i, start, spans = 0, open_at, open_at + head, []
    while i < len(rx):
        c = rx[i]
        if c == "\\":
            i += 2
            continue
        if c == "[":
            i += 2 if rx[i + 1:i + 2] == "^" else 1
            i += 1                                          # a "]" first in a class is a member
            while rx[i] != "]":
                i += 2 if rx[i] == "\\" else 1
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i, spans + [(start, i)]
        elif c == "|" and depth == 1:
            spans.append((start, i))
            start = i + 1
        i += 1
    raise ValueError("unbalanced group")


def without_label_forms(rx: str) -> str:
    """rx without the block and name forms of a v2 label: in the first group (in the order the groups open) with an
    alternative that holds a line start "(?m:^)" and one that does not (the label group), the first kind goes.
    Derived by nesting depth, apart from the text search of vendored_patches."""
    i = 0
    while i < len(rx):
        if rx[i] == "\\":
            i += 2
            continue
        if rx[i] == "[":                                    # a class as a whole; a "]" first in it is a member
            i += 3 if rx[i + 1:i + 2] == "^" else 2
            while rx[i] != "]":
                i += 2 if rx[i] == "\\" else 1
        elif rx[i] == "(":                                  # groups in the order they open: the outer one first
            end, spans = _group_alternatives(rx, i)
            parts = [rx[s:e] for s, e in spans]
            keep = [x for x in parts if "(?m:^)" not in x]
            if rx.startswith("(?:", i) and keep and len(keep) < len(parts):
                return rx[:i + 3] + "|".join(keep) + rx[end:]
        i += 1
    return rx


DATA = ROOT / "tests" / "data"
# betterleaks v2 ends these loaded rules with no form of the assignment terminator. Each starts with a literal of its
# own, so a "," or "|" after the token is no list of code: the end stays upstream's (#248)
REVIEWED_ENDS = {
    "mapbox-api-token": r"(?:$|[^A-Za-z0-9_-])",
    "tailscale-api-key" + ".1": r"\b",
}
# the rules with a new end form at 891f99f that a BETTERLEAKS_PATCHES entry leaves out, in the fixture's order
SKIPPED_891F99F = ["cal-api-key", "daytona-api-key", "e2b-api-key", "firecrawl-api-key", "jina-ai-api-key",
                   "labelbox-api-key", "labelbox-recursion-api-key", "nuget-api-key"]
# loaded rules with an end of their own that names a line break (\\[nr]), each unchanged by v2
OWN_ENDS = {"mongodb-connection-string", "perplexity-api-key"}
# vendored rules with such an end that do not load: rule_filter cannot read their filter program
OWN_ENDS_NOT_LOADED = {"generic-api-key", "generic-credential-uri"}


def _rules_891f99f() -> list[dict]:
    lines = (DATA / "betterleaks-891f99f-regexes.jsonl").read_text(encoding="utf-8").splitlines()
    return [json.loads(x) for x in lines if x and not x.startswith("#")]


def _token(rule_id: str, r: random.Random) -> tuple[str, str]:
    """A synthetic value for a rule of betterleaks-end-forms.json, and the text before it."""
    if rule_id == "npm-access-token":
        return "my key is ", "np" + "m_" + "".join(r.choice(LOW) for _ in range(36))
    if rule_id == "notion-api-token":
        return "my key is ", ("nt" + "n_" + "".join(r.choice(string.digits) for _ in range(11))
                              + "".join(r.choice(ALNUM) for _ in range(35)))
    if rule_id == "anthropic-api-key":
        return "my key is ", ("sk" + "-ant-api03-" + "".join(r.choice(ALNUM + "_-") for _ in range(92))
                              + r.choice(ALNUM) + "AA")
    if rule_id == "algolia-api-key":
        return "algolia key = ", "".join(r.choice(LOW) for _ in range(32))
    return "", ""


class UpstreamEndFormTests(unittest.TestCase):
    """The end forms of betterleaks after v1.10.1 load as the sentence end of 0.7.11 (#248)."""

    def test_the_old_and_the_new_end_form_load_as_the_same_rule(self):
        pairs = json.loads((DATA / "betterleaks-end-forms.json").read_text(encoding="utf-8"))["rules"]
        forms = set()
        for rule_id, p in pairs.items():
            with self.subTest(rule=rule_id):
                old, new = p["v1.10.1"], p["891f99f"]
                self.assertNotEqual(old, new)
                forms.add(UPSTREAM_TOKEN_END if new.endswith(UPSTREAM_TOKEN_END) else UPSTREAM_PAREN_END)
                a = detect._patched({"id": rule_id, "regex": old})["regex"]
                b = detect._patched({"id": rule_id, "regex": new})["regex"]
                self.assertEqual(a, b)
                self.assertTrue(b.endswith(SENTENCE_END))
        self.assertEqual(forms, {UPSTREAM_PAREN_END, UPSTREAM_TOKEN_END})

    def test_a_new_form_rule_ends_a_token_at_a_sentence_end_and_not_at_a_bare_comma(self):
        pairs = json.loads((DATA / "betterleaks-end-forms.json").read_text(encoding="utf-8"))["rules"]
        r = random.Random(248)
        tried = 0
        for rule_id, p in pairs.items():
            before, tok = _token(rule_id, r)
            if not tok:
                continue
            tried += 1
            for form in ("v1.10.1", "891f99f"):
                rx = re.compile(detect._re2_to_python(detect._patched({"id": rule_id, "regex": p[form]})["regex"]))
                for end in (".", ":", "!", "?"):
                    for tail in (" thanks", ""):
                        with self.subTest(rule=rule_id, form=form, end=end, tail=tail):
                            m = rx.search(f"{before}{tok}{end}{tail}")
                            self.assertIsNotNone(m)
                            self.assertEqual(m.group(1), tok)
                # upstream ends a token rule at these; our rules do not (code, not a sentence)
                for after in (",prod", "|base64", "&next=1", "#note", ")x", ': "x"'):
                    with self.subTest(rule=rule_id, form=form, after=after):
                        self.assertIsNone(rx.search(f"{before}{tok}{after}\n"))
        self.assertEqual(tried, 4)

    def test_every_rule_of_891f99f_with_a_new_end_form_gets_the_sentence_end(self):
        rules = _rules_891f99f()
        self.assertEqual(len(rules), 507)   # 508 with a regex, one left out (see the fixture's first line)
        paren = [x for x in rules if x["regex"].endswith(UPSTREAM_PAREN_END)]
        token = [x for x in rules if x["regex"].endswith(UPSTREAM_TOKEN_END)]
        self.assertEqual((len(paren), len(token)), (219, 148))
        patched, skipped = 0, []
        for x in paren + token:
            p = detect._patched(x)
            if p is None:
                skipped.append(x["id"])
                continue
            end = UPSTREAM_TOKEN_END if x["regex"].endswith(UPSTREAM_TOKEN_END) else UPSTREAM_PAREN_END
            body = x["regex"][:-len(end)]
            fix = detect.BETTERLEAKS_PATCHES.get(x["id"], {}).get("replace")
            if fix:                     # a correction of the body (wakatime, coveralls) applies here too
                body = body.replace(*fix)
            body = without_label_forms(body)
            with self.subTest(rule=x["id"]):
                # the body stays as upstream wrote it; only the end changes
                self.assertEqual(p["regex"], body + SENTENCE_END)
                patched += 1
        # left out by their BETTERLEAKS_PATCHES entries: an own rule covers each (BETTERLEAKS_COVERED_BY_OWN)
        self.assertEqual(skipped, SKIPPED_891F99F)
        self.assertEqual(patched + len(skipped), 367)

    def test_the_rules_with_a_new_end_form_that_reach_the_detector(self):
        # _load_betterleaks() drops a skipReport rule before _patched(); a filter it cannot read drops more (the
        # fixture holds no filters, so this is the count before the filters)
        new_form = [x for x in _rules_891f99f() if x["regex"].endswith((UPSTREAM_PAREN_END, UPSTREAM_TOKEN_END))]
        reported = [x for x in new_form if not x.get("skipReport")]
        self.assertEqual((len(new_form) - len(reported), len(reported)), (32, 335))
        loaded = [p for p in map(detect._patched, reported) if p is not None]
        self.assertEqual(len(loaded), 335 - len(SKIPPED_891F99F))
        self.assertTrue(all(p["regex"].endswith(SENTENCE_END) for p in loaded))

    def test_a_new_end_form_inside_a_regex_is_left_alone(self):
        by_id = {x["id"]: x for x in _rules_891f99f()}
        for rule_id in ("dockerhub-personal-access-token-identifier", "upstash-developer-api-key.1"):
            with self.subTest(rule=rule_id):
                rx = by_id[rule_id]["regex"]
                self.assertIn(UPSTREAM_PAREN_END, rx)   # inside, not at the end
                self.assertFalse(rx.endswith(UPSTREAM_ENDS))
                self.assertEqual(detect._patched(by_id[rule_id])["regex"], without_label_forms(rx))

    def test_a_vendored_rule_with_an_assignment_end_loads_with_the_sentence_end(self):
        # a loaded rule whose end names a line break (\\[nr]) ends an assignment; it must have the sentence end. A new
        # upstream form of that end goes red here: map it in _patched(), or name the rule in OWN_ENDS with a reason
        loaded = detect._load_betterleaks()
        other = {r.id for r in loaded if "\\\\[nr]" in r.regex.pattern and not r.regex.pattern.endswith(SENTENCE_END)}
        self.assertEqual(other, OWN_ENDS)
        vendored = {r["id"] for r in detect.betterleaks_config()["rules"]}
        self.assertLessEqual(OWN_ENDS_NOT_LOADED, vendored)
        self.assertFalse(OWN_ENDS_NOT_LOADED & {r.id for r in loaded})

    def test_every_loaded_vendored_rule_has_the_reviewed_end_and_no_block_label(self):
        # read from the compiled rules of the detector: no upstream end is left raw, each rule upstream ends with
        # an assignment end has the sentence end, and no rule keeps a block or name form of a v2 label
        raw = {}
        for r in detect._with_kept(detect.betterleaks_config()["rules"]):
            raw.setdefault(r["id"], r)
        ends = (VENDORED_V1_END, UPSTREAM_PAREN_END, UPSTREAM_TOKEN_END)
        loaded = detect._load_betterleaks()
        self.assertEqual(len(loaded), 443)
        for r in loaded:
            pat = r.regex.pattern
            with self.subTest(rule=r.id):
                self.assertFalse(pat.endswith(ends))
                for run in (LABEL_FORMS,) + LABEL_FORM_RUNS:
                    self.assertNotIn(run, pat)
                if raw[r.id]["regex"].endswith(ends):
                    self.assertTrue(pat.endswith(SENTENCE_END))
                elif r.id in REVIEWED_ENDS:
                    self.assertTrue(pat.endswith(REVIEWED_ENDS[r.id]))
        # the vendored rules of v2 with the block and name forms, each loaded without them
        cut = [r for r in loaded if without_label_forms(raw[r.id]["regex"]) != raw[r.id]["regex"]]
        self.assertEqual(len(cut), 127)
        # each loads as the alternatives the nesting depth keeps, with the sentence end (a rule with a correction of
        # its own is checked by its own test)
        for r in cut:
            if r.id in detect.BETTERLEAKS_PATCHES:
                continue
            body = without_label_forms(raw[r.id]["regex"])
            end = next(e for e in ends if body.endswith(e))
            with self.subTest(rule=r.id):
                self.assertEqual(r.regex.pattern, detect._re2_to_python(body[:-len(end)] + SENTENCE_END))

    def test_a_reviewed_upstream_end_ends_a_token_at_punctuation(self):
        vendored = {r["id"]: r for r in detect.betterleaks_config()["rules"]}
        loaded = {r.id: r for r in detect._load_betterleaks()}
        r = random.Random(248)
        b64u = ALNUM + "_-"
        toks = {
            "mapbox-api-token": ("p" + "k.eyJ1Ijoi" + "".join(r.choice(b64u) for _ in range(40)) + "."
                                 + "".join(r.choice(b64u) for _ in range(21)) + "Q"),
            "tailscale-api-key" + ".1": ("tskey" + "-api-k" + "".join(r.choice(ALNUM) for _ in range(10)) + "CNTRL-"
                                         + "".join(r.choice(ALNUM) for _ in range(32))),
        }
        for rule_id, end in REVIEWED_ENDS.items():
            with self.subTest(rule=rule_id):
                self.assertTrue(vendored[rule_id]["regex"].endswith(end))
                self.assertIn(rule_id, loaded)
                for after in (".", ",", ")", "!", "", " thanks"):
                    m = loaded[rule_id].regex.search(f"my key is {toks[rule_id]}{after}")
                    self.assertEqual(m.group(1), toks[rule_id], after)
        self.assertIn(("mapbox-api-token", toks["mapbox-api-token"]), hits(f"the token is {toks['mapbox-api-token']}."))

if __name__ == "__main__":
    unittest.main()
