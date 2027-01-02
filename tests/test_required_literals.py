"""A rule with no other gate runs its regex only when an ASCII text holds one of the literals every match of it holds
(prefilter.required_literals): a text that holds none cannot hold a match, and any other text runs the rule."""
from __future__ import annotations

import contextlib
import os
import random
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

import fp_corpus  # noqa: E402
import fp_corpus_forms  # noqa: E402
import fp_corpus_pii  # noqa: E402
from bench import cases as bench_cases  # noqa: E402
from maisecrets.detection import Active, Detector, core, prefilter  # noqa: E402
from maisecrets.detection.regions import REGION_LANGUAGE, label_languages_available  # noqa: E402


def _detector() -> Detector:
    d = Detector(regions=Active(regions=("generic", *sorted(REGION_LANGUAGE)),
                                languages=tuple(label_languages_available()), source="required literals"))
    d.findings("x", channel="tool")
    return d


def _texts() -> list:
    """The texts of the repository's corpora: the conformance inputs, the hits and the developer text of the three
    corpora, and the dev and val cases of the bank (never its holdout)."""
    import json
    out = [c["input"] for c in json.loads((ROOT / "tests" / "conformance" / "cases.json").read_text())["cases"]]
    for rows in (fp_corpus.HIT, fp_corpus.NO_HIT, fp_corpus_pii.POSITIVE, fp_corpus_pii.PII_NO_HIT,
                 fp_corpus_forms.FORMS_HIT, fp_corpus_forms.FORMS_NO_HIT):
        out += [r[1] for r in rows if isinstance(r[1], str)]
    for split in ("dev", "val"):
        out += [c["text"] for c in bench_cases.load_bank(ROOT / "bench" / "bank", split)]
    return [t.replace("§", "") for t in out]


def _without_gate():
    """Neither the word pass nor the rule loop skips a rule for its literals."""
    stack = contextlib.ExitStack()
    stack.enter_context(mock.patch.object(core, "_lacks_required", lambda *a: False))
    stack.enter_context(mock.patch.object(prefilter, "word_order", lambda det, order, *a, **k: order))
    return stack


_PRINTABLE = [chr(c) for c in range(32, 127)] + ["\n", "\t"]
_PADS = ["", " ", "\n", "x ", "= ", ": ", "\t", "(", '"', "a1 "]


def _in_class(items, C, c: str) -> bool:
    cats = {"CATEGORY_DIGIT": c.isdigit(), "CATEGORY_SPACE": c in " \t\n\r\f\v",
            "CATEGORY_WORD": c.isalnum() or c == "_"}
    hit = False
    for op, av in items:
        if op is C.LITERAL:
            hit |= c == chr(av)
        elif op is C.RANGE:
            hit |= av[0] <= ord(c) <= av[1]
        elif op is C.CATEGORY:
            name = str(av).rsplit(".", 1)[-1].upper()
            hit |= (not cats[name.replace("_NOT", "")]) if "_NOT_" in name else cats.get(name, False)
    return hit


def _pick(items, C, rng) -> str:
    neg = bool(items) and items[0][0] is C.NEGATE
    body = items[1:] if neg else items
    chars = [c for c in _PRINTABLE if _in_class(body, C, c) != neg]
    if not chars:     # a class of characters that are not ASCII only
        lo = next((av[0] for op, av in body if op is C.RANGE), None)
        chars = [chr(lo)] if lo is not None else ["é"]
    return rng.choice(chars)


def _sample(items, C, repeats, rng, groups) -> str:
    """One string that the items may match: lookarounds are left out, except a look-ahead that holds a group, so the
    caller keeps only the strings the regex really matches."""
    out = []
    for op, av in items:
        if op is C.LITERAL:
            out.append(chr(av))
        elif op is C.NOT_LITERAL:
            out.append(rng.choice([c for c in _PRINTABLE if ord(c) != av]))
        elif op is C.ANY:
            out.append(rng.choice(_PRINTABLE[:95]))
        elif op is C.IN:
            out.append(_pick(av, C, rng))
        elif op is C.BRANCH:
            out.append(_sample(rng.choice(av[1]), C, repeats, rng, groups))
        elif op is C.SUBPATTERN:
            s = _sample(av[3], C, repeats, rng, groups)
            if av[0]:
                groups[av[0]] = s
            out.append(s)
        elif op in repeats:
            hi = av[1] if av[1] <= av[0] + 6 else av[0] + rng.choice((0, 1, 2, 6, 24))
            out += [_sample(av[2], C, repeats, rng, groups) for _ in range(rng.randint(av[0], max(av[0], hi)))]
        elif op is C.GROUPREF:
            out.append(groups.get(av, ""))
        elif op is getattr(C, "GROUPREF_EXISTS", None):
            out.append(_sample(av[1] if av[0] in groups or av[2] is None else av[2], C, repeats, rng, groups))
        elif op is getattr(C, "ATOMIC_GROUP", None):
            out.append(_sample(av, C, repeats, rng, groups))
        elif op is C.ASSERT and av[0] == 1 and any(o is C.SUBPATTERN for o, _ in av[1]):
            # a rule that reads its whole value in a look-ahead group (iban-de-bank-groups): the group is the match
            out.append(_sample(av[1], C, repeats, rng, groups))
        elif op is C.CATEGORY:
            out.append(_pick([(op, av)], C, rng))
    return "".join(out)


def _generated(rx, rng, n: int, pads: list):
    """n texts built from the parsed pattern of rx, each letter in a random case when rx ignores case, between pads."""
    parser, C = prefilter._parser()
    repeats = tuple(getattr(C, x) for x in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT") if hasattr(C, x))
    tree = parser.parse(rx.pattern, rx.flags)
    icase = bool(rx.flags & re.IGNORECASE)
    for _ in range(n):
        s = _sample(tree, C, repeats, rng, {})
        if icase:
            s = "".join(c.swapcase() if c.isascii() and rng.random() < 0.4 else c for c in s)
        yield rng.choice(pads) + s + rng.choice(pads)


class RequiredLiteralTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.det = _detector()
        cls.gated = [r for r in cls.det.rules() if r.need]
        cls.short = [r for r in cls.det.rules() if r.short_need]

    def test_rules_without_another_gate_get_their_literals(self):
        self.assertGreater(len(self.gated), 30, "premise: most ungated rules get a gate")
        by_id = {r.id: r.need for r in self.gated}
        self.assertEqual(by_id.get("email-percent-encoded"), ("%40", "\\u0040"))   # the @ encoded, or its JSON escape
        for r in self.gated:
            self.assertFalse(r.keywords or r.prefix[0], f"{r.id} has another gate already")

    def test_every_match_in_an_ascii_text_holds_one_of_the_literals(self):
        texts = [t for t in _texts() if t.isascii()]
        self.assertGreater(len(texts), 500, "premise: the corpora are there")
        matched = 0
        for r in self.gated:
            rx = re.compile(r.regex.pattern, r.regex.flags)
            for t in texts:
                if rx.search(t):
                    matched += 1
                    self.assertTrue(any(x in t.lower() for x in r.need), f"{r.id} matches a text without {r.need}")
        self.assertGreater(matched, 20, "premise: the gated rules match some corpus texts")

    def test_the_findings_are_the_same_with_and_without_the_gate(self):
        texts = _texts()
        # the gate acts twice: the word pass leaves out a rule whose literals are not in the text (#324), and the
        # rule loop asks lacks_required of each rule the pass keeps; `without` turns both off
        skipped = sum(prefilter.lacks_required(r.need, t, core._lower(t)) for t in texts for r in self.gated)
        self.assertGreater(skipped, 1000, "premise: the gate skips rules on these texts")
        short = sum(prefilter.lacks_required(r.short_need, t, core._lower(t)) for t in texts for r in self.short)
        self.assertGreater(short, 1000, "premise: the short literals skip rules on these texts")
        with_gate = [[(m.start, m.end, m.kind) for m in self.det.findings(t, channel="tool")] for t in texts]
        with _without_gate():
            without = [[(m.start, m.end, m.kind) for m in self.det.findings(t, channel="tool")] for t in texts]
        self.assertEqual(with_gate, without)

    def test_a_text_that_is_not_ascii_always_runs_the_rule(self):
        self.assertFalse(prefilter.lacks_required(("%40",), "café no literal", "café no literal"))
        self.assertTrue(prefilter.lacks_required(("%40",), "no literal here", "no literal here"))
        self.assertFalse(prefilter.lacks_required(("%40",), "a%40b", "a%40b"))
        self.assertFalse(prefilter.lacks_required((), "anything", "anything"))

    def test_a_folded_letter_still_reaches_the_rule(self):
        # re.IGNORECASE matches dotless i and long s against i and s; str.lower() does not, so such a text must run
        # the rule (second-model review, 2026-11-03)
        tail = "Zq7x" * 6
        for rid, text in (("url-query-secret", "https://x.example.com/cb?ſecret=" + tail),
                          ("label-prose-key", "the apı key is " + tail)):
            with self.subTest(rule=rid):
                r = next(x for x in self.gated if x.id == rid)
                self.assertTrue(re.compile(r.regex.pattern, r.regex.flags).search(text), "premise: the rule matches")
                with_gate = [(m.start, m.end, m.kind) for m in self.det.findings(text, channel="tool")]
                with _without_gate():
                    without = [(m.start, m.end, m.kind) for m in self.det.findings(text, channel="tool")]
                self.assertTrue(without, "premise: something is found")
                self.assertEqual(with_gate, without)

    def test_no_literal_holds_a_letter_that_folds_to_ascii(self):
        for r in self.gated + self.short:
            for x in r.need or r.short_need:
                self.assertFalse(any(prefilter._folds_to_ascii(ch) for ch in x if not ch.isascii()), r.id)
        self.assertTrue(prefilter._folds_to_ascii("ſ") and prefilter._folds_to_ascii("K"))
        self.assertFalse(prefilter._folds_to_ascii("密"))

    def test_the_file_holds_the_parser_s_literals(self):
        for r in self.gated:
            self.assertEqual(r.need, prefilter.parsed_required(r.regex), r.id)
        for r in self.short:
            self.assertEqual(r.short_need, prefilter.parsed_short(r.regex), r.id)

    def test_a_rule_with_no_long_literal_gets_a_short_one(self):
        # #324: the rules that ran on every text get a literal of 1 character or more where the pattern names one,
        # apart from `need` (the fast tier of the session audit reads `need` as anchors)
        short = {r.id: r.short_need for r in self.short}
        self.assertGreaterEqual(len(short), 12, "premise: most rules without a gate get a short literal")
        self.assertEqual(short.get("email"), ('"@', "@", "@["))
        self.assertEqual(short.get("phone"), ("+",))
        for r in self.short:
            self.assertFalse(r.need or r.keywords or r.prefix[0], f"{r.id} has another gate already")
            self.assertLessEqual(len(r.short_need), prefilter._SHORT_COUNT)
        self.assertEqual(prefilter.parsed_short(re.compile(r"[a-z]+\d+")), (), "no literal at all: no gate")
        self.assertEqual(prefilter.parsed_short(re.compile(r"[a-z]+@[a-z]+")), ("@",))
        self.assertEqual(prefilter.parsed_short(re.compile(r"[a-z]+(?:" + "|".join(
            chr(65 + i) * 2 for i in range(16)) + ")")), tuple(chr(97 + i) * 2 for i in range(16)))
        self.assertEqual(prefilter.parsed_short(re.compile(r"[a-z]+(?:" + "|".join(
            chr(65 + i) * 2 for i in range(17)) + ")")), (), "more short literals than _SHORT_COUNT: no gate")

    def test_every_generated_match_of_a_short_gate_holds_its_literal(self):
        # a proof per rule on data the corpora lack: matches built from the parsed pattern, with each letter in either
        # case (re.IGNORECASE) and beside characters that are not ASCII (then the gate never skips)
        short = self.short
        self.assertGreaterEqual(len(short), 12)
        rng = random.Random(324)
        with self.det.activate():
            order = core._in_scan_order(core.rules())
        for r in short:
            rx = re.compile(r.regex.pattern, r.regex.flags)
            matched = 0
            # a pad shares no character with a literal, so a literal in the text stands inside the built match
            pads = [p for p in _PADS if not any(ch in p.lower() for x in r.short_need for ch in x)]
            for text in _generated(rx, rng, 600, pads):
                if not rx.search(text):
                    continue
                matched += 1
                low = core._lower(text)
                self.assertFalse(prefilter.lacks_required(r.short_need, text, low), (r.id, r.short_need))
                wide = "é " + text
                self.assertFalse(prefilter.lacks_required(r.short_need, wide, core._lower(wide)), r.id)
                with self.det.activate():
                    self.assertIn(r, prefilter.word_order(self.det, order, wide, core._lower(wide)), r.id)
            with self.subTest(rule=r.id):
                self.assertGreaterEqual(matched, 20, f"premise: the generator builds matches of {r.id}")


if __name__ == "__main__":
    unittest.main()
