"""One pass over the text finds its gate words, and the rule loop walks only the rules whose gates they pass
(prefilter.word_order, #324): the findings stay the same.

Run: python3 -m unittest tests.test_word_pass -v
A log line walked some 450 rules, each with its keyword, literal and required-literal searches. The pass finds which of
all those words stand in the text (by the three-letter pieces of the text) and keeps, per set of found words, the rules
whose gates pass. The loop still asks each gate. It replaces the list per alphabet of a short text (2026-11-11: a
gateway scans each number of a metric series apart, and 2,680 points walked all rules each).
"""
from __future__ import annotations

import os
import random
import sys
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

import fp_corpus  # noqa: E402
import fp_corpus_forms  # noqa: E402
import fp_corpus_pii  # noqa: E402
from _timing import assert_linear  # noqa: E402
from maisecrets import detect  # noqa: E402
from maisecrets.detection import NO_REFERENCES, NO_SOURCES, Active, Detector, Host, ScanIncomplete, core, \
    prefilter  # noqa: E402
from maisecrets.detection.regions import REGION_LANGUAGE, label_languages_available  # noqa: E402

ODD = {"s": "\u017f", "k": "\u212a", "i": "\u0131", "I": "\u0130", "u": "\u00b5"}   # long s, Kelvin sign, ...


def luhn_card(rng: random.Random, head: str = "4") -> str:
    """A 16-digit number with a valid Luhn check digit: the shape of a card, not a documented test card."""
    body = head + "".join(rng.choice("0123456789") for _ in range(14 - len(head) + 1))
    total = 0
    for i, ch in enumerate(reversed(body)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            d -= 9 if d > 9 else 0
        total += d
    return body + str((10 - total % 10) % 10)


def corpus() -> list[str]:
    texts = []
    for rows in (fp_corpus.NO_HIT, fp_corpus.HIT, fp_corpus_pii.PII_NO_HIT, fp_corpus_pii.POSITIVE,
                 fp_corpus_forms.FORMS_NO_HIT, fp_corpus_forms.FORMS_HIT):
        texts += [row[1].replace("§", "") for row in rows if isinstance(row[1], str)]
    rng = random.Random(1822)
    ts = 1794412200000
    texts += [f"values: {ts + 15000 * i}" for i in range(5)] + [str(ts + 7 * i) for i in range(5)]
    texts += [luhn_card(rng), f"values: {luhn_card(rng)}", f"card {luhn_card(rng, '5')}", luhn_card(rng, "37")[:15]]
    # the same texts with letters that fold to ASCII only under re.IGNORECASE, and in upper case
    texts += ["".join(ODD.get(c, c) for c in t) for t in texts[::7]] + [t.upper() for t in texts[3::11]]
    return texts


def found(text: str, channel: str) -> list:
    return [(m.kind, m.type, m.start, m.end, m.value) for m in detect.findings(text, channel=channel)]


def every_rule():
    """The loop walks every rule of the order, as before the pass."""
    return unittest.mock.patch.object(prefilter, "word_order", lambda det, order, *a, **k: order)


def plain(order, text: str, low: str) -> list:
    """The rules of the order whose keyword, literal and required-literal gates the plain searches of the loop pass."""
    out = []
    for rule in order:
        if not hasattr(rule, "keywords") or core._runs_after_personal(rule):
            out.append(rule)
            continue
        if rule.keywords and not prefilter.any_keyword(rule.keywords, low, {}):
            continue
        if prefilter.lacks_prefix(rule.prefix, text, low) or prefilter.lacks_required(rule.need or rule.short_need,
                                                                                      text, low):
            continue
        out.append(rule)
    return out


def detector(regions=("generic",), languages=("en",)) -> Detector:
    return Detector(regions=Active(regions=regions, languages=languages, source="word pass"), sources=NO_SOURCES,
                    references=NO_REFERENCES, host=Host(user="test", year=2026))


class WordPassTests(unittest.TestCase):
    def setUp(self):
        detect.reset_rules()

    def test_the_rules_of_the_word_pass_find_what_every_rule_finds(self):
        texts = corpus()
        self.assertGreater(len(texts), 1000)
        self.assertTrue(any(not t.isascii() for t in texts), "premise: texts that are not ASCII")
        for channel in ("tool", "prompt"):
            with every_rule():
                every = [found(t, channel) for t in texts]
            for t, want in zip(texts, every):
                with self.subTest(channel=channel, text=t[:40]):
                    self.assertEqual(found(t, channel), want)
        self.assertTrue(any(every), "the corpus has findings to compare")

    def test_the_pass_keeps_exactly_the_rules_the_gates_pass(self):
        # every region and language: the gate words of every script; a long text reads its pieces with a deadline
        det = detector(("generic", *sorted(REGION_LANGUAGE)), tuple(label_languages_available()))
        det.findings("x", channel="tool")
        with det.activate():
            order = core._in_scan_order(core.rules())
        texts = corpus()
        texts += ["password " * 9000 + "ghp_", "é" * 70000 + " AKIA sk-", ("xoxb- " + "z" * 60000) * 2,
                  "z" * (prefilter._WORDS_CHUNK - 2) + "ghp_ end"]   # a word across the end of a piece
        later = time.monotonic() + 3600
        for t in texts:
            low = core._lower(t)
            want = plain(order, t, low)
            with self.subTest(text=t[:40]):
                self.assertEqual(list(prefilter.word_order(det, order, t, low)), want)
                if len(t) > prefilter._WORDS_CHUNK:
                    self.assertEqual(list(prefilter.word_order(det, order, t, low, later)), want)

    def test_a_card_stored_as_a_number_is_still_found(self):
        card = luhn_card(random.Random(7))
        for _ in range(3):              # the second and third scan take the kept list of the found set
            self.assertEqual([m.value for m in detect.findings(card, channel="tool")], [card])
            got = detect.findings(f"values: {card}", channel="tool", fields=[(8, 24, ("data", "values", 0))])
            self.assertIn(card, [m.value for m in got])

    def test_a_series_of_timestamps_walks_few_rules_and_finds_nothing(self):
        texts = [f"values: {1794412200000 + 15000 * i}" for i in range(50)]
        self.assertEqual([found(t, "tool") for t in texts], [[]] * 50)
        order = core._in_scan_order(core.rules())
        short = prefilter.word_order(core._det(), order, texts[0], texts[0].lower())
        self.assertLess(len(short) * 5, len(order), "the words of a number leave a fifth of the rules or less")

    def test_a_found_set_keeps_its_list_and_the_lists_start_again_at_the_cap(self):
        det = detector()
        det.findings("x", channel="tool")
        with det.activate():
            order = core._in_scan_order(core.rules())
        a = prefilter.word_order(det, order, "values: 1", "values: 1")
        self.assertIs(prefilter.word_order(det, order, "values: 2", "values: 2"), a, "the same words, the same list")
        index = det._word_index[1]
        with unittest.mock.patch.object(prefilter, "WORDS_KEPT", 8):
            words = sorted(index.low.by_gram.values())[:40]
            for i, w in enumerate(words):
                text = f"{w[0]} and {words[(i + 1) % len(words)][0]}"
                low = core._lower(text)
                self.assertEqual(list(prefilter.word_order(det, order, text, low)), plain(order, text, low))
                self.assertLessEqual(len(index.lists), 8)
                self.assertLessEqual(len(index.shared), 8)
        self.assertIs(det._word_index[1], index, "one index for the order")

    def test_threads_that_miss_the_cache_together_keep_it_under_its_cap(self):
        det = detector()
        det.findings("x", channel="tool")
        with det.activate():
            order = core._in_scan_order(core.rules())
            index = prefilter.WordIndex(order)
        words = sorted(w[0] for w in index.low.by_gram.values())[:60]
        texts = [f"{words[i]} and {words[i + 1]}" for i in range(0, len(words) - 1, 2)]
        n = 6
        start, errors, sizes = threading.Barrier(n), [], []
        real = prefilter.WordIndex._passing

        def slow(*a):   # every thread reaches the insert at once
            got = real(*a)
            time.sleep(0.001)
            return got

        class Slow(dict):   # a thread switch between the cap check and the insert
            def __len__(self):
                n = dict.__len__(self)
                time.sleep(0.001)
                return n
        index.lists, index.shared = Slow(), Slow()

        def run(k):
            try:
                start.wait()
                for t in texts[k::2] + texts:
                    low = core._lower(t)
                    if list(index.rules(t, low)) != plain(order, t, low):
                        errors.append(t)
                    sizes.append(len(index.lists))
            except Exception as e:  # noqa: BLE001
                errors.append(e)
        with unittest.mock.patch.object(prefilter, "WORDS_KEPT", 2), \
                unittest.mock.patch.object(prefilter.WordIndex, "_passing", slow):
            threads = [threading.Thread(target=run, args=(k,)) for k in range(n)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual(errors, [])
        self.assertGreater(len(texts), 20, "premise: many found sets")
        self.assertLessEqual(max(sizes), 2, "the cache grew past its cap")
        self.assertLessEqual(len(index.shared), 2)

    def test_two_detectors_never_share_an_index(self):
        small, wide = detector(), detector(("generic", "de"), ("en", "de"))
        value = "Zq7x" * 2
        text = "Kennwort: " + value + " and password: " + value
        errors = []

        def run(det, n):
            try:
                for _ in range(n):
                    det.findings(text, channel="tool")
            except Exception as e:  # noqa: BLE001
                errors.append(e)
        threads = [threading.Thread(target=run, args=(d, 20)) for d in (small, wide, small, wide)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        for det in (small, wide):
            with det.activate():
                self.assertIs(det._word_index[0], core._in_scan_order(core.rules()), "the index of its own order")
        self.assertIsNot(small._word_index[1], wide._word_index[1])
        self.assertNotEqual(small._word_index[1].low.by_gram.keys(), wide._word_index[1].low.by_gram.keys())
        old = wide._word_index[1]
        wide._forget()                      # a new configuration loads new rules: a new order and a new index
        wide.findings(text, channel="tool")
        self.assertIsNot(wide._word_index[1], old)

    def test_a_deadline_during_the_pass_stops_the_scan(self):
        det = detector()
        det.findings("x", channel="tool")
        with det.activate():
            order = core._in_scan_order(core.rules())
        text = "word " * 20000      # 100,000 characters: two pieces, below the Gates of GATES_MIN
        self.assertTrue(prefilter._WORDS_CHUNK < len(text) < prefilter.GATES_MIN)
        self.assertIsNone(prefilter.word_order(det, order, text, text, time.monotonic() - 1))
        short = "password: x"
        self.assertIsNone(prefilter.word_order(det, order, short, short, time.monotonic() - 1))
        searched = []

        class Counted(str):
            def __contains__(self, w):
                searched.append(w)
                return str.__contains__(self, w)
        self.assertIsNone(det._word_index[1].low.found(Counted(short), time.monotonic() - 1))
        self.assertEqual(searched, [], "a deadline that passed before the pass: no search")
        # the rule pass itself takes the word pass and stops: the loop walks every rule and stops at the first
        asked = []
        real = prefilter.word_order
        token = core._deadline.set_for(time.monotonic() - 1)
        try:
            with unittest.mock.patch.object(prefilter, "word_order", lambda *a, **k: asked.append(a[4]) or real(
                    *a, **k)), det.activate(), self.assertRaises(ScanIncomplete):
                core._scan(text, None, channel="tool")
        finally:
            core._deadline.reset(token)
        self.assertEqual(len(asked), 1, "the scan took the word pass")
        self.assertIsNotNone(asked[0], "with the deadline")
        with self.assertRaises(ScanIncomplete):
            det.findings(text, channel="tool", deadline=time.monotonic() - 1)

    def test_a_deadline_during_the_searches_of_the_whole_text_stops_them(self):
        det = detector()
        det.findings("x", channel="tool")
        real = prefilter.word_order
        searched = []

        class Counted(str):
            def __contains__(self, w):
                searched.append(w)
                return str.__contains__(self, w)
        def counted(d, order, text, low, until=None):
            return real(d, order, text, Counted(low), until)
        # every gate word of the order in a text of two pieces: many searches of the whole text after the pass
        with det.activate():
            low_words = prefilter.WordIndex(core._in_scan_order(core.rules())).low
        words = sorted({w for v in low_words.by_gram.values() for w in v})
        short, group = len(low_words.short), max(map(len, low_words.by_gram.values()))
        text = " ".join(words) + " " + "z" * (prefilter._WORDS_CHUNK + 100)
        self.assertLess(len(text), prefilter.GATES_MIN)

        def clock():   # the deadline 5.0 passes after the second search of a candidate word
            return 10.0 if len(searched) >= short + 2 else 0.0
        token = core._deadline.set_for(5.0)
        try:
            with unittest.mock.patch.object(prefilter, "word_order", counted), \
                    unittest.mock.patch.object(time, "monotonic", clock), det.activate(), \
                    self.assertRaises(ScanIncomplete):
                core._scan(text, None, channel="tool")
        finally:
            core._deadline.reset(token)
        self.assertGreater(len(words), 100, "premise: many candidate words")
        self.assertLessEqual(len(searched), short + 2 + group, "searches of the whole text ran on past the deadline")

    def test_the_pass_stops_within_a_piece_of_the_deadline(self):
        det = detector()
        det.findings("x", channel="tool")
        with det.activate():
            index = prefilter.WordIndex(core._in_scan_order(core.rules()))
        read = []

        class Counted(frozenset):
            def intersection(self, *a):
                read.append(1)
                return frozenset.intersection(self, *a)
        index.low.grams = Counted(index.low.grams)
        clock = iter([0.0, 0.0] + [10.0] * 1000)   # the deadline 5.0 passes after the first piece
        text = "word " * (4 * prefilter._WORDS_CHUNK)
        with unittest.mock.patch.object(prefilter.time, "monotonic", lambda: next(clock)):
            self.assertIsNone(index.rules(text, text, 5.0))
        self.assertEqual(len(read), 1, "the pass read on past the deadline")

    def test_a_long_text_of_a_scan_of_chosen_rules_walks_every_rule(self):
        det = detector()
        det.findings("x", channel="tool")
        asked = []
        real = prefilter.word_order
        with unittest.mock.patch.object(prefilter, "word_order", lambda *a, **k: asked.append(len(a[2])) or real(
                *a, **k)):
            with det.activate():
                core._scan("y" * (prefilter.WORDS_SHORT + 1), {"email"}, channel="tool")
                core._scan("y" * prefilter.WORDS_SHORT, {"email"}, channel="tool")
                core._scan("y" * (prefilter.WORDS_SHORT + 1), channel="tool")
        self.assertEqual(asked, [prefilter.WORDS_SHORT, prefilter.WORDS_SHORT + 1])

    def test_the_pass_grows_linearly_with_a_text_full_of_gate_words(self):
        # the worst cases of the benchmark: a token head again and again, and a gate word every 4 characters; the
        # small text is one piece, the large one eight
        det = detector()
        det.findings("x", channel="tool")
        with det.activate():
            order = core._in_scan_order(core.rules())
        index = prefilter.WordIndex(order)
        for unit in ("eyJhbGciOiJIUzI1NiJ9.", "key=", "pass", "token=1 api_key ghp_ xoxb- "):
            def make(n, unit=unit):
                return (unit * (n // len(unit) + 1))[:n]
            with self.subTest(unit=unit[:6]):
                assert_linear(self, lambda s: index.rules(s, s.lower(), time.monotonic() + 60), make,
                              8 * prefilter._WORDS_CHUNK)


if __name__ == "__main__":
    unittest.main()
