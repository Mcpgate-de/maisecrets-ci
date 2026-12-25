"""A long run after a label scans in linear time (#246, #247), and the rewritten rules find what they found before.

#247: the value check of label-prose-key read `see the docs. Bearer token ` and 38 small letters and `1X` for 5.8 s.
Its regex of words run together (_WORDS_RUN_RE) split the run of letters in millions of ways before it refused the
value. #246: a long run of blanks after a label (`token`, `password:`, `secret=`) made the scan quadratic: two blank
runs side by side in label-prose-key, and an always-true lookahead in the vendored keyword rules that read to the end
of the text at each blank, and the row of a Markdown table with two blank runs side by side. The netrc rule split a
run of digits after `machine` the same way. The regex engine holds the GIL in C, so a scan deadline could not stop
any of them.

Run: python3 -m unittest tests.test_scan_never_backtracks -v
Every value is built from parts at run time, so no literal sits in the tree.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one
from _timing import assert_linear  # noqa: E402

from maisecrets.detection import NO_REFERENCES, NO_SOURCES, Active, Detector, Host  # noqa: E402
from maisecrets.detection import core, personal, value_checks  # noqa: E402

D = Detector(regions=Active(regions=["generic"], languages=["en"], source="test"), sources=NO_SOURCES,
             references=NO_REFERENCES, host=Host(user="", year=2026))
CHANNELS = ("tool", "prompt")


def J(*parts: str) -> str:
    return "".join(parts)


KEY = J("Zq8", "Lr2Wv5Tn9", "Kc4Hx7Bm3")     # a random shape of letters and digits: no words run together


def hits(text: str, channel: str, kind: str | None = None) -> list:
    return [(m.kind, m.start, m.end) for m in D.findings(text, channel=channel) if kind is None or m.kind == kind]


ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
_CHILD = ("import sys; sys.path[:0] = [sys.argv[1], sys.argv[1] + '/tests']; import _isolate; "
          "from maisecrets.detection import NO_REFERENCES, NO_SOURCES, Active, Detector, Host; "
          "d = Detector(regions=Active(regions=['generic'], languages=['en'], source='test'), sources=NO_SOURCES, "
          "references=NO_REFERENCES, host=Host(user='', year=2026)); t = sys.stdin.read(); "
          "[d.findings(t, channel=c) for c in ('tool', 'prompt')]")


def finishes(case: unittest.TestCase, text: str, seconds: float = 60.0) -> None:
    """Both channels scan `text` in a child process within `seconds`. The regex engine holds the GIL, so a scan that
    hangs in this process cannot be stopped: a regression would time out the CI job instead of failing a test."""
    try:
        subprocess.run([sys.executable, "-c", _CHILD, ROOT], input=text, text=True, timeout=seconds, check=True,
                       capture_output=True)
    except subprocess.TimeoutExpired:
        case.fail(f"a scan of {len(text)} characters did not end in {seconds:.0f} s")


def linear(case: unittest.TestCase, make, n: int) -> None:
    """make(n // 8) against make(n) in both channels. assert_linear also scans make(64) first: a run longer than n there
    hung the old regexes, so the run is at most n long."""
    capped = (lambda k: make(min(k, n))) if n < 64 else make
    for channel in CHANNELS:
        with case.subTest(channel=channel):
            assert_linear(case, lambda text: D.findings(text, channel=channel), capped, n)


class ProseKeyValueTests(unittest.TestCase):
    """#247: the value check of label-prose-key and label-prose-key-owned on a run of small letters."""

    @staticmethod
    def make(n: int) -> str:
        return "see the docs. Bearer " + J("tok", "en ") + "a" * n + "1X"

    def test_a_run_of_34_small_letters_after_a_key_word_scans_in_linear_time(self):
        # 34 letters took 1.4 s before and 38 took 5.8 s (4 times each 2 more letters): this size fails in seconds when
        # the run splits again, and does not hang
        linear(self, self.make, 34)

    def test_a_value_of_200_characters_after_a_key_word_scans_in_linear_time(self):
        finishes(self, self.make(200))
        finishes(self, "my key is " + "a" * 200 + "1X")
        linear(self, self.make, 200)
        linear(self, lambda n: "my key is " + "a" * n + "1X", 200)       # label-prose-key-owned, the same check

    def test_the_run_of_letters_stays_a_value(self):
        text = self.make(38)
        for channel in CHANNELS:
            self.assertEqual(hits(text, channel), [("label-prose-key", 27, len(text))])

    def test_words_run_together_are_no_key_and_a_lone_letter_makes_one(self):
        # the answers of the regex before #247, which split each run in every way it could
        words = [J("Payments", "Service", "Prod", "2024"), J("HTTP", "Server", "Config", "2024"),
                 J("SECRET_", "NAME_2024"),
                 J("Auth", "entication", "123"), J("io", "Redis", "Client", "7"), J("HTTPs", "Server", "2")]
        keys = [J("Payments", "Service", "V2", "Prod"), J("URL", "Parser.v2"), J("ab", "CD", "ef", "12"),
                J("aB", "1c", "D2"), J("Ab", "C1"), J("AB", "c1"), J("HTTP", "Server", "X")]
        for v in words:
            self.assertTrue(value_checks._WORDS_RUN_RE.fullmatch(v), v)
        for v in keys:
            self.assertIsNone(value_checks._WORDS_RUN_RE.fullmatch(v), v)


class BlankRunTests(unittest.TestCase):
    """#246: a long run of blanks and tabs after a label."""

    def test_blanks_after_a_key_word_scan_in_linear_time(self):
        linear(self, lambda n: "see the Bearer " + J("tok", "en") + " \t" * (n // 2) + "x", 8000)
        # the form of the review: a scheme word, blanks, the key word, blanks, five times
        linear(self, lambda n: ("bearer" + " \t" * (n // 20) + J("tok", "en") + " " * (n // 10)) * 5, 8000)

    def test_blanks_after_a_password_colon_scan_in_linear_time(self):
        linear(self, lambda n: "see " + J("pass", "word:") + " " * n, 8000)

    def test_blanks_after_a_secret_equals_sign_scan_in_linear_time(self):
        linear(self, lambda n: "see " + J("sec", "ret=") + " \t" * (n // 2), 8000)

    def test_a_key_word_and_its_value_stay_a_hit_with_blanks_and_a_sign_between(self):
        for sep in (" ", "  \t ", " : ", ":\t", ",  ", " ( ", "\t:  "):
            text = "the access " + J("tok", "en") + sep + KEY + " expires"
            at = text.index(KEY)
            for channel in CHANNELS:
                with self.subTest(sep=sep, channel=channel):
                    # label-prose-key, or a keyword rule of detect-secrets where a colon or a comma follows
                    self.assertIn((at, at + len(KEY)), [h[1:] for h in hits(text, channel)])

    def test_a_password_and_a_secret_after_blanks_stay_a_hit(self):
        for text in (J("pass", "word:") + "    " + KEY, J("sec", "ret") + " =\t " + KEY):
            at = text.index(KEY)
            for channel in CHANNELS:
                with self.subTest(text=text, channel=channel):
                    got = [h for h in hits(text, channel) if h[0].startswith("ds-keyword")]
                    self.assertEqual([h[1:] for h in got], [(at, at + len(KEY))], got)


class BacktickTests(unittest.TestCase):
    """A value of a vendored keyword rule opened by a backtick may hold backticks, so each backtick of a line read the
    line to its end: a line of `a`a`a… with a key word was quadratic in ds-keyword-preceded-by-…-quotes-required and in
    ds-keyword-quotes-and-semicolon. The first now runs the vendored regex only at a backtick that a closing one follows
    (keyword_tail._QuoteFirst); the second reads each backtick that neither opens nor closes a value as a comma
    (keyword_tail._IdleBackticks)."""

    QUOTE_FIRST = "ds-keyword-preceded-by-equal-comparison-signs-quotes-required"
    SEMICOLON = "ds-keyword-quotes-and-semicolon"

    def test_backticks_on_a_line_with_a_key_word_scan_in_linear_time(self):
        pw = J("pass", "word")
        for make in (lambda n: pw + " " + "`a" * (n // 2), lambda n: "`a" * (n // 2) + "'`==" + pw,
                     lambda n: "The " + pw + " field. " + "Set `retries` and `timeout` in `config.yml`. " * (n // 47)):
            linear(self, make, 8000)

    def test_backticks_after_a_key_word_and_a_comma_scan_in_linear_time(self):
        pw = J("pass", "word")
        for make in (lambda n: (pw + ": `a, ") * (n // 12), lambda n: "x = `k`; " + (pw + ": `a, ") * (n // 12)):
            linear(self, make, 8000)

    def test_a_quote_between_the_backticks_and_the_closer_scans_in_linear_time(self):
        pw = J("pass", "word")
        for make in (lambda n: (pw + ": `a, ") * (n // 12) + "' x`;", lambda n: (pw + " `a, ") * (n // 11) + "'x`;",
                     lambda n: (pw + "`") * (n // 9) + "'a`;", lambda n: (pw + " `a, ") * (n // 11) + ",`;",
                     lambda n: (pw + " `a, ") * (n // 11) + "``;"):
            linear(self, make, 8000)

    def test_many_values_in_backticks_scan_in_linear_time(self):
        # each value in backticks searched the rest of the text again for a value in quotes
        pw = J("pass", "word")
        for rule in D.rules():
            if rule.id == self.QUOTE_FIRST:
                rx = getattr(rule.regex, "_full", rule.regex)
                for end in ("\v", "'", '"'):
                    with self.subTest(end=end):
                        assert_linear(self, lambda text: list(rx.finditer(text)),
                                      lambda n: ("`a` == " + pw + end) * (n // 16), 64000)

    def test_the_two_rules_match_as_their_vendored_regexes(self):
        pw = J("pass", "word")
        lines = ["if (`" + KEY + "` == " + pw + ")", "`a`b` == " + pw, "'" + KEY + "' === " + pw + " `x`",
                 "const " + pw + " = `" + KEY + "`;", pw + " = `" + KEY + "`; let b = `x`;",
                 pw + ": `a, `b`; " + pw + " = '" + KEY + "';", "x = `k`; " + pw + " = \"" + KEY + "\";",
                 pw + " `a,`; `" + KEY + "`;", pw + "w" * 250 + " = `" + KEY + "`;",
                 ("x " * 2100) + pw + " = `" + KEY + "`; " + pw + " = '" + KEY + "';",
                 (pw + ": `a, ") * 40 + "' x`;", ("`a` == " + pw + "'") * 40, pw + " `a`b, `c`; `d`;'`e`;"]
        for rule in D.rules():
            if rule.id not in (self.QUOTE_FIRST, self.SEMICOLON):
                continue
            rx = getattr(rule.regex, "_full", rule.regex)
            vendored = re.compile(rx.pattern, rx.flags)
            for line in lines:
                with self.subTest(rule=rule.id, line=line[:60]):
                    self.assertEqual([(m.span(), [m.span(i) for i in range(1, vendored.groups + 1)])
                                      for m in rx.finditer(line)],
                                     [(m.span(), [m.span(i) for i in range(1, vendored.groups + 1)])
                                      for m in vendored.finditer(line)])

    def test_a_value_in_backticks_stays_a_hit(self):
        pw = J("pass", "word")
        for text, kind in (("if (`" + KEY + "` == " + pw + ")",
                            "ds-keyword-preceded-by-equal-comparison-signs-quotes-required"),
                           (pw + " = `" + KEY + "`", "ds-keyword-equal-signs"),
                           (pw + ": `" + KEY + "`", "ds-keyword-colon"),
                           ("const " + pw + " = `" + KEY + "`;", "ds-keyword-equal-signs")):
            at = text.index(KEY)
            for channel in CHANNELS:
                with self.subTest(text=text, channel=channel):
                    self.assertEqual(hits(text, channel), [(kind, at, at + len(KEY))])


class ThaiLabelTests(unittest.TestCase):
    """A Thai label ends in a run of Thai letters of any length ([\u0E00-\u0E7F]*), and \\w* after it can take the same
    letters: the vendored regex gave the run back one letter at a time, and each label in the run read it again."""

    TH = Detector(regions=Active(regions=["generic"], languages=["en", "th"], source="test"), sources=NO_SOURCES,
                  references=NO_REFERENCES, host=Host(user="", year=2026))
    KO, MARK = "\u0e01", "\u0e31"

    @staticmethod
    def labels() -> list:
        path = os.path.join(ROOT, "maisecrets", "detection", "rules", "labels", "th.txt")
        with open(path, encoding="utf-8") as f:
            return [line.split("\t")[0] for line in f if line.strip() and not line.startswith("#")]

    def test_a_long_run_after_a_thai_label_scans_in_linear_time(self):
        # the first red shape ends the test: under a mutation each further shape backtracks too, and the test took 318 s
        # to fail, past the replay's limit on a loaded runner (#276). A green run still reads every label and shape
        red = []

        def check(make, n, **at):
            with self.subTest(**at):
                try:
                    assert_linear(self, lambda text: self.TH.findings(text, channel="tool"), make, n)
                except AssertionError:
                    red.append(at)
                    raise
            return not red
        for label in self.labels():
            for make in (lambda n: label + self.KO * n + "`", lambda n: label * (n // len(label)) + "`",
                         lambda n: (label + self.KO * 50) * (n // (len(label) + 50)) + "`",
                         lambda n: label + (self.KO + self.MARK) * (n // 2) + "="):
                if not check(make, 2000, label=label, shape=make(20)[:12]):
                    return
            # the label repeated: each later label in a failed run read the run again, which 8000 characters show
            if not check(lambda n: label * (n // len(label)) + "`", 8000, label=label, shape="repeated"):
                return

    def test_a_run_just_below_the_threshold_costs_no_more_than_one_above_it(self):
        # Thai letters and 130 Latin letters after the label, 80 times: below a threshold the vendored regex split them
        # in every way (0.8 to 2 s), above it the loop of long runs took them (44 ms). 55/56 counts the 8 letters of
        # the label too, 63/64 does not
        label = self.labels()[0]
        for below, above in ((55, 56), (63, 64)):
            best = {}
            for k in (below, above) * 2:
                text = (label + self.KO * k + "x" * 130) * 80 + "`"
                started = time.process_time()
                self.TH.findings(text, channel="tool")
                best[k] = min(best.get(k, 9e9), time.process_time() - started)
            with self.subTest(below=below):
                self.assertLess(best[below], 4 * best[above] + 0.05)

    def test_a_run_with_a_mark_or_a_quote_costs_no_more_below_the_word_threshold_than_above_it(self):
        # a Thai mark ends a word run, and a quote ends the value: 31 letters, a mark and 31 letters after the label
        # took 0.88 s, 32 letters 0.12 s. Both labels, at the thresholds and one less and one more
        labels = self.labels()
        for label in labels[:2]:
            for below, above in ((7, 8), (8, 9), (31, 32)):
                for shape in ("{k}" + self.MARK + "{k}'", "{k}'"):
                    best = {}
                    for k in (below, above) * 2:
                        text = (label + shape.format(k=self.KO * k)) * 200
                        started = time.process_time()
                        self.TH.findings(text, channel="tool")
                        best[k] = min(best.get(k, 9e9), time.process_time() - started)
                    with self.subTest(label=labels.index(label), below=below, shape=shape.count(self.MARK)):
                        self.assertLess(best[below], 4 * best[above] + 0.05)

    @staticmethod
    def keyword_tails() -> list:
        from maisecrets.detection.keyword_tail import _KeywordTail
        tails = []
        for rule in core._load_detect_secrets(("en", "th")):
            rx = rule.regex
            full = rx._build(rx._labels) if isinstance(rx, core._LabelSubset) else rx
            if isinstance(full, _KeywordTail):
                full._compile()
                tails.append(full)
        return tails

    def test_a_thai_label_takes_the_loop_of_long_runs_from_16_characters_or_8_word_characters(self):
        # the gate decides alone which path a label takes: a timing pair cannot see a threshold between its two ends
        tails = [t for t in self.keyword_tails() if t._runs]
        self.assertTrue(tails)
        for label in self.labels()[:2]:
            marked = (self.KO * 3 + self.MARK) * 4                   # 16 characters of the run, word runs of 3
            for after, opens in ((self.KO * 7 + "'", False), (self.KO * 8 + "'", True), (self.KO * 7 + "x", True),
                                 (marked[:-1] + " ", False), (marked + " ", True), (self.MARK * 15 + "x", False)):
                for t in tails:
                    with self.subTest(label=self.labels().index(label), after=len(after), opens=opens):
                        self.assertEqual(t._runs[3].match(label + after) is not None, opens)

    def test_thai_prose_after_a_label_costs_no_more_than_the_vendored_regex(self):
        # a Thai phrase of 18 word characters and a blank, 500 times: the search for a short label in each run made the
        # loop 3 times slower than the vendored regex (codex)
        phrase = J("\u0e23\u0e2b\u0e31\u0e2a\u0e1c\u0e48\u0e32\u0e19",
                   "\u0e02\u0e2d\u0e07\u0e23\u0e30\u0e1a\u0e1a\u0e07\u0e32\u0e19",
                   "\u0e2a\u0e32\u0e23\u0e2a\u0e19\u0e40\u0e17\u0e28")
        tails = self.keyword_tails()
        vendored = [re.compile(t.pattern, t.flags) for t in tails]
        for sep in (" ", "\n", ". "):
            text = (phrase + sep) * 500
            best = {}
            for name, rules in (("ours", tails), ("vendored", vendored)) * 3:
                started = time.process_time()
                for rx in rules:
                    for _ in rx.finditer(text):
                        pass
                best[name] = min(best.get(name, 9e9), time.process_time() - started)
            with self.subTest(sep=repr(sep)):
                self.assertLess(best["ours"], 1.5 * best["vendored"] + 0.01)

    def test_a_short_label_that_may_start_with_a_run_letter_keeps_its_search(self):
        from maisecrets.detection.keyword_tail import _may_start_with, _run_letters
        letters = _run_letters("[\\u0E00-\\u0E7F]", re.IGNORECASE)
        for pattern, may in (("\u0e01x", True), ("(?:ab|\u0e01)", True), ("x?\u0e01", True), ("(?:x)*\u0e01", True),
                             ("[^a]", True), (".", True), ("\\w", True), ("(?<!a)\u0e01", True), ("k", False),
                             ("(?:ab|cd)", False), ("\\bpass", False), ("[a-z]+", False), ("(?:x){2}\u0e01", False),
                             ("\u30d1\u30b9", False)):
            with self.subTest(pattern=pattern):
                self.assertEqual(_may_start_with(pattern, re.IGNORECASE, letters), may)
        # the engine's own case folds: under re.IGNORECASE the Kelvin sign is a k and the long s an s
        latin = _run_letters("[a-z]", re.IGNORECASE)
        for pattern, may in (("\u212a", True), ("\u017f", True), ("[\u2120-\u212f]", True), ("\u0e01", False)):
            with self.subTest(pattern=pattern, run="latin"):
                self.assertEqual(_may_start_with(pattern, re.IGNORECASE, latin), may)
        self.assertFalse(_may_start_with("\u212a", re.IGNORECASE, letters))

    def test_a_short_label_that_starts_inside_a_thai_run_matches_as_the_vendored_regex(self):
        # a synthetic short label that starts with a Thai letter: after the long Thai label fails, the loop must find it
        # inside the run, as the vendored regex does
        from maisecrets.detection import regions
        original = regions.load_labels

        def with_label(language):
            out = original(language)
            return out + [regions.Label("foo", "\u0e01-foo", ())] if language == "en" else out
        regions.load_labels = with_label
        try:
            rules = [r for r in core._load_detect_secrets(("en", "th")) if r.id.startswith("ds-keyword")]
        finally:
            regions.load_labels = original
        label = self.labels()[0]
        key = J("hunter", "2x9", "Zq8")
        seen = 0
        for rule in rules:
            rx = rule.regex._build(rule.regex._labels) if isinstance(rule.regex, core._LabelSubset) else rule.regex
            vendored = re.compile(rx.pattern, rx.flags)
            for k in (1, 20, 70):
                for tail in (": " + key, " = '" + key + "';", ': "' + key + '"'):
                    text = label + self.KO * k + "-foo" + tail
                    n = vendored.groups + 1
                    want = [[(m.span(i), m.group(i)) for i in range(n)] for m in vendored.finditer(text)]
                    got = [[(m.span(i), m.group(i)) for i in range(n)] for m in rx.finditer(text)]
                    seen += bool(want)
                    with self.subTest(rule=rule.id, k=k, tail=tail[:3]):
                        self.assertEqual(got, want)
        self.assertGreater(seen, 0)

    def test_the_keyword_rules_match_as_their_vendored_regexes_after_thai_labels(self):
        pw = J("pass", "word")
        lines = []
        for label in self.labels():
            lines += [label + ": " + KEY, label + self.KO * 80 + " = '" + KEY + "';", label * 30 + ": " + KEY,
                      (label + self.KO * 70) * 3 + "=" + KEY, label + self.MARK * 90 + ":" + KEY,
                      label + self.KO * 120 + "x9_" + "`" + KEY + "`;", pw + " " + label + self.KO * 100 + ": " + KEY,
                      self.KO * 100 + label + "\u0e50" * 80 + ' = "' + KEY + '"']
            for k in (15, 16, 17, 31, 32, 33, 55, 56, 63, 64, 65):   # around the run of 64 and the 32 word characters
                for after in ("", "x" * 30, "x" * 31, "x" * 32, "x9_" * 70, self.MARK + "x" * 40):
                    lines.append(label + self.KO * k + after + ": " + KEY)
                    lines.append(label + self.KO * k + after + " = `" + KEY + "`;")
            for gap in (49, 50, 51):   # the tail reads at most 50 characters that are not blanks before the quote
                lines.append(label + self.KO * 70 + "-" * gap + "'" + KEY + "';")
                lines.append(label + self.KO * 20 + "-" * gap + ' "' + KEY + '"')
        for rule in core._load_detect_secrets(("en", "th")):
            rx = rule.regex._build(rule.regex._labels) if isinstance(rule.regex, core._LabelSubset) else rule.regex
            vendored = re.compile(rx.pattern, rx.flags)
            n = vendored.groups
            for line in lines:
                with self.subTest(rule=rule.id, line=line[:30]):
                    self.assertEqual([[(m.span(i), m.group(i)) for i in range(n + 1)] for m in rx.finditer(line)],
                                     [[(m.span(i), m.group(i)) for i in range(n + 1)] for m in vendored.finditer(line)])


class JsonInJsonTests(unittest.TestCase):
    """JSON inside a JSON string in a tool result (personal._quoted_json_hits): each quote, an escaped one too, starts
    a string, so `\\":\\"` many times with no plain quote read the rest of the text from each quote."""

    def test_escaped_quotes_scan_in_linear_time(self):
        pw = J("pass", "word")
        for make in (lambda n: (pw + '\\":\\"a, ') * (n // 14), lambda n: '{\\"a\\": ' + '\\"x\\", ' * (n // 6)):
            assert_linear(self, lambda text: D.findings(text, channel="tool"), make, 8000)

    def test_a_string_longer_than_the_limit_after_escaped_quotes_scans_once(self):
        # each escaped quote before a string of more than 200,000 parts read the whole string again: 400 took 5 s
        def make(n: int) -> str:
            return '{"a": "' + '\\":' * n + "b" * 200001 + '"}'
        base = min(self._timed(make(0)) for _ in range(2))
        self.assertLess(self._timed(make(400)), 2 * base + 0.5)

    @staticmethod
    def _timed(text: str) -> float:
        started = time.process_time()
        D.findings(text, channel="tool")
        return time.process_time() - started

    def test_the_reader_finds_the_strings_of_the_regex_around_the_limit(self):
        rx = re.compile(personal._JSON_STRING_RE.pattern)
        for size in (199999, 200000, 200001):
            for head in ("", '\\":', '\\":' * 3, "a" * 9 + '\\":'):
                text = 'x "' + head + "b" * (size - len(head) + head.count("\\")) + '" "' + "c" * 9 + '"'
                with self.subTest(size=size, head=head):
                    self.assertEqual([m.span(1) for m in personal._json_strings(text)],
                                     [m.span(1) for m in rx.finditer(text)])

    def test_a_birth_date_in_json_inside_a_json_string_stays_a_hit(self):
        # only the JSON reader finds this one: no keyword rule reads `date_of_birth`
        value = J("19", "84-03-17")
        text = json.dumps({"body": json.dumps({"date_of_birth": value})})
        at = text.index(value)
        self.assertEqual(hits(text, "tool"), [("json-personal-field", at, at + len(value))])


class NetrcTests(unittest.TestCase):
    """A run of digits after `machine` (label-netrc-password)."""

    def test_a_run_of_digits_after_machine_scans_in_linear_time(self):
        # the rule runs only on a text with its keyword `password`: 8,000 digits took 2.3 s before
        linear(self, lambda n: J("pass", "word") + "\nmachine " + "1" * n + "\n", 8000)

    def test_a_netrc_password_stays_a_hit_and_a_host_without_a_dot_or_digit_stays_text(self):
        pw = J("pw", "Q7", "rT9", "x")
        for host, found in (("build1.example.org", True), ("10.0.0.7", True), ("localhost", True),
                            ("host:8080", True), ("buildhost", False)):
            text = "machine " + host + " login ci password " + pw + "\n"
            at = text.index(pw)
            for channel in CHANNELS:
                with self.subTest(host=host, channel=channel):
                    want = [("label-netrc-password", at, at + len(pw))] if found else []
                    self.assertEqual(hits(text, channel, "label-netrc-password"), want)



class MarkdownRowTests(unittest.TestCase):
    """The row of a two-column Markdown table in a tool result (fields.md_key_value_hits)."""

    def test_blanks_in_a_table_row_scan_in_linear_time(self):
        for make in (lambda n: "| ab" + " " * n + "x\n", lambda n: "| ab | " + " " * n + "x\n"):
            assert_linear(self, lambda text: D.findings(text, channel="tool"), make, 8000)

    def test_a_date_of_birth_in_a_table_row_stays_a_hit(self):
        d = J("19", "87-03-", "21")
        for row in ("| Date of Birth | " + d + " |", "| **Date of Birth** :  |   " + d + "   |",
                    "|Date of Birth:|" + d + "|"):
            at = row.index(d)
            with self.subTest(row=row):
                self.assertEqual(hits(row, "tool"), [("birth-date-after-label", at, at + len(d))])
        self.assertEqual(hits("| Date of Birth |    |", "tool"), [])

    def test_a_cell_of_blanks_stays_no_hit(self):
        # the old regex took a cell of blanks as a value and the filter after it refused it; the new one takes none
        for row in ("| City |   |", "|Ab (|\t| "):
            for channel in CHANNELS:
                with self.subTest(row=row, channel=channel):
                    self.assertEqual(hits(row, channel), [])



DE = Detector(regions=Active(regions=["generic", "de"], languages=["en", "de"], source="test"), sources=NO_SOURCES,
              references=NO_REFERENCES, host=Host(user="", year=2026))
IP = J("81.169.", "145.73")
FIRST, SECOND = J("030 897", "64512"), J("0171 442", "3187")


class VersionWindowTests(unittest.TestCase):
    """The 40 characters before an address of four numbers: `version` and a run of letters before it."""

    def test_letters_after_version_before_an_address_scan_in_linear_time(self):
        # 24 letters took 3.8 s before and 22 about 1 s (4 times each 2 more letters); the window holds 40 characters
        linear(self, lambda n: "see version" + "a" * n + "! " + IP, 22)

    def test_a_version_label_still_makes_an_address_a_version(self):
        for label, found in (("version: ", False), ("app-version_2: ", False), ("release ", False), ("host ", True)):
            text = label + IP
            with self.subTest(label=label):
                self.assertEqual(hits(text, "tool"), [("ip#2", len(label), len(text))] if found else [])


class GermanPhoneTests(unittest.TestCase):
    """A second number after a German phone number with `unter` (phone-after-phone-word, region de)."""

    def test_blanks_after_a_phone_number_scan_in_linear_time(self):
        assert_linear(self, lambda text: DE.findings(text, channel="tool"),
                      lambda n: "Sie erreichen mich unter " + FIRST + " \t" * (n // 2) + "x", 8000)

    def test_a_second_number_after_oder_or_blanks_stays_a_hit(self):
        for sep in (" oder ", "\t\toder\t"):
            text = "Sie erreichen mich unter " + FIRST + sep + SECOND + "."
            a, b = text.index(FIRST), text.index(SECOND)
            with self.subTest(sep=sep):
                self.assertEqual([(m.kind, m.start, m.end) for m in DE.findings(text, channel="tool")],
                                 [("phone-after-phone-word", a, a + len(FIRST)),
                                  ("phone-after-phone-word", b, b + len(SECOND))])



class ValueShapeTests(unittest.TestCase):
    """The checks of a value after a label: a placeholder (changeme…), the name of a constant, a path."""

    def test_letters_after_changeme_scan_in_linear_time(self):
        # 22 letters took 0.3 s before (4 times each 2 more letters); 24 fail in seconds, 200 hung
        for lead in ("--" + J("pass", "word") + " ", "the " + J("pass", "word") + " is "):
            with self.subTest(lead=lead):
                linear(self, lambda n: "see " + lead + "change" + "me" + "a" * n + "!", 24)

    def test_a_long_value_after_changeme_scans_in_linear_time(self):
        finishes(self, "see --" + J("pass", "word") + " change" + "me" + "a" * 200 + "!")
        linear(self, lambda n: "see --" + J("pass", "word") + " change" + "me" + "a" * n + "!", 200)

    def test_capitals_after_a_password_colon_scan_in_linear_time(self):
        for unit in ("A", "AZ"):
            with self.subTest(unit=unit):
                linear(self, lambda n: "see " + J("pass", "word: ") + unit * (n // len(unit)) + "!", 8000)

    def test_letters_after_a_slash_after_a_key_word_scan_in_linear_time(self):
        linear(self, lambda n: "see api key access=/" + "a" * n + "1X", 8000)

    def test_a_placeholder_a_constant_and_a_path_stay_text_and_a_key_stays_a_hit(self):
        pw = J("pass", "word")
        for text in ("the " + pw + " is CHANGE_ME_2024", "--" + pw + " change" + "me_Prod7", pw + ": PROD-DB-PASS_7",
                     pw + ": MY_SECRET_VALUE_1", "api_key=/usr/local/bin/tool"):
            for channel in CHANNELS:
                with self.subTest(text=text, channel=channel):
                    self.assertEqual(hits(text, channel), [])
        for text, kind in (("--" + pw + " " + KEY, "label-cli-password"), ("access=/" + KEY, "generic-api-key"),
                           (pw + ": XQZ-RTV_12", "ds-keyword-colon")):
            for channel in CHANNELS:
                with self.subTest(text=text, channel=channel):
                    self.assertEqual([h[0] for h in hits(text, channel)], [kind])


class MongoTests(unittest.TestCase):
    URLS = ("mongodb://admin:" + J("Qz", "9xR7t") + "@db1.example.org:27017/appdb?ssl=true",
            "mongodb+srv://admin:" + J("Qz", "9xR7t") + "@cluster0-a.example.net/",
            "mongodb://ci_user:" + J("Qz", "9xR7t") + "@h1.example.org:27017,h2.example.org:27018"
            "/admin?replicaSet=rs0&w=1",
            "uri = 'mongodb://app_user:" + J("Qz", "9xR7t") + "@10.0.0.12/orders'")

    def test_the_mongodb_rule_reads_the_parts_of_a_url_as_upstream_does(self):
        import re
        from maisecrets.detection import vendored_patches
        patch = vendored_patches.BETTERLEAKS_PATCHES["mongodb-connection-string"]
        rule = next(r for r in D.rules() if r.id == "mongodb-connection-string")
        self.assertIn("[\\w.-]{1,252}", rule.regex.pattern)   # the patched rule is the one loaded
        upstream = re.compile(patch["expect"])
        for url in self.URLS:
            with self.subTest(url=url):
                got, want = rule.regex.search(url), upstream.search(url)
                self.assertIsNotNone(got)
                self.assertEqual((got.span(1), got.groupdict()), (want.span(1), want.groupdict()))

    def test_hyphens_after_a_mongodb_host_scan_in_linear_time(self):
        linear(self, lambda n: "see mongodb://" + J("us", "er") + ":aaa@aa" + "-" * n + "\x00", 8000)

    def test_a_mongodb_url_keeps_its_password_hit(self):
        word = J("Qz", "9xR7t")
        for url in ("mongodb://admin:" + word + "@db1.example.org:27017/appdb?ssl=true",
                    "mongodb+srv://admin:" + word + "@cluster0-a.example.net/"):
            at = url.index(word)
            for channel in CHANNELS:
                with self.subTest(url=url, channel=channel):
                    self.assertEqual(hits(url, channel), [("ds-basic-auth", at, at + len(word))])


class AddressLineTests(unittest.TestCase):
    """Many numbers of four parts on one line: each read its whole line, and each compiled a regex of its own."""

    def test_a_package_file_name_far_along_the_line_still_makes_a_number_a_version(self):
        # the line, not a window: a name 2,000 characters on still counts, and `.gzip` is no `.gz`
        self.assertEqual(hits("see " + IP + "/" + "a/" * 1001 + IP + ".nupkg", "tool"), [])
        text = "a " + IP + " " + "x" * 990 + IP + ".gzip"
        self.assertEqual(hits(text, "tool"), [("ip#2", 2, 2 + len(IP))])
        self.assertEqual(hits("a " + IP + " " + "b" * 2000 + "\n" + IP + ".gz", "tool"), [("ip#2", 2, 2 + len(IP))])

    def test_a_dotted_run_on_one_line_scans_in_linear_time(self):
        linear(self, lambda n: "see " + "1." * (n // 2) + "1\x00", 8000)

    def test_a_line_of_addresses_scans_in_linear_time(self):
        # a guard for the index of the line: the old code grew only about 9 times for 8 times the line, so this passes
        # there too; test_a_dotted_run_on_one_line_scans_in_linear_time is the witness of #246
        linear(self, lambda n: " ".join(J("81.169.", str(i % 200 + 10), ".", str(i % 250 + 1)) for i in range(n // 14)),
               8000)

    def test_a_number_before_its_package_file_stays_a_version(self):
        self.assertEqual(hits("see /" + IP + "/mypkg." + IP + ".nupkg", "tool"), [])
        self.assertEqual(hits("host " + IP + " and " + IP + ".nupkg later", "tool"), [])
        self.assertEqual(hits("a " + IP + " b", "tool"), [("ip#2", 2, 2 + len(IP))])


if __name__ == "__main__":
    unittest.main()
