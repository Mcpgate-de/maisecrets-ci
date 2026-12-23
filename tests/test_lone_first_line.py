"""A password alone on the first line of a field is masked (#240).

A tool result often holds a field whose first line is the password and whose next lines say what it is for
(`notes`, a ticket description, a chat message). No rule found it: the value has no label, and a token alone on a line
is also how an id, a word, a path or a hash looks. The step reads only the first line of a field (a fields= span or a
record string) that holds a line break and text after it, and only a token that looks made up: 8 to 32 characters,
small and capital letters, a digit and a sign, no code sign, no path or address, and the evidence of chance of a
value without a label (detect.bare_value_is_a_credential). It runs after the scan of before and adds a hit only where
no finding lies. Synthetic values only; each is built from parts, so the repository scan reads no literal.

Run: python3 -m unittest tests.test_lone_first_line -v
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one
from _timing import assert_linear  # noqa: E402

from maisecrets.detection import NO_REFERENCES, NO_SOURCES, Active, Detector, Host, leaves  # noqa: E402

D = Detector(regions=Active(regions=("generic", "de", "us"), languages=("en", "de"), source="lone-test"),
             sources=NO_SOURCES, references=NO_REFERENCES, host=Host(user="", year=2026))
PASSWORDS = ("Kx7#pQ2" + "!vR9m", "Tr0ub4dor" + "&3Lq", "N8w!" + "zR2p", "9fKq-" + "Lm2_xV7", "qW8%zM3" + "!tL5",
             "Sommer" + "2024!")
NOTE = "\nfor the staging database, valid until Friday"


def by_field(text: str, path=("notes",), start: int = 0, channel: str = "tool") -> list:
    return [(m.type, text[m.start:m.end]) for m in D.findings(text, channel=channel,
                                                              fields=[(start, len(text), path)])]


def plain(text: str) -> list:
    return [(m.type, text[m.start:m.end]) for m in D.findings(text, channel="tool")]


def by_leaf(obj) -> list:
    return [(leaf.path, m.type, leaf.value[m.start:m.end]) for leaf, m in leaves.findings_by_leaf(D, obj)
            if leaf is not None]


class LoneFirstLineTests(unittest.TestCase):
    def test_a_password_on_the_first_line_of_a_field_is_masked(self):
        for pw in PASSWORDS:
            with self.subTest(shape=len(pw)):
                self.assertEqual(by_field(pw + NOTE), [("SECRET", pw)])
                self.assertEqual(by_field("  " + pw + " \r" + NOTE), [("SECRET", pw)], "blanks and a CRLF around it")
                text = "notes: " + pw + NOTE
                self.assertEqual(by_field(text, start=7), [("SECRET", pw)], "a span inside the text")
                self.assertEqual(by_leaf({"notes": pw + NOTE}), [(("notes",), "SECRET", pw)])
                self.assertEqual(by_leaf({"comments": [{"body": pw + NOTE}]}),
                                 [(("comments", 0, "body"), "SECRET", pw)])

    def test_without_a_field_a_line_break_and_text_after_it_nothing_changes(self):
        pw = PASSWORDS[0]
        self.assertEqual([m.type for m in D.findings(pw + NOTE, channel="tool")], [], "no field")
        self.assertEqual(by_field(pw), [], "a field of one line: an id looks the same")
        self.assertEqual(by_field(pw + "\n   \n"), [], "only blanks after the line break")
        self.assertEqual(by_leaf({"notes": pw}), [])
        self.assertEqual(by_field(pw + NOTE, channel="prompt"), [], "a typed prompt keeps its strict rules")
        self.assertEqual(by_field("see below\n" + pw + NOTE), [], "not the first line")
        self.assertEqual(by_field("id7" + pw + NOTE, start=3), [], "a span that starts inside a token")
        self.assertEqual(by_field(pw + "Zq9" * 8 + NOTE), [], "a first line of more than 32 characters")

    def test_ids_words_code_and_hashes_on_a_first_line_stay_text(self):
        for first in ("#Issue" + "21222", "EncodingUTF8" + "BOM", "high160" + "Count++", "Wartungs" + "fenster",
                      "release-2026" + "-12-23", "550e8400-e29b-41d4-" + "a716-446655440000", "v2.14" + ".3-rc1",
                      "/srv/app/" + "Config2.yml", "user@" + "Example9.com", "--Boundary" + "Xy7_aa",
                      "QUJDRE" + "VGR0hJSktMTU5PUFFSU1RVVldYWVo=", "a3f9c2" + "e1b7d40c", "get_User" + "By_Id2",
                      "items[0]." + "Name2", "fooBar" + "Baz2!x" + "x" * 30, "my-Service" + "-v2",
                      "ABCD-" + "1234-EFGH",
                      "Passw0rd" + "123!", "your-Token" + "-123!", "ChangeMe" + "2024!", "A1b2C3d4-" + "E5f6",
                      "Ab12-Cd34" + "-Ef56", "Kx7#pQ2" + "\u00e9vR9m", "Kx7#pQ2" + "\u0007vR9m"):
            with self.subTest(first=first[:12]):
                self.assertEqual(by_field(first + NOTE), plain(first + NOTE))

    def test_a_hit_of_before_stays_as_it_was(self):
        # the step adds characters only where no finding lies: a labelled value on the first line keeps its hit
        pw = PASSWORDS[0]
        text = "password: " + pw + NOTE
        self.assertEqual(by_field(text), [("SECRET", pw)])
        before = [(m.kind, m.start, m.end) for m in D.findings(text, channel="tool")]
        after = [(m.kind, m.start, m.end) for m in D.findings(text, channel="tool", fields=[(0, len(text), ("x",))])]
        self.assertEqual(after, before)
        # a token that a rule of its format finds whole keeps that one finding: the step adds no second one over it
        key = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
        text = key + NOTE
        found = [(m.kind, m.start, m.end) for m in D.findings(text, channel="tool", fields=[(0, len(text), ("x",))])]
        self.assertEqual(len(found), 1)
        self.assertNotEqual(found[0][0], "lone-first-line")
        self.assertEqual(found, [(m.kind, m.start, m.end) for m in D.findings(text, channel="tool")])

    def test_in_test_code_it_counts_as_a_password_field_does(self):
        # the fixture check of the text runs on the hit as on any finding; in test code a value under a password field
        # is kept by the scan of before, and so is the same value on the first line of a notes field
        text = PASSWORDS[0] + NOTE

        def types(name):
            return [m.type for m in D.findings(text, channel="tool", path="tests/test_login.py",
                                               fields=[(0, len(text), (name,))])]
        self.assertEqual(types("notes"), types("password"))

    def test_many_fields_and_a_long_first_line_take_linear_time(self):
        from maisecrets.detection.field_lines import lone_added
        pw = PASSWORDS[0]
        step = lambda a: lone_added(a[0], [], a[1], "tool")   # noqa: E731

        def many(n):
            unit = pw + NOTE + "\n"
            return unit * n, [(i * len(unit), (i + 1) * len(unit), ("notes",)) for i in range(n)]

        def nested(n):   # a span from each line start to the end of the text
            text = (pw + "\n") * n
            return text, [(i * (len(pw) + 1), len(text), ("notes",)) for i in range(n)]

        assert_linear(self, step, many, 40000)
        assert_linear(self, step, nested, 40000)
        assert_linear(self, step, lambda n: ("Kx7#" * n + NOTE, [(0, 4 * n + len(NOTE))]), 400000)
        assert_linear(self, step, lambda n: ("K" + " " * n + "x\n" + " " * n + "y", [(0, 2 * n + 4)]), 400000)
        assert_linear(self, lambda a: D.findings(a[0], channel="tool", fields=a[1]), many, 400)

        def blank_first(n):   # a span from each blank of a long first line
            return " " * n + "\nx", [(a, n + 2) for a in range(n)]

        def blank_tail(n):   # spans of one first line that end in a long run of blanks
            text = pw + "\n" + " " * n + "x"
            return text, [(0, b) for b in range(len(pw) + 2, len(text) + 1)]

        assert_linear(self, step, blank_first, 40000)
        assert_linear(self, step, blank_tail, 40000)

    def test_spans_that_share_a_first_line_judge_its_token_once(self):
        from unittest import mock

        from maisecrets.detection import field_lines
        pw, calls = PASSWORDS[0], []
        real = field_lines._lone_token
        text = pw + NOTE
        spans = [(0, b) for b in range(len(pw) + 2, len(text) + 1)]
        with mock.patch.object(field_lines, "_lone_token", lambda v: calls.append(v) or real(v)):
            got = field_lines.lone_added(text, [], spans, "tool")
        self.assertEqual([(m.start, m.end) for m in got], [(0, len(pw))])
        self.assertEqual(len(calls), 1)

if __name__ == "__main__":
    unittest.main()
