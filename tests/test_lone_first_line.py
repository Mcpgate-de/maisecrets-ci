"""A password alone on the first line of a field is masked (#240).

A tool result often holds a field whose first line is the password and whose next lines say what it is for
(`notes`, a ticket description, a chat message). No rule found it: the value has no label, and a token alone on a line
is also how an id, a word, a path or a hash looks. The step reads only the first line of a field (a fields= span or a
record string) that holds a line break and text after it, and only a token that looks made up: 8 to 32 characters,
small and capital letters, a digit and a sign other than - _ +, no code sign, no path or address, no id or name of
parts, and the evidence of chance of a value without a label (detect.bare_value_is_a_credential). It runs last, after
the scan of before, the step of #245, its spread and the name service, and adds a hit only where no finding lies.
Synthetic values only; the repository scan (scripts/scan_tree.py) finds none of them.

Run: python3 -m unittest tests.test_lone_first_line -v
"""
from __future__ import annotations

import contextlib
import functools
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one
from _timing import assert_linear  # noqa: E402

# growth only, no CPU bound: GitHub windows-latest took 3.4 s of CPU for one large input. 60 s of wall time stops a hang
grows_linearly = functools.partial(assert_linear, hang=float("inf"), wall=60.0)

from maisecrets.detection import NO_REFERENCES, NO_SOURCES, Active, Detector, Host, leaves  # noqa: E402

D = Detector(regions=Active(regions=("generic", "de", "us"), languages=("en", "de"), source="lone-test"),
             sources=NO_SOURCES, references=NO_REFERENCES, host=Host(user="", year=2026))
PASSWORDS = ("Kx7#pQ2" + "!vR9m", "Tr0ub4dor" + "&3Lq", "N8w!" + "zR2p", "qW8%zM3" + "!tL5",
             "Sommer" + "2024!", "Kx7pQ2vR" + "9mZt#Lq", "Gamma" + "152*")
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
            with self.subTest(shape=PASSWORDS.index(pw)):
                self.assertEqual(by_field(pw + NOTE), [("SECRET", pw)])
                self.assertEqual(by_field("  " + pw + " \r" + NOTE), [("SECRET", pw)], "blanks and a CRLF around it")
                text = "notes: " + pw + NOTE
                self.assertEqual(by_field(text, start=7), [("SECRET", pw)], "a span inside the text")
                text = 'notes="' + pw + NOTE
                self.assertEqual(by_field(text, start=7), [("SECRET", pw)], "a span inside a token after a quote")
                self.assertEqual(by_leaf({"notes": pw + NOTE}), [(("notes",), "SECRET", pw)])
                self.assertEqual(by_leaf({"comments": [{"body": pw + NOTE}]}),
                                 [(("comments", 0, "body"), "SECRET", pw)])

    def test_without_a_field_a_line_break_and_text_after_it_nothing_changes(self):
        pw = PASSWORDS[0]
        self.assertEqual([m.type for m in D.findings(pw + NOTE, channel="tool")], [], "no field")
        self.assertEqual(by_field(pw), [], "a field of one line: an id looks the same")
        self.assertEqual(by_field(pw + "\n   \n"), [], "only blanks after the line break")
        text = pw + NOTE
        self.assertEqual(D.findings(text, "tool", fields=[(0, len(pw) + 1, ("notes",))]), [],
                         "the text after the line break lies outside the span")
        self.assertEqual(by_leaf({"notes": pw}), [])
        self.assertEqual(by_field(pw + NOTE, channel="prompt"), [], "a typed prompt keeps its strict rules")
        self.assertEqual(by_field("see below\n" + pw + NOTE), [], "not the first line")
        self.assertEqual(by_field("\n" + pw + NOTE), [], "a blank first line")
        self.assertEqual(by_field(pw + " for db" + NOTE), [], "two tokens on the first line")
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
                      "Ab12-Cd34" + "-Ef56", "Kx7#pQ2" + "\u00e9vR9m", "Kx7#pQ2" + "\u0007vR9m",
                      "hT4" + "vB8nQz2w"):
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

    def test_in_test_code_a_fixture_stays_a_fixture(self):
        # the hit goes through core.is_fixture as a finding of the scan does: in test code a value under a password
        # field is a fixture for the scan of before, and the step drops it too (Gate B round 2)
        pw = PASSWORDS[0]
        text = pw + "\nx y"

        def kinds(name, path, entry="findings"):
            fields = [(0, len(text), (name,))]
            if entry == "with":
                return [m.kind for m in D.findings_with(text, "tool", path, fields=fields).findings]
            if entry == "leaf":
                return [m.kind for _l, m in leaves.findings_by_leaf(D, {name: text}, path=path)]
            return [m.kind for m in D.findings(text, channel="tool", path=path, fields=fields)]
        for entry in ("findings", "with", "leaf"):
            with self.subTest(entry=entry):
                self.assertEqual(kinds("password", "tests/test_login.py", entry), [])
                self.assertEqual(kinds("notes", "tests/test_login.py", entry), [])
                self.assertEqual(kinds("notes", "src/app.py", entry), ["lone-first-line"])

    def test_a_test_marker_alone_makes_a_fixture(self):
        # no path (the default ""): the marker before the field is enough, as for core.is_fixture (codex round 3). A
        # record string is read alone, from its first line, so no marker can stand before its hit there
        head = "def test_login():\n"
        text = head + PASSWORDS[0] + NOTE
        fields = [(len(head), len(text), ("notes",))]
        self.assertEqual(D.findings(text, "tool", fields=fields), [])
        self.assertEqual(D.findings_with(text, "tool", fields=fields).findings, [])
        plain_head = "the login:\n"
        text = plain_head + PASSWORDS[0] + NOTE
        self.assertEqual([m.kind for m in D.findings(text, "tool", fields=[(len(plain_head), len(text), ("notes",))])],
                         ["lone-first-line"])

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

        grows_linearly(self, step, many, 20000)
        grows_linearly(self, step, nested, 40000)

        def nested_cr(n):   # the same with CR alone: the window of each hit reads to the LF, here the end
            text = (pw + "\r") * n
            return text, [(i * (len(pw) + 1), len(text), ("notes",)) for i in range(n)]
        grows_linearly(self, step, nested_cr, 40000)
        grows_linearly(self, step, lambda n: ("Kx7#" * n + NOTE, [(0, 4 * n + len(NOTE))]), 400000)
        grows_linearly(self, step, lambda n: ("K" + " " * n + "x\n" + " " * n + "y", [(0, 2 * n + 4)]), 400000)
        grows_linearly(self, lambda a: D.findings(a[0], channel="tool", fields=a[1]), many, 400)

        def blank_first(n):   # a span from each blank of a long first line
            return " " * n + "\nx", [(a, n + 2) for a in range(n)]

        def blank_tail(n):   # spans of one first line that end in a long run of blanks
            text = pw + "\n" + " " * n + "x"
            return text, [(0, b) for b in range(len(pw) + 2, len(text) + 1)]

        grows_linearly(self, step, blank_first, 40000)
        # a long first line of signs and a span from each of its characters: the length is checked before a copy
        grows_linearly(self, step, lambda n: ("?" * n + "\nx", [(a, n + 2) for a in range(n)]), 40000)
        grows_linearly(self, step, blank_tail, 40000)
        text, spans = blank_tail(40000)
        self.assertEqual([(m.start, m.end) for m in step((text, spans))], [(0, len(pw))], "the last span finds it")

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

    def test_hits_on_one_long_line_read_each_line_once(self):
        # with CR alone each hit was on one line of the whole text, and 2,000 hits read it 2,000 times: 16.4 times
        # the time for 8 times the input in Linux CI. The grep line of a line start is now read once (#279): here its
        # first token is long, and each hit after a CR shares its LF line
        from unittest import mock

        from maisecrets.detection import field_lines, text_index
        pw, calls = PASSWORDS[0], []
        real = text_index.grep_context_path
        head = "x" * 2000 + " \r"
        text = head + (pw + "\r") * 2000
        spans = [(len(head) + i * (len(pw) + 1), len(text), ("notes",)) for i in range(2000)]
        with mock.patch.object(text_index, "grep_context_path", lambda line: calls.append(len(line)) or real(line)):
            got = field_lines.lone_added(text, [], spans, "tool")
        self.assertEqual(len(got), 1999, "each first line but the last, which has no token after it")
        self.assertLessEqual(sum(calls), len(text), "the line is read once")

    def test_many_field_starts_on_one_line_read_the_line_once(self):
        # a record scan with a field start at each value of one long line: keyed by line and field start, each field
        # read the rest of the line for its grep line (#279, item 3); now each field reads its own first token
        from unittest import mock

        from maisecrets.detection import field_lines, text_index
        pw, calls = PASSWORDS[0], []
        real = text_index.grep_context_path
        unit = pw + "\r" + "note" + "\r"
        head = "tests/a.py:4: x\r"   # a grep line of a test file: each field start reads its own grep line too
        text = head + unit * 2000
        starts = [0] + [len(head) + i * len(unit) for i in range(2000)]
        spans = [(a, a + len(unit), ("notes",)) for a in starts[1:]]
        with text_index.record_fields(text, starts), \
                mock.patch.object(text_index, "grep_context_path", lambda line: calls.append(len(line)) or real(line)):
            got = field_lines.lone_added(text, [], spans, "tool")
        self.assertEqual(len(got), 2000)
        self.assertLessEqual(sum(calls), len(text), "each field reads its own part, not the rest of the line")

    def test_the_grep_path_of_an_earlier_field_keeps_the_password(self):
        # codex review of #279: the window from the field start found the password, the index of the whole text read
        # the grep path of the field before it on the same line and took the password for a fixture
        from maisecrets.detection import field_lines, text_index
        pw = PASSWORDS[0]
        for prefix in ("tests/test_a.py-4-\r", "tests/test_a.py:4: \r", "  tests/test_a.py-4- x\r"):
            text = prefix + pw + "\rnote"
            a = len(prefix)
            for warm in (False, True):
                with self.subTest(prefix=prefix, warm=warm), text_index.record_fields(text, [0, a]):
                    text_index._TEXT_INDEX.text = None
                    if warm:
                        text_index._newlines(text)
                    got = field_lines.lone_added(text, [], [(a, len(text), ("notes",))], "tool")
                    self.assertEqual([(m.start, m.end) for m in got], [(a, a + len(pw))])
        head = "tests/test_a.py-4- "   # a grep line in the field itself stays a fixture
        text = head + pw + "\rnote"
        for warm in (False, True):
            with self.subTest(own=True, warm=warm), text_index.record_fields(text, [0]):
                text_index._TEXT_INDEX.text = None
                if warm:
                    text_index._newlines(text)
                spans = [(len(head), len(text), ("notes",))]
                self.assertEqual(field_lines.lone_added(text, [], spans, "tool"), [])
                text_index._TEXT_INDEX.text = None
                other = "src/app.py-4- " + pw + "\rnote"
                got = field_lines.lone_added(other, [], [(14, len(other), ("notes",))], "tool")
                self.assertEqual(len(got), 1, "the same line of a file that is no test keeps it")

    def test_the_search_back_reads_each_character_at_most_twice(self):
        # codex reviews of #279: each search back read to the line break before its field again, so many short
        # fields after a long one read the long one again each. The line start of each hit is now searched from the
        # hit before it, and the line above each line is kept: both searches back count here
        from maisecrets.detection import field_lines, text_index
        pw = PASSWORDS[0]
        read = [0]

        class Counted(str):
            def rfind(self, sub, a=0, b=None):
                b = len(self) if b is None else b
                i = str.rfind(self, sub, a, b)
                read[0] += b - (a if i < 0 else i)
                return i
        head, tail = " " * 200000, " " * 2000   # no line break at the end of a field
        units = [(pw + "\rnote" + tail, 0), ("a\n" + pw + "\rnote" + tail, 2)] * 50
        starts, spans, out = [0], [], [head]
        for unit, at in units:
            a = len("".join(out))
            starts.append(a)
            spans.append((a + at, a + len(unit), ("notes",)))
            out.append(unit)
        text = Counted("".join(out))
        with text_index.record_fields(text, starts):
            got = field_lines.lone_added(text, [], spans, "tool")
        self.assertEqual(len(got), 100)
        # the search for the line start of each hit and the one for each line above read disjoint ranges each
        self.assertLessEqual(read[0], 2 * len(text) + 64 * len(units), "each character about twice at most")

    def test_a_long_grep_prefix_takes_linear_time(self):
        # grep_context_path searched the part before each -N- split again: "x-1-" 2,000 times took 0.36 s (#279).
        # The prefix stands on the line of the hit: a CR ends the line of the test-code check
        pw = PASSWORDS[0]
        step = lambda a: lone_added_step(a)   # noqa: E731

        def make(n):
            text = "x-1-" * n + " " + pw + "\rnext"
            return text, [(4 * n + 1, len(text), ("notes",))]
        text, spans = make(64)
        self.assertEqual([(m.start, m.end) for m in step((text, spans))], [(4 * 64 + 1, 4 * 64 + 1 + len(pw))])
        grows_linearly(self, step, make, 8000)

    def test_the_file_of_a_context_line_is_the_one_of_before(self):
        # the one pass of grep_context_path gives the answer of the search of each part before a split (#279)
        import random
        import re

        from maisecrets.detection import text_index
        name = re.compile(r"(?:^|[/\\])[^/\\]*[^/\\.-]\.[A-Za-z0-9]{1,8}$")

        def before(line):
            head = line[:len(line) - len(line.lstrip())]
            token = line[len(head):].split(None, 1)[0] if line.strip() else ""
            paths = [token[:m.start()] for m in re.finditer(r"-\d+-", token) if name.search(token[:m.start()])]
            return paths[0] if len(paths) == 1 else ""
        edges = ["a.12345678-1-", "a.123456789-1-", "C:\\tests\\a.12345678-123456789012345-x",
                 "tests/t\u00e4st_\u00fc.py-3-x", "tests/\u0442\u0435\u0441\u0442.py-\u0663-x", "a.py-1-b.py-2-",
                 "a.py-1-b-2-", "a-1-b.py-2-", "a.py--1-", "a.py-1--2-", "a.py---3-", "-1-a.py-2-",
                 "x" * 300 + ".py-1-", "x" * 300 + ".toolongext-1-", "x" * 300 + ".-1-", "./a.b-1-", "a/.b-1-",
                 "a\\.py-1-", ".py-1-", "a.p-y-1-", "  tests/a.py-1-  b", ""]
        for line in edges:
            with self.subTest(line=line):
                self.assertEqual(text_index.grep_context_path(line), before(line))
        rnd = random.Random(279)
        parts = ["-1-", "-23-", "a", "Z", ".", ".py", ".toolongext", "/", "\\", "-", "x.y", "test_a.py", " ", "\t",
                 "tests/", "C:", "9", "_", ".-", "a.b-2-", "..", "q.tar.gz"]
        for _ in range(20000):
            line = "".join(rnd.choice(parts) for _ in range(rnd.randint(0, 12)))
            with self.subTest(line=line):
                self.assertEqual(text_index.grep_context_path(line), before(line))

    def test_the_answer_does_not_depend_on_the_cache_or_the_index(self):
        # codex reviews of #279: the step of before (0.9.66) read a hit by the state of an index, through the whole
        # text or through a window from the field start, and the two gave other answers. A new reading made fixtures
        # that 0.9.66 did not make (1,014 of 1,300 differences). Now a hit is a fixture only if both readings of
        # 0.9.66 say so (next_fixture, a frozen copy of them): random record layouts (CR, LF, CRLF, a field start
        # inside a line, fields of many lines, markers and grep lines in this field and in earlier ones) give no
        # fixture that either reading of 0.9.66 does not give, with no cache, a cache filled in any order, and an
        # index of the whole text; lone_added judges exactly the expected hits and keeps exactly the others
        import collections
        import random
        from types import SimpleNamespace
        from unittest import mock

        from maisecrets.detection import field_lines
        from maisecrets.detection import text_index as ti
        rnd = random.Random(2793)
        heads = ["def test_login():", "    assert ok", "import pytest", "describe('x', () => {", "class Db:",
                 "class TestX:", "class Test", "    def test_c(self):", "config:", "tests/test_a.py:3: x",
                 "tests/test_a.py-4- x", "src/app.py-2- x", "diff --git a/t b/t", "+++ b/app.py",
                 "@@ -1 +1 @@ class Db", "note", "", "x", "user = admin"]
        prefixes = ["", "", "", "tests/a.py-4- ", "tests/test_a.py:4: ", "src/app.py:4: ", "@@ ", "x "]
        seps = ["\n", "\r", "\r\n"]
        real, count = field_lines._fixture, collections.Counter()
        for case in range(300):
            parts, pws, starts, pos = [], [], [0], 0
            for _ in range(rnd.randint(5, 90)):
                r = rnd.random()
                if r < 0.15 and pos:
                    starts.append(pos)   # a field starts here: after a break or inside a line
                if r < 0.35:
                    pre = rnd.choice(prefixes)
                    pws.append(pos + len(pre))
                    piece = pre + rnd.choice(PASSWORDS) + rnd.choice(seps) + "note"
                else:
                    piece = rnd.choice(heads)
                piece += rnd.choice(seps + seps + [""])
                parts.append(piece)
                pos += len(piece)
            text, starts = "".join(parts), sorted(set(starts))
            for fields in (None, starts):
                with self.subTest(case=case, fields=bool(fields)):
                    layout = ti.record_fields(text, fields) if fields else contextlib.nullcontext()
                    with layout:
                        before = [next_fixture(text, p, "", fields) for p in pws]
                        want = [w and n for w, n in before]
                        ti._TEXT_INDEX.text = None
                        cold = [real(SimpleNamespace(start=p), text) for p in pws]
                        known, order = {}, list(range(len(pws)))
                        rnd.shuffle(order)
                        warm = dict((i, real(SimpleNamespace(start=pws[i]), text, known)) for i in order)
                        ti._newlines(text)
                        for name, rx in (("diff", ti._DIFF_FILE_RE), ("marker", ti._TEST_MARKER_RE)):
                            ti._positions(text, name, rx)
                        indexed = [real(SimpleNamespace(start=p), text, known) for p in pws]
                        ti._TEXT_INDEX.text = None
                        seen = []
                        check = lambda m, t, known=None, late=None: seen.append(  # noqa: E731
                            (m.start, real(m, t, known, late))) or seen[-1][1]
                        spans = [(p, ti.field_end(text, p), ("notes",)) for p in pws]
                        with mock.patch.object(field_lines, "_fixture", check):
                            got = field_lines.lone_added(text, [], spans, "tool")
                        tok = [text[p:p + 32].split("\r")[0].split("\n")[0] for p in pws]
                        judged = [p for p, v in zip(pws, tok) if (not p or text[p - 1] not in field_lines._LONE_GLUE)
                                  and field_lines._lone_token(v)]
                    self.assertEqual(cold, want)
                    self.assertEqual([warm[i] for i in range(len(pws))], want)
                    self.assertEqual(indexed, want)
                    self.assertEqual([p for p, _ in seen], judged, "lone_added judges each expected hit")
                    self.assertEqual([a for _, a in seen], [want[pws.index(p)] for p in judged])
                    self.assertEqual([m.start for m in got], [p for p in judged if not want[pws.index(p)]])
                    for (w, n), x in zip(before, want):
                        count["fixture" if x else "kept"] += 1
                        count["fixture of the whole text only"] += w and not n
                        count["fixture of the window only"] += n and not w
                    count["judged"] += len(judged)
                    count["judged fixture"] += sum(want[pws.index(p)] for p in judged)
                    if fields:
                        count["a field start inside a line"] += sum(1 for f in starts if f and text[f - 1] != "\n")
        for name in ("fixture", "kept", "fixture of the whole text only", "fixture of the window only", "judged",
                     "judged fixture", "a field start inside a line"):
            self.assertGreater(count[name], 50, (name, dict(count)))
        self.assertGreater(count["judged"] - count["judged fixture"], 1000, dict(count))

    def test_the_layouts_of_the_codex_reviews_keep_the_answer_of_before(self):
        # each one gave fewer findings than 0.9.66 or depended on the state of the index (codex reviews of #279)
        from types import SimpleNamespace

        from maisecrets.detection import field_lines
        from maisecrets.detection import text_index as ti
        pw = PASSWORDS[0]
        for prefix in ("x\rimport pytest\r", "class Test\r\n", "x\rtests/a.py:4: "):
            text = prefix + pw + NOTE
            for warm in (False, True):
                with self.subTest(prefix=prefix, warm=warm):
                    ti._TEXT_INDEX.text = None
                    if warm:
                        ti._newlines(text)
                    found = D.findings(text, channel="tool", fields=[(len(prefix), len(text), ("notes",))])
                    self.assertEqual(len(found), 1)
        head = "x\r" + "import pytest\r"   # a marker at the start of a field after a CR: the whole text reads none
        text = head + pw + "\rnote"
        for warm in (False, True):
            with self.subTest(warm=warm), ti.record_fields(text, [0, 2]):
                ti._TEXT_INDEX.text = None
                if warm:
                    ti._newlines(text)
                got = field_lines.lone_added(text, [], [(len(head), len(text), ("notes",))], "tool")
                self.assertEqual(len(got), 1)
        text = "x\r" + "tests/a.py-4-x" + ".py-2-"   # the window reads a grep line, the whole text another one
        hit = SimpleNamespace(start=len(text) - len(".py-2-") - 1)
        for known in (None, {}):
            with ti.record_fields(text, [0, 2, len(text) - len(".py-2-")]):
                self.assertFalse(field_lines._fixture(hit, text, known))

    def test_a_long_path_takes_linear_time_in_the_test_path_check(self):
        # codex verify of #279: `.e2e.` 1,000, 2,000 and 4,000 times in a grep path took 0.038, 0.159 and 0.635 s;
        # each start of a part read the rest of it. `.env` and a cassettes folder before an LF did the same
        import random
        import re

        from maisecrets.detection import text_index as ti
        old_test = re.compile(r"(?:^|[/\\])(?i:tests?|__tests__|spec|testdata|test_data|e2e)[/\\]"
                              r"|(?:^|[/\\]|[a-z])Tests?\.\w+$|(?:^|[/\\])[^/\\]*[._-]e2e[._-][^/\\]*$"
                              r"|(?:^|[/\\])(?:test_[^/\\]*|[^/\\]*_test\.\w+|[^/\\]*\.(?:test|spec)\.\w+"
                              r"|conftest\.py)$")
        old_real = re.compile(r"(?i)(?:^|[/\\])(?:\.env[^/\\]*|[^/\\]*\.env(?:\.[^/\\]*)?|[^/\\]*\.har"
                              r"|[^/\\]*\.har\.\w+|(?:cassettes?|(?:__)?recordings?(?:__)?|recorded|tapes|vcr"
                              r"|__nock-fixtures__)[/\\].*)$")
        rnd = random.Random(2794)
        parts = ["/", "\\", ".", "-", "_", "e2e", "E2E", "tests", "test_a", "x", ".env", ".har", ".json", "cassettes",
                 "recorded", "Test", "conftest.py", "\n", "a.py", "spec", ".test.", "_test.go", " "]
        for _ in range(30000):
            path = "".join(rnd.choice(parts) for _ in range(rnd.randint(0, 9)))
            with self.subTest(path=path):
                want = bool(path) and bool(old_test.search(path)) and not old_real.search(path)
                self.assertEqual(ti.is_test_path(path), want)
        for make in (lambda n: "src/" + ".e2e." * n + "/app.py", lambda n: "tests/" + ".env." * n + "/app.py",
                     lambda n: "tests/x" + ".env" * n + "/", lambda n: "tests/" + "cassettes/" * n + "\nx"):
            grows_linearly(self, lambda p: [ti.is_test_path(p) for _ in range(20)], make, 4000)
        pw = PASSWORDS[0]

        def grep(n):
            text = "src/" + ".e2e." * n + "/app.py:4: " + pw + "\rnext"
            return text, [(len(text) - len(pw) - 5, len(text), ("notes",))]
        self.assertEqual(len(lone_added_step(grep(10))), 1)
        grows_linearly(self, lone_added_step, grep, 4000)



def _next_in_test_code(text: str, start: int, path: str, field: int) -> bool:
    """text_index.in_test_code of 0.9.66 (origin/next 844865db), frozen, with its index computed for each call."""
    import bisect
    import re

    from maisecrets.detection import text_index as ti
    if ti.is_test_path(path):
        return True
    nl = [m.start() for m in re.finditer("\n", text)]
    i = bisect.bisect_left(nl, start)
    line_start, line_end = (nl[i - 1] + 1 if i else 0), (nl[i] if i < len(nl) else len(text))
    m = ti._GREP_PATH_RE.match(text, line_start)
    if m and ti.is_test_path(m.group(1)):
        return True
    if not m:
        ctx = ti.grep_context_path(text[line_start:line_end])
        if ctx and ti.is_test_path(ctx):
            return True
    i = bisect.bisect_left(nl, line_start)
    begin = max(nl[i - 41] + 1 if i > 40 else 0, field)

    def at(rx):
        return [m.start() for m in rx.finditer(text)]
    diffs = at(ti._DIFF_FILE_RE)
    j = bisect.bisect_left(diffs, line_start)
    if j and diffs[j - 1] >= begin:
        begin = diffs[j - 1]
    markers = at(ti._TEST_MARKER_RE)
    k = bisect.bisect_left(markers, begin)
    if k < len(markers) and markers[k] < line_end:
        return True
    defs = at(ti._TEST_METHOD_RE)
    k = bisect.bisect_left(defs, line_end) - 1
    if k < 0 or defs[k] < begin:
        return False
    classes = at(ti._CLASS_LINE_RE)
    c = bisect.bisect_left(classes, line_end) - 1
    if c < 0 or classes[c] < begin:
        return True
    return bool(ti._TEST_CLASS_LINE_RE.match(text, classes[c]))


def next_fixture(text: str, start: int, path: str = "", starts=None) -> tuple:
    """The two readings of the test-code check of the step in 0.9.66 (field_lines._fixture of origin/next 844865db),
    frozen: (the whole text, the window from the field start to the LF after the hit). 0.9.66 gave one of them by the
    state of its index."""
    starts = starts or [0]
    field = max([s for s in starts if s <= start] or [0])
    whole = _next_in_test_code(text, start, path, field)
    a = text.rfind("\n", 0, start) + 1
    for _ in range(40):
        if not a:
            break
        a = text.rfind("\n", 0, a - 1) + 1
    e = text.find("\n", start)
    a = max(a, field)
    window = _next_in_test_code(text[a:len(text) if e < 0 else e + 1], start - a, path, 0)
    return whole, window

def lone_added_step(a):
    from maisecrets.detection.field_lines import lone_added
    return lone_added(a[0], [], a[1], "tool")


class FilterTests(unittest.TestCase):
    """Gate B of #240: each filter refuses a token that the evidence of chance takes and no other filter refuses."""

    def assert_text(self, first):
        from maisecrets.detection import core
        self.assertTrue(core.bare_value_is_a_credential(first), "the evidence of chance takes it")
        self.assertEqual(by_field(first + NOTE), plain(first + NOTE))

    def test_each_filter_refuses_its_token(self):
        for c in "\"'`()[]{}<>=,;/\\:@.":
            with self.subTest(sign=c):
                self.assert_text("Kx7" + c + "pQ2!vR9m")
        for name, first in (("markup around it", "**Deploy" + "1**"), ("markup in it", "**Step7" + "**!"),
                            ("code marks", "`Kx7#pQ2" + "!vR9m`"), ("URL encoding", "Cache%20" + "Login9"),
                            ("URL encoding last", "Kx7!pQ2v" + "R9m%3D"),
                            ("a short run in one case", "Build-qzx" + "9!"),
                            ("one mark around it", "*Kx7#pQ2" + "vR9*"),
                            ("one low line around it", "_Kx7#pQ2" + "vR9_"),
                            ("no small letter", "KXQZ7#P2!VR9M"), ("no capital", "kxqz7#p2!vr9m"),
                            ("no digit", "Kxq#pQz!vRwm"), ("7 characters", "Kx7#pQ!"), ("a flag", "-Kx7#pQ2!vR9m"),
                            ("a comment", "#Kx7#pQ2!vR9m"), ("++ last", "Kx7#pQ2!vR9m++"),
                            ("-- last", "Kx7#pQ2!vR9m--"),
                            ("a ticket key first", "QX-7Kp#2!vRm9"), ("a type prefix", "cus_Kx7#pQ2!vR9m"),
                            ("base64 text", "QWxhZGRpbjpv!x9"), ("a platform", "Debian12!Aarch64"),
                            ("a word of the list", "Update7!Queue"), ("camelCase", "isCronEnabled3?"),
                            ("camelCase and a number", "UsersBuild#6570"), ("a device", "FRITZ!Box-7590"),
                            ("letters, digits and - _ + only", "9fKq-Lm2_xV7"), ("base64url", "Zqxvkt7-Wbrnmp9"),
                            ("a hex error number", "Error!0x80004005"),
                            ("base64", "Kx7pQ2vR9m+Zt")):
            with self.subTest(filter=name):
                self.assert_text(first)

    def test_joined_tech_names_and_references_are_refused(self):
        # Gate B round of 891dee4f: tech names joined by | & !, and a reference (a short word, # and a code, or
        # another sign and 6 hex digits or more), in id fields too through the exact spread
        for first in ("IPv6|" + "IPv4", "macOS|" + "iOS17", "OAuth2&" + "OIDC", "PCIe4|" + "NVMe", "DDR5&" + "PCIe5",
                      "Http2&" + "Grpc", "Kafka3&" + "Zk", "IPv6!" + "Only", "PO#" + "A12bC3d", "SKU#" + "Ab12Cd34",
                      "Inv#" + "2024aBc", "Order#" + "x7Kp2Q", "Ref#" + "AbCd1234", "RMA#" + "7aB2c9",
                      "Err!" + "88E6DE68", "Job|" + "29d1aFf"):
            with self.subTest(first=first[:4]):
                self.assert_text(first)

    def test_a_password_beside_a_joined_or_reference_form_stays_masked(self):
        # a long or camelCase part is no tech name, a prefix in small letters is no reference word, and a hex code of
        # five digits after a sign other than # stays a password (Abc!E42a7)
        for first in ("TheBox" + "V4&Sun", "xDelta" + "7!Kq", "dfwsy#" + "FRZ2616", "ysrrCK#" + "ym2591",
                      "Abc!" + "E42a7", "Kx7#pQ2" + "!vR9m"):
            with self.subTest(first=first[:4]):
                self.assertEqual(by_field(first + NOTE), [("SECRET", first)])

    def test_short_or_mixed_case_humps_are_no_words(self):
        # a name needs words: humps of three letters, one small letter or a word in mixed case make no name; a code of
        # hex digits needs a word of four letters beside it; two numbers need a run of three letters
        for first in ("TheBox" + "V4&Sun", "xDelta" + "7!Kq", "uPdate" + "7!Kq", "Abc!" + "E42a7", "Ab3Cd5" + "Ef!"):
            with self.subTest(first=first[:6]):
                self.assertEqual(by_field(first + NOTE), [("SECRET", first)])

    def test_a_span_after_an_underscore_starts_inside_a_token(self):
        pw = PASSWORDS[0]
        for glue in ("_", "-", "+", "%", "x", "7"):
            with self.subTest(glue=glue):
                self.assertEqual(by_field("id" + glue + pw + NOTE, start=3), [])

    def test_the_result_is_in_the_order_of_the_text(self):
        from maisecrets.detection import Match
        from maisecrets.detection.field_lines import lone_added
        pw = PASSWORDS[0]
        text = pw + NOTE
        later = Match("probe", "SECRET", "staging", text.index("staging"), text.index("staging") + 7, 1.0, None)
        got = lone_added(text, [later], [(0, len(text))], "tool")
        self.assertEqual([(m.kind, m.start) for m in got], [("lone-first-line", 0), ("probe", later.start)])

    def test_a_key_part_of_findings_with_keeps_its_place_through_findings_with(self):
        from unittest import mock

        from maisecrets.detection import Match, late_rules
        pw = PASSWORDS[0]
        text = pw + NOTE
        part = Match("private-key-body", "SECRET", pw[2:9], 2, 9, 1.0, None)
        with mock.patch.object(late_rules, "keys", lambda *a, **k: [part]):
            got = D.findings_with(text, "tool", fields=[(0, len(text), ("notes",))]).findings
        self.assertEqual([(m.kind, m.start, m.end) for m in got], [("private-key-body", 2, 9)])

    def test_a_key_part_of_findings_with_keeps_its_place(self):
        from maisecrets.detection import Match
        from maisecrets.detection.field_lines import lone_added
        pw = PASSWORDS[0]
        text = pw + NOTE
        part = Match("auth-scheme-any-case", "SECRET", pw[2:9], 2, 9, 1.0, None)
        self.assertEqual(lone_added(text, [], [(0, len(text))], "tool", also=[part]), [])
        self.assertEqual(len(lone_added(text, [], [(0, len(text))], "tool")), 1)

    def test_a_typed_prompt_keeps_its_strict_rules_in_a_record(self):
        pw = PASSWORDS[0]
        obj = {"notes": pw + NOTE}
        self.assertEqual(list(leaves.findings_by_leaf(D, obj, channel="prompt")), [])
        self.assertEqual(len(list(leaves.findings_by_leaf(D, obj, channel="tool"))), 1)

    def test_a_label_that_names_no_secret_keeps_the_value(self):
        pw = PASSWORDS[0]
        text = pw + NOTE
        for label in ("nextPageToken", "api_key_id", "key", "token_expires_at"):
            with self.subTest(label=label):
                self.assertEqual(D.findings(text, "tool", fields=[(0, len(text), (label,))]), [])
                self.assertEqual(by_leaf({label: text}), [])
        self.assertEqual(by_field(text), [("SECRET", pw)], "the label notes names no id")
        both = [(0, len(text), ("nextPageToken",)), (0, len(text), ("notes",))]
        self.assertEqual([m.kind for m in D.findings(text, "tool", fields=both)], ["lone-first-line"],
                         "one label of the span that does not keep it is enough")


class Remote:
    """A name service that answers one span over the start of the text unless a finding lies there (the contract)."""
    format = "stub"

    def __init__(self, end):
        self.end, self.sent = end, []

    def ask(self, text, occupied, deadline=None):
        from maisecrets.detection.remote import OFF
        self.sent.append(list(occupied))
        free = not any(a < self.end and 0 < b for a, b in occupied)
        return ([(0, self.end, "PERSON", 0.9)] if free else []), OFF


def covered(found) -> set:
    return {i for m in found for i in range(m.start, m.end)}


class ReviewTests(unittest.TestCase):
    """Gate A of #240: the step runs after next's scan, the step of #245, its spread and the name service, and adds
    characters only."""

    def test_a_record_keeps_the_longer_value_that_the_step_of_245_spread(self):
        short = PASSWORDS[0]
        long = short + "-More9" + "Data"
        parts = {"note": short + "\nmore", "description": "AUTH " + long + "\nOK", "copy": long}
        for order in (("note", "description", "copy"), ("copy", "description", "note"),
                      ("description", "copy", "note")):
            with self.subTest(order=order):
                obj = {k: parts[k] for k in order}
                got = {}
                for leaf, m in leaves.findings_by_leaf(D, obj):
                    got.setdefault(leaf.path[0], set()).update(range(m.start, m.end))
                self.assertEqual(got.get("copy"), set(range(len(long))))
                self.assertEqual(got.get("description"), set(range(5, 5 + len(long))))
                self.assertEqual(got.get("note"), set(range(len(short))))

    def test_a_value_spreads_as_found_with_its_signs(self):
        # the spread of before strips *_~` at the ends; a password keeps them, also at 8 characters
        for v in ("Gamma152" + "*", "Kx7#pQ2!vR9m" + "*", "&Sommer" + "2024*", "Kx7pQ2v" + "*"):
            with self.subTest(size=len(v), first=v[0]):
                got = {}
                for leaf, m in leaves.findings_by_leaf(D, {"notes": v + "\nmore", "copy": v}):
                    got.setdefault(leaf.path[0], set()).update(range(m.start, m.end))
                self.assertEqual(got, {"notes": set(range(len(v))), "copy": set(range(len(v)))})

    def test_a_spread_value_does_not_take_a_character_of_a_finding(self):
        from maisecrets.detection import Sources, user_rule
        pw = PASSWORDS[0]
        rule = user_rule("probe-seen", "SECRET", r"seen (Kx7#pQ2)", keywords=("seen",), secret_group=1)

        class Given(Sources):
            def user_rules(self):
                return [rule]
        d = Detector(regions=Active(regions=("generic",), languages=("en",), source="lone-test"), sources=Given(),
                     references=NO_REFERENCES, host=Host(user="", year=2026))
        got = {}
        for leaf, m in leaves.findings_by_leaf(d, {"notes": pw + NOTE, "copy": "seen " + pw + " here"}):
            got.setdefault(leaf.path[0], []).append((m.kind, m.start, m.end))
        self.assertEqual(got, {"notes": [("lone-first-line", 0, len(pw))], "copy": [("user:probe-seen", 5, 12)]})

    def test_a_value_of_the_step_spreads_into_free_characters_only(self):
        pw = PASSWORDS[0]
        got = {}
        for leaf, m in leaves.findings_by_leaf(D, {"notes": pw + NOTE, "other": "seen " + pw + " here"}):
            got.setdefault(leaf.path[0], []).append(leaf.value[m.start:m.end])
        self.assertEqual(got, {"notes": [pw], "other": [pw]})

    def test_the_name_service_answers_before_the_step(self):
        pw = PASSWORDS[0]
        text = pw + "\nExample"
        svc = Remote(20)
        found = D.findings_with(text, "tool", fields=[(0, len(text), ("notes",))], remote=svc).findings
        self.assertEqual(svc.sent, [[]], "the step hides nothing from the service")
        self.assertEqual(covered(found), set(range(20)), "the longer remote span stays whole")
        found = D.findings_with(text, "tool", fields=[(0, len(text), ("notes",))]).findings
        self.assertEqual([(m.kind, m.start, m.end) for m in found], [("lone-first-line", 0, len(pw))])
        found = D.findings_with(text, "tool", fields=[(0, len(text), ("notes",))], remote=Remote(5)).findings
        self.assertEqual(covered(found), set(range(5)), "a remote span over a part: the step adds nothing over it")

    def test_a_finding_over_a_part_of_the_token_keeps_it(self):
        from maisecrets.detection import Match
        from maisecrets.detection.field_lines import lone_added
        pw = PASSWORDS[0]
        text = "x: " + pw + NOTE
        a = 3
        part = Match("probe", "SECRET", text[a + 4:a + 20], a + 4, a + 20, 1.0, None)
        self.assertEqual(lone_added(text, [part], [(a, len(text))], "tool"), [part])
        got = lone_added(text, [], [(a, len(text))], "tool")
        self.assertEqual([(m.start, m.end) for m in got], [(a, a + len(pw))], "translated to the offsets of the text")

    def test_a_record_string_with_a_finding_over_a_part_of_the_token_keeps_it(self):
        from maisecrets.detection import Sources, user_rule
        pw = PASSWORDS[0]
        rule = user_rule("probe-part", "SECRET", r"(Kx7#pQ2)", keywords=("kx7#",), secret_group=1)

        class Given(Sources):
            def user_rules(self):
                return [rule]
        d = Detector(regions=Active(regions=("generic",), languages=("en",), source="lone-test"), sources=Given(),
                     references=NO_REFERENCES, host=Host(user="", year=2026))
        found = [(m.kind, m.start, m.end) for _leaf, m in leaves.findings_by_leaf(d, {"notes": pw + NOTE})]
        self.assertEqual(found, [("user:probe-part", 0, 7)])

    def test_the_allow_list_holds_back_the_value_and_the_rule(self):
        from maisecrets.detection import Sources
        pw = PASSWORDS[0]
        for values, ids in ((frozenset({pw}), frozenset()), (frozenset(), frozenset({"lone-first-line"}))):
            class Allow(Sources):
                def allow_list(self, values=values, ids=ids):
                    return values, ids
            d = Detector(regions=Active(regions=("generic",), languages=("en",), source="lone-test"), sources=Allow(),
                         references=NO_REFERENCES, host=Host(user="", year=2026))
            with self.subTest(values=bool(values)):
                text = pw + NOTE
                self.assertEqual(d.findings(text, "tool", fields=[(0, len(text), ("notes",))]), [])
                self.assertEqual(list(leaves.findings_by_leaf(d, {"notes": text})), [])
                self.assertEqual(d.findings_with(text, "tool", fields=[(0, len(text), ("notes",))]).findings, [])

    def test_an_allowed_value_without_the_sign_is_another_value(self):
        from maisecrets.detection import Sources

        class Allow(Sources):
            def allow_list(self):
                return frozenset({"Gamma" + "152"}), frozenset()
        d = Detector(regions=Active(regions=("generic",), languages=("en",), source="lone-test"), sources=Allow(),
                     references=NO_REFERENCES, host=Host(user="", year=2026))
        v = "Gamma" + "152*"
        got = {leaf.path[0]: (m.start, m.end) for leaf, m in
               leaves.findings_by_leaf(d, {"notes": v + "\nmore", "copy": "Gamma" + "152"})}
        self.assertEqual(got, {"notes": (0, len(v))}, "the copy holds the allowed value, not the value found")

    def test_the_allow_list_holds_back_the_same_value_in_a_copy(self):
        from maisecrets.detection import Sources
        v = "Gamma" + "152*"

        class Allow(Sources):
            def allow_list(self):
                return frozenset({v}), frozenset()
        d = Detector(regions=Active(regions=("generic",), languages=("en",), source="lone-test"), sources=Allow(),
                     references=NO_REFERENCES, host=Host(user="", year=2026))
        obj = {"notes": v + "\nmore", "copy": v}
        self.assertEqual(leaves.findings_by_leaf(d, obj), [], "allowed: neither the string nor its copy")
        self.assertEqual(sorted(path for path, _k, _v in by_leaf(obj)), [("copy",), ("notes",)], "not allowed: both")

    def test_a_spread_masks_nothing_under_a_label_that_keeps_the_value(self):
        v = PASSWORDS[6]
        obj = {"notes": v + NOTE, "NextToken": v, "nextPageToken": {"value": v}, "api_key_id": {"value": v},
               "key": {"value": v}, "other": v}
        self.assertEqual(sorted(path for path, _k, _v in by_leaf(obj)), [("notes",), ("other",)])

    def test_a_spread_masks_nothing_under_a_caller_label_that_keeps_the_value(self):
        v = PASSWORDS[6]
        got = leaves.findings_by_leaf(D, {"notes": v + NOTE, "copy": v},
                                      label=lambda path: "NextToken" if path == ("copy",) else "notes")
        self.assertEqual([leaf.path for leaf, _m in got], [("notes",)])

    def test_the_exact_spread_finds_what_a_search_of_each_value_finds(self):
        import dataclasses
        import random

        from maisecrets.detection import Match
        from maisecrets.detection.field_lines import _Taken
        from maisecrets.detection.leaves import Leaf, _place, _spread
        rnd = random.Random(240)
        signs, parts = "!#*?@", ["Kx7", "pQ2", "vR9m", "a1", "Zz9"]
        spread = [0, 0]
        for case in range(300):
            many = case % 2   # many values of one first run: looked up at its places; else searched one by one
            values = sorted({("Kx7" + rnd.choice(signs) if many else "")   # many: one first run, Kx7
                             + "".join(rnd.choice(parts) + rnd.choice(signs) for _ in range(rnd.randint(1, 3)))
                             + ("" if rnd.random() < .5 else rnd.choice(parts)) for _ in range(40 if many else 3)})
            values = [("" if rnd.random() < .8 else rnd.choice(signs)) + v for v in values]
            texts = [" ".join(rnd.choice(values + parts + signs.split() + ["x" + values[0], values[0] + "y"])
                              for _ in range(rnd.randint(1, 12))) for _ in range(4)]
            src = Leaf(("src",), "\n".join(values), 0, 0, ())
            m0 = Match("lone-first-line", "SECRET", "x", 0, 1, 1.0, None)
            source, at = [], 0
            for v in values:
                source.append((src, dataclasses.replace(m0, start=at, end=at + len(v), value=v)))
                at += len(v) + 1
            every = [src] + [Leaf(("t", i), t, 0, 0, ()) for i, t in enumerate(texts)]
            got = _spread(list(source), every, source, None, True, lambda leaf: False)
            want = list(source)   # the definition: value by value, each at every place from the left
            for leaf in every:
                index = _Taken([(m.start, m.end) for lf, m in source if lf is leaf], len(leaf.value))
                for v in [v for v in values if leaves._spreads(v, "SECRET")]:
                    places, p = [], leaf.value.find(v)
                    while p >= 0:
                        places.append(p)
                        p = leaf.value.find(v, p + 1)
                    _place(want, leaf, source[values.index(v)][1], v, leaf.value, index, places)
            spread[many] += len(got) - len(source)
            key = [(lf.path, m.start, m.end, m.value) for lf, m in got]
            self.assertEqual(key, [(lf.path, m.start, m.end, m.value) for lf, m in want], (values, texts))
        self.assertGreater(min(spread), 100, "each way finds values")

    def test_the_exact_spread_reads_each_string_in_linear_time(self):
        import dataclasses
        import itertools
        from unittest import mock

        from maisecrets.detection import Match
        from maisecrets.detection import leaves
        read = [0]   # characters searched or sliced: a regex over the string, find, count, a slice
        real = leaves._RUN

        class Run:
            def __getattr__(self, name):
                fn = getattr(real, name)

                def counted(text, *a):
                    read[0] += len(text)
                    return fn(text, *a)
                return counted

        class Counted(str):
            def find(self, sub, start=0, end=None):
                at = str.find(self, sub, start, end)
                read[0] += (len(self) if end is None else end) - start if at < 0 else at - start + len(sub)
                return at

            def count(self, *a):
                read[0] += len(self)
                return str.count(self, *a)

            def __getitem__(self, i):
                out = str.__getitem__(self, i)
                read[0] += len(out)
                return out
        m0 = Match("lone-first-line", "SECRET", "x", 0, 1, 1.0, None)

        def spread(pws, texts):   # one source string per password, then the strings to read
            srcs = [leaves.Leaf(("s", i), pw, 0, 0, ()) for i, pw in enumerate(pws)]
            source = [(leaf, dataclasses.replace(m0, start=0, end=len(pw), value=pw)) for leaf, pw in zip(srcs, pws)]
            every = [leaves.Leaf(("f", i), Counted(t), 0, 0, ()) for i, t in enumerate(texts)]
            read[0] = 0
            with mock.patch.object(leaves, "_RUN", Run()):
                got = leaves._spread(list(source), srcs + every, source, None, True, lambda leaf: False)
            return got[len(source):], read[0]

        def signs(n):   # the same runs, each password only in its signs; one string per password
            pws = ["Kx7%spQ2%svR9m%s" % s for s in itertools.islice(itertools.product("!#$%&*?@^~", repeat=3), n)]
            got, cost = spread(pws, [pw + "\nnote" for pw in pws])
            self.assertEqual(len(got), n, "each string holds its own password only")
            return cost
        small, big = signs(100), signs(800)
        self.assertLess(big, small * 8 * 2, (small, big))   # linear: 8 times; one search per value: 64 times

        def runs(n):   # each password its own first run; one string with all these runs (codex: 400 took 1.1 M)
            pws = ["Kx%04d#pQ2!vR9m" % i for i in range(n)]
            got, cost = spread(pws, [" ".join("Kx%04d" % i for i in range(n)) + " " + pws[-1]])
            self.assertEqual(len(got), 1)
            return cost
        small, big = runs(100), runs(400)
        self.assertLess(big, small * 4 * 2, (small, big))   # linear: 4 times; a search per run: 16 times

        text = "Kx7 " * 10_000 + PASSWORDS[0]   # one value, its first run in 10,000 places
        got, cost = spread([PASSWORDS[0]], [text])
        self.assertEqual([f.start for _, f in got], [40_000])
        self.assertLess(cost, 10 * len(text))

    def test_the_exact_spread_checks_the_clock_while_it_places_the_hits(self):
        import dataclasses
        import types
        from unittest import mock

        from maisecrets.detection import Match, ScanIncomplete
        from maisecrets.detection import leaves
        pw = PASSWORDS[0]
        src = leaves.Leaf(("s",), pw, 0, 0, ())
        leaf = leaves.Leaf(("f",), (pw + " ") * 5_000, 0, 0, ())
        other = leaves.Leaf(("g",), pw, 0, 0, ())
        m = dataclasses.replace(Match("lone-first-line", "SECRET", "x", 0, 1, 1.0, None), end=len(pw), value=pw)
        placed, real = [], leaves._place

        def place(added, *a):   # the clock passes the deadline at the first hit placed
            placed.append(1)
            return real(added, *a)
        clock = types.SimpleNamespace(monotonic=lambda: 10.0 if placed else 0.0)
        with mock.patch.object(leaves, "_place", place), mock.patch.object(leaves, "time", clock):
            with self.assertRaises(ScanIncomplete) as cut:
                leaves._spread([(src, m)], [src, leaf, other], [(src, m)], 5.0, True, lambda x: x is src)
        e = cut.exception
        self.assertLess(len(placed), 1_000, "the clock stops the placement")
        self.assertEqual(len(e.findings), 1 + len(placed), "the source and the hits placed so far")
        self.assertEqual([x.path for x in e.read], [("s",)], "a string placed in part is not read")

    def test_a_key_of_blanks_and_digits_reads_the_same_in_the_step_and_the_spread(self):
        v = PASSWORDS[6]
        for top in ("key", "api_key_id", "NextToken"):   # " 0 " is a key, not a list index, in both: it names nothing
            with self.subTest(top=top):
                self.assertEqual(by_leaf({top: {" 0 ": v + NOTE}}), [((top, " 0 "), "SECRET", v)])
                self.assertEqual(by_leaf({"notes": v + NOTE, top: {" 0 ": v}}),
                                 [(("notes",), "SECRET", v), ((top, " 0 "), "SECRET", v)])

    def test_the_caller_label_decides_what_is_read(self):
        v = PASSWORDS[6]
        got = leaves.findings_by_leaf(D, {"notes": v + NOTE}, label=lambda path: "NextToken")
        self.assertEqual(got, [], "a label that names a cursor keeps the value")
        got = leaves.findings_by_leaf(D, {"key": v + NOTE}, label=lambda path: "notes")
        self.assertEqual([(leaf.path, m.kind) for leaf, m in got], [(("key",), "lone-first-line")])

    def test_a_cut_keeps_the_hits_found_before_it(self):
        from unittest import mock

        from maisecrets.detection import ScanIncomplete
        from maisecrets.detection import deadline as dl
        from maisecrets.detection.field_lines import lone_added
        pw = PASSWORDS[0]
        unit = pw + NOTE + "\n"
        text = unit * 300
        spans = [(i * len(unit), (i + 1) * len(unit), ("notes",)) for i in range(300)]
        from maisecrets.detection import field_lines
        real, judged = field_lines._lone_token, []

        def count(v):   # the deadline passes after the 256th token is judged
            judged.append(v)
            return real(v)
        with mock.patch.object(field_lines, "_lone_token", count), \
                mock.patch.object(dl, "passed", lambda d=None: len(judged) >= 256):
            with self.assertRaises(ScanIncomplete) as cut:
                lone_added(text, [], spans, "tool", (), 1.0)
        self.assertEqual([(m.start, m.end) for m in cut.exception.findings][:2],
                         [(0, len(pw)), (len(unit), len(unit) + len(pw))])
        self.assertEqual(len(cut.exception.findings), 256)

    def test_spans_over_one_first_line_check_the_deadline_too(self):
        from unittest import mock

        from maisecrets.detection import ScanIncomplete, field_lines
        from maisecrets.detection import deadline as dl
        text = PASSWORDS[0] + "\n" + "more words " * 100
        spans = [(0, len(text) - k, ("notes",)) for k in range(300)]   # one first line: nothing more to search
        real, judged = field_lines._lone_token, []

        def count(v):
            judged.append(v)
            return real(v)
        with mock.patch.object(field_lines, "_lone_token", count), \
                mock.patch.object(dl, "passed", lambda d=None: bool(judged)):
            with self.assertRaises(ScanIncomplete) as cut:   # at span 256
                field_lines.lone_added(text, [], spans, "tool", (), 1.0)
        self.assertEqual([m.value for m in cut.exception.findings], [PASSWORDS[0]])

    def test_a_label_reads_as_the_label_of_its_field(self):
        pw = PASSWORDS[0]
        text = pw + NOTE
        for path, obj in ((("NextToken",), {"NextToken": text}), (("nextPageToken", "0"), {"nextPageToken": [text]}),
                          (("api_key_id", "0"), {"api_key_id": [text]}),
                          (("api_key_id", "value"), {"api_key_id": {"value": text}}), (("key", "0"), {"key": [text]})):
            with self.subTest(path=path):
                self.assertEqual(D.findings(text, "tool", fields=[(0, len(text), path)]), [])
                self.assertEqual(by_leaf(obj), [])
        for label in ("id", "request_id", "cursor", "next_cursor", "expires_at", "revision"):   # none names a secret
            with self.subTest(label=label):
                self.assertEqual(by_field(text, path=(label,)), [("SECRET", pw)])
                self.assertEqual(by_leaf({label: text}), [((label,), "SECRET", pw)])

    def test_long_blanks_and_a_crlf_do_not_end_the_search(self):
        pw = PASSWORDS[0]
        for text in (pw + "\n" + " " * 255 + "x", pw + "\r\n" + " " * 254 + "x", pw + " " * 53 + "\nx",
                     " " * 300 + pw + " " * 300 + "\r\n" + "\n" * 300 + "x"):
            with self.subTest(size=len(text)):
                self.assertEqual(by_field(text), [("SECRET", pw)])

    def test_names_of_parts_and_pieces_of_base64_stay_text(self):
        for first in ("Linux-x86" + "_64", "Linux-x86" + "-64", "x86_64-" + "Linux", "MacOS-" + "arm64",
                      "X86_64" + "Debug", "v2024-" + "RC1", "Fix-" + "Bug1234", "Node18-" + "Alpine",
                      "armv7_" + "Debian", "QWxhZGRpbjpv" + "cGVu+Xk9", "ZXhhbXBsZS1k" + "YXRh_A12"):
            for sign in ("", "!"):   # with a sign other than - _ + the name check, not the alphabet, refuses it
                with self.subTest(first=first[:8], sign=sign):
                    self.assertEqual(by_field(first + sign + NOTE), plain(first + sign + NOTE))
        for first in ("Error#0x" + "80004005", "WARN#" + "E42a7", "Win11Pro" + "22H2!", "v2Beta" + "3!"):
            with self.subTest(first=first[:6]):   # a hex error number, a code beside a word, two numbers and words
                self.assertEqual(by_field(first + NOTE), plain(first + NOTE))
        # a chat word with a number and a sign has the form of the target passwords: it is masked (KNOWN-GAPS.md)
        self.assertEqual(by_field("Thanks" + "42!" + NOTE), [("SECRET", "Thanks42!")])
        # a code of hex digits holds a digit: letters alone (aBcDeF) are no code beside the word
        self.assertEqual(by_field("Sunset7#" + "aBcDeF!" + NOTE), [("SECRET", "Sunset7#aBcDeF!")])

    def test_the_documented_examples_are_masked_or_clear_as_documented(self):
        # docs/KNOWN-GAPS.md and docs/DETECTION.md: change both when a form moves
        masked = ('Gamma152*', 'Thanks42!', 'Sommer2024!', 'Charge!O84O9P', 'Updated!Export73', 'Duration46m55s!',
                  'iPhone15Pro!', 'Pixel8Pro!', 'Win10x64Pro!', 'Covid19!', 'Py311!Django4', 'Release#42rc2',
                  'Cmaj7#11', 'Sheet1!R1C1')
        clear = ('Tiger$1978', 'Word!2024', 'WordWord7!', 'Word#Word7', 'Update7!Queue', 'isCronEnabled3?',
                 'Dragon19Moon81*', 'coffee42Shadow65%', 'Sommer*20e944', 'Green#b58b1', 'User#526', 'Error#0x80004005',
                 'WARN#E42a7', 'Win11Pro22H2!', 'v2Beta3!', '**Deploy1**', 'Cache%20Login9', 'Linux-x86_64',
                 'FRITZ!Box-7590', 'Done!Merged2PR', 'Build#1641rc1', 'DBG#005d3f', 'ERR#4f3a2b', 'SKU#AB12cd34',
                 'A#m7add9')
        for v in masked + clear:
            with self.subTest(v=v):
                self.assertEqual(by_field(v + NOTE), [("SECRET", v)] if v in masked else [])

    def test_a_record_reads_a_string_after_its_label_only(self):
        # layout lines writes a string without a label (the root, an item of a list) on a line of its own: the step
        # of #245 does not read it, and neither does this one
        pw = PASSWORDS[0]
        self.assertEqual(by_leaf(pw + NOTE), [])
        self.assertEqual(by_leaf([pw + NOTE]), [])
        self.assertEqual(by_leaf({"notes": pw + NOTE}), [(("notes",), "SECRET", pw)])
        # an item of a list under a key has that key as its label (fields.named_key): it is read
        self.assertEqual(by_leaf({"notes": [pw + NOTE]}), [(("notes", 0), "SECRET", pw)])



def late_then(fn, deadline):
    """A wait until `deadline` has passed, then `fn`: the deadline passes when the step has started."""
    def run(*a, **k):
        while time.monotonic() <= deadline:
            time.sleep(0.01)
        return fn(*a, **k)
    return run


def then_late(fn, deadline):
    """`fn`, then a wait until `deadline` has passed: the step after it is the first to see the deadline."""
    def run(*a, **k):
        out = fn(*a, **k)
        while time.monotonic() <= deadline:
            time.sleep(0.01)
        return out
    return run


class DeadlineTests(unittest.TestCase):
    """Codex round 2 of #240: past the deadline the step raises ScanIncomplete with the findings so far, as every
    step does. The step before it waits until the deadline has passed, so the step is the first to see it."""

    KEY = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
    UNIT = PASSWORDS[0] + NOTE + "\n"

    def many(self, tail: str = "") -> tuple:
        """300 fields of a password and a note, then the key: the step checks the deadline at its span 256."""
        text = self.UNIT * 300 + self.KEY + tail
        return text, [(i * len(self.UNIT), (i + 1) * len(self.UNIT), ("notes",)) for i in range(300)]

    def test_findings_raises_with_the_hits_of_before(self):
        from unittest import mock

        from maisecrets.detection import ScanIncomplete, field_lines
        text = PASSWORDS[0] + "\n" + self.KEY + "\nmore"
        end = time.monotonic() + 3
        with mock.patch.object(field_lines, "_lines_added", then_late(field_lines._lines_added, end)):
            with self.assertRaises(ScanIncomplete) as cut:
                D.findings(text, "tool", fields=[(0, len(text), ("notes",))], deadline=end)
        self.assertEqual([text[m.start:m.end] for m in cut.exception.findings], [self.KEY], "checked at the first span")

    def test_findings_with_raises_with_the_findings_and_the_timing(self):
        from unittest import mock

        from maisecrets.detection import ScanIncomplete, enclosing, field_lines
        from maisecrets.detection import Match, late_rules
        text, fields = self.many("\nmore")
        at = text.index("more")
        part = Match("private-key-body", "SECRET", "more", at, at + 4, 1.0, None)   # a key part, as late_rules gives
        w = text.index("Friday")   # the rest of a password around a token, as enclosing.key_parts gives (#262)
        rest = Match("password", "SECRET", "Friday", w, w + 6, 1.0, None)
        end = time.monotonic() + 3
        with mock.patch.object(field_lines, "lone_added", late_then(field_lines.lone_added, end)), \
                mock.patch.object(late_rules, "keys", lambda *a, **k: [part]), \
                mock.patch.object(enclosing, "key_parts", lambda *a, **k: [rest]):
            with self.assertRaises(ScanIncomplete) as cut:   # the deadline passes when the step has started
                D.findings_with(text, "tool", fields=fields, deadline=end)
        got = [text[m.start:m.end] for m in cut.exception.findings]
        self.assertEqual((got, got.count(PASSWORDS[0])), (["Friday", self.KEY, "more"], 0))
        self.assertIsNotNone(cut.exception.timing)

    def test_findings_with_past_the_deadline_before_the_step_gives_its_result(self):
        from unittest import mock

        from maisecrets.detection import field_lines
        text, fields = self.many()
        end = time.monotonic() + 3
        with mock.patch.object(field_lines, "after_keys", then_late(field_lines.after_keys, end)):
            got = D.findings_with(text, "tool", fields=fields, deadline=end)   # as without the step
        self.assertEqual([text[m.start:m.end] for m in got.findings], [self.KEY])


    def test_a_cut_in_the_step_counts_no_character_as_scanned(self):
        from unittest import mock

        from maisecrets.detection import ScanIncomplete, field_lines
        from maisecrets.detection.timing import scan_timing
        text = PASSWORDS[0] + NOTE

        def cut(text, hits, *a, **k):
            raise ScanIncomplete(list(hits))
        with scan_timing() as rec, mock.patch.object(field_lines, "lone_added", cut):
            with self.assertRaises(ScanIncomplete):
                D.findings_with(text, "tool", fields=[(0, len(text), ("notes",))], deadline=time.monotonic() + 600)
        self.assertEqual(rec.chars_scanned, 0, "a cut in the last step is no full count")
        with scan_timing() as rec:
            D.findings_with(text, "tool", fields=[(0, len(text), ("notes",))], deadline=time.monotonic() + 600)
        self.assertEqual(rec.chars_scanned, len(text))

    def test_a_record_cut_before_any_hit_of_the_step_raises(self):
        from unittest import mock

        from maisecrets.detection import ScanIncomplete, field_lines
        obj = {"a": "plain words\nmore", "b": "Gamma" + "152*\nmore", "token": self.KEY}
        real, calls = field_lines.lone_added, []

        def second_cut(*a, **k):   # a gives no hit, the cut comes at b
            calls.append(1)
            if len(calls) == 2:
                raise ScanIncomplete([], "deadline", None)
            return real(*a, **k)
        with mock.patch.object(field_lines, "lone_added", second_cut):
            with self.assertRaises(ScanIncomplete) as cut:
                leaves.findings_by_leaf(D, obj, deadline=time.monotonic() + 600)
        e = cut.exception
        self.assertEqual([(leaf.path, leaf.value[m.start:m.end]) for leaf, m in e.findings], [(("token",), self.KEY)])
        self.assertEqual(sorted(leaf.path for leaf in e.read), [("a",), ("token",)], "b is not read to its end")

    def test_a_cut_of_the_exact_spread_counts_a_kept_string_as_read(self):
        from unittest import mock

        from maisecrets.detection import ScanIncomplete, field_lines
        obj = {"a": PASSWORDS[0] + NOTE, "api_key_id": {"value": "plain"}, "token": self.KEY}
        end = time.monotonic() + 3
        with mock.patch.object(field_lines, "record_lone", then_late(field_lines.record_lone, end)):
            with self.assertRaises(ScanIncomplete) as cut:
                leaves.findings_by_leaf(D, obj, deadline=end)
        self.assertEqual([leaf.path for leaf in cut.exception.read], [("api_key_id", "value")],
                         "the spread masks nothing under that label: the string is read")

    def test_a_name_service_that_takes_the_whole_deadline_gives_a_result(self):
        from maisecrets.detection.remote import RemoteStatus

        class Slow:
            format = "hf"

            def ask(self, text, occupied, deadline=None):
                while time.monotonic() <= deadline:
                    time.sleep(0.005)
                return [], RemoteStatus(format="hf", state="unavailable", reason="timeout", total=len(text))
        for n in (1, 256, 257, 300):
            with self.subTest(fields=n):
                text = self.UNIT * n + self.KEY
                fields = [(i * len(self.UNIT), (i + 1) * len(self.UNIT), ("notes",)) for i in range(n)]
                # 1.5 s: the scan before the service must end in time also on a loaded host (0.3 s failed at load 20)
                got = D.findings_with(text, "tool", fields=fields, remote=Slow(), deadline=time.monotonic() + 1.5)
                self.assertEqual((got.remote.state, got.remote.reason), ("unavailable", "timeout"), "no exception")
                self.assertEqual([text[m.start:m.end] for m in got.findings], [self.KEY], "as without the step")

        class OwnTimeout:   # its own timeout ends it long before the deadline
            format = "hf"

            def ask(self, text, occupied, deadline=None):
                return [], RemoteStatus(format="hf", state="unavailable", reason="timeout", total=len(text))
        text = self.UNIT + self.KEY
        got = D.findings_with(text, "tool", fields=[(0, len(self.UNIT), ("notes",))], remote=OwnTimeout(),
                              deadline=time.monotonic() + 600)
        self.assertEqual([text[m.start:m.end] for m in got.findings], [self.KEY], "a timed-out service: no step")

    def test_a_cut_of_the_spread_keeps_the_strings_the_step_did_not_read(self):
        from unittest import mock

        from maisecrets.detection import ScanIncomplete, field_lines
        obj = {"a": PASSWORDS[0] + NOTE, "b": PASSWORDS[1] + NOTE, "token": self.KEY}
        real, calls = field_lines.lone_added, []

        def second_cut(*a, **k):
            calls.append(1)
            if len(calls) == 2:
                raise ScanIncomplete([], "deadline", None)
            return real(*a, **k)

        def spread_cut(out, every, *a, **k):   # the exact spread reads every string, also b
            if len(a) > 2 and a[2] is True:   # (source, deadline, exact, keeps)
                raise ScanIncomplete(out, "deadline", list(every))
            return real_spread(out, every, *a, **k)
        real_spread = leaves._spread
        with mock.patch.object(field_lines, "lone_added", second_cut), mock.patch.object(leaves, "_spread", spread_cut):
            with self.assertRaises(ScanIncomplete) as cut:
                leaves.findings_by_leaf(D, obj, deadline=time.monotonic() + 600)
        self.assertEqual(sorted(leaf.path for leaf in cut.exception.read), [("a",), ("token",)],
                         "b was not read by the step: a read of the spread does not make it read")

    def test_a_cut_of_the_step_of_245_leaves_out_the_strings_that_wait_for_240(self):
        from unittest import mock

        from maisecrets.detection import Match, ScanIncomplete, field_lines
        obj = {"a": PASSWORDS[0] + NOTE, "b": PASSWORDS[1] + NOTE, "token": self.KEY}

        def cut_before_b(found, every, *a, **k):   # the step of #245 read a and the key, not b
            raise ScanIncomplete(list(found), "deadline", [x for x in every if x.path != ("b",)])
        with mock.patch.object(field_lines, "record_added", cut_before_b):
            with self.assertRaises(ScanIncomplete) as cut:
                leaves.findings_by_leaf(D, obj, deadline=time.monotonic() + 600)
        self.assertEqual([leaf.path for leaf in cut.exception.read], [("token",)], "a waits for the step of #240")

        ran, real_spread = [], leaves._spread

        def new_hit(found, every, *a, **k):   # one new value of #245, whose spread is cut
            ran.append(1)
            leaf = next(x for x in every if x.path == ("token",))
            raise ScanIncomplete(list(found) + [(leaf, Match("x", "SECRET", "sk", 0, 2, 1.0, None))], "deadline",
                                 list(every))

        def spread_cut(out, every, *a, **k):   # the spread of the record scan runs as it is; the one of #245 is cut
            if not ran:
                return real_spread(out, every, *a, **k)
            raise ScanIncomplete(out, "deadline", list(every))
        with mock.patch.object(field_lines, "record_added", new_hit), mock.patch.object(leaves, "_spread", spread_cut):
            with self.assertRaises(ScanIncomplete) as cut:
                leaves.findings_by_leaf(D, obj, deadline=time.monotonic() + 600)
        self.assertEqual([leaf.path for leaf in cut.exception.read], [("token",)], "a cut of the spread of #245 too")

    def test_a_long_first_string_checks_the_deadline_while_it_is_read(self):
        from unittest import mock

        from maisecrets.detection import ScanIncomplete
        from maisecrets.detection import deadline as dl
        from maisecrets.detection.field_lines import lone_added
        text = "x" * 1_000_000   # no line break: the search for one reads the whole string
        calls = []

        def passed(d=None):   # the check at the first span passes, the deadline passes while the string is read
            calls.append(1)
            return len(calls) > 1
        with mock.patch.object(dl, "passed", passed):
            with self.assertRaises(ScanIncomplete):
                lone_added(text, [], [(0, len(text))], "tool", (), 1.0)
        self.assertEqual(len(calls), 2, "the first piece of 64 KB checks the deadline")
        calls.clear()
        text = PASSWORDS[0] + NOTE + " " + "x" * 1_000_000
        with mock.patch.object(dl, "passed", lambda d=None: calls.append(1) or False):
            self.assertEqual(len(lone_added(text, [], [(0, len(text))], "tool", (), 1.0)), 1)
        self.assertLess(len(calls), 8, "a record string reads its first line and the token after it, not the rest")

    def test_a_token_at_the_start_of_a_piece_is_read_whole(self):
        from maisecrets.detection.field_lines import _Index, lone_added
        text = " " * _Index.STEP + PASSWORDS[0] + NOTE   # the first piece holds only blanks
        self.assertEqual([m.value for m in lone_added(text, [], [(0, len(text))], "tool")], [PASSWORDS[0]])

    def test_findings_with_counts_the_characters_the_name_service_checked(self):
        from maisecrets.detection.remote import RemoteStatus
        from maisecrets.detection.timing import scan_timing

        class Half:
            format = "hf"

            def ask(self, text, occupied, deadline=None):
                return [], RemoteStatus(format="hf", state="partial", checked_to=len(text) // 2, total=len(text))
        text = PASSWORDS[0] + NOTE
        with scan_timing() as rec:
            got = D.findings_with(text, "tool", fields=[(0, len(text), ("notes",))], remote=Half(),
                                  deadline=time.monotonic() + 600)
        self.assertEqual(rec.chars_scanned, len(text) // 2, "the checked_to of the service")
        self.assertEqual([m.value for m in got.findings], [PASSWORDS[0]])

    def test_a_cut_of_245_leaves_out_a_string_it_did_not_read_that_240_does_not_wait_for(self):
        from unittest import mock

        from maisecrets.detection import ScanIncomplete, core, field_lines

        def cut(*_a, **_k):
            raise core.ScanIncomplete([])
        obj = {"title": "synthetic", "api_key_id": "plain words\nmore"}   # #240 keeps the value under that label
        with mock.patch.object(field_lines, "_alone", cut):
            with self.assertRaises(ScanIncomplete) as got:
                leaves.findings_by_leaf(D, obj, deadline=time.monotonic() + 600)
        self.assertEqual([leaf.path for leaf in got.exception.read], [("title",)], "the step of #245 did not read it")

    def test_the_test_code_check_reads_the_lines_above_the_hit_as_before(self):
        # the 40 lines above the hit, a diff file line, a class above a test method: a fixture where both readings of
        # 0.9.66 give one; with LF alone and no field start inside a line that is the check of the whole text
        from types import SimpleNamespace

        from maisecrets.detection import text_index as ti
        from maisecrets.detection.field_lines import _fixture
        tops = ["def test_x():\n", "class TestX:\n", "diff --git a/t b/t\n", "class Db:\n    def test_c(self):\n",
                "    def test_c(self):\n", "x.py:3: y\n", ""]
        for top in tops:
            for gap in (38, 39, 40, 41):
                for tail in ("", "\nafter", "\rafter def test_y():", "\r\nafter", " \rx\ny"):
                    for sep in ("\n", "\r\n", "\r"):
                        head = (top + "line\n" * gap).replace("\n", sep)
                        text = head + PASSWORDS[0] + tail
                        hit = SimpleNamespace(start=len(head))
                        for starts in (None, [0, len(top)], [0, len(head)]):
                            with self.subTest(top=top, gap=gap, tail=tail, sep=sep, starts=starts):
                                layout = ti.record_fields(text, starts) if starts else contextlib.nullcontext()
                                with layout:
                                    got = _fixture(hit, text)
                                    whole, window = next_fixture(text, hit.start, "", starts)
                                    self.assertEqual(got, whole and window)
                                    if sep == "\n" and starts is None:
                                        self.assertEqual(got, ti.in_test_code(text, hit.start, ""))

    def test_the_test_code_check_reads_each_line_about_once(self):
        # a hit reads its line and the 40 above it, and the text keeps the line above each line: many hits read each
        # line about once, and a long string after the line of the hit is not read
        from maisecrets.detection.field_lines import lone_added
        read = [0]

        class Text(str):   # the characters each search reads: to the sign found, or the whole range
            def find(self, sub, a=0, b=None):
                b = len(self) if b is None else b
                i = str.find(self, sub, a, b)
                read[0] += (b if i < 0 else i) - a
                return i

            def rfind(self, sub, a=0, b=None):
                b = len(self) if b is None else b
                i = str.rfind(self, sub, a, b)
                read[0] += b - (a if i < 0 else i)
                return i
        text = Text(PASSWORDS[0] + "\n" + "word ab12\n" * 100_000)
        self.assertEqual(len(lone_added(text, [], [(0, len(text))], "tool")), 1)
        self.assertLess(read[0], 1000, "the line of the hit, not the whole string")
        many = Text((PASSWORDS[0] + NOTE + "\n") * 300)
        spans = [(i * (len(many) // 300), (i + 1) * (len(many) // 300)) for i in range(300)]
        read[0] = 0
        self.assertEqual(len(lone_added(many, [], spans, "tool")), 300)
        self.assertLess(read[0], 4 * len(many), "each line about once, not once for each of 40 hits below it")

    def test_a_class_after_a_cr_in_a_diff_hunk_line_still_counts(self):
        from maisecrets.detection import text_index as ti
        from maisecrets.detection.field_lines import lone_added
        head = "    def test_x(self):\n@@ "   # the hunk line reads to its LF: the class after the CR ends the test
        text = head + PASSWORDS[0] + "\r class Db\nmore"
        ti._TEXT_INDEX.text = None
        self.assertEqual(len(lone_added(text, [], [(len(head), len(text))], "tool")), 1)
        head = "    def test_x(self):\n@@ class Db\r"
        text = head + PASSWORDS[0] + "\rmore"
        self.assertEqual(len(lone_added(text, [], [(len(head), len(text))], "tool")), 1)

    def test_a_diff_file_line_on_the_line_of_the_hit_does_not_end_the_look_back(self):
        # as core.is_fixture: only a diff file line above the line of the hit starts the lines that count, so a
        # marker above `+++ b/app.py <password>` still makes a fixture (codex review of #279, L2; 0.9.66 the same)
        prefix = "import pytest\n+++ b/app.py "
        text = prefix + PASSWORDS[0] + NOTE
        self.assertEqual(D.findings(text, channel="tool", fields=[(len(prefix), len(text), ("notes",))]), [])
        prefix = "import pytest\n+++ b/app.py\n"
        text = prefix + PASSWORDS[0] + NOTE
        self.assertEqual(len(D.findings(text, channel="tool", fields=[(len(prefix), len(text), ("notes",))])), 1)

    def test_the_nearest_class_above_a_test_method_decides(self):
        # as text_index.in_test_code: the class nearest above the line of the hit, not the one farthest above (a diff
        # line `+class TestA:` is a test class and no marker)
        from maisecrets.detection import text_index as ti
        from maisecrets.detection.field_lines import lone_added
        for top, near, want in (("+class TestA:", "+class Db:", 1), ("+class Db:", "+class TestA:", 0)):
            for sep in ("\n", "\r\n"):
                head = sep.join((top, "    x = 1", near, "    def test_x(self):", ""))
                text = head + PASSWORDS[0] + "\rnote"
                with self.subTest(top=top, sep=sep):
                    ti._TEXT_INDEX.text = None
                    self.assertEqual(len(lone_added(text, [], [(len(head), len(text))], "tool")), want)
                    self.assertEqual(next_fixture(text, len(head)), (not want, not want))

    def test_a_field_start_inside_a_line_is_read_as_the_window_of_before(self):
        # each layout: (text before the field, text of the field before the hit, fixture); 0.9.66 gave a fixture only
        # in the state of the index where both readings agree, so the step gives one only where both say so
        from types import SimpleNamespace

        from maisecrets.detection import text_index as ti
        from maisecrets.detection.field_lines import _fixture
        cases = (("tests/a.py:4: x\r", "", False),                        # a grep line, the window reads no grep line
                 ("tests/a.py:4: x\r", "import pytest\r", True),         # both: the grep line and a marker from f
                 ("tests/a.py:4: x\r", "tests/b.py:2: ", True),           # both read a grep line
                 ("x\r", "+class Db:\n    def test_x(self):\n", False),  # the window reads a class at its start
                 ("x\r", "+class TestA:\n    def test_x(self):\n", True),
                 ("import pytest\n", "x = 1\n", False),                  # a marker before the field does not count
                 ("x = 1\n", "import pytest\n", True))
        for before, field, want in cases:
            text = before + field + PASSWORDS[0] + "\rnote"
            hit = SimpleNamespace(start=len(before + field))
            for known in (None, {}):
                with self.subTest(before=before, field=field, known=known), ti.record_fields(text, [0, len(before)]):
                    ti._TEXT_INDEX.text = None
                    self.assertEqual(_fixture(hit, text, known), want)
                    self.assertEqual(all(next_fixture(text, hit.start, "", [0, len(before)])), want)

    def test_hits_on_one_cr_line_search_back_from_the_hit_before(self):
        # with no LF, the search for the line start of each hit stops at the hit before it, not at the text start
        from maisecrets.detection import field_lines
        from maisecrets.detection import text_index as ti
        pw, read = PASSWORDS[0], [0]

        class Counted(str):
            def rfind(self, sub, a=0, b=None):
                b = len(self) if b is None else b
                i = str.rfind(self, sub, a, b)
                read[0] += b - (a if i < 0 else i)
                return i
        text = Counted((pw + "\r") * 2000)
        spans = [(i * (len(pw) + 1), len(text)) for i in range(2000)]
        ti._TEXT_INDEX.text = None
        self.assertEqual(len(field_lines.lone_added(text, [], spans, "tool")), 1999)
        self.assertLessEqual(read[0], 2 * len(text))

    def test_a_test_path_is_read_once_for_each_scan(self):
        # codex review of #279, H1: the path of the call was checked for each hit, n hits times a path of length n
        from unittest import mock

        from maisecrets.detection import field_lines, leaves
        from maisecrets.detection import text_index as ti
        unit = PASSWORDS[0] + NOTE + "\n"
        real = ti.is_test_path
        for n in (200, 800):
            path, calls = "src/" + "x" * n, []
            text = unit * n
            spans = [(i * len(unit), (i + 1) * len(unit)) for i in range(n)]
            with mock.patch.object(ti, "is_test_path", lambda p: calls.append(p) or real(p)):
                got = field_lines.lone_added(text, [], spans, "tool", path=path)
            self.assertEqual(len(got), n)
            self.assertEqual(calls.count(path), 1, n)
            obj, calls[:] = {"note%d" % i: unit + str(i) for i in range(n)}, []
            with mock.patch.object(ti, "is_test_path", lambda p: calls.append(p) or real(p)):
                found = leaves.findings_by_leaf(D, obj, path=path)
            self.assertEqual(len(found), n)
            self.assertLessEqual(calls.count(path), 3, "a few times for the record, not once for each string")

    def test_each_line_is_read_once(self):
        # codex review of #279, L1: the line of a hit was read again as the line above the next hit
        from unittest import mock

        from maisecrets.detection import field_lines
        text = (PASSWORDS[0] + "\n") * 2001
        spans = [(i * (len(PASSWORDS[0]) + 1), len(text)) for i in range(2001)]
        real, at = field_lines._kinds, []
        with mock.patch.object(field_lines, "_kinds", lambda ti, t, p, lf: at.append(p) or real(ti, t, p, lf)):
            self.assertEqual(len(field_lines.lone_added(text, [], spans, "tool")), 2000)
        self.assertEqual(len(at), len(set(at)), "a line read twice")
        self.assertEqual(len(at), 2000)

    def test_the_test_code_check_gives_the_answer_of_before(self):
        import random

        from maisecrets.detection import core
        from maisecrets.detection.field_lines import _fixture
        rnd = random.Random(240)
        parts = ["\n", "\r", "\r\n", "@@ -1,2 +1,2 @@", "@@ ", "class Db", "class TestX:", "def test_x(self):",
                 "def run():", "    ", "x = 1", "+", "-", " ", "# test", "assert ", "it('a', () => {", "})",
                 "tests/test_a.py:3:", "diff --git a/x b/x", "class Tests(", "    def test_y(self):", "\t",
                 "class Test"]
        for case in range(400):
            before = "".join(rnd.choice(parts) for _ in range(rnd.randint(0, 30)))
            after = "".join(rnd.choice(parts) for _ in range(rnd.randint(0, 12)))
            text = before + PASSWORDS[case % 3] + after
            m = core.Match("lone-first-line", "SECRET", PASSWORDS[case % 3], len(before),
                           len(before) + len(PASSWORDS[case % 3]), 1.0, None)
            with self.subTest(text=text):
                whole, window = next_fixture(text, m.start)
                self.assertEqual(_fixture(m, text), whole and window)

    def test_the_line_patterns_of_the_test_code_check_stop_at_the_line_of_the_hit(self):
        # each pattern runs at a line start up to the line of the hit, never after it: not on the 1 MB after the hit
        from unittest import mock

        from maisecrets.detection import text_index as ti
        from maisecrets.detection.field_lines import lone_added
        head = "x = 1\n"
        text = head + PASSWORDS[0] + "\rnote " + "word ab12 " * 100_000 + "\nclass Db\n"
        at = []

        def counted(rx):
            class Rx:
                def __getattr__(self, name):
                    return getattr(rx, name)

                def match(self, s, pos=0, endpos=None):
                    at.append(pos)
                    return rx.match(s, pos) if endpos is None else rx.match(s, pos, endpos)

                def finditer(self, s, pos=0, endpos=None):
                    at.append(len(s))
                    return rx.finditer(s, pos, len(s) if endpos is None else endpos)
            return Rx()
        names = ("_DIFF_FILE_RE", "_TEST_MARKER_RE", "_TEST_METHOD_RE", "_CLASS_LINE_RE")
        ti._TEXT_INDEX.text = None
        with mock.patch.multiple(ti, **{n: counted(getattr(ti, n)) for n in names}):
            self.assertEqual(len(lone_added(text, [], [(len(head), len(text))], "tool")), 1)
        self.assertTrue(at)
        self.assertLessEqual(max(at), len(head), "a pattern ran after the line start of the hit")

    def test_a_long_line_before_the_hit_is_searched_for_its_lf_only_before_the_deadline(self):
        from unittest import mock

        from maisecrets.detection import ScanIncomplete, field_lines
        from maisecrets.detection import deadline as dl
        from maisecrets.detection import text_index as ti
        pw, blanks = PASSWORDS[0], " " * 1_000_000
        text, span = blanks + pw + NOTE, (len(blanks), len(blanks) + len(pw) + len(NOTE))
        calls, real = [], field_lines._lone_token

        def token_then_late(v):   # the deadline passes after the token's form is checked
            calls.append(v)
            return real(v)
        searched = []

        class Text(str):
            def rfind(self, sub, *a):
                searched.append(a)
                return str.rfind(self, sub, *a)
        ti._TEXT_INDEX.text = None
        with mock.patch.object(field_lines, "_lone_token", token_then_late), \
                mock.patch.object(dl, "passed", lambda d=None: bool(calls)):
            with self.assertRaises(ScanIncomplete) as cut:
                field_lines.lone_added(Text(text), [], [span], "tool", (), 1e18)
        self.assertEqual(cut.exception.findings, [])
        self.assertEqual(len(calls), 1)
        self.assertLessEqual(len(searched), 30, "pieces up to the deadline, not the whole line")

    def test_a_long_text_is_indexed_for_the_test_code_check_only_before_the_deadline(self):
        from unittest import mock

        from maisecrets.detection import ScanIncomplete, field_lines
        from maisecrets.detection import text_index as ti
        long_line = "x" * 200_000 + "\n"   # above the hit: its window holds this line
        text = long_line + PASSWORDS[0] + NOTE
        from maisecrets.detection import deadline as dl
        calls, real = [], field_lines._lone_token

        def token_then_late(v):   # the deadline passes after the token's form is checked, before its test-code check
            calls.append(v)
            return real(v)
        ti._TEXT_INDEX.text = None
        with mock.patch.object(field_lines, "_lone_token", token_then_late), \
                mock.patch.object(dl, "passed", lambda d=None: bool(calls)), \
                mock.patch.object(ti, "in_test_code", side_effect=AssertionError("indexed past the deadline")):
            with self.assertRaises(ScanIncomplete) as cut:
                field_lines.lone_added(text, [], [(len(long_line), len(text))], "tool", (), 1e18)
        self.assertEqual(cut.exception.findings, [])
        self.assertEqual(len(calls), 1)

    def test_the_search_for_a_line_break_starts_at_the_span(self):
        from unittest import mock

        from maisecrets.detection import deadline as dl
        from maisecrets.detection.field_lines import lone_added
        unit = PASSWORDS[0] + NOTE
        text = unit + "\n" * 100_000 + unit   # many line breaks between two spans: none is searched one by one
        spans = [(0, len(unit)), (len(text) - len(unit), len(text))]
        calls = []
        with mock.patch.object(dl, "passed", lambda d=None: calls.append(1) or False):
            self.assertEqual(len(lone_added(text, [], spans, "tool", (), 1.0)), 2)
        self.assertLess(len(calls), 100, "one check per search, not one per line break")

    def test_a_record_cut_in_the_step_counts_no_character_as_scanned(self):
        from unittest import mock

        from maisecrets.detection import ScanIncomplete, field_lines
        from maisecrets.detection.timing import scan_timing
        obj = {"a": PASSWORDS[0] + NOTE, "token": self.KEY}

        def cut(*a, **k):
            raise ScanIncomplete([], "deadline", None)
        with scan_timing() as rec, mock.patch.object(field_lines, "lone_added", cut):
            with self.assertRaises(ScanIncomplete):
                leaves.findings_by_leaf(D, obj, deadline=time.monotonic() + 600)
        self.assertEqual(rec.chars_scanned, 0, "a cut in the last step is no full count")
        with scan_timing() as rec:
            leaves.findings_by_leaf(D, obj, deadline=time.monotonic() + 600)
        self.assertEqual(rec.chars_scanned, rec.chars_total)

    def test_the_deadline_of_the_call_wins_over_the_one_around_it(self):
        from maisecrets.detection import deadline as dl
        obj = {"notes": PASSWORDS[0] + NOTE, "token": self.KEY}
        token = dl.set_for(time.monotonic() - 1)   # the deadline around the call has passed, the call's own has not
        try:
            got = leaves.findings_by_leaf(D, obj, deadline=time.monotonic() + 600)
        finally:
            dl.reset(token)
        self.assertEqual(sorted((leaf.path, leaf.value[m.start:m.end]) for leaf, m in got),
                         [(("notes",), PASSWORDS[0]), (("token",), self.KEY)])

    def test_a_cut_inside_a_string_is_a_cut_of_the_record(self):
        from unittest import mock

        from maisecrets.detection import ScanIncomplete, field_lines
        obj = {"a": PASSWORDS[0] + NOTE, "b": PASSWORDS[1] + NOTE, "token": self.KEY}
        real = field_lines.lone_added
        calls = []

        def second_cut(*a, **k):
            calls.append(1)
            if len(calls) == 2:
                raise ScanIncomplete([], "deadline", None)   # as lone_added raises it: no read of a record
            return real(*a, **k)
        with mock.patch.object(field_lines, "lone_added", second_cut):
            with self.assertRaises(ScanIncomplete) as cut:
                leaves.findings_by_leaf(D, obj, deadline=time.monotonic() + 600)
        e = cut.exception
        self.assertEqual(sorted((leaf.path, leaf.value[m.start:m.end]) for leaf, m in e.findings),
                         [(("a",), PASSWORDS[0]), (("token",), self.KEY)])
        self.assertEqual(sorted(leaf.path for leaf in e.read), [("a",), ("token",)])

    def test_a_record_raises_when_the_step_is_cut(self):
        from unittest import mock

        from maisecrets.detection import ScanIncomplete, field_lines
        obj = {"a": "Gamma" + "152*\nmore", "token": self.KEY}
        end = time.monotonic() + 3
        with mock.patch.object(field_lines, "record_added", then_late(field_lines.record_added, end)):
            with self.assertRaises(ScanIncomplete) as cut:
                leaves.findings_by_leaf(D, obj, deadline=end)
        e = cut.exception
        self.assertEqual([(leaf.path, leaf.value[m.start:m.end]) for leaf, m in e.findings], [(("token",), self.KEY)])
        self.assertEqual([leaf.path for leaf in e.read], [("token",)], "a is not read to its end")
        self.assertIsNotNone(e.timing)

    def test_a_record_cut_after_a_string_spreads_its_hit_and_raises(self):
        from unittest import mock

        from maisecrets.detection import ScanIncomplete, field_lines
        from maisecrets.detection import deadline as dl
        late = []
        real = field_lines.lone_added

        def first_then_late(*a, **k):
            out = real(*a, **k)
            late.append(1)
            return out
        v, w = "Gamma" + "152*", "Delta" + "731*"
        obj = {"a": v + "\nmore", "b": w + "\nmore", "copy": v}
        with mock.patch.object(field_lines, "lone_added", first_then_late), \
                mock.patch.object(dl, "passed", lambda d=None: bool(late)):
            with self.assertRaises(ScanIncomplete) as cut:
                leaves.findings_by_leaf(D, obj, deadline=time.monotonic() + 600)
        e = cut.exception
        self.assertEqual(sorted((leaf.path, m.start, m.end) for leaf, m in e.findings),
                         [(("a",), 0, len(v)), (("copy",), 0, len(v))], "the hit of a spreads before the cut")
        self.assertEqual(sorted(leaf.path for leaf in e.read), [("a",), ("copy",)], "b is not read to its end")

    def test_a_record_raises_when_the_spread_is_cut_and_keeps_the_hit(self):
        from unittest import mock

        from maisecrets.detection import ScanIncomplete, field_lines
        v = "Gamma" + "152*"
        end = time.monotonic() + 3
        with mock.patch.object(field_lines, "record_lone", then_late(field_lines.record_lone, end)):
            with self.assertRaises(ScanIncomplete) as cut:
                leaves.findings_by_leaf(D, {"notes": v + "\nmore", "copy": v}, deadline=end)
        e = cut.exception
        self.assertEqual([(leaf.path, m.start, m.end) for leaf, m in e.findings], [(("notes",), 0, len(v))])
        self.assertEqual(e.read, [])
        self.assertIsNotNone(e.timing)


if __name__ == "__main__":
    unittest.main()
