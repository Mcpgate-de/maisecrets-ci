"""An export or a table with odd line ends, or with a BOM or a zero-width space before its header in a field, is masked
(#275).

VT, FF, NEL, U+2028 and U+2029 end a line for str.splitlines and for a renderer, so the model reads such a table as
rows. On the tool channel the export and the table readers alone read a copy of the cleaned copy with each of them as
LF (export_cells.lined_table_hits), the whole copy; every other rule reads the cleaned copy as before. The copy's
export read keeps the fields of a record scan and the fields= spans, so a header behind a BOM or a zero-width space at
a field start is read there. Its hits only add: the merge keeps every hit of the text and of the cleaned copy, and of
two hits where one holds the other, the larger. Synthetic values only.

Run: python3 -m unittest tests.test_odd_line_ends -v
"""
from __future__ import annotations

import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one
from _timing import assert_linear  # noqa: E402

from maisecrets import detect  # noqa: E402
from maisecrets.detection import Detector, leaves, normalise  # noqa: E402

P1 = "Vq7" + "mK2pX9" + "wL4tR8zN"
P2 = "Hd3" + "yT8sQ1" + "cF6bJ2rM"
ENDS = {"VT": "\x0b", "FF": "\x0c", "NEL": "\x85", "LS": "\u2028", "PS": "\u2029"}


def export(e: str) -> str:
    return "url,username,password" + e + "https://a.example,alice," + P1 + e + "https://b.example,bob," + P2 + e


def bar(e: str) -> str:
    return "| service | password |" + e + "|---|---|" + e + "| mail | " + P1 + " |" + e + "| bank | " + P2 + " |" + e


def tab(e: str) -> str:
    return "service\tpassword" + e + "mail\t" + P1 + e + "bank\t" + P2 + e


SHAPES = {"export": export, "bar": bar, "tab": tab}


def masked(text: str, found) -> set:
    """The offsets of text that a finding covers."""
    return {i for m in found for i in range(m.start, m.end)}


def whole(text: str, found) -> list:
    """Per password in text, whether one finding is exactly that password."""
    return [any((m.start, m.end) == (text.index(p), text.index(p) + len(p)) for m in found) for p in (P1, P2)
            if p in text]


def no_stage():
    """No read with odd line ends as LF: the base tree. The SQL rule lives in that read only, so this arm is next."""
    from maisecrets.detection import core
    return mock.patch.object(core, "lined_table_hits", lambda *a, **k: [])


class OddLineEndsTests(unittest.TestCase):
    def test_each_shape_with_each_line_end_is_masked_whole_in_a_scan(self):
        for shape, make in SHAPES.items():
            for name, e in ENDS.items():
                text = make(e)
                with self.subTest(shape=shape, end=name):
                    self.assertEqual(whole(text, detect.scan(text, channel="tool")), [True, True])
                    with no_stage():
                        self.assertEqual(whole(text, detect.scan(text, channel="tool")), [False, False],
                                         "premise: the stage finds them")

    def test_a_field_behind_its_label_and_a_record_scan_find_them(self):
        for shape, make in SHAPES.items():
            for name, e in ENDS.items():
                text = "notes: " + make(e)
                with self.subTest(shape=shape, end=name, how="fields"):
                    got = detect.findings(text, channel="tool", fields=[(7, len(text), ("notes",))])
                    self.assertEqual(whole(text, got), [True, True])
                with self.subTest(shape=shape, end=name, how="record lines"):
                    got = leaves.findings_by_leaf(Detector(), {"id": 7, "notes": make(e)}, "tool", "lines")
                    self.assertEqual(sorted(m.value for _l, m in got), sorted([P1, P2]))

    def test_a_bom_or_a_zero_width_space_before_the_header_in_a_field_hides_no_export(self):
        # the form a) of #275 as measured on 764f6ae5 (red there); the field context of the copy's export read (#210,
        # !995) fixed it before this change: a guard that the line end read keeps it
        for name, mark in (("BOM", "\ufeff"), ("ZWSP", "\u200b")):
            head = mark + "username,password\nalice," + P1 + "\n"
            with self.subTest(mark=name, how="record lines"):
                got = leaves.findings_by_leaf(Detector(), {"id": 1, "data": head}, "tool", "lines")
                self.assertEqual([m.value for _l, m in got], [P1])
            with self.subTest(mark=name, how="a continuation row in the next field"):
                got = leaves.findings_by_leaf(Detector(), {"a": head, "b": "bob," + P2}, "tool", "lines")
                self.assertEqual(sorted(m.value for _l, m in got), sorted([P1, P2]))
            with self.subTest(mark=name, how="fields"):
                text = "data: " + head
                got = detect.findings(text, channel="tool", fields=[(6, len(text), ("data",))])
                self.assertEqual(whole(text, got), [True])

    def test_an_export_in_a_json_string_stays_a_known_gap(self):
        # layout json scans the JSON text, where a line break is the two characters \n (docs/KNOWN-GAPS.md, #208); a
        # VT there is \u000b. The stage changes nothing there, and loses nothing
        for name, e in dict(ENDS, LF="\n").items():
            obj = {"id": 1, "notes": export(e)}
            with self.subTest(end=name):
                got = leaves.findings_by_leaf(Detector(), obj, "tool", "json")
                with no_stage():
                    before = leaves.findings_by_leaf(Detector(), obj, "tool", "json")
                self.assertEqual([(lf.path, m.start, m.end) for lf, m in got],
                                 [(lf.path, m.start, m.end) for lf, m in before])
                self.assertNotIn(P1, [m.value for _l, m in got], "the gap closed: change docs/KNOWN-GAPS.md")

    def test_the_prompt_channel_is_unchanged(self):
        # the cleaned copy is the tool channel's only: a typed prompt keeps its decisions
        for shape, make in SHAPES.items():
            for name, e in ENDS.items():
                text = make(e)
                with self.subTest(shape=shape, end=name):
                    got = [(m.kind, m.start, m.end) for m in detect.scan(text, channel="prompt")]
                    with no_stage():
                        before = [(m.kind, m.start, m.end) for m in detect.scan(text, channel="prompt")]
                    self.assertEqual(got, before)

    def test_nothing_masked_without_the_stage_becomes_clear(self):
        # add-only: the texts of the corpora joined by each line end, in both channels, also behind a hidden character
        # that only the cleaned copy removes (Gate B of #275: the copy removed it and kept the odd end)
        import fp_corpus
        texts = [c[1].replace("§", "") for c in fp_corpus.HIT] + [c[1] for c in fp_corpus.NO_HIT[:200]]
        for (name, e), mark in zip(ENDS.items(), ("", "\ufeff", "\u200b", "\u200c", "\u2060")):
            for k in range(0, len(texts), 4):
                text = mark + (e + mark).join(texts[k:k + 4])
                for channel in ("tool", "prompt"):
                    got = masked(text, detect.scan(text, channel=channel))
                    with no_stage():
                        before = masked(text, detect.scan(text, channel=channel))
                    self.assertLessEqual(before, got, (name, k, channel))

    def test_a_text_without_such_a_character_gets_no_read_with_lf(self):
        from maisecrets.detection import core
        for text in ("a\nb\r\nc\rd", "url,username,password\nx,y,z\n", "gr\u00fc\u00dfe\tfrom\nhere"):
            with self.subTest(text=json.dumps(text)[:16]), \
                    mock.patch.object(core, "lined_table_hits", side_effect=AssertionError("read")):
                detect.scan(text, channel="tool")
                self.assertIs(normalise.normalise(text).text, text)

    def test_the_cleaned_copy_keeps_odd_line_ends_for_every_other_rule(self):
        # codex of #275, B1: a line break in a quoted password ended the keyword rule's value
        for name, e in ENDS.items():
            with self.subTest(end=name):
                self.assertIn(e, normalise.normalise("pass\u200bword: x" + e + "y").text)

    def test_a_separator_inside_a_value_keeps_the_whole_value_masked(self):
        # codex of #275, B1 and B2, L5: each separator inside a quoted password and inside a CSV cell, with and
        # without a hidden character that only the cleaned copy removes: the whole value, as on origin/next
        value = "testpass" + "Foo{e}TailBar"
        for name, e in ENDS.items():
            v = value.format(e=e)
            for case, text in (("quoted", 'pass\u200bword: "' + v + '"'), ("quoted, plain", 'password: "' + v + '"'),
                               ("csv cell", "\u200burl,username,password\nx,a," + v),
                               ("csv cell, plain", "url,username,password\nx,a," + v)):
                with self.subTest(end=name, case=case):
                    found = detect.scan(text, channel="tool")
                    with no_stage():
                        before = detect.scan(text, channel="tool")
                    at = text.index(v)
                    # a VT in a quoted value ends the value of the keyword rule on next too: no loss there either
                    want = [] if (name, case[:6]) == ("VT", "quoted") else [(at, at + len(v))]
                    self.assertEqual([(m.start, m.end) for m in before], want, "premise: next")
                    self.assertEqual([(m.start, m.end) for m in found], want)

    def test_a_long_table_after_an_odd_header_end_is_read_to_its_end(self):
        # codex of #275, H3: a header line that ends with FF and 100 rows with CRLF, far past the window of a changed
        # line (core._WINDOW_AFTER)
        for shape, head in (("tab", "service\tpassword"), ("bar", "| service | password |\x0c|---|---|"),
                            ("export", "url,username,password")):
            for name, e in ENDS.items():
                row = {"tab": "mail\t{p}", "bar": "| mail | {p} |", "export": "https://a.example,alice,{p}"}[shape]
                pws = [P1[:10] + f"{i:04d}Zq!" for i in range(100)]
                text = head + e + "".join(row.format(p=p) + "\r\n" for p in pws)
                with self.subTest(shape=shape, end=name):
                    got = {(m.start, m.end) for m in detect.scan(text, channel="tool")}
                    spots = []
                    for p in pws:
                        at = text.index(p)
                        spots.append((at, at + len(p)))
                    self.assertEqual(sum(s in got for s in spots), 100)

    def test_an_odd_end_beside_a_line_end_is_one_line_end(self):
        # Gate B of #275: `\x0b\n` at each line end, a page break `\n\x0c` between rows and a word joiner after U+2028
        # are one line end in the read with LF, not a blank line that ends the table
        pws = [P1[:12] + c for c in "ABCD"]
        rows = ["https://h%d.example,u%d,%s" % (i, i, p) for i, p in enumerate(pws)]
        md = ["| m%d | %s |" % (i, p) for i, p in enumerate(pws)]
        for name, e in ENDS.items():
            for case, text in (
                    ("csv, odd end and LF", "url,username,password" + e + "\n" + "".join(r + e + "\n" for r in rows)),
                    ("csv, LF and odd end", "url,username,password\n" + e + "".join(r + "\n" + e for r in rows)),
                    ("bar, odd end and CRLF", "| service | password |" + e + "\r\n|---|---|" + e + "\r\n"
                     + "".join(m + e + "\r\n" for m in md)),
                    ("bar, BOM", "\ufeff| service | password |" + e + "|---|---|" + e + "".join(m + e for m in md))):
                with self.subTest(end=name, case=case):
                    got = {text[m.start:m.end] for m in detect.scan(text, channel="tool")}
                    self.assertEqual([p in got for p in pws], [True] * 4)

    def test_sql_over_odd_line_ends_is_no_export(self):
        # codex of #275, M4: a projection of two columns over odd line ends adds no hit in the read with LF
        for name, e in ENDS.items():
            for text in ("SELECT" + e + "username,password" + e + "FROM users,accounts",
                         "select" + e + "username,password" + e + "where users,accounts"):
                with self.subTest(end=name, text=json.dumps(text)[:30]):
                    self.assertEqual(detect.scan(text, channel="tool"), [])

    def test_the_sql_rule_takes_nothing_from_the_scan_of_next(self):
        # Gate B of #275: the SQL rule acts in the read with LF only. A word select before the header, or a data row
        # whose first cell is a clause word, keeps the export of next
        for name, e in dict(ENDS, LF="\n").items():
            for case, text in (("select before", "Bitte select" + e + "username,password" + e + "alice," + P1 + e
                                + "bob," + P2 + e),
                               ("from as a cell", "username,password" + e + "from," + P1 + e + "bob," + P2 + e)):
                with self.subTest(end=name, case=case):
                    self.assertEqual(whole(text, detect.scan(text, channel="tool")), [True, True])
        with self.subTest("record"):
            got = leaves.findings_by_leaf(Detector(), {"export": "username,password\njoin," + P1}, "tool", "lines")
            self.assertEqual([m.value for _l, m in got], [P1])

    def test_many_rows_with_odd_line_ends_cost_linear_time(self):
        def make(n):
            rows = "".join(f"https://h{i}.example,user{i}," + P1[:8] + f"{i:06d}" + "\x0c" for i in range(n))
            return "url,username,password\x0c" + rows
        assert_linear(self, lambda text: detect.scan(text, channel="tool"), make, 4096)


if __name__ == "__main__":
    unittest.main()
