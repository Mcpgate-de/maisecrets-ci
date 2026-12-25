"""An export or a table with odd line ends, or with a BOM or a zero-width space before its header in a field, is masked
(#275).

VT, FF, NEL, U+2028 and U+2029 end a line for str.splitlines and for a renderer, so the model reads such a table as
rows. The tool channel's cleaned copy (maisecrets/detection/normalise.py, stage "lineend") reads each of them as a line
break, and a line whose end changed is read again. The copy's export read keeps the fields of a record scan and the
fields= spans, so a header behind a BOM or a zero-width space at a field start is read there. Its hits only add:
the merge of the copy keeps every hit of the text. Synthetic values only.

Run: python3 -m unittest tests.test_odd_line_ends -v
"""
from __future__ import annotations

import json
import os
import re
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
    """The copy without the stage of #275, as on origin/next."""
    return mock.patch.object(normalise, "_LINE_END_RE", re.compile("(?!)"))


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
        # add-only: the texts of the corpora joined by each line end, in both channels
        import fp_corpus
        texts = [c[1].replace("§", "") for c in fp_corpus.HIT] + [c[1] for c in fp_corpus.NO_HIT[:200]]
        for name, e in ENDS.items():
            for k in range(0, len(texts), 4):
                text = e.join(texts[k:k + 4])
                for channel in ("tool", "prompt"):
                    got = masked(text, detect.scan(text, channel=channel))
                    with no_stage():
                        before = masked(text, detect.scan(text, channel=channel))
                    self.assertLessEqual(before, got, (name, k, channel))

    def test_a_text_without_such_a_character_gets_no_copy_from_the_stage(self):
        for text in ("a\nb\r\nc\rd", "url,username,password\nx,y,z\n", "gr\u00fc\u00dfe\tfrom\nhere"):
            with self.subTest(text=json.dumps(text)[:16]):
                self.assertIsNone(normalise._stage("lineend", text))
                self.assertIs(normalise.normalise(text).text, text)

    def test_the_late_rules_read_no_copy_of_this_stage(self):
        # the auth and key rules read the copy without decode; a line break they did not see before could move a label
        # onto another line. They keep their copy (late_rules._plain_stages)
        from maisecrets.detection import late_rules
        self.assertNotIn("lineend", late_rules._plain_stages())

    def test_many_rows_with_odd_line_ends_cost_linear_time(self):
        def make(n):
            rows = "".join(f"https://h{i}.example,user{i}," + P1[:8] + f"{i:06d}" + "\x0c" for i in range(n))
            return "url,username,password\x0c" + rows
        assert_linear(self, lambda text: detect.scan(text, channel="tool"), make, 4096)


if __name__ == "__main__":
    unittest.main()
