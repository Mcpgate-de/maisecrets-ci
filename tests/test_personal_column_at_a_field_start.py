"""A CSV or tab table of personal columns whose header row starts a field is found behind its label (#232).

`csv-personal-column` took a line start only at position 0 and after a line break. Behind `notes: ` (a field of
fields=, or a string of a record in findings_by_leaf) the header row did not start a line, and no cell was found;
with a line break after the label every cell was. The ai-gateway kept a second record scan only for this. The oracle
of each test is the scan of the field string alone: a record or a fields= scan gives the same cells of this rule, at
the same places, and no table runs into the next field. Synthetic rows.

Run: python3 -m unittest tests.test_personal_column_at_a_field_start -v
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets.detection import Detector, leaves  # noqa: E402

RULE = "csv-personal-column"
ROWS = [("Lena Brandtner", "1984-03-17", "+49 30 9182 7734"), ("Jonas Weidemeyer", "1979-11-02", "+49 40 6620 1958"),
        ("Mira Okonkwo-Hess", "1991-06-25", "+49 89 4471 3306")]
DATES = {r[1] for r in ROWS}


def table(sep: str) -> str:
    return sep.join(("name", "birthdate", "phone")) + "\n" + "\n".join(sep.join(r) for r in ROWS)


# Gate A of #232: the whole text took the second line for a header, the field alone the first
TWO_HEADERS = "id,birthdate\nbirthdate,id\n1984-03-17,1979-11-02"


def alone(d, value: str) -> list:
    return sorted((m.start, m.end, m.type) for m in d.findings(value, "tool") if m.kind == RULE)


def by_leaf(d, obj) -> dict:
    out: dict = {}
    for leaf, m in leaves.findings_by_leaf(d, obj):
        if leaf is not None and m.kind == RULE:
            out.setdefault(tuple(leaf.path), []).append((m.start, m.end, m.type))
    return {k: sorted(v) for k, v in out.items()}


class FieldsTests(unittest.TestCase):
    def test_a_personal_table_behind_a_label_gives_the_cells_of_the_field_alone(self):
        d = Detector()
        for body in (table(","), table(";"), table("\t"), TWO_HEADERS):
            want = alone(d, body)
            self.assertTrue(want, "premise: the field alone has cells of this rule")
            for path in (("notes",), ("items",), (0,)):     # a container key and an index give no label (Gate A)
                with self.subTest(body=body[:14], path=path):
                    text = "notes: " + body
                    got = sorted((m.start - 7, m.end - 7, m.type) for m in
                                 d.findings(text, "tool", fields=[(7, len(text), path)]) if m.kind == RULE)
                    self.assertEqual(got, want)

    def test_a_table_ends_at_the_end_of_its_fields_span(self):
        d = Detector()
        text = "notes: name,birthdate\nLena Brandtner,1984-03-17\nother: x,2001-05-05"
        cut = text.index("\nother")
        got = {text[m.start:m.end] for m in d.findings(text, "tool", fields=[(7, cut, ("notes",)),
                                                                              (cut + 8, len(text), ("other",))])
               if m.kind == RULE}
        self.assertIn("1984-03-17", got, "premise: the row of the field is found")
        self.assertNotIn("2001-05-05", got, "a line of the next field is no row of this header")


class RoundTwoTests(unittest.TestCase):
    """Gate A, round 2 of #232: a second table in the field, a labelled field around two others, scan() and
    findings() with a field that has no label."""

    def test_a_later_table_of_the_field_is_read_as_the_field_alone_reads_it(self):
        d = Detector()
        for body in ('id,birthdate\n"birthdate",id,z\nid,birthdate,z\nx,1984-03-17,z',
                     'id,birthdate\n"birthdate",id,z\n1984-03-17,x,z'):
            want = alone(d, body)
            text = "notes: " + body
            for path in (("notes",), (0,)):
                with self.subTest(body=body[-14:], path=path):
                    got = sorted((m.start - 7, m.end - 7, m.type) for m in
                                 d.findings(text, "tool", fields=[(7, len(text), path)]) if m.kind == RULE)
                    self.assertEqual(got, want)
            with self.subTest(body=body[-14:], record=True):
                self.assertEqual(by_leaf(d, {"notes": body}).get(("notes",), []), want)

    def test_a_labelled_field_around_two_fields_takes_no_row_across_them(self):
        d = Detector()
        text = "id,birthdate\nx,1984-03-17"
        cut = text.index("\n")
        for outer in (("outer",), (0,)):
            with self.subTest(outer=outer):
                sp = [(0, len(text), outer), (0, cut, (1,)), (cut + 1, len(text), (2,))]
                ms = d.findings(text, "tool", fields=sp)
                self.assertEqual([m for m in ms if m.kind == RULE], [])
        self.assertTrue(alone(d, text), "premise: the text alone has the table")

    def test_a_field_ends_at_its_span_end_also_inside_a_line(self):
        # Gate B round 2: a header on line 2 of a span, and a span that ends inside the line of its last row
        d = Detector()
        body = "foo\nname,birthdate\nLena Brandtner,1984-03-17"
        want = alone(d, body)
        self.assertTrue(want, "premise: the field alone has the table")
        for tail in ("\nother: x,2001-05-05", "; other: a,b"):
            with self.subTest(tail=tail):
                text = "notes: " + body + tail
                end = 7 + len(body)
                other = text.index("other: ") + 7
                got = sorted((m.start - 7, m.end - 7, m.type) for m in
                             d.findings(text, "tool", fields=[(7, end, ("notes",)), (other, len(text), ("other",))])
                             if m.kind == RULE)
                self.assertEqual(got, want)

    def test_scan_and_findings_read_a_field_with_no_label_alike(self):
        d = Detector()
        text = "notes: " + table(",")
        fields = [(7, len(text), (0,))]
        got = {(m.start, m.end) for m in d.findings(text, "tool", fields=fields) if m.kind == RULE}
        self.assertTrue(got, "premise: findings reads the table")
        self.assertEqual({(m.start, m.end) for m in d.scan(text, channel="tool", fields=fields) if m.kind == RULE}, got)


class RecordTests(unittest.TestCase):
    def test_each_string_of_a_record_gives_the_cells_of_the_string_alone(self):
        d = Detector()
        for body in (table(","), table("\t"), TWO_HEADERS):
            obj = {"title": "Weekly report", "notes": body, "other": "x,2001-05-05,y"}
            with self.subTest(body=body[:14]):
                want = {("notes",): alone(d, body)}
                self.assertTrue(want[("notes",)], "premise: the string alone has cells of this rule")
                self.assertEqual(by_leaf(d, obj), want, "the same cells, and none in the string after it")

    def test_a_header_at_the_end_of_one_string_takes_no_row_from_the_next(self):
        d = Detector()
        for first in ("foo\nid,birthdate", "id,birthdate"):
            with self.subTest(first=first):
                self.assertEqual(by_leaf(d, {"a": first, "b": "abc,1984-03-17"}), {})

    def test_the_table_in_the_second_string_of_a_record(self):
        d = Detector()
        got = by_leaf(d, {"id": "seven", "notes": table(",")})
        self.assertEqual(sorted(got), [("notes",)])
        self.assertEqual(len([1 for _s, _e, t in got[("notes",)] if t == "BIRTH_DATE"]), len(DATES))


if __name__ == "__main__":
    unittest.main()
