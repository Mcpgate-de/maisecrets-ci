"""A CSV or tab table of personal columns whose header row starts a field is found behind its label (#232).

`csv-personal-column` took a line start only at position 0 and after a line break. Behind `notes: ` (a field of
fields=, or a string of a record in findings_by_leaf) the header row did not start a line, and no cell was found;
with a line break after the label every cell was. The ai-gateway kept a second record scan only for this.

The oracle is the scan of the field string alone. A record scan gives exactly its cells of this rule, at the same
places, and no table runs into the next field. A fields= scan only adds (docs/DETECTION.md): it gives every cell of the
field alone, and nothing that neither the field alone nor the text without fields gives. Synthetic rows.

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
# Gate A round 2: a later table of the field, and the reverse
LATER = ('id,birthdate\n"birthdate",id,z\nid,birthdate,z\nx,1984-03-17,z',
          'id,birthdate\n"birthdate",id,z\n1984-03-17,x,z')


def cells(ms, shift: int = 0) -> set:
    return {(m.start - shift, m.end - shift, m.type) for m in ms if m.kind == RULE}


def alone(d, value: str) -> set:
    return cells(d.findings(value, "tool"))


def by_leaf(d, obj) -> dict:
    out: dict = {}
    for leaf, m in leaves.findings_by_leaf(d, obj):
        if leaf is not None and m.kind == RULE:
            out.setdefault(tuple(leaf.path), set()).add((m.start, m.end, m.type))
    return out


class FieldsTests(unittest.TestCase):
    """fields=: the cells of the field alone are there, and nothing beyond them and the text without fields."""

    def check(self, d, text: str, fields: list, start: int, value: str):
        got = cells(d.findings(text, "tool", fields=fields))
        own = {(s + start, e + start, t) for s, e, t in alone(d, value)}
        whole = cells(d.findings(text, "tool"))
        self.assertLessEqual(own, got, "every cell of the field alone")
        self.assertLessEqual(whole, got, "fields= takes no hit of the text away")
        self.assertLessEqual(got, own | whole, "nothing that neither the field alone nor the text gives")
        return got, own, whole

    def test_a_personal_table_behind_a_label_gives_the_cells_of_the_field_alone(self):
        d = Detector()
        for body in (table(","), table(";"), table("\t"), TWO_HEADERS) + LATER:
            text = "notes: " + body
            for path in (("notes",), ("contact", "notes")):
                with self.subTest(body=body[-14:], path=path):
                    got, own, whole = self.check(d, text, [(7, len(text), path)], 7, body)
                    if body != LATER[1]:
                        self.assertTrue(own - whole, "premise: the field alone has cells the text alone misses")

    def test_a_span_per_cell_inside_a_table_takes_no_cell_away(self):
        # Gate A round 3: fields= only adds; spans inside one table must not cut it
        d = Detector()
        text = "id,birthdate\nx,2001-05-05\ny,2002-05-05"
        whole = cells(d.findings(text, "tool"))
        self.assertEqual(len(whole), 2, "premise: the text alone has both dates")
        a, b = text.index("2001"), text.index("2002")
        self.assertEqual(cells(d.findings(text, "tool", fields=[(a, a + 10, ("x",)), (b, b + 10, ("y",))])), whole)

    def test_a_span_that_ends_inside_a_line_adds_nothing_after_it(self):
        # Gate A round 3: "ignore id,birthdate" with a field "ignore" gave a cell outside every span
        d = Detector()
        text = "ignore id,birthdate\nx,2001-05-05"
        self.assertEqual(cells(d.findings(text, "tool", fields=[(0, 6, ("x",))])), cells(d.findings(text, "tool")))

    def test_a_tab_header_with_an_empty_first_column(self):
        # Gate A round 4: the header test before a span's read stripped the leading tab
        d = Detector()
        body = "\tbirthdate\nx\t2001-05-05"
        self.assertTrue(alone(d, body), "premise: the field alone finds the date")
        text = "notes: " + body
        self.check(d, text, [(7, len(text), ("notes",))], 7, body)

    def test_a_second_span_that_starts_inside_the_header_takes_nothing_away(self):
        # Gate A and Gate B round 4: a span from inside the last column name to the same end hid the outer span
        d = Detector()
        body = "id,name,birthdate\nx,Lena Brandtner,2001-05-05"
        text = "notes: " + body
        outer = [(7, len(text), ("notes",))]
        inner = (text.index("\n") - 2, len(text), ("notes", "tail"))
        want = cells(d.findings(text, "tool", fields=outer))
        self.assertTrue(want, "premise: the outer span gives the cells")
        self.assertLessEqual(want, cells(d.findings(text, "tool", fields=outer + [inner])))

    def test_scan_and_findings_read_a_labelled_field_alike(self):
        d = Detector()
        text = "notes: " + table(",")
        fields = [(7, len(text), ("notes",))]
        got = cells(d.findings(text, "tool", fields=fields))
        self.assertTrue(got, "premise: findings reads the table")
        self.assertEqual(cells(d.scan(text, channel="tool", fields=fields)), got)

    def test_a_span_cell_never_replaces_a_hit_of_the_text(self):
        # Gate A round 5 B1: the span read ';', the text ','; the span's address held the text's date
        d = Detector()
        prefix = "id,birthdate,id,"
        text = prefix + "address;birthdate\nx,2001-05-05, Main Road 22,x;2002-05-05"
        whole = {m[:2] for m in cells(d.findings(text, "tool"))}
        self.assertTrue(whole, "premise: the text alone has a date")
        got = d.findings(text, "tool", fields=[(len(prefix), len(text), ("notes",))])
        self.assertLessEqual(whole, {(m.start, m.end) for m in got})

    def test_a_span_address_never_replaces_a_phone_or_iban_of_the_text(self):
        # Gate B round 6 H1: the guard in personal saw only personal hits; core's address widening took the phone
        d = Detector()
        for value in ("+49 151 " + "2384" + "7716", "DE44 5001 0517 " + "5407 3249 31"):
            with self.subTest(value=value[:4]):
                text = "notes: address;birthdate\nx," + value + ", Main Road 22,x;2002-05-05"
                whole = {(m.start, m.end, m.type) for m in d.findings(text, "tool")}
                self.assertTrue(whole, "premise: the text alone has the phone or the IBAN")
                got = {(m.start, m.end, m.type) for m in d.findings(text, "tool", fields=[(7, len(text), ("notes",))])}
                self.assertLessEqual(whole, got)

    def test_the_span_cells_of_one_text_never_reach_the_next(self):
        # Gate B round 7 L1: hits() resets the span cells; a text without a line break never reaches the CSV block
        from maisecrets.detection import core, personal, text_index
        text = "notes: id,birthdate\nx,2001-05-05"
        with text_index.field_spans(text, [(7, len(text))]):
            personal.hits(text, "tool", core._pii_regions_cached())
        self.assertTrue(personal.span_cells(), "premise: the span read gave a cell")
        personal.hits("a b", "tool", core._pii_regions_cached())
        self.assertEqual(set(personal.span_cells()), set())

    def test_a_header_at_a_line_start_that_the_text_read_as_a_row(self):
        # Gate A round 5 H1: the earlier table of the text took the span's header for a data row
        d = Detector()
        prefix, body = "birthdate,id\n", "id,birthdate\nx,2001-05-05"
        self.assertTrue(alone(d, body), "premise: the field alone finds the date")
        self.check(d, prefix + body, [(len(prefix), len(prefix + body), ("notes",))], len(prefix), body)

    def test_a_header_with_a_zero_width_space_behind_a_label(self):
        # Gate A round 3: the cleaned copy of the text kept no fields= span
        d = Detector()
        body = "id,birth\u200bdate\nx,2001-05-05"
        self.assertTrue(alone(d, body), "premise: the field alone finds the date")
        for path in (("notes",), ("contact", "notes")):
            with self.subTest(path=path):
                text = "notes: " + body
                self.check(d, text, [(7, len(text), path)], 7, body)


class RecordTests(unittest.TestCase):
    """findings_by_leaf: each string gives exactly the cells of the string alone."""

    def test_each_string_of_a_record_gives_the_cells_of_the_string_alone(self):
        d = Detector()
        for body in (table(","), table("\t"), TWO_HEADERS) + LATER:
            obj = {"title": "Weekly report", "notes": body, "other": "x,2001-05-05,y"}
            with self.subTest(body=body[-14:]):
                want = alone(d, body)
                self.assertEqual(by_leaf(d, obj), {("notes",): want} if want else {},
                                 "the same cells, and none in the string after it")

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
