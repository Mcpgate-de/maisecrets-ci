"""A CSV or tab table of personal columns whose header row starts a field is found behind its label (#232).

`csv-personal-column` took a line start only at position 0 and after a line break. Behind `notes: ` (a field of
fields=, or a string of a record in findings_by_leaf) the header row did not start a line, and no cell was found;
with a line break after the label every cell was. The ai-gateway kept a second record scan only for this (reported
2026-12-18 after the pin to 0.9.65). Synthetic rows.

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

ROWS = [("Lena Brandtner", "1984-03-17", "+49 30 9182 7734"), ("Jonas Weidemeyer", "1979-11-02", "+49 40 6620 1958"),
        ("Mira Okonkwo-Hess", "1991-06-25", "+49 89 4471 3306")]


def table(sep: str) -> str:
    return sep.join(("name", "birthdate", "phone")) + "\n" + "\n".join(sep.join(r) for r in ROWS)


WANT = {v for r in ROWS for v in r}


def found(ms, text) -> set:
    return {text[m.start:m.end] for m in ms} & WANT


class FieldsTests(unittest.TestCase):
    def test_a_personal_table_behind_a_label_with_fields(self):
        d = Detector()
        for sep in (",", ";", "\t"):
            with self.subTest(repr(sep)):
                body = table(sep)
                base = found(d.findings("notes: \n" + body, "tool"), "notes: \n" + body)
                self.assertEqual(base & {r[1] for r in ROWS}, {r[1] for r in ROWS},
                                 "premise: with a line break after the label the birth dates are found")
                text = "notes: " + body
                got = found(d.findings(text, "tool", fields=[(7, len(text), ("notes",))]), text)
                self.assertEqual(got, base, "behind the label the same cells as on a line of their own")

    def test_a_label_that_is_no_field_start_finds_no_table_there(self):
        # without fields= the text after `notes: ` is no field start: the first line is no header row
        d = Detector()
        text = "notes: " + table(",")
        self.assertEqual(found(d.findings(text, "tool"), text) & {r[1] for r in ROWS}, set())


class RecordTests(unittest.TestCase):
    def test_a_personal_table_as_the_string_of_a_record(self):
        d = Detector()
        for sep in (",", "\t"):
            with self.subTest(repr(sep)):
                body = table(sep)
                got = {leaf.value[m.start:m.end] for leaf, m in leaves.findings_by_leaf(d, {"notes": body})
                       if leaf is not None} & WANT
                self.assertLessEqual({r[1] for r in ROWS}, got)
                obj = {"id": 7, "notes": body}
                got = {leaf.value[m.start:m.end] for leaf, m in leaves.findings_by_leaf(d, obj)
                       if leaf is not None} & WANT
                self.assertLessEqual({r[1] for r in ROWS}, got, "a table in the second field of a record")


if __name__ == "__main__":
    unittest.main()
