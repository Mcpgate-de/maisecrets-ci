"""A password row in another string of a record than its header (#238, #239).

#238: the rows of an export stand in the string before the one with its header ({"body": rows, "header": columns}).
#239: one Markdown row of a name and its value, `| Password | value |`, alone in a string or after a key/value table
in the string before.

Run: python3 -m unittest tests.test_a_row_beside_its_table_in_another_field -v
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets.detection import Detector, leaves  # noqa: E402

D = Detector()
P1 = "Kq7" + "#xW9!pL2m"          # built at run time: no secret shape in the tree
P2 = "Zr4" + "$tY8nB3v!"
ROWS = f"https://x.example,alice,{P1}\nhttps://y.example,bob,{P2}"


def found(obj: dict) -> list:
    """(path, value) of each finding of a record scan, layout lines."""
    return [(leaf.path, leaf.value[m.start:m.end]) for leaf, m in
            leaves.findings_by_leaf(D, obj, channel="tool", layout="lines")]


def text_found(text: str, channel: str = "tool") -> list:
    return [text[m.start:m.end] for m in D.findings(text, channel=channel)]


class RowsBeforeTheHeaderTests(unittest.TestCase):
    """#238: rows in the string before the header's. They only add findings; the string must hold rows only, each of
    the header's width, and one row must show a password (a URL or a value of three kinds)."""

    def test_the_rows_before_the_header_are_found(self):
        for a, b in (("a", "b"), ("body", "header")):
            with self.subTest(keys=(a, b)):
                self.assertCountEqual(found({a: ROWS, b: "url,username,password"}), [((a,), P1), ((a,), P2)])

    def test_the_header_first_is_found_as_before(self):
        self.assertCountEqual(found({"a": "url,username,password", "b": ROWS}), [(("b",), P1), (("b",), P2)])

    def test_a_string_with_other_lines_gives_nothing(self):
        for body in ("see the list below\n" + ROWS, ROWS + "\nsee the list above", ROWS.replace("alice,", "alice;"),
                     ROWS + "\n\nsee the list above"):
            with self.subTest(body=body[:20]):
                self.assertEqual(found({"a": body, "b": "url,username,password"}), [])

    def test_rows_that_show_no_password_give_nothing(self):
        plain = "red,green,blue\ncyan,magenta,yellow"
        self.assertEqual(found({"a": plain, "b": "url,username,password"}), [])

    def test_a_header_that_does_not_start_its_string_reads_nothing_before(self):
        self.assertEqual(found({"a": ROWS, "b": "the columns: url,username,password"}), [])

    def test_many_rows_before_the_header_are_found(self):
        rows = "\n".join(f"https://s{i}.example,user{i},Aa{i:04d}#bQz!x" for i in range(60))
        got = found({"a": rows, "b": "url,username,password"})
        self.assertEqual(len(got), 60)

    def test_rows_past_the_budget_give_nothing(self):
        from unittest import mock
        from maisecrets.detection import export_cells
        real = export_cells.Budget.__init__

        def small(self, text):
            real(self, text)
            self.left = 20   # spent by the first row
        with mock.patch.object(export_cells.Budget, "__init__", small):
            self.assertEqual(found({"a": ROWS, "b": "url,username,password"}), [])

    def test_a_row_of_another_width_gives_nothing(self):
        self.assertEqual(found({"a": f"alice,{P1}\nbob,{P2}", "b": "url,username,password"}), [])


class BarPairTests(unittest.TestCase):
    """#239: `| Password | value |` alone, or after a key/value table in the string before."""

    def test_a_row_alone_in_a_string_is_found(self):
        self.assertEqual(found({"b": f"| Password | {P1} |"}), [(("b",), P1)])

    def test_a_row_after_a_table_in_the_string_before_is_found(self):
        obj = {"a": "| Field | Value |\n|---|---|\n| User | alice |", "b": f"| Password | {P1} |"}
        self.assertEqual(found(obj), [(("b",), P1)])

    def test_a_row_alone_in_a_text_is_found(self):
        for text in (f"| Password | {P1} |", f"| **Password** | `{P1}` |", f"| API secret | {P1} |",
                     f"Login data:\n| Password | {P1} |"):
            with self.subTest(text=text[:14]):
                self.assertEqual(text_found(text), [P1])

    def test_a_row_that_holds_no_password_gives_nothing(self):
        for text in ("| Password | Description |", "| Password | hidden |", "| Password | must have 12 characters |",
                     "| Password | string |", "| Password | ******** |", f"| Username | {P1} |",
                     "| password | VARCHAR(255) |", "| Password | <your password> |", "| Password | release208 |"):
            with self.subTest(text=text):
                self.assertEqual(text_found(text), [])

    def test_the_prompt_channel_is_as_before(self):
        self.assertEqual(text_found(f"| Password | {P1} |", "prompt"), [])


if __name__ == "__main__":
    unittest.main()
