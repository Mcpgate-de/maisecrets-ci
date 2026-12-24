"""A password export whose header only the cleaned copy shows is found in a field behind its label (#210).

`findings(text, fields=spans)` and a record scan (findings_by_leaf) read a password export that starts a field (#208).
The tool channel also scans a cleaned copy (normalise: ANSI codes, entities, zero-width characters, fullwidth letters),
and there the export was read over the whole copy only, with neither the fields= spans nor the fields of the record
scan. A header that only the copy shows (an ANSI colour in it, an entity for its comma, a zero-width space, fullwidth
letters) behind `notes: ` gave no finding, while the same text alone, or on a line of its own, gave every cell.

The oracle is the scan of the body alone, at a line start: the code under test enters no expectation. Synthetic rows,
built at run time.

Run: python3 -m unittest tests.test_disguised_header_in_a_field -v
"""
from __future__ import annotations

import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets.detection import Detector, leaves  # noqa: E402

R = random.Random(210)
ESC = chr(27)


def pw() -> str:
    return "".join(R.choice("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789") for _ in range(14)) + "!7"


ROWS = [(f"user{i}", pw()) for i in range(4)]
SECRETS = {p for _u, p in ROWS}
BODY_ROWS = "\n".join(f"{u},{p}" for u, p in ROWS)
FULLWIDTH = "".join(chr(ord(c) + 0xFEE0) for c in "username,password")
SHAPES = {
    "an ANSI colour inside the header": f"user{ESC}[31mname{ESC}[0m,password\n" + BODY_ROWS,
    "an ANSI colour around the header": f"{ESC}[1musername,password{ESC}[0m\n" + BODY_ROWS,
    "a zero-width space in the header": "user\u200bname,password\n" + BODY_ROWS,
    "a fullwidth header": FULLWIDTH + "\n" + BODY_ROWS,
    "an entity for the comma": "username&#44;password\n" + BODY_ROWS,
    "entities for the tabs": "username&#9;password\n" + "\n".join(f"{u}&#9;{p}" for u, p in ROWS),
}
D = Detector()


def found(ms, text) -> set:
    return {text[m.start:m.end] for m in ms if m.type == "SECRET"} & SECRETS


class DisguisedHeaderTests(unittest.TestCase):
    def test_a_disguised_header_behind_a_label_with_fields(self):
        for name, body in SHAPES.items():
            with self.subTest(name):
                self.assertEqual(found(D.findings(body, "tool"), body), SECRETS, "premise: alone every cell is found")
                text = "id: 7\nnotes: " + body + "\nstatus: ok"
                a = text.index(body)
                ms = D.findings(text, "tool", fields=[(4, 5, ("id",)), (a, a + len(body), ("notes",))])
                self.assertEqual(found(ms, text), SECRETS)

    def test_a_disguised_header_in_a_string_of_a_record(self):
        for name, body in SHAPES.items():
            with self.subTest(name):
                got = [m for leaf, m in leaves.findings_by_leaf(D, {"id": "7", "notes": body, "status": "ok"}, "tool")
                       if leaf.path == ("notes",)]
                self.assertEqual(found(got, body), SECRETS)

    def test_a_disguised_header_with_no_rows_stays_text(self):
        """The same header before prose: alone it is no export, and in a field it is none either."""
        for name, body in SHAPES.items():
            head = body.split("\n", 1)[0]
            prose = head + "\nwe rotate these every quarter, see the wiki for the policy"
            with self.subTest(name):
                self.assertEqual([m for m in D.findings(prose, "tool") if m.type == "SECRET"], [], "premise")
                text = "notes: " + prose
                ms = D.findings(text, "tool", fields=[(7, len(text), ("notes",))])
                self.assertEqual([m for m in ms if m.type == "SECRET"], [])
                got = [m for leaf, m in leaves.findings_by_leaf(D, {"notes": prose}, "tool") if m.type == "SECRET"]
                self.assertEqual(got, [])


if __name__ == "__main__":
    unittest.main()
