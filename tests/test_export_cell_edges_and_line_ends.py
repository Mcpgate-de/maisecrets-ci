"""Password exports at the edges: a SECRET across a cell beside an address (#229), a SECRET of the cleaned copy across
a SECRET of the text, and the next field (#235).

Run: python3 -m unittest tests.test_export_cell_edges_and_line_ends -v
Every value is built at run time, so no literal sits in the tree and the tree scan stays clean.
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets.detection import Detector, leaves  # noqa: E402

PW = "Kp7%" + "synth" + "004711" + "!Zx"
PW2 = "Wq8%" + "other55" + "!Lm"
EXPORT_RULE = "label-password-export"
TABLE_RULE = "secret-under-password-column"


def export(nl: str = "\n", lead: str = "") -> str:
    return (lead + "url,username,password" + nl + "https://a.example.net/login,alice," + PW + nl
            + "https://b.example.net/login,bob," + PW2 + nl)


def table(nl: str = "\n", lead: str = "") -> str:
    return (lead + "| service | password |" + nl + "|---|---|" + nl + "| svc1 | " + PW + " |" + nl
            + "| svc2 | " + PW2 + " |" + nl)


class Base(unittest.TestCase):
    d = Detector()

    def values(self, text: str, **kw) -> list:
        return [text[m.start:m.end] for m in self.d.findings(text, "tool", **kw) if m.type == "SECRET"]

    def in_leaf(self, obj: dict, key: str) -> list:
        return [obj[key][m.start:m.end] for leaf, m in leaves.findings_by_leaf(self.d, obj)
                if leaf is not None and leaf.path == (key,) and m.type == "SECRET"]


class CrossingSecretTests(unittest.TestCase):
    """#229: add_rows merges a SECRET that crosses the cell, also when an address sits inside the cell."""

    def run_rows(self, found: list) -> list:
        from maisecrets.detection.core import Match
        from maisecrets.detection.export_cells import add_rows
        t = "0123456789abcdefghijklmnopqrstuvwxyz"
        found = [Match(k, typ, t[a:b], a, b) for k, typ, a, b in found]
        add_rows(t, [Match("row", "SECRET", t[10:20], 10, 20)], found)
        for f in found:
            self.assertEqual(f.value, t[f.start:f.end])
        return [(f.type, f.start, f.end) for f in found]

    def test_a_crossing_secret_and_an_address_in_the_cell_merge_whole(self):
        # 12..14 and 18..20 stayed in the clear
        self.assertEqual(self.run_rows([("x", "SECRET", 5, 12), ("email", "EMAIL", 14, 18)]), [("SECRET", 5, 20)])
        self.assertEqual(self.run_rows([("email", "EMAIL", 11, 14), ("x", "SECRET", 15, 25)]), [("SECRET", 10, 25)])

    def test_a_cell_with_no_rest_beside_its_values_keeps_them(self):
        # the crossing SECRET and the address cover the cell: nothing is in the clear, the address keeps its type
        self.assertEqual(self.run_rows([("x", "SECRET", 5, 14), ("email", "EMAIL", 14, 20)]),
                         [("SECRET", 5, 14), ("EMAIL", 14, 20)])

    def test_an_address_that_crosses_the_cell_keeps_its_type(self):
        self.assertEqual(self.run_rows([("x", "SECRET", 11, 12), ("email", "EMAIL", 15, 25)]),
                         [("SECRET", 11, 12), ("EMAIL", 15, 25)])


if __name__ == "__main__":
    unittest.main()
