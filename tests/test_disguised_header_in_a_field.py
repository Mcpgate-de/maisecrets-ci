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


def found(ms, text) -> list:
    """The values of every finding, in order: no other finding, and each password once."""
    return [text[m.start:m.end] for m in ms]


class DisguisedHeaderTests(unittest.TestCase):
    def test_a_disguised_header_behind_a_label_with_fields(self):
        for name, body in SHAPES.items():
            with self.subTest(name):
                self.assertCountEqual(found(D.findings(body, "tool"), body), SECRETS, "premise: alone every cell")
                text = "id: 7\nnotes: " + body + "\nstatus: ok"
                a = text.index(body)
                ms = D.findings(text, "tool", fields=[(4, 5, ("id",)), (a, a + len(body), ("notes",))])
                self.assertCountEqual(found(ms, text), SECRETS)

    def test_a_disguised_header_in_a_string_of_a_record(self):
        for name, body in SHAPES.items():
            with self.subTest(name):
                got = leaves.findings_by_leaf(D, {"id": "7", "notes": body, "status": "ok"}, "tool")
                self.assertCountEqual([(leaf.path, leaf.value[m.start:m.end]) for leaf, m in got],
                                      [(("notes",), v) for v in SECRETS])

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



class SpanReadTests(unittest.TestCase):
    """The export step reads each fields= span alone (core._span_export_hits). Identical spans and spans with one start
    are read once (the longest), and all its reads together take at most what export_cells.Budget allows: many
    identical or nested spans cost no more than the text (codex on #210). Counted reads, no clock. findings() with
    fields= also scans each labelled field once more (fields.added): that cost is the caller's, not this step's."""

    def reads(self, text: str, spans: list) -> tuple:
        from unittest import mock
        from maisecrets.detection import core
        from maisecrets.detection.text_index import field_spans
        real, seen = core._export_hits, []

        def counted(t, low, path, extra):
            seen.append(len(t))
            return real(t, low, path, extra)
        extra: list = []
        with mock.patch.object(core, "_export_hits", counted), field_spans(text, spans):
            got = list(core._span_export_hits(text, extra))
        return seen, sorted(text[m.start:m.end] for m in got + extra)

    def test_identical_spans_and_spans_with_one_start_are_read_once(self):
        indented = "    username,password\n" + "\n".join("    " + r for r in BODY_ROWS.split("\n"))
        for name, body in (("plain", "username,password\n" + BODY_ROWS), ("indented", indented)):
            text = "notes: " + body
            with self.subTest(name):
                one, want = self.reads(text, [(7, len(text))])
                self.assertEqual(want, sorted(SECRETS), "premise: one span gives every password")
                many, got = self.reads(text, [(7, len(text))] * 500 + [(7, 7 + k) for k in range(20, len(body))])
                self.assertEqual((many, got), (one, want))

    def test_nested_spans_read_at_most_the_budget(self):
        from maisecrets.detection.export_cells import Budget
        text = "notes: username,password\n" + BODY_ROWS + "\n" + "x" * 20_000
        seen, got = self.reads(text, [(k, len(text)) for k in range(7, 407)])
        self.assertEqual(set(got), SECRETS, "the first span is read whole (a later span may find a row again)")
        self.assertLessEqual(sum(seen), Budget(text).left)
        self.assertLess(len(seen), 400)


if __name__ == "__main__":
    unittest.main()
