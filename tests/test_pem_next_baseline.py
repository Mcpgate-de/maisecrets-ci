"""A text or a record with private key blocks loses no masked character against the release before #252.

pem_next_baseline.json holds, for each case of pem_cases.py, the characters that origin/next 8d845f94 masked at each
entry point (scan(), findings() without fields= and with one field or one field per line, findings_with(),
findings_by_leaf() in the layouts lines and json), on both channels. This tree must mask each of them: it runs the
regex path of next and only adds parts (pem_matches.py, late_rules.added). The file was written by the real release,
not by a patched copy of this tree.
Write it again only from a checkout of the release before:
`python3 tests/pem_cases.py <checkout> > tests/pem_next_baseline.json`.

Run: python3 -m unittest tests.test_pem_next_baseline -v
"""
from __future__ import annotations

import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one
import pem_cases  # noqa: E402

import maisecrets.detection as det  # noqa: E402
from maisecrets.detection import leaves  # noqa: E402


def chars(spans) -> set:
    return {i for a, b in spans for i in range(a, b)}


def load() -> dict:
    with open(os.path.join(HERE, "pem_next_baseline.json"), encoding="utf-8") as f:
        return json.load(f)


class NoCharacterLost(unittest.TestCase):
    def test_each_character_the_release_before_masked_is_masked(self):
        before = load()
        now = pem_cases.coverage(pem_cases.detector(det), leaves)
        self.assertEqual(sorted(now), sorted(before), "the cases of pem_cases.py and of the file are the same")
        lost = []
        for case, entries in before.items():
            for entry, spans in entries.items():
                got = now[case][entry]
                if isinstance(spans, dict):   # a record: one set per string
                    for string, s in spans.items():
                        gone = chars(s) - chars(got.get(string, []))
                        if gone:
                            lost.append((case, entry, string, len(gone)))
                else:
                    gone = chars(spans) - chars(got)
                    if gone:
                        lost.append((case, entry, len(gone)))
        self.assertEqual(lost, [])

    def test_the_exact_cases_are_masked_as_the_release_before_masked_them(self):
        """codex M2 round 12: certificates, public keys, digests, ids and a short example after a cut key and
        encrypted armor get no more and no less than the frozen release, at each entry point and in a record."""
        before = load()
        now = pem_cases.coverage(pem_cases.detector(det), leaves)
        cases = [k for k in before if k.startswith("exact ")]
        self.assertEqual(len(cases), len(pem_cases.exact()))
        for case in cases:
            for entry, spans in before[case].items():
                with self.subTest(case=case, entry=entry):
                    self.assertEqual(now[case][entry], spans)

    def test_the_file_holds_masked_characters_at_each_entry_point(self):
        """Premise: the release before masked something at each entry point of a text and of a record, on each
        channel, so an empty file cannot pass; and a field of a record or of fields= ends a match there."""
        before = load()
        texts = [v for k, v in before.items() if k.startswith("text ")]
        records = [v for k, v in before.items() if k.startswith("record ")]
        for ch in ("tool", "prompt"):
            for entry in ("", " scan", " fields", " fields per line", " with", " leaf lines", " leaf json"):
                with self.subTest(entry=ch + entry):
                    self.assertTrue(any(entries.get(ch + entry) for entries in texts))
            with self.subTest(entry=ch + " record"):
                self.assertTrue(any(entries.get(ch) for entries in records))
        # one field per line: next masked spans over two or more fields, which this tree cuts at a field end
        text = dict(pem_cases.texts())
        self.assertTrue(any("\n" in text[k[5:]][a:b].strip() for k, e in before.items() if k.startswith("text ")
                            for a, b in e["tool fields per line"]))


if __name__ == "__main__":
    unittest.main()
