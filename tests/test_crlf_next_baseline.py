"""A text or a record with CR line ends loses no masked character against the release before #253.

crlf_next_baseline.json holds, for each case of crlf_cases.py, the characters that origin/next 8d845f94 masked at
each entry point (findings() with and without fields=, findings_with(), findings_by_leaf() in the layouts lines and
json and with a label), on both channels. This tree must mask each of them: the text as given is read first, as
before, and its LF form only adds (line_ends.py). Write the file again only from a checkout of the release before:
`python3 tests/crlf_cases.py <checkout> > tests/crlf_next_baseline.json`.

Run: python3 -m unittest tests.test_crlf_next_baseline -v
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
import crlf_cases  # noqa: E402

import maisecrets.detection as det  # noqa: E402
from maisecrets.detection import leaves  # noqa: E402


def chars(spans) -> set:
    return {i for a, b in spans for i in range(a, b)}


class NoCharacterLost(unittest.TestCase):
    def test_each_character_the_release_before_masked_is_masked(self):
        with open(os.path.join(HERE, "crlf_next_baseline.json"), encoding="utf-8") as f:
            before = json.load(f)
        now = crlf_cases.coverage(crlf_cases.detector(det), leaves)
        self.assertEqual(sorted(now), sorted(before), "the cases of crlf_cases.py and of the file are the same")
        lost = []
        for case, entries in before.items():
            for entry, spans in entries.items():
                got = now[case][entry]
                if isinstance(spans, dict):   # a record: one set per string
                    for string, s in spans.items():
                        gone = chars(s) - chars(got.get(string, []))
                        if gone:
                            lost.append((case, entry, string, sorted(gone)))
                else:
                    gone = chars(spans) - chars(got)
                    if gone:
                        lost.append((case, entry, sorted(gone)))
        self.assertEqual(lost, [])

    def test_the_file_holds_masked_characters_with_each_line_end(self):
        with open(os.path.join(HERE, "crlf_next_baseline.json"), encoding="utf-8") as f:
            before = json.load(f)
        for end in ("'\\r\\n'", "'\\r'", "'\\r\\r\\n'", "mixed", "short"):
            with self.subTest(end=end):
                self.assertTrue(any(end in case and any(v for v in entries.values()) for case, entries in
                                    before.items()), "premise: a case of each line end with a masked character")


if __name__ == "__main__":
    unittest.main()
