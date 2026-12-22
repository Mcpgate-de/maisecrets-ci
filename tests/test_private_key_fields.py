"""A private key cut short before a full key, and a key match across the fields of a record (#252).

Field case (Gate B of #245): a GitLab issue answer whose description held the first 120 characters of a private key
(the BEGIN line, no END line) and whose later field held a full key. The private-key match ran from the first BEGIN
line to the first KEY----- after it, the BEGIN line of the later key, so that key's body was never matched: not in a
record (findings_by_leaf), not with `fields=`, not in a plain text. A match that ran to an END line of a later field
also took the fields between, and the record lost a phone number or an IBAN there.

Run: python3 -m unittest tests.test_private_key_fields -v
Every key is made at run time from parts (seeded random bytes in base64); no literal key sits in the tree.
"""
from __future__ import annotations

import base64
import os
import random
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one
from _timing import assert_linear  # noqa: E402

from maisecrets import detect  # noqa: E402
from maisecrets.detection import Detector  # noqa: E402
from maisecrets.detection import leaves as L  # noqa: E402

D = Detector()
DASHES = "-" * 5


def key(seed: int, kind: str = "OPENSSH PRIVATE KEY", size: int = 400) -> str:
    r = random.Random(seed)
    start = b"openssh-key-v1\x00" if kind.startswith("OPENSSH") else b"\x30\x82"
    body = base64.b64encode(start + bytes(r.randrange(256) for _ in range(size))).decode()
    lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    return f"{DASHES}BEGIN {kind}{DASHES}\n{lines}\n{DASHES}END {kind}{DASHES}\n"


FULL = key(2, "RSA PRIVATE KEY")
CUT = key(1)[:120]           # the BEGIN line and 84 characters of the body, no END line
SHORT = key(1)[:60]          # the BEGIN line and 24 characters: fewer than the 64 the rule needs before an END
END_ONLY = f"{DASHES}END OPENSSH PRIVATE KEY{DASHES}"
PASSWORD = "Zq7Xw9" + "Hunter2x"   # built from parts: the repository scan reads literals
REDIS = "127.0.0.1:6379> AUTH " + PASSWORD


def by_leaf(obj: dict, channel: str = "tool") -> dict:
    out: dict = {}
    for leaf, m in L.findings_by_leaf(D, obj, channel=channel):
        out.setdefault(leaf.path if leaf else None, []).append(m)
    return out


def clear(value: str, found: list) -> list:
    """The positions of the characters of `value` that no SECRET finding covers, white space left out."""
    covered = set()
    for m in found:
        if m.type == "SECRET":
            covered.update(range(m.start, m.end))
    return [i for i, c in enumerate(value) if not c.isspace() and i not in covered]


def text_clear(text: str, start: int, end: int, found: list) -> list:
    covered = set()
    for m in found:
        if m.type == "SECRET":
            covered.update(range(m.start, m.end))
    return [i for i in range(start, end) if not text[i].isspace() and i not in covered]


class LaterKeyTests(unittest.TestCase):
    """Each field that holds key material is masked; the field between keeps its own findings only."""

    def test_a_full_key_after_a_key_cut_short_is_masked_in_a_record(self):
        shapes = {
            "note": {"description": CUT, "note": "hello", "k2": FULL},
            "redis prompt": {"description": CUT, "cmd": REDIS, "k2": FULL},
            "two keys": {"a": CUT, "b": FULL, "c": key(3)},
            "short cut": {"description": SHORT, "k2": FULL},
        }
        for name, obj in shapes.items():
            for channel in ("tool", "prompt"):
                with self.subTest(shape=name, channel=channel):
                    found = by_leaf(obj, channel)
                    for k, v in obj.items():
                        if DASHES + "BEGIN" in v and len(v) > 100:
                            self.assertEqual(clear(v, found.get((k,), [])), [], k)
                    if "note" in obj:
                        self.assertEqual(found.get(("note",), []), [])

    def test_a_value_between_the_keys_keeps_its_finding(self):
        """The redis password between a key cut short and a full key is found as in its field alone."""
        cmd = REDIS
        alone = [(m.start, m.end, m.kind) for m in by_leaf({"cmd": cmd}).get(("cmd",), [])]
        self.assertTrue(alone)
        found = by_leaf({"description": CUT, "cmd": cmd, "k2": FULL})
        self.assertEqual([(m.start, m.end, m.kind) for m in found.get(("cmd",), [])], alone)

    def test_a_full_key_after_a_key_cut_short_is_masked_with_fields(self):
        a, b, c = "description: " + CUT, "note: hello", "k2: " + FULL
        text = f"{a}\n{b}\n{c}"
        at_c = len(a) + len(b) + 2
        fields = [(0, len(a), ("description",)), (len(a) + 1, len(a) + 1 + len(b), ("note",)),
                  (at_c, len(text), ("k2",))]
        found = D.findings(text, channel="tool", fields=fields)
        self.assertEqual(text_clear(text, at_c + 4, len(text), found), [])

    def test_a_full_key_after_a_key_cut_short_is_masked_in_a_text(self):
        for first in (CUT, SHORT):
            for gap in ("\n", "\nhello\n", "\n" + REDIS + "\n"):
                text = first + gap + FULL
                for channel in ("tool", "prompt"):
                    with self.subTest(first=len(first), gap=gap, channel=channel):
                        found = D.findings(text, channel=channel)
                        self.assertEqual(text_clear(text, len(first) + len(gap), len(text), found), [])
                        if "AUTH" not in gap:
                            self.assertEqual(text_clear(text, 0, len(first), found), [])
                        else:   # the password between keeps its own hit, and the key cut short is left as alone
                            self.assertTrue(any(m.kind == "label-redis-auth" for m in found))

    def test_a_key_cut_short_alone_stays_masked(self):
        """As before #252: no END line, so the private-key rule takes nothing, and the first body line is masked
        (private-key-der-base64)."""
        found = by_leaf({"description": CUT}).get(("description",), [])
        first_line = CUT.split("\n")[1]
        at = CUT.index(first_line)
        self.assertTrue(any(m.start <= at and at + len(first_line) <= m.end for m in found))

    def test_two_full_keys_in_one_text_stay_two_whole_findings(self):
        k1, k2 = key(5), FULL
        text = k1 + "\n" + k2
        hits = [(m.start, m.end) for m in D.findings(text, channel="tool") if m.kind == "private-key"]
        self.assertEqual(hits, [(0, len(k1) - 1), (len(k1) + 1, len(text) - 1)])


class FieldBoundTests(unittest.TestCase):
    """A private key's match ends with the field it starts in, in a record scan: it hides no finding of a later
    field."""

    MIDDLE = {"phone": "call +49 171 4829173", "iban": "DE89 3704 0044 0532 0130 00",
              "iban entity": "IBAN&nbsp;DE89 3704 0044 0532 0130 00", "phone zero width": "call +49 171\u200b4829173",
              "password": "password: " + PASSWORD}
    TAILS = {"END line": END_ONLY, "KEY----- in text": "see the PUBLIC KEY----- line"}

    def test_a_finding_in_a_field_after_a_key_cut_short_is_kept(self):
        for name, value in self.MIDDLE.items():
            alone = [(m.start, m.end, m.type) for m in by_leaf({"cmd": value}).get(("cmd",), [])]
            for tail_name, tail in self.TAILS.items():
                with self.subTest(middle=name, tail=tail_name):
                    self.assertTrue(alone)
                    found = by_leaf({"description": CUT, "cmd": value, "tail": tail})
                    self.assertEqual([(m.start, m.end, m.type) for m in found.get(("cmd",), [])], alone)
                    self.assertEqual(clear(CUT, found.get(("description",), [])), [])
                    self.assertEqual(found.get(("tail",), []), [])

    def test_a_key_split_over_three_fields_is_masked_as_before(self):
        lines = key(7).split("\n")
        head, body, tail = lines[0], "\n".join(lines[1:-2]), lines[-2]
        found = by_leaf({"head": head, "body": body, "tail": tail})
        self.assertEqual(clear(head, found.get(("head",), [])), [])
        self.assertEqual(clear(body, found.get(("body",), [])), [])

    def test_a_text_keeps_the_whole_block(self):
        """Outside a record nothing is cut: a BEGIN line, text and an END line are one finding, as before."""
        text = CUT + "\ncall +49 171 4829173\n" + END_ONLY
        hits = [(m.start, m.end) for m in D.findings(text, channel="tool") if m.kind == "private-key"]
        self.assertEqual(hits, [(0, len(text))])


class CostTests(unittest.TestCase):
    def test_many_begin_lines_without_an_end_cost_linear_time(self):
        rule = {"private-key"}
        long_body = f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}\n" + "QUJD" * 20 + "\n"
        short_body = f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}\nQUJDREVG\n"
        for name, unit in (("long bodies", long_body), ("short bodies", short_body)):
            with self.subTest(shape=name):
                assert_linear(self, lambda t: detect.scan(t, enabled=rule, channel="tool"),
                              lambda n, u=unit: (u * (n // len(u) + 1))[:n], 400_000)
        tail = f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}\n" + "QUJD" * 20 + "\n" + "word " * 100_000
        assert_linear(self, lambda t: detect.scan(t, enabled=rule, channel="tool"),
                      lambda n: tail[:n], 400_000)

    def test_many_fields_with_a_key_cut_short_cost_linear_time(self):
        def make(n):
            return {f"k{i}": CUT if i % 2 == 0 else "hello" for i in range(max(2, n // 64))}
        assert_linear(self, lambda obj: L.findings_by_leaf(D, obj), make, 64 * 800)


if __name__ == "__main__":
    unittest.main()
