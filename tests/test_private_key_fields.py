"""A private key cut short before a full key, and a key match across the fields of a record (#252).

Field case (Gate B of #245): a GitLab issue answer whose description held the first 120 characters of a private key
(the BEGIN line, no END line) and whose later field held a full key. The private-key regex ends a body at the first
KEY----- after it, the BEGIN line of the later key, so that key's body was never matched: not in a record
(findings_by_leaf), not with `fields=`, not in a plain text. A match that ran to an END line of a later field also
took the fields between, and the record lost a phone number or an IBAN there.

Run: python3 -m unittest tests.test_private_key_fields -v
Every key is made at run time from parts (seeded random bytes in base64); no literal key sits in the tree. The
encrypted keys have random ciphertext, so no rule that reads the structure of a key body finds them.
"""
from __future__ import annotations

import base64
import contextlib
import itertools
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one
from _timing import assert_linear  # noqa: E402

from maisecrets import detect  # noqa: E402
from maisecrets.detection import Detector  # noqa: E402
from maisecrets.detection import core  # noqa: E402
from maisecrets.detection import late_rules  # noqa: E402
from maisecrets.detection import leaves as L  # noqa: E402
from maisecrets.detection import pem_matches as PM  # noqa: E402
from maisecrets.detection.value_checks import looks_like_placeholder  # noqa: E402

D = Detector()
DASHES = "-" * 5
CHANNELS = ("tool", "prompt")


PKCS1 = b"\x30\x82\x04\xa4\x02\x01\x00"   # a DER SEQUENCE and the version 0 of a PKCS#1 key
# an OpenPGP secret key packet, old format with a 2-byte length: version 4, a creation time, RSA (1)
PGP_SECRET = b"\x95\x01\xd8\x04\x65\x00\x00\x00\x01"


def key(seed: int, kind: str = "OPENSSH PRIVATE KEY", size: int = 400) -> str:
    r = random.Random(seed)
    start = b"openssh-key-v1\x00" if kind.startswith("OPENSSH") else PKCS1
    body = base64.b64encode(start + bytes(r.randrange(256) for _ in range(size))).decode()
    lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    return f"{DASHES}BEGIN {kind}{DASHES}\n{lines}\n{DASHES}END {kind}{DASHES}\n"


def encrypted(seed: int, size: int = 1200) -> str:
    """A traditional encrypted RSA key: Proc-Type and DEK-Info headers, random ciphertext."""
    r = random.Random(seed)
    iv = "".join(r.choice("0123456789ABCDEF") for _ in range(32))
    body = base64.b64encode(bytes(r.randrange(256) for _ in range(size))).decode()
    lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    return (f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,{iv}\n\n"
            f"{lines}\n{DASHES}END RSA PRIVATE KEY{DASHES}\n")


def pgp(seed: int, size: int = 600, comment: str = "a synthetic test key") -> str:
    """A PGP private key block with armor header lines (Version:, Comment:) before its body."""
    r = random.Random(seed)
    body = base64.b64encode(PGP_SECRET + bytes(r.randrange(256) for _ in range(size))).decode()
    lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    crc = base64.b64encode(bytes(r.randrange(256) for _ in range(3))).decode()
    kind = "PGP PRIVATE KEY BLOCK"
    return (f"{DASHES}BEGIN {kind}{DASHES}\nVersion: GnuPG v2\nComment: {comment}\n\n{lines}\n={crc}\n"
            f"{DASHES}END {kind}{DASHES}\n")


FULL = key(2, "RSA PRIVATE KEY")
CUT = key(1)[:120]           # the BEGIN line and 84 characters of the body, no END line
SHORT = key(1)[:60]          # the BEGIN line and 24 characters: fewer than the 64 the rule needs before an END
END_ONLY = f"{DASHES}END OPENSSH PRIVATE KEY{DASHES}"
PASSWORD = "Zq7Xw9" + "Hunter2x"   # built from parts: the repository scan reads literals
REDIS = "127.0.0.1:6379> AUTH " + PASSWORD
SEP = r"(?:\s|\\+(?:[nrt]|u000[aAdD])|</?(?i:br|p|div)\s*/?>|&#(?:1[03]|x0?[aAdD]);|%0[aAdD]|\|)"
# a superset of the key lines the matcher may take: base64 chunks with the breaks between them
KEY_LINES = re.compile(rf"(?:{SEP}*[A-Za-z0-9+/=]+)*")
# the lead the seeded texts can hold: their separators and their one armor line, recorded here, not taken from the code
SEEDED_LEAD = re.compile(r'(?:\s|\\[nr]|", "|Proc-Type: 4,ENCRYPTED)*')
UPSTREAM = re.compile(r"(?i)-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----[\s\S-]{64,}?KEY(?: BLOCK)?-----")


def by_leaf(obj: dict, channel: str = "tool", layout: str = "lines") -> dict:
    out: dict = {}
    for leaf, m in L.findings_by_leaf(D, obj, channel=channel, layout=layout):
        out.setdefault(leaf.path if leaf else None, []).append(m)
    return out


def clear(text: str, found: list, start: int = 0, end: int = -1) -> list:
    """The positions in text[start:end] that no SECRET finding covers, white space left out."""
    end = len(text) if end < 0 else end
    covered = set()
    for m in found:
        if m.type == "SECRET":
            covered.update(range(m.start, m.end))
    return [i for i in range(start, end) if not text[i].isspace() and i not in covered]


def upstream_covered(text: str) -> set:
    out = set()
    for m in UPSTREAM.finditer(text):
        out.update(range(m.start(), m.end()))
    return out


class LaterKeyTests(unittest.TestCase):
    """Each field that holds key material is masked; the field between keeps its own findings only."""

    def test_a_full_key_after_a_key_cut_short_is_masked_in_a_record(self):
        shapes = {
            "note": ({"description": CUT, "note": "hello", "k2": FULL}, ("description", "k2")),
            "redis prompt": ({"description": CUT, "cmd": REDIS, "k2": FULL}, ("description", "k2")),
            "two keys": ({"a": CUT, "b": FULL, "c": key(3)}, ("a", "b", "c")),
            "short cut": ({"description": SHORT, "k2": FULL}, ("description", "k2")),
            "encrypted": ({"description": encrypted(4)[:120], "note": "hello", "k2": encrypted(5)},
                          ("description", "k2")),
        }
        for name, (obj, keys) in shapes.items():
            for channel in CHANNELS:
                for layout in ("lines", "json"):
                    with self.subTest(shape=name, channel=channel, layout=layout):
                        found = by_leaf(obj, channel, layout)
                        for k in keys:
                            self.assertEqual(clear(obj[k], found.get((k,), [])), [], k)
                        if "note" in obj and layout == "lines":
                            self.assertEqual(found.get(("note",), []), [])

    def test_a_value_between_the_keys_keeps_its_finding(self):
        """The redis password between a key cut short and a full key is found as in its field alone."""
        alone = [(m.start, m.end, m.kind) for m in by_leaf({"cmd": REDIS}).get(("cmd",), [])]
        self.assertTrue(alone)
        found = by_leaf({"description": CUT, "cmd": REDIS, "k2": FULL})
        self.assertEqual([(m.start, m.end, m.kind) for m in found.get(("cmd",), [])], alone)

    def test_a_full_key_after_a_key_cut_short_is_masked_with_fields(self):
        a, b, c = "description: " + CUT, "note: hello", "k2: " + FULL
        text = f"{a}\n{b}\n{c}"
        at_c = len(a) + len(b) + 2
        fields = [(0, len(a), ("description",)), (len(a) + 1, len(a) + 1 + len(b), ("note",)),
                  (at_c, len(text), ("k2",))]
        for channel in CHANNELS:
            with self.subTest(channel=channel):
                found = D.findings(text, channel=channel, fields=fields)
                self.assertEqual(clear(text, found, at_c + 4), [])
                self.assertEqual(clear(text, found, 13, len(a)), [])

    def test_a_full_key_after_a_key_cut_short_is_masked_in_a_text(self):
        for first in (CUT, SHORT, encrypted(6)[:120]):
            for second in (FULL, encrypted(7)):
                for gap in ("\n", "\nhello\n", "\n" + REDIS + "\n"):
                    text = first + gap + second
                    for channel in CHANNELS:
                        with self.subTest(first=first[:40], second=second[:20], gap=gap, channel=channel):
                            found = D.findings(text, channel=channel)
                            self.assertEqual(clear(text, found, len(first) + len(gap)), [])
                            if "AUTH" in gap:
                                # the password's hit comes first and keeps the key cut short out, as on next
                                self.assertTrue(any(m.kind == "label-redis-auth" for m in found))
                            else:
                                self.assertEqual(clear(text, found, 0, len(first)), [])

    def test_escaped_line_breaks_keep_both_keys_masked(self):
        """Gate A of #252: in a JSON string the escaped break before the second BEGIN line ends in a word character,
        and a key whose match stopped before that line lost the second key to the token tail of the first."""
        for sep in ("\n", "\r\n"):
            for cut in (40, 120):
                first, second = encrypted(8), encrypted(9)
                raw = first[:cut] + sep + second
                text = json.dumps(raw)
                at = text.index(DASHES + "BEGIN", 2)
                for channel in CHANNELS:
                    with self.subTest(sep=repr(sep), cut=cut, channel=channel):
                        found = D.findings(text, channel=channel)
                        self.assertEqual(clear(text, found, at, text.rindex(DASHES) + 5), [])
                        starts = {text[m.start:m.start + 2] for m in found if m.kind == "private-key"}
                        self.assertLessEqual(starts, {DASHES[:2], "\\n"})
                    with self.subTest(sep=repr(sep), cut=cut, channel=channel, form="leaf json"):
                        leaf = by_leaf({"k": raw}, channel, "json").get(("k",), [])
                        self.assertEqual(clear(raw, leaf, raw.index(DASHES + "BEGIN", 2)), [])

    def test_a_key_cut_short_alone_stays_masked(self):
        """As before #252: no END line, so the private-key rule takes nothing, and the first body line is masked
        (private-key-der-base64)."""
        found = by_leaf({"description": CUT}).get(("description",), [])
        first_line = CUT.split("\n")[1]
        at = CUT.index(first_line)
        self.assertTrue(any(m.start <= at and at + len(first_line) <= m.end for m in found))
        for obj in ({"description": CUT}, {"description": CUT, "note": "hello"}):
            self.assertEqual([m for m in by_leaf(obj).get(("description",), []) if m.kind == "private-key"], [])

    def test_an_escaped_text_with_a_password_between_keeps_the_full_key(self):
        """In a JSON string the piece of the next key starts at its BEGIN line, after the escaped break: the
        password's hit before it keeps the piece of the key cut short out, not the next key."""
        for first in (CUT, encrypted(13)[:120]):
            raw = first + "\npassword: " + PASSWORD + " \n" + FULL   # the blank ends the value before the break
            text = json.dumps(raw)
            at = text.index(DASHES + "BEGIN", 2)
            for channel in CHANNELS:
                with self.subTest(first=first[:40], channel=channel):
                    found = D.findings(text, channel=channel)
                    self.assertEqual(clear(text, found, at, text.rindex(DASHES) + 5), [])

    def test_two_full_keys_in_one_text_stay_two_whole_findings(self):
        k1, k2 = key(5), FULL
        text = k1 + "\n" + k2
        hits = [(m.start, m.end) for m in D.findings(text, channel="tool") if m.kind == "private-key"]
        self.assertEqual(hits, [(0, len(k1) - 1), (len(k1) + 1, len(text) - 1)])


class NeverLessThanTheRegexTests(unittest.TestCase):
    """In a text each private-key span holds the spans of the upstream regex alone (Gate A of #252)."""

    def test_a_short_second_key_keeps_its_body_masked(self):
        r = random.Random(10)
        b8 = "".join(r.choice("ABCDEFGHabcdefgh0123456789+/") for _ in range(8))
        b24 = "".join(r.choice("ABCDEFGHabcdefgh0123456789+/") for _ in range(24))
        head = f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}\n"
        text = f"{head}{b8}\n{head}{b24}\n{DASHES}END RSA PRIVATE KEY{DASHES}\n"
        for channel in CHANNELS:
            with self.subTest(channel=channel):
                hits = [(m.start, m.end) for m in D.findings(text, channel=channel) if m.kind == "private-key"]
                self.assertEqual(hits, [(0, len(text) - 1)])

    def test_a_match_that_starts_inside_a_piece_and_ends_after_it_extends_it(self):
        """A cut key, a key with a short body, a key with a body under 64 characters and its END line, then a full
        key: the regex's match from the third BEGIN line runs past the piece of the second to the full key's END."""
        r = random.Random(11)
        b64 = "ABCDEFGHabcdefgh0123456789+/"
        head = f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}\n"
        end = f"{DASHES}END RSA PRIVATE KEY{DASHES}\n"
        for n_b, n_c in ((10, 30), (4, 40), (20, 8), (48, 30), (48, 8)):   # 48: key material (round 4)
            body = ["".join(r.choice(b64) for _ in range(n)) for n in (n_b, n_c)]
            text = CUT + "\n" + head + body[0] + "\n" + head + body[1] + "\n" + end + FULL
            want = upstream_covered(text)
            got = set()
            for m in detect.scan(text, enabled={"private-key"}, channel="tool"):
                got.update(range(m.start, m.end))
            with self.subTest(n_b=n_b, n_c=n_c):
                self.assertEqual(want - got, set())
                self.assertEqual(clear(text, D.findings(text, channel="tool"), len(text) - len(FULL)), [])

    def test_header_lists_and_code_get_no_more_than_the_regex(self):
        """Gate B of #252: BEGIN lines in docs, code, tables and commands. Each finding is a span of the regex."""
        d = DASHES
        docs = {
            "or": f"The key starts with {d}BEGIN RSA PRIVATE KEY{d} or {d}BEGIN OPENSSH PRIVATE KEY{d}.",
            "list": f"Supported headers:\n{d}BEGIN RSA PRIVATE KEY{d}\n{d}BEGIN EC PRIVATE KEY{d}\n"
                    f"{d}BEGIN PRIVATE KEY{d}\n{d}BEGIN ENCRYPTED PRIVATE KEY{d}\n{d}BEGIN PUBLIC KEY{d}\n",
            "code": f'if line.startswith("{d}BEGIN RSA PRIVATE KEY{d}") or line.startswith("{d}BEGIN PRIVATE KEY{d}"):'
                    f'\n    kind = "rsa"',
            "quoted list": "".join(f'"{d}BEGIN {k} PRIVATE KEY{d}",\n' for k in ("RSA", "EC", "DSA", "OPENSSH")),
            "placeholder": f"{d}BEGIN PRIVATE KEY{d}\n<your key here>\n{d}BEGIN PUBLIC KEY{d}\n<pub>\n"
                           f"{d}END PUBLIC KEY{d}",
            "yaml": f'tls_key: "{d}BEGIN EC PRIVATE KEY{d}\\n"\ntls_pub: "{d}BEGIN PUBLIC KEY{d}\\nMFkw"\n',
            "table": f"| header | meaning |\n|---|---|\n| `{d}BEGIN RSA PRIVATE KEY{d}` | PKCS#1 |\n"
                     f"| `{d}BEGIN PRIVATE KEY{d}` | PKCS#8 |\n| `{d}BEGIN OPENSSH PRIVATE KEY{d}` | OpenSSH |",
            "grep": f"$ grep -rl '{d}BEGIN RSA PRIVATE KEY{d}' . ; grep -rl '{d}BEGIN DSA PRIVATE KEY{d}' .",
            "short key, then a key": f"{d}BEGIN RSA PRIVATE KEY{d}\n" + "QUJDREVGR0hJSktMTU5PUFFS" + "\n" + FULL,
        }
        for name, text in docs.items():
            for channel in CHANNELS:
                with self.subTest(doc=name, channel=channel):
                    got = [(m.start, m.end) for m in D.findings(text, channel=channel) if m.kind == "private-key"]
                    self.assertEqual(got, [m.span() for m in UPSTREAM.finditer(text)])

    def test_a_public_key_after_a_key_cut_short_is_not_taken(self):
        """A cut key, then a public key, then a full key: the full key is masked, the public key's body is not."""
        r = random.Random(14)
        body = base64.b64encode(bytes(r.randrange(256) for _ in range(270))).decode()
        lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
        for kind in ("PUBLIC KEY", "CERTIFICATE"):
            pub = f"{DASHES}BEGIN {kind}{DASHES}\n{lines}\n{DASHES}END {kind}{DASHES}"
            text = CUT + "\n" + pub + "\n" + FULL
            at_full = len(CUT) + len(pub) + 2
            for channel in CHANNELS:
                with self.subTest(kind=kind, channel=channel):
                    found = D.findings(text, channel=channel)
                    self.assertEqual(clear(text, found, at_full), [])
                    taken = set()
                    for m in found:
                        if m.kind == "private-key":
                            taken.update(range(m.start, min(m.end, at_full)))
                    self.assertLessEqual(taken, upstream_covered(text))   # a certificate: as next, a public key: no
                with self.subTest(kind=kind, channel=channel, form="record"):
                    found = by_leaf({"a": CUT, "b": pub, "c": FULL}, channel)
                    self.assertEqual(clear(FULL, found.get(("c",), [])), [])
                    self.assertEqual([m for m in found.get(("b",), []) if m.kind == "private-key"], [])

    def test_two_begin_lines_without_a_body_are_no_key(self):
        head = f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}"
        for text in (head + "\n" + head, head + "\n" + head + "\n" + head + "\n"):
            with self.subTest(text=len(text)):
                self.assertEqual([m for m in D.findings(text, channel="tool") if m.kind == "private-key"], [])

    def test_seeded_texts_cover_every_character_the_regex_covers(self):
        r = random.Random(252)
        heads = [f"{DASHES}BEGIN {k}{DASHES}" for k in ("RSA PRIVATE KEY", "PRIVATE KEY", "OPENSSH PRIVATE KEY",
                                                         "PUBLIC KEY", "CERTIFICATE", "PGP PRIVATE KEY BLOCK")]
        ends = [f"{DASHES}END {k}{DASHES}" for k in ("RSA PRIVATE KEY", "PUBLIC KEY", "PGP PRIVATE KEY BLOCK")]
        parts = heads + ends + ["\n", "\\n", "hello", "Proc-Type: 4,ENCRYPTED", "KEY-----"]
        b64 = "ABCDEFGHIJKLMNOPabcdefghijklmnop0123456789+/"
        compared = 0
        for _ in range(600):
            pieces = []
            for _ in range(r.randint(2, 9)):
                if r.random() < 0.5:
                    pieces.append(r.choice(parts))
                else:
                    pieces.append("".join(r.choice(b64) for _ in range(r.choice((4, 8, 24, 40, 64, 90)))))
            text = r.choice(("\n", "\\n", "\\r\\n", '", "', " ")).join(pieces)
            want = upstream_covered(text)
            if not want:
                continue
            compared += 1
            spans = sorted((m.start, m.end) for m in detect.scan(text, enabled={"private-key"}, channel="tool"))
            got = set()
            for a, e in spans:
                got.update(range(a, e))
            # past the regex only over a match of the regex from a private key's BEGIN line, or over its key lines
            allowed = set(want)
            for h in re.finditer(r"(?i)-----BEGIN[ A-Z0-9_-]{0,100}?PRIVATE KEY(?: BLOCK)?-----", text):
                m = UPSTREAM.match(text, h.start())
                if m:
                    allowed.update(range(m.start(), m.end()))
                allowed.update(range(h.end(), KEY_LINES.match(text, SEEDED_LEAD.match(text, h.end()).end()).end()))
            with self.subTest(text=text[:200]):
                self.assertEqual(want - got, set())
                self.assertEqual(got - allowed, set())
                self.assertTrue(all(0 <= a < e <= len(text) for a, e in spans))
                self.assertTrue(all(e <= a2 for (_, e), (a2, _) in zip(spans, spans[1:])))
        self.assertGreater(compared, 100)

    def test_a_document_with_two_private_headers_and_a_public_one_gets_no_more(self):
        """codex on baa4fa2b: prose after the BEGIN line a match ends on is no key body, so no piece goes past."""
        d = DASHES
        prose = " is the header of a PKCS#1 key; the next line names the elliptic curve form of the same idea "
        for text in (f"{d}BEGIN RSA PRIVATE KEY{d}{prose}{d}BEGIN EC PRIVATE KEY{d}{prose}{d}BEGIN PUBLIC KEY{d}"
                     f"{prose}{d}END PUBLIC KEY{d}",
                     f"{d}BEGIN RSA PRIVATE KEY{d}\n{prose}\n{d}BEGIN EC PRIVATE KEY{d}\n{prose}\n"
                     f"{d}BEGIN PUBLIC KEY{d}\n{prose}\n"):
            for channel in CHANNELS:
                with self.subTest(text=text[:60], channel=channel):
                    got = [(m.start, m.end) for m in D.findings(text, channel=channel) if m.kind == "private-key"]
                    self.assertEqual(got, [m.span() for m in UPSTREAM.finditer(text)])


def key_clear(text: str, k: str, found: list, at: int = 0) -> int:
    """The characters of every copy of key k in text that no SECRET finding covers, white space left out. The
    findings may be offsets into a larger text that holds text at `at`."""
    cov = set()
    for m in found:
        if m.type == "SECRET":
            cov.update(range(m.start - at, m.end - at))
    n, i = 0, text.find(k)
    assert i >= 0
    while i >= 0:
        n += sum(1 for j in range(i, i + len(k)) if j not in cov and not text[j].isspace())
        i = text.find(k, i + 1)
    return n


class FindingsTests(unittest.TestCase):
    """Gate B round 2 of #252: the output of findings(), not only the matcher. The token tail of core.py took the
    `-----BEGIN` after a key's last `KEY-----`, and the overlap step then dropped the next key."""

    RSA, ENC = key(21, "RSA PRIVATE KEY"), encrypted(22)
    ENDL = f"{DASHES}END RSA PRIVATE KEY{DASHES}"

    def forms(self, text: str, k: str):
        yield "text", key_clear(text, k, D.findings(text, channel="tool"))
        yield "fields", key_clear(text, k, D.findings(text, channel="tool", fields=[(0, len(text), ("a",))]))
        for layout in ("lines", "json"):
            found = [m for leaf, m in L.findings_by_leaf(D, {"x": "hello", "a": text}, channel="tool", layout=layout)
                     if leaf is not None and leaf.path == ("a",)]
            yield layout, key_clear(text, k, found)

    def test_a_key_after_a_cut_key_whose_end_line_touches_a_begin_line(self):
        rsa = self.RSA
        for last in (self.ENC, key(23, "PRIVATE KEY"), rsa):
            shapes = {
                "cut, END glued to BEGIN, cut, key": rsa[:80] + self.ENDL + rsa[:31] + "\n" + rsa[:45] + last,
                "key, glued header, cut, key": rsa.rstrip("\n") + rsa[:31] + "\n" + rsa[:45] + last,
                "escaped cut, cut, public header": (rsa[:40].replace("\n", "\\n") + rsa[:45] + f"{DASHES}BEGIN PUBLIC"
                                                    f" KEY{DASHES}" + rsa[:31] + "\n" + rsa[:45] + last),
            }
            for name, text in shapes.items():
                for form, n in self.forms(text, last):
                    with self.subTest(shape=name, last=last[:30], form=form):
                        self.assertEqual(n, 0)

    def test_a_key_in_a_later_json_string_after_a_cut_key_glued_to_it(self):
        """Gate B round 2, shape b: in layout json the piece of the key starts after the `"` of its own string."""
        rsa = self.RSA
        for k in (self.ENC, key(24), rsa):
            for b in (rsa[:45] + k, rsa[:45] + rsa[:80] + k):
                for layout in ("lines", "json"):
                    with self.subTest(key=k[:30], b=len(b) - len(k), layout=layout):
                        found = [m for leaf, m in L.findings_by_leaf(D, {"a": rsa[:40], "b": b}, channel="tool",
                                                                       layout=layout) if leaf and leaf.path == ("b",)]
                        self.assertEqual(key_clear(b, k, found), 0)
                        self.assertEqual(clear(b, found), [])     # the cut key before it in its string too

    def test_two_keys_glued_without_a_line_break(self):
        """cat a.pem b.pem, the first file without its last line break: `KEY----------BEGIN`."""
        for a, b in ((self.RSA, self.ENC), (self.RSA, key(25, "EC PRIVATE KEY", 120)), (key(26), key(27))):
            text = a.rstrip("\n") + b
            for form, n in self.forms(text, b):
                with self.subTest(a=a[:30], b=b[:30], form=form):
                    self.assertEqual(n, 0)

    def test_a_key_cut_short_after_a_match_keeps_its_key_lines(self):
        """recfuzz seed 3: a match that ends on a later cut key's BEGIN line kept the body rule from that key's lines,
        and the regex matches nothing from it (no KEY----- after it)."""
        rsa, ec = self.RSA, key(30, "EC PRIVATE KEY", 120)
        cut = rsa[:80]
        vals = [ec.replace("\n", "\\n"), '"' + ec + cut, "KEY" + DASHES + cut + " " + cut]
        for layout in ("lines", "json"):
            with self.subTest(layout=layout):
                found = [m for leaf, m in L.findings_by_leaf(D, {f"f{i}": v for i, v in enumerate(vals)},
                                                             channel="tool", layout=layout)
                         if leaf is not None and leaf.path == ("f2",)]
                self.assertEqual(key_clear(vals[2], cut, found), 0)
        text = cut + " " + cut
        self.assertEqual(key_clear(text, cut, D.findings(text, channel="tool")), 0)

    def test_a_match_from_a_later_json_string_starts_a_piece_there(self):
        """recfuzz seed 1: the regex's next match starts in a later JSON string, inside the piece before; it starts a
        piece of its own after the `"` of its string, so its leaf gets it. Round 10: the string holds a header, 13
        characters and an END line, no key material, so in layout lines it stays as on next (clear)."""
        h = f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}"
        body13 = self.RSA.split("\n")[1][:13]
        vals = [h + "x", f"{DASHES}BEGIN PUBLIC KEY{DASHES}KEY{DASHES}" + self.RSA[:80] + "hello world",
                h + "\n" + body13 + " " + self.ENDL + h, '"' + h]
        obj = {f"f{i}": v for i, v in enumerate(vals)}
        for layout in ("lines", "json"):
            def run(lay=layout):
                return list(L.findings_by_leaf(D, obj, channel="tool", layout=lay))
            with self.subTest(layout=layout):
                now, was = leaf_covered(run()).get(("f2",), set()), leaf_covered(as_next(run)).get(("f2",), set())
                self.assertEqual(now, was)
        self.assertEqual(clear(vals[2], [m for leaf, m in L.findings_by_leaf(D, obj, channel="tool", layout="json")
                                         if leaf is not None and leaf.path == ("f2",)]), [])
        key = h + "\n" + "\n".join(self.RSA.split("\n")[1:3]) + "\n" + self.ENDL
        vals[2] = key + h   # with key material the string is masked in both layouts
        for layout in ("lines", "json"):
            with self.subTest(layout=layout, material=True):
                found = [m for leaf, m in L.findings_by_leaf(D, {f"f{i}": v for i, v in enumerate(vals)},
                                                             channel="tool", layout=layout)
                         if leaf is not None and leaf.path == ("f2",)]
                self.assertEqual(clear(key, found), [])

    def test_two_begin_lines_glued_are_read_as_the_regex_reads_them(self):
        """recfuzz seed 1: two RSA BEGIN lines glued together, then a short body. The regex may end the header at
        the first `PRIVATE KEY` line end; the matcher reads the shortest header too, so the cut key in its
        field keeps the span of next."""
        h = f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}"
        line = self.RSA.split("\n")[1]
        vals = [h + "\n" + line[:48] + self.ENDL, h + h + "\n" + line[:13] + "x", f"{DASHES}BEGIN PUBLIC KEY{DASHES}"]
        for layout in ("lines", "json"):
            with self.subTest(layout=layout):
                found = [m for leaf, m in L.findings_by_leaf(D, {f"f{i}": v for i, v in enumerate(vals)},
                                                             channel="tool", layout=layout)
                         if leaf is not None and leaf.path == ("f1",)]
                self.assertEqual(clear(vals[1], found), [])

    def test_a_cut_key_at_a_field_end_after_a_match_is_masked_to_the_field_end(self):
        """recfuzz seeds 1 and 2: a match ends on the BEGIN line of a key cut short at its field end (a body under 16
        characters, or a public key after it). The regex on the whole record reads on into a later field; the
        matcher masks the rest of the field, from the end of the match (next lost it in the recfuzz records)."""
        h, e = f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}", "\\n"
        rsa, ec = self.RSA, key(31, "EC PRIVATE KEY", 120)
        line = rsa.split("\n")[1]
        pub = "-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(bytes(range(200))).decode()[:150]
        records = {
            "short body": ([h + h + "\n" + line[:13] + e + h + "\n" + line[:13],
                            ec.replace("\n", e) + " " + self.ENDL + f"{DASHES}BEGIN EC PRIVATE KEY{DASHES}",
                            "\nhello world", rsa[:80] + h + e + line[:8] + self.ENDL], 0),
            "public key after it": ([rsa[:80], rsa[:80] + '"' + h + e + line[:8] + pub,
                                     self.ENDL + ec.replace("\n", e) + '"' + h, e + ec], 1),
        }
        for name, (vals, i) in records.items():
            with self.subTest(record=name):
                found = [m for leaf, m in L.findings_by_leaf(D, {f"f{n}": v for n, v in enumerate(vals)},
                                                             channel="tool", layout="lines")
                         if leaf is not None and leaf.path == (f"f{i}",)]
                # the `"` before the public key's record is in a match that core judged whole: as on next (round 10)
                self.assertEqual([j for j in clear(vals[i], found) if vals[i][j] != '"'], [])

    def test_random_records_mask_every_full_key(self):
        """A findings()-level fuzz: records of cut keys, full keys (also escaped), quotes, breaks and words. Each
        full key is masked whole in its leaf (layouts lines and json), with fields= and in the joined text."""
        rsa, ec, enc = self.RSA, key(28, "EC PRIVATE KEY", 120), encrypted(29, 600)
        full = [ec.rstrip("\n"), enc.rstrip("\n"), ec.rstrip("\n").replace("\n", "\\n"), pgp(32).rstrip("\n")]
        toks = full + [rsa[:31], rsa[:45], rsa[:80], rsa[:40].replace("\n", "\\n"), "\\n", '"', "\n", " ",
                       "hello world", self.ENDL, "KEY" + DASHES, f"{DASHES}BEGIN PUBLIC KEY{DASHES}", "x"]
        r = random.Random(2522)
        checked = 0
        for _ in range(250):
            vals = ["".join(r.choice(toks) for _ in range(r.randrange(1, 5))) for _ in range(r.randrange(1, 5))]
            obj = {f"f{i}": v for i, v in enumerate(vals)}
            per = {}
            for layout in ("lines", "json"):
                for leaf, m in L.findings_by_leaf(D, obj, channel="tool", layout=layout):
                    if leaf is not None:
                        per.setdefault((layout, leaf.path[0]), []).append(m)
            text = "\n".join(vals)
            fields, pos = [], 0
            for i, v in enumerate(vals):
                if v:
                    fields.append((pos, pos + len(v), (f"f{i}",)))
                pos += len(v) + 1
            with_fields = D.findings(text, channel="tool", fields=fields)
            joined = D.findings(text, channel="tool")
            for i, v in enumerate(vals):
                at = sum(len(x) + 1 for x in vals[:i])
                for k in full:
                    if k not in v:
                        continue
                    checked += 1
                    with self.subTest(vals=[x[:50] for x in vals], leaf=i, key=k[:30]):
                        for layout in ("lines", "json"):
                            self.assertEqual(key_clear(v, k, per.get((layout, f"f{i}"), [])), 0, layout)
                        self.assertEqual(key_clear(v, k, with_fields, at), 0, "fields")
                        self.assertEqual(key_clear(v, k, joined, at), 0, "joined text")
        self.assertGreater(checked, 100)


class JoinedFormsTests(unittest.TestCase):
    """Gate B and codex round 3 of #252: a token glued to the END line, a placeholder word before the key in its JSON
    string, line breaks written as HTML or encoded, PGP armor header lines, two cut keys in two JSON strings, and
    documents with names or hashes after a header."""

    RSA, ENC, PK8 = key(41, "RSA PRIVATE KEY"), encrypted(42), key(43, "PRIVATE KEY", 900)
    CUT = key(44, "RSA PRIVATE KEY")[:90]

    def test_a_token_glued_to_the_end_line_is_masked_as_on_next(self):
        """The token tail of core.py takes it, as on next. A next key glued to the END line: the tail of next's
        match takes `-----BEGIN` of it, as on next, and the next key is masked whole (codex BLOCKER round 3)."""
        tok = "Xk9pQ2mZ7vB4" + "nR8tW1yLc3Hd"
        for k in (self.RSA, self.ENC, self.PK8):
            r = k.rstrip("\n")
            for text, t in ((r + tok, tok), (r + tok + "\n", tok), (r + PASSWORD + "\n", PASSWORD),
                            (r + "_" + tok, tok), (r + "-" + tok, "-" + tok), (json.dumps({"k": r + tok}), tok),
                            (r.replace("\n", "\\n") + tok + "\\n", tok)):
                with self.subTest(key=k[:30], text=text[-40:]):
                    self.assertEqual(key_clear(text, t, D.findings(text, channel="tool")), 0)
                    found = by_leaf({"a": text, "b": "x"}).get(("a",), [])
                    self.assertEqual(key_clear(text, t, found), 0, "record")
            nxt = key(45, "EC PRIVATE KEY", 120)
            text = r + nxt
            hits = [m for m in D.findings(text, channel="tool") if m.kind == "private-key"]
            with self.subTest(key=k[:30], next_key=True):
                self.assertGreaterEqual(hits[0].end, len(r))
                self.assertEqual(key_clear(text, nxt.rstrip("\n"), hits), 0)

    def test_a_placeholder_word_before_the_key_in_its_string_drops_no_key(self):
        """Gate B HIGH 1: the piece of the key started after the `"` and took the words before its BEGIN line;
        looks_like_placeholder then dropped the whole key. The words are a piece of their own now."""
        words = ("", "key: ", "example: ", "your_key ", "sample key ", "a test-token ", "dummy? no, real: ",
                 "see https://example.com/rotate then: ", "ticket 4711 new prod key ")
        cut = self.CUT
        for k in (self.ENC.rstrip("\n"), self.RSA.rstrip("\n")):
            ke = k.replace("\n", "\\n")
            for w in words:
                forms = {
                    "json": ('{"a": "' + cut.replace("\n", "\\n") + '", "b": "' + w + ke + '"}', ke),
                    "quote": (cut + '\n> user wrote: "' + w + k + '"', k),
                    "list": (json.dumps([cut, w + k]), json.dumps(k)[1:-1]),
                }
                for form, (text, kk) in forms.items():
                    with self.subTest(key=k[:30], word=w, form=form):
                        self.assertEqual(key_clear(text, kk, D.findings(text, channel="tool")), 0)
                for layout in ("lines", "json"):
                    with self.subTest(key=k[:30], word=w, layout=layout):
                        found = by_leaf({"a": cut, "b": w + k}, layout=layout).get(("b",), [])
                        self.assertEqual(key_clear(w + k, k, found), 0)
                text = cut + "\n" + w + k
                with self.subTest(key=k[:30], word=w, form="fields"):
                    fields = [(0, len(cut), ("a",)), (len(cut) + 1, len(text), ("b",))]
                    self.assertEqual(key_clear(text, k, D.findings(text, channel="tool", fields=fields)), 0)

    def test_text_before_the_key_in_its_string_stays_in_its_finding_as_on_next(self):
        """Words that are no placeholder (a letter, a password) between the `"` and the BEGIN line stay in the key's
        piece, as they stayed in the one match of next (Gate B attack round 3: `"x-----BEGIN`)."""
        cut = self.CUT.replace("\n", "\\n")
        for k in (self.ENC.rstrip("\n"), self.RSA.rstrip("\n")):
            ke = k.replace("\n", "\\n")
            for w in ("x", "pw " + PASSWORD + " "):
                text = '{"a": "' + cut + '", "b": "' + w + ke + '"}'
                at = text.index(w + ke)
                with self.subTest(key=k[:30], word=w):
                    self.assertEqual(clear(text, D.findings(text, channel="tool"), at, at + len(w) + len(ke)), [])

    def test_a_key_joined_with_html_or_encoded_line_breaks_is_masked(self):
        """Gate B HIGH 2: the check for key material after a BEGIN line read only white space and `\\n`."""
        seps = ("<br>", "<br/>", "</p><p>", "&#10;", "%0A", "\\u000a", " | ", " ", "\t", "\\\\n", "\\r\\n")
        for k in (self.RSA, self.ENC, self.PK8):
            for s_ in seps:
                b = k.rstrip("\n").replace("\n", s_)
                text = self.CUT.replace("\n", s_) + s_ + b
                with self.subTest(key=k[:30], sep=s_):
                    self.assertEqual(key_clear(text, b, D.findings(text, channel="tool")), 0)
                if s_ in ("<br>", "%0A", " | "):
                    for layout in ("lines", "json"):
                        with self.subTest(key=k[:30], sep=s_, layout=layout):
                            found = by_leaf({"a": text}, layout=layout).get(("a",), [])
                            self.assertEqual(key_clear(text, b, found), 0)
        for k in (self.RSA, self.PK8):
            ls = k.strip("\n").split("\n")
            body = "".join(ls[1:-1])
            for w in (8, 12, 15):
                b = "\n".join([ls[0]] + [body[i:i + w] for i in range(0, len(body), w)] + [ls[-1]])
                text = self.CUT + "\n" + b
                with self.subTest(key=k[:30], wrap=w):
                    self.assertEqual(key_clear(text, b, D.findings(text, channel="tool")), 0)

    def test_pgp_armor_with_header_lines_after_a_cut_key_is_masked(self):
        """codex HIGH round 3: Version: and Comment: lines before the body of a PGP key block."""
        p = pgp(46)
        for text in (self.CUT + "\n" + p, self.CUT + p, (self.CUT + "\n" + p).replace("\n", "\\n")):
            k = p.rstrip("\n").replace("\n", "\\n") if "\\n" in text else p.rstrip("\n")
            for channel in CHANNELS:
                with self.subTest(text=text[:20], channel=channel):
                    self.assertEqual(key_clear(text, k, D.findings(text, channel=channel)), 0)
            for form, n in FindingsTests.forms(self, text, k):
                with self.subTest(text=text[:20], form=form):
                    self.assertEqual(n, 0)

    def test_two_keys_cut_short_in_two_json_strings_keep_their_lines(self):
        """codex HIGH round 3: the match of the first cut key ends on the BEGIN line of the second, and the regex
        matches nothing from there. In the JSON text the second key's lines are a piece of their own. In both
        layouts of findings_by_leaf the added parts read each string alone (the late step), and a key cut short
        alone stays as on next."""
        a = key(47, "RSA PRIVATE KEY")[:200]
        b = key(48, "RSA PRIVATE KEY")
        b = b[:b.index("\n", 300)]       # its BEGIN line and four full lines, no END line
        for layout in ("json", "lines"):
            got = by_leaf({"a": a, "b": b}, layout=layout).get(("b",), [])
            self.assertEqual(covered(got), covered(as_next(lambda: by_leaf({"a": a, "b": b}, layout=layout)
                                                           .get(("b",), []))))
        text = json.dumps({"a": a, "b": b})
        self.assertEqual(key_clear(text, json.dumps(b)[1:-1], D.findings(text, channel="tool")), 0)

    def test_documents_with_names_or_hashes_after_a_header_get_no_more_than_the_regex(self):
        """codex MEDIUM and Gate B LOW round 3: a CamelCase name, a hex hash or prose after a second private header
        is no key body; the finding is the regex's own."""
        d, prose = DASHES, " is the header of a PKCS#1 key, and the text after it is prose of more than 64 letters "
        h1, h2 = f"{d}BEGIN RSA PRIVATE KEY{d}", f"{d}BEGIN EC PRIVATE KEY{d}"
        shas = "\n".join(["3f786850e387550fdab836ed7e6dc881de23001b", "89e6c98d92887913cadf06b2adb97f26cde4849b"])
        docs = {
            "identifier": f"{h1}\n{prose}\n{h2}\nConfigurationExample{prose}{d}BEGIN PUBLIC KEY{d}",
            "camel lines": f"{h1}\nMIIB{prose}\n{h1}\nConfigurationFileLocation SomeVeryLongIdentifierName end",
            "hash lines": f"{h1}\nMIIB{prose}\n{h1}\n{shas}\nboth commits fail.",
            "header list": f"Supported:\n{h1}\n{h2}\n{d}BEGIN OPENSSH PRIVATE KEY{d}\nConfigurationFileLocation is "
                           f"read from sshd_config, see the manual page.",
        }
        for name, text in docs.items():
            for channel in CHANNELS:
                with self.subTest(doc=name, channel=channel):
                    got = [(m.start, m.end) for m in D.findings(text, channel=channel) if m.kind == "private-key"]
                    self.assertEqual(got, [m.span() for m in UPSTREAM.finditer(text)])


class Round4Tests(unittest.TestCase):
    """Gate B and codex round 4 of #252."""

    CUT = key(44, "RSA PRIVATE KEY")[:90]

    def test_a_placeholder_word_in_a_later_cut_key_keeps_the_key_before_it(self):
        """Gate B BLOCKER round 4: the lines of a cut key B joined the piece of the cut key A before it. A `/fake` in
        B's lines made looks_like_placeholder drop the merged piece, and A with it (next masked A)."""
        a = key(51, "EC PRIVATE KEY", 200)[:150]
        for word in ("fake", "dummy", "sample"):
            lines = key(52, "PRIVATE KEY", 900).split("\n")
            lines[3] = lines[3][:20] + "/" + word + lines[3][21 + len(word):]
            b = "\n".join(lines)
            b = b[:b.index(DASHES + "END")]
            text = a + "\n" + b
            body = (a.index("\n") + 1, len(a))
            with self.subTest(word=word, form="text"):
                self.assertEqual(clear(text, D.findings(text, channel="tool"), *body), [])
            for layout in ("lines", "json"):
                with self.subTest(word=word, layout=layout):
                    self.assertEqual(clear(text, by_leaf({"a": text}, layout=layout).get(("a",), []), *body), [])

    def test_a_token_with_dashes_glued_to_the_end_line_is_masked_as_on_next(self):
        """Gate B MEDIUM 1 round 4: the tail stops only before a next `-----BEGIN`, not before any `-----`."""
        r = key(53, "RSA PRIVATE KEY").rstrip("\n")
        tok = "Xk9mQ2vL7pR4" + "zT8wB3nH"
        for g in (DASHES + tok, "Xk9mQ2" + DASHES + "vL7pR4zT8wB3nH", "a1b2c3d4" + DASHES + "e5f6a7b8c9d0e1f2",
                  tok + DASHES, "-" + DASHES + tok):
            for text in (r + g + "\nnext line", json.dumps({"k": r + g})):
                with self.subTest(glued=g, text=text[:1]):
                    self.assertEqual(key_clear(text, g, D.findings(text, channel="tool")), 0)
            with self.subTest(glued=g, form="record"):
                self.assertEqual(key_clear(r + g, g, by_leaf({"k": r + g, "z": "x"}).get(("k",), [])), 0)

    def test_armor_values_with_angle_brackets_percent_and_ampersand_after_a_cut_key(self):
        """Gate B MEDIUM 2 round 4: a `<`, `&` or `%` in an armor header value ended the lead."""
        # no example.com: looks_like_placeholder drops a whole key that holds "example" (a separate issue)
        for comment in ("A. Person <a.person@mail.invalid>", "100% synthetic", "https://keys.invalid/?q=a&b=c"):
            p = pgp(54, comment=comment)
            text = self.CUT + "\n" + p
            with self.subTest(comment=comment):
                self.assertEqual(key_clear(text, p.rstrip("\n"), D.findings(text, channel="tool")), 0)

    def test_a_cut_armored_key_after_a_match_keeps_its_lines(self):
        """Gate B MEDIUM 3 round 4: the key lines of a cut key B start after its armor header lines."""
        for b in (pgp(55), encrypted(56)):
            b = b[:b.index(DASHES + "END")].rstrip("\n")
            text = self.CUT + "\n" + b
            body = b[b.index("\n\n") + 2:b.rindex("\n")]   # a PGP checksum line of 5 is no key line
            with self.subTest(key=b[:30]):
                self.assertEqual(key_clear(text, body, D.findings(text, channel="tool")), 0)

    def test_the_lead_of_a_begin_line_stops_at_its_field_end(self):
        """Round 4: the lead (white space, armor lines) of a BEGIN line at a field end ran into the next field, and
        the key lines piece of a cut key then reached a later field and hid its key (found by the random records)."""
        rsa = FindingsTests.RSA
        h, ec = rsa[:31], key(28, "EC PRIVATE KEY", 120).rstrip("\n").replace("\n", "\\n")
        p8 = f"{DASHES}BEGIN PUBLIC KEY{DASHES}"
        vals = [rsa[:45] + p8 + p8 + h, p8 + "\n", ec + rsa[:45] + h]
        for layout in ("lines", "json"):
            with self.subTest(layout=layout):
                found = by_leaf({f"f{i}": v for i, v in enumerate(vals)}, layout=layout).get(("f2",), [])
                self.assertEqual(key_clear(vals[2], ec, found), 0)

    def test_documents_with_versioned_names_hex_or_short_fragments_get_no_more_than_the_regex(self):
        """codex round 4: a name with a version digit, mixed-case hex lines and short fragments are no key body."""
        d, prose = DASHES, " is the header of a PKCS#1 key, and the text after it is prose of more than 64 letters "
        h1, h2 = f"{d}BEGIN RSA PRIVATE KEY{d}", f"{d}BEGIN EC PRIVATE KEY{d}"
        hexes = "\n".join(["3F786850e387550FDAB836ed7e6dc881DE23001b", "89E6c98d92887913CADF06b2adb97f26CDE4849b"])
        docs = {
            "versioned name": f"{h1}\n{prose}\n{h2}\nConfigurationFileLocation2{prose}{d}BEGIN PUBLIC KEY{d}",
            "mixed-case hex": f"{h1}\nMIIB{prose}\n{h1}\n{hexes}\nboth commits fail.",
            "short fragments": f"{h1}\n{prose}\n{h2}\nAb3dEf9h x Yz12 Qr7 Ab3 Cd4 Ef5 Gh6 Ij7 Kl8{prose}"
                               f"{d}BEGIN PUBLIC KEY{d}",
            "a short fragment after a long name": f"{h1}\n{prose}\n{h2}\nConfigurationFileLocationOfTheServer2 Yz12"
                                                  f"{prose}{d}BEGIN PUBLIC KEY{d}",
        }
        for name, text in docs.items():
            for channel in CHANNELS:
                with self.subTest(doc=name, channel=channel):
                    got = [(m.start, m.end) for m in D.findings(text, channel=channel) if m.kind == "private-key"]
                    self.assertEqual(got, [m.span() for m in UPSTREAM.finditer(text)])


class Round5Tests(unittest.TestCase):
    """codex and Gate B round 5 of #252."""

    CUT = key(44, "RSA PRIVATE KEY")[:90]

    def test_a_key_glued_after_up_to_132_characters_keeps_its_finding(self):
        """codex HIGH 2: the window for the next `-----BEGIN` was 133 characters, but the tail reads 128 and the
        delimiter is 10. At 124 to 127 glued characters the next key was clear (also on next)."""
        a, b = key(61, "RSA PRIVATE KEY").rstrip("\n"), key(62, "EC PRIVATE KEY", 200)
        for n in range(118, 135):
            text = a + "x" * n + b
            with self.subTest(n=n):
                self.assertEqual(key_clear(text, b.rstrip("\n"), D.findings(text, channel="tool")), 0)

    def test_a_cut_key_wrapped_short_keeps_all_its_lines(self):
        """codex HIGH 3: the key material check read lines of 8 characters, the key lines only lines of 16."""
        rng = random.Random(63)
        body = base64.b64encode(PKCS1 + bytes(rng.randrange(256) for _ in range(500))).decode()
        for w in (8, 12, 16, 32):
            b = f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}\n" + "\n".join(body[i:i + w] for i in range(0, len(body), w))
            text = self.CUT + "\n" + b
            with self.subTest(width=w):
                self.assertEqual(clear(text, D.findings(text, channel="tool"), len(self.CUT) + 1), [])

    def test_long_or_odd_armor_values_after_a_cut_key(self):
        """codex HIGH 1 and MEDIUM 4, Gate B L1 and L3: many or long armor values, and values with ` | `, `<b>`,
        `<team>`, `%0A` or a literal `\\n`, ended the lead. A value runs to the line break of its own kind."""
        comments = {
            "17 values of 60": "\nComment: ".join("note %02d " % i + "q" * 51 for i in range(17)),
            "one of 150": "w" * 150, "one of 250": "v" * 250, "a pipe": "work key | expires 2027",
            "a bold tag": "the <b>main</b> key", "a word in brackets": "A. Person <team> note",
            "an encoded break": "see %0Aabc", "a literal backslash n": "path C:\\new\\key",
        }
        indented = pgp(64, comment="two words").replace("\nComment: ", "\n  Comment: ")
        for name, comment in list(comments.items()) + [("indented armor lines", None)]:
            p = indented if comment is None else pgp(64, comment=comment)
            text = self.CUT + "\n" + p
            with self.subTest(comment=name):
                self.assertEqual(key_clear(text, p.rstrip("\n"), D.findings(text, channel="tool")), 0)
        # escaped line breaks with spaces after them: the spaces keep the kind, so `&#10;` is text in the value
        p = pgp(64, comment="see &#10; note").replace("\nComment: ", "\n  Comment: ").rstrip("\n").replace("\n", "\\n")
        text = self.CUT.replace("\n", "\\n") + "\\n" + p
        with self.subTest(comment="indented and escaped"):
            self.assertEqual(key_clear(text, p, D.findings(text, channel="tool")), 0)

    def test_documents_with_one_material_line_and_prose_get_no_more_than_the_regex(self):
        """codex MEDIUM 5 and Gate B L3: a long versioned name after an armor line, or capital base64 lines, after a
        second private header are no key body."""
        d, prose = DASHES, " is the header of a PKCS#1 key, and the text after it is prose of more than 64 letters "
        h1, h2 = f"{d}BEGIN RSA PRIVATE KEY{d}", f"{d}BEGIN EC PRIVATE KEY{d}"
        up = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5QUJDREVGR0hJSktM".upper()   # not all hex
        mixed = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5YWJjZGVmZ2hpamts"
        docs = {
            "versioned name after an armor line": f"{h1}\n{prose}\n{h2}\nComment: Report 100% complete\n"
                                                  f"ConfigurationFileLocationOfTheProductionServer2{prose}"
                                                  f"{d}BEGIN PUBLIC KEY{d}",
            "capital lines": f"{h1}\n{prose}\n{h2}\n{up}\n{up}\n",
            "a short token at the end": f"{h1}\n{prose}\n{h2}\nAbcdEfgh12345678Wxyz",
            "a token of 34 and a short word": f"{h1}\n{prose}\n{h2}\nAbcdEfgh12345678Wxyz5678AbcdEfgh12 word12",
            "a value over 1,024 characters": f"{h1}\n{prose}\n{h2}\nNote: {'w' * 1100}\n{mixed}\n{mixed}\n",
            "prose after the second header": f"{h1}\n{prose}\n{h2}\n{prose}{prose}",
            "a table of names": f"{h1}\n{prose}\n{h2}\n" + "".join(f"<td>{w}</td>" for w in (
                "Alpha2024", "Bravo2025", "Charlie2026", "Delta2027x", "Echo20280")),
        }
        for name, text in docs.items():
            for channel in CHANNELS:
                with self.subTest(doc=name, channel=channel):
                    got = [(m.start, m.end) for m in D.findings(text, channel=channel) if m.kind == "private-key"]
                    self.assertEqual(got, [m.span() for m in UPSTREAM.finditer(text)])


class Round6Tests(unittest.TestCase):
    """codex and Gate B round 6 of #252: the widening of round 5 is narrowed where it brought false alarms."""

    CUT = key(44, "RSA PRIVATE KEY")[:90]
    H1, H2 = f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}", f"{DASHES}BEGIN EC PRIVATE KEY{DASHES}"
    PROSE = " is the header of a PKCS#1 key, and the text after it is prose of more than 64 letters "
    LINES = {
        "a table": ["UserId2024 AccountName PrimaryEmail CreatedAt", "Customer99 Mustermann2 Hamburg2024 Premium2Plan",
                    "Invoice2024x Amount1234 Currency2EUR Settled2Yes"],
        "a heading": ["Production2026 Database Migration Checklist Deployment Rollback Procedures"],
        "log lines": ["2024-11-02T10:00:01Z INFO KeyLoader2 loadedSuccessfully fromKeystore",
                      "WARN Rotation2Scheduler nextRotation2025 pendingApproval"],
        "identifiers": ["ConfigurationManager HttpClientFactory getUserById2",
                        "UserRepository2Impl TransactionTemplate"],
    }

    def test_words_after_a_second_begin_header_get_no_more_than_the_regex(self):
        """Both gates, round 6 HIGH: words of 8 to 15 characters between spaces counted as key lines."""
        for name, lines in self.LINES.items():
            for br in ("\n", "<br>", " "):
                body = br.join(lines)
                text = f"{self.H1}\n{self.PROSE}\n{self.H2}\n{body}\n"
                for channel in CHANNELS:
                    with self.subTest(lines=name, br=br, channel=channel):
                        got = [(m.start, m.end) for m in D.findings(text, channel=channel) if m.kind == "private-key"]
                        self.assertEqual(got, [m.span() for m in UPSTREAM.finditer(text)])

    def test_paths_ids_and_repeated_lines_after_a_second_header_get_no_more_than_the_regex(self):
        """Gate B fp6, round 6: paths and ids of 40 or more base64 characters on lines of their own, also a line
        that repeats the one before, counted as key material."""
        paths = ["src/main/java/com/Example/Service2/KeyLoader", "deploy/Helm/charts/Backend2/templates/Secret",
                 "usr/Local/share/Keys2/backup/Archive2019"]
        ids = ["dQw4w9WgXcQ3Lp9ZkQ2bVx7Tn4Rm1Ys8Wq5Ed6Fg", "QaZ2WsX3EdC4RfV5TgB6YhN7UjM8IkL9OpQ0WeR1"]
        bodies = {"paths": paths, "a path twice": [paths[0], paths[0], paths[1]], "an id twice": [ids[0], ids[0]],
                  "ids": ids}
        for name, lines in bodies.items():
            for br in ("\n", "<div>", "%0A"):
                text = f"{self.H1}\n{self.PROSE}\n{self.H2}{br}{br.join(lines)}{br}"
                with self.subTest(lines=name, br=br):
                    got = [(m.start, m.end) for m in D.findings(text, channel="tool") if m.kind == "private-key"]
                    self.assertEqual(got, [m.span() for m in UPSTREAM.finditer(text)])

    def test_lines_after_a_header_that_a_match_ends_on_stay_clear_in_a_record(self):
        """Gate B fp6, round 6: in layout lines, the body of a header that a match ends on went to the field end
        (an END line later in the field) also when it held paths or ids, not a key cut short (next: clear)."""
        end = f"{DASHES}END RSA PRIVATE KEY{DASHES}"
        for lines in (["src/main/java/com/Example/Service2/KeyLoader", "usr/Local/share/Keys2/backup/Archive2019"],
                      ["dQw4w9WgXcQ3Lp9ZkQ2bVx7Tn4Rm1Ys8Wq5Ed6Fg", "QaZ2WsX3EdC4RfV5TgB6YhN7UjM8IkL9OpQ0WeR1"],
                      ["9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"]):
            body = "\n".join(lines)
            text = f"Notes:\n{self.CUT}\n{self.H2}\n{body}\n{end}\n"
            at = text.index(body)
            found = by_leaf({"m": text}).get(("m",), [])
            with self.subTest(lines=lines[0]):
                self.assertEqual(len(clear(text, found, at, at + len(body))), len(body) - body.count("\n"))

    def test_words_in_a_later_field_after_a_cut_key_stay_clear(self):
        """Gate B round 6: a field with table lines after a field with a cut key was masked (next: clear)."""
        for name, lines in self.LINES.items():
            obj = {"a": self.CUT, "b": self.H2 + "\n" + "\n".join(lines)}
            got = by_leaf(obj).get(("b",), [])
            text = obj["b"]
            with self.subTest(lines=name):
                self.assertEqual(len(clear(text, got, len(self.H2) + 1)), len(clear(text, [], len(self.H2) + 1)))

    def test_an_armor_value_of_1024_characters_for_each_line_break(self):
        """codex round 6 HIGH: the limit held the line break after the value, so 1,024 (or 1,023) failed."""
        value = "".join("Note%03d " % i for i in range(200))[:1024]
        for br in ("\n", "\r\n", "\\n", "<br>", "&#10;", "%0A", " | "):
            k = pgp(65, comment=value).rstrip("\n").replace("\n", br)
            text = self.CUT + "\n" + k
            with self.subTest(br=br):
                self.assertEqual(len(value), 1024)
                self.assertEqual(key_clear(text, k, D.findings(text, channel="tool")), 0)

    def test_an_armor_value_over_1024_characters_is_no_armor_line(self):
        """Over the limit the value is text: the lines after it are no key body of that header."""
        lines = key(82, "RSA PRIVATE KEY").split("\n")[1:3]
        for n in (1025, 3000):
            value = ("Note%03d " * 400 % tuple(range(400)))[:n]
            text = f"{self.H1}\n{self.PROSE}\n{self.H2}\nComment: {value}\n" + "\n".join(lines) + "\nmore prose here\n"
            for channel in CHANNELS:
                with self.subTest(value=n, channel=channel):
                    got = [(m.start, m.end) for m in D.findings(text, channel=channel) if m.kind == "private-key"]
                    self.assertEqual(got, [m.span() for m in UPSTREAM.finditer(text)])

    def test_key_lines_joined_by_any_short_tag_or_a_bar(self):
        """Gate B round 6 MEDIUM: the narrow HTML set lost </li><li>, </td><td>, <span>, <tr> joins that round 5
        masked; a legacy key joined by `|` without spaces stayed clear."""
        legacy = (f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}\nProc-Type: 4,ENCRYPTED\n"
                  f"DEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n\n"
                  + key(66, "RSA PRIVATE KEY").split("\n", 1)[1])
        for name, k in (("rsa", key(67, "RSA PRIVATE KEY")), ("legacy", legacy)):
            for sep in ("</li><li>", "</td><td>", "<span>", "</pre><pre>", "<tr>", "|", " | "):
                for end in ("with", "without"):
                    lines = k.rstrip("\n").split("\n")
                    b = sep.join(lines if end == "with" else lines[:-1])
                    text = self.CUT + "\n" + b
                    with self.subTest(key=name, sep=sep, end=end):
                        self.assertEqual(key_clear(text, b, D.findings(text, channel="tool")), 0)

    def test_a_long_run_of_separators_takes_one_step(self):
        """Gate B round 6 HIGH, codex MEDIUM 3: one memo entry and one step per separator character took 325 MB for
        1.6 million spaces. A run is one step, and the memo holds header starts only."""
        import tracemalloc
        text = f"{self.H2}\n" + " " * 200_000 + "Comment: a note\n" + " \n" * 50_000 + "Version: 2\n"
        memo: dict = {}
        calls, rx = [], PM._SEP_TOKEN_RE

        class Counted:
            def match(self, *args):
                calls.append(args[1])
                return rx.match(*args)

        PM._SEP_TOKEN_RE = Counted()
        tracemalloc.start()
        try:
            end = PM._lead_end(text, len(self.H2), len(text), memo)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
            PM._SEP_TOKEN_RE = rx
        self.assertEqual(end, len(text))
        self.assertLessEqual(len(memo), 2)
        self.assertLess(peak, 100_000)
        self.assertLess(len(calls), 20)     # one match for a run of spaces, not one per character

    def test_a_tag_with_much_white_space_before_an_armor_line_raises_nothing(self):
        """The kind of a run reads a block of 64 characters: a tag longer than that is no line break."""
        text = f"{self.H2}<td{' ' * 100}>Comment: a note\n"
        self.assertGreater(PM._lead_end(text, len(self.H2), len(text), {}), text.index("Comment"))


class Round6GuardTests(unittest.TestCase):
    """Each rule of the key material check of round 6 alone: a text that only that rule keeps from a false alarm, or
    a key that only that rule lets through."""

    H1, H2 = Round6Tests.H1, Round6Tests.H2
    PROSE = Round6Tests.PROSE

    def assert_regex_only(self, body: str):
        text = f"{self.H1}\n{self.PROSE}\n{self.H2}\n{body}"
        for channel in CHANNELS:
            with self.subTest(channel=channel):
                got = [(m.start, m.end) for m in D.findings(text, channel=channel) if m.kind == "private-key"]
                self.assertEqual(got, [m.span() for m in UPSTREAM.finditer(text)])

    def test_short_words_with_a_plus_between_spaces_are_no_key_lines(self):
        self.assert_regex_only("Ab3+Cd4xEf Gh5+Ij6yKl Mn7+Op8zQr St9+Uv0wWx")

    def test_short_cells_between_bars_are_no_key_lines(self):
        """A `|` is no line break after a line under 64: a row of short cells is a table."""
        self.assert_regex_only("|Ab3+Cd4xEf|Gh5+Ij6yKl|Mn7+Op8zQr|St9+Uv0wWx|Yz1+Ab2cDe|\n")

    def test_lines_of_other_widths_are_no_key_lines(self):
        self.assert_regex_only("Ab3+Cd4xEfGh5+Ij6y\nKl7+Mn8zOpQr9+St0wUv\nWx1+Yz2aBcDe3+Fg4hIjKl\nMn5+Op6qRs\n")

    def test_a_line_that_repeats_the_one_before_is_no_key_line(self):
        x, y = "Ab3+Cd4xEfGh5+Ij6yKl7+Mn8zOp", "Qr9+St0wUvWx1+Yz2aBcDe3+Fg4h"
        self.assert_regex_only(f"{x}\n{x}\n{y}\n{y}x\n")
        a, b = "Ab3+Cd4xEfGh5+Ij6yKl", "Mn7+Op8zQrSt9+Uv0wWx"
        self.assert_regex_only(f"{a}\n{b}\n{b}\n")    # a later line again, inside the first 64 characters

    def test_path_lines_of_64_characters_are_no_key_lines(self):
        a = "src/main/java/com/Acme2/Service/impl/KeyLoaderImplementation2xyz"
        b = "lib/Core/Backend2/templates/Secret/Store/handlers/Rotation2abcde"
        self.assertEqual((len(a), len(b)), (64, 64))
        self.assert_regex_only(f"{a}\n{b}\n")

    def test_mixed_case_hex_lines_of_64_characters_are_no_key_lines(self):
        self.assert_regex_only("9F86D081884C7D659A2FEAA0C55AD015a3bf4f1b2b0b822cd15d6c15b0f00a08\n"
                               "E3B0C44298FC1C149AFBF4C8996FB924ab41e4649b934ca495991b7852b855aa\n")

    def test_a_table_of_short_base64_cells_is_no_key_lines(self):
        self.assert_regex_only("".join(f"<td>{w}</td>" for w in ("MIIBcwIBAAJB", "AKj34GkxFhD9", "0Tq8gN2pLmZ4",
                                                                       "Xy7Bv1Rk9Wq3")))

    def test_words_after_a_key_line_are_not_taken(self):
        """A key line of 64, then words of 16 or more between spaces: the words are no key lines."""
        line = key(73, "RSA PRIVATE KEY").split("\n")[1]
        words = "ConfigurationManager2x HttpClientFactory2yz"
        text = f"{Round6Tests.CUT}\n{self.H2}\n{line}\n{words}\n"
        at = text.index(words)
        found = D.findings(text, channel="tool")
        self.assertEqual(len(clear(text, found, at, at + len(words))), len(words) - 1)

    def test_a_key_with_a_short_first_line_after_a_cut_key_is_masked(self):
        """Gate B pk8-first-36: the first line is shorter than the lines of 64 after it."""
        lines = key(74, "PRIVATE KEY").split("\n")
        k = "\n".join([lines[0], lines[1][:36]] + lines[2:]).rstrip("\n")
        text = Round6Tests.CUT + "\n" + k
        self.assertEqual(key_clear(text, k, D.findings(text, channel="tool")), 0)

    def test_a_key_wrapped_at_32_with_double_escaped_breaks_is_masked(self):
        body = "".join(key(75, "RSA PRIVATE KEY").split("\n")[1:-2])
        k = f"{self.H1}\\\\n" + "\\\\n".join(body[i:i + 32] for i in range(0, len(body), 32))
        text = Round6Tests.CUT + "\\\\n" + k
        self.assertEqual(key_clear(text, k, D.findings(text, channel="tool")), 0)

    def test_a_pkcs8_key_wrapped_short_with_no_plus_or_slash_in_its_start_is_masked(self):
        """Lines under 64 need a `+` or `/`, or a DER start: a PKCS#8 key starts with the same 50 characters."""
        start = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ"
        def body_of(seed):
            r = random.Random(seed)
            return start + base64.b64encode(bytes(r.randrange(256) for _ in range(900))).decode()
        body = next(b for b in map(body_of, range(200)) if not set("+/") & set(b[:64]))
        for w, form in ((8, "text"), (12, "text"), (12, "json")):
            k = (f"{DASHES}BEGIN PRIVATE KEY{DASHES}\n" + "\n".join(body[i:i + w] for i in range(0, len(body), w))
                 + f"\n{DASHES}END PRIVATE KEY{DASHES}")
            text = Round6Tests.CUT + "\n" + k
            kk = k
            if form == "json":
                text, kk = json.dumps({"m": text}), json.dumps(k)[1:-1]
            with self.subTest(width=w, form=form):
                self.assertEqual(key_clear(text, kk, D.findings(text, channel="tool")), 0)

    def test_a_full_key_after_a_cut_key_in_one_field_of_layout_lines_is_masked(self):
        """The body of a header that a match ends on goes to the field end with key material (layout lines)."""
        for name, k in (("rsa", key(76, "RSA PRIVATE KEY").rstrip("\n")), ("pgp", pgp(77).rstrip("\n"))):
            value = Round6Tests.CUT + "\n" + k
            found = by_leaf({"a": value}).get(("a",), [])
            with self.subTest(key=name):
                self.assertEqual(key_clear(value, k, found), 0)


class Round7Tests(unittest.TestCase):
    """Round 7 of the gates: the rules of key material for every line of a key cut short, separators read token by
    token there too, and an encrypted key with armor headers."""

    H1, H2, PROSE, CUT = Round6Tests.H1, Round6Tests.H2, Round6Tests.PROSE, Round6Tests.CUT

    def test_the_same_long_path_or_id_three_times_after_a_second_header_gets_no_more_than_the_regex(self):
        """codex HIGH round 7: _material read 64 characters, and the lines after them were taken without its rules."""
        for line in ("src/main/java/com/Example/Service2/impl/KeyLoaderImplementation2xyzAb",
                     "ConfigurationFileLocationOfTheProductionServer2AndSomeMoreIdentifier9x",
                     "ConfigurationFileLocationOfTheProductionServer2AndSomeMoreIdenti"):
            text = f"{self.H1}\n{self.PROSE}\n{self.H2}\n" + "\n".join([line] * 3) + "\n"
            for channel in CHANNELS:
                with self.subTest(line=len(line), channel=channel):
                    got = [(m.start, m.end) for m in D.findings(text, channel=channel) if m.kind == "private-key"]
                    self.assertEqual(got, [m.span() for m in UPSTREAM.finditer(text)])

    def test_the_lines_of_a_cut_key_end_at_a_repeated_line_or_another_width(self):
        k = key(80, "RSA PRIVATE KEY").split("\n")
        a, b, c = k[1], k[2], k[3]
        for name, lines, kept in (("repeated", [a, b, b, c], 0), ("other width", [a, b, c[:50] + "x" * 20, c], 2),
                                  ("last short", [a, b, c[:44]], 3)):
            body = "\n".join(lines)
            text = f"{self.CUT}\n{self.H2}\n{body}\nsome words after it"
            at = text.index(body)
            found = D.findings(text, channel="tool")
            with self.subTest(case=name):
                keep = "\n".join(lines[:kept])
                self.assertEqual(clear(text, found, at, at + len(keep)), [])
                rest = text[at + len(keep):]
                self.assertEqual(len(clear(text, found, at + len(keep))), len("".join(rest.split())))

    def test_a_cut_pgp_key_keeps_its_checksum_line(self):
        p = pgp(81).rstrip("\n").split("\n")
        k = "\n".join(p[:-1])   # no END line
        text = self.CUT + "\n" + k
        self.assertTrue(p[-2].startswith("="))
        self.assertEqual(key_clear(text, k, D.findings(text, channel="tool")), 0)

    def test_a_last_short_line_before_a_line_break_ends_the_lines_of_a_cut_key(self):
        """Gate B keyfuzz round 7: a PKCS#8 key wrapped at 60 with a last line of 4, no END line, words after it: the
        escaped line break before the last line stayed clear (next: masked)."""
        body = "".join(key(83, "PRIVATE KEY", size=1211).split("\n")[1:-2])
        self.assertEqual(len(body) % 60, 4)
        k = f"{DASHES}BEGIN PRIVATE KEY{DASHES}\n" + "\n".join(body[i:i + 60] for i in range(0, len(body), 60))
        for form in ("text", "json"):
            text = self.CUT + "\n" + k + "\nthanks"
            kk = k
            if form == "json":
                text, kk = json.dumps({"m": text}), json.dumps(k)[1:-1]
            at = text.index(kk)
            with self.subTest(form=form):
                self.assertEqual(clear(text, D.findings(text, channel="tool"), at, at + len(kk)), [])

    def test_an_identifier_then_many_spaces_needs_little_memory_end_to_end(self):
        """codex HIGH round 7: the key lines regex kept state per separator: 25 MB for 200,000 spaces."""
        import tracemalloc
        ident = "ConfigurationFileLocationOfTheProductionServer2AndSomeMoreIdentifier9"
        text = f"{self.H1}\n{self.PROSE}\n{self.H2}\n{ident}" + " " * 200_000 + "end"
        D.findings(text, channel="tool")    # the regexes compile on first use: not part of the cost
        tracemalloc.start()
        try:
            found = D.findings(text, channel="tool")
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 4_000_000)
        self.assertTrue(all(m.end < text.index(ident) + len(ident) + 64 for m in found if m.kind == "private-key"))

    def test_an_encrypted_key_with_armor_headers_wrapped_short_is_masked(self):
        """Gate B round 7: a legacy encrypted body is random bytes: no DER start, and maybe no `+` or `/`."""
        body = next(b for b in (base64.b64encode(random.Random(s).randbytes(1200)).decode() for s in range(500))
                    if not set("+/") & set(b[:64]) and b[0] != "M")
        for w in (32, 48):
            k = (f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}\nProc-Type: 4,ENCRYPTED\n"
                 f"DEK-Info: AES-256-CBC,0123456789ABCDEF0123456789ABCDEF\n\n"
                 + "\n".join(body[i:i + w] for i in range(0, len(body), w)) + f"\n{DASHES}END RSA PRIVATE KEY{DASHES}")
            text = self.CUT + "\n" + k
            with self.subTest(width=w):
                self.assertEqual(key_clear(text, k, D.findings(text, channel="tool")), 0)


class Round8Tests(unittest.TestCase):
    """Round 8 of the gates: a regex match stays a finding of its own, a list of lines that repeat is no key, the
    armor exception needs random bytes, and a PGP checksum after a short last line."""

    H1, H2, PROSE, CUT = Round6Tests.H1, Round6Tests.H2, Round6Tests.PROSE, Round6Tests.CUT

    @staticmethod
    def ed25519(seed: int) -> str:
        return base64.b64encode(bytes.fromhex("302e020100300506032b657004220420")
                                + random.Random(seed).randbytes(32)).decode()

    def test_a_full_key_after_two_cut_keys_and_a_placeholder_word_stays_masked(self):
        """codex BLOCKER round 8: the second cut key took the regex's match from its BEGIN line to the END line of
        the third key, with `example` in it; the placeholder check dropped that piece and the third key with it."""
        b, e = f"{DASHES}BEGIN PRIVATE KEY{DASHES}", f"{DASHES}END PRIVATE KEY{DASHES}"
        b1, b2, b3 = self.ed25519(5), self.ed25519(6), self.ed25519(22361)
        self.assertGreaterEqual(b3.count("/"), 6)
        k3 = f"{b}\n{b3[:32]}\n{b3[32:]}\n{e}"
        for x in range(44, 65, 4):      # a first key of 44 or more: next masks the third key (under 44 it does not)
            for y in range(0, 65, 8):
                for word in ("example", "sample", "your_key", "xxxxxxxx"):
                    text = f"{b}\n{b1[:x]}\n{b}\n{b2[:y]}\n{word}\n{k3}"
                    for channel in CHANNELS:
                        with self.subTest(x=x, y=y, word=word, channel=channel):
                            self.assertEqual(key_clear(text, k3, D.findings(text, channel=channel)), 0)

    def test_placeholder_words_between_keys_never_unmask_a_regex_match(self):
        """Each match of the regex without a placeholder word in it stays covered, whatever the pieces around it."""
        r = random.Random(84)
        words = ("example", "sample", "your_key", "dummy", "fake", "placeholder", "notes", "<redacted>", "")
        kinds = ("PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY")
        for i in range(150):
            parts = []
            for _ in range(r.randint(2, 4)):
                kind, body = r.choice(kinds), self.ed25519(r.randrange(10 ** 6)) * r.randint(1, 4)
                w = r.choice((32, 48, 64))
                lines = [body[j:j + w] for j in range(0, len(body), w)]
                full = r.random() < 0.5
                if not full:
                    lines = lines[:r.randint(0, len(lines))]
                parts.append("\n".join([f"{DASHES}BEGIN {kind}{DASHES}"] + lines
                                       + ([f"{DASHES}END {kind}{DASHES}"] if full else [])))
                parts.append(r.choice(words))
            text = "\n".join(parts)
            for channel in CHANNELS:
                found = D.findings(text, channel=channel)
                for m in UPSTREAM.finditer(text):
                    if looks_like_placeholder(m.group()):
                        continue
                    with self.subTest(i=i, channel=channel, match=m.span()):
                        self.assertEqual(clear(text, found, *m.span()), [])

    def test_ids_that_come_again_after_a_second_header_get_no_more_than_the_regex(self):
        """Gate B round 8: A, B, A, B of ids of 64 to 71 characters were masked; a key repeats no line."""
        ids = ["ConfigurationFileLocationOfTheProductionServer2AndSomeMoreIdentifier9x",
               "ApplicationServiceRegistryEntryForTheBillingBackend2AndMoreIdentifiers"]
        for lines in (ids * 2, ids + ids[:1], [ids[0], ids[1], ids[1]]):
            text = f"{self.H1}\n{self.PROSE}\n{self.H2}\n" + "\n".join(lines) + "\n"
            for channel in CHANNELS:
                with self.subTest(n=len(lines), channel=channel):
                    found = D.findings(text, channel=channel)
                    at = text.index(lines[0])
                    self.assertEqual(len(clear(text, found, at)), len("".join(text[at:].split())))

    def test_ids_after_armor_headers_are_no_encrypted_body(self):
        """codex MEDIUM round 8: after Version: two ids of 32 characters took the armor exception. Paths of
        capital words have no digit."""
        ids = ("ConfigurationFileLocationServer2\nConfigurationFileLocationServer3",
               "Src/Main/Java/Org/Acme/Billing/Ui\nSrc/Main/Java/Org/Acme/Payroll/Db")
        for header, lines in ((h, x) for h in ("Version: 2", "Proc-Type: 4,ENCRYPTED") for x in ids):
            text = f"{self.CUT}\n{DASHES}BEGIN PGP PRIVATE KEY BLOCK{DASHES}\n{header}\n\n{lines}\n"
            at = text.index(lines)
            with self.subTest(header=header, lines=lines[:8]):
                found = D.findings(text, channel="tool")
                self.assertEqual(len(clear(text, found, at)), len("".join(text[at:].split())))

    def test_a_pgp_checksum_after_a_short_last_line_is_masked(self):
        """codex LOW round 8: the short last line ended the key before the checksum line."""
        lines = [x for x in pgp(85).split("\n") if len(x) == 64]
        line = lines[0] + "\n" + lines[1]
        for last in ("bg==", "bgAb"):
            k = f"{DASHES}BEGIN PGP PRIVATE KEY BLOCK{DASHES}\n\n{line}\n{last}\n=AbCd"
            text = self.CUT + "\n" + k
            with self.subTest(last=last):
                self.assertEqual(key_clear(text, k, D.findings(text, channel="tool")), 0)

    def test_a_header_at_the_end_of_a_field_after_a_cut_key_and_a_full_key_stays_masked(self):
        """recfuzz round 8: the rest of a regex match came after its pieces, so the record path took the end of the
        field's findings from it and left the last BEGIN line clear (next masks it, as a later field ends a key)."""
        rsa, ec = key(3, "RSA PRIVATE KEY"), key(4, "EC PRIVATE KEY").rstrip("\n")
        head = f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}"
        value = rsa[:80] + ec + "\n" + head
        for layout in ("lines", "json"):
            with self.subTest(layout=layout):
                found = by_leaf({"x": "hello", "a": value, "b": ec}, layout=layout).get(("a",), [])
                self.assertEqual(clear(value, found, value.rindex(head)), [])



def as_next(fn):
    """fn() with the private-key path of next: the regex alone, no cut at a field end, no added parts in the late
    step, the token tail of next (the hooks of #252 in core.py, late_rules.py and leaves.py)."""
    with mock.patch.object(PM, "pem_matches", lambda text, base: base), \
            mock.patch.object(late_rules, "PEM_ID", "no-such-rule"), \
            mock.patch.object(core, "_pem_tail_end", lambda text, end, m: len(text)), \
            mock.patch.object(L, "json_leaves", lambda text, spans: contextlib.nullcontext()):
        return fn()


def covered(found) -> set:
    out: set = set()
    for m in found:
        out.update(range(m.start, m.end))
    return out


def leaf_covered(found) -> dict:
    out: dict = {}
    for leaf, m in found:
        out.setdefault(leaf.path if leaf else None, set()).update(range(m.start, m.end))
    return out


class Round9Tests(unittest.TestCase):
    """Round 9 of the gates: next's matches stay as they are, and the matcher only adds (codex B1); the material check
    reads a shared lead once (H1), needs the start of a key (M1), and a longer last line ends a key (M2)."""

    WORDS = ("fake", "FAKE", "example", "sample", "dummy", "xxxx", "your_key", "test", "changeme", "placeholder")

    def assert_superset(self, text: str, what: str = ""):
        """Every character that next's findings cover is covered here: text, fields= with one field per line, and
        each leaf of a record of the lines (layouts lines and json), on both channels."""
        parts = text.split("\n")
        fields, pos = [], 0
        for i, v in enumerate(parts):
            if v:
                fields.append((pos, pos + len(v), (f"f{i}",)))
            pos += len(v) + 1
        obj = {f"f{i}": v for i, v in enumerate(parts)}
        for channel in CHANNELS:
            for form, run in (("text", lambda: D.findings(text, channel=channel)),
                              ("fields", lambda: D.findings(text, channel=channel, fields=fields))):
                with self.subTest(what=what, channel=channel, form=form):
                    self.assertEqual(sorted(covered(as_next(run)) - covered(run())), [])
            for layout in ("lines", "json"):
                def run(lay=layout):
                    return list(L.findings_by_leaf(D, obj, channel=channel, layout=lay))
                was, now = leaf_covered(as_next(run)), leaf_covered(run())
                with self.subTest(what=what, channel=channel, layout=layout):
                    self.assertEqual({k: sorted(v - now.get(k, set())) for k, v in was.items()
                                      if v - now.get(k, set())}, {})

    def test_a_placeholder_word_at_the_end_of_a_cut_body_unmasks_nothing(self):
        """codex B1 round 9: ciphertext that ends in "fake", then a full key. Next masks the first key with the whole
        match; a cut at the next BEGIN line made the first piece a placeholder, and 968 characters went clear."""
        body = base64.b64encode(random.Random(339).randbytes(1200)).decode()[:844]
        self.assertTrue(body.lower().endswith("fake"))
        enc = encrypted(1).split("\n\n")[0] + "\n\n" + "\n".join(textwrap.wrap(body, 64))
        for text in (enc + "\n" + FULL, CUT + "fake" + FULL, CUT + "fake\n" + FULL, CUT + "\nfake\n" + FULL,
                     enc + FULL, enc.replace("\n", "\r\n") + "\r\n" + FULL):
            self.assert_superset(text, text[100:130])
        text = enc + "\n" + FULL
        found = D.findings(text, channel="tool")
        self.assertEqual(clear(text, found, 0, len(enc)), [])

    def test_random_texts_never_lose_a_character_that_next_masks(self):
        """codex L1 round 9: keys, cut keys and placeholder words, also at the end of a base64 run with and without a
        line break after it, mixed with separators and other values."""
        r = random.Random(909)
        b64 = base64.b64encode(r.randbytes(600)).decode()
        toks = [CUT, FULL, SHORT, key(7, "EC PRIVATE KEY"), pgp(9), encrypted(3)[:500], END_ONLY, REDIS, "hello",
                b64[:r.randrange(40, 300)], "\n", "\\n", " ", '"', "-----"]
        for i in range(60):
            parts = []
            for _ in range(r.randint(2, 6)):
                t = r.choice(toks)
                if r.random() < 0.4:   # a placeholder word glued to the end of a run of base64
                    t = t.rstrip("\n") + r.choice(self.WORDS) + r.choice(("", "\n", "\\n", '"'))
                parts.append(t)
            text = r.choice(("", "\n", " ")).join(parts)
            if r.random() < 0.2:
                text = json.dumps({"m": text})
            self.assert_superset(text, f"text {i}")

    def test_ids_blobs_digests_and_tokens_after_a_second_header_get_no_more_than_next(self):
        """codex M1 and M2, Gate B L2 round 9: distinct ids that start with M, base64 of bytes 0 up, of text and of
        JSON (a JWT), a list of digests, and a longer id at the end after one key line are no key body."""
        head = FULL.splitlines()[0]
        ids = "\n".join("ModuleConfigurationServerName00" + str(i) for i in range(3))
        # its first byte has the high bit set (an OpenPGP start); lines under 64 with no + or / still need DER
        low_ids = "\n".join("serverConfigurationModuleName00" + str(i) for i in range(3))
        blob = base64.b64encode(bytes(range(96))).decode()
        # digests whose first byte has its high bit set: the start of an OpenPGP packet, so padding must end them
        digests = "\n".join(base64.b64encode(b"\xa5" + random.Random(i).randbytes(31)).decode() for i in range(4))
        jwt = ".".join(base64.urlsafe_b64encode(x).decode().rstrip("=") for x in (
            b'{"alg":"HS256","typ":"JWT"}', b'{"sub":"1234567890","name":"a test user","iat":1516239022}'))
        prose = base64.b64encode(b"This is a plain text that someone encoded in base64 for a test, " * 2).decode()
        prose = "\n".join(textwrap.wrap(prose, 64))
        line = FULL.splitlines()[1]
        longer = "ConfigurationFileLocationOfTheProductionServer2AndSomeMoreIdentifier9x"
        # DER-like lines with a "+": of other widths, and one line again after another
        widths = "MIIBAgEAMDAx+Name1\nMIIBAgEAMDAxCZ+longerName22\nMIIBAgEAMDAx+n3"
        again = "MIIBAgEAMDAx+Zz1abcd\nMIIBAgEAMDAx+Name22a\nMIIBAgEAMDAx+Name22a"
        for name, doc in (("ids", ids), ("lower-case ids", low_ids), ("bytes 0 up", blob), ("digests", digests),
                          ("jwt", jwt), ("base64 text", prose), ("other widths", widths), ("a line again", again),
                          ("a longer id at the end", f"{line}\n{longer}")):
            text = f"{CUT}\n{head}\n{doc}"
            for channel in CHANNELS:
                with self.subTest(doc=name, channel=channel):
                    now = covered(D.findings(text, channel=channel))
                    was = covered(as_next(lambda: D.findings(text, channel=channel)))
                    extra = sorted(now - was)
                    if name == "a longer id at the end":   # its key line may be masked, the id not
                        extra = [i for i in extra if i >= text.index(longer)]
                    self.assertEqual(extra, [])

    def test_an_ec_key_wrapped_short_after_a_cut_key_is_masked(self):
        """codex M1 round 9: the start of a key is real DER now. A SEC1 key has a short length (0x30 0x77 0x02), so
        `MHcC` stays a key start in lines under 64 with no `+` or `/`."""
        r = random.Random(77)
        body = next(b for b in (base64.b64encode(b"\x30\x77\x02\x01\x01\x04\x20" + r.randbytes(110)).decode()
                                for _ in range(500)) if not set("+/") & set(b[:64]))
        k = (f"{DASHES}BEGIN EC PRIVATE KEY{DASHES}\n" + "\n".join(textwrap.wrap(body, 16))
             + f"\n{DASHES}END EC PRIVATE KEY{DASHES}")
        text = CUT + "\n" + k
        for channel in CHANNELS:
            with self.subTest(channel=channel):
                self.assertEqual(key_clear(text, k, D.findings(text, channel=channel)), 0)

    def test_the_lines_of_a_cut_key_after_a_regex_match_are_judged_alone(self):
        """Round 9, seed 65 of the placeholder fuzz: a key cut short, a word, a cut key with escaped line breaks, a
        cut OpenSSH key, `your_key` and a full key. The regex match ends on the BEGIN line of the second key; the
        piece of its lines is cut at that match end, so core judges the new lines alone and adds them. The BEGIN line
        of the cut OpenSSH key and `your_key` stay clear, as on next: a piece is cut at each regex match in it."""
        r = random.Random(65)

        def b64(pre, n):
            return base64.b64encode(pre + r.randbytes(n)).decode()
        a = f"{DASHES}BEGIN PRIVATE KEY{DASHES}\n\n" + b64(PKCS1, 48)[:32]
        body = b64(PKCS1, 300)
        b = f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}" + "".join("\\n" + body[i:i + 70] for i in range(0, 280, 70))
        c = f"{DASHES}BEGIN OPENSSH PRIVATE KEY{DASHES}\n\n" + b64(b"openssh-key-v1\x00", 48)[:60]
        for word in ("normal", "notes"):
            text = a + "\r\n" + word + "\r\n" + b + "\r\n" + c + "\r\nyour_key\r\n" + FULL
            at = text.index(b) + b.index("\\n")
            for channel in CHANNELS:
                with self.subTest(word=word, channel=channel):
                    found = D.findings(text, channel=channel)
                    self.assertEqual(clear(text, found, at, at + 4 * 72), [])
                    head, held = text.index(c), text.index("your_key")
                    self.assertEqual(len(clear(text, found, head, head + c.index("\n"))), 32)   # the BEGIN line
                    self.assertEqual(len(clear(text, found, held, held + 8)), 8)

    def test_ids_between_begin_and_end_lines_that_another_rule_took_get_no_more_than_next(self):
        """Gate B fp6 round 9: two headers, lines of ids with an AWS key id, an END line. The AWS rule takes its id
        first, and next drops the regex match. The last step kept the rest of that match: 55 documents got about
        1,000 characters more each. A match that a finding of another rule overlaps stays as next decides it."""
        h = f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}"
        ids = ["dQw4w9WgXcQ3Lp9ZkQ2bVx7Tn4Rm1Ys8Wq5Ed6Fg", "AKIAJ7Q2Z9XK4LMN8PQR AbCdEfGh12345678IjKlMnOp",
               "prod2Eu1West1Bucket8Logs QaZ2WsX3EdC4RfV5TgB6"]
        for sep in ("\n", "\r\n", " | "):
            text = ("Notes:\n" + h + "\n" + h + sep + sep.join(ids * 2) + sep
                    + f"\n{DASHES}END RSA PRIVATE KEY{DASHES}\n")
            for channel in CHANNELS:
                with self.subTest(sep=sep, channel=channel):
                    now = covered(D.findings(text, channel=channel))
                    was = covered(as_next(lambda: D.findings(text, channel=channel)))
                    self.assertEqual(sorted(now - was), [])


def b64_of(hex_start: str, n: int = 40, seed: int = 0) -> str:
    """Base64 of the bytes `hex_start`, then n seeded random bytes."""
    return base64.b64encode(bytes.fromhex(hex_start.replace(" ", "")) + random.Random(seed).randbytes(n)).decode()


class Round10Tests(unittest.TestCase):
    """Round 10 of the gates: findings_with() adds what findings() adds; the start check reads the structure of a key;
    padding ends the lines of a cut key; a cut late pass keeps the passes before it; a match core judged is not
    added again."""

    KEY_STARTS = {   # the first bytes of each kind of private key body
        "PKCS#1": "30 82 04 a4 02 01 00", "PKCS#8": "30 82 04 bd 02 01 00 30 0d", "SEC1 P-256": "30 77 02 01 01",
        "SEC1 P-384": "30 81 a4 02 01 01", "PKCS#8 Ed25519": "30 2e 02 01 00 30 05 06 03 2b 65 70",
        "PKCS#8 v2": "30 53 02 01 01", "encrypted PKCS#8 PBES2": "30 82 05 0c 30 4e 06 09 2a 86 48 86 f7 0d 01 05 0d",
        "encrypted PKCS#8 PKCS#12": "30 82 02 9e 30 1c 06 0a 2a 86 48 86 f7 0d 01 0c 01 03",
        "OpenPGP v4 RSA": "95 01 d8 04 65 00 00 00 01", "OpenPGP v4 EdDSA": "94 58 04 65 00 00 00 16",
        "OpenPGP subkey": "9d 01 d8 04 65 00 00 00 01", "OpenPGP new format": "c5 58 04 65 00 00 00 16",
        "OpenPGP new subkey": "c7 5d 04 65 00 00 00 12", "OpenPGP v6": "c5 4b 06 65 00 00 00 1b 00 00 00 20",
        "OpenPGP v3": "95 01 d8 03 65 00 00 00 00 00 01", "OpenPGP 4-byte length": "96 00 00 01 d8 04 65 00 00 00 01",
    }
    NO_KEY_STARTS = {   # certificates, public keys, other packets, lengths not in their shortest form
        "certificate": "30 82 03 0b 30 82 01 f3 a0 03 02 01 02 02 14",
        "RSA public key": "30 82 01 22 30 0d 06 09 2a 86 48 86 f7 0d 01 01 01 05 00 03 82 01 0f 00",
        "EC public key": "30 59 30 13 06 07 2a 86 48 ce 3d 02 01 06 08 2a 86 48 ce 3d 03 01 07 03 42 00",
        "long length under 128": "30 81 05 02 01 00", "long length with a zero": "30 82 00 7f 02 01 00",
        "3-byte length with a zero": "30 83 00 01 00 02 01 00", "4-byte length": "30 84 00 00 01 00 02 01 00",
        "version 2": "30 82 04 a4 02 01 02", "OpenPGP public key": "99 01 0d 04 65 00 00 00 01",
        "OpenPGP version 9": "95 01 d8 09 65 00 00 00 01", "OpenPGP algorithm 99": "95 01 d8 04 65 00 00 00 63",
        "OpenPGP indeterminate length": "97 04 65 00 00 00 01 00 00",
        "OpenPGP indeterminate length 0x97": "97 00 00 01 d8 04 65 00 00 00 01",
        "OpenPGP indeterminate subkey 0x9F": "9f 00 00 01 d8 04 65 00 00 00 01",
        "4-byte length in its shortest form": "30 84 01 00 00 00 02 01 00",
        "OpenPGP partial length": "c5 e0 04 65 00 00 00 01",
        "OpenPGP user id": "b4 1c 54 65 73 74 20 3c 74 65 73 74 40",
        "digest with a high first byte": "a5 3c 11 9e 07 d2",
    }

    def test_the_start_check_reads_the_structure_of_a_key(self):
        """Gate B M2 and codex MEDIUM round 10: any first byte with the high bit set and any DER length passed."""
        for name, start in self.KEY_STARTS.items():
            with self.subTest(start=name):
                self.assertTrue(PM._starts_a_key(b64_of(start)))
        for name, start in self.NO_KEY_STARTS.items():
            with self.subTest(start=name):
                self.assertFalse(PM._starts_a_key(b64_of(start)))
        self.assertTrue(PM._starts_a_key("b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ"))
        for word in ("serverConfigurationModuleName2AndDeploymentConfigurationForApplication42",
                     "ModuleConfigurationServerName001", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"):
            with self.subTest(word=word):
                self.assertFalse(PM._starts_a_key(word))

    def no_more_than_next(self, text: str, what: str):
        for channel in CHANNELS:
            with self.subTest(what=what, channel=channel):
                now = covered(D.findings(text, channel=channel))
                was = covered(as_next(lambda: D.findings(text, channel=channel)))
                self.assertEqual(sorted(now - was), [])

    def test_digests_certificates_public_keys_and_ids_after_a_private_header_get_no_more_than_next(self):
        """Gate B M2 round 10: 19 of 40 lists of sha512 digests and 18 of 40 of sha384 under a private header were
        masked, and certificate and public key bodies; codex: a long id that starts with a small letter."""
        import hashlib
        head = f"{DASHES}BEGIN PRIVATE KEY{DASHES}"
        for seed in range(40):
            rng = random.Random(seed)
            for name, fn in (("sha512", hashlib.sha512), ("sha384", hashlib.sha384)):
                dig = "\n".join(base64.b64encode(fn(rng.randbytes(8)).digest()).decode() for _ in range(4))
                self.no_more_than_next(f"{CUT}\nChecksums of the release files:\n{head}\n{dig}\nthanks", name)
        for name, start in self.NO_KEY_STARTS.items():
            body = "\n".join(textwrap.wrap(b64_of(start, 300, 5), 64))
            self.no_more_than_next(f"{CUT}\n{head}\n{body}\nthanks", name)
        codex = "serverConfigurationModuleName2AndDeploymentConfigurationForApplication42"
        self.no_more_than_next(f"{CUT}\n{head}\n{head}\n{codex}\n", "codex id")

    def test_every_kind_of_key_start_after_a_cut_key_is_masked(self):
        """The narrower start check still takes each kind of private key: its body after a cut key is masked."""
        for name, start in self.KEY_STARTS.items():
            body = "\n".join(textwrap.wrap(b64_of(start, 600, 6), 64))
            k = f"{DASHES}BEGIN PRIVATE KEY{DASHES}\n{body}\n{DASHES}END PRIVATE KEY{DASHES}"
            text = f"{CUT}\n{k}\n"
            for channel in CHANNELS:
                with self.subTest(start=name, channel=channel):
                    self.assertEqual(key_clear(text, k, D.findings(text, channel=channel)), 0)

    def test_a_padded_line_ends_the_lines_of_a_cut_key(self):
        """codex HIGH round 10: after a padded line of 64 the lines went on; a label after it was masked. A shorter,
        an equal and a longer next line stay clear (next: all of the lines are clear), the key lines are masked."""
        body = base64.b64encode(PKCS1 + random.Random(10).randbytes(88)).decode()
        self.assertEqual((len(body), body.count("=")), (128, 1))
        lines = f"{body[:64]}\n{body[64:]}"
        short = base64.b64encode(PKCS1 + random.Random(11).randbytes(66)).decode()
        self.assertTrue(len(short) % 64 != 0 and short.endswith("="))   # a last line shorter than 64
        shapes = {"shorter": (lines, "BuildStatus"), "equal": (lines, "BuildStatusOfTheNightlyPipeline" * 2 + "Ok"),
                  "longer": (lines, "BuildStatusOfTheNightlyPipelineForTheMainBranchIsGreenAgainToday1234567"),
                  "short padded line": (f"{short[:64]}\n{short[64:]}", "Done")}
        for name, (key_lines, after) in shapes.items():
            text = f"{CUT}\n{DASHES}BEGIN RSA PRIVATE KEY{DASHES}\n{key_lines}\n{after}\nthanks"
            at, end = text.index(key_lines), text.index(after)
            for channel in CHANNELS:
                with self.subTest(shape=name, channel=channel):
                    found = D.findings(text, channel=channel)
                    self.assertEqual(clear(text, found, at, at + len(key_lines)), [])
                    self.assertEqual(len(clear(text, found, end, end + len(after))), len(after))
        self.assertEqual(len(shapes["equal"][1]), 64)

    def test_findings_with_and_no_service_masks_what_findings_masks(self):
        """codex HIGH and Gate B round 10: keys() missed the hint of the private-key step, so findings_with() left
        clear what findings() masked (211,000 characters in the Gate B corpus)."""
        r = random.Random(1010)
        toks = [CUT, FULL, SHORT, key(7, "EC PRIVATE KEY"), pgp(9), encrypted(3), encrypted(4)[:500], END_ONLY, REDIS,
                "hello", "\n", "\\n", " ", '"']
        texts = [CUT + "\n" + encrypted(5), CUT + "\n" + pgp(6), CUT[:110] + "\n" + FULL]
        for _ in range(40):
            text = r.choice(("", "\n", " ")).join(r.choice(toks) for _ in range(r.randint(2, 5)))
            texts.append(json.dumps({"m": text}) if r.random() < 0.2 else text)
        for i, text in enumerate(texts):
            fields = [(0, len(text), ("notes",))]
            for channel in CHANNELS:
                with self.subTest(text=i, channel=channel):
                    self.assertEqual(covered(D.findings_with(text, channel).findings),
                                     covered(D.findings(text, channel)))
                    self.assertEqual(covered(D.findings_with(text, channel, fields=fields).findings),
                                     covered(D.findings(text, channel, fields=fields)))

    def test_a_cut_private_key_pass_keeps_the_late_parts_before_it(self):
        """codex MEDIUM round 10: a ScanIncomplete in the private-key pass gave the hits alone, without the parts of
        the DER pass before it. Deterministic: the pass raises when it runs."""
        body = "\n".join(FULL.splitlines()[1:-1])   # a key body without its lines: the DER late rule
        text = f"{body}\n{CUT}"
        whole = D.findings(text, channel="tool")
        der = [(m.kind, m.start, m.end) for m in whole if m.kind in late_rules.LATE_IDS]
        self.assertTrue(der, "premise: the DER pass adds a part")

        def cut(regex, t):
            raise core.ScanIncomplete([])
            yield
        with mock.patch.object(PM, "pem_added", cut):
            with self.assertRaises(core.ScanIncomplete) as got:
                D.findings(text, channel="tool")
            kept = {(m.kind, m.start, m.end) for m in got.exception.findings}
            self.assertLessEqual(set(der), kept)
            with self.assertRaises(core.ScanIncomplete) as got:
                late_rules.added(text, [], None, None, "tool", "")
            self.assertLessEqual(set(der), {(m.kind, m.start, m.end) for m in got.exception.findings})

    def test_the_private_key_pass_checks_the_deadline_between_its_regex_runs(self):
        import time
        rule = next(r for r in core.rules() if r.id == "private-key")
        text = f"{CUT}\n{FULL}"
        token = core._deadline.set_for(time.monotonic() - 1)
        try:
            with self.assertRaises(core.ScanIncomplete):
                list(PM.pem_added(rule.regex, text))
            with self.assertRaises(core.ScanIncomplete):
                PM.taken_out(rule.regex, text, [], [], "private-key")
        finally:
            core._deadline.reset(token)
        self.assertTrue(list(PM.pem_added(rule.regex, text)))

    def test_a_match_that_another_rule_took_gives_only_its_later_key(self):
        """A cut key, a password line, a full key: the password rule takes its value, and next drops the regex match
        from the cut key to the full key's BEGIN line. That decision stays (taken_out): the cut key and the line stay
        as on next; the full key from its BEGIN line is masked."""
        line = "password: " + PASSWORD
        for sep in ("\n", "\r\n"):
            text = CUT + sep + line + sep + FULL
            at = text.index(FULL)
            for channel in CHANNELS:
                with self.subTest(sep=sep, channel=channel):
                    now = covered(D.findings(text, channel=channel))
                    was = covered(as_next(lambda: D.findings(text, channel=channel)))
                    self.assertTrue(was & set(range(text.index(line), at)), "premise: next masks the password")
                    self.assertEqual(sorted(i for i in now - was if i < at), [])
                    self.assertEqual(clear(text, D.findings(text, channel=channel), at), [])

    def test_a_whole_key_on_one_line_is_a_part_of_the_last_step(self):
        """Gate B shard s_mix2_0 case 759 (round 10): a string holds an END line, then a whole PGP key whose lines
        are joined with spaces, its body random bytes after a tag byte (Gate B's pgpsyn). Its regex match is a whole
        piece, and _material reads no key in it. In that record
        the scan of the record does not give it, so the part of the last step must: the piece is one whole key
        (BEGIN, its END, no BEGIN between), and pem_added gives it, as in round 9."""
        r = random.Random(7)
        body = base64.b64encode(bytes([0x95]) + bytes(r.randrange(256) for _ in range(900))).decode()   # no packet
        h = f"{DASHES}BEGIN PGP PRIVATE KEY BLOCK{DASHES}"
        one = " ".join([h] + [body[i:i + 70] for i in range(0, len(body), 70)]
                       + ["=eiwc", f"{DASHES}END PGP PRIVATE KEY BLOCK{DASHES}"])
        rule = next(x for x in core.rules() if x.id == "private-key")
        ec = base64.b64encode(bytes(r.randrange(256) for _ in range(120))).decode()   # ciphertext of a legacy key
        legacy = " ".join([f"{DASHES}BEGIN EC PRIVATE KEY{DASHES}", "Proc-Type: 4,ENCRYPTED",
                           "DEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF", ""]
                          + [ec[i:i + 32] for i in range(0, len(ec), 32)] + [f"{DASHES}END EC PRIVATE KEY{DASHES}"])
        for whole in (one, legacy):   # the END line of the kind of its BEGIN line: with and without " BLOCK"
            text = END_ONLY + whole
            with self.subTest(whole=whole[:40]):
                self.assertIn((len(END_ONLY), len(text)),
                              [(m.start(), m.end()) for m in PM.pem_added(rule.regex, text)])
                self.assertEqual(clear(text, D.findings(text, channel="tool"), len(END_ONLY)), [])

    def test_a_line_of_another_width_after_a_short_key_start_is_no_key_line(self):
        """Replay round 10 ("lines of any width"): a line of 40 that starts a key, then a line of 30. Key lines have
        one width, so _material stops after the first line, and 40 characters with more lines after them are no key.
        Without the rule it reads 70 characters and masks both lines; the start check alone does not stop that."""
        r = random.Random(4)
        first = base64.b64encode(PKCS1 + bytes(r.randrange(256) for _ in range(60))).decode()[:40]
        other = base64.b64encode(bytes(r.randrange(256) for _ in range(40))).decode()[:30]
        h = f"{DASHES}BEGIN EC PRIVATE KEY{DASHES}"
        for body in (f"{first}\n{other}\n", f"{first}\n{other}\n{other}{first[:20]}\n"):
            text = f"{CUT}\n{h}\n{body}some words after it"
            at = text.index(body)
            for channel in CHANNELS:
                with self.subTest(lines=body.count("\n"), channel=channel):
                    now = covered(D.findings(text, channel=channel))
                    was = covered(as_next(lambda: D.findings(text, channel=channel)))
                    self.assertEqual(sorted(i for i in now - was if at <= i < at + len(body)), [])

    def test_a_path_or_ids_after_a_key_start_are_no_key_lines(self):
        """Replay round 10 ("no path rule", "no id rule"): the strict start check passes, and only these rules of
        _material stop the lines. A key start, then a line with a "/" in each other character (a path); two lines of
        40 that start an OpenPGP secret key packet but hold no "+" or "/" (ids); lines of 64 that start such a packet
        but hold no digit, "+" or "/" ("any 40 base64 characters are key material"); hex lines after the armor
        headers of an encrypted key, where the start check does not apply ("hex lines are key material"); a padded
        first line of 40 that starts a key, then another line: padding ends the body ("padding ends no material")."""
        r = random.Random(5)
        start = base64.b64encode(PKCS1 + bytes(r.randrange(256) for _ in range(30))).decode()[:32]
        seed = 0
        while True:
            q = random.Random(seed)
            ids = base64.b64encode(PGP_SECRET + bytes(q.randrange(256) for _ in range(70))).decode()[:80]
            if "+" not in ids and "/" not in ids:
                break
            seed += 1
        seed = 0
        while True:   # 64 characters that start a secret key packet, with no digit, "+" or "/" (seed 20056)
            q = random.Random(seed)
            plain = base64.b64encode(PGP_SECRET + bytes(q.randrange(256) for _ in range(100))).decode()
            if not any(x.isdigit() or x in "+/" for x in plain[:64]):
                break
            seed += 1
        hexed = "".join(r.choice("0123456789abcdefABCDEF") for _ in range(128))
        padded = base64.b64encode(PKCS1 + bytes(r.randrange(256) for _ in range(22))).decode()   # 40, ends in "="
        h = f"{DASHES}BEGIN EC PRIVATE KEY{DASHES}"
        armor = (f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}\nProc-Type: 4,ENCRYPTED\n"
                 "DEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n")
        for name, head, body in (("path", h, f"{start}\na/b/c/d/e/f/g/h/i/j/k/l/m/n/op/q\n"),
                                 ("ids", h, f"{ids[:40]}\n{ids[40:]}\n"),
                                 ("no digit", h, f"{plain[:64]}\n{plain[64:128]}\n"),
                                 ("hex after armor", armor, f"{hexed[:64]}\n{hexed[64:]}\n"),
                                 ("padded first line", h, f"{padded}\n{hexed[:40]}\n")):
            text = f"{CUT}\n{head}\n{body}some words after it"
            at = text.index(body)
            for channel in CHANNELS:
                with self.subTest(name, channel=channel):
                    now = covered(D.findings(text, channel=channel))
                    was = covered(as_next(lambda: D.findings(text, channel=channel)))
                    self.assertEqual(sorted(i for i in now - was if at <= i < at + len(body)), [])

    def test_a_whole_key_stays_only_where_a_hit_before_it_runs_into_it(self):
        """taken_out (round 10): a whole key in which _material reads no key is a part only where a private-key hit
        starts before its match and runs into it (core dropped the match for that hit: Gate B case 759). Where a hit
        starts at the match, core judged it; with no hit, next did not read it in that string (FP document 851)."""
        r = random.Random(7)
        body = base64.b64encode(bytes([0x95]) + bytes(r.randrange(256) for _ in range(300))).decode()
        h = f"{DASHES}BEGIN PGP PRIVATE KEY BLOCK{DASHES}"
        one = " ".join([h] + [body[i:i + 70] for i in range(0, len(body), 70)]
                       + [f"{DASHES}END PGP PRIVATE KEY BLOCK{DASHES}"])
        text = END_ONLY + one
        at = len(END_ONLY)
        rule = next(x for x in core.rules() if x.id == "private-key")
        parts = [core.Match("private-key", "SECRET", one, at, len(text))]

        def hit(a, b):
            return core.Match("private-key", "SECRET", text[a:b], a, b)
        for name, hits, kept in (("a hit runs into it", [hit(0, at + 10)], True),
                                 ("a hit starts at it", [hit(at, at + 50)], False),
                                 ("no hit", [], False)):
            with self.subTest(name):
                got = PM.taken_out(rule.regex, text, hits, parts, "private-key")
                self.assertEqual(got == parts, kept)
        # keyfuzz round 10: a real key whose lines are joined with spaces, in the string after a cut key: its body
        # starts a key (_key_body), so it stays with no hit, as in round 9
        lines = key(5, "RSA PRIVATE KEY").splitlines()
        body = "".join(lines[1:-1])   # lines of 32: _material reads no key in them when spaces join them
        spaced = " ".join([lines[0]] + [body[i:i + 32] for i in range(0, len(body), 32)] + [lines[-1]])
        text = END_ONLY + spaced
        part = [core.Match("private-key", "SECRET", spaced, at, len(text))]
        self.assertEqual(PM.taken_out(rule.regex, text, [], part, "private-key"), part)
        for layout in ("lines", "json"):
            with self.subTest(layout=layout):
                found = by_leaf({"a": CUT, "b": spaced}, layout=layout)
                self.assertEqual(key_clear(spaced, spaced, found.get(("b",), [])), 0)

    def test_a_whole_match_without_key_material_is_not_added(self):
        """Gate B L1 round 10: a k8s Secret under an encrypted header with a `-----END` line after its base64 value:
        next ends the finding at the value; the last step added the END line as a part. In a record the same string
        after a cut key gets no more than next either (the FP documents of Gate B), and a full key there is masked."""
        val = base64.b64encode(DASHES.encode() + b"BEGIN PRIVATE KEY" + DASHES.encode() + b"\n...").decode()
        for head in ("ENCRYPTED PRIVATE KEY", "PRIVATE KEY"):   # FP document 851: the END line of its own kind
            text = (f"Notes:\n{DASHES}BEGIN {head}{DASHES}\napiVersion: v1\nkind: Secret\ndata:\n"
                    f"  tls.key: {val}\n{DASHES}END PRIVATE KEY{DASHES}")
            for channel in CHANNELS:
                with self.subTest(head=head, channel=channel):
                    self.assertEqual(covered(D.findings(text, channel=channel)),
                                     covered(as_next(lambda: D.findings(text, channel=channel))))
                    self.assertEqual(covered(D.findings_with(text, channel).findings),
                                     covered(as_next(lambda: D.findings(text, channel=channel))))
            obj = {"a": CUT, "b": text, "c": "x"}
            for channel in CHANNELS:
                for layout in ("lines", "json"):
                    def run(lay=layout, ch=channel, o=obj):
                        return list(L.findings_by_leaf(D, o, channel=ch, layout=lay))
                    with self.subTest(head=head, channel=channel, layout=layout, form="record"):
                        self.assertEqual(leaf_covered(run()).get(("b",), set()),
                                         leaf_covered(as_next(run)).get(("b",), set()))
        found = by_leaf({"a": CUT, "b": FULL})   # a whole match with key material in a later string
        self.assertEqual(clear(FULL, found.get(("b",), [])), [])


def ec_encrypted(seed: int, cipher: str = "AES-256-CBC", iv_len: int = 32, size: int = 128,
                 armor: str = "Proc-Type: 4,ENCRYPTED\n", width: int = 64) -> tuple:
    """(an encrypted traditional EC key, its body): the armor of OpenSSL, `size` random bytes of ciphertext whose
    first 64 base64 characters do not look like random bytes (PM._random) and start no key, as 22 of 10,000 real
    ones do (codex HIGH round 11). The search over the seeds is deterministic."""
    r = random.Random(seed)
    while True:
        raw = r.randbytes(size)
        body = base64.b64encode(raw).decode()
        if not PM._random(body[:64]) and not PM._starts_a_key(body) and PM._material(body + "\n", 0, len(body) + 1):
            continue    # the other rules take it: no case for the block check
        if not PM._random(body[:64]):
            break
    iv = "".join(r.choice("0123456789ABCDEF") for _ in range(iv_len))
    lines = "\n".join(textwrap.wrap(body, width))
    return (f"{DASHES}BEGIN EC PRIVATE KEY{DASHES}\n{armor}DEK-Info: {cipher},{iv}\n\n{lines}\n"
            f"{DASHES}END EC PRIVATE KEY{DASHES}\n", lines)


class Round11Tests(unittest.TestCase):
    """Round 11 of the gates: an encrypted PEM key is read by its armor and its cipher blocks; Version: makes no
    body random; the checksum line follows only in a PGP block; a header alone in a field is a finding only where
    next found it."""

    def no_more_than_next(self, text: str, what: str):
        for channel in CHANNELS:
            with self.subTest(what=what, channel=channel):
                now = covered(D.findings(text, channel=channel))
                was = covered(as_next(lambda: D.findings(text, channel=channel)))
                self.assertEqual(sorted(now - was), [])

    def test_an_encrypted_ec_key_whose_body_looks_ordinary_is_masked_after_a_cut_key(self):
        """codex HIGH round 11: 22 of 10,000 encrypted EC keys failed the check for random bytes, and the body stayed
        clear after a cut key in scan(), findings(), fields= and findings_with(). Whole blocks of the cipher in the
        DEK-Info line now make it key material."""
        k, lines = ec_encrypted(1101)
        text = f"{CUT}\n{k}"
        whole = [(0, len(text), ("notes",))]
        for channel in CHANNELS:
            with self.subTest(channel=channel):
                self.assertEqual(key_clear(text, lines, D.findings(text, channel=channel)), 0)
                self.assertEqual(key_clear(text, lines, core.scan(text, channel=channel)), 0)
                self.assertEqual(key_clear(text, lines, D.findings(text, channel=channel, fields=whole)), 0)
                self.assertEqual(key_clear(text, lines, D.findings_with(text, channel).findings), 0)
        for cipher, iv, width in (("DES-EDE3-CBC", 16, 64), ("AES-128-CBC", 32, 64), ("CAMELLIA-256-CBC", 32, 64),
                                  ("AES-256-CBC", 32, 76)):   # 76: the blocks are counted from the first line
            k, lines = ec_encrypted(1102, cipher, iv, width=width)
            with self.subTest(cipher=cipher, width=width):
                self.assertEqual(key_clear(f"{CUT}\n{k}", lines, D.findings(f"{CUT}\n{k}", channel="tool")), 0)

    def test_an_encrypted_body_needs_its_armor_and_whole_blocks(self):
        """Without Proc-Type, with an unknown cipher, an IV of another length, or a body that is no whole number of
        cipher blocks, the same ordinary looking body gets no more than next."""
        cases = {"no Proc-Type": ec_encrypted(1103, armor=""), "Version": ec_encrypted(1103, armor="Version: 1\n"),
                 "unknown cipher": ec_encrypted(1103, "AES-256-GCM"), "RC4 with 8 bytes": ec_encrypted(1103, "RC4", 16),
                 "short IV": ec_encrypted(1103, iv_len=16),
                 "long IV": ec_encrypted(1103, iv_len=40), "IV for DES": ec_encrypted(1103, "DES-EDE3-CBC", 32),
                 "120 bytes": ec_encrypted(1103, size=120), "121 bytes": ec_encrypted(1103, size=121)}
        k, lines = ec_encrypted(1103)
        first, second = lines.split("\n")[:2]
        cases["repeated line"] = (k.replace(lines, f"{first}\n{second}\n{first}"), "")
        ids = "AlphaBRAVOCharlieDELTAEchoFOXTROTGolfHOTELIndiaJULIETKilo+LIMAMikeNOVEMBEROscar"   # no digit: not random
        cases["ids under armor"] = (k.replace(lines, ids), "")
        for name, (k, _lines) in cases.items():
            self.no_more_than_next(f"{CUT}\n{k}", name)

    def test_a_version_line_makes_no_digest_list_a_key_body(self):
        """codex MEDIUM round 11: `Version: 1.0` after a private header let a list of sha512 digests pass as random
        bytes (base [0, 142), round 10 [0, 245) for seed 7)."""
        import hashlib
        rcut = key(1, "RSA PRIVATE KEY")[:120]
        for seed in range(40):
            rng = random.Random(seed)
            for name, fn in (("sha512", hashlib.sha512), ("sha384", hashlib.sha384)):
                dig = "\n".join(base64.b64encode(fn(rng.randbytes(8)).digest()).decode() for _ in range(4))
                for armor in ("Version: 1.0", "Version: GnuPG v2\nComment: release"):
                    self.no_more_than_next(f"{rcut}\n{DASHES}BEGIN PRIVATE KEY{DASHES}\n{armor}\n\n{dig}\nthanks",
                                           f"{name} {seed}")

    def test_a_checksum_shaped_line_ends_no_pem_key(self):
        """codex MEDIUM round 11: after the padded lines of a cut RSA key a line `=TRUE` was taken as a PGP checksum.
        It stays clear after padded and after unpadded lines; in a PGP block the checksum line is still taken."""
        padded = base64.b64encode(PKCS1 + random.Random(10).randbytes(88)).decode()
        whole = base64.b64encode(PKCS1 + random.Random(10).randbytes(89)).decode()
        short = base64.b64encode(PKCS1 + random.Random(12).randbytes(53)).decode()
        self.assertEqual((padded.count("="), whole.count("="), len(whole), len(short)), (1, 0, 128, 80))
        for name, body in (("padded", padded), ("whole lines", whole), ("short last line", short)):
            for after in ("=TRUE", "=ab12", "=Ok1"):
                lines = "\n".join(textwrap.wrap(body, 64))
                text = f"{CUT}\n{DASHES}BEGIN RSA PRIVATE KEY{DASHES}\n{lines}\n{after}\nthanks"
                at, end = text.index(lines), text.index("\n" + after) + 1
                for channel in CHANNELS:
                    with self.subTest(body=name, after=after, channel=channel):
                        found = D.findings(text, channel=channel)
                        self.assertEqual(clear(text, found, at, at + len(lines)), [])
                        self.assertEqual(len(clear(text, found, end, end + len(after))), len(after))
        crc = "=" + base64.b64encode(b"\x01\x02\x03").decode()
        lines = "\n".join(textwrap.wrap(base64.b64encode(PGP_SECRET + random.Random(13).randbytes(90)).decode(), 64))
        text = f"{CUT}\n{DASHES}BEGIN PGP PRIVATE KEY BLOCK{DASHES}\n\n{lines}\n{crc}\nthanks"
        at = text.index(crc)
        self.assertEqual(clear(text, D.findings(text, channel="tool"), at, at + len(crc)), [])

    def test_a_header_alone_in_a_field_is_a_finding_only_where_next_found_it(self):
        """codex MEDIUM round 11: in layout json a field that holds only a private header was masked (27
        characters) where next masked nothing. Each field gets what next gave it, a later full key is masked, and
        in layout lines a k8s Secret after the header keeps its own finding (the round 9 field bound)."""
        head = f"{DASHES}BEGIN PRIVATE KEY{DASHES}"
        k8s = ("apiVersion: v1", "kind: Secret", "data:", "  tls.key: " + b64_of("2d2d2d2d2d424547494e", 30, 3))
        records = {"password": {"h": head, "p": REDIS, "k": FULL}, "key": {"h": head, "k": FULL},
                   "word": {"h": f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}", "n": "hello", "k": FULL},
                   "armor": {"h": encrypted(14).split("\n\n")[0], "p": REDIS, "k": FULL},
                   "quoted": {"h": f'HEADER = "{head}"', "p": "password: " + PASSWORD, "k": FULL},
                   "k8s": {"h": head, **{f"s{i}": v for i, v in enumerate(k8s)}, "e": END_ONLY.replace("OPENSSH ", "")}}
        for name, obj in records.items():
            for layout in ("lines", "json"):
                for channel in CHANNELS:
                    now = leaf_covered(L.findings_by_leaf(D, obj, channel=channel, layout=layout))
                    was = leaf_covered(as_next(lambda: L.findings_by_leaf(D, obj, channel=channel, layout=layout)))
                    for f, v in obj.items():
                        with self.subTest(record=name, layout=layout, channel=channel, field=f):
                            if v == FULL:
                                self.assertEqual(key_clear(v, v, [core.Match("k", "SECRET", v, a, a + 1)
                                                                  for a in now.get((f,), ())]), 0)
                            elif f in ("h", "e"):
                                self.assertEqual(now.get((f,), set()), was.get((f,), set()))
                            else:
                                self.assertLessEqual(was.get((f,), set()), now.get((f,), set()))
        now = leaf_covered(L.findings_by_leaf(D, records["k8s"], channel="tool", layout="lines"))
        self.assertTrue(now.get(("s3",)))

    def test_a_header_alone_in_a_field_of_fields_or_findings_with_is_a_finding_only_where_next_found_it(self):
        """fields= in findings() and findings_with() cuts no match at a field end: the header field gets what next
        gave it, and no character that next masked is lost. Where no finding of another rule overlaps the match of
        next, the later key is masked (with a password line between, next dropped that match for the password, and
        that stays)."""
        head = f"{DASHES}BEGIN PRIVATE KEY{DASHES}"
        k = FULL.rstrip("\n")
        for middle in (REDIS, "hello"):
            text = f"{head}\n{middle}\n{FULL}"
            fields, at = [], 0
            for j, line in enumerate(text.split("\n")):
                if line:
                    fields.append((at, at + len(line), (f"f{j}",)))
                at += len(line) + 1
            for channel in CHANNELS:
                for name, fn in (("findings", lambda: D.findings(text, channel=channel, fields=fields)),
                                 ("findings_with", lambda: D.findings_with(text, channel, fields=fields).findings)):
                    with self.subTest(middle=middle[:5], entry=name, channel=channel):
                        now, was = fn(), as_next(fn)
                        span = set(range(len(head)))
                        self.assertEqual(covered(now) & span, covered(was) & span)
                        self.assertLessEqual(covered(was), covered(now))
                        if middle == "hello":
                            self.assertEqual(key_clear(text, k, now), 0)


class FieldBoundTests(unittest.TestCase):
    """A private key's match ends with the field it starts in, in a record scan: it hides no finding of a later
    field."""

    MIDDLE = {"phone": "call +49 171 4829173", "iban": "DE89 3704 0044 0532 0130 00",
              "iban entity": "IBAN&nbsp;DE89 3704 0044 0532 0130 00", "phone zero width": "call +49 171\u200b4829173",
              "password": "password: " + PASSWORD}
    TAILS = {"END line": END_ONLY, "KEY----- in text": "see the PUBLIC KEY----- line"}

    def test_a_finding_in_a_field_after_a_key_cut_short_is_kept(self):
        for first in (CUT, SHORT, encrypted(11)[:120]):
            for name, value in self.MIDDLE.items():
                alone = [(m.start, m.end, m.type) for m in by_leaf({"cmd": value}).get(("cmd",), [])]
                for tail_name, tail in self.TAILS.items():
                    for channel in CHANNELS:
                        with self.subTest(first=first[:40], middle=name, tail=tail_name, channel=channel):
                            self.assertTrue(alone)
                            found = by_leaf({"description": first, "cmd": value, "tail": tail}, channel)
                            got = [(m.start, m.end, m.type) for m in found.get(("cmd",), [])]
                            if channel == "tool":
                                self.assertEqual(got, alone)
                            else:
                                self.assertEqual(got, [(m.start, m.end, m.type) for m in
                                                       by_leaf({"cmd": value}, channel).get(("cmd",), [])])
                            self.assertEqual(clear(first, found.get(("description",), [])), [])
                            self.assertEqual(found.get(("tail",), []), [])

    def test_a_key_split_over_three_fields_keeps_its_head_masked(self):
        """An encrypted body has no structure another rule reads: the head is masked as on next, and the body
        and the END line are what next left too."""
        lines = encrypted(12).split("\n")
        head, body, tail = "\n".join(lines[:4]), "\n".join(lines[4:-2]), lines[-2]
        for channel in CHANNELS:
            with self.subTest(channel=channel):
                found = by_leaf({"head": head, "body": body, "tail": tail}, channel)
                self.assertEqual(clear(head, found.get(("head",), [])), [])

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
        quoted = f'"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}", "' + "QUJD" * 4 + '",\n'
        armor = (f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}<br>Version: v2<br>Comment: a note<br>" + "QUJD" * 3
                 + "<br>" + "\\" * 50 + "x ")
        # Gate B round 4: each armor value holds the next BEGIN line, so a lead without a bound reads all of them
        chain = f"Cx: {DASHES}BEGIN RSA PRIVATE KEY{DASHES}\nDx: " + "y" * 70 + "\n"
        r57 = random.Random(57)
        line = base64.b64encode(PKCS1 + bytes(r57.randrange(256) for _ in range(41))).decode()
        mixed = f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}\n{line}\n"   # key material: the matcher's extension path
        head = len(mixed.split("\n")[0])
        self.assertTrue(PM._material(mixed, PM._lead_end(mixed, head, len(mixed), {}), len(mixed)))
        for name, unit in (("long bodies", long_body), ("short bodies", short_body), ("quoted", quoted),
                           ("armor lines and breaks", armor), ("armor values with BEGIN lines", chain),
                           ("mixed-case bodies", mixed), ("mixed-case bodies, quoted", '"' + mixed + '",\n')):
            with self.subTest(shape=name):
                assert_linear(self, lambda t: detect.scan(t, enabled=rule, channel="tool"),
                              lambda n, u=unit: (u * (n // len(u) + 1))[:n], 400_000)
        # codex H1 round 9: armor chains share one lead before one long run; the run is read once per lead. 800,000
        # characters: next itself scans 1,600,000 in 1.3 s on a quiet laptop, and a CI runner passed the 3 s cap
        lead_unit = f"Cx: {FULL.splitlines()[0]}\nDx: " + "y" * 70 + "\n"
        with self.subTest(shape="armor chain before a long run"):
            assert_linear(self, lambda t: detect.scan(t, enabled=rule, channel="tool"),
                          lambda n: lead_unit * (n // 231 + 1) + "Ma2b" * (30 * (n // 231 + 1)), 800_000)
        tail = f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}\n" + "QUJD" * 20 + "\n" + "word " * 100_000
        assert_linear(self, lambda t: detect.scan(t, enabled=rule, channel="tool"),
                      lambda n: tail[:n], 400_000)

    def test_the_long_run_after_many_headers_that_share_one_lead_is_read_once(self):
        # codex H1 round 9: each armor value holds the next BEGIN line, so all headers share the lead before the long
        # run; _material_at reads it once per lead, end and cipher block, not once per header. A count, no clock
        for n in (50, 500):
            text = f"Cx: {DASHES}BEGIN RSA PRIVATE KEY{DASHES}\nDx: " + "y" * 70 + "\n"
            text = text * n + "Ma2b" * (30 * n)
            run = text.index("Ma2b")
            for name, scan in (("text", lambda t: detect.scan(t, enabled={"private-key"}, channel="tool")),
                               ("record", lambda t: L.findings_by_leaf(D, {"a": t}, "tool", "lines"))):
                leads = []
                real = PM._material

                def counted(t, lead, *rest, _real=real, _leads=leads):
                    _leads.append(lead)
                    return _real(t, lead, *rest)
                with self.subTest(headers=n, shape=name), mock.patch.object(PM, "_material", side_effect=counted):
                    scan(text)
                    self.assertLessEqual(leads.count(run), 3)

    def test_many_fields_with_a_key_cut_short_cost_linear_time(self):
        def make(n):
            return {f"k{i}": CUT if i % 2 == 0 else "hello" for i in range(max(2, n // 64))}
        assert_linear(self, lambda obj: L.findings_by_leaf(D, obj), make, 64 * 800)

    def test_many_fields_after_one_key_cut_short_cost_linear_time(self):
        def make(n):
            obj = {"a": CUT}
            obj.update({f"k{i}": "hello" for i in range(max(2, n // 16))})
            obj["z"] = END_ONLY
            return obj
        assert_linear(self, lambda obj: L.findings_by_leaf(D, obj), make, 16 * 4000)


ENCRYPTED_ARMOR = "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n\n"


class Round12Tests(unittest.TestCase):
    """Round 11 of Gate B: behind encrypted armor a certificate, a public key or a list of padded digests is no
    cipher text; the whole-key check of spaced lines reads encrypted armor and a PGP checksum."""

    def same_as_next(self, body: str, what: str):
        text = f"{CUT}\n{body}"
        for channel in CHANNELS:
            with self.subTest(what=what, channel=channel):
                self.assertEqual(covered(D.findings(text, channel=channel)),
                                 covered(as_next(lambda: D.findings(text, channel=channel))))
        for layout in ("lines", "json"):
            def run(lay=layout):
                return list(L.findings_by_leaf(D, {"a": CUT, "b": body}, channel="tool", layout=lay))
            with self.subTest(what=what, layout=layout):
                self.assertEqual(leaf_covered(run()).get(("b",), set()),
                                 leaf_covered(as_next(run)).get(("b",), set()))

    def test_certificates_public_keys_and_padded_digests_after_encrypted_armor_get_no_more_than_next(self):
        """Gate B M1 round 11: after Proc-Type and DEK-Info the random-bytes rule took a certificate (1016 of 1016
        characters), EC and RSA public keys and lists of sha512 digests. A DER structure that runs into the last line
        and a padded line with a line of its length after it are no cipher text."""
        import hashlib
        head = f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}\n{ENCRYPTED_ARMOR}"
        for name in ("certificate", "RSA public key", "EC public key"):
            start = Round10Tests.NO_KEY_STARTS[name]
            raw = bytes.fromhex(start.replace(" ", ""))
            size = (raw[1] if raw[1] < 0x80 else int.from_bytes(raw[2:2 + (raw[1] & 0x7F)], "big"))
            at = 2 if raw[1] < 0x80 else 2 + (raw[1] & 0x7F)
            whole = raw + random.Random(3).randbytes(at + size - len(raw))   # the whole structure, as in a file
            for form, body in (("whole", whole), ("cut", whole[:len(whole) // 2])):
                lines = "\n".join(textwrap.wrap(base64.b64encode(body).decode(), 64))
                self.same_as_next(f"The {name} of the service:\n{head}{lines}\nthanks", f"{name} {form}")
        for seed in range(3):
            rng = random.Random(seed)
            dig = "\n".join(base64.b64encode(hashlib.sha512(rng.randbytes(8)).digest()).decode() for _ in range(4))
            self.same_as_next(f"Checksums of the release files:\n{head}{dig}\nthanks", f"sha512 {seed}")

    def test_cipher_text_that_starts_like_der_is_still_masked(self):
        """Cipher text whose first bytes read as a DER SEQUENCE that ends before its last line, or a padded last line
        with nothing after it, is masked after a cut key, in each entry point."""
        r = random.Random(11)
        for name, raw in (("short DER length", b"\x30\x05" + r.randbytes(126)),
                          ("long DER length", b"\x30\x81\x81" + r.randbytes(301)),
                          ("padded partial body", r.randbytes(110)),
                          ("padded whole blocks", r.randbytes(112))):
            body = base64.b64encode(raw).decode()
            lines = "\n".join(textwrap.wrap(body, 64))
            k = f"{DASHES}BEGIN EC PRIVATE KEY{DASHES}\n{ENCRYPTED_ARMOR}{lines}\n{DASHES}END EC PRIVATE KEY{DASHES}"
            text = f"{CUT}\n{k}"
            for channel in CHANNELS:
                with self.subTest(name=name, channel=channel):
                    self.assertEqual(key_clear(text, lines, D.findings(text, channel=channel)), 0)
                    self.assertEqual(key_clear(text, lines, D.findings_with(text, channel).findings), 0)
            for layout in ("lines", "json"):
                with self.subTest(name=name, layout=layout):
                    found = by_leaf({"a": CUT, "b": k}, layout=layout)
                    self.assertEqual(key_clear(k, lines, found.get(("b",), [])), 0)

    def spaced(self, lines: list, body: str, width: int) -> str:
        return " ".join(lines[:-1] + [body[i:i + width] for i in range(0, len(body), width)] + lines[-1:])

    def test_a_whole_key_with_spaces_reads_encrypted_armor_a_checksum_and_armor_words(self):
        """Gate B M2 round 11: real keys joined by spaces at width 32 and 48 in a record string after a cut key stay
        masked only by the branches of _key_body for encrypted armor, the checksum word of a PGP block and an armor
        value that ends in a URL. Synthetic bodies with the structure of a key."""
        r = random.Random(5)
        enc = base64.b64encode(r.randbytes(128)).decode()
        pgp = b64_of("95 01 d8 04 65 00 00 00 01", 400, 6)
        shapes = {
            "encrypted": ([f"{DASHES}BEGIN EC PRIVATE KEY{DASHES}", "Proc-Type: 4,ENCRYPTED",
                           "DEK-Info: AES-256-CBC," + "A1" * 16, f"{DASHES}END EC PRIVATE KEY{DASHES}"], enc),
            "pgp checksum": ([f"{DASHES}BEGIN PGP PRIVATE KEY BLOCK{DASHES}", "=Ab1c",
                              f"{DASHES}END PGP PRIVATE KEY BLOCK{DASHES}"], pgp),
            "pgp comment url": ([f"{DASHES}BEGIN PGP PRIVATE KEY BLOCK{DASHES}",
                                 "Comment: GPGTools - https://gpgtools.org",
                                 f"{DASHES}END PGP PRIVATE KEY BLOCK{DASHES}"], pgp),
        }
        for name, (lines, body) in shapes.items():
            for width in (32, 48):
                if name == "pgp checksum":   # the checksum word comes after the body
                    text = " ".join([lines[0]] + [body[i:i + width] for i in range(0, len(body), width)] + lines[1:])
                else:
                    text = self.spaced(lines, body, width)
                for layout in ("lines", "json"):
                    with self.subTest(name=name, width=width, layout=layout):
                        found = by_leaf({"a": CUT, "b": text}, layout=layout)
                        tail = body[len(body) - (len(body) % width or width):]
                        a, b = text.index(body[:width]), text.rindex(tail) + len(tail)
                        self.assertEqual(clear(text, found.get(("b",), []), a, b), [])

    def test_a_short_example_key_with_spaces_gets_no_more_than_next(self):
        """A whole key of fewer than 64 base64 characters (an example in a document) is no key body for _key_body."""
        self.same_as_next(f"{DASHES}BEGIN PRIVATE KEY{DASHES} MIIEvQIBADANBgkqhkiG9w0BAQEFAASC "
                          f"{DASHES}END PRIVATE KEY{DASHES}", "short example")
        # 52 characters in two words: the regex matches it, _material reads no line in it, and it starts a key
        short = (f"{DASHES}BEGIN PRIVATE KEY{DASHES} MIIEvQIBADANBgkqhkiG9w0BAQ EFAASCBKcwggSjAgEAAoIBAQC7 "
                 f"{DASHES}END PRIVATE KEY{DASHES}")
        self.same_as_next(short, "short example in two words")
        text = END_ONLY + short
        rule = next(x for x in core.rules() if x.id == "private-key")
        part = [core.Match("private-key", "SECRET", short, len(END_ONLY), len(text))]
        self.assertEqual(PM.taken_out(rule.regex, text, [], part, "private-key"), [])

    def test_a_line_again_after_encrypted_armor_ends_the_material(self):
        """Gate B L2 round 11: short lines A, B, B after encrypted armor are no body: the repeated line ends the
        lines read, so random-looking ids get no more than next."""
        r = random.Random(21)
        ids = ["".join(r.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") for _ in range(20))
               for _ in range(4)]
        lines = "\n".join([ids[0], ids[1], ids[1], ids[2], ids[3]])
        self.same_as_next(f"The ids of the hosts:\n{DASHES}BEGIN RSA PRIVATE KEY{DASHES}\n{ENCRYPTED_ARMOR}{lines}\n",
                          "ids A, B, B")

    def test_a_cut_last_step_keeps_the_fixture_check(self):
        """Gate B L1 round 11: past the deadline, final() gives the parts of the late passes before the cut under
        the same fixture check as a full run."""
        body = "\n".join(FULL.splitlines()[1:-1])
        text = f"{body}\n{CUT}"

        def cut(regex, t):
            raise core.ScanIncomplete([])
            yield
        with mock.patch.object(PM, "pem_added", cut), mock.patch.object(core, "is_fixture", lambda *a: True):
            with self.assertRaises(core.ScanIncomplete) as got:
                late_rules.final(text, [], "tool", "tests/test_x.py")
            self.assertEqual([m for m in got.exception.findings if m.kind in late_rules.LATE_IDS], [])
        with mock.patch.object(PM, "pem_added", cut):
            with self.assertRaises(core.ScanIncomplete) as got:
                late_rules.final(text, [], "tool", "")
            self.assertTrue([m for m in got.exception.findings if m.kind in late_rules.LATE_IDS], "premise")


def random_body(r: random.Random, size: int, lead: bytes = b"") -> str:
    """Base64 lines of 64 of `lead` and random bytes, `size` bytes in all, whose first 64 characters look random."""
    while True:
        b64 = base64.b64encode(lead + r.randbytes(size - len(lead))).decode()
        if PM._random(b64[:64]):
            return "\n".join(textwrap.wrap(b64, 64))


class Round13Tests(unittest.TestCase):
    """Round 12 of the gates: the padded-line check reads only the key lines; a DER start is no cipher text only with
    a SEQUENCE or INTEGER inside; armor that holds another finding drops no key in a later string."""

    def masked_after_cut(self, block: str, lines: str, what: str):
        text = f"{CUT}\n{block}"
        for channel in CHANNELS:
            with self.subTest(what=what, channel=channel):
                self.assertEqual(key_clear(text, lines, D.findings(text, channel=channel)), 0)
                self.assertEqual(key_clear(text, lines, D.findings_with(text, channel).findings), 0)

    def test_a_cut_encrypted_key_before_a_short_assignment_is_masked(self):
        """Gate B M1 round 12: a cut encrypted RSA key of 6 lines (no padding) and then "n = 5": the padded-line
        check read "=" after the key and a line of its length, so the key stayed clear (384 of 384 characters)."""
        lines = random_body(random.Random(31), 288)   # 6 lines of 64, no padding
        head = f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}\n{ENCRYPTED_ARMOR}"
        # the last: a short last key line, then two padded lines of one length after the key (not key lines)
        for tail in ("", "\nn = 5", "\nid = 7\n", "\nretry = 3", "\nSize = 1234", "\nab= cd",
                     "\nQUJD\nQUJDRA==\nQUJDRA=="):
            self.masked_after_cut(head + lines + tail, lines, repr(tail))

    def test_a_padded_last_line_and_an_id_of_its_length_after_it_is_masked(self):
        """The line after a padded key line counts only if it ends in padding too: a cut key of whole blocks whose
        last line is padded, then an id of the same length."""
        r = random.Random(32)
        lines = random_body(r, 112)   # 7 blocks of 16: lines of 64, 64 and 24 with "=="
        last = lines.split("\n")[-1]
        self.assertTrue(last.endswith("=="), "premise")
        word = "".join(r.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
                       for _ in range(len(last)))
        head = f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}\n{ENCRYPTED_ARMOR}"
        self.masked_after_cut(f"{head}{lines}\n{word}\n", lines, "padded, then an id")

    def test_a_der_structure_that_ends_one_byte_before_the_last_line_is_cipher_text(self):
        """Gate B L3 round 12: 3 + 140 bytes end before the 144 bytes of the lines before the last line, so the body
        is cipher text; 3 + 141 end there (tests/pem_cases.py exact(), the frozen baseline: no more than next)."""
        lines = random_body(random.Random(33), 192, bytes([0x30, 0x81, 140, 0x30]))
        k = f"{DASHES}BEGIN EC PRIVATE KEY{DASHES}\n{ENCRYPTED_ARMOR}{lines}"
        self.masked_after_cut(k, lines, "3 + 140 bytes")

    def test_cipher_text_that_starts_as_der_with_another_inner_byte_is_masked(self):
        """Gate B L1 round 12: a DER start blocks the cipher rule only with a SEQUENCE or an INTEGER inside (as in a
        certificate, a public key or an RSA public key): about 13 of 10,000 cut keys were lost before."""
        r = random.Random(34)
        for name, lead in (("BIT STRING inside", bytes([0x30, 0x81, 0xFF, 0x03])),
                           ("random byte inside", bytes([0x30, 0x82, 0x01, 0x30, 0x41]))):
            lines = random_body(r, 320, lead)
            k = f"{DASHES}BEGIN EC PRIVATE KEY{DASHES}\n{ENCRYPTED_ARMOR}{lines}"
            self.masked_after_cut(k, lines, name)

    def test_armor_that_holds_another_finding_drops_no_key_in_a_later_string(self):
        """Gate B M2 round 12: an IV that the IBAN rule takes, or a Comment: line with an IBAN, a phone number or an
        AWS key id: the leaf scan judged the key in the later string as taken by that finding, which core never
        judged (it judged the match of the record from the cut key). The key outside the finding is masked."""
        r = random.Random(5)
        while True:   # an IV of 32 hex digits that the IBAN rule takes (2 of 2,664 real keys)
            iv = "".join(r.choice("0123456789ABCDEF") for _ in range(32))
            if any(m.kind == "iban" for m in D.findings("DEK-Info: AES-128-CBC," + iv, channel="tool")):
                break
        lines = random_body(random.Random(35), 128)
        comments = {"an IBAN in the IV": "", "an IBAN": "Comment: acct DE89 3704 0044 0532 0130 00\n",
                    "a phone number": "Comment: call +49 30 12345678\n",
                    "an AWS key id": "Comment: id " + "AKIA" + "IOSFODNN7EXAMPLE" + "\n"}
        for name, comment in comments.items():
            v = iv if name == "an IBAN in the IV" else "0123456789ABCDEF0123456789ABCDEF"
            k = (f"{DASHES}BEGIN EC PRIVATE KEY{DASHES}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,{v}\n"
                 f"{comment}\n{lines}\n{DASHES}END EC PRIVATE KEY{DASHES}")
            self.masked_after_cut(k, lines, name)
            for layout in ("lines", "json"):
                with self.subTest(what=name, layout=layout):
                    found = by_leaf({"a": CUT, "b": k}, layout=layout)
                    self.assertEqual(key_clear(k, lines, found.get(("b",), [])), 0)


class Round14Tests(unittest.TestCase):
    """The final confirm on 2671efae (codex H1): the late key pass checks the deadline between the key bodies."""

    def test_a_deadline_that_passes_while_the_key_bodies_are_read_stops_the_scan(self):
        """150 full keys after a cut key: pem_added (in the regex run) and taken_out (after it) read every body with
        _keyed after their last checkpoint, so the scan ran on past its deadline and returned normally. A step clock
        (no wall time): the deadline passes at the first _keyed call of the step; the scan must stop at the next match,
        keep the hits before the cut and raise ScanIncomplete."""
        from maisecrets.detection import deadline
        body = random_body(random.Random(41), 128)
        k = f"{DASHES}BEGIN EC PRIVATE KEY{DASHES}\n{body}\n{DASHES}END EC PRIVATE KEY{DASHES}"
        text = CUT + "\n" + "\n".join([k] * 150)
        real_keyed, real_passed, real_taken = PM._keyed, deadline.passed, PM.taken_out
        for step in ("pem_added", "taken_out"):
            calls, inside = [], [step == "pem_added"]

            def keyed(*a):
                if inside[0]:
                    calls.append(1)
                return real_keyed(*a)

            def taken_out(*a):
                inside[0] = True
                return real_taken(*a)

            def passed(d=None):   # the step clock: past the deadline once the step read its first body
                return bool(calls) or real_passed(d)
            with self.subTest(step=step), mock.patch.object(PM, "_keyed", keyed), \
                    mock.patch.object(PM, "taken_out", taken_out), mock.patch.object(deadline, "passed", passed):
                with self.assertRaises(deadline.ScanIncomplete) as got:
                    D.findings(text, channel="tool", deadline=10 ** 9)
                self.assertEqual(len(calls), 1, "the bodies after the deadline were read")
                self.assertTrue(any(m.kind == "private-key" for m in got.exception.findings), "the hits stay")


def with_word(k: str, word: str, line: int = 1, at: int = 20) -> str:
    """The key `k` with `word` written over its body line `line` (counted from the BEGIN line) at `at`."""
    ls = k.split("\n")
    ls[line] = ls[line][:at] + word + ls[line][at + len(word):]
    return "\n".join(ls)


def body_clear(k: str, found: list, at: int = 0) -> int:
    """The characters of the body lines of the key at `at` in the text that no finding covers."""
    cov = {i for m in found for i in range(m.start, m.end)}
    n, pos = 0, at
    for ln in k.split("\n"):
        if ln and not ln.startswith(DASHES) and ":" not in ln:
            n += sum(1 for i in range(pos, pos + len(ln)) if i not in cov)
        pos += len(ln) + 1
    return n


def real_keys() -> dict:
    """Throwaway keys that the tools of the system make now, in a temp dir that is deleted after: the structure of
    each body is real, not only its armor label (codex on #254/#256). A key whose tool is absent is left out; the
    tests skip when none is there. Each key has no use outside this test run."""
    keys: dict = {}
    with tempfile.TemporaryDirectory() as tmp:
        def run(*cmd, **kw):
            try:
                return subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=True, **kw).stdout
            except (OSError, subprocess.SubprocessError):
                return ""
        if shutil.which("openssl"):
            for name, cmd in (("RSA PKCS#1", ("genrsa", "-traditional", "2048")),
                              ("EC", ("ecparam", "-name", "prime256v1", "-genkey", "-noout")),
                              ("PKCS#8 RSA", ("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048")),
                              ("PKCS#8 EC", ("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")),
                              ("PKCS#8 Ed25519", ("genpkey", "-algorithm", "ed25519"))):
                out = run("openssl", *cmd)
                if out.startswith(DASHES + "BEGIN") and "PRIVATE KEY" in out:
                    keys[name] = out
        if shutil.which("ssh-keygen"):
            f = os.path.join(tmp, "id")
            run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "a test key", "-f", f)
            if os.path.exists(f):
                keys["OpenSSH Ed25519"] = Path(f).read_text()
        if shutil.which("gpg"):
            home = tempfile.mkdtemp(prefix="g", dir="/tmp" if os.path.isdir("/tmp") else None)
            try:
                os.chmod(home, 0o700)
                g = ("gpg", "--homedir", home, "--batch", "--pinentry-mode", "loopback", "--passphrase", "")
                run(*g, "--quick-gen-key", "a test key <test@example.com>", "ed25519", "default", "never")
                out = run(*g, "--armor", "--export-secret-keys")
                if "PGP PRIVATE KEY BLOCK" in out:
                    keys["PGP"] = out
            finally:
                if shutil.which("gpgconf"):
                    run("gpgconf", "--homedir", home, "--kill", "all")
                shutil.rmtree(home, ignore_errors=True)
    return keys


_REAL: dict = {}


def real() -> dict:
    """real_keys(), made once per test run."""
    if not _REAL:
        _REAL.update(real_keys() or {"": ""})
    return {k: v for k, v in _REAL.items() if k}


class Issue254Tests(unittest.TestCase):
    """#254: a whole private key whose base64 body holds a placeholder word (/fake, +dummy, a line that starts with
    sample) was dropped as a placeholder: every body character stayed clear, on next too."""

    WORDS = ("/fake", "+dummy", "/example", "+sample")

    def test_a_key_with_a_placeholder_word_in_its_body_is_masked(self):
        k = FULL.rstrip("\n")
        cases = [(w, with_word(k, w)) for w in self.WORDS] + [("sample line", with_word(k, "sample", 2, 0))]
        for name, v in cases:
            for channel in CHANNELS:
                with self.subTest(word=name, channel=channel):
                    self.assertEqual(body_clear(v, D.findings(v, channel=channel)), 0)
                    self.assertEqual(body_clear(v, D.findings_with(v, channel).findings), 0)
                    fields = [(0, len(v), ("key",))]
                    self.assertEqual(body_clear(v, D.findings(v, channel=channel, fields=fields)), 0)
                for layout in ("lines", "json"):
                    with self.subTest(word=name, channel=channel, layout=layout):
                        found = by_leaf({"key": v + " (sample)"}, channel, layout)
                        self.assertEqual(body_clear(v, found.get(("key",), [])), 0)

    def test_a_real_key_with_a_placeholder_word_in_its_body_is_masked(self):
        keys = real()
        if not keys:
            self.skipTest("no key tool (openssl, ssh-keygen, gpg) on this system")
        for name, k in keys.items():
            k = k.strip()
            # a word in the random part of the body: the middle body line, past the fixed first bytes of a short key
            lines = [i for i, ln in enumerate(k.split("\n")) if len(ln) >= 40 and ":" not in ln and DASHES not in ln]
            line = lines[len(lines) // 2]
            for word in ("/fake", "+dummy"):
                v = with_word(k, word, line, 8 if len(lines) > 1 else 40)
                for channel in CHANNELS:
                    with self.subTest(key=name, word=word, channel=channel):
                        self.assertEqual(body_clear(v, D.findings(v, channel=channel)), 0)
                    for layout in ("lines", "json"):
                        with self.subTest(key=name, word=word, channel=channel, layout=layout):
                            found = by_leaf({"key": v + " (sample)"}, channel, layout)
                            self.assertEqual(body_clear(v, found.get(("key",), [])), 0)

    def test_a_key_with_a_placeholder_word_after_a_cut_key_is_masked(self):
        """The late key pass judges the body after its BEGIN line as a piece of its own: the BEGIN line before it
        counts (pem_matches.keyed_value)."""
        v = with_word(FULL.rstrip("\n"), "/fake")
        text = CUT + "\n" + v
        for channel in CHANNELS:
            with self.subTest(channel=channel):
                self.assertEqual(body_clear(v, D.findings(text, channel=channel), len(CUT) + 1), 0)

    def test_a_placeholder_key_stays_a_placeholder(self):
        """A key with no key material is still a placeholder, as on next: the change is for a key body only."""
        b, e = f"{DASHES}BEGIN PRIVATE KEY{DASHES}", f"{DASHES}END PRIVATE KEY{DASHES}"
        for body in ("your-private-key-here", "...sample...", "MIIEexample/fake/key", "<fake key>"):
            v = f"{b}\n{body}\n{e}"
            for channel in CHANNELS:
                with self.subTest(body=body, channel=channel):
                    self.assertEqual([m for m in D.findings(v, channel=channel) if m.kind == "private-key"], [])

    def test_many_placeholder_keys_cost_linear_time(self):
        """Each placeholder key asks keyed_value; its look back stops 160 characters before the value."""
        unit = f"{DASHES}BEGIN PRIVATE KEY{DASHES}\n/fake/key/here\n{DASHES}END PRIVATE KEY{DASHES}\n"
        assert_linear(self, lambda t: detect.scan(t, enabled={"private-key"}, channel="tool"),
                      lambda n: (unit * (n // len(unit) + 1))[:n], 400_000)

    def test_a_piece_reads_the_begin_line_before_it(self):
        """keyed_value reads back to the last BEGIN line in 160 characters and asks whether key material follows it:
        a body right after it or after a blank line is a key; prose or a far BEGIN line is not."""
        k = FULL.rstrip("\n")
        head = k.split("\n")[0]
        body = k[len(head) + 1:]
        for mid, want in (("\n", True), ("", True), ("\n   \n", True), ("\nnote: ", False),
                          ("\n\nThe key below is old.\n\n", False), ("\n" + "x" * 200 + "\n", False)):
            t = head + mid + body
            with self.subTest(mid=mid[:12]):
                self.assertEqual(PM.keyed_value(t, len(head) + len(mid), len(t)), want)


class Issue256Tests(unittest.TestCase):
    """#256: a private key as a JSON list, one string per line. Layout lines puts each item of a list in a record of its
    own, and layout json ends a key with its string, so no scan read the key; next masked at most the BEGIN line and
    the lines that another rule took. findings_by_leaf now scans such a run of strings joined (leaves._key_lists)."""

    def keys(self) -> dict:
        """Real keys of each kind (real_keys), and the seeded ones of this file where a tool is absent."""
        ed = Round8Tests.ed25519(7)
        pk8 = f"{DASHES}BEGIN PRIVATE KEY{DASHES}\n{ed}\n{DASHES}END PRIVATE KEY{DASHES}\n"
        seeded = {"RSA seeded": FULL, "OpenSSH seeded": key(5), "PGP seeded": pgp(6), "PKCS#8 Ed25519 seeded": pk8}
        return {**seeded, **real()}

    def test_a_key_as_a_list_of_lines_is_masked_in_both_layouts(self):
        keys = self.keys()
        self.assertGreaterEqual(len(keys), 4)
        for name, k in keys.items():
            lines = k.strip().split("\n")
            body = [(i, ln) for i, ln in enumerate(lines) if ln and not ln.startswith(DASHES) and ":" not in ln]
            for where, obj, base, near in (
                    ("top", {"key": lines, "after": "ok"}, ("key",), ("after",)),
                    ("in a row", {"rows": [{"key": lines, "n": "ok"}]}, ("rows", 0, "key"), ("rows", 0, "n"))):
                paths = [x.path for x in L.json_text(obj)[1]]
                self.assertIn(near, paths)
                for layout in ("lines", "json"):
                    for channel in CHANNELS:
                        with self.subTest(key=name, where=where, layout=layout, channel=channel):
                            found = by_leaf(obj, channel, layout)
                            self.assertEqual(clear(lines[0], found.get(base + (0,), [])), [])
                            for i, ln in body:
                                got = found.get(base + (i,), [])
                                self.assertEqual(clear(ln, got), [], (i, ln))
                                # each part only where no finding of the string is: no character twice
                                self.assertEqual(sum(m.end - m.start for m in got), len(ln), (i, ln))
                            self.assertEqual(found.get(near, []), [])

    def test_a_key_list_with_no_end_item_is_masked_as_its_text(self):
        """A list cut before its END item, or after its first three items: the joined text holds a key body with no
        END line, which the base64 key rules read (private-key-der-base64, private-key-base64), not private-key. Gate B
        of #256: json left 1,528 of 1,592 body characters of a real RSA key clear, lines 64. Each string is masked at
        least where the joined text is; a real key whose body the text masks is masked whole. A PGP block or a seeded
        body with no END line is not a key in a text either (its structure is not read), so a list of it is not."""
        for name, k in self.keys().items():
            lines = k.strip().split("\n")
            for cut, items in (("no END", lines[:-1]), ("three items", lines[:3])):
                text = "\n".join(items)
                cov = {p for m in D.findings(text, channel="tool") if m.type == "SECRET" for p in range(m.start, m.end)}
                at, want = 0, []
                for i, ln in enumerate(items):
                    want.append((i, ln, {p - at for p in range(at, at + len(ln)) if p in cov}))
                    at += len(ln) + 1
                whole = name in real() and not name.startswith("PGP")
                for layout in ("lines", "json"):
                    for channel in CHANNELS:
                        with self.subTest(key=name, cut=cut, layout=layout, channel=channel):
                            found = by_leaf({"key": items, "n": "ok"}, channel, layout)
                            for i, ln, w in want:
                                left = set(clear(ln, found.get(("key", i), [])))
                                self.assertEqual(left & w, set(), (i, ln))
                                if whole and i and len(ln) >= 40:
                                    self.assertEqual(left, set(), (i, ln))
                            self.assertEqual(found.get(("n",), []), [])

    def test_a_run_is_one_list_from_a_begin_line_alone_to_its_end_line(self):
        k = FULL.rstrip("\n").split("\n")
        cases = {"two lists": ({"a": ["x", k[0]], "b": k[1:]}, []),
                 "a word before": ({"a": ["x " + k[0]] + k[1:]}, []),
                 "after the END line": ({"a": k + ["note"]}, [len(k)]),
                 "two keys": ({"a": k + k}, [len(k), len(k)]),
                 "a number between": ({"a": [k[0], 7] + k[1:]}, []),
                 "two BEGIN lines": ({"a": [k[0]] + k}, [len(k)])}
        for name, (obj, want) in cases.items():
            with self.subTest(case=name):
                self.assertEqual([len(r) for r in L._key_runs(L.json_text(obj)[1])], want)

    def test_only_the_private_key_of_a_run_is_added(self):
        """The joined text is read for its key only: a password label and its value on two lines of the run are two
        strings, as before."""
        b, e = f"{DASHES}BEGIN PRIVATE KEY{DASHES}", f"{DASHES}END PRIVATE KEY{DASHES}"
        obj = {"a": [b, "password:", "Qx7Kp2Lm9Vw4", e]}
        for layout in ("lines", "json"):
            with self.subTest(layout=layout):
                self.assertEqual(by_leaf(obj, "tool", layout).get(("a", 2), []), [])

    @staticmethod
    def runs_of(n: int, other: int = 0) -> tuple:
        """n key lists (full RSA keys, one line per string) after `other` lists of two words, a password field, and
        the strings."""
        obj: dict = {f"o{i}": ["one", "two"] for i in range(other)}
        obj.update({f"k{i}": key(30 + i, "RSA PRIVATE KEY").strip().split("\n") for i in range(n)})
        obj["pw"] = "password=" + PASSWORD
        return obj, L.json_text(obj)[1]

    def test_a_deadline_that_passes_while_the_runs_are_found_stops_the_scan(self):
        """A step clock (no wall time): the deadline passes at the first string _key_runs looks at. The scan stops
        within 256 strings, keeps the findings of the steps before and names as read only strings in no key list."""
        from maisecrets.detection import deadline
        long = {"k0": [f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}"] + ["QUJD" * 16] * 1000, "pw": "password=" + PASSWORD}
        calls, real_alone, real_passed = [], PM.header_alone, deadline.passed

        def alone(v):
            calls.append(1)
            return real_alone(v)
        for (case, obj), layout in itertools.product((("many lists", self.runs_of(1, 1000)[0]), ("a long list", long)),
                                                     ("lines", "json")):
            calls.clear()
            with self.subTest(case=case, layout=layout), mock.patch.object(PM, "header_alone", alone), \
                    mock.patch.object(deadline, "passed", lambda d=None: bool(calls) or real_passed(d)):
                with self.assertRaises(deadline.ScanIncomplete) as got:
                    L.findings_by_leaf(D, obj, channel="tool", layout=layout, deadline=10 ** 9)
                self.assertLessEqual(len(calls), 300, "the strings after the deadline were looked at")
                self.assertTrue([x for x, m in got.exception.findings if x and x.path == ("pw",)], "the findings stay")
                self.assertFalse([x for x in got.exception.read if x.path[0].startswith("k")])

    def test_a_deadline_that_passes_after_a_run_stops_before_the_next_join(self):
        """The deadline passes once the first run is scanned and placed: no later run is joined or scanned, the
        parts of the first stay, and its strings are read whole, the strings of the later runs not."""
        from maisecrets.detection import deadline
        obj, every = self.runs_of(5)
        placed, joins, real_merged, real_passed = [], [], L._merged, deadline.passed
        real_findings = Detector.findings

        def merged(spans):
            placed.append(1)
            return real_merged(spans)

        def findings(self_, text, *a, **kw):
            if placed:
                joins.append(text[:40])
            return real_findings(self_, text, *a, **kw)
        for layout in ("lines", "json"):
            placed.clear(), joins.clear()
            with self.subTest(layout=layout), mock.patch.object(L, "_merged", merged), \
                    mock.patch.object(Detector, "findings", findings), \
                    mock.patch.object(deadline, "passed", lambda d=None: bool(placed) or real_passed(d)):
                with self.assertRaises(deadline.ScanIncomplete) as got:
                    L.findings_by_leaf(D, obj, channel="tool", layout=layout, deadline=10 ** 9)
                self.assertEqual([j for j in joins if j.startswith(DASHES + "BEGIN")], [])
                # the strings after the first two of a list: only _key_lists reads a key there (json reads the first)
                lists = {x.path[0] for x, m in got.exception.findings
                         if x is not None and m.kind == "private-key" and x.path[-1] >= 2}
                self.assertEqual(lists, {"k0"})
                read = {x.path for x in got.exception.read}
                self.assertTrue({x.path for x in every if x.path[0] == "k0"} <= read)
                self.assertFalse([p for p in read if p[0] in ("k1", "k2", "k3", "k4")])

    def test_a_deadline_in_the_late_step_leaves_the_strings_of_a_key_list_unread(self):
        """A step before _key_lists that stops at its deadline names its strings as read: those of a key list are not
        read whole yet, since their key comes in _key_lists."""
        from maisecrets.detection import deadline
        obj, every = self.runs_of(2, 3)

        def late(detector, found, every, *a, **kw):
            raise deadline.ScanIncomplete(found, "deadline", list(every))
        for layout in ("lines", "json"):
            with self.subTest(layout=layout), mock.patch.object(L, "_late_last", late):
                with self.assertRaises(deadline.ScanIncomplete) as got:
                    L.findings_by_leaf(D, obj, channel="tool", layout=layout, deadline=10 ** 9)
                read = {x.path[0] for x in got.exception.read}
                self.assertEqual(read & {"k0", "k1"}, set())
                self.assertTrue({"o0", "pw"} <= read)

    def test_the_parts_of_many_findings_in_one_run_cost_linear_time(self):
        """A run of n strings whose joined text holds n findings, and one string with n spans that n findings cross:
        each string reads only the findings over it (a cursor), and the spans of a string are merged once."""
        class Fake:   # a detector that gives one private-key finding per line of the joined text, or per 8 characters
            def __init__(self, step):
                self.step = step

            def findings(self, text, channel="tool", **kw):
                if self.step:
                    return [core.Match("private-key", "SECRET", text[i:i + 8], i, min(i + 8, len(text)))
                            for i in range(0, len(text), self.step)]
                out, at = [], 0
                for ln in text.split("\n"):
                    out.append(core.Match("private-key", "SECRET", ln, at, at + len(ln)))
                    at += len(ln) + 1
                return out
        head = f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}"

        def many_lines(n):
            every = L.json_text({"a": [head] + ["QUJD" * 4] * n})[1]
            return Fake(0), [], every

        def many_spans(n):
            every = L.json_text({"a": [head, "QUJD" * (n // 4)]})[1]
            long = every[1]
            found = [(long, core.Match("email", "EMAIL", "x", i, i + 2)) for i in range(0, len(long.value), 4)]
            return Fake(8), found, every
        for name, make in (("many lines", many_lines), ("many spans", many_spans)):
            with self.subTest(case=name):
                assert_linear(self, lambda a: L._key_lists(a[0], a[1], a[2], "tool", {}), make, 40_000)

    def test_a_list_of_strings_with_no_key_gives_nothing_new(self):
        obj = {"a": [f"{DASHES}BEGIN PRIVATE KEY{DASHES}", "your key here", f"{DASHES}END PRIVATE KEY{DASHES}"]}
        for layout in ("lines", "json"):
            with self.subTest(layout=layout):
                self.assertEqual(by_leaf(obj, "tool", layout).get(("a", 1), []), [])


if __name__ == "__main__":
    unittest.main()
