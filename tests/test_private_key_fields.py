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
import json
import os
import random
import re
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
CHANNELS = ("tool", "prompt")


def key(seed: int, kind: str = "OPENSSH PRIVATE KEY", size: int = 400) -> str:
    r = random.Random(seed)
    start = b"openssh-key-v1\x00" if kind.startswith("OPENSSH") else b"\x30\x82"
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


FULL = key(2, "RSA PRIVATE KEY")
CUT = key(1)[:120]           # the BEGIN line and 84 characters of the body, no END line
SHORT = key(1)[:60]          # the BEGIN line and 24 characters: fewer than the 64 the rule needs before an END
END_ONLY = f"{DASHES}END OPENSSH PRIVATE KEY{DASHES}"
PASSWORD = "Zq7Xw9" + "Hunter2x"   # built from parts: the repository scan reads literals
REDIS = "127.0.0.1:6379> AUTH " + PASSWORD
KEY_LINES = re.compile(r"(?:(?:\s|\\+[nrt])*[A-Za-z0-9+/=]{16,})*")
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
        for n_b, n_c in ((10, 30), (4, 40), (20, 8)):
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
                allowed.update(range(h.end(), KEY_LINES.match(text, h.end()).end()))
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


def key_clear(text: str, k: str, found: list) -> int:
    """The characters of the last copy of key k in text that no finding covers, white space left out."""
    cov = set()
    for m in found:
        cov.update(range(m.start, m.end))
    i = text.rindex(k)
    return sum(1 for j in range(i, i + len(k)) if j not in cov and not text[j].isspace())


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
        piece of its own after the `"` of its string, so its leaf gets it."""
        h = f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}"
        body13 = self.RSA.split("\n")[1][:13]
        vals = [h + "x", f"{DASHES}BEGIN PUBLIC KEY{DASHES}KEY{DASHES}" + self.RSA[:80] + "hello world",
                h + "\n" + body13 + " " + self.ENDL + h, '"' + h]
        for layout in ("lines", "json"):
            with self.subTest(layout=layout):
                found = [m for leaf, m in L.findings_by_leaf(D, {f"f{i}": v for i, v in enumerate(vals)},
                                                             channel="tool", layout=layout)
                         if leaf is not None and leaf.path == ("f2",)]
                self.assertEqual(clear(vals[2], found), [])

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
                self.assertEqual(clear(vals[i], found), [])

    def test_random_records_mask_every_full_key(self):
        """A findings()-level fuzz: records of cut keys, full keys (also escaped), quotes, breaks and words. Each
        full key is masked whole in its leaf (layouts lines and json), with fields= and in the joined text."""
        rsa, ec, enc = self.RSA, key(28, "EC PRIVATE KEY", 120), encrypted(29, 600)
        full = [ec.rstrip("\n"), enc.rstrip("\n"), ec.rstrip("\n").replace("\n", "\\n")]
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
            in_text = D.findings(text, channel="tool", fields=fields)
            for i, v in enumerate(vals):
                for k in full:
                    if k not in v:
                        continue
                    checked += 1
                    with self.subTest(vals=[x[:50] for x in vals], leaf=i, key=k[:30]):
                        for layout in ("lines", "json"):
                            self.assertEqual(key_clear(v, k, per.get((layout, f"f{i}"), [])), 0, layout)
                        at = sum(len(x) + 1 for x in vals[:i])
                        shifted = [m for m in in_text if m.end > at and m.start < at + len(v)]
                        cov = set()
                        for m in shifted:
                            cov.update(range(m.start - at, m.end - at))
                        j = v.rindex(k)
                        self.assertEqual([c for c in range(j, j + len(k)) if c not in cov and not v[c].isspace()],
                                         [], "fields")
        self.assertGreater(checked, 100)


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
        for name, unit in (("long bodies", long_body), ("short bodies", short_body), ("quoted", quoted)):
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

    def test_many_fields_after_one_key_cut_short_cost_linear_time(self):
        def make(n):
            obj = {"a": CUT}
            obj.update({f"k{i}": "hello" for i in range(max(2, n // 16))})
            obj["z"] = END_ONLY
            return obj
        assert_linear(self, lambda obj: L.findings_by_leaf(D, obj), make, 16 * 4000)


if __name__ == "__main__":
    unittest.main()
