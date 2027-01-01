"""Two vendor formats the detector missed (2027-01-01): Netlify CLI and OAuth tokens (nfc_, nfo_; Netlify's token
format announcement) and the private lines of a PuTTY key file (.ppk, the PuTTY manual, appendix C).

Run: python3 -m unittest tests.test_netlify_putty_formats -v
Every value is built at run time from random bytes; no value sits in the tree.
"""
from __future__ import annotations

import base64
import os
import random
import string
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets.detection import core  # noqa: E402

_RND = random.Random(20270101)
_ALNUM = string.ascii_letters + string.digits


def _body(n: int) -> str:
    return "".join(_RND.choice(_ALNUM) for _ in range(n))


def _ppk(key_bytes: int, nl: str = "\n", encryption: str = "none") -> tuple:
    """(file text, private lines) of a synthetic PuTTY key file: random bytes, no real key."""
    b = base64.b64encode(bytes(_RND.randrange(256) for _ in range(key_bytes))).decode()
    lines = [b[i:i + 64] for i in range(0, len(b), 64)]
    pub = base64.b64encode(bytes(_RND.randrange(256) for _ in range(51))).decode()
    head = ["PuTTY-User-Key-File-" + "3: ssh-ed25519", "Encryption: " + encryption, "Comment: key-20270101",
            "Public-Lines: 1", pub, f"Private-Lines: {len(lines)}"]
    tail = ["Private-MAC: " + "".join(_RND.choice("0123456789abcdef") for _ in range(64))]
    return nl.join(head + lines + tail) + nl, nl.join(lines)


def _hits(text: str, channel: str = "tool") -> list:
    return [(m.kind, m.value) for m in core.scan(text, None, channel)]


class NetlifyTokens(unittest.TestCase):
    def test_a_cli_token_and_an_oauth_token_are_found_whole(self):
        for prefix, kind in (("nf" + "c_", "netlify-cli-token"), ("nf" + "o_", "netlify-oauth-access-token")):
            v = prefix + _body(36)
            for text in (f"token {v} ok", f"NETLIFY_AUTH_TOKEN={v}\n"):
                self.assertIn((kind, v), _hits(text), text)

    def test_a_short_or_hex_only_look_alike_is_no_hit(self):
        short = "nf" + "c_" + _body(20)
        hexonly = "nf" + "o_" + "".join(_RND.choice("0123456789abcdef") for _ in range(36))
        for v in (short, hexonly):
            self.assertFalse([k for k, _v in _hits(f"see {v} here") if k.startswith("netlify")], v)


class PuttyKeyFile(unittest.TestCase):
    def test_the_private_lines_are_one_hit_and_the_labels_stay(self):
        # every padding and every last line length: 33 to 102 bytes, and a last line of 4 padded characters (1201)
        for key_bytes in (*range(33, 103), 600, 1200, 1201, 1202):
            for nl in ("\n", "\r\n"):
                text, private = _ppk(key_bytes, nl)
                got = [v for k, v in _hits(text) if k == "putty-private-key"]
                self.assertEqual(got, [private], f"{key_bytes} bytes, {nl!r}")
                self.assertNotIn("Private-Lines", got[0])

    def test_an_indented_file_with_blanks_at_the_line_ends_is_found(self):
        text, private = _ppk(1201)
        for indent, blank, nl in (("  ", " ", "\n"), ("\t", "\t", "\r\n"), (" \t", " \t", "\n")):
            indented = nl.join(indent + x + blank for x in text.split("\n") if x) + nl
            got = [v for k, v in _hits(indented) if k == "putty-private-key"]
            self.assertEqual(got, [private.replace("\n", blank + nl + indent)], repr((indent, blank, nl)))

    def test_an_encrypted_file_is_found_too(self):
        text, private = _ppk(608, encryption="aes256-cbc")   # whole AES blocks of 16 bytes
        self.assertIn(("putty-private-key", private), _hits(text))

    def test_the_prompt_channel_finds_it(self):
        text, private = _ppk(600)
        self.assertIn(("putty-private-key", private), _hits(text, "prompt"))

    def test_the_label_in_prose_or_with_a_short_line_is_no_hit(self):
        for text in ("Private-Lines: 14\nthen the file goes on with text\n",
                     "Private-Lines: 1\nAAAAB3Nz\n",
                     "The field Private-Lines: 14 counts the base64 lines.\n"):
            self.assertFalse([k for k, _v in _hits(text) if k == "putty-private-key"], text)


if __name__ == "__main__":
    unittest.main()
