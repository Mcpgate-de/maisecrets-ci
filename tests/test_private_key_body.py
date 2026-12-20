"""A private key body without its BEGIN line (#236).

Field case: a command printed some lines of an .env file; one line held the base64 body of an Ed25519 private key,
the value of X_PRIVATE_KEY_PEM, without the BEGIN line. No rule masked it.

Run: python3 -m unittest tests.test_private_key_body -v
Every key is made at run time: with the cryptography package a fresh key, and always a synthetic DER built from parts
(the structure of a key, seeded random bytes in it). No literal key sits in the tree.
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
from _timing import assert_linear  # noqa: E402

from maisecrets import detect  # noqa: E402

NEW_RULES = ("private-key-der-base64",)
DASHES = "-" * 5
B64 = string.ascii_letters + string.digits + "+/"
ESCAPES = ("\\n", "\\r")   # a JSON line break: no part of a key


def h(x: str) -> bytes:
    return bytes.fromhex(x)


def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + der_len(len(body)) + body


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, b"".join(parts))


def oid(x: str) -> bytes:
    return tlv(0x06, h(x))


V0, V1 = tlv(0x02, b"\x00"), tlv(0x02, b"\x01")
RSA, EC, ED25519, PBES2 = "2a864886f70d010101", "2a8648ce3d0201", "2b6570", "2a864886f70d01050d"
P256 = "2a8648ce3d030107"


def synthetic(r: random.Random) -> dict:
    """DER of each key form, built from parts: the structure of a key around random bytes, never a real key."""
    def rnd(n: int) -> bytes:
        return bytes(r.getrandbits(8) for _ in range(n))
    null = b"\x05\x00"
    return {
        "ed25519-pkcs8": seq(V0, seq(oid(ED25519)), tlv(0x04, tlv(0x04, rnd(32)))),
        "rsa-pkcs8": seq(V0, seq(oid(RSA), null), tlv(0x04, seq(V0, tlv(0x02, b"\x00" + rnd(256)), rnd(900)))),
        "rsa-pkcs1": seq(V0, tlv(0x02, b"\x00" + rnd(256)), tlv(0x02, b"\x01\x00\x01"), rnd(900)),
        "ec-sec1": seq(V1, tlv(0x04, rnd(32)), tlv(0xA0, oid(P256)), tlv(0xA1, tlv(0x03, b"\x00\x04" + rnd(64)))),
        "ec-pkcs8": seq(V0, seq(oid(EC), oid(P256)), tlv(0x04, seq(V1, tlv(0x04, rnd(32))))),
        "encrypted-pkcs8": seq(seq(oid(PBES2), seq(rnd(60))), tlv(0x04, rnd(1200))),
        "openssh": b"openssh-key-v1\x00" + rnd(380),
    }


def public(r: random.Random) -> dict:
    """A public key and a certificate of the same shapes: they stay text."""
    def rnd(n: int) -> bytes:
        return bytes(r.getrandbits(8) for _ in range(n))
    spki = seq(seq(oid(RSA), b"\x05\x00"), tlv(0x03, b"\x00" + seq(tlv(0x02, b"\x00" + rnd(256)))))
    tbs = seq(tlv(0xA0, tlv(0x02, b"\x02")), tlv(0x02, rnd(20)), seq(oid("2a8648ce3d040302")), rnd(300))
    return {"spki-rsa": spki, "spki-ed25519": seq(seq(oid(ED25519)), tlv(0x03, b"\x00" + rnd(32))),
            "certificate": seq(tbs, seq(oid("2a8648ce3d040302")), tlv(0x03, b"\x00" + rnd(70)))}


def generated() -> dict:
    """Fresh keys of the cryptography package, if it is there (CI has none: the synthetic forms then stand alone)."""
    try:
        from cryptography.hazmat.primitives import serialization as s
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
    except ImportError:
        return {}
    pk8, raw = s.PrivateFormat.PKCS8, s.Encoding.DER
    out = {"gen-ed25519": ed25519.Ed25519PrivateKey.generate().private_bytes(raw, pk8, s.NoEncryption()),
           "gen-ec": ec.generate_private_key(ec.SECP256R1()).private_bytes(raw, s.PrivateFormat.TraditionalOpenSSL,
                                                                           s.NoEncryption())}
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    out["gen-rsa-pkcs8"] = k.private_bytes(raw, pk8, s.NoEncryption())
    out["gen-rsa-pkcs1"] = k.private_bytes(raw, s.PrivateFormat.TraditionalOpenSSL, s.NoEncryption())
    return out


def lines_of(der: bytes, width: int = 64) -> list:
    b = base64.b64encode(der).decode()
    return [b[i:i + width] for i in range(0, len(b), width)]


def keys() -> dict:
    return {**synthetic(random.Random(236)), **generated()}


def secret_hits(text: str, channel: str = "tool") -> list:
    return [(m.kind, m.value) for m in detect.scan(text, channel=channel) if m.type == "SECRET"]


def covered(text: str, part: str, channel: str = "tool") -> bool:
    """Whether one SECRET hit covers the whole part."""
    a = text.index(part)
    return any(m.type == "SECRET" and m.start <= a and a + len(part) <= m.end
               for m in detect.scan(text, channel=channel))


def all_masked(text: str, part: str, channel: str = "tool") -> bool:
    """Whether SECRET hits cover every character of the part but white space and an escaped line break (one hit or
    several: the key rule adds the parts that an older hit leaves, maisecrets/detection/late_rules.py)."""
    a = text.index(part)
    got = set()
    for m in detect.scan(text, channel=channel):
        if m.type == "SECRET":
            got.update(range(m.start, m.end))
    return all(i in got for i in range(a, a + len(part))
               if not text[i].isspace() and text[i:i + 2] not in ESCAPES and text[i - 1:i + 1] not in ESCAPES)


class BodyWithoutHeaderTests(unittest.TestCase):
    def test_the_first_line_of_a_key_body_alone_is_a_secret(self):
        """The field case: a line of an .env file that holds the body of a key and nothing else."""
        for name, der in keys().items():
            first = lines_of(der)[0]
            for text in (f"APP_ENV=prod\n{first}\nAPP_DEBUG=0\n", f'  "{first}",\n', first):
                for channel in ("tool", "prompt"):
                    with self.subTest(key=name, text=text[:12], channel=channel):
                        self.assertIn(("private-key-der-base64", first), secret_hits(text, channel))

    def test_a_key_body_over_several_lines_is_one_secret_up_to_the_end_line(self):
        for name, der in keys().items():
            body = "\n".join(lines_of(der))
            if "\n" not in body:
                continue
            end = f"{DASHES}END PRIVATE KEY{DASHES}"
            for text in (f"{body}\n{end}\nnext=1\n", f"{body}\n", "\\n".join(lines_of(der))):
                with self.subTest(key=name, text=text[-12:]):
                    hits = secret_hits(text)
                    want = body if "\\n" not in text else text
                    self.assertIn(("private-key-der-base64", want), hits)

    def test_a_public_key_or_a_certificate_body_stays_text(self):
        for name, der in public(random.Random(237)).items():
            for width in (64, 76):
                body = "\n".join(lines_of(der, width))
                with self.subTest(shape=name, width=width):
                    self.assertFalse(any(k in NEW_RULES for k, _v in secret_hits(body + "\n")))

    def test_a_structure_that_is_no_private_key_stays_text(self):
        """Version 0 before a small number, an algorithm that is no key algorithm."""
        r = random.Random(240)

        def rnd(n: int) -> bytes:
            return bytes(r.getrandbits(8) for _ in range(n))
        sha256 = "608648016503040201"
        for name, der in (("small integers", seq(V0, tlv(0x02, b"\x05"), tlv(0x04, rnd(60)))),
                          ("digest algorithm", seq(V0, seq(oid(sha256)), tlv(0x04, rnd(60))))):
            v = base64.b64encode(der).decode()
            with self.subTest(shape=name):
                self.assertFalse(any(k in NEW_RULES for k, _v in secret_hits(v + "\n")))

    def test_a_key_with_more_bytes_glued_to_it_ends_where_its_structure_ends(self):
        """One policy for a key that ends inside a line, its first line too (M1 of Gate A round 4): the hit ends at the
        key end, and the bytes glued to it stay text."""
        r = random.Random(240)
        der = synthetic(random.Random(1))["ed25519-pkcs8"]
        need = -(-len(der) // 3) * 4
        for more in (30, 300, 3000):
            v = base64.b64encode(der + bytes(r.getrandbits(8) for _ in range(more))).decode()
            with self.subTest(more=more):
                self.assertEqual([(m.start, m.end) for m in detect.scan(v + "\n", channel="tool")
                                  if m.kind in NEW_RULES], [(0, need)])

    def test_random_base64_that_starts_as_der_stays_text(self):
        r = random.Random(238)
        for head in ("MIIE", "MIIB", "MC4C", "MHcC", "b3BlbnNzaC1rZXktdjE"):
            for _ in range(20):
                v = head + "".join(r.choice(B64) for _ in range(64 - len(head)))
                with self.subTest(v=v[:8]):
                    self.assertFalse(any(k in NEW_RULES for k, _v in secret_hits(v + "\n")))


def rnd_bytes(r: random.Random, n: int) -> bytes:
    return bytes(r.getrandbits(8) for _ in range(n))


def masked(text: str, rules=None) -> set:
    """The offsets that a SECRET hit covers (of the given rules only, or of all)."""
    out: set = set()
    for m in detect.scan(text, channel="tool", enabled=rules):
        if m.type == "SECRET":
            out.update(range(m.start, m.end))
    return out


class ReviewTests(unittest.TestCase):
    """The findings of the two review gates of #236."""

    def test_the_line_after_a_key_and_a_second_key_are_judged_on_their_own(self):
        ed = synthetic(random.Random(5))["ed25519-pkcs8"]
        ed2 = synthetic(random.Random(6))["ed25519-pkcs8"]
        a, b = base64.b64encode(ed).decode(), base64.b64encode(ed2).decode()
        self.assertEqual(secret_hits(f"{a}\nDONE\n"), [("private-key-der-base64", a)])
        self.assertEqual(secret_hits(f"{a}\n{b}\n"), [("private-key-der-base64", a), ("private-key-der-base64", b)])
        rsa = lines_of(synthetic(random.Random(7))["rsa-pkcs8"])
        text = "\n".join(rsa) + "\nDONE\n"
        self.assertEqual(secret_hits(text), [("private-key-der-base64", "\n".join(rsa))])
        cut = "\n".join(rsa[:3])   # a cut output: the short next line does not end the structure
        self.assertEqual(secret_hits(cut + "\nDONE\n"), [("private-key-der-base64", cut)])

    def test_a_body_wrapped_at_60_or_76_columns_is_one_secret(self):
        for width in (60, 76):
            for name, der in keys().items():
                body = "\n".join(lines_of(der, width))
                with self.subTest(key=name, width=width):
                    self.assertIn(body, [v for _k, v in secret_hits(body + "\nnext\n")])

    def test_escaped_line_breaks_and_a_dash_separator_keep_the_key(self):
        rsa = lines_of(synthetic(random.Random(8))["rsa-pkcs8"])
        begin = f"{DASHES}BEGIN PRIVATE KEY{DASHES}"
        unended = begin + "\\n" + "\\n".join(rsa[:3])   # no END line: the key rule takes the body after the banner
        self.assertTrue(covered('{"key": "' + unended + '"}', "\\n".join(rsa[:3])))
        self.assertTrue(all_masked('{"key": "' + "\\n".join(rsa) + '"}', "\\n".join(rsa)))
        self.assertTrue(covered("-----\n" + "\n".join(rsa) + "\n", "\n".join(rsa)))
        named = 'X_PRIVATE_KEY_PEM="' + "\\n".join(rsa) + '"'
        self.assertTrue(all_masked(named, "\\n".join(rsa)))

    def test_more_key_forms_are_secrets(self):
        r = random.Random(10)
        forms = {"multi-prime rsa": seq(V1, tlv(0x02, b"\x00" + rnd_bytes(r, 256)), rnd_bytes(r, 900))}
        for o in ("2a864886f70d010301", "2a8648ce3e0201", "608648016503040311", "608648016503040312",
                  "608648016503040313", "608648016503040401", "608648016503040402", "608648016503040403"):
            forms[o] = seq(V0, seq(oid(o)), tlv(0x04, rnd_bytes(r, 300)))
        forms["pbes1"] = seq(seq(oid("2a864886f70d010503"), seq(rnd_bytes(r, 14))), tlv(0x04, rnd_bytes(r, 600)))
        for name, der in forms.items():
            first = lines_of(der)[0]
            with self.subTest(form=name):
                self.assertIn(("private-key-der-base64", first), secret_hits(first + "\n"))

    def test_more_structures_that_are_no_key_stay_text(self):
        r = random.Random(11)
        pbkdf2 = "2a864886f70d01050c"
        sha256 = "608648016503040201"
        cases = {
            "pbkdf2 then octets": seq(seq(oid(pbkdf2), seq(rnd_bytes(r, 20))), tlv(0x04, rnd_bytes(r, 200))),
            "pbes2 then a bit string": seq(seq(oid(PBES2), seq(rnd_bytes(r, 20))), tlv(0x03, rnd_bytes(r, 200))),
            "pkcs8 key as a bit string": seq(V0, seq(oid(ED25519)), tlv(0x03, rnd_bytes(r, 300))),
            "sec1 with 10 key bytes": seq(V1, tlv(0x04, rnd_bytes(r, 10)), rnd_bytes(r, 120)),
            "sec1 with 100 key bytes": seq(V1, tlv(0x04, rnd_bytes(r, 100)), rnd_bytes(r, 60)),
            "digest algorithm": seq(V0, seq(oid(sha256)), tlv(0x04, rnd_bytes(r, 60))),
        }
        # a length in the long form for a short value, and one with a leading zero byte, are no DER
        body = V0 + seq(oid(ED25519)) + tlv(0x04, tlv(0x04, rnd_bytes(r, 32)))
        cases["length not minimal"] = b"\x30\x81" + bytes([len(body)]) + body
        long = V0 + seq(oid(RSA), b"\x05\x00") + tlv(0x04, rnd_bytes(r, 150))
        cases["length with a zero byte"] = b"\x30\x82\x00" + bytes([len(long)]) + long
        for name, der in cases.items():
            v = base64.b64encode(der).decode()
            with self.subTest(shape=name):
                self.assertFalse(any(k in NEW_RULES for k, _v in secret_hits(v + "\n")))

    def test_a_structure_shorter_than_a_key_line_and_a_line_inside_a_run_stay_text(self):
        r = random.Random(12)
        short = base64.b64encode(seq(V0, seq(oid(ED25519)), tlv(0x04, tlv(0x04, rnd_bytes(r, 19))))).decode()
        self.assertLess(len(short), 64)
        self.assertFalse(any(k in NEW_RULES for k, _v in secret_hits(short + "\n")))
        first = lines_of(synthetic(random.Random(13))["ed25519-pkcs8"])[0]
        self.assertFalse(any(k in NEW_RULES for k, _v in secret_hits("QUFB" + first + "\n")))

    def test_many_lines_that_start_as_der_scan_in_linear_time(self):
        """16,000 such lines took 61 s (1.1 s before the rule): each candidate walked the rest of the lines."""
        r = random.Random(15)
        line = "\n".join("MIIE" + "".join(r.choice(B64) for _ in range(60)) for _ in range(64)) + "\n"
        assert_linear(self, lambda t: detect.scan(t, enabled=set(NEW_RULES), channel="tool"),
                      lambda n: (line * (n // len(line) + 1))[:n], 4000 * 65)


if __name__ == "__main__":
    unittest.main()
