"""Bodies that are no private key stay text for the rules of #236 (Gate A L1).

A CSR, a CRL, a PKCS#7 bundle, a public key, a certificate, an OpenSSH public key line, a JWT and random base64
hold base64 that can start like DER. The rule for a private key body without its BEGIN line adds no mask to any of
them: not to the body, not to its first line alone, not to the whole PEM block, and not to a value after `NAME=`.

Run: python3 -m unittest tests.test_private_key_body_negatives -v
With openssl and ssh-keygen on the PATH the test makes real files in a temp dir at run time. A synthetic DER
built from parts always runs too. No literal key or certificate sits in the tree.
"""
from __future__ import annotations

import base64
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_private_key_body import (  # noqa: E402  (its import of _isolate comes first)
    B64, NEW_RULES, P256, RSA, EC, V0, V1, lines_of, masked, oid, secret_hits, seq, tlv,
)

ALL = None


def rnd(r: random.Random, n: int) -> bytes:
    return bytes(r.getrandbits(8) for _ in range(n))


def name(cn: str) -> bytes:
    """An X.501 name with one common name."""
    return seq(tlv(0x31, seq(oid("550403"), tlv(0x0C, cn.encode()))))


def synthetic_public(r: random.Random) -> dict:
    """DER of each public form, built from parts: valid structure around seeded random bytes."""
    sha256_ecdsa, sha256_rsa = seq(oid("2a8648ce3d040302")), seq(oid("2a864886f70d01010b"), b"\x05\x00")
    spki_ec = seq(seq(oid(EC), oid(P256)), tlv(0x03, b"\x00\x04" + rnd(r, 64)))
    spki_rsa = seq(seq(oid(RSA), b"\x05\x00"),
                   tlv(0x03, b"\x00" + seq(tlv(0x02, b"\x00" + rnd(r, 256)), tlv(0x02, b"\x01\x00\x01"))))
    sig = tlv(0x03, b"\x00" + rnd(r, 256))
    t = tlv(0x17, b"261219000000Z")
    csr = seq(seq(V0, name("example.test"), spki_rsa, tlv(0xA0, b"")), sha256_rsa, sig)
    tbs = seq(tlv(0xA0, tlv(0x02, b"\x02")), tlv(0x02, rnd(r, 16)), sha256_rsa, name("example.test"),
              seq(t, t), name("example.test"), spki_rsa)
    cert = seq(tbs, sha256_rsa, sig)
    crl = seq(seq(V1, sha256_ecdsa, name("example.test"), t, t), sha256_ecdsa, tlv(0x03, b"\x00" + rnd(r, 70)))
    p7 = seq(oid("2a864886f70d010702"),
             tlv(0xA0, seq(V1, tlv(0x31, b""), seq(oid("2a864886f70d010701")), tlv(0xA0, cert), tlv(0x31, b""))))
    pkcs1_public = seq(tlv(0x02, b"\x00" + rnd(r, 256)), tlv(0x02, b"\x01\x00\x01"))   # RSAPublicKey: two INTEGERs
    return {"csr": csr, "certificate": cert, "crl": crl, "pkcs7": p7, "public key ec": spki_ec,
            "public key rsa": spki_rsa, "public key pkcs1": pkcs1_public}


def run(cmd: list, cwd: str) -> None:
    subprocess.run(cmd, cwd=cwd, check=True, capture_output=True, timeout=60)


def openssl_files(d: str) -> dict:
    """Real CSR, certificate, CRL, PKCS#7 and public keys from openssl, made in the temp dir d."""
    out = {}
    for alg, opt in (("rsa", ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]),
                     ("ec", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"]),
                     ("ed25519", ["-algorithm", "ED25519"])):
        k = f"{alg}.key"
        run(["openssl", "genpkey", *opt, "-out", k], d)
        run(["openssl", "req", "-new", "-key", k, "-subj", "/CN=example.test", "-out", f"{alg}.csr"], d)
        run(["openssl", "req", "-x509", "-key", k, "-subj", "/CN=example.test", "-days", "1",
             "-out", f"{alg}.crt"], d)
        run(["openssl", "pkey", "-in", k, "-pubout", "-out", f"{alg}.pub"], d)
        run(["openssl", "crl2pkcs7", "-nocrl", "-certfile", f"{alg}.crt", "-out", f"{alg}.p7"], d)
        for ext in ("csr", "crt", "pub", "p7"):
            out[f"{alg} {ext}"] = Path(d, f"{alg}.{ext}").read_text()
    Path(d, "ca.cnf").write_text("[ca]\ndefault_ca=c\n[c]\ndatabase=idx\ncrlnumber=num\n"
                                 "default_md=sha256\ndefault_crl_days=1\n")
    Path(d, "idx").write_text("")
    Path(d, "num").write_text("01\n")
    run(["openssl", "ca", "-config", "ca.cnf", "-gencrl", "-keyfile", "rsa.key", "-cert", "rsa.crt",
         "-out", "rsa.crl"], d)
    out["rsa crl"] = Path(d, "rsa.crl").read_text()
    return out


def keygen_lines(d: str) -> dict:
    """OpenSSH public key lines from ssh-keygen, made in the temp dir d (never the user's own key dir)."""
    out = {}
    for t, extra in (("ed25519", []), ("rsa", ["-b", "2048"]), ("ecdsa", ["-b", "256"])):
        f = os.path.join(d, f"id_{t}")
        run(["ssh-keygen", "-q", "-t", t, *extra, "-N", "", "-C", "tester@example.com", "-f", f], d)
        out[t] = Path(f + ".pub").read_text().strip()
    return out


def body(pem: str) -> list:
    return [ln for ln in pem.strip().splitlines() if not ln.startswith("-----")]


def forms(pem: str) -> dict:
    lines = body(pem)
    return {"block": pem, "body": "\n".join(lines) + "\n", "first line": lines[0] + "\n",
            "in json": json.dumps({"cert": pem}), "after a name": "TLS_CERT=" + "\n".join(lines) + "\nN=1\n"}


class NoPrivateKeyStaysTextTests(unittest.TestCase):
    def assert_text(self, text: str) -> None:
        self.assertEqual([k for k, _v in secret_hits(text) if k in NEW_RULES], [])
        older = {r.id for r in __import__("maisecrets").detect.rules()} - set(NEW_RULES)
        self.assertLessEqual(masked(text), masked(text, older))   # the new rules mask nothing more

    def test_synthetic_csr_crl_pkcs7_certificate_and_public_key_stay_text(self):
        for seed in range(3):
            for kind, der in synthetic_public(random.Random(300 + seed)).items():
                pem = "-----BEGIN X-----\n" + "\n".join(lines_of(der)) + "\n-----END X-----\n"
                for form, text in forms(pem).items():
                    with self.subTest(kind=kind, form=form, seed=seed):
                        self.assert_text(text)

    @unittest.skipUnless(shutil.which("openssl"), "openssl is not on the PATH")
    def test_openssl_csr_crl_pkcs7_certificate_and_public_key_stay_text(self):
        with tempfile.TemporaryDirectory() as d:
            files = openssl_files(d)
        self.assertEqual(len(files), 13)
        for kind, pem in files.items():
            for form, text in forms(pem).items():
                with self.subTest(kind=kind, form=form):
                    self.assert_text(text)

    @unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen is not on the PATH")
    def test_an_openssh_public_key_line_stays_text(self):
        with tempfile.TemporaryDirectory() as d:
            lines = keygen_lines(d)
        for t, line in lines.items():
            blob = line.split()[1]
            for form, text in (("line", line + "\n"), ("blob", blob + "\n"),
                               ("authorized_keys", 'from="10.0.0.1" ' + line + "\n")):
                with self.subTest(type=t, form=form):
                    self.assert_text(text)

    def test_a_synthetic_openssh_public_key_line_stays_text(self):
        r = random.Random(310)
        k = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + rnd(r, 32)
        self.assert_text("ssh-ed25519 " + base64.b64encode(k).decode() + " tester@example.com\n")

    def test_a_jwt_stays_text_for_the_private_key_rules(self):
        r = random.Random(311)

        def b64u(b: bytes) -> str:
            return base64.urlsafe_b64encode(b).decode().rstrip("=")
        head = b64u(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
        claims = b64u(json.dumps({"sub": "tester", "iat": 1766102400}).encode())
        jwt = ".".join((head, claims, b64u(rnd(r, 256))))
        for text in (jwt + "\n", "Authorization: Bearer " + jwt + "\n"):
            with self.subTest(text=text[:20]):
                self.assertEqual([k for k, _v in secret_hits(text) if k in NEW_RULES], [])

    def test_random_base64_stays_text_for_the_private_key_rules(self):
        r = random.Random(312)
        for n in (60, 64, 76, 400, 1600):
            for i in range(20):
                run_ = "".join(r.choice(B64) for _ in range(n))
                for text in (run_ + "\n", "\n".join(run_[j:j + 64] for j in range(0, n, 64)) + "\n",
                             "M" + "ABCDEFGHI"[i % 9] + run_ + "\n", "x=M" + "ABCDEFGHI"[i % 9] + run_ + "\n"):
                    with self.subTest(n=n, i=i):
                        self.assertEqual([k for k, _v in secret_hits(text) if k in NEW_RULES], [])


if __name__ == "__main__":
    unittest.main()
