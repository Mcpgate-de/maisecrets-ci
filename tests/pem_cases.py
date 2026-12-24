"""The cases of tests/test_pem_next_baseline.py (#252): texts and records with keys cut short, full keys and other
blocks after a private header, and what the release before this change masked in each (pem_next_baseline.json).
Synthetic values: every key body is seeded random bytes after the first bytes of its kind, built at run time.

    python3 tests/pem_cases.py <checkout> > tests/pem_next_baseline.json

writes the file from a checkout of the release before (origin/next 8d845f94 for #252). Each text is read with
scan(), findings() (also with fields=: one field for the whole text, and one field per line), findings_with(), and
findings_by_leaf() in the layouts lines and json, on both channels; each record with findings_by_leaf() in both
layouts. The cases of exact() (round 12) must be masked exactly as the release before did, not only at
least. A covered character is one inside a finding; a record gives one set per string, by its place in the walk
of json_text."""
from __future__ import annotations

import base64
import hashlib
import json
import random
import sys
import textwrap

D5 = "-" * 5
STARTS = {"RSA PRIVATE KEY": "308204a4020100", "EC PRIVATE KEY": "30770201 01", "PRIVATE KEY": "308204bd020100300d",
          "ENCRYPTED PRIVATE KEY": "3082050c304e06092a864886f70d01050d", "PGP PRIVATE KEY BLOCK": "9501d80465000000 01",
          "OPENSSH PRIVATE KEY": "6f70656e7373682d6b65792d763100"}


def _body(kind: str, rng: random.Random, n: int, width: int = 64) -> str:
    raw = bytes.fromhex(STARTS[kind].replace(" ", "")) + rng.randbytes(n)
    return "\n".join(textwrap.wrap(base64.b64encode(raw).decode(), width))


def _key(kind: str, rng: random.Random, n: int = 300, width: int = 64) -> str:
    lead = "Version: test 1\n\n" if kind.startswith("PGP") else ""
    return f"{D5}BEGIN {kind}{D5}\n{lead}{_body(kind, rng, n, width)}\n{D5}END {kind}{D5}"


def _legacy(rng: random.Random) -> str:
    iv = "".join(rng.choice("0123456789ABCDEF") for _ in range(32))
    body = "\n".join(textwrap.wrap(base64.b64encode(rng.randbytes(600)).decode(), 64))
    return (f"{D5}BEGIN RSA PRIVATE KEY{D5}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,{iv}\n\n{body}\n"
            f"{D5}END RSA PRIVATE KEY{D5}")


def _noise(rng: random.Random) -> list:
    """Blocks that are no key body after a private header, and values of other rules."""
    dig = "\n".join(base64.b64encode(hashlib.sha512(rng.randbytes(8)).digest()).decode() for _ in range(3))
    cert = "\n".join(textwrap.wrap(base64.b64encode(bytes.fromhex("3082030b308201f3a003020102") +
                                                    rng.randbytes(300)).decode(), 64))
    ids = "\n".join("serverConfigurationModuleName00" + str(i) for i in range(3))
    k8s = ("apiVersion: v1\nkind: Secret\ndata:\n  tls.key: "
           + base64.b64encode(D5.encode() + b"BEGIN PRIVATE KEY" + D5.encode() + b"\n").decode())
    return [dig, cert, ids, k8s, "password: " + "Zq7Xw9" + "Hunter2x", "hello world", "BuildStatus"]


def texts() -> list:
    """(id, text): random joins of cut keys, full keys, headers, noise and separators; some as a JSON string."""
    rng = random.Random(252)
    out = []
    for i in range(48):
        kinds = list(STARTS)
        parts = []
        for _ in range(rng.randint(2, 5)):
            c = rng.randrange(6)
            kind = rng.choice(kinds)
            if c == 0:
                parts.append(_key(kind, rng)[:rng.randrange(40, 160)])
            elif c == 1:
                parts.append(_key(kind, rng, rng.randrange(60, 400), rng.choice((64, 64, 60, 76))))
            elif c == 2:
                parts.append(f"{D5}BEGIN {kind}{D5}")
            elif c == 3:
                parts.append(_legacy(rng))
            elif c == 4:
                parts.append(rng.choice(_noise(rng)))
            else:
                parts.append(f"{D5}END {kind}{D5}")
        text = rng.choice(("\n", "\n", "\r\n", " ", "")).join(parts)
        form = rng.randrange(5)
        if form == 0:
            text = json.dumps({"m": text})
        elif form == 1:
            text = text.replace("\n", "\\n")
        out.append((f"t{i}", text))
    return out


def records() -> list:
    """(id, object, layout): a key cut short in one field and full keys or noise in later ones."""
    rng = random.Random(2520)
    out = []
    for i in range(16):
        kinds = list(STARTS)
        obj = {}
        for j in range(rng.randint(2, 4)):
            c = rng.randrange(3)
            kind = rng.choice(kinds)
            obj[f"f{j}"] = (_key(kind, rng)[:rng.randrange(40, 160)] if c == 0 else _key(kind, rng) if c == 1
                            else rng.choice(_noise(rng)))
        for layout in ("lines", "json"):
            out.append((f"r{i} {layout}", obj, layout))
    return out


ARMOR = "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n\n"
NO_KEY = {"certificate": "3082030b308201f3a003020102021 4", "RSA public key": "30820122300d06092a864886f70d0101010500",
          "EC public key": "3059301306072a8648ce3d020106082a8648ce3d030107034200"}


def _looks_random(b64: str) -> bool:   # the rule of pem_matches._random, so the case takes the cipher path
    n = len(b64)
    return (sum(x.isupper() for x in b64) * 6 >= n and sum(x.islower() for x in b64) * 6 >= n
            and sum(x.isdigit() for x in b64) * 24 >= n)


def _der_end(rng: random.Random, size: int) -> str:
    """A 192-byte body behind encrypted armor that starts as a DER SEQUENCE (a SEQUENCE inside) of `size` bytes."""
    while True:
        raw = bytes([0x30, 0x81, size, 0x30]) + rng.randbytes(188)
        b64 = base64.b64encode(raw).decode()
        if _looks_random(b64[:64]):
            return "\n".join(textwrap.wrap(b64, 64))


def exact() -> list:
    """(id, text after a cut key): blocks that this change must mask exactly as the release before did, after a key
    cut short and encrypted armor (round 12 of the gates). Each is read in a text and in a later string of a record."""
    rng = random.Random(2521)
    cut = _key("RSA PRIVATE KEY", rng)[:120]
    head = f"{D5}BEGIN RSA PRIVATE KEY{D5}\n{ARMOR}"
    out = []
    for name, start in NO_KEY.items():
        raw = bytes.fromhex(start.replace(" ", ""))
        at = 2 if raw[1] < 0x80 else 2 + (raw[1] & 0x7F)
        size = raw[1] if raw[1] < 0x80 else int.from_bytes(raw[2:at], "big")
        raw += rng.randbytes(at + size - len(raw))   # the whole structure, as in a file
        for form, body in (("whole", raw), ("cut", raw[:len(raw) // 2])):
            lines = "\n".join(textwrap.wrap(base64.b64encode(body).decode(), 64))
            out.append((f"{name} {form}", cut, f"The {name}:\n{head}{lines}\nthanks"))
    for i in range(2):
        dig = "\n".join(base64.b64encode(hashlib.sha512(rng.randbytes(8)).digest()).decode() for _ in range(4))
        out.append((f"sha512 {i}", cut, f"Checksums:\n{head}{dig}\nthanks"))
    ids = ["".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") for _ in range(20))
           for _ in range(4)]
    out.append(("ids A, B, B", cut, f"The ids:\n{head}" + "\n".join([ids[0], ids[1], ids[1], ids[2], ids[3]])
                + "\n"))
    short = f"{D5}BEGIN PRIVATE KEY{D5} MIIEvQIBADANBgkqhkiG9w0BAQ EFAASCBKcwggSjAgEAAoIBAQC7 {D5}END PRIVATE KEY{D5}"
    out.append(("short example", cut, short))
    out.append(("DER to the last line", cut, f"{head}{_der_end(rng, 141)}"))   # 3 + 141: 3 lines of 48 bytes
    return out


def _spans(found) -> list:
    cover = sorted({i for m in found for i in range(m.start, m.end)})
    out: list = []
    for i in cover:
        if out and out[-1][1] == i:
            out[-1][1] = i + 1
        else:
            out.append([i, i + 1])
    return out


def _by_string(pairs, obj, json_text) -> dict:
    index = {leaf: i for i, leaf in enumerate(json_text(obj)[1])}
    got: dict = {}
    for leaf, m in pairs:
        if leaf is not None and leaf in index:
            got.setdefault(str(index[leaf]), []).append(m)
    return {k: _spans(v) for k, v in sorted(got.items())}


def coverage(detector, leaves) -> dict:
    """{case id: {entry point: covered spans}} of each case with this detector."""
    out: dict = {}
    for cid, text in texts():
        got = out.setdefault("text " + cid, {})
        whole = [(0, len(text), ("notes",))]
        per_line, at = [], 0   # one field per line: a key and a header in other fields
        for j, line in enumerate(text.split("\n")):
            if line:
                per_line.append((at, at + len(line), (f"f{j}",)))
            at += len(line) + 1
        obj = {"a": "x", "notes": text}
        for ch in ("tool", "prompt"):
            got[ch + " scan"] = _spans(detector.scan(text, channel=ch))
            got[ch] = _spans(detector.findings(text, channel=ch))
            got[ch + " fields"] = _spans(detector.findings(text, channel=ch, fields=whole))
            got[ch + " fields per line"] = _spans(detector.findings(text, channel=ch, fields=per_line))
            got[ch + " with"] = _spans(detector.findings_with(text, ch).findings)
            for layout in ("lines", "json"):
                got[ch + " leaf " + layout] = _by_string(
                    leaves.findings_by_leaf(detector, obj, channel=ch, layout=layout), obj, leaves.json_text)
    for cid, cut, block in exact():
        got = out.setdefault("exact " + cid, {})
        text = cut + "\n" + block
        obj = {"a": cut, "b": block}
        for ch in ("tool", "prompt"):
            got[ch] = _spans(detector.findings(text, channel=ch))
            got[ch + " with"] = _spans(detector.findings_with(text, ch).findings)
            for layout in ("lines", "json"):
                got[ch + " record " + layout] = _by_string(
                    leaves.findings_by_leaf(detector, obj, channel=ch, layout=layout), obj, leaves.json_text)
    for cid, obj, layout in records():
        got = out.setdefault("record " + cid, {})
        for ch in ("tool", "prompt"):
            got[ch] = _by_string(leaves.findings_by_leaf(detector, obj, channel=ch, layout=layout), obj,
                                 leaves.json_text)
    return out


def detector(module):
    return module.Detector(regions=module.Active(regions=("generic", "de"), languages=("en", "de"), source="pem"),
                           sources=module.NO_SOURCES, references=module.NO_REFERENCES,
                           host=module.Host(user="", year=2026))


if __name__ == "__main__":
    sys.path.insert(0, sys.argv[1])   # before this directory: the checkout's maisecrets, the isolation of the tests
    import _isolate  # noqa: F401  a temp home and the locale of the tests, as test_pem_next_baseline.py has them
    import maisecrets.detection as det
    from maisecrets.detection import leaves as lv
    assert det.__file__.startswith(sys.argv[1]), det.__file__
    json.dump(coverage(detector(det), lv), sys.stdout, sort_keys=True, separators=(",", ":"))
    sys.stdout.write("\n")
