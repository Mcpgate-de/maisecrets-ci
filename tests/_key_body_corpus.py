"""The corpus of the base comparison of #236: texts and objects with key bodies, passwords, labels, fields and a rule
of your own, and the full (string, start, end, rule, type) tuples that each public entry point gives for them:
findings() with and without field metadata, Detector.findings_with(), and leaves.findings_by_leaf() in the layouts
lines and json and with a label function, in both channels.

tests/data/private_key_body_base.json holds the tuples of the base, origin/next at 118622a1, before the rule
private-key-der-base64. test_private_key_body_add_only.BaseSnapshotTests compares the tree with it: every base tuple
stays, and each new tuple is a part of a key. Every key is built at run time from parts; the snapshot holds offsets
and rule ids only, no value.

Write the snapshot of a tree (a `git archive` of the base in a temp dir):
    python3 tests/_key_body_corpus.py <tree> tests/data/private_key_body_base.json
"""
from __future__ import annotations

import base64
import json
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = "118622a1"
SNAPSHOT = os.path.join(HERE, "data", "private_key_body_base.json")
SUFFIX = "!Kx7" + "mQ2vLp9a" + "Zt4"   # 12 characters after a key line inside a password: never a key character


def _detectors():
    from maisecrets.detection import Active, Detector, Host, NO_REFERENCES, Sources, user_rule
    from test_private_key_body import lines_of, synthetic

    def mk(rules):
        class Given(Sources):
            def user_rules(self):
                return rules
        return Detector(regions=Active(regions=("generic", "de"), languages=("en", "de"), source="t"),
                        sources=Given(), references=NO_REFERENCES, host=Host(user="t", year=2026))
    line3 = lines_of(synthetic(random.Random(405))["rsa-pkcs8"])[2]
    own = user_rule("line-three", "SECRET", "(" + re.escape(line3) + ")", secret_group=1)
    return {"plain": mk([]), "own rule": mk([own])}


def _parts():
    from test_private_key_body import DASHES, ED25519, V0, lines_of, oid, seq, synthetic, tlv
    r = random.Random(404)
    keys = synthetic(random.Random(405))
    rsa = lines_of(keys["rsa-pkcs8"])
    ec = lines_of(keys["ec-sec1"])
    ed = seq(V0, seq(oid(ED25519)), tlv(0x04, tlv(0x04, bytes(r.getrandbits(8) for _ in range(32)))))
    one = base64.b64encode(ed).decode()
    tok = "".join(r.choice("abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(40))
    return r, rsa, ec, one, tok, DASHES


def texts() -> dict:
    """name -> (text, fields or None)."""
    r, rsa, ec, one, tok, dashes = _parts()
    body = "\n".join(rsa)
    pw = rsa[0] + SUFFIX
    pieces = [f"password={tok}", f"X_PRIVATE_KEY_PEM={one}", f"private_key: {rsa[0]}", rsa[1], rsa[2], rsa[3][:20],
              f"{dashes}BEGIN PRIVATE KEY{dashes}", f"{dashes}END PRIVATE KEY{dashes}", f'secret="{one}{SUFFIX}"',
              "DONE", "APP_DEBUG=0", f"api_key={tok}", one, f"key={one}", f'"private_key": "{rsa[0]}\\n{rsa[1]}"',
              f"Authorization: Bearer {tok}", body, f"password: {pw}", pw, "\n".join(ec) + " # k"]
    out = {}
    for i in range(60):
        out[f"mixed {i}"] = ("\n".join(r.choice(pieces) for _ in range(r.randint(2, 7))) + "\n", None)
    for name in (("password",), ("db", "password"), ("users", "0", "pass"), ("data", "key")):
        for k, value in (("pw", pw), ("one", one + SUFFIX), ("one bare", one), ("body", body)):
            out[f"field {'.'.join(name)} {k}"] = (value, [(0, len(value), name)])
    text = f"{one}{SUFFIX}\n{body}\n"
    out["field then key"] = (text, [(0, len(one) + len(SUFFIX), ("password",))])
    out["json key"] = ('{"k": "' + "\\n".join(rsa) + '", "password": "' + pw + '"}', None)
    return out


def objects() -> dict:
    r, rsa, ec, one, tok, dashes = _parts()
    body = "\n".join(rsa)
    pw = rsa[0] + SUFFIX
    return {
        "repeat pw": {"items": [{"password": pw, "note": pw}]},
        "repeat pw two records": [{"password": pw}, {"text": "it is " + pw}],
        "repeat line": {"password": rsa[0], "copy": rsa[0]},
        "repeat ec": {"password": ec[0] + SUFFIX, "tls_key": "\n".join(ec), "again": ec[0] + SUFFIX},
        "key field": {"private_key": body, "name": "x"},
        "key field escaped": {"private_key": "\\n".join(rsa)},
        "key twice": {"a": {"private_key": body}, "b": {"private_key": body}},
        "env one": {"env": f"X_PRIVATE_KEY_PEM={one}\nAPP_DEBUG=0"},
        "slack like": {"text": "password: " + pw, "blocks": [{"elements": [{"text": pw}]}]},
        "token": {"api_key": tok, "copy": tok, "body": body},
    }


def tuples(root: str | None = None) -> dict:
    """case -> sorted [string, start, end, rule, type] of the tree on sys.path."""
    from maisecrets.detection.leaves import findings_by_leaf
    out = {}
    for dn, det in _detectors().items():
        for tn, (text, fields) in texts().items():
            for ch in ("tool", "prompt"):
                runs = {"findings": lambda: det.findings(text, ch, fields=fields)}
                if fields is None:
                    runs["with"] = lambda: det.findings_with(text, ch).findings
                for rn, run in runs.items():
                    out[f"{dn}|{tn}|{ch}|{rn}"] = sorted(["", m.start, m.end, m.kind, m.type] for m in run())
        for on, obj in objects().items():
            for ch in ("tool", "prompt"):
                for lay in ("lines", "json", "label"):
                    kw = {"layout": "lines", "label": lambda p: "secret"} if lay == "label" else {"layout": lay}
                    out[f"{dn}|{on}|{ch}|leaf {lay}"] = sorted(
                        ["/".join(map(str, leaf.path)) if leaf is not None else "", m.start, m.end, m.kind, m.type]
                        for leaf, m in findings_by_leaf(det, obj, ch, **kw))
    return out


if __name__ == "__main__":
    tree, dest = os.path.abspath(sys.argv[1]), sys.argv[2]
    sys.path.insert(0, HERE)
    import _isolate  # noqa: F401  first: a temp vault home, never the real one
    sys.path.insert(0, tree)
    import maisecrets
    assert os.path.dirname(os.path.abspath(maisecrets.__file__)) == os.path.join(tree, "maisecrets"), maisecrets
    with open(dest, "w") as f:
        json.dump({"base": BASE, "cases": tuples()}, f, sort_keys=True, separators=(",", ":"))
        f.write("\n")
    print(dest)
