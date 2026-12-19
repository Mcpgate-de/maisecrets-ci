"""The corpus of the base comparison of #236: texts and objects with key bodies, passwords, labels, fields and a rule
of your own, and the full (string, start, end, rule, type) tuples that each public entry point gives for them:
findings() with and without field metadata, Detector.findings_with(), and leaves.findings_by_leaf() in the layouts
lines and json and with a label function, in both channels.

tests/data/private_key_body_base.json holds the tuples of the base, origin/next at 118622a1, before the rule
private-key-der-base64, with the commit, the SHA-256 of its `git archive` and the SHA-256 of the corpus inputs.
test_private_key_body_add_only.BaseSnapshotTests compares the tree with it: every base tuple stays, and each new tuple
is a part of a key. Every key is built at run time from parts; the snapshot holds offsets and rule ids only, no value.

Write the snapshot: the script makes the `git archive` of 118622a1 itself (in a temp dir), checks the commit, and
refuses a tree whose rules hold private-key-der-base64:
    python3 tests/_key_body_corpus.py <repository> tests/data/private_key_body_base.json
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = "118622a1"
SNAPSHOT = os.path.join(HERE, "data", "private_key_body_base.json")
SUFFIX = "!Kx7" + "mQ2vLp9a" + "Zt4"   # 12 characters after a key line inside a password: never a key character
RULE = "private-key-der-base64"
TEST_PATH = "tests/test_keys.py"


class Wrapper:
    """A detector of a caller that wraps one: findings() only, no _run (Gate B round 2 of #236)."""

    def __init__(self, inner):
        self.inner = inner

    def findings(self, *args, **kwargs):
        return self.inner.findings(*args, **kwargs)


def _detectors():
    from maisecrets.detection import Active, Detector, Host, NO_REFERENCES, Sources, user_rule
    from test_private_key_body import lines_of, synthetic

    def mk(rules):
        class Given(Sources):
            def user_rules(self):
                return rules
        det = Detector(regions=Active(regions=("generic", "de"), languages=("en", "de"), source="t"),
                       sources=Given(), references=NO_REFERENCES, host=Host(user="t", year=2026))
        det.corpus_rules = rules
        return det
    line3 = lines_of(synthetic(random.Random(405))["rsa-pkcs8"])[2]
    own = user_rule("line-three", "SECRET", "(" + re.escape(line3) + ")", secret_group=1)
    return {"plain": mk([]), "own rule": mk([own])}


NAME_A, NAME_B = "Mara" + " Lindqvist", "Ole" + " Brandt"   # synthetic names


def remote_texts() -> dict:
    """name -> text for findings_with() with a service whose answer the corpus gives (answer())."""
    r, rsa, ec, one, tok, dashes = _parts()
    body = "\n".join(rsa)
    return {
        "name then key line": f"{NAME_A} {one}\n",
        "name then body": f"{NAME_A} {body}\nthanks {NAME_B}\n",
        "env": f"X_PRIVATE_KEY_PEM={one}\nOWNER={NAME_A}\n",
        "json": '{"who": "' + NAME_A + '", "k": "' + "\\n".join(rsa) + '", "by": "' + NAME_B + '"}',
        "pem": f"{NAME_A}\n{dashes}BEGIN PRIVATE KEY{dashes}\n{body}\n{dashes}END PRIVATE KEY{dashes}\n{NAME_B}\n",
        "name then value": f"{NAME_A} {rsa[0]}{SUFFIX}\n",
    }


ANSWERS = ("overlap", "adjacent", "disjoint", "inside", "all")
# the field names of the caller for a service text: none, the whole text as the value of a password field, and the
# value after the first word as one (it changes the findings of "name then value", Gate A round 5, L1)
REMOTE_FIELDS = {"": lambda text: None, " password field": lambda text: [(0, len(text), ("password",))],
                 " password value": lambda text: [(text.index(" ") + 1, (text + "\n").index("\n", text.index(" ")),
                                                   ("password",))]}


def answer(kind: str, sent: str) -> list:
    """The entities a service gives for the text it got: built from the names in it, so base and head get the same
    spans (the filler keeps every offset). overlap: the first name to 25 characters past the next word; adjacent: the
    first name and the gap after it; disjoint: each name alone; inside: 15 characters of the word after the first
    name; all: these together, as far as they do not overlap each other."""
    a = sent.find(NAME_A)
    b = sent.find(NAME_B)
    nxt = a + len(NAME_A)
    while nxt < len(sent) and not (sent[nxt].isalnum() or sent[nxt] in "_+/"):   # the filler is a word too
        nxt += 1
    spans = {"overlap": [(a, min(len(sent), nxt + 25))], "adjacent": [(a, nxt)],
             "disjoint": [(a, a + len(NAME_A))] + ([(b, b + len(NAME_B))] if b >= 0 else []),
             "inside": [(nxt + 5, min(len(sent), nxt + 20))]}
    spans["all"] = spans["disjoint"] + spans["inside"]
    return [{"entity_group": "PER", "start": x, "end": y, "score": 0.99, "word": sent[x:y]}
            for x, y in spans[kind] if 0 <= x < y <= len(sent)]


def service(kind: str, sent: list):
    """A RemoteDetector whose requests never leave: each body goes to `sent`, and answer(kind) comes back."""
    from maisecrets.detection import remote as rm
    svc = rm.RemoteDetector("http://127.0.0.1:9/", timeout=30)

    def request(body, deadline, gate=None, skip=None):
        text = json.loads(body)["inputs"]
        sent.append(text)
        return json.dumps(answer(kind, text)).encode()
    svc._request = request
    return svc


def layer_rows(det, kind: str, ch: str, sent: list) -> list:
    """The hook layer (remote_layer._prepare) over all service texts as the strings of one result, with answer(kind)."""
    from unittest import mock
    from maisecrets import remote_layer
    texts = remote_texts()
    with mock.patch.object(remote_layer, "from_config", lambda *a, **k: (service(kind, sent), "")):
        lay = remote_layer._prepare({"remote_detector": {"url": "http://127.0.0.1:9/"}}, list(texts.values()),
                                    lambda t: det.findings(t, ch), kind="tool" if ch == "tool" else "prompt")
    return sorted([tn, m.start, m.end, m.kind, m.type] for tn, t in texts.items() for m in lay.found[t])


def config(det) -> dict:
    """What the corpus detector scans with, read from the detector."""
    act = det.regions()
    return {"regions": list(act.regions), "languages": list(act.languages), "host": [det.host.user, det.host.year],
            "rules": [[r.id, r.type, getattr(r.regex, "pattern", str(r.regex)), r.secret_group]
                      for r in det.corpus_rules]}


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
    """name -> (text, fields or None, path)."""
    r, rsa, ec, one, tok, dashes = _parts()
    body = "\n".join(rsa)
    pw = rsa[0] + SUFFIX
    pieces = [f"password={tok}", f"X_PRIVATE_KEY_PEM={one}", f"private_key: {rsa[0]}", rsa[1], rsa[2], rsa[3][:20],
              f"{dashes}BEGIN PRIVATE KEY{dashes}", f"{dashes}END PRIVATE KEY{dashes}", f'secret="{one}{SUFFIX}"',
              "DONE", "APP_DEBUG=0", f"api_key={tok}", one, f"key={one}", f'"private_key": "{rsa[0]}\\n{rsa[1]}"',
              f"Authorization: Bearer {tok}", body, f"password: {pw}", pw, "\n".join(ec) + " # k"]
    out = {}
    for i in range(60):
        out[f"mixed {i}"] = ("\n".join(r.choice(pieces) for _ in range(r.randint(2, 7))) + "\n", None, "")
    for name in (("password",), ("db", "password"), ("users", "0", "pass"), ("data", "key")):
        for k, value in (("pw", pw), ("one", one + SUFFIX), ("one bare", one), ("body", body)):
            out[f"field {'.'.join(name)} {k}"] = (value, [(0, len(value), name)], "")
    text = f"{one}{SUFFIX}\n{body}\n"
    out["field then key"] = (text, [(0, len(one) + len(SUFFIX), ("password",))], "")
    out["json key"] = ('{"k": "' + "\\n".join(rsa) + '", "password": "' + pw + '"}', None, "")
    # a label rule in test code is a fixture (core.is_fixture): its value is scanned again on its own (Gate B round 2)
    for path in (TEST_PATH, "src/app.py"):
        for k, t in (("pw one", f'password = "{one}"\n'), ("secret line", f'secret = "{rsa[0]}"\n'),
                     ("pw body", 'password = "' + "\\n".join(rsa) + '"\n'), ("key glued", f'api_key = "{rsa[0]}xyz"\n'),
                     ("token", f'token = "{tok}"\n')):
            out[f"path {path} {k}"] = (t, None, path)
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


RUNS = ("findings", "with", "leaf lines", "leaf json", "leaf label", "wrapper leaf lines", "wrapper leaf json",
        "with remote", "layer")


def corpus_digest() -> str:
    """SHA-256 of the corpus inputs: the texts, their fields and paths, the objects in their field order, the service
    texts and answers, the config of each detector and the runs. No key is sorted: the order of a record's fields
    changes what a scan reads."""
    doc = [["texts", texts()], ["objects", objects()], ["remote", remote_texts()],
           ["remote fields", {k: f("t" * 4 + " " + "t" * 4) for k, f in REMOTE_FIELDS.items()}],
           ["answers", {k: {t: answer(k, v) for t, v in remote_texts().items()} for k in ANSWERS}],
           ["detectors", {n: config(d) for n, d in _detectors().items()}], ["runs", RUNS]]
    return hashlib.sha256(json.dumps(doc, ensure_ascii=False).encode()).hexdigest()


def tuples() -> dict:
    """case -> sorted [string, start, end, rule, type] of the tree on sys.path."""
    from maisecrets.detection.leaves import findings_by_leaf

    def leaf_rows(det, obj, ch, kw):
        return sorted(["/".join(map(str, leaf.path)) if leaf is not None else "", m.start, m.end, m.kind, m.type]
                      for leaf, m in findings_by_leaf(det, obj, ch, **kw))
    out = {}
    for dn, det in _detectors().items():
        for tn, (text, fields, path) in texts().items():
            for ch in ("tool", "prompt"):
                runs = {"findings": lambda: det.findings(text, ch, path, fields=fields),
                        "with": lambda: det.findings_with(text, ch, path, fields=fields).findings}
                for rn, run in runs.items():
                    out[f"{dn}|{tn}|{ch}|{rn}"] = sorted(["", m.start, m.end, m.kind, m.type] for m in run())
        for tn, text in remote_texts().items():
            for ch in ("tool", "prompt"):
                for kind in ANSWERS:
                    for fn, fields in REMOTE_FIELDS.items():
                        found = det.findings_with(text, ch, remote=service(kind, []), fields=fields(text)).findings
                        out[f"{dn}|remote {tn} {kind}{fn}|{ch}|with remote"] = sorted(
                            ["", m.start, m.end, m.kind, m.type] for m in found)
        for ch in ("tool", "prompt"):
            for kind in ANSWERS:
                out[f"{dn}|layer {kind}|{ch}|layer"] = layer_rows(det, kind, ch, [])
        for on, obj in objects().items():
            for ch in ("tool", "prompt"):
                for lay in ("lines", "json", "label"):
                    kw = {"layout": "lines", "label": lambda p: "secret"} if lay == "label" else {"layout": lay}
                    out[f"{dn}|{on}|{ch}|leaf {lay}"] = leaf_rows(det, obj, ch, kw)
                if dn == "plain":
                    for lay in ("lines", "json"):
                        out[f"{dn}|{on}|{ch}|wrapper leaf {lay}"] = leaf_rows(Wrapper(det), obj, ch, {"layout": lay})
    return out


def archive(repo: str, rev: str) -> tuple:
    """(commit, SHA-256 of `git archive <commit>`, the archive bytes)."""
    commit = subprocess.run(["git", "-C", repo, "rev-parse", "--verify", rev + "^{commit}"], capture_output=True,
                            text=True, check=True).stdout.strip()
    data = subprocess.run(["git", "-C", repo, "archive", commit], capture_output=True, check=True).stdout
    return commit, hashlib.sha256(data).hexdigest(), data


if __name__ == "__main__":
    repo, dest = os.path.abspath(sys.argv[1]), sys.argv[2]
    commit, digest, data = archive(repo, BASE)
    assert commit.startswith(BASE), commit
    sys.path.insert(0, HERE)
    import _isolate  # noqa: F401  first: a temp vault home, never the real one
    tree = tempfile.mkdtemp(prefix="key-body-base-")
    try:
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            tar.extractall(tree)
        sys.path.insert(0, tree)
        import maisecrets
        assert os.path.dirname(os.path.abspath(maisecrets.__file__)) == os.path.join(tree, "maisecrets"), maisecrets
        from maisecrets.detection import own_rules
        assert not [d for d in own_rules.OWN_RULES if d["id"] == RULE], "the tree has the new rule: no base"
        cases, inputs = tuples(), corpus_digest()
    finally:
        shutil.rmtree(tree, ignore_errors=True)
    assert not [t for rows in cases.values() for t in rows if t[3] == RULE], "a base tuple of the new rule"
    with open(dest, "w") as f:
        json.dump({"base": BASE, "commit": commit, "archive_sha256": digest, "corpus_sha256": inputs,
                   "cases": cases}, f, sort_keys=True, separators=(",", ":"))
        f.write("\n")
    print(dest, commit, digest)
