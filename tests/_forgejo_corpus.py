"""Composite texts for #258: a Gitea or Forgejo value inside a password, a URL credential, an Authorization value, a
quoted value. tests/forgejo_base_spans.json holds the masked spans of the base for each text and the base's commit
(`source`), written by this module in a git-archive copy of that commit (`python3 tests/_forgejo_corpus.py
tests/forgejo_base_spans.json <commit>`), so the test compares with the base itself, not with the head without its
last step. Every value is built at run time from a seed.
"""
from __future__ import annotations

import base64
import itertools
import json
import os
import random
import sys

HEADS = ("password=", "password=abc.", 'password="abc ', "PASSWORD: x", "token: ", "secret=", "-p'",
         "https://user:", "https://user:abc!", "mysql://root:", '{"password": "', "key=", "Bearer ",
         "Authorization: token ", "Authorization: bEaReR abc.", "authorization: BASIC x", "client_secret=",
         "the password is ", "")
TAILS = ("", ".xyz", "!xyz", '"', "@example.com/db", "&x=1", "-tail", ". thanks", "\n")
CHANNELS = ("tool", "prompt")


def inner() -> list:
    r = random.Random(258)
    sec = "gt" + "o_" + base64.b32encode(r.getrandbits(256).to_bytes(32, "big")).decode().lower().rstrip("=")
    tok = r.getrandbits(160).to_bytes(20, "big").hex()
    return [sec, tok, "Access token was successfully created: " + tok,
            json.dumps({"sha1": tok, "token_last_eight": tok[-8:]}), f"FORGEJO_KEY={tok}", f"GITEA_PAT={tok}",
            f"CODEBERG_PAT: {tok}", f"forgejo_access_token={tok}", f"FORGEJO_PAT:\n      {tok}",
            json.dumps({"o": json.dumps({"FORGEJO_PAT": tok})})]


def texts() -> dict:
    """{key: text}; the key names the head, the inner value and the tail by their indexes."""
    return {f"{h}.{v}.{t}": HEADS[h] + val + TAILS[t]
            for (h, _), (v, val), (t, _) in itertools.product(enumerate(HEADS), enumerate(inner()), enumerate(TAILS))}


def merged(found) -> list:
    out: list = []
    for a, b in sorted((m.start, m.end) for m in found):
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return out


def spans(detect) -> dict:
    """{channel|key: merged masked spans of detect.scan}."""
    return {f"{ch}|{k}": merged(detect.scan(text, channel=ch)) for k, text in texts().items() for ch in CHANNELS}


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    sys.path.insert(0, os.path.dirname(here))
    sys.path.insert(0, here)
    import _isolate  # noqa: F401  a temp vault home
    from maisecrets import detect
    with open(sys.argv[1], "w", encoding="utf-8") as f:
        json.dump({"source": sys.argv[2], "spans": spans(detect)}, f, separators=(",", ":"), sort_keys=True)
        f.write("\n")
