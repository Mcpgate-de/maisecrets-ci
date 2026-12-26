"""The cases of tests/test_crlf_next_baseline.py (#253): texts and records with each line end, and what the release
before this change masked in each (crlf_next_baseline.json). Synthetic values, built from parts at run time.

    python3 tests/crlf_cases.py <checkout> > tests/crlf_next_baseline.json

writes the file from a checkout of the release before (origin/next 8d845f94 for #253). Each case is read at each
entry point: scan(), findings() (also with fields=), findings_with(), and findings_by_leaf() in the layouts lines
and json (also with fields=) and with a label of the caller's, on both channels. A covered character is one inside
a finding; a record gives one set per string, by its place in the walk of json_text (the keys 1 and "1" stay apart)."""
from __future__ import annotations

import json
import random
import sys

ENDS = ("\n", "\r\n", "\r", "\r\r\n")
CH = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789" * 3 + "!#$%&*+-./:;=?@^_~ "
LABELS = ("password: ", "Passwort: ", "pwd=", "AUTH ", "secret: ", "token = ", "api_key: ", "DB_PASSWORD=",
          "requirepass ", "pass ", "IBAN: ", "Telefon: ", "email: ", "- password: ", "export TOKEN=",
          'password: "', 'token: "')
TAILS = ("user: alice", "", "# done", "host: db.internal", "x", "  next line")
KEYS = ("notes", "private_key", "body", "text", "config", "password", "token")
DOMAIN = "kruemel" + "werk-test.de"


def _value(rng: random.Random) -> str:
    k = rng.randrange(5)
    if k == 0:
        return "DE" + "".join(rng.choice("0123456789") for _ in range(20))
    if k == 1:
        return "0171 " + "".join(rng.choice("0123456789") for _ in range(7))
    if k == 2:
        return "lena.weber" + str(rng.randrange(100)) + "@" + DOMAIN
    return "".join(rng.choice(CH) for _ in range(rng.randint(8, 26))).strip() or "z"


def texts() -> list:
    """(id, text, key): a labelled value between two lines, with each line end; and the shapes of the reviews."""
    out = []
    rng = random.Random(253)
    for i in range(60):
        body = rng.choice(("", "x\n", "note:\n", "a: b\n")) + rng.choice(LABELS) + _value(rng) + "\n" + \
            rng.choice(TAILS)
        key = rng.choice(KEYS)
        for e in ENDS:
            out.append((f"fuzz{i}{e!r}", body.replace("\n", e), key))
        out.append((f"fuzz{i}mixed", body.replace("\n", "\r\n", 1), key))
    v = "Kd" + "Dv&~8LvsR"
    for lead in ('password: "', 'password="', 'token: "'):   # Gate A of #253: a quoted value over a lone CR
        out.append((f"quoted {lead}", lead + v + "\rExtra9!part" + '"', "notes"))
    return out


def records() -> list:
    """(id, object, layout): short values at a CRLF in the json layout (Gate B of #253), number keys, lists."""
    out = []
    rng = random.Random(2530)
    letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    for n in range(1, 9):
        v = "".join(rng.choice(letters) for _ in range(n))
        for t in ("{v}\r\n", "{v}\r", "\r\n{v}", "{v}\r\nmore", "{v}\n", "{v}\r\r\n", "a: b\r\npassword: {v}\r\n"):
            for key in ("password", "token", "notes"):
                for layout in ("json", "lines"):
                    out.append((f"short{n}{t!r}{key}{layout}", {"id": 1, key: t.format(v=v)}, layout))
    mail = "fake" + "user" + "@gm" + "ail.com"
    auth = "Kd" + "Dv&~8LvsR"
    for layout in ("json", "lines"):
        out.append((f"keys {layout}", {1: {"notes": "x\r\n " + mail}, "1": {"notes": "y\n " + mail + "\r\nAUTH " +
                                                                              auth + "\r\n"}, "2": ["a\rb " + mail]},
                    layout))
        out.append((f"list {layout}", [{"id": i, "notes": f"line {i}\r\nAUTH " + auth + f"{i}\r\nok"}
                                       for i in range(3)], layout))
    return out


def _spans(found) -> list:
    cover = sorted({i for m in found for i in range(m.start, m.end)})
    out = []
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
    for cid, text, key in texts():
        got = out.setdefault("text " + cid, {})
        for ch in ("tool", "prompt"):
            whole = [(0, len(text), (key,))]
            got[ch + " scan"] = _spans(detector.scan(text, channel=ch))
            got[ch] = _spans(detector.findings(text, channel=ch))
            got[ch + " fields"] = _spans(detector.findings(text, channel=ch, fields=whole))
            got[ch + " with"] = _spans(detector.findings_with(text, ch, fields=whole).findings)
        obj = {"a": "x", key: text}
        jtext = leaves.json_text(obj)[0]
        rows = [{"id": 1, key: text}]
        for ch in ("tool", "prompt"):
            for layout in ("lines", "json"):
                got[ch + " leaf " + layout] = _by_string(
                    leaves.findings_by_leaf(detector, obj, channel=ch, layout=layout), obj, leaves.json_text)
            got[ch + " leaf json fields"] = _by_string(leaves.findings_by_leaf(
                detector, obj, channel=ch, layout="json", fields=[(jtext.index(key) - 1, len(jtext) - 1, (key,))]),
                obj, leaves.json_text)
            got[ch + " leaf label"] = _by_string(leaves.findings_by_leaf(detector, rows, channel=ch,
                                                                         label=lambda p: str(p[-1])),
                                                 rows, leaves.json_text)
    for cid, obj, layout in records():
        got = out.setdefault("record " + cid, {})
        for ch in ("tool", "prompt"):
            got[ch] = _by_string(leaves.findings_by_leaf(detector, obj, channel=ch, layout=layout), obj,
                                 leaves.json_text)
    return out


def detector(module):
    return module.Detector(regions=module.Active(regions=("generic", "de"), languages=("en", "de"), source="crlf"),
                           sources=module.NO_SOURCES, references=module.NO_REFERENCES,
                           host=module.Host(user="", year=2026))


if __name__ == "__main__":
    sys.path.insert(0, sys.argv[1])   # before this directory: the checkout's maisecrets, the isolation of the tests
    import _isolate  # noqa: F401  a temp home and the locale of the tests, as test_crlf_next_baseline.py has them
    import maisecrets.detection as det
    from maisecrets.detection import leaves as lv
    assert det.__file__.startswith(sys.argv[1]), det.__file__
    json.dump(coverage(detector(det), lv), sys.stdout, sort_keys=True, separators=(",", ":"))
    sys.stdout.write("\n")
