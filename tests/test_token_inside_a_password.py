"""A token inside a longer password or URL credential (#262): the token rule took its span first, the wider password hit
was dropped, and the rest of the password stayed in the clear (`password=abc.<token>.xyz`: abc. and .xyz).

Run: python3 -m unittest tests.test_token_inside_a_password -v
Each token is generated at run time from its rule in rules/prefixes.txt, seeded by the rule id; no value sits in the
tree. The step only adds (maisecrets/detection/enclosing.py): each finding of before keeps its span, rule and type.
"""
from __future__ import annotations

import os
import random
import re
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one
from _timing import assert_linear  # noqa: E402

import measure_catalog_coverage as mcc  # noqa: E402
from maisecrets import detect  # noqa: E402
from maisecrets.detection import leaves  # noqa: E402

# a composite password, a URL credential, a quoted value: the token is a part of each value
TEMPLATES = ("password=abc.{t}.xyz", "password={t}!xyz", "password=abc.{t}", "https://user:{t}!xyz@example.com",
             'db_password: "x!{t}#y"', "PASSWORD='{t}~q'", '{{"password": "abc.{t}.xyz"}}',
             "postgres://app" + ":k.{t}.9@db.example.com:5432/app")
NEUTRAL = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def families() -> list:
    """(rule id, token) for each rule of prefixes.txt whose generated token the rule finds whole."""
    out = []
    for line in (detect.RULES_DIR / "prefixes.txt").read_text(encoding="utf-8").splitlines():
        rule = detect.prefix_line(line)
        if not rule:
            continue
        parts = line.split(None, 2)
        short = len(parts) == 3 and re.fullmatch(r"[A-Za-z0-9_.:/-]{4,}", parts[1])
        tok = mcc.new_secret(re.escape(parts[1]) + parts[2] if short else rule[1], random.Random(rule[0]))
        if tok and (rule[0], tok) in [(m.kind, m.value) for m in detect.scan(tok, channel="tool")]:
            out.append((rule[0], tok))
    return out


def masked(found) -> set:
    return {i for m in found for i in range(m.start, m.end)}


def runner_token() -> str:
    return "gl" + "rt-" + "Ab3dE5gH7jK9mN1pQ3sT5vX"


class TokenInsideAPasswordTests(unittest.TestCase):
    def test_the_issue_cases_mask_the_whole_password(self):
        toks = (runner_token(), "wh" + "sec_" + "Zq4Rt6Yu8Io0Pa2Sd4Fg6Hj8Kl",
                "cf" + "ut_" + "Mn2Bv4Cx6Za8Sd0Fg2Hj4Kl6Qw8Er0Ty2")
        for tok in toks:
            for text, value in ((f"password=abc.{tok}.xyz", f"abc.{tok}.xyz"), (f"password={tok}!xyz", f"{tok}!xyz"),
                                (f"https://user:{tok}!xyz@example.com", f"{tok}!xyz")):
                a = text.index(value)
                for ch in ("tool", "prompt"):
                    with self.subTest(text=text[:16], channel=ch):
                        got = detect.scan(text, channel=ch)
                        self.assertEqual(masked(got), set(range(a, a + len(value))))
                        # the token keeps its own hit: the step only adds
                        at = text.index(tok)
                        self.assertTrue(any(m.start == at and m.value.startswith(tok) for m in got))

    def test_every_prefix_family_masks_a_superset_of_a_neutral_value(self):
        fams = families()
        self.assertGreater(len(fams), 390)
        bad, compared = [], 0
        for rule_id, tok in fams:
            rng = random.Random("neutral " + rule_id)
            for tpl in TEMPLATES:
                text = tpl.format(t=tok)
                plain = tpl.format(t="".join(rng.choice(NEUTRAL) for _ in tok))
                for ch in ("tool", "prompt"):
                    got = detect.scan(text, channel=ch)
                    if rule_id not in [m.kind for m in got]:
                        continue   # the token's rule does not fire there (a / or @ in it ends the URL's user part)
                    compared += 1
                    lost = masked(detect.scan(plain, channel=ch)) - masked(got)
                    if lost:
                        bad.append((rule_id, tpl, ch, len(lost)))
        self.assertGreater(compared, 5000)
        self.assertFalse(bad, f"{len({b[0] for b in bad})} of {len(fams)} families leave a part in the clear: "
                              f"{bad[:5]}")

    def test_each_entry_point_masks_the_whole_password(self):
        tok = runner_token()
        value = f"abc.{tok}.xyz"
        whole = set(range(len(value)))
        det = detect.Detector()
        for ch in ("tool", "prompt"):
            with self.subTest(channel=ch):
                text = "password=" + value
                body = set(range(9, len(text)))
                self.assertEqual(masked(detect.findings(text, ch)), body)
                self.assertEqual(masked(det.findings(text, ch)), body)
                self.assertEqual(masked(det.findings_with(text, ch).findings), body)
                self.assertEqual(masked(detect.scan(value, channel=ch, fields=[(0, len(value), ("password",))])), whole)
                self.assertEqual(masked(detect.findings(value, ch, fields=[(0, len(value), ("password",))])), whole)
                self.assertEqual(masked(det.findings_with(value, ch, fields=[(0, len(value), ("password",))]).findings),
                                 whole)
                for layout in ("lines", "json"):
                    got = leaves.findings_by_leaf(det, {"db": {"password": value}}, ch, layout=layout)
                    self.assertEqual(masked(m for _leaf, m in got), whole, layout)

    def test_a_finding_of_before_keeps_its_span_rule_and_type(self):
        tok = runner_token()
        for text in (f"password=abc.{tok}.xyz", f"https://user:{tok}!xyz@example.com"):
            a = text.index(tok)
            for ch in ("tool", "prompt"):
                got = [(m.kind, m.type, m.start) for m in detect.scan(text, channel=ch)]
                self.assertIn(("gitlab-runner-token", "SECRET", a), got)

    def test_a_token_without_a_wider_credential_adds_nothing(self):
        # an address around a token is no credential: only a SECRET hit around it adds its parts
        tok = runner_token()
        for text in (f"password={tok}", f"see {tok}!", f"the runner {tok}.xyz is gone", f'token: "{tok}"',
                     f"https://example.com/x/{tok}/y", f"{tok}!xyz", f"mail.{tok}@demo-firma.de"):
            for ch in ("tool", "prompt"):
                with self.subTest(text=text[:12], channel=ch):
                    got = detect.scan(text, channel=ch)
                    self.assertEqual([m.kind for m in got], ["gitlab-runner-token"])

    def test_an_allowed_wider_value_stays_text(self):
        from maisecrets.detection import Sources
        tok = runner_token()
        value = f"abc.{tok}.xyz"

        class Allow(Sources):
            def allow_list(self):
                return frozenset({value}), frozenset()
        det = detect.Detector(sources=Allow())
        got = det.findings("password=" + value, "tool")
        self.assertEqual([m.kind for m in got], ["gitlab-runner-token"])

    def test_a_deadline_keeps_the_findings_of_before(self):
        from maisecrets.detection import enclosing
        hits = detect.scan("x", channel="tool")
        ran = []
        self.assertIs(enclosing._guarded(hits, time.monotonic() - 1, lambda: ran.append(1)), hits)
        self.assertEqual(ran, [])   # past the deadline the step does not run

        def cut():
            raise detect.ScanIncomplete([])
        self.assertIs(enclosing._guarded(hits, time.monotonic() + 60, cut), hits)

    def test_the_cost_grows_linearly(self):
        tok = runner_token()
        # one long line of glued tokens in passwords, and many lines of them
        assert_linear(self, lambda t: detect.scan(t, channel="tool"),
                      lambda n: " ".join(f"pw{i}=a.{tok}.b" for i in range(n)), 1600)
        assert_linear(self, lambda t: detect.findings(t, "tool"),
                      lambda n: "\n".join(f"password=a.{tok}!{i}" for i in range(n)), 1600)
        assert_linear(self, lambda t: detect.scan(t, channel="prompt"),
                      lambda n: "x!" + "!".join(tok for _ in range(n)), 800)


if __name__ == "__main__":
    unittest.main()
