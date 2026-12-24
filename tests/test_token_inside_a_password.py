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

# a composite password, a URL credential, a quoted value: the token is a part of each value; in quotes a comma, an @,
# an &, a colon or a blank inside the value does not end it; a scheme word in any case (a late rule) reads the value
TEMPLATES = ("password=abc.{t}.xyz", "password={t}!xyz", "password=abc.{t}", "https://user:{t}!xyz@example.com",
             'db_password: "x!{t}#y"', "PASSWORD='{t}~q'", '{{"password": "abc.{t}.xyz"}}',
             "postgres://app" + ":k.{t}.9@db.example.com:5432/app", 'password="{t},xyz"', 'password="{t}@xyz"',
             'password="{t}&xyz"', 'password="a:{t}"', 'password="{t} xyz"', "authorization: bearer abc.{t}.xyz")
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


def masked(found, text: str = "") -> set:
    """The masked characters; with `text`, without white space (a blank between two parts carries no value)."""
    return {i for m in found for i in range(m.start, m.end) if not (text and text[i].isspace())}


def runner_token() -> str:
    return "gl" + "rt-" + "Ab3dE5gH7jK9mN1pQ3sT5vX"


class _Recorder:
    """A name service that records what it was sent as filler (occupied and hide) and answers nothing."""
    format = "hf"

    def __init__(self, hide: bool):
        self.calls = []
        if not hide:
            self.ask = self._ask_old

    def ask(self, text, occupied, deadline=None, kind=None, cache=None, hide=()):
        self.calls.append((text, list(occupied), list(hide)))
        from maisecrets.detection.remote import RemoteStatus
        return [], RemoteStatus(format="hf", state="ok", checked_to=len(text), total=len(text))

    def _ask_old(self, text, occupied, deadline=None, kind=None, cache=None):
        return _Recorder.ask(self, text, occupied, deadline, kind, cache)


class TokenInsideAPasswordTests(unittest.TestCase):
    def test_the_issue_cases_mask_the_whole_password(self):
        toks = (runner_token(), "wh" + "sec_" + "Zq4Rt6Yu8Io0Pa2Sd4Fg6Hj8Kl",
                "cf" + "ut_" + "Mn2Bv4Cx6Za8Sd0Fg2Hj4Kl6Qw8Er0Ty2")
        for tok in toks:
            for text, value in ((f"password=abc.{tok}.xyz", f"abc.{tok}.xyz"), (f"password={tok}!xyz", f"{tok}!xyz"),
                                (f"https://user:{tok}!xyz@example.com", f"{tok}!xyz"),
                                (f'password="{tok},xyz"', f"{tok},xyz"), (f'password="a:{tok}"', f"a:{tok}"),
                                (f"Authorization: bEaReR abc.{tok}.xyz", f"abc.{tok}.xyz"),
                                (f"curl -H 'authorization: basic a.{tok}'", f"a.{tok}")):
                a = text.index(value)
                for ch in ("tool", "prompt"):
                    with self.subTest(text=text[:16], channel=ch):
                        got = detect.scan(text, channel=ch)
                        self.assertEqual(masked(got), set(range(a, a + len(value))))
                        self.assertEqual(masked(detect.findings(text, ch)), set(range(a, a + len(value))))
                        # the token keeps its own hit: the step only adds
                        at = text.index(tok)
                        self.assertTrue(any(m.start == at and m.value.startswith(tok) for m in got))

    def test_every_prefix_family_masks_a_superset_of_a_neutral_value(self):
        fams = families()
        self.assertGreater(len(fams), 390)
        bad, compared, skipped, whole = [], 0, [], 0
        for rule_id, tok in fams:
            rng = random.Random("neutral " + rule_id)
            for tpl in TEMPLATES:
                text = tpl.format(t=tok)
                plain = tpl.format(t="".join(rng.choice(NEUTRAL) for _ in tok))
                for ch in ("tool", "prompt"):
                    got = detect.scan(text, channel=ch)
                    if rule_id not in [m.kind for m in got]:
                        skipped.append((rule_id, tok))
                        continue
                    compared += 1
                    want = masked(detect.scan(plain, channel=ch), text)   # the same offsets: blanks of the text
                    a = tpl.index("{t}")
                    whole += set(range(a, a + len(tok))) <= want
                    lost = want - masked(got, text)
                    if lost:
                        bad.append((rule_id, tpl, ch, len(lost)))
        # a template is left out only where the token's own rule does not fire in it: a / : or @ in the token ends the
        # URL's user part, or the prefix rule reads no token there
        self.assertLess(len(skipped), compared // 20)
        # the neutral value is masked whole in nearly every case: the comparison is not empty
        self.assertGreater(whole, compared * 0.97)
        self.assertGreater(compared, len(fams) * len(TEMPLATES) * 2 - len(skipped) - 1)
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

    def test_the_name_service_never_sees_the_rest_of_the_password(self):
        tok = runner_token()
        text = f"password=abc.{tok}.xyz"
        det = detect.Detector()
        for hide in (True, False):
            for ch in ("tool", "prompt"):
                with self.subTest(hide=hide, channel=ch):
                    remote = _Recorder(hide)
                    got = det.findings_with(text, ch, remote=remote).findings
                    self.assertEqual(masked(got), set(range(9, len(text))))
                    self.assertEqual(len(remote.calls), 1)
                    _sent, occupied, hidden = remote.calls[0]
                    filler = {i for a, b in occupied + hidden for i in range(a, b)}
                    self.assertTrue(set(range(9, len(text))) <= filler, (occupied, hidden))

    def test_a_finding_of_before_keeps_its_span_rule_and_type(self):
        tok = runner_token()
        for text in (f"password=abc.{tok}.xyz", f"https://user:{tok}!xyz@example.com"):
            a = text.index(tok)
            for ch in ("tool", "prompt"):
                before = [m for m in detect.scan(text, channel=ch) if m.kind == "gitlab-runner-token"]
                self.assertEqual([(m.type, m.start) for m in before], [("SECRET", a)])
                b = before[0].end
                self.assertEqual(b, a + len(tok) + (4 if ".xyz" in text else 0))   # the rule takes .xyz too
                got = [(m.kind, m.type, m.start, m.end) for m in detect.findings(text, ch)]
                self.assertIn(("gitlab-runner-token", "SECRET", a, b), got)

    def test_a_token_without_a_wider_credential_adds_nothing(self):
        # an address around a token is no credential: only a credential rule's hit around it adds its parts
        tok = runner_token()
        for text in (f"password={tok}", f"see {tok}!", f"the runner {tok}.xyz is gone", f'token: "{tok}"',
                     f"https://example.com/x/{tok}/y", f"{tok}!xyz", f"login mail.{tok}@demo-firma.de"):
            for ch in ("tool", "prompt"):
                with self.subTest(text=text[:12], channel=ch):
                    got = detect.scan(text, channel=ch)
                    self.assertEqual([m.kind for m in got], ["gitlab-runner-token"])

    def test_a_shape_that_the_neutral_copy_makes_adds_nothing(self):
        from maisecrets.detection import Sources

        class Mine(Sources):
            def user_rules(self):
                return [detect.user_rule("build-tag", "SECRET", r"BUILD-[A-Z0-9]{8}"),
                        detect.user_rule("long-path", "SECRET", r"\b[A-Za-z0-9]{15}/[a-z]+")]
        det = detect.Detector(sources=Mine())
        # a key word: the window is scanned again; the copy reads 15 letters and digits before /docs
        text = "deploy key BUILD-" + "Q4X2Z3E6" + "N/docs"
        got = det.findings(text, "tool")
        self.assertEqual([m.kind for m in got], ["user:build-tag"])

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

    def test_a_wider_value_spreads_to_the_strings_that_hold_it(self):
        tok = runner_token()
        value = f"abc.{tok}!x9"
        det = detect.Detector()
        for layout in ("lines", "json"):
            got = leaves.findings_by_leaf(det, {"password": value, "other": value}, "tool", layout=layout)
            for path in (("password",), ("other",)):
                with self.subTest(layout=layout, path=path):
                    self.assertEqual(masked(m for leaf, m in got if leaf.path == path), set(range(len(value))))

    def test_a_string_gets_no_part_outside_the_wider_hit_that_holds_the_token(self):
        # a value with two tokens: only the rest of the one inside `token=` is added, nothing of the label before
        tok = runner_token()
        value = f"Authorization: Basic {tok} Done. token=_old{tok} next"
        rest = value.index("_old")
        for layout in ("lines", "json"):
            with self.subTest(layout=layout):
                got = [(m.kind, m.start, m.end) for _leaf, m in
                       leaves.findings_by_leaf(detect.Detector(), {"a": value}, "tool", layout=layout)]
                self.assertEqual(sorted(got), sorted([("auth-scheme", 21, 21 + len(tok)),
                                                      ("ds-keyword-equal-signs", rest, rest + 4),
                                                      ("gitlab-runner-token", rest + 4, rest + 4 + len(tok))]))

    def test_the_parts_of_a_field_carry_the_rule_of_the_field_label(self):
        # the copy is read with the caller's field name before it, once: the part is a hit of the label rule
        tok = runner_token()
        value = f"abc.{tok}"
        f = [(0, len(value), ("password",))]
        for got in (detect.scan(value, channel="tool", fields=f), detect.findings(value, "tool", fields=f),
                    detect.Detector().findings_with(value, "tool", fields=f).findings):
            self.assertEqual([(m.kind, m.start, m.end) for m in got],
                             [("ds-keyword-colon", 0, 4), ("gitlab-runner-token", 4, len(value))])

    def test_findings_by_leaf_asks_the_label_once_and_passes_only_the_callers_arguments(self):
        tok = runner_token()
        asked = []

        def label(path):
            asked.append(path)
            return "password"
        got = leaves.findings_by_leaf(detect.Detector(), {"a": f"abc.{tok}.xyz", "b": "plain"}, "tool", label=label)
        self.assertEqual(sorted(asked), [("a",), ("b",)])
        self.assertEqual(masked(m for leaf, m in got if leaf.path == ("a",)), set(range(len(tok) + 8)))

        class Narrow:   # a detector of the caller that takes no deadline
            def findings(self, text, channel):
                return detect.findings(text, channel)
        got = leaves.findings_by_leaf(Narrow(), {"password": f"abc.{tok}.xyz"}, "tool")
        self.assertEqual(masked(m for _leaf, m in got), set(range(len(tok) + 8)))

    def test_a_deadline_in_the_step_raises_with_the_findings_of_before(self):
        from unittest import mock
        from maisecrets.detection import enclosing
        tok = runner_token()
        text = f"password=abc.{tok}.xyz"
        before = [(m.kind, m.start, m.end) for m in detect.findings(text, "tool")
                  if m.kind == "gitlab-runner-token"]
        late = mock.Mock(monotonic=lambda: float("inf"))   # the step's clock: its deadline has passed
        with mock.patch.object(enclosing, "time", late):
            with self.assertRaises(detect.ScanIncomplete) as cut:
                detect.findings(text, "tool", deadline=time.monotonic() + 60)
            self.assertEqual([(m.kind, m.start, m.end) for m in cut.exception.findings], before)
            with self.assertRaises(detect.ScanIncomplete) as cut:
                leaves.findings_by_leaf(detect.Detector(), {"password": f"abc.{tok}.xyz", "n": "x"}, "tool",
                                        deadline=time.monotonic() + 60)
            self.assertEqual([m.kind for _leaf, m in cut.exception.findings], ["gitlab-runner-token"])
            self.assertNotIn(("password",), [x.path for x in cut.exception.read])
            # without a deadline nothing is cut
            self.assertEqual(masked(detect.findings(text, "tool")), set(range(9, len(text))))

    def test_the_cost_grows_linearly(self):
        tok = runner_token()
        # one long line of glued tokens in passwords, and many lines of them
        assert_linear(self, lambda t: detect.scan(t, channel="tool"),
                      lambda n: " ".join(f"pw{i}=a.{tok}.b" for i in range(n)), 1600)
        assert_linear(self, lambda t: detect.findings(t, "tool"),
                      lambda n: "\n".join(f"password=a.{tok}!{i}" for i in range(n)), 1600)
        assert_linear(self, lambda t: detect.scan(t, channel="prompt"),
                      lambda n: "x!" + "!".join(tok for _ in range(n)), 800)

    def test_the_step_alone_grows_linearly(self):
        # the step without the rule pass: a long line of token hits, a wider hit for each in the copy, many fields
        from maisecrets.detection import enclosing
        tok = runner_token()

        def make(n):
            unit = f"p=a.{tok}.b"
            step = len(unit) + 1
            text = " ".join(unit for _ in range(n))
            hits = [detect.Match("gitlab-runner-token", "SECRET", tok, i * step + 4, i * step + 4 + len(tok))
                    for i in range(n)]
            fields = [(i * step, i * step + len(unit), ("password",)) for i in range(n)]

            def rescan(copy, _fields):   # the wider hit of each token in the copy
                return [detect.Match("ds-keyword-equal-signs", "SECRET", copy[j + 2:j + len(unit)], j + 2,
                                     j + len(unit)) for j in (m.start() for m in re.finditer("p=", copy))
                        if j + len(unit) <= len(copy)]
            return text, hits, rescan, fields
        assert_linear(self, lambda args: enclosing.added(args[0], args[1], args[2], fields=args[3]), make, 4000)


if __name__ == "__main__":
    unittest.main()
