"""A service-account secret of the mcpgate gateway (#269): svc_secret_ and secrets.token_urlsafe(32), 43 base64url
characters. The rule mcpgate-service-account-secret (rules/prefixes.txt) takes svc_secret_ and 40 or more token
characters, with no token character before the prefix.

Run: python3 -m unittest tests.test_mcpgate_service_account_secret -v
Every value is built at run time from parts; no secret shape sits in the tree.
"""
from __future__ import annotations

import os
import random
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import detect  # noqa: E402
from maisecrets.detection import leaves  # noqa: E402

RULE = "mcpgate-service-account-secret"
PREFIX = "svc_" + "secret_"
URLSAFE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
CHANNELS = ("prompt", "tool")


def tail(seed: int, n: int = 43, must: str = "") -> str:
    """n random base64url characters (the alphabet of token_urlsafe) with each character of `must` inside."""
    rng = random.Random(seed)
    chars = [rng.choice(URLSAFE) for _ in range(n)]
    for i, ch in enumerate(must):
        chars[3 + 2 * i] = ch
    return "".join(chars)


def secret(seed: int = 269, n: int = 43, must: str = "") -> str:
    return PREFIX + tail(seed, n, must)


def hits(text: str, channel: str) -> list[tuple[str, int, int]]:
    return [(m.kind, m.start, m.end) for m in detect.scan(text, channel=channel)]


class ServiceAccountSecretTests(unittest.TestCase):
    def test_the_rule_is_loaded(self):
        self.assertIn(RULE, [r.id for r in detect.rules()])

    def test_the_secret_is_found_whole_by_its_rule_in_each_context(self):
        tok = secret()
        texts = {
            "alone": tok,
            "after =": f"SERVICE_ACCOUNT={tok}",
            "after :": f"secret: {tok}",
            "json": '{"name": "ci-bot", "secret": "' + tok + '"}',
            "env line": f"export MCPGATE_SVC_SECRET={tok}\n",
            "dotenv": f"MCPGATE_SVC_SECRET='{tok}'\n",
            "prose": f"the new account got {tok}. Keep it safe.",
            "escaped json line": "first\\n" + tok + "\\nnext",
        }
        for label, text in texts.items():
            start = text.index(tok)
            for channel in CHANNELS:
                with self.subTest(context=label, channel=channel):
                    self.assertIn((RULE, start, start + len(tok)), hits(text, channel))

    def test_the_secret_in_a_url_query_is_masked_whole(self):
        tok = secret(2690)
        text = f"https://gw.example.invalid/api/v1/whoami?token={tok}&x=1"
        start = text.index(tok)
        for channel in CHANNELS:
            with self.subTest(channel=channel):
                self.assertIn((start, start + len(tok)), [(s, e) for _k, s, e in hits(text, channel)])

    def test_every_character_of_the_alphabet_stays_inside_the_span(self):
        for must in ("-", "_", "7", "Q", "q", "-_-"):
            tok = secret(26900 + len(must) + ord(must[0]), must=must)
            for channel in CHANNELS:
                with self.subTest(must=must, channel=channel):
                    self.assertIn((RULE, 0, len(tok)), hits(tok, channel))

    def test_one_capital_or_one_digit_anywhere_in_the_rest_is_enough(self):
        rng = random.Random(2692)
        lower = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz_-") for _ in range(42))
        rests = {"a digit at the end": lower + "7", "a capital at the end": lower + "K",
                 "a digit first": "3" + lower, "a capital in the middle": lower[:20] + "M" + lower[20:]}
        for label, rest in rests.items():
            tok = PREFIX + rest
            for channel in CHANNELS:
                with self.subTest(rest=label, channel=channel):
                    self.assertIn((RULE, 0, len(tok)), hits(tok, channel))

    def test_a_rest_of_forty_characters_is_found_and_thirty_nine_is_not(self):
        for channel in CHANNELS:
            with self.subTest(channel=channel, n=40):
                tok = secret(40, n=40)
                self.assertIn((RULE, 0, len(tok)), hits(tok, channel))
            with self.subTest(channel=channel, n=39):
                self.assertEqual(hits(f"see {secret(39, n=39)} here", channel), [])

    def test_a_longer_rest_is_taken_whole(self):
        tok = secret(64, n=64)
        for channel in CHANNELS:
            with self.subTest(channel=channel):
                self.assertIn((RULE, 0, len(tok)), hits(tok, channel))

    def test_no_hit_for_the_prefix_or_a_name(self):
        texts = {
            "prefix alone": f"set {PREFIX} here",
            "prefix at the end": f"the field is {PREFIX}",
            "identifier": PREFIX + "name = load()",
            "identifier, long": PREFIX + "rotation_interval_seconds",
            "snake_case name of 40 and more": PREFIX + "rotation_interval_in_seconds_for_every_account_key",
            "kebab-case name of 40 and more": PREFIX + "rotation-interval-in-seconds-for-every-account-key",
            "no underscore after the prefix word": "svc_" + "secret" + tail(5, must="Aa1").replace("-", "x")
            .replace("_", "y"),
        }
        for label, text in texts.items():
            for channel in CHANNELS:
                with self.subTest(text=label, channel=channel):
                    self.assertEqual(hits(text, channel), [])

    def test_no_hit_for_the_prefix_inside_a_longer_word(self):
        tok = secret(7)
        for before in ("x", "my_", "A", "9", "a-"):
            for channel in CHANNELS:
                with self.subTest(before=before, channel=channel):
                    self.assertEqual(hits(before + tok, channel), [])

    def test_every_library_entry_point_finds_it(self):
        det = detect.Detector()
        tok = secret(2691)
        text = f"svc_account_secret={tok}"
        start = text.index(tok)
        runs = {
            "scan": lambda ch: [(m.kind, m.start, m.end) for m in detect.scan(text, channel=ch)],
            "findings": lambda ch: [(m.kind, m.start, m.end) for m in det.findings(text, channel=ch)],
            "findings_with": lambda ch: [(m.kind, m.start, m.end)
                                         for m in det.findings_with(text, channel=ch).findings],
        }
        for name, run in runs.items():
            for channel in CHANNELS:
                with self.subTest(entry=name, channel=channel):
                    self.assertIn((RULE, start, start + len(tok)), run(channel))
        obj = {"account": {"name": "ci-bot", "secret": tok}, "list": [tok]}
        for layout in ("lines", "json"):
            for channel in CHANNELS:
                with self.subTest(entry="findings_by_leaf", layout=layout, channel=channel):
                    got = [(m.kind, m.value) for _leaf, m in leaves.findings_by_leaf(det, obj, channel, layout)]
                    self.assertEqual(got.count((RULE, tok)), 2, got)

    def test_repeated_prefixes_scan_in_linear_time(self):
        # 2,000 repeats: the scan of the whole detector on 100 KB takes about 1 s of CPU, the same on next (a larger
        # text passed the 7 s of wall time only on a quiet machine)
        from _timing import assert_linear
        shapes = {"prefix": PREFIX, "short rest": PREFIX + "a" * 39 + " ", "in a word": "x" + PREFIX + "b" * 40}
        for label, unit in shapes.items():
            with self.subTest(shape=label):
                assert_linear(self, lambda text: detect.scan(text, channel="tool"), lambda n, u=unit: u * n, 2000)


if __name__ == "__main__":
    unittest.main()
