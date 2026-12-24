"""A service-account secret of the mcpgate gateway (#269): svc_secret_ and secrets.token_urlsafe(32), exactly 43
base64url characters. The rule mcpgate-service-account-secret (rules/prefixes.txt) takes the prefix and 43 such
characters whose last is one of the 16 that end 32 bytes, with a capital letter or a digit among them.

Run: python3 -m unittest tests.test_mcpgate_service_account_secret -v
Every value is built at run time from 32 bytes; no secret shape sits in the tree.
"""
from __future__ import annotations

import base64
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
CHANNELS = ("prompt", "tool")
LAST = "AEIMQUYcgkosw048"     # the last character of 32 bytes in base64url: 4 bits, then two zero bits


def payload(raw: bytes) -> str:
    """What token_urlsafe(32) gives for these 32 bytes."""
    assert len(raw) == 32
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def secret(seed: int = 269, first: int | None = None, last: int | None = None) -> str:
    raw = bytearray(random.Random(seed).randrange(256) for _ in range(32))
    if first is not None:
        raw[0] = first
    if last is not None:
        raw[31] = (raw[31] & 0xF0) | last
    return PREFIX + payload(bytes(raw))


def hits(text: str, channel: str) -> list[tuple[str, int, int]]:
    return [(m.kind, m.start, m.end) for m in detect.scan(text, channel=channel)]


def own(text: str, channel: str) -> list[tuple[int, int]]:
    return [(s, e) for k, s, e in hits(text, channel) if k == RULE]


class ServiceAccountSecretTests(unittest.TestCase):
    def test_the_rule_is_loaded(self):
        self.assertIn(RULE, [r.id for r in detect.rules()])

    def test_a_payload_has_43_characters_and_one_of_16_last_ones(self):
        for nibble in range(16):
            tok = secret(nibble, last=nibble)
            self.assertEqual((len(tok) - len(PREFIX), tok[-1]), (43, LAST[nibble]))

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
            "url query": f"https://gw.example.invalid/api/v1/whoami?x={tok}&y=1",
        }
        for label, text in texts.items():
            start = text.index(tok)
            for channel in CHANNELS:
                with self.subTest(context=label, channel=channel):
                    self.assertIn((RULE, start, start + len(tok)), hits(text, channel))

    def test_each_of_the_16_last_characters_and_a_leading_dash_or_underscore_is_found(self):
        cases = {f"last {LAST[n]}": secret(100 + n, last=n) for n in range(16)}
        cases["first -"] = secret(200, first=0xF9)
        cases["first _"] = secret(201, first=0xFD)
        self.assertEqual((cases["first -"][len(PREFIX)], cases["first _"][len(PREFIX)]), ("-", "_"))
        for label, tok in cases.items():
            for channel in CHANNELS:
                with self.subTest(case=label, channel=channel):
                    self.assertIn((RULE, 0, len(tok)), hits(tok, channel))

    def test_a_value_in_a_unified_diff_is_found_on_each_kind_of_line(self):
        old, new, ctx = secret(301), secret(302), secret(303)
        diff = ("diff --git a/.env b/.env\n--- a/.env\n+++ b/.env\n@@ -1,3 +1,3 @@\n"
                f" {ctx}\n-{old}\n+{new}\n  -{old}\n")
        for channel in CHANNELS:
            for tok in (old, new, ctx):
                with self.subTest(channel=channel, line=diff[diff.index(tok) - 1]):
                    want = {(i, i + len(tok)) for i in range(len(diff)) if diff.startswith(tok, i)}
                    self.assertEqual(want & set(own(diff, channel)), want)
            with self.subTest(channel=channel, escaped=True):
                text = "@@ -1 +1 @@\\n-" + old + "\\n+" + new
                i = text.index(old)
                self.assertIn((i, i + len(old)), own(text, channel))

    def test_a_dash_after_a_token_character_is_part_of_a_word(self):
        tok = secret(7)
        for before in ("a-", "9-", "_-", "--", "x", "my_", "A", "9"):
            for channel in CHANNELS:
                with self.subTest(before=before, channel=channel):
                    self.assertEqual(own(f"see {before}{tok} there", channel), [])

    def test_a_dash_suffix_keeps_the_hit_and_a_stop_ends_it(self):
        # the rule takes the 43 characters and lets a - follow; core.py then runs every SECRET hit to the end of the
        # token characters, so value-backup is masked as one span (more, never less)
        tok = secret(8)
        for after, extra in (("-backup", 7), ("-old", 4), ("-", 1), (".", 0), (",", 0), ("&x=1", 0)):
            text = f"key {tok}{after} here"
            for channel in CHANNELS:
                with self.subTest(after=after, channel=channel):
                    self.assertEqual(own(text, channel), [(4, 4 + len(tok) + extra)])

    def test_no_hit_when_the_payload_goes_on_or_ends_wrong(self):
        tok = secret(9, last=0)       # ends in A
        texts = {"one more character": tok + "x", "a version": tok + "_v2", "two more": tok + "AB",
                 "42 characters": tok[:-1], "a last character outside the 16": tok[:-1] + "B"}
        for label, text in texts.items():
            for channel in CHANNELS:
                with self.subTest(text=label, channel=channel):
                    self.assertEqual(own(f"see {text} there", channel), [])

    def test_no_hit_for_the_prefix_or_a_name(self):
        texts = {
            "prefix alone": f"set {PREFIX} here",
            "prefix at the end": f"the field is {PREFIX}",
            "identifier": PREFIX + "name = load()",
            "snake_case name of 43": PREFIX + "rotation_interval_in_seconds_for_any_key_cs",
            "kebab-case name of 43": PREFIX + "rotation-interval-in-seconds-for-any-key-cs",
            "versioned name": PREFIX + "name_v2",
            "versioned long name": PREFIX + "rotation_interval_in_seconds_for_every_account_key_v2",
            "file name": PREFIX + "rotation.yaml",
            "dated file name": PREFIX + "backup_2026-12-24.json",
            "mixed-case name": PREFIX + "RotationPolicy",
            "mixed-case long name": PREFIX + "ServiceAccountKeyRotationIntervalInSeconds2",
            "no underscore after the prefix word": "svc_" + "secret" + payload(bytes(range(32))),
        }
        self.assertEqual(len(texts["snake_case name of 43"]) - len(PREFIX), 43)
        for label, text in texts.items():
            for channel in CHANNELS:
                with self.subTest(text=label, channel=channel):
                    self.assertEqual(own(text, channel), [])

    def test_one_capital_or_one_digit_anywhere_in_the_payload_is_enough(self):
        lower = "".join(random.Random(2692).choice("abcdefghijklmnopqrstuvwxyz_-") for _ in range(41))
        rests = {"a digit last": lower + "a0", "a capital last": lower + "aQ", "a digit first": "3" + lower + "c",
                 "a capital in the middle": lower[:20] + "M" + lower[20:] + "c"}
        for label, rest in rests.items():
            tok = PREFIX + rest
            self.assertEqual(len(rest), 43)
            for channel in CHANNELS:
                with self.subTest(rest=label, channel=channel):
                    self.assertIn((RULE, 0, len(tok)), hits(tok, channel))
        for channel in CHANNELS:
            with self.subTest(rest="none", channel=channel):
                self.assertEqual(own(PREFIX + lower + "ac", channel), [])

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
        shapes = {"prefix": PREFIX, "dash prefix": " -" + PREFIX, "short rest": PREFIX + "a" * 39 + " ",
                  "in a word": "x" + PREFIX + "b" * 43}
        for label, unit in shapes.items():
            with self.subTest(shape=label):
                assert_linear(self, lambda text: detect.scan(text, channel="tool"), lambda n, u=unit: u * n, 2000)


if __name__ == "__main__":
    unittest.main()
