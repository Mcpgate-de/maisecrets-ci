"""A regression screen: each loaded vendored betterleaks rule, on adversarial texts after each of its keywords (#248).

Run: python3 -m unittest tests.test_vendored_rules_take_linear_time -v
betterleaks runs its rules on RE2, which never backtracks; the detector runs them on Python's re. A sync brought
maptiler-api-key-url, whose host run `(?:[a-z0-9-]+\\.)*` before maptiler.com was quadratic on a long dotted run
(40 KB: 9.5 s). This test tries every loaded rule on twenty text shapes after each of its keywords, so the next
such upstream rule goes red here. It is a screen, not a guarantee: a shape it does not build can still be slow. A
search over 1 ms is measured again from batches of CPU time, also at four times the size; when the bare regex grows
faster than the text, the scan of the same texts decides (it may never run the rule on such a text), less the scan
of the texts with the keyword blanked out, so that the linear cost of all the other rules hides no quadratic part.
"""
from __future__ import annotations

import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one
from _timing import assert_linear, cpu_per_call  # noqa: E402

from maisecrets import detect  # noqa: E402

SMALL = 1500        # characters of the run; a search over FLOOR is measured again, also at four times the size
FLOOR = 0.001       # seconds of one search at SMALL (wall clock, a screen only: the CPU clock of Windows moves in
                    # steps of 15.6 ms); the growth is then judged from batches of CPU time, on any machine speed
MOST = 8.0          # four times the text: linear is 4 times the time, quadratic 16 times
RULE_FLOOR = 0.005  # seconds of the scan of the large text that the keyword adds: below it, no growth is judged


def shapes(kw: str, n: int) -> dict:
    """Text shapes that made a rule of a regex engine with backtracking slow, each with a run of about n characters."""
    return {
        "dotted": f"see https://{kw}/x " + "a." * (n // 2),
        "kebab": kw + " " + "a1-" * (n // 3) + ",",
        "words": (kw + " ") * (n // (len(kw) + 1)),
        "blank": kw + "\n" * n + "x",
        "header": kw + " " + "-H x " * (n // 5),
        "bearer": kw + "\n" + " -H Authorization: Bearer abcdefgh1," * (n // 36),
        "run": kw + "=" + "a" * n + ",",
        "names": (kw + "_" + "x" * 50 + " ") * (n // 60),
        "yaml": kw + ":\n" + "  a: b # c #\n" * (n // 13),
        "bracket": (kw + "[ ") * (n // (len(kw) + 2)),
        "quote": kw + ' "' * (n // 2),
        "url": "https://" + kw + "/" + "a/" * (n // 4) + "?" + "b=c&" * (n // 8),
        "equals": kw + " " + "= " * (n // 2),
        "ip": kw + " " + ".".join(str(i % 250) for i in range(n // 3)),
        **{f"sep{c}": kw + " " + ("a1" + c) * (n // 3) for c in ":,_;|/"},
    }


def _growth(fn, small: str, big: str) -> tuple:
    """CPU seconds of one call of fn on small and on big, each from batches of at least 20 ms."""
    return cpu_per_call(fn, small, runs=1, batch=0.02, most=64), cpu_per_call(fn, big, runs=1, batch=0.02, most=64)


def _scan(text: str) -> None:
    # a new object with the same text: the scan keeps the index of the last text it saw, by identity
    detect.scan(text[:1] + text[1:], channel="tool")


class VendoredRulesTakeLinearTimeTests(unittest.TestCase):
    def test_each_loaded_vendored_rule_searches_each_shape_in_linear_time(self):
        rules = detect._load_betterleaks()
        self.assertGreater(len(rules), 400)
        slow = []
        for r in rules:
            for kw in list(r.keywords or ["token"]):
                for name, small in shapes(kw, SMALL).items():
                    t0 = time.perf_counter()
                    r.regex.search(small)
                    one = time.perf_counter() - t0
                    if one < FLOOR:
                        continue
                    big = shapes(kw, 4 * SMALL)[name]
                    t0 = time.perf_counter()
                    r.regex.search(big)
                    if time.perf_counter() - t0 < 6 * one:          # a first look; quadratic is 16 times
                        continue
                    a, b = _growth(r.regex.search, small, big)
                    if b <= MOST * a:
                        continue
                    # the bare regex grows: the scan may still never run it on such a text (curl-auth-header, the
                    # same on v1.10.1, waits for -H or --header). What counts is the scan of the text
                    # less the scan of the same text without the keyword, so that the linear cost of all the other
                    # rules does not hide a quadratic part of this one
                    a, b = _growth(_scan, small, big)
                    a0, b0 = _growth(_scan, small.replace(kw, "~" * len(kw)), big.replace(kw, "~" * len(kw)))
                    a, b = max(a - a0, 0.0005), b - b0
                    if b > RULE_FLOOR and b > MOST * a:
                        slow.append(f"{r.id} {name} ({kw}): {a * 1000:.2f} ms, then {b * 1000:.2f} ms for 4 times "
                                    "the text")
        self.assertEqual(slow, [])

    def test_a_long_dotted_run_after_maptiler_com_takes_linear_time(self):
        # the host run before maptiler.com split "a.a.a." in every way (#248); the value and its span are the same
        host = "maptiler" + ".com"
        assert_linear(self, lambda text: detect.scan(text, channel="tool"),
                      lambda n: f"see https://api.{host}/maps/x\n" + "a." * n, 20000, hang=3.0)
        rule = next(r for r in detect._load_betterleaks() if r.id == "maptiler-api-key-url")
        key = "Zq" + "7Xb2Lm9Pw4Rt6Yv8Nc3K"[:18]
        for url in (f"https://api.{host}/maps/streets-v2/style.json?key={key}", f"https://{host}?lang=de&key={key}",
                    f"https://a-b.c1.{host}:443/tiles/v3/0/0/0.pbf?key={key}&x=1"):
            with self.subTest(url=url[:24]):
                m = rule.regex.search(f"url: \"{url}\"\n")
                self.assertEqual(m.group(1), key)
                self.assertEqual(m.span(1), (6 + url.index(key), 6 + url.index(key) + 20))


if __name__ == "__main__":
    unittest.main()
