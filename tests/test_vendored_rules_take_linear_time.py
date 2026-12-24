"""Each loaded vendored betterleaks rule searches adversarial texts built from its own keyword in linear time (#248).

Run: python3 -m unittest tests.test_vendored_rules_take_linear_time -v
betterleaks runs its rules on RE2, which never backtracks; the detector runs them on Python's re. A sync brought
maptiler-api-key-url, whose host run `(?:[a-z0-9-]+\\.)*` before maptiler.com was quadratic on a long dotted run
(40 KB: 9.5 s). This test tries every loaded rule on fourteen text shapes after its keywords, so the next such
upstream rule goes red here. Only a slow search is measured again at four times the size; when the bare regex grows
faster than the text, the scan of the same texts decides (it may never run the rule on such a text).
"""
from __future__ import annotations

import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one
from _timing import assert_linear, cpu_best  # noqa: E402

from maisecrets import detect  # noqa: E402

SMALL = 1500        # characters of the run; a slow search is measured again at four times the size
SLOW = 0.01         # seconds: a search below this at SMALL is not measured again
MOST = 8.0          # four times the text: linear is 4 times the time, quadratic 16 times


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
    }


def _scan(text: str) -> None:
    # a new object with the same text: the scan keeps the index of the last text it saw, by identity
    detect.scan(text[:1] + text[1:], channel="tool")


class VendoredRulesTakeLinearTimeTests(unittest.TestCase):
    def test_each_loaded_vendored_rule_searches_each_shape_in_linear_time(self):
        rules = detect._load_betterleaks()
        self.assertGreater(len(rules), 400)
        slow = []
        for r in rules:
            for kw in list(r.keywords or ["token"])[:3]:
                for name in shapes(kw, SMALL):
                    small = shapes(kw, SMALL)[name]
                    t0 = time.process_time()
                    r.regex.search(small)
                    if time.process_time() - t0 < SLOW:
                        continue
                    big = shapes(kw, 4 * SMALL)[name]
                    a, b = cpu_best(r.regex.search, small), cpu_best(r.regex.search, big)
                    if b <= SLOW or b <= MOST * a:
                        continue
                    # the bare regex grows: the scan may still never run it on such a text (curl-auth-header, the
                    # same on v1.10.1, waits for -H or --header). What counts is the scan of the text
                    a, b = cpu_best(_scan, small), cpu_best(_scan, big)
                    if b > SLOW and b > MOST * a:
                        slow.append(f"{r.id} {name}: {a * 1000:.1f} ms, then {b * 1000:.1f} ms for 4 times the text")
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
