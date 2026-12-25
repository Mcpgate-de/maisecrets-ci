"""A regression screen: each loaded vendored betterleaks rule, on adversarial texts after each of its keywords (#248).

Run: python3 -m unittest tests.test_vendored_rules_take_linear_time -v
betterleaks runs its rules on RE2, which never backtracks; the detector runs them on Python's re. A sync brought
maptiler-api-key-url, whose host run `(?:[a-z0-9-]+\\.)*` before maptiler.com was quadratic on a long dotted run
(40 KB: 9.5 s). This test tries every loaded rule on twenty text shapes after each of its keywords, so the next
such upstream rule goes red here. It is a screen, not a guarantee: a shape it does not build can still be slow. A
search over 1 ms is measured again, also at four times the size; when the bare regex grows faster than the text, the
scan of the same texts decides (it may never run the rule on such a text), less the scan of the texts with the keyword
blanked out, so that the linear cost of all the other rules hides no quadratic part. A part that grows so is measured
once more at sixteen times the size, and only a part that grows again fails.

Each time is the least of a few batches of wall time (perf_counter), each batch at least BATCH long. One search of 1.5
KB took about 0.5 ms, below one step of the Windows CPU clock (15.6 ms): the difference of two such readings failed the
growth check on the GitHub runners (Windows and macOS, 2026-12) with no slow rule. A batch bounds the error of a step of
the clock to two steps over its calls, and the confirmation at sixteen times the size needs a part eight times larger
again, more than such an error.
"""
from __future__ import annotations

import math
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one
from _timing import assert_linear  # noqa: E402

from maisecrets import detect  # noqa: E402

SMALL = 1500        # characters of the run; a search over FLOOR is measured again, also at four times the size
FLOOR = 0.001       # seconds of one search at SMALL (wall clock, a screen only); the growth is then judged from batches
MOST = 8.0          # four times the text: linear is 4 times the time, quadratic 16 times
RULE_FLOOR = 0.005  # seconds of the scan of the large text that the keyword adds: below it, no growth is judged
BATCH = 0.05        # seconds of wall time of one batch of calls: many steps of a coarse clock (Windows: 15.6 ms)
RUNS = 3            # batches per text; the least counts (other processes only ever add to a batch)
PLAIN = 0.25        # seconds the keyword adds at four times the size: no noise, a slow rule (no 16x run: it may hang)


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


def _batch(fn, text: str, calls: int) -> float:
    """Seconds of wall time of `calls` calls of fn(text)."""
    t = time.perf_counter()
    for _ in range(calls):
        fn(text)
    return time.perf_counter() - t


def _calls(fn, text: str) -> tuple:
    """How many calls of fn(text) take at least BATCH seconds of wall time (or 256 calls), and the seconds of one call
    in that batch. A first call is not timed (it compiles, and allocates for a large text); a second one gives the
    first guess, and the count doubles while a batch is shorter (a coarse clock reads a short call as 0 or one step)."""
    fn(text)
    one = _batch(fn, text, 1)
    if one >= BATCH:
        return 1, one
    calls = max(2, min(256, math.ceil(1.2 * BATCH / max(one, 1e-6))))
    while True:
        took = _batch(fn, text, calls)
        if took >= BATCH or calls >= 256:
            return calls, took / calls
        calls = min(256, calls * 2)


def _per_call(fn, *texts: str) -> list:
    """Seconds of one call of fn on each text: the least of RUNS batches of at least BATCH seconds, the texts in
    turns, so that a wave of load meets each of them."""
    calls, best = zip(*(_calls(fn, text) for text in texts))
    best = list(best)
    for _ in range(RUNS - 1):
        for i, text in enumerate(texts):
            best[i] = min(best[i], _batch(fn, text, calls[i]) / calls[i])
    return best


def _keyword_part(text: str, kw: str) -> float:
    """Seconds of the scan of text less the scan of the same text with the keyword blanked out."""
    with_kw, plain = _per_call(_scan, text, text.replace(kw, "~" * len(kw)))
    return with_kw - plain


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
                    t0 = time.perf_counter()
                    r.regex.search(small)
                    one = min(one, time.perf_counter() - t0)   # a wave of load on the first call hid the growth
                    if one < FLOOR:
                        continue
                    big = shapes(kw, 4 * SMALL)[name]
                    t0 = time.perf_counter()
                    r.regex.search(big)
                    if time.perf_counter() - t0 < 6 * one:          # a first look; quadratic is 16 times
                        continue
                    a, b = _per_call(r.regex.search, small, big)
                    if b <= MOST * a:
                        continue
                    # the bare regex grows: the scan may still never run it on such a text (curl-auth-header, the
                    # same on v1.10.1, waits for -H or --header). What counts is the scan of the text
                    # less the scan of the same text without the keyword, so that the linear cost of all the other
                    # rules does not hide a quadratic part of this one
                    a, b = max(_keyword_part(small, kw), 0.0005), _keyword_part(big, kw)
                    if b <= RULE_FLOOR or b <= MOST * a:
                        continue
                    # a part that grows: it grows again at sixteen times the text, eight times more than an error
                    # of two steps of the clock over the calls of a batch, which never adds more than 31 ms
                    c = _keyword_part(shapes(kw, 16 * SMALL)[name], kw) if b < PLAIN else float("inf")
                    if c > MOST * b:
                        then = "not run" if c == float("inf") else f"{c * 1000:.2f} ms"
                        slow.append(f"{r.id} {name} ({kw}): {a * 1000:.2f} ms, then {b * 1000:.2f} ms for 4 times "
                                    f"the text, {then} for 16 times")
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
