"""A redis.conf `requirepass` or `masterauth` password is masked in tool output (#237).

redis.conf puts a space, not `=` or `:`, between the keyword and the password, so no keyword rule read it. The rule
label-redis-conf-password takes the whole last word after the keyword when the keyword starts the line (also behind a
grep prefix), with its escapes and signs. A comment line, prose, a --flag and a template stay text. Synthetic values
only.

Run: python3 -m unittest tests.test_redis_conf_password -v
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one
from _timing import assert_linear  # noqa: E402

from maisecrets import detect  # noqa: E402
from maisecrets.detection import Detector  # noqa: E402

RULE = "label-redis-conf-password"
PW = "Zq7" + "vR2pLx9" + "Kt"


def values(text: str) -> list:
    return [text[f.start:f.end] for f in Detector().findings(text, channel="tool")]


BS = "\\"


class RedisConfPasswordTests(unittest.TestCase):
    def test_the_password_after_the_keyword_is_masked(self):
        for text in ("requirepass " + PW,
                     "masterauth " + PW,
                     "bind 127.0.0.1\nport 6379\nrequirepass " + PW + "\nmaxmemory 2gb\n",
                     "  requirepass   " + PW + "  \r\nport 6379\r\n",
                     "REQUIREPASS " + PW,
                     "MasterAuth " + PW,
                     'requirepass "' + PW + '"',
                     "requirepass '" + PW + "'",
                     "/etc/redis/redis.conf:1045:requirepass " + PW,
                     "redis.conf-1045-masterauth " + PW + "\n",
                     # the grep forms: file only, line number only, a file name with a space in its path
                     "42-masterauth " + PW,
                     "42:requirepass " + PW,
                     "redis.conf-masterauth " + PW,
                     "redis.conf:requirepass " + PW,
                     "my dir/redis.conf:42:requirepass " + PW,
                     "/srv/my dir/redis.conf:requirepass " + PW):
            with self.subTest(text=text.replace(PW, "<pw>")):
                self.assertEqual(values(text), [PW])

    def test_the_whole_last_word_is_the_password(self):
        # the span as written: escapes, the other quote, signs and a length past 256 belong to it (codex on 48afd107)
        for text, want in (('requirepass "Zq7' + BS + '"vR2pLx9Kt"', "Zq7" + BS + '"vR2pLx9Kt'),
                           ('requirepass "Zq7' + BS + BS + 'vR2pLx9Kt"', "Zq7" + BS + BS + "vR2pLx9Kt"),
                           ("requirepass 'Zq7" + BS + "'vR2pLx9Kt'", "Zq7" + BS + "'vR2pLx9Kt"),
                           ("requirepass \"Zq7'vR2pLx9Kt\"", "Zq7'vR2pLx9Kt"),
                           ("requirepass Zq7" + BS + "vR2pLx9Kt", "Zq7" + BS + "vR2pLx9Kt"),
                           ("requirepass Zq7vR2p", "Zq7vR2p"),
                           ("requirepass " + PW + ">ab", PW + ">ab"),
                           ("requirepass <ab" + PW, "<ab" + PW),
                           ("requirepass " + PW * 22, PW * 22),
                           ("requirepass " + PW + ".", PW + "."),
                           ("requirepass " + PW + ";", PW + ";"),
                           ("requirepass " + PW + ")", PW + ")"),
                           ('requirepass "' + PW + '."', PW + ".")):
            with self.subTest(text=text.replace(PW, "<pw>")):
                self.assertEqual(values(text), [want])

    def test_a_comment_prose_or_a_template_stays_text(self):
        for text in ("# requirepass " + PW,
                     "#   masterauth " + PW,
                     "#: requirepass " + PW,
                     "#1: requirepass " + PW,
                     "#redis.conf:requirepass " + PW,
                     "redis.conf:12:# requirepass " + PW,
                     "INFO: requirepass " + PW,
                     "Note: requirepass " + PW,
                     "INFO: requirepass disabled.",
                     "requirepass deprecated.",
                     "requirepass --version",
                     "requirepass " + PW + " extra",
                     "masterauth " + PW + " # comment",
                     "requirepass ${REDIS_PASSWORD}",
                     "requirepass {{ redis_password }}",
                     "requirepass <password>",
                     "masterauth <master-password>",
                     "requirepass $REDIS_PW",
                     "requirepass %REDIS_PW%",
                     'requirepass ""',
                     "requirepass foobared",
                     "requirepass yes",
                     "requirepass configuration is described below.",
                     "set requirepass in the config, then restart",
                     '    line: "requirepass {{ redis_password }}"',
                     "the keyword requirepass " + PW + " is not a config line"):
            with self.subTest(text=text.replace(PW, "<pw>")):
                self.assertEqual(values(text), [])

    def test_one_growing_line_scans_in_linear_time(self):
        self.assertTrue(detect.scan("requirepass " + PW, enabled={RULE}))   # the rule runs
        grow = (lambda n: " " * n + "requirepass",                          # indentation
                lambda n: ("requirepass " * (n // 12 + 1))[:n],             # the keyword again and again
                lambda n: "requirepass " + "x" * n + " y",                  # a long candidate, then a word
                lambda n: "requirepass \"" + BS * n,                        # an open quote and escapes
                lambda n: ("a b/" * (n // 4 + 1))[:n] + "requirepass x",    # path segments with no colon
                lambda n: "redis.conf" + "-" * n + "requirepass x")
        for make in grow:
            with self.subTest(line=make(40)[:24]):
                assert_linear(self, lambda text: detect.scan(text, enabled={RULE}), make, 64000)

    def test_many_lines_scan_in_linear_time(self):
        lines = ("redis.conf:12:requirepass a b\n", "requirepass " + "x" * 300 + "\n", "a" * 300 + ":requirepass\n")
        for line in lines:
            with self.subTest(line=line[:20]):
                assert_linear(self, lambda text: detect.scan(text, enabled={RULE}),
                              lambda n, line=line: (line * (n // len(line) + 1))[:n], 64000)


if __name__ == "__main__":
    unittest.main()
