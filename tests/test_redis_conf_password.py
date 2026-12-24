"""A redis.conf `requirepass` or `masterauth` password is masked in tool output (#237).

redis.conf puts a space, not `=` or `:`, between the keyword and the password, so no keyword rule read it. The rule
label-redis-conf-password takes the one word after the keyword when the keyword starts the line (also behind a grep
prefix) and the word ends it. A comment line, prose and a template stay text. Synthetic values only.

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
                     "redis.conf-1045-masterauth " + PW + "\n"):
            with self.subTest(text=text.replace(PW, "<pw>")):
                self.assertEqual(values(text), [PW])

    def test_a_comment_prose_or_a_template_stays_text(self):
        for text in ("# requirepass " + PW,
                     "#   masterauth " + PW,
                     "requirepass ${REDIS_PASSWORD}",
                     "requirepass {{ redis_password }}",
                     "requirepass <password>",
                     "masterauth <master-password>",
                     "requirepass foobared",
                     "requirepass configuration is described below.",
                     "set requirepass in the config, then restart",
                     '    line: "requirepass {{ redis_password }}"',
                     "the keyword requirepass " + PW + " is not a config line"):
            with self.subTest(text=text.replace(PW, "<pw>")):
                self.assertEqual(values(text), [])

    def test_many_lines_scan_in_linear_time(self):
        lines = ("redis.conf:12:requirepass a b\n", "requirepass " + "x" * 300 + "\n", "a" * 300 + ":requirepass\n")
        for line in lines:
            with self.subTest(line=line[:20]):
                assert_linear(self, lambda text: detect.scan(text, enabled={RULE}),
                              lambda n, line=line: (line * (n // len(line) + 1))[:n], 64000)


if __name__ == "__main__":
    unittest.main()
