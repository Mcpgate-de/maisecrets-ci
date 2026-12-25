"""False alarms from Codex sessions that the rules still gave on next (#172, the open part).

- A word with a common start (un-, re-, in-, dis-, non-, pre-, mis-) after a token or key label in a tool result:
  `token: recommended` was a SECRET, `token: optional` was not. The word list knows `commend` and `available`, not
  each form with a start. After a password label a word stays a weak password.
- A grep context line of a test file (`tests/test_x.py-18-    api_key = "..."`, grep -A/-B/-C) was not taken for a
  fixture; the match line (`tests/test_x.py:18:`) was.

Synthetic values only. Run: python3 -m unittest tests.test_codex_false_alarms -v
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets.detection import Detector  # noqa: E402

PW = "Zq7" + "vR2pLx9" + "KtQw4e"


def values(text: str) -> list:
    return [text[f.start:f.end] for f in Detector().findings(text, channel="tool")]


class WordAfterATokenLabelTests(unittest.TestCase):
    def test_a_word_with_a_common_start_after_a_token_label_is_no_secret(self):
        for word in ("recom" + "mended", "unavail" + "able", "unsupported", "reinstalled", "disconnected"):
            for text in ("token: " + word, "api_key: " + word, '  "access_token": "' + word + '",'):
                with self.subTest(text=text):
                    self.assertEqual(values(text), [])

    def test_a_password_word_and_a_value_stay_secrets(self):
        word = "unavail" + "able"
        self.assertEqual(values("password: " + word), [word], "after a password label: a weak password")
        self.assertEqual(values("token: " + PW), [PW])
        # a common start before letters that are no word: a value
        for v in ("re" + "xqwzplmkt", "un" + "zqrtvbkxw"):
            with self.subTest(value=v):
                self.assertEqual(values("token: " + v), [v])


class CompositeLiteralTests(unittest.TestCase):
    """A Go composite literal after a credential key (`m["API_KEY"] = TypeMeta{DisplayName: ...}`): the label rule
    took the type name and its brace for a value (the FP bank, ferret-scan)."""

    def test_a_composite_literal_after_a_label_is_no_secret(self):
        for text in ('\tm["API_KEY"] = TypeMeta{DisplayName: "API key", Severity: 3}\n',
                     '\tm["SEC' + 'RETS"] = TypeMeta{\n\t\tDisplayName: "Secrets",\n\t}\n',
                     'token := TokenSpec{Kind: "bearer"}\n'):
            for channel in ("prompt", "tool"):
                with self.subTest(text=text[:24], channel=channel):
                    self.assertEqual([text[f.start:f.end] for f in Detector().findings(text, channel=channel)], [])

    def test_a_value_with_one_capital_or_a_digit_before_a_brace_stays_a_secret(self):
        for v in ("Hunterxq{", "Zq7" + "vR2pLx{", "Xk9" + "Winter{"):
            with self.subTest(value=v[:3]):
                self.assertEqual(values("password: " + v), [v])


class GrepContextLineTests(unittest.TestCase):
    def test_a_grep_context_line_of_a_test_file_is_a_fixture(self):
        line = '    api_key = "' + PW + '"'
        for prefix in ("tests/test_x.py:18:", "tests/test_x.py-18-", "./tests/unit/test_auth.py-42-",
                       "src/app/test_config.py-7-"):
            with self.subTest(prefix=prefix):
                self.assertEqual(values(prefix + line), [])

    def test_a_grep_context_line_of_another_file_keeps_its_hit(self):
        line = '    api_key = "' + PW + '"'
        for prefix in ("src/app/config.py-18-", "src/app/config.py:18:", "src/v-2-api/config.py:18:",
                       "src/v-2-api/config.py-18-"):
            with self.subTest(prefix=prefix):
                self.assertEqual(values(prefix + line), [PW])


if __name__ == "__main__":
    unittest.main()
