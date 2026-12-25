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
from maisecrets.detection.text_index import grep_context_path  # noqa: E402

PW = "Zq7" + "vR2pLx9" + "KtQw4e"


def values(text: str) -> list:
    return [text[f.start:f.end] for f in Detector().findings(text, channel="tool")]


class WordAfterATokenLabelTests(unittest.TestCase):
    def test_a_word_with_a_common_start_after_a_token_label_is_no_secret(self):
        for word in ("recom" + "mended", "unsupported", "reinstalled"):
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

    def test_a_start_and_a_word_in_mixed_or_upper_case_stay_secrets(self):
        # only prose case counts as a word with a start: UnAvailable or UNAVAILABLE is typed as a value
        for v in ("Un" + "Shar" + "ed", "UN" + "TRUSTED", "RE" + "SHARED"):
            with self.subTest(value=v[:4]):
                self.assertEqual(values("token: " + v), [v])
        self.assertEqual(values("token: " + "Re" + "commend" + "ed"), [])

    def test_a_start_before_a_word_with_no_verb_ending_stays_a_secret(self):
        # Gate B of 51774c7a: any start and any word of 5 letters was a word (Mispassword, Unmonkey)
        for v in ("Mis" + "password", "Un" + "monkey", "Dis" + "tokenize",
                  "Dis" + "shared", "In" + "rotated", "Non" + "staged", "NON" + "SECRET", "Un" + "break" + "able",
                  "un" + "avail" + "able"):
            for label in ("token: ", "API_KEY="):
                with self.subTest(value=v[:4], label=label):
                    self.assertEqual(values(label + v), [v])


class CompositeLiteralTests(unittest.TestCase):
    """A Go composite literal after a credential key (`m["API_KEY"] = TypeMeta{DisplayName: ...}`): the label rule
    took the type name and its brace for a value (the FP bank, ferret-scan). After a password or secret label it stays a
    hit (Gate B of 51774c7a)."""

    def test_a_composite_literal_after_a_label_is_no_secret(self):
        for text in ('\tm["API_KEY"] = TypeMeta{DisplayName: "API key", Severity: 3}\n',
                     '\tm["API_TO' + 'KEN"] = TypeMeta{\n\t\tDisplayName: "Secrets",\n\t}\n',
                     'token := TokenSpec{Kind: "bearer"}\n'):
            for channel in ("prompt", "tool"):
                with self.subTest(text=text[:24], channel=channel):
                    self.assertEqual([text[f.start:f.end] for f in Detector().findings(text, channel=channel)], [])

    def test_a_quoted_or_unassigned_value_with_two_capitals_and_a_brace_stays_a_secret(self):
        v = "Blue" + "River" + "{"
        for text in ('password = "' + v + '"\n', 'token: "' + v + '"\n', '\tm["pass' + 'word"] = "' + v + '"\n',
                     "password = " + v + "\n", "password: " + v + "Kind: x}\n", "api_key = " + v + "\n}\n",
                     '\tm["api_' + 'key"] = ' + v + ' "x7"}\n', '\tm["pass' + 'word"] = ' + v + 'Kind: x}\n',
                     "SEC" + "RET=Correct" + "Horse{\n", "pass" + "word: WinterIs" + "Coming{\n"):
            for channel in ("prompt", "tool"):
                with self.subTest(text=text[:16], channel=channel):
                    self.assertNotEqual(Detector().findings(text, channel=channel), [])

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

    def test_the_file_of_a_context_line_is_the_one_split_before_a_file_name(self):
        for line, path in (("tests/unit-2-api/.env-18-x", ""), ("src/test_datax-2-api/config.py-18-x",
                                                                  "src/test_datax-2-api/config.py"),
                           ("test_config-1-password=x", ""), ("a.py-2-b.py-3-x", ""),
                           ("src/version-2-api/test_auth.py-3-x", "src/version-2-api/test_auth.py"),
                           ("src/v-2-api/config.py-18-x", "src/v-2-api/config.py")):
            with self.subTest(line=line):
                self.assertEqual(grep_context_path(line), path)

    def test_a_context_line_of_a_test_file_in_a_folder_with_a_number_is_a_fixture(self):
        self.assertEqual(values('src/version-2-api/test_auth.py-3-    api_key = "' + PW + '"'), [])

    def test_a_context_line_counts_as_the_match_line_of_the_same_file(self):
        line = 'API_KEY="' + PW + '"'
        for path in ("vendor/tests/prod/config.py", "tests/unit/test_auth.py", "src/app/config.py"):
            with self.subTest(path=path):
                self.assertEqual(values(path + "-4-" + line), values(path + ":4:" + line))

    def test_no_grep_line_and_a_split_with_no_file_name_keep_their_hit(self):
        for text in ("test_config-1-password=" + PW, "test_config-1- password=" + PW,
                     'tests/unit-2-api/.env-18-API_KEY="' + PW + '"', 'src/test_datax-2-api/config.py-18-api_key = "'
                     + PW + '"', 'src/test_v-2-api/config.py-12-API_KEY="' + PW + '"',
                     'deploy/test_env-1-prod/settings.py-12-API_KEY="' + PW + '"', "test_db-0-API_KEY=" + PW,
                     "test_runner-1-xyz password=" + PW, "test_x-2024-12-25T10 API_KEY=" + PW):
            for channel in ("prompt", "tool"):
                with self.subTest(text=text[:20], channel=channel):
                    self.assertEqual([text[f.start:f.end] for f in Detector().findings(text, channel=channel)], [PW])

    def test_a_grep_context_line_of_another_file_keeps_its_hit(self):
        line = '    api_key = "' + PW + '"'
        for prefix in ("src/app/config.py-18-", "src/app/config.py:18:", "src/v-2-api/config.py:18:",
                       "src/v-2-api/config.py-18-"):
            with self.subTest(prefix=prefix):
                self.assertEqual(values(prefix + line), [PW])


if __name__ == "__main__":
    unittest.main()
