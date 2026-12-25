"""A password row in another string of a record than its header (#238, #239).

#238: the rows of an export stand in the string before the one with its header ({"body": rows, "header": columns}).
#239: one Markdown row of a name and its value, `| Password | value |`, alone in a string or after a key/value table
in the string before.

Run: python3 -m unittest tests.test_a_row_beside_its_table_in_another_field -v
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets.detection import Detector, leaves  # noqa: E402

D = Detector()
P1 = "Kq7" + "#xW9!pL2m"          # built at run time: no secret shape in the tree
P2 = "Zr4" + "$tY8nB3v!"
ROWS = f"https://x.example,alice,{P1}\nhttps://y.example,bob,{P2}"


def found(obj: dict) -> list:
    """(path, value) of each finding of a record scan, layout lines."""
    return [(leaf.path, leaf.value[m.start:m.end]) for leaf, m in
            leaves.findings_by_leaf(D, obj, channel="tool", layout="lines")]


def text_found(text: str, channel: str = "tool") -> list:
    return [text[m.start:m.end] for m in D.findings(text, channel=channel)]


class RowsBeforeTheHeaderTests(unittest.TestCase):
    """#238: rows in the string before the header's. They only add findings; the string must hold rows only, each of
    the header's width, and one row must show a password (a URL or a value of three kinds)."""

    def test_the_rows_before_the_header_are_found(self):
        for a, b in (("a", "b"), ("body", "header")):
            with self.subTest(keys=(a, b)):
                self.assertCountEqual(found({a: ROWS, b: "url,username,password"}), [((a,), P1), ((a,), P2)])

    def test_the_header_first_is_found_as_before(self):
        self.assertCountEqual(found({"a": "url,username,password", "b": ROWS}), [(("b",), P1), (("b",), P2)])

    def test_a_string_with_other_lines_gives_nothing(self):
        for body in ("see the list below\n" + ROWS, ROWS + "\nsee the list above", ROWS.replace("alice,", "alice;"),
                     ROWS + "\n\nsee the list above"):
            with self.subTest(body=body[:20]):
                self.assertEqual(found({"a": body, "b": "url,username,password"}), [])

    def test_rows_that_show_no_password_give_nothing(self):
        plain = "red,green,blue\ncyan,magenta,yellow"
        self.assertEqual(found({"a": plain, "b": "url,username,password"}), [])

    def test_a_header_that_does_not_start_its_string_reads_nothing_before(self):
        self.assertEqual(found({"a": ROWS, "b": "the columns:\nurl,username,password"}), [])
        self.assertCountEqual(found({"a": "x", "b": "the columns:\nurl,username,password\n" + ROWS}),
                              [(("b",), P1), (("b",), P2)], "control: the header on the second line reads its rows")

    def test_a_string_with_an_export_header_of_its_own_gives_nothing(self):
        for cols in ("url,username,token", "url,username,password", "url,password,username", "name,secret,url"):
            with self.subTest(cols=cols):
                body = ROWS.split("\n")[0] + "\n" + cols
                self.assertEqual(found({"a": body, "b": "url,username,password"}), [])

    def test_many_rows_before_the_header_are_found(self):
        rows = "\n".join(f"https://s{i}.example,user{i},Aa{i:04d}#bQz!x" for i in range(60))
        got = found({"a": rows, "b": "url,username,password"})
        self.assertEqual(len(got), 60)

    def test_rows_past_the_budget_give_nothing(self):
        from unittest import mock
        from maisecrets.detection import export_cells
        real = export_cells.Budget.__init__

        def small(self, text):
            real(self, text)
            self.left = 20   # spent by the first row
        with mock.patch.object(export_cells.Budget, "__init__", small):
            self.assertEqual(found({"a": ROWS, "b": "url,username,password"}), [])
            self.assertEqual(found({"a": ROWS.split("\n")[0], "b": "url,username,password"}), [],
                             "a single row past the budget")

    def test_a_row_of_another_width_gives_nothing(self):
        self.assertEqual(found({"a": f"alice,{P1}\nbob,{P2}", "b": "url,username,password"}), [])


class BarPairTests(unittest.TestCase):
    """#239: `| Password | value |` alone, or after a key/value table in the string before."""

    def test_a_row_alone_in_a_string_is_found(self):
        self.assertEqual(found({"b": f"| Password | {P1} |"}), [(("b",), P1)])

    def test_a_row_after_a_table_in_the_string_before_is_found(self):
        obj = {"a": "| Field | Value |\n|---|---|\n| User | alice |", "b": f"| Password | {P1} |"}
        self.assertEqual(found(obj), [(("b",), P1)])

    def test_a_row_alone_in_a_text_is_found(self):
        for text in (f"| Password | {P1} |", f"| **Password** | `{P1}` |", f"| API secret | {P1} |",
                     f"Login data:\n| Password | {P1} |", f"| Password | {P1}", f"| Password          | {P1} |",
                     f"| Password | **{P1}** |", f"|Password|{P1}|", f"| Password | {P1} |\r\n"):
            with self.subTest(text=text[:14]):
                self.assertEqual(text_found(text), [P1])

    def test_an_escaped_bar_stays_in_the_value(self):
        v = P1 + "\\|" + "xyz"
        self.assertEqual(text_found(f"| Password | {v} |"), [v])

    def test_literal_stars_and_backticks_stay_in_the_value(self):
        """A mark on one side is part of the value: the pair reader takes the whole value or none, in a bar row as in a
        tab pair (on next the tab pair took the whole value)."""
        from maisecrets.detection.secret_table import _pair_hits

        def pair(text):
            return [text[a:b] for a, b, _k, _t in _pair_hits(text)]
        for v in ("*" + P1, P1 + "*", "`" + P1, P1 + "`", "*" + P1 + "`"):
            with self.subTest(v=v[:2] + v[-2:]):
                self.assertIn(pair(f"| Password | {v} |"), ([], [v]))
                self.assertEqual(pair(f"| Password | {v} |"), pair(f"Password\t{v}"))
        self.assertEqual(pair(f"| Password | {P1}* |"), [P1 + "*"])
        self.assertEqual(pair(f"Password\t{P1}*"), [P1 + "*"])
        self.assertEqual(pair(f"| Password | *{P1}* |"), [P1], "a pair of marks is formatting")

    def test_a_row_of_a_table_is_no_pair(self):
        """A row with a bar row before or after it is a row of a table of fields or types: no pair (Gate B, #239)."""
        for text in (f"| Field | Type |\n|---|---|\n| id | Int64 |\n| token | {P1} |",
                     f"| Field | Type |\n|---|---|\n| token | {P1} |\n| id | Int64 |",
                     f"| Setting | Value |\n| token | {P1} |", f"| token | {P1} |\n| id | Int64 |"):
            with self.subTest(text=text[:30]):
                from maisecrets.detection.secret_table import _pair_hits
                self.assertEqual(_pair_hits(text), [])

    def test_a_random_password_without_a_sign_is_found(self):
        v = "Kq7xW9" + "pL2mRt"
        self.assertEqual(text_found(f"| Password | {v} |"), [v])

    def test_the_name_of_an_algorithm_is_no_password(self):
        """#277: a hash, cipher or checksum name in mixed case has a digit and no run of three letters of one case."""
        for v in ("Sha256", "Ed25519", "Aes256", "Blake2b", "Crc32", "Crc32c", "Md5", "Rsa4096", "Ecdsa384",
                  "Argon2id", "Scrypt1", "Bcrypt2b", "Xxh64", "Ed448", "SHa512", "BLake3", "aES128"):
            for name in ("token", "password", "secret"):
                with self.subTest(v=v, name=name):
                    self.assertEqual(text_found(f"| {name} | {v} |"), [])

    def test_a_random_password_that_starts_like_an_algorithm_is_found(self):
        for v in ("Sha2" + "5Kq7xW", "Ed25" + "x9Lp2M", "Kq7xW9" + "pL2mRt"):
            with self.subTest(v=v):
                self.assertEqual(text_found(f"| Password | {v} |"), [v])

    def test_a_third_cell_is_no_pair(self):
        self.assertEqual(text_found(f"| Password | {P1} | note |"), [])

    def test_a_row_that_holds_no_password_gives_nothing(self):
        for text in ("| Password | Description |", "| Password | hidden |", "| Password | must have 12 characters |",
                     "| Password | string |", "| Password | ******** |", f"| Username | {P1} |",
                     "| password | VARCHAR(255) |", "| Password | <your password> |", "| Password | release208 |",
                     "| Password | AES-256-GCM |", "| Password | min=12,max=64 |", "| Password | localhost:5432 |",
                     "| Password | --sha256 |", "| Password | Release2025 |", "| Password | Build-17 |",
                     "Password | " + P1, "| token | OAuth2Token |", "| secret | UInt8Array |",
                     "| Password | Ubuntu22.04 |",
                     "| client_secret | Base64String |", "| password | Argon2id |", "| token | UUIDv4 |",
                     "| Password | MinLength8 |", "| Password | AB12CD34 |", "| Password | kq7xw9pl2m |"):
            with self.subTest(text=text):
                self.assertEqual(text_found(text), [])

    def test_the_prompt_channel_is_as_before(self):
        self.assertEqual(text_found(f"| Password | {P1} |", "prompt"), [])


if __name__ == "__main__":
    unittest.main()
