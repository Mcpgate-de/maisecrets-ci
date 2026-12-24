"""A JSON escape of half a surrogate pair, written as text, does not withhold the result (#268).

A file that holds the six characters backslash, u, d, 8, 0, 0 is valid UTF-8. The exact match of stored values
decodes each token as a JSON string (tool_output._candidates), and the decoded copy of such a token is a lone
surrogate. Its fingerprint encoded it as UTF-8, raised UnicodeEncodeError, and the hook withheld the whole Bash or Read
result ("an internal error (UnicodeEncodeError)"). The check runs as soon as the store holds one live value, and a
secret in the same result is enough to make one.

Each escape here is built from parts at run time: the raw form in a test log stops the hook of a session that reads
the log.

Run: python3 -m unittest tests.test_lone_surrogate_escape -v
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import shutil
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402  first: a temp vault home, never the real one
Path(_isolate.HOME).mkdir(parents=True, exist_ok=True)
Path(_isolate.HOME, "config.json").write_text('{"backend": "jsonfile", "allow_plaintext_store": true}')

from maisecrets import detection, hooks  # noqa: E402
from maisecrets.detection import core, rule_filter  # noqa: E402
from maisecrets.detection.leaves import findings_by_leaf  # noqa: E402
from maisecrets.vault import Vault  # noqa: E402
import _hygiene  # noqa: E402
from _hygiene import CLAUDE  # noqa: E402

BS = chr(92)
HIGH = BS + "u" + "d800"                       # half a pair, as text
LOW = BS + "u" + "dc00"
PAIR = BS + "u" + "d83d" + BS + "u" + "de00"   # a whole pair: one emoji
LONE = chr(0xD800)                             # a lone surrogate character in the str itself
STORED = "Kx7Qp2" + "Zr9Lm4Wn"
TOKEN = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
FAILED = "could not check"


def reset() -> None:
    for name in ("index.json", "vault.json", "audit.log", "events.log", "hooks.log"):
        Path(_isolate.HOME, name).unlink(missing_ok=True)
    shutil.rmtree(Path(_isolate.HOME, "pending"), ignore_errors=True)
    hooks._live_cache.clear()


def shown(answer: dict) -> str:
    """What the model gets of a tool result answer: the replaced output, or the answer itself (a refusal)."""
    out = answer.get("hookSpecificOutput", {}).get("updatedToolOutput")
    return json.dumps(out if out is not None else answer, ensure_ascii=False)


def stdout(test: unittest.TestCase, answer: dict) -> str:
    """The replaced stdout as the model gets it; fails when the hook left the result unchanged or refused it."""
    out = answer.get("hookSpecificOutput", {}).get("updatedToolOutput")
    test.assertIsInstance(out, dict, "the hook replaced the output")
    test.assertIsInstance(out.get("stdout"), str)
    return out["stdout"]


class HookTests(unittest.TestCase):
    @classmethod
    def tearDownClass(cls):  # noqa: N802 - unittest hook
        _hygiene.assert_children_ended()

    def setUp(self):
        _hygiene.watch_children(self)
        reset()
        _hygiene.patch(self, hooks, "_clipboard", lambda text: True)
        _hygiene.patch(self, hooks, "_scrub_transcript_later", lambda *a, **kw: None)
        self.ref = Vault().put(STORED, "SECRET", "manual", session="s-other").ref   # one live value: the exact match

    def bash(self, stdout: str) -> dict:
        hooks._live_cache.clear()
        return hooks.post_tool({"tool_name": "Bash", "session_id": "s268", **CLAUDE, "tool_input": {"command": "x"},
                                "tool_response": {"stdout": stdout, "stderr": "", "interrupted": False,
                                                  "isImage": False}})

    def read(self, content: str) -> dict:
        hooks._live_cache.clear()
        return hooks.post_tool({"tool_name": "Read", "session_id": "s268", **CLAUDE,
                                "tool_input": {"file_path": "/repo/notes.txt"},
                                "tool_response": {"type": "text", "file": {"filePath": "/repo/notes.txt",
                                                                           "content": content}}})

    def prompt(self, text: str) -> dict:
        hooks._live_cache.clear()
        return hooks.user_prompt({"prompt": text, "session_id": "s268p", **CLAUDE})

    def test_the_escape_alone_passes_unchanged(self):
        for esc in (HIGH, LOW):
            for text in ("abcdefgh" + esc, "line one " + "abcdefgh" + esc + " two\n", '{"a": "abcdefgh' + esc + '"}'):
                with self.subTest(esc=esc[2:], text_len=len(text)):
                    self.assertEqual(self.bash(text), {})
                    self.assertEqual(self.read(text), {})

    def test_a_secret_next_to_the_escape_is_masked_and_the_escape_stays(self):
        for esc in (HIGH, LOW):
            for text in ("x=abcdefgh" + esc + " token " + TOKEN, '{"a": "abcdefgh' + esc + '", "t": "' + TOKEN + '"}'):
                for answer, field in ((self.bash(text), ("stdout",)), (self.read(text), ("file", "content"))):
                    with self.subTest(esc=esc[2:], field=field):
                        self.assertNotIn(FAILED, shown(answer))
                        out = answer["hookSpecificOutput"]["updatedToolOutput"]
                        for k in field:
                            out = out[k]
                        self.assertNotIn(TOKEN, out)
                        self.assertIn("abcdefgh" + esc, out)

    def test_a_stored_value_next_to_the_escape_is_masked(self):
        out = stdout(self, self.bash("k=abcdefgh" + HIGH + " v=" + STORED + "\n"))
        self.assertEqual(out, "k=abcdefgh" + HIGH + " v=" + self.ref + "\n")

    def test_a_stored_value_written_with_a_whole_pair_still_decodes_and_is_masked(self):
        value = "Pq8Wm3" + chr(0x1F600) + "Zr4Lt7Vn"
        ref = Vault().put(value, "SECRET", "manual", session="s-other").ref
        written = json.dumps(value)[1:-1]
        self.assertIn(PAIR, written)
        out = stdout(self, self.bash("v=" + written + "\n"))
        self.assertEqual(out, "v=" + ref + "\n")

    def test_a_lone_surrogate_character_beside_a_secret_does_not_withhold_the_result(self):
        out = stdout(self, self.bash("x=abcdefgh" + LONE + " token " + TOKEN))
        self.assertTrue(out.startswith("x=abcdefgh" + LONE + " token \u27e6SECRET_"), "masked in place")
        self.assertNotIn(TOKEN, out)

    def test_a_prompt_with_the_escape_is_checked(self):
        for esc in (HIGH, LOW):
            with self.subTest(esc=esc[2:]):
                self.assertNotIn(FAILED, json.dumps(self.prompt("see abcdefgh" + esc + " here")))
                answer = self.prompt("see abcdefgh" + esc + " and " + TOKEN)
                self.assertEqual(answer.get("decision"), "block")
                self.assertNotIn(FAILED, answer.get("reason", ""))
                self.assertNotIn(TOKEN, json.dumps(answer))


class DetectionTests(unittest.TestCase):
    """The library entry points scan the text with the escape, and a value with a lone surrogate in it."""

    def setUp(self):
        self.d = detection.Detector()

    def texts(self):
        for esc in (HIGH, LOW, PAIR):
            yield "x=abcdefgh" + esc + " token " + TOKEN
            yield '{"a": "abcdefgh' + esc + '", "t": "' + TOKEN + '"}'
        yield "x=abcdefgh" + LONE + " token " + TOKEN

    def test_scan_and_findings_with_find_the_secret(self):
        for text in self.texts():
            with self.subTest(n=len(text)):
                for channel in ("tool", "prompt"):
                    self.assertIn(TOKEN, [m.value for m in self.d.scan(text, channel=channel)])
                    self.assertIn(TOKEN, [m.value for m in self.d.findings_with(text, channel=channel).findings])

    def test_fields_and_findings_by_leaf_find_the_secret(self):
        for text in self.texts():
            with self.subTest(n=len(text)):
                at = text.index(TOKEN)
                found = self.d.scan(text, channel="tool", fields=[(at, at + len(TOKEN), ("token",))])
                self.assertIn(TOKEN, [m.value for m in found])
                for layout in ("lines", "json"):
                    pairs = findings_by_leaf(self.d, {"a": text, "b": [text]}, layout=layout)
                    self.assertEqual(sorted(leaf.path for leaf, m in pairs if m.value == TOKEN), [("a",), ("b", 0)])

    def test_a_value_with_a_lone_surrogate_in_it_is_found_and_not_raised(self):
        text = "pass" + "word" + "=Ab3dEf" + LONE + "gh9Kq\n"
        found = self.d.scan(text, channel="tool")
        self.assertTrue(any(LONE in m.value for m in found))
        self.assertFalse(core.is_public_test_value("Ab3dEf" + LONE + "gh9Kq", "SECRET"))

    def test_the_rule_filters_hash_a_lone_surrogate(self):
        v = "Ab3dEf" + LONE + "gh9Kq"
        # 11 ASCII bytes and the 3 bytes of the surrogate, all different: 14 bytes, each once
        self.assertAlmostEqual(rule_filter.entropy(v), math.log2(14), places=9)
        self.assertAlmostEqual(rule_filter.entropy("Ab3dEf"), math.log2(6), places=9)
        self.assertEqual(rule_filter.entropy("aaaa"), 0.0)
        digest = hashlib.sha256(v.encode("utf-8", "surrogatepass")).hexdigest()
        f = rule_filter.compile_filter('equalsAnySha256(finding["secret"], ["' + digest + '"])')
        self.assertTrue(f({"secret": v, "match": v, "line": "", "path": ""}))
        self.assertFalse(f({"secret": "other", "match": "other", "line": "", "path": ""}))


if __name__ == "__main__":
    unittest.main()
