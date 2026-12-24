"""Half a surrogate pair, as an escape written as text or as a character, does not withhold the result (#268).

A file that holds the six characters backslash, u, d, 8, 0, 0 is valid UTF-8. The exact match of stored values
decodes each token as a JSON string (tool_output._candidates), and the decoded copy of such a token is a lone
surrogate. Its fingerprint encoded it as UTF-8, raised UnicodeEncodeError, and the hook withheld the whole Bash or Read
result ("an internal error (UnicodeEncodeError)"). The check runs as soon as the store holds one live value, and a
secret in the same result is enough to make one.

A client payload can also hold half a pair as an escape of its JSON, which json.loads makes a real lone surrogate in
the str. The store and the pending prompt raised on it too. The hooks now write each such character as its escape
text first (tool_output.escape_lone_surrogates), and the exact match also tries the pieces of a token between its JSON
escapes, so a stored value right after an escape (a line break, a pair, half a pair) is found.

Each escape here is built from parts at run time: the raw form in a test log stops the hook of a session that reads
the log.

Run: python3 -m unittest tests.test_lone_surrogate_escape -v
"""
from __future__ import annotations

import hashlib
import io
import json
import math
import os
import re
import shutil
import sys
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402  first: a temp vault home, never the real one
Path(_isolate.HOME).mkdir(parents=True, exist_ok=True)
Path(_isolate.HOME, "config.json").write_text('{"backend": "jsonfile", "allow_plaintext_store": true}')

from maisecrets import detection, hooks  # noqa: E402
from maisecrets.detection import core, remote, rule_filter  # noqa: E402
from maisecrets.detection.leaves import findings_by_leaf  # noqa: E402
from maisecrets.tool_output import EscapedKeyCollision  # noqa: E402
from maisecrets.pending_prompts import _pending_path  # noqa: E402
from maisecrets.vault import Vault  # noqa: E402
import _hygiene  # noqa: E402
from _hygiene import CLAUDE  # noqa: E402

BS = chr(92)
HIGH = BS + "u" + "d800"                       # half a pair, as text
LOW = BS + "u" + "dc00"
PAIR = BS + "u" + "d83d" + BS + "u" + "de00"   # a whole pair: one emoji
LONE = chr(0xD800)                             # a lone surrogate character in the str itself
LONE_TEXT = HIGH                               # what the hook writes in its place
STORED = "Kx7Qp2" + "Zr9Lm4Wn"
TOKEN = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
PW = "pass" + "word"
FAILED = "could not check"
PLACEHOLDER = "\u27e6SECRET_c[0-9]+[^\u27e7]*\u27e7"


def reset() -> None:
    for name in ("index.json", "vault.json", "audit.log", "events.log", "hooks.log"):
        Path(_isolate.HOME, name).unlink(missing_ok=True)
    shutil.rmtree(Path(_isolate.HOME, "pending"), ignore_errors=True)
    hooks._live_cache.clear()


def replaced(test: unittest.TestCase, answer: dict, *path: str) -> str:
    """The replaced output at `path` as the model gets it; fails when the hook left the result as it was or refused
    it."""
    test.assertNotIn(FAILED, json.dumps(answer))
    out = answer.get("hookSpecificOutput", {}).get("updatedToolOutput")
    test.assertIsInstance(out, dict, "the hook replaced the output")
    for k in path:
        out = out[k]
    test.assertIsInstance(out, str)
    return out


class _HookCase(unittest.TestCase):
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

    def stdout(self, text: str) -> str:
        return replaced(self, self.bash(text), "stdout")

    def content(self, text: str) -> str:
        return replaced(self, self.read(text), "file", "content")

    def prompt(self, text: str) -> dict:
        hooks._live_cache.clear()
        return hooks.user_prompt({"prompt": text, "session_id": "s268p", **CLAUDE})

    def blocked(self, text: str, value: str) -> str:
        """The prompt is blocked, and the prompt that waits for /maisecrets send has a placeholder for the value;
        returns that waiting prompt."""
        answer = self.prompt(text)
        self.assertEqual(answer.get("decision"), "block")
        self.assertNotIn(FAILED, answer.get("reason", ""))
        self.assertNotIn(value, json.dumps(answer))
        waiting = _pending_path("s268p").read_text(encoding="utf-8")
        self.assertNotIn(value, waiting)
        self.assertRegex(waiting, PLACEHOLDER)
        return waiting

    def clean(self, text: str) -> None:
        """A prompt with nothing to mask goes through as it is: no answer, and nothing waits."""
        _pending_path("s268p").unlink(missing_ok=True)
        self.assertEqual(self.prompt(text), {})
        self.assertFalse(_pending_path("s268p").exists())


class EscapeTextTests(_HookCase):
    """The six characters as text, in a Bash result, a Read result and a prompt."""

    def test_the_escape_alone_passes_unchanged(self):
        for esc in (HIGH, LOW):
            for text in ("abcdefgh" + esc, "line one " + "abcdefgh" + esc + " two\n", '{"a": "abcdefgh' + esc + '"}'):
                with self.subTest(esc=esc[2:], text_len=len(text)):
                    self.assertEqual(self.bash(text), {})
                    self.assertEqual(self.read(text), {})

    def test_a_secret_next_to_the_escape_is_masked_and_the_escape_stays(self):
        for esc in (HIGH, LOW):
            for text in ("x=abcdefgh" + esc + " token " + TOKEN, '{"a": "abcdefgh' + esc + '", "t": "' + TOKEN + '"}'):
                for out in (self.stdout(text), self.content(text)):
                    with self.subTest(esc=esc[2:]):
                        self.assertNotIn(TOKEN, out)
                        self.assertEqual(re.sub(PLACEHOLDER, "P", out), text.replace(TOKEN, "P"))

    def test_a_stored_value_next_to_the_escape_is_masked(self):
        out = self.stdout("k=abcdefgh" + HIGH + " v=" + STORED + "\n")
        self.assertEqual(out, "k=abcdefgh" + HIGH + " v=" + self.ref + "\n")

    def test_a_stored_value_right_after_a_json_escape_is_masked(self):
        for esc in (BS + "n", BS + "t", BS + '"', PAIR, HIGH, LOW):
            for text in ("x " + esc + STORED + " y\n", '{"a": "x' + esc + STORED + '"}\n', "v=" + STORED + esc + "\n",
                         "x " + esc + STORED + "/y\n", "x " + esc + STORED + ". y\n", "x " + esc + STORED + ").\n"):
                with self.subTest(esc=esc[1:], n=len(text)):
                    self.assertEqual(self.stdout(text), text.replace(STORED, self.ref))
                    self.assertEqual(self.content(text), text.replace(STORED, self.ref))
                    self.blocked(text, STORED)

    def test_a_stored_value_written_with_a_whole_pair_still_decodes_and_is_masked(self):
        # a guard: 54109c18 passes it too; the skip of a lone surrogate must not drop the decoded copy of a pair
        value = "Pq8Wm3" + chr(0x1F600) + "Zr4Lt7Vn"
        ref = Vault().put(value, "SECRET", "manual", session="s-other").ref
        written = json.dumps(value)[1:-1]
        self.assertIn(PAIR, written)
        self.assertEqual(self.stdout("v=" + written + "\n"), "v=" + ref + "\n")

    def test_a_longer_stored_value_that_holds_a_shorter_one_is_masked_whole(self):
        inner = "Wq4Zp8Lm" + "Rt6Ys2"
        outers = ("alpha betaQ7" + BS + "n" + inner, "alpha betaQ7/" + inner)
        ref_in = Vault().put(inner, "SECRET", "manual", session="s-other").ref
        refs = [Vault().put(outer, "SECRET", "manual", session="s-other").ref for outer in outers]
        self.assertEqual(len({ref_in, *refs}), 3)
        for outer, ref_out in zip(outers, refs):
            with self.subTest(sep=outer[12:13]):
                text = "cfg: " + outer + "\n"
                self.assertEqual(self.stdout(text), "cfg: " + ref_out + "\n")
                self.assertEqual(self.content(text), "cfg: " + ref_out + "\n")
                self.assertEqual(self.blocked("cfg: " + outer, outer), "cfg: " + ref_out)

    def test_a_long_run_of_backslashes_is_checked_in_linear_time(self):
        # the escape split once tried each backslash of a run: 32,000 took 11 s, and the watchdog stops at 16 s
        for n in (64000,):
            start = time.monotonic()
            self.assertEqual(self.bash(BS * n + " " + STORED + "\n")["hookSpecificOutput"]["updatedToolOutput"]
                             ["stdout"], BS * n + " " + self.ref + "\n")
            self.assertLess(time.monotonic() - start, 5.0, "a quadratic split takes about 45 s here")

    def test_a_prompt_with_the_escape_is_checked(self):
        for esc in (HIGH, LOW):
            with self.subTest(esc=esc[2:]):
                self.clean("see abcdefgh" + esc + " here")
                waiting = self.blocked("see abcdefgh" + esc + " and " + TOKEN, TOKEN)
                self.assertEqual(re.sub(PLACEHOLDER, "P", waiting), "see abcdefgh" + esc + " and P")
                waiting = self.blocked("see " + esc + STORED + " here", STORED)
                self.assertEqual(waiting, "see " + esc + self.ref + " here")


class LoneCharacterTests(_HookCase):
    """Half a pair as a character of the str: the client's JSON held its escape."""

    SHAPES = ("v=" + STORED + LONE + "\n", "x " + STORED + LONE + " y\n", "x " + LONE + STORED + " y\n",
              '{"v": "' + STORED + LONE + '"}')

    def test_a_stored_value_glued_to_it_is_masked(self):
        for text in self.SHAPES:
            want = text.replace(LONE, LONE_TEXT).replace(STORED, self.ref)
            with self.subTest(n=len(text)):
                self.assertEqual(self.stdout(text), want)
                self.assertEqual(self.content(text), want)
                self.blocked(text, STORED)

    def test_a_key_with_it_is_written_as_its_escape(self):
        hooks._live_cache.clear()
        out = hooks.post_tool({"tool_name": "mcp__srv__read", "session_id": "s268", **CLAUDE, "tool_input": {},
                               "tool_response": {"k" + LONE: "x " + STORED + " y", "plain": "z"}})
        self.assertEqual(out["hookSpecificOutput"]["updatedToolOutput"],
                         {"k" + LONE_TEXT: "x " + self.ref + " y", "plain": "z"})
        hooks._live_cache.clear()
        self.assertEqual(hooks.post_tool({"tool_name": "mcp__srv__read", "session_id": "s268", **CLAUDE,
                                          "tool_input": {}, "tool_response": {"k" + LONE: "nothing here"}}), {})

    def test_a_result_that_is_a_list_of_texts_is_masked(self):
        hooks._live_cache.clear()
        out = hooks.post_tool({"tool_name": "mcp__srv__read", "session_id": "s268", **CLAUDE, "tool_input": {},
                               "tool_response": ["x " + STORED + LONE + " y", "plain"]})
        self.assertEqual(out["hookSpecificOutput"]["updatedToolOutput"],
                         ["x " + self.ref + LONE_TEXT + " y", "plain"])

    def test_a_secret_beside_it_is_masked_and_it_is_written_as_its_escape(self):
        text = "x=abcdefgh" + LONE + " token " + TOKEN
        for out in (self.stdout(text), self.content(text)):
            self.assertNotIn(TOKEN, out)
            self.assertEqual(re.sub(PLACEHOLDER, "P", out), "x=abcdefgh" + LONE_TEXT + " token P")

    def test_a_value_with_it_inside_is_masked_not_withheld(self):
        text = PW + "=Ab3dEf" + LONE + "gh9Kq7\n"
        for out in (self.stdout(text), self.content(text)):
            self.assertNotIn("Ab3dEf", out)
            self.assertRegex(out, "^" + PW + "=" + PLACEHOLDER + "\n$")

    def test_it_alone_leaves_the_result_as_it_was(self):
        self.assertEqual(self.bash("abcdefgh" + LONE + " y"), {})
        self.assertEqual(self.read("abcdefgh" + LONE + " y"), {})

    def test_a_prompt_with_it_is_checked(self):
        self.clean("see abcdefgh" + LONE + " here")
        waiting = self.blocked("see " + LONE + " and " + TOKEN, TOKEN)
        self.assertEqual(re.sub(PLACEHOLDER, "P", waiting), "see " + LONE_TEXT + " and P")
        waiting = self.blocked(PW + "=Ab3dEf" + LONE + "gh9Kq7", "Ab3dEf")
        self.assertRegex(waiting, "^" + PW + "=" + PLACEHOLDER + "$")

    def test_a_failed_command_with_it_stores_the_value_and_names_its_placeholder(self):
        hooks._live_cache.clear()
        out = hooks.post_tool_failure({"hook_event_name": "PostToolUseFailure", "tool_name": "Bash",
                                       "tool_input": {"command": "x"}, "session_id": "s268f", **CLAUDE,
                                       "error": "Exit code 3\n" + STORED + LONE + " and " + PW + "=Ab3dEf" + LONE
                                                + "gh9Kq7"})
        self.assertNotIn(FAILED, json.dumps(out))
        ctx = out["hookSpecificOutput"]["additionalContext"]
        self.assertIn(self.ref, ctx, "the stored value is named")
        self.assertNotIn("Ab3dEf", json.dumps(out))
        v = Vault()
        key = v.live_fingerprints().get(v.fingerprint("Ab3dEf" + LONE_TEXT + "gh9Kq7"))
        self.assertIsNotNone(key, "the new value is stored, with its escape text")
        ref = next(e.ref for e in v.list() if e.key == key)
        self.assertIn(ref, ctx, "the model learns the placeholder of the new value")

    def test_a_key_that_becomes_the_same_as_another_fails_closed(self):
        lone_key, text_key = "k" + LONE, "k" + LONE_TEXT
        for first, second in ((lone_key, text_key), (text_key, lone_key)):
            for value in ("x " + STORED + " y", "nothing here"):
                with self.subTest(first_is_lone=first == lone_key, hit=value != "nothing here"):
                    payload = {"tool_name": "mcp__srv__read", "session_id": "s268", **CLAUDE, "tool_input": {},
                               "tool_response": {first: "plain", second: value}}
                    with self.assertRaises(EscapedKeyCollision):
                        hooks.post_tool(payload)
                    with self.assertRaises(EscapedKeyCollision):
                        hooks.user_prompt({"prompt": "p", "session_id": "s268p", **CLAUDE, first: 1, second: value})

    def test_the_hook_withholds_a_result_with_such_keys(self):
        for first, second in (("k" + LONE, "k" + LONE_TEXT), ("k" + LONE_TEXT, "k" + LONE)):
            payload = {"hook_event_name": "PostToolUse", "tool_name": "mcp__srv__read", "session_id": "s268",
                       **CLAUDE, "tool_input": {}, "tool_response": {first: "plain", second: "x " + STORED + " y"}}
            buf = io.StringIO()
            with mock.patch.object(sys, "stdin", io.StringIO(json.dumps(payload))), redirect_stdout(buf):
                self.assertEqual(hooks.main(["hook", "post-tool"]), 0)
            self.assertIn("an internal error (EscapedKeyCollision)", buf.getvalue())
            self.assertNotIn(STORED, buf.getvalue())
            self.assertNotIn("plain", buf.getvalue())

    def test_the_mod_rewrite_of_a_prompt_with_it_masks_the_secret(self):
        hooks._live_cache.clear()
        answer = hooks.rewrite_prompt({"prompt": "see " + STORED + LONE + " and " + TOKEN, "session_id": "s268m",
                                       "cwd": "", "origin": "composer"})
        self.assertEqual(re.sub(PLACEHOLDER, "P", answer["text"].replace(self.ref, "P")),
                         "see P" + LONE_TEXT + " and P")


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
        text = PW + "=Ab3dEf" + LONE + "gh9Kq\n"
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

    def test_the_name_service_body_takes_a_lone_surrogate_at_the_same_length(self):
        d = remote.RemoteDetector("http://127.0.0.1:9/", format="hf", allow_network=False, mask=True)
        for text in ("a" + LONE + "b", "a" + HIGH + "b"):
            sent = json.loads(d._body(text).decode("utf-8"))["inputs"]
            self.assertEqual(len(sent), len(text), "the offsets of the answer stay those of the text")
            self.assertEqual(sent.replace("\ufffd", "?"), text.replace(LONE, "?"))


if __name__ == "__main__":
    unittest.main()
