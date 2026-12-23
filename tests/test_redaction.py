"""The redaction of a tool result finds every value on the text as it came and replaces each place once (#260).

The hook replaced the rule hits first, then found the stored values again on the changed text, each as a global
replace in the order of its candidates. A rule hit inside a stored `AUTH <user> <password>` cut the value, and the
user stayed in clear; a shorter stored value replaced first cut a longer one that held it, and the rest of the longer
one stayed in clear (codex review of #253, round 5).
"""
from __future__ import annotations

import os
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one
CONFIG = '{"backend": "jsonfile", "allow_plaintext_store": true}'
Path(_isolate.HOME).mkdir(parents=True, exist_ok=True)
Path(_isolate.HOME, "config.json").write_text(CONFIG)

from maisecrets import detect, hooks, redaction  # noqa: E402
from maisecrets.vault import Vault  # noqa: E402
import _hygiene  # noqa: E402
from _timing import assert_linear  # noqa: E402
from _hygiene import CLAUDE  # noqa: E402

USER = "alice" + "9xy"
PASSWORD = "Qw7" + "Lm2Kx9Pz4"
PIECE = "other" + "piece"


class _Base(unittest.TestCase):
    @classmethod
    def tearDownClass(cls):  # noqa: N802 - unittest hook
        _hygiene.assert_children_ended()

    def setUp(self):
        _hygiene.watch_children(self)
        self.clean()
        _hygiene.patch(self, hooks, "_clipboard", lambda text: True)
        _hygiene.patch(self, hooks, "_scrub_transcript_later", lambda *a, **kw: None)

    def clean(self) -> None:
        import shutil
        for p in Path(_isolate.HOME).iterdir():
            if p.name != "config.json":
                shutil.rmtree(p, ignore_errors=True) if p.is_dir() else p.unlink()
        hooks._live_cache.clear()

    def bash(self, stdout: str) -> str:
        hooks._live_cache.clear()
        out = hooks.post_tool({"hook_event_name": "PostToolUse", "tool_name": "Bash", "session_id": "S1", **CLAUDE,
                               "tool_input": {"command": "cat notes.txt"},
                               "tool_response": {"stdout": stdout, "stderr": ""}})
        return out.get("hookSpecificOutput", {}).get("updatedToolOutput", {}).get("stdout", stdout)

    def prompt(self, text: str) -> str:
        hooks._live_cache.clear()
        cfg = hooks.load_config()
        return hooks._take_values_out(text, hooks._prompt_hits(text), cfg, hooks.Vault(cfg), "S1")[0]


class OneDiscoveryTests(_Base):
    def test_a_rule_hit_inside_a_stored_value_leaves_no_part_of_it_in_clear(self):
        v = Vault()
        v.put(USER, "SECRET", "manual", session="S1")
        v.put(f"AUTH {USER} {PASSWORD}", "SECRET", "manual", session="S1")
        for line_end in ("\n", "\r\n", "\r"):
            with self.subTest(line_end=repr(line_end)):
                text = f"AUTH {USER} {PASSWORD}{line_end}zz{USER}xx{line_end}"
                for out in (self.bash(text), self.prompt(text)):
                    self.assertNotIn(USER, out)
                    self.assertNotIn(PASSWORD, out)

    def test_a_shorter_stored_value_never_cuts_a_longer_one(self):
        short = "Zr4" + "Tq8Wm2Yk"
        v = Vault()
        v.put(short, "SECRET", "manual", session="S1")
        v.put(f"{short}/{PIECE}", "SECRET", "manual", session="S1")
        for line_end in ("\n", "\r\n", "\r"):
            with self.subTest(line_end=repr(line_end)):
                text = f"{short}{line_end}{short}/{PIECE}{line_end}"
                for out in (self.bash(text), self.prompt(text)):
                    self.assertNotIn(PIECE, out)
                    self.assertNotIn(short, out)

    def test_a_stored_value_inside_a_longer_one_never_cuts_its_end(self):
        # the component ends where its longest place ends, not where its last place by start ends
        short = "Qw5" + "Jd2Lx9Ff"
        tail = "ending" + "part"
        v = Vault()
        v.put(short, "SECRET", "manual", session="S1")
        v.put(f"{PIECE}/{short}/{tail}", "SECRET", "manual", session="S1")
        text = f"{short}\n{PIECE}/{short}/{tail}\n"
        for out in (self.bash(text), self.prompt(text)):
            self.assertNotIn(tail, out)
            self.assertNotIn(short, out)

    def test_the_order_the_values_were_stored_in_changes_nothing(self):
        short = "Hv6" + "Nc3Bx7Rp"
        outs = []
        for order in ((short, f"{short}/{PIECE}"), (f"{short}/{PIECE}", short)):
            self.clean()
            v = Vault()
            for value in order:
                v.put(value, "SECRET", "manual", session="S1")
            out = self.bash(f"{short}/{PIECE} and {short}\n")
            self.assertNotIn(PIECE, out)
            # the whole output with each reference as one mark: the same text in both orders
            outs.append(re.sub("\u27e6[A-Z]+_c\\d+(?::[^\u27e7]*)?\u27e7", "<REF>", out))
        self.assertEqual(outs[0], outs[1])
        self.assertEqual(outs[0], "<REF> and <REF>\n")

    def test_a_value_a_rule_finds_once_is_masked_at_its_other_places_too(self):
        # the release before stored the rule hit first and found it again by its fingerprint in the rest of the text
        value = "Kx7Qp2" + "Zr9Lm4Wn"
        out = self.bash(f"password: {value}\nlater {value} here\n")
        self.assertNotIn(value, out)
        self.assertEqual(out.count("\u27e6"), 2)

    def test_a_value_that_crosses_either_end_of_a_hit_is_masked_whole(self):
        # Gate B N8: a hit grown only to the left left the right side in clear
        token = "ghp_" + "Ab12Qx7Lm2" + "Zr9Lm4Wn6Tq8Yk3Pd5Hs1" + "Ux2Fe"
        left, right = "Pq3" + "Vn8Hd ", " Zz9" + "Kk2Vb"
        v = Vault()
        for value in (left + token[:6], token[-6:] + right):
            e = v.put(value, "SECRET", "manual", session="S1")
            v.record_resolve(e.key, "S1", "Bash", "test")
        for out in (self.bash(f"x {left}{token}{right} y\n"), self.prompt(f"x {left}{token}{right} y")):
            for piece in (left.strip(), token[4:], right.strip()):
                self.assertNotIn(piece, out)

    def test_a_failed_call_stores_the_value_a_hit_and_a_stored_value_make(self):
        # Gate B N17: the failure output takes the same one pass; a later output that repeats it is masked whole
        token = "ghp_" + "Ab12Qx7Lm2" + "Zr9Lm4Wn6Tq8Yk3Pd5Hs1" + "Ux2Fe"
        tail = " Zz9" + "Kk2Vb"
        v = Vault()
        e = v.put(token[-6:] + tail, "SECRET", "manual", session="S1")
        v.record_resolve(e.key, "S1", "Bash", "test")
        _hygiene.patch(self, hooks, "_scrub_transcript", lambda *a, **kw: False)
        hooks._live_cache.clear()
        hooks.post_tool_failure({"hook_event_name": "PostToolUseFailure", "tool_name": "Bash", "session_id": "S1",
                                 **CLAUDE, "tool_input": {"command": "x"}, "error": f"bad {token}{tail}\n"})
        live = Vault().live_fingerprints()
        self.assertIn(Vault().fingerprint(token + tail), live)
        self.assertIn(Vault().fingerprint(token), live)
        # a later output that repeats it shows placeholders only, no character of the value
        out = self.bash(f"again {token}{tail}\n")
        self.assertRegex(out, "\\Aagain (\u27e6SECRET_c\\d+\u27e7)+\n\\Z")

    def test_a_value_a_rule_finds_is_not_hunted_inside_a_longer_word_alone(self):
        # codex review of #260: the second search found the value as a substring; the release before found it only as
        # a candidate of a token, and then at every place (a stored `bluebird` alone left `bluebirdhouse` as it was)
        value = "Kx7Qp2" + "Zr9Lm4Wn"
        out = self.bash(f"password: {value}\n{value}house and x{value}\n")
        self.assertIn(f"\n{value}house and x{value}\n", out)
        out = self.bash(f"password: {value}\n{value}house and {value} alone\n")
        self.assertNotIn(value, out)


class PlacesTests(unittest.TestCase):
    def test_a_short_value_next_to_a_rule_hit_is_found(self):
        # the release before replaced the hit first; its placeholder ended in a bracket, which bounds the short value
        rest = "K9m2" + "Lx8Qw4"
        text = "Zq7" + rest
        hit = detect.Match("x", "SECRET", rest, 3, len(text))
        found = redaction.places(text, None, [("Zq7", "<Z>")], hits=[hit])
        self.assertEqual([(p.start, p.end, p.ref) for p in found], [(0, 3, "<Z>")])
        self.assertEqual(redaction.places("aZq7b", None, [("Zq7", "<Z>")]), [])

    def test_eight_and_nine_values_give_the_longest_value_at_each_place(self):
        # codex review of #260: a find per value gave every value at a place, the tree only the longest
        for count in (8, 9):
            needles = ["alpha" + "bet"] + ["alpha"] + [f"w{i}" + "Kx9Lm" for i in range(count - 2)]
            text = "alphabet alpha " + " ".join(needles[2:])
            want = sorted((at, max((n for n in needles if text.startswith(n, at)), key=len))
                          for at in range(len(text)) if any(text.startswith(n, at) for n in needles))
            with self.subTest(count=count):
                self.assertEqual(sorted(redaction.occurrences(text, needles)), want)

    def test_many_values_are_found_in_one_pass_as_a_find_per_value_finds_them(self):
        needles = [f"v{i:03d}" + "Kx9Lm" for i in range(40)] + ["v001Kx9LmLONGER"]
        text = " ".join(needles[::-1]) + " v001Kx9Lm v001Kx9LmLONGER"
        want = sorted((at, n) for at in range(len(text)) for n in [max(
            (n for n in needles if text.startswith(n, at)), key=len, default=None)] if n)
        self.assertEqual(sorted(redaction.occurrences(text, needles)), want)

    def test_many_values_with_a_shared_start_are_found_in_linear_time(self):
        # codex review of #260: numbered labels shared their first characters, and an index of the first characters
        # walked each of them at each place (250 values 0.9 ms, 2000 values 83.5 ms)
        def make(n):
            needles = [f"item-label-{i:06d}-Kx" for i in range(n)]
            return needles, " ".join(needles)
        assert_linear(self, lambda x: redaction.occurrences(x[1], x[0]), make, 4096)


class OneStoreWriteTests(_Base):
    def test_a_result_stores_its_values_in_one_write_and_the_shown_ones_first(self):
        token = "ghp_" + "Ab12Qx7Lm2" + "Zr9Lm4Wn6Tq8Yk3Pd5Hs1" + "Ux2Fe"
        calls = []
        real = Vault.put_many

        def put_many(self, items, *a, **k):
            calls.append([i[0] for i in items])
            return real(self, items, *a, **k)
        # a value this session resolved that reaches past the end of the token: the place and the hit become one value
        tail = " Zz9" + "Kk2Vb"
        v = Vault()
        e = v.put(token[-6:] + tail, "SECRET", "manual", session="S1")
        v.record_resolve(e.key, "S1", "Bash", "test")
        with mock.patch.object(Vault, "put_many", put_many):
            out = self.bash(f"token {token}{tail}\n")
        self.assertNotIn(token[4:], out)
        self.assertNotIn(tail, out)
        self.assertEqual(len(calls), 1)
        # the shown value first, under the budget; the rule hit inside it after, as its own entry
        self.assertEqual(calls[0][0], token + tail)
        self.assertIn(token, calls[0], [(len(x), x.startswith("ghp"), x.endswith("Vb")) for x in calls[0]])


if __name__ == "__main__":
    unittest.main()
