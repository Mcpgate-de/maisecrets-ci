"""#255: a result that holds tool definitions only (Claude Code's ToolSearch) gets nothing added and nothing replaced.

Claude Code sends a ToolSearch result to the API as tool_reference blocks. When a PostToolUse answer carries
additionalContext, the client puts it as a text block into the same tool_result, and the API refuses the request
("Tool definitions/code execution functions cannot be mixed with other content"). The session then stays broken until
a rewind. These tests run the result hook as the entry point does (hooks.main: the guarded handler, then the note of a
withheld MCP result) while the name service cannot be asked, with and without `unavailable: withhold`, and while a
value is masked. A normal text result is the control: it still gets the note."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import hooks, remote_layer, withheld_results  # noqa: E402
from maisecrets.vault import HOME, Vault  # noqa: E402
from _hygiene import CLAUDE, CODEX  # noqa: E402
import _hygiene  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CONFIG = Path(HOME, "config.json")
DEAD = {"url": "http://127.0.0.1:1/"}          # nothing listens: the name service cannot be asked
VALUE = "tool-search-test-value-" + "2718"     # a stored value: the exact redaction masks it anywhere
NOTE = "the name service did not check the names"


def tearDownModule():  # noqa: N802 - unittest hook
    _reset()
    _hygiene.assert_pristine()


def _reset(**user) -> None:
    CONFIG.write_text(json.dumps({"backend": "jsonfile", "allow_plaintext_store": True, **user}))
    for f in ("index.json", "vault.json", "audit.log", "events.log", "ner-rate.json"):
        try:
            os.unlink(Path(HOME, f))
        except FileNotFoundError:
            pass
    hooks._live_cache.clear()


def _search(names: list, query: str, tool: str = "ToolSearch") -> dict:
    """A PostToolUse payload of a ToolSearch call: the tool's own result names the tools it loaded."""
    return {"hook_event_name": "PostToolUse", "tool_name": tool, "session_id": "S255", **CLAUDE,
            "tool_input": {"query": query, "max_results": 5},
            "tool_response": {"matches": names, "query": query, "total_deferred_tools": 40}}


def _references(names: list, tool: str = "mcp__tools__search") -> dict:
    """A result whose content is tool_reference blocks only, from a tool of another name."""
    return {"hook_event_name": "PostToolUse", "tool_name": tool, "session_id": "S255", **CLAUDE,
            "tool_input": {}, "tool_response": [{"type": "tool_reference", "tool_name": n} for n in names]}


def _text_result(text: str) -> dict:
    return {"hook_event_name": "PostToolUse", "tool_name": "Bash", "session_id": "S255", **CLAUDE,
            "tool_input": {"command": "cat notes.txt"}, "tool_response": {"stdout": text, "stderr": ""}}


ONE = ["mcp__notes__get_page"]
THREE = ["mcp__notes__get_page", "mcp__notes__search", "mcp__tracker__create_issue"]


def _cases(query_extra: str = "") -> dict:
    return {"one tool_reference": _search(ONE, "select:" + ONE[0] + query_extra),
            "three tool_references": _search(THREE, "notes tracker" + query_extra),
            "built-in SendMessage": _search(["SendMessage"], "select:SendMessage" + query_extra),
            "content of tool_references only": _references(THREE)}


def _answer(payload: dict) -> dict:
    """The answer of the result hook as hooks.main gives it: the guarded handler, then the withheld-result note."""
    return withheld_results.with_note("post-tool", payload, hooks._post_tool_guarded(payload))


class ToolSearchResultTests(unittest.TestCase):
    def setUp(self):
        _reset()
        remote_layer.NER_DOWN.clear()
        remote_layer.NER_DOWN["v"] = False

    def assertUntouched(self, answer: dict) -> None:   # noqa: N802 - unittest style
        hso = answer.get("hookSpecificOutput") or {}
        self.assertNotIn("additionalContext", hso, answer)
        self.assertNotIn("updatedToolOutput", hso, answer)
        self.assertNotIn("updatedMCPToolOutput", hso, answer)
        self.assertNotIn("decision", answer, answer)
        self.assertNotIn("systemMessage", answer, answer)

    def test_the_control_a_text_result_gets_the_note_while_the_name_service_is_down(self):
        _reset(remote_detector=DEAD)
        answer = _answer(_text_result("a row of the log\n"))
        self.assertIn(NOTE, answer["hookSpecificOutput"]["additionalContext"])
        # an MCP result of text blocks, and one with a text block next to a tool_reference: no definitions only
        for content in ([{"type": "text", "text": "a row of the log"}],
                        [{"type": "tool_reference", "tool_name": ONE[0]}, {"type": "text", "text": "a row"}]):
            with self.subTest(content=content):
                mcp = {**_references([]), "tool_response": content}
                self.assertIn(NOTE, _answer(mcp)["hookSpecificOutput"]["additionalContext"])

    def test_a_tool_search_result_gets_no_note_while_the_name_service_is_down(self):
        _reset(remote_detector=DEAD)
        for name, payload in _cases().items():
            with self.subTest(name):
                self.assertUntouched(_answer(payload))

    def test_a_tool_search_result_is_never_withheld_with_unavailable_withhold(self):
        _reset(remote_detector={**DEAD, "unavailable": "withhold"})
        control = _answer(_text_result("a row of the log\n"))
        self.assertTrue(str(control["hookSpecificOutput"]["updatedToolOutput"]).startswith(
            "[maisecrets withheld this tool result"), "premise: withhold replaces a text result")
        for name, payload in _cases().items():
            with self.subTest(name):
                self.assertUntouched(_answer(payload))

    def test_a_tool_search_result_gets_no_masking_note_and_no_replaced_output(self):
        Vault().put(VALUE, "SECRET", "manual", session="S255")
        control = _answer(_text_result(f"the value {VALUE} here\n"))
        self.assertNotIn(VALUE, json.dumps(control), "premise: the stored value is masked in a text result")
        self.assertIn("additionalContext", control["hookSpecificOutput"])
        for name, payload in _cases(" " + VALUE).items():
            with self.subTest(name):
                self.assertUntouched(_answer(payload))

    def test_a_tool_search_result_does_not_carry_the_note_of_a_withheld_mcp_result(self):
        # the note waits for the next answer that may carry it (withheld_results.take is not called)
        taken = []
        orig = withheld_results.take
        withheld_results.take = lambda s: taken.append(s) or "maisecrets: the result of the MCP call was withheld"
        self.addCleanup(setattr, withheld_results, "take", orig)
        self.assertUntouched(withheld_results.with_note("post-tool", _search(ONE, "select:" + ONE[0]), {}))
        self.assertEqual(taken, [])
        out = withheld_results.with_note("post-tool", _text_result("x\n"), {})
        self.assertIn("withheld", out["hookSpecificOutput"]["additionalContext"], "the control carries it")

    def test_codex_keeps_its_answers(self):
        # Codex has no ToolSearch: a Codex payload is never taken for a definitions-only result
        from maisecrets.tool_withhold import definitions_only
        for payload in (_references(ONE), _search(ONE, "select:" + ONE[0])):
            codex = {k: v for k, v in payload.items() if k != "prompt_id"}
            codex.update(CODEX)
            self.assertTrue(definitions_only(payload))
            self.assertFalse(definitions_only(codex))

    def test_the_entry_point_answers_nothing_for_a_tool_search_result(self):
        # the whole hook process, as Claude Code starts it: no added block, no replaced result
        tmp = tempfile.TemporaryDirectory(prefix="ms255-home-")
        self.addCleanup(tmp.cleanup)
        home = tmp.name
        Path(home, "config.json").write_text(json.dumps({"backend": "jsonfile", "allow_plaintext_store": True,
                                                         "remote_detector": DEAD}))
        env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "CODEX_"))}
        env.update({"MAISECRETS_HOME": home, "TMPDIR": tempfile.gettempdir()})

        def run(payload: dict) -> dict:
            r = subprocess.run([sys.executable, str(ROOT / "hooks" / "dispatch.py"), "post-tool"],
                               input=json.dumps(payload), capture_output=True, text=True, env=env, timeout=60,
                               cwd=tempfile.gettempdir())
            self.assertEqual(r.returncode, 0, r.stderr)
            return json.loads(r.stdout)
        self.assertIn(NOTE, json.dumps(run(_text_result("a row of the log\n"))), "the control gets the note")
        for name, payload in _cases().items():
            with self.subTest(name):
                self.assertEqual(run(payload), {})


if __name__ == "__main__":
    unittest.main()
