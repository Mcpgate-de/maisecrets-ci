"""#255: a ToolSearch result of Claude Code in its known shape gets nothing added and nothing replaced.

Claude Code sends a ToolSearch result to the API as tool_reference blocks. When a PostToolUse answer carries
additionalContext, the client can put it as a text block into the same tool_result, and the API refuses the request
("Tool definitions/code execution functions cannot be mixed with other content"). The session then stays broken until
a rewind. These tests run the result hook as the entry point does (hooks.main: the guarded handler, then the note of a
withheld MCP result) while the name service cannot be asked, with and without `unavailable: withhold`. Only the known
shape is spared ({"matches": [names], "query", "total_deferred_tools"}, harness/golden/PostToolUse_ToolSearch.json):
it gets nothing, also with a value in its query (the API never gets the query). Any other shape or any other tool
is masked as before."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import destinations, hooks, remote_layer, ssh_files, withheld_results  # noqa: E402
from maisecrets.tool_withhold import definitions_only  # noqa: E402
from maisecrets.vault import HOME, Vault  # noqa: E402
from _hygiene import CLAUDE, CODEX  # noqa: E402
import _hygiene  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CONFIG = Path(HOME, "config.json")
DEAD = {"url": "http://127.0.0.1:1/"}          # nothing listens: the name service cannot be asked
VALUE = "tool-search-test-value-" + "2718"     # a stored value: the exact redaction masks it anywhere
NOTE = "the name service did not check the names"
SESSION = "S255"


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
    try:
        withheld_results.path_of(SESSION).unlink()
    except FileNotFoundError:
        pass
    hooks._live_cache.clear()


def _reset_keep_store(**user) -> None:
    CONFIG.write_text(json.dumps({"backend": "jsonfile", "allow_plaintext_store": True, **user}))
    hooks._live_cache.clear()


def _payload(tool: str, response, tool_input: dict | None = None, call: str = "toolu_255") -> dict:
    return {"hook_event_name": "PostToolUse", "tool_name": tool, "session_id": SESSION, "tool_use_id": call,
            **CLAUDE, "tool_input": tool_input or {}, "tool_response": response}


def _search(names: list, query: str) -> dict:
    """A PostToolUse payload of a ToolSearch call in the shape Claude Code gives (harness/golden)."""
    return _payload("ToolSearch", {"matches": names, "query": query, "total_deferred_tools": 40},
                    {"query": query, "max_results": 5})


def _text_result(text: str) -> dict:
    return _payload("Bash", {"stdout": text, "stderr": ""}, {"command": "cat notes.txt"})


ONE = ["mcp__notes__get_page"]
THREE = ["mcp__notes__get_page", "mcp__notes__search", "mcp__tracker__create_issue"]
REF = {"type": "tool_reference", "tool_name": ONE[0]}


def _cases() -> dict:
    return {"one tool_reference": _search(ONE, "select:" + ONE[0]),
            "three tool_references": _search(THREE, "notes tracker"),
            "built-in SendMessage": _search(["SendMessage"], "select:SendMessage")}


def _probes() -> dict:
    """Results with a stored value that are not the known ToolSearch shape, or carry the value in it (Gate B of #255):
    each is masked as before the change."""
    return {"ToolSearch with a text result": _payload("ToolSearch", f"No matching deferred tools found for {VALUE}"),
            "ToolSearch with one more field": _payload("ToolSearch", {"matches": ONE, "query": "select:x",
                                                                      "total_deferred_tools": 3, "note": VALUE}),
            "MCP tool_reference and a text block": _payload("mcp__tools__search",
                                                            [REF, {"type": "text", "text": VALUE}]),
            "MCP tool_reference named by the value": _payload("mcp__tools__search",
                                                              [{"type": "tool_reference", "tool_name": VALUE}]),
            "MCP tool_reference and structuredContent": _payload("mcp__tools__search",
                                                                 {"content": [REF], "structuredContent": {"v": VALUE}})}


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

    def test_the_control_other_results_get_the_note_while_the_name_service_is_down(self):
        _reset(remote_detector=DEAD)
        controls = {"a Bash text": _text_result("a row of the log\n"),
                    "an MCP text block": _payload("mcp__notes__get", [{"type": "text", "text": "a row of the log"}]),
                    "MCP tool_reference blocks only": _payload("mcp__tools__search", [REF]),
                    "ToolSearch with no match": _search([], "select:nothing"),
                    "ToolSearch with a text result": _payload("ToolSearch", "No matching deferred tools found")}
        for name, payload in controls.items():
            with self.subTest(name):
                self.assertIn(NOTE, _answer(payload)["hookSpecificOutput"]["additionalContext"])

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

    def test_a_value_in_a_tool_search_result_or_in_another_shape_is_masked_as_before(self):
        Vault().put(VALUE, "SECRET", "manual", session=SESSION)
        for name, payload in {"a Bash text": _text_result(f"the value {VALUE} here\n"), **_probes()}.items():
            with self.subTest(name):
                answer = _answer(payload)
                self.assertIn("updatedToolOutput", answer.get("hookSpecificOutput") or {}, answer)
                self.assertNotIn(VALUE, json.dumps(answer))
        for name, payload in _cases().items():
            with self.subTest(name):
                self.assertUntouched(_answer(payload))

    def test_a_value_in_the_query_of_a_tool_search_result_adds_nothing(self):
        # the API gets only the tool_reference blocks, never the query, and the model wrote the query itself: a masking
        # note there would bring back the refused request (Gate B of #255), with the name service down too
        Vault().put(VALUE, "SECRET", "manual", session=SESSION)
        for conf in ({}, {"remote_detector": DEAD}, {"remote_detector": {**DEAD, "unavailable": "withhold"}}):
            with self.subTest(conf=conf):
                _reset_keep_store(**conf)
                control = _answer(_text_result(f"the value {VALUE} here\n"))
                self.assertNotIn(VALUE, json.dumps(control), "premise: the stored value is masked in a text result")
                self.assertUntouched(_answer(_search(ONE, "select:" + ONE[0] + " " + VALUE)))

    def test_the_note_of_a_withheld_mcp_result_waits_for_the_first_result_that_may_carry_it(self):
        withheld_results.note(SESSION, [["task-255", "slow/lookup"]])
        self.assertUntouched(_answer(_search(ONE, "select:" + ONE[0])))
        self.assertUntouched(_answer(_search(THREE, "notes tracker")))
        first = _answer(_text_result("a row\n"))
        self.assertIn("(task task-255 (slow/lookup))", first["hookSpecificOutput"]["additionalContext"])
        self.assertNotIn("hookSpecificOutput", _answer(_text_result("a row\n")), "the note comes once")

    def test_a_tool_search_result_still_marks_its_call_as_run(self):
        _reset(secret_destinations="observe")
        with mock.patch.object(destinations, "commit") as dest, mock.patch.object(ssh_files, "commit") as ssh:
            self.assertEqual(hooks._post_tool_guarded(_search(ONE, "select:" + ONE[0])), {})
        dest.assert_called_once_with("toolu_255", SESSION, None)
        ssh.assert_called_once_with("toolu_255")

    def test_only_the_known_shape_of_tool_search_counts(self):
        good = _search(ONE, "select:" + ONE[0])
        self.assertTrue(definitions_only(good))
        bad = {"another tool": {**good, "tool_name": "mcp__tools__search"},
               "no matches": _search([], "q"),
               "a match that is no string": _search([{"name": ONE[0]}], "q"),
               "one more field": {**good, "tool_response": {**good["tool_response"], "note": "x"}},
               "a list of tool_reference blocks": {**good, "tool_response": [REF]},
               "a text": {**good, "tool_response": "No matching deferred tools found"}}
        for name, payload in bad.items():
            with self.subTest(name):
                self.assertFalse(definitions_only(payload))

    def test_codex_keeps_its_answers(self):
        # Codex has no ToolSearch: a Codex payload is never taken for a ToolSearch result
        payload = _search(ONE, "select:" + ONE[0])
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
