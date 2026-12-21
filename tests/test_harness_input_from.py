"""harness/fake_anthropic.py `input_from`: a scripted tool call takes a value that the client names only at run time,
such as the output file of a command in the background (#242). No server, no client."""
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _isolate  # noqa: E402,F401  first: no client environment, a temp home and temp dir

_tmp = Path(tempfile.mkdtemp(prefix="ms-input-from-"))
(_tmp / "scenario.json").write_text(json.dumps({"turns": [{"text": "ok"}]}))
spec = importlib.util.spec_from_file_location("_harness_fake_anthropic", ROOT / "harness" / "fake_anthropic.py")
F = importlib.util.module_from_spec(spec)
# the module reads its scenario, its output folder and its port from argv when it loads
with mock.patch.object(sys, "argv", ["fake_anthropic.py", str(_tmp / "scenario.json"), str(_tmp / "out"), "0"]):
    spec.loader.exec_module(F)

PATTERN = r"(/[^\s\"\\<>]+\.output)"
READ = {"tool": "Read", "input": {"file_path": "/missing.output"}, "input_from": {"file_path": PATTERN}}


def body(*user_texts: str) -> bytes:
    """A request body whose user messages carry these texts, the last one as a tool result."""
    msgs = [{"role": "user", "content": t} for t in user_texts[:-1]]
    msgs.append({"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1",
                                              "content": user_texts[-1]}]})
    return json.dumps({"messages": msgs}).encode()


class InputFromTests(unittest.TestCase):
    def test_the_field_takes_the_path_the_last_user_message_names(self):
        got = F._with_input_from(READ, body(
            "Command running in background with ID: b1. Output is being written to: /tmp/p/s/tasks/b1.output. You "
            "will be notified when it completes."))
        self.assertEqual(got["input"], {"file_path": "/tmp/p/s/tasks/b1.output"})
        self.assertEqual(READ["input"], {"file_path": "/missing.output"}, "the scenario's own turn stays as it was")

    def test_only_the_last_user_message_counts(self):
        got = F._with_input_from(READ, body("an older notice names /tmp/old/tasks/a0.output", "no path here"))
        self.assertEqual(got["input"], {"file_path": "/missing.output"})

    def test_no_match_keeps_the_scripted_input(self):
        got = F._with_input_from(READ, body("Command was moved to the background, its output is elsewhere"))
        self.assertEqual(got["input"], {"file_path": "/missing.output"})

    def test_a_turn_without_input_from_is_served_as_it_is(self):
        turn = {"tool": "Bash", "input": {"command": "true"}}
        self.assertIs(F._with_input_from(turn, body("Output is being written to: /tmp/x.output")), turn)


if __name__ == "__main__":
    unittest.main()
