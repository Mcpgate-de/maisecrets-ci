"""harness/fake_anthropic.py: `input_from` gives a scripted tool call a value that the client names only at run time,
such as the output file of a command in the background, and `route` serves only the messages endpoints (#242).
No server, no client."""
import importlib.util
import json
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

# a direct opener: the system proxy (macOS reads it from the system settings) never sees the local fake upstream
_DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _isolate  # noqa: E402,F401  first: no client environment, a temp home and temp dir

spec = importlib.util.spec_from_file_location("_harness_fake_anthropic", ROOT / "harness" / "fake_anthropic.py")
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)

READ = {"tool": "Read", "input": {"file_path": "/missing.output"}, "input_from": {"file_path": F.OUTPUT_FILE}}


def body(*user_texts: str) -> bytes:
    """A request body whose user messages carry these texts, the last one as a tool result."""
    msgs = [{"role": "user", "content": t} for t in user_texts[:-1]]
    msgs.append({"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1",
                                              "content": user_texts[-1]}]})
    return json.dumps({"messages": msgs}).encode()


def path_of(text: str) -> str:
    return F._with_input_from(READ, body(text))["input"]["file_path"]


class InputFromTests(unittest.TestCase):
    def test_the_field_takes_the_path_the_last_user_message_names(self):
        got = F._with_input_from(READ, body(
            "Command running in background with ID: b1. Output is being written to: /tmp/p/s/tasks/b1.output. You "
            "will be notified when it completes."))
        self.assertEqual(got["input"], {"file_path": "/tmp/p/s/tasks/b1.output"})
        self.assertEqual(READ["input"], {"file_path": "/missing.output"}, "the scenario's own turn stays as it was")

    def test_a_path_with_spaces_and_other_letters_is_taken_whole(self):
        self.assertEqual(path_of("Output is being written to: /tmp/my project/Ärger ü/tasks/b2.output. You will"),
                         "/tmp/my project/Ärger ü/tasks/b2.output")

    def test_the_path_of_a_notification_is_taken(self):
        self.assertEqual(path_of("<task-notification>\n<task-id>b3</task-id>\n<output-file>/tmp/a b/tasks/b3.output"
                                 "</output-file>\n<status>completed</status>"), "/tmp/a b/tasks/b3.output")

    def test_a_path_with_an_inner_dot_output_is_taken_whole(self):
        self.assertEqual(path_of("<output-file>/tmp/x.output dir/tasks/a.output</output-file>"),
                         "/tmp/x.output dir/tasks/a.output")
        self.assertEqual(path_of("Output is being written to: /tmp/x.output dir/tasks/a.output. You will be told."),
                         "/tmp/x.output dir/tasks/a.output")
        self.assertEqual(path_of("Output is being written to: /tmp/x.output.d/a.output"), "/tmp/x.output.d/a.output")
        self.assertEqual(path_of("Output is being written to: /tmp/x.output. dir/tasks/a.output. You will be notified"),
                         "/tmp/x.output. dir/tasks/a.output")

    def test_the_first_of_several_paths_is_taken(self):
        self.assertEqual(path_of("Output is being written to: /tmp/one.output. You will be notified. "
                                 "<output-file>/tmp/two.output</output-file>"), "/tmp/one.output")

    def test_a_text_block_and_a_list_of_blocks_in_a_tool_result_are_read(self):
        b = json.dumps({"messages": [{"role": "user", "content": [
            {"type": "text", "text": "a note"},
            {"type": "tool_result", "tool_use_id": "t", "content": [
                {"type": "text", "text": "Output is being written to: /tmp/c d/x.output."}]}]}]}).encode()
        self.assertEqual(F._with_input_from(READ, b)["input"]["file_path"], "/tmp/c d/x.output")

    def test_only_the_last_user_message_counts(self):
        got = F._with_input_from(READ, body("Output is being written to: /tmp/old/tasks/a0.output.", "no path here"))
        self.assertEqual(got["input"], {"file_path": "/missing.output"})

    def test_no_match_keeps_the_scripted_input(self):
        got = F._with_input_from(READ, body("Command was moved to the background, its output is elsewhere"))
        self.assertEqual(got["input"], {"file_path": "/missing.output"})

    def test_a_turn_without_input_from_is_served_as_it_is(self):
        turn = {"tool": "Bash", "input": {"command": "true"}}
        self.assertIs(F._with_input_from(turn, body("Output is being written to: /tmp/x.output")), turn)


class RouteTests(unittest.TestCase):
    def test_the_messages_endpoint_with_and_without_a_prefix(self):
        for path in ("/v1/messages", "/v1/messages?beta=true", "/anthropic/v1/messages", "/v1/messages/"):
            self.assertEqual(F.route(path), "messages", path)

    def test_the_token_count_endpoint(self):
        for path in ("/v1/messages/count_tokens", "/anthropic/v1/messages/count_tokens?beta=true"):
            self.assertEqual(F.route(path), "count_tokens", path)

    def test_other_paths_are_no_endpoint(self):
        for path in ("/health?next=/v1/messages", "/v1/messages/count_tokens_extra", "/v1/messagesx",
                     "/v1/messages/batches", "/", "/x/v1/messages/other"):
            self.assertIsNone(F.route(path), path)



class TokenCountRecordTests(unittest.TestCase):
    """The server itself: a token count request is kept (count_tokens_*.json) and takes no turn and no request
    number (#242: before, its body was answered and lost, so no leak scan read it)."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="ms-fake-up-"))
        (self.dir / "scenario.json").write_text(json.dumps({"turns": [{"text": "first turn"}]}))
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        self.err = (self.dir / "err").open("wb")
        self.addCleanup(self.err.close)
        self.proc = subprocess.Popen([sys.executable, str(ROOT / "harness" / "fake_anthropic.py"),
                                      str(self.dir / "scenario.json"), str(self.dir / "out"), str(self.port)],
                                     stdout=subprocess.DEVNULL, stderr=self.err)
        self.addCleanup(self.proc.wait, 10)
        self.addCleanup(self.proc.terminate)
        deadline = time.monotonic() + 30   # a slow CI runner (macOS) needs more than 5 s for the start
        while time.monotonic() < deadline and self.proc.poll() is None:
            try:
                _DIRECT.open(f"http://127.0.0.1:{self.port}/", timeout=0.5)
                return
            except OSError:
                time.sleep(0.1)
        self.fail(f"the fake upstream did not start (exit {self.proc.poll()}): "
                  f"{(self.dir / 'err').read_text(errors='replace')[-400:]}")

    def post(self, path, body):
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=json.dumps(body).encode(),
                                     headers={"content-type": "application/json"})
        with _DIRECT.open(req, timeout=5) as r:
            return r.read().decode()

    def test_a_token_count_is_kept_apart_and_takes_no_turn(self):
        answer = json.loads(self.post("/v1/messages/count_tokens?beta=true",
                                      {"messages": [{"role": "user", "content": "count-me-marker"}]}))
        self.assertEqual(answer, {"input_tokens": 100})
        out = self.dir / "out"
        self.assertIn("count-me-marker", (out / "count_tokens_00.json").read_text())
        self.assertEqual(list(out.glob("request_*.json")), [])
        streamed = self.post("/anthropic/v1/messages", {"model": "m", "messages": [{"role": "user", "content": "x"}]})
        self.assertIn("first turn", streamed, "the token count took no turn of the scenario")
        self.assertEqual(sorted(p.name for p in out.glob("request_*.json")), ["request_00.json"])


if __name__ == "__main__":
    unittest.main()
