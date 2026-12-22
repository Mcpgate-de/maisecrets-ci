"""harness/run.py, the checks of a command in the background (#242): a scenario that waits for a task notification
fails without one on a client that sends it, and its leak scans run in every case; the masked output counts only in
the result of the right tool call. Fake request bodies and a fake client run, no claude."""
import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _isolate  # noqa: E402,F401  first: no client environment, a temp home and temp dir

spec = importlib.util.spec_from_file_location("_harness_run", ROOT / "harness" / "run.py")
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)

OUT = "/tmp/p q/tasks/b1.output"
MASKED = "TOKEN=\u27e6SECRET_c1\u27e7"


def call(i, name, **inp):
    return {"type": "tool_use", "id": i, "name": name, "input": inp}


def result(i, text, error=False):
    block = {"type": "tool_result", "tool_use_id": i, "content": text}
    return {**block, "is_error": True} if error else block


def bodies(*messages) -> list:
    d = Path(tempfile.mkdtemp(prefix="ms-bg-checks-"))
    p = d / "request_00.json"
    p.write_text(json.dumps({"messages": [{"role": "user", "content": "go"}, *messages]}))
    return [p]


def started(i="t1"):
    """A Bash call in the background and its result, which names the output file."""
    return [{"role": "assistant", "content": [call(i, "Bash", command="cat tok.txt")]},
            {"role": "user", "content": [result(i, f"Command running in background with ID: b1. Output is being "
                                                   f"written to: {OUT}. You will be notified.")]}]


def read(path, text, error=False, i="t2"):
    return [{"role": "assistant", "content": [call(i, "Read", file_path=path)]},
            {"role": "user", "content": [result(i, text, error)]}]


class OutputReadTests(unittest.TestCase):
    def test_a_successful_read_of_the_named_file_with_the_masked_value_passes(self):
        self.assertEqual(R.output_read_failures(bodies(*started(), *read(OUT, f"1\t{MASKED}\n")), [MASKED]), [])

    def test_a_failed_read_does_not_count(self):
        fails = R.output_read_failures(bodies(*started(), *read(OUT, f"{MASKED} but no file", error=True)), [MASKED])
        self.assertTrue(fails and "did not succeed" in fails[0], fails)

    def test_a_read_of_another_file_does_not_count(self):
        fails = R.output_read_failures(bodies(*started(), *read("/tmp/other.output", MASKED)), [MASKED])
        self.assertTrue(fails and "no Read of the output file" in fails[0], fails)

    def test_the_placeholder_elsewhere_in_the_conversation_does_not_count(self):
        fails = R.output_read_failures(bodies(*started(), {"role": "user", "content": f"note {MASKED}"},
                                              *read(OUT, "1\tTOKEN=nothing\n")), [MASKED])
        self.assertTrue(fails and "did not succeed" in fails[0], fails)

    def test_a_notification_names_the_file_of_its_call(self):
        moved = [{"role": "assistant", "content": [call("t1", "Bash", command="cat tok.txt")]},
                 {"role": "user", "content": [result("t1", "Command exceeded its timeout and was moved")]},
                 {"role": "user", "content": f"<task-notification>\n<task-id>b1</task-id>\n<tool-use-id>t1"
                                             f"</tool-use-id>\n<output-file>{OUT}</output-file>\n<status>completed"}]
        self.assertEqual(R.output_read_failures(bodies(*moved, *read(OUT, MASKED)), [MASKED]), [])

    def test_a_notification_of_another_call_names_no_file(self):
        moved = [{"role": "assistant", "content": [call("t1", "Bash", command="cat tok.txt")]},
                 {"role": "user", "content": [result("t1", "moved")]},
                 {"role": "user", "content": f"<task-notification>\n<task-id>b9</task-id>\n<tool-use-id>t9"
                                             f"</tool-use-id>\n<output-file>{OUT}</output-file>"}]
        fails = R.output_read_failures(bodies(*moved, *read(OUT, MASKED)), [MASKED])
        self.assertTrue(fails and "named an output file" in fails[0], fails)


class BashResultTests(unittest.TestCase):
    def test_the_masked_output_in_the_bash_result_passes(self):
        b = bodies({"role": "assistant", "content": [call("t1", "Bash", command="x")]},
                   {"role": "user", "content": [result("t1", f"{MASKED}\nmoved to the background")]})
        self.assertEqual(R.bash_result_failures(b, [MASKED], ["LATE="]), [])

    def test_the_masked_value_only_in_another_tool_result_fails(self):
        b = bodies({"role": "assistant", "content": [call("t1", "Bash", command="x"), call("t2", "Read",
                                                                                          file_path=OUT)]},
                   {"role": "user", "content": [result("t1", "moved to the background"), result("t2", MASKED)]})
        self.assertEqual(R.bash_result_failures(b, [MASKED]), [f"no Bash result holds {[MASKED]!r}"])

    def test_output_printed_after_the_move_in_the_bash_result_fails(self):
        b = bodies({"role": "assistant", "content": [call("t1", "Bash", command="x")]},
                   {"role": "user", "content": [result("t1", f"{MASKED}\nLATE=\u27e6SECRET_c2\u27e7")]})
        self.assertEqual(len(R.bash_result_failures(b, [MASKED], ["LATE="])), 1)


class MissingNotificationTests(unittest.TestCase):
    """run_scenario with a fake client run: no notification came, and a request holds the marker."""

    def run_without_notification(self, version):
        cfg = Path(tempfile.mkdtemp(prefix="ms-bg-client-"))

        def fake_run(argv, **kw):
            if "-p" not in argv:
                return subprocess.CompletedProcess(argv, 0, "", "")
            Path(argv[argv.index("--debug-file") + 1]).write_text("Registered 3 hooks from 1 plugins\n"
                                                                  "hooks modules not loaded\n")
            out = Path(kw["cwd"]).parent / "out"
            (out / "request_00.json").write_text(json.dumps({"messages": [
                {"role": "user", "content": "go"},
                {"role": "user", "content": [result("t1", f"TOKEN={R.MARK}")]}],
                "tools": [{"name": "Bash"}, {"name": "Read"}]}))
            return subprocess.CompletedProcess(argv, 0, "", "")
        sc = {"needs_notification": True, "prompt": "go", "turns": [{"text": "done"}], "expect_requests": [1]}
        server = mock.Mock()
        with mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": str(cfg)}), \
                mock.patch.object(R, "start_server", return_value=server), \
                mock.patch.object(R, "_client_version", return_value=version), \
                mock.patch.object(R.subprocess, "run", side_effect=fake_run), \
                mock.patch.object(R.time, "sleep"), contextlib.redirect_stdout(io.StringIO()):
            return R.run_scenario("probe", sc, update_golden=False)

    def test_a_client_that_sends_notifications_fails_without_one_and_the_leak_shows(self):
        fails = self.run_without_notification((2, 1, 354))
        self.assertTrue(any("no task notification came" in f for f in fails), fails)
        self.assertTrue(any(f.startswith("LEAK:") for f in fails), fails)

    def test_an_older_client_skips_the_expectations_but_not_the_leak_scan(self):
        fails = self.run_without_notification((2, 1, 284))
        self.assertFalse(any("no task notification came" in f for f in fails), fails)
        self.assertTrue(any(f.startswith("LEAK:") for f in fails), fails)


if __name__ == "__main__":
    unittest.main()
