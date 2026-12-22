"""harness/run.py, the checks of a command in the background (#242): a scenario that waits for a task notification
fails without one on a client that sends it, and its negative checks run in every case; the masked output counts
only in the result of the right tool call, after the client named the file, with a whole placeholder per value; the
version of the client is known or the run stops. Fake request bodies and a fake client run, no claude."""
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
import _client  # noqa: E402  (harness/, on the path through run.py)

OUT = "/tmp/p q/tasks/b1.output"
T1 = "TOKEN=\u27e6SECRET_c1\u27e7"
L2 = "LATE=\u27e6SECRET_c2\u27e7"


def call(i, name, **inp):
    return {"role": "assistant", "content": [{"type": "tool_use", "id": i, "name": name, "input": inp}]}


def result(i, text, error=False):
    block = {"type": "tool_result", "tool_use_id": i, "content": text}
    return {"role": "user", "content": [{**block, "is_error": True} if error else block]}


def notice(use, path, role="user", extra=""):
    return {"role": role, "content": [{"type": "text", "text": (
        "<system-reminder>\n<task-notification>\n<task-id>b1</task-id>\n"
        f"<tool-use-id>{use}</tool-use-id>\n<output-file>{path}</output-file>\n<status>completed</status>\n"
        f"<summary>Background command completed{extra}</summary>\n</task-notification>\n</system-reminder>")}]}


def bodies(*messages) -> list:
    """One request body that holds the whole conversation, and an earlier one with its start."""
    d = Path(tempfile.mkdtemp(prefix="ms-bg-checks-"))
    msgs = [{"role": "user", "content": "go"}, *messages]
    (d / "request_00.json").write_text(json.dumps({"messages": msgs[:2]}))
    (d / "request_01.json").write_text(json.dumps({"messages": msgs}))
    return [d / "request_00.json", d / "request_01.json"]


def counts(*messages) -> list:
    """A token count request body with these messages."""
    d = Path(tempfile.mkdtemp(prefix="ms-bg-counts-"))
    (d / "count_tokens_00.json").write_text(json.dumps({"messages": [{"role": "user", "content": "go"}, *messages]}))
    return [d / "count_tokens_00.json"]


def started(i="t1"):
    """A Bash call in the background and its result, which names the output file."""
    return [call(i, "Bash", command="cat tok.txt"),
            result(i, f"Command running in background with ID: b1. Output is being written to: {OUT}. You will be "
                      "notified when it completes.")]


def moved(i="t1", early=T1):
    """A Bash call moved at its timeout: its result holds the output before the move, and names no file."""
    return [call(i, "Bash", command="cat tok.txt; sleep 6; cat late.txt"),
            result(i, f"{early}\nCommand timed out and was moved to the background (ID: b1).")]


def read(path, text, error=False, i="t2"):
    return [call(i, "Read", file_path=path), result(i, text, error)]


def read_check(msgs, labels=("TOKEN",), **kw):
    return R.output_read_failures(bodies(*msgs), list(labels), **kw)


class OutputReadTests(unittest.TestCase):
    def test_a_successful_read_of_the_named_file_passes_and_gives_the_placeholders(self):
        fails, ids = read_check([*started(), *read(OUT, f"1\t{T1}\n")])
        self.assertEqual((fails, ids), ([], {"TOKEN": "\u27e6SECRET_c1\u27e7"}))

    def test_a_failed_read_does_not_count(self):
        fails, _ = read_check([*started(), *read(OUT, f"{T1} but no file", error=True)])
        self.assertIn("its result failed", fails[0])

    def test_a_read_of_another_file_does_not_count(self):
        fails, _ = read_check([*started(), *read("/tmp/other.output", T1)])
        self.assertIn("no Read of an output file", fails[0])

    def test_the_placeholder_elsewhere_in_the_conversation_does_not_count(self):
        fails, _ = read_check([*started(), {"role": "user", "content": f"note {T1}"}, *read(OUT, "1\tTOKEN=x\n")])
        self.assertIn("lacks ['TOKEN']", fails[0])

    def test_a_placeholder_prefix_is_no_placeholder(self):
        fails, _ = read_check([*started(), *read(OUT, "1\tTOKEN=\u27e6SECRET_c\n")])
        self.assertIn("lacks ['TOKEN']", fails[0])

    def test_one_placeholder_for_two_values_fails(self):
        fails, _ = read_check([*started(), *read(OUT, f"{T1}\nLATE=\u27e6SECRET_c1\u27e7")], ("TOKEN", "LATE"))
        self.assertIn("one placeholder stands for several values", fails[0])

    def test_a_notification_names_the_file_of_its_call(self):
        fails, _ = read_check([*moved(), notice("t1", OUT), *read(OUT, f"{T1}\n{L2}")], ("TOKEN", "LATE"),
                              notice_only=True)
        self.assertEqual(fails, [])

    def test_a_notification_of_another_call_names_no_file(self):
        fails, _ = read_check([*moved(), notice("t9", OUT), *read(OUT, T1)])
        self.assertIn("named an output file", fails[0])

    def test_a_notification_block_in_a_text_of_the_model_names_no_file(self):
        model = {"role": "assistant", "content": notice("t1", "/tmp/other.output")["content"]}
        fails, _ = read_check([*moved(), model, *read("/tmp/other.output", T1), notice("t1", OUT)])
        self.assertTrue(fails, "a block the model wrote must not declare a file")

    def test_a_notification_block_in_a_tool_result_names_no_file(self):
        quoted = result("t5", notice("t1", "/tmp/other.output")["content"][0]["text"])
        fails, _ = read_check([*moved(), call("t5", "Grep", pattern="x"), quoted, *read("/tmp/other.output", T1)])
        self.assertTrue(fails, "a tool result that quotes a notice must not declare a file")

    def test_a_file_named_only_after_the_read_does_not_count(self):
        fails, _ = read_check([*moved(), *read(OUT, T1), notice("t1", OUT)])
        self.assertIn("no Read of an output file after the client named it", fails[0])

    def test_with_notice_only_the_bash_result_does_not_declare_the_file(self):
        fails, _ = read_check([*started(), *read(OUT, T1)], notice_only=True)
        self.assertIn("no notification named an output file", fails[0])


    def test_a_notification_before_its_call_names_no_file(self):
        fails, _ = read_check([notice("t1", OUT), *moved(), *read(OUT, T1)], notice_only=True)
        self.assertIn("no notification named an output file", fails[0])

    def test_a_bash_result_that_quotes_a_notification_declares_no_file(self):
        quoted = notice("t1", "/tmp/other.output")["content"][0]["text"]
        fails, _ = read_check([call("t1", "Bash", command="cat notes.txt"), result("t1", quoted),
                               *read("/tmp/other.output", T1)])
        self.assertIn("named an output file", fails[0])

    def test_a_failed_bash_result_declares_no_file(self):
        fails, _ = read_check([call("t1", "Bash", command="cat tok.txt"),
                               result("t1", f"Output is being written to: {OUT}. You will be notified.", error=True),
                               *read(OUT, T1)])
        self.assertIn("named an output file", fails[0])

    def test_a_read_result_before_its_call_does_not_count(self):
        msgs = [*started(), result("t2", T1), call("t2", "Read", file_path=OUT)]
        fails, _ = read_check(msgs)
        self.assertIn("did not come after the call", fails[0])
        self.assertTrue(any("no earlier open call" in f
                            for f in R.background_failures(R.SCENARIOS["background_output_read_masked"],
                                                           bodies(*msgs))))

    def test_a_call_id_seen_twice_fails(self):
        msgs = [*started(), *read(OUT, T1), *read(OUT, T1)]
        fails = R.background_failures(R.SCENARIOS["background_output_read_masked"], bodies(*msgs))
        self.assertTrue(any("the id of another call" in f for f in fails), fails)

    def test_another_label_that_ends_with_the_label_does_not_count(self):
        fails, _ = read_check([*started(), *read(OUT, "1\tOTHER_TOKEN=\u27e6SECRET_c1\u27e7\n")])
        self.assertIn("lacks ['TOKEN']", fails[0])

    def test_a_placeholder_with_text_attached_does_not_count(self):
        fails, _ = read_check([*started(), *read(OUT, "1\tTOKEN=\u27e6SECRET_c1\u27e7tail\n")])
        self.assertIn("lacks ['TOKEN']", fails[0])


class ChannelTests(unittest.TestCase):
    """What must not show is checked in every captured body: each model request and each token count request."""

    def test_a_failed_bash_result_with_output_fails(self):
        msgs = [call("t1", "Bash", command="cat tok.txt"), result("t1", f"{T1}\nfailed", error=True),
                *started("t3"), *read(OUT, T1)]
        fails = R.background_failures(R.SCENARIOS["background_output_read_masked"], bodies(*msgs))
        self.assertTrue(any("a Bash result holds 'TOKEN='" in f for f in fails), fails)

    def test_output_in_a_bash_result_only_in_a_token_count_fails(self):
        clean = bodies(*started(), *read(OUT, T1))
        sc = R.SCENARIOS["background_output_read_masked"]
        self.assertEqual(R.background_failures(sc, clean), [])
        leaked = counts(call("t1", "Bash", command="cat tok.txt"), result("t1", f"{T1}\nwritten"))
        fails = R.background_failures(sc, clean, leaked)
        self.assertTrue(any("a Bash result holds 'TOKEN='" in f and "count_tokens" in f for f in fails), fails)

    def test_output_in_a_notice_only_in_a_token_count_fails(self):
        sc = R.SCENARIOS["timeout_move_output_masked"]
        clean = bodies(*moved(), notice("t1", OUT), *read(OUT, f"{T1}\n{L2}"))
        self.assertEqual(R.background_failures(sc, clean), [])
        fails = R.background_failures(sc, clean, counts(notice("t1", OUT, extra=f": {L2}")))
        self.assertTrue(any("a notification holds 'LATE='" in f and "count_tokens" in f for f in fails), fails)

    def test_a_channel_in_a_snapshot_other_than_the_longest_fails(self):
        # two requests of the same length that differ: the positive checks read one, the channel checks both
        sc = R.SCENARIOS["background_output_read_masked"]
        good = bodies(*started(), *read(OUT, T1))[1]
        other = good.parent / "request_02.json"
        msgs = json.loads(good.read_text())["messages"]
        msgs[2] = result("t1", f"{T1}\nOutput is being written to: {OUT}. You will be notified.")
        other.write_text(json.dumps({"messages": msgs}))
        fails = R.background_failures(sc, [good, other])
        self.assertTrue(any("a Bash result holds 'TOKEN='" in f and "request_02" in f for f in fails), fails)


class BashResultTests(unittest.TestCase):
    def test_the_masked_output_in_the_bash_result_passes(self):
        self.assertEqual(R.bash_result_failures(bodies(*moved()), ["TOKEN"], ["LATE="]),
                         ([], {"TOKEN": "\u27e6SECRET_c1\u27e7"}))

    def test_the_masked_value_only_in_another_tool_result_fails(self):
        fails, _ = R.bash_result_failures(bodies(*moved(early="nothing"), *read(OUT, T1)), ["TOKEN"])
        self.assertIn("no Bash result holds a placeholder", fails[0])

    def test_output_printed_after_the_move_in_the_bash_result_fails(self):
        fails, _ = R.bash_result_failures(bodies(*moved(early=f"{T1}\n{L2}")), ["TOKEN"], ["LATE="])
        self.assertIn("a new output channel", fails[0])


class ScenarioExpectationTests(unittest.TestCase):
    """The expectations of the real scenarios (SCENARIOS) on fake conversations."""

    def judge(self, name, *msgs):
        return R.background_failures(R.SCENARIOS[name], bodies(*msgs))

    def test_the_timeout_scenario_passes_on_the_measured_conversation(self):
        self.assertEqual(self.judge("timeout_move_output_masked", *moved(), notice("t1", OUT),
                                    *read(OUT, f"{T1}\n{L2}")), [])

    def test_the_timeout_scenario_wants_the_same_early_placeholder_in_the_bash_result_and_the_read(self):
        fails = self.judge("timeout_move_output_masked", *moved(early="TOKEN=\u27e6SECRET_c7\u27e7"),
                           notice("t1", OUT), *read(OUT, f"{T1}\n{L2}"))
        self.assertTrue(any("in the Bash result but" in f for f in fails), fails)

    def test_the_timeout_scenario_wants_two_placeholders_in_the_read(self):
        fails = self.judge("timeout_move_output_masked", *moved(), notice("t1", OUT),
                           *read(OUT, f"{T1}\nLATE=\u27e6SECRET_c1\u27e7"))
        self.assertTrue(any("several values" in f for f in fails), fails)

    def test_the_timeout_scenario_wants_the_read_after_the_notice(self):
        fails = self.judge("timeout_move_output_masked", *moved(), *read(OUT, f"{T1}\n{L2}"), notice("t1", OUT))
        self.assertTrue(fails, "a Read before the notice must not count")

    def test_output_in_a_notice_fails_even_when_masked(self):
        fails = self.judge("timeout_move_output_masked", *moved(), notice("t1", OUT, extra=f": {T1}"),
                           *read(OUT, f"{T1}\n{L2}"))
        self.assertTrue(any("a notification holds 'TOKEN='" in f for f in fails), fails)

    def test_the_background_scenario_passes_and_wants_no_output_in_the_call_result(self):
        self.assertEqual(self.judge("background_output_read_masked", *started(), *read(OUT, T1)), [])
        fails = self.judge("background_output_read_masked", call("t1", "Bash", command="cat tok.txt"),
                           result("t1", f"{T1}\nOutput is being written to: {OUT}. You will be notified."),
                           *read(OUT, T1))
        self.assertTrue(any("a Bash result holds 'TOKEN='" in f for f in fails), fails)


class ClientVersionTests(unittest.TestCase):
    def probe(self, rc, out):
        _client.version.cache_clear()
        try:
            with mock.patch.object(_client.subprocess, "run",
                                   return_value=subprocess.CompletedProcess([], rc, out, "")):
                return _client.version()
        finally:
            _client.version.cache_clear()

    def test_a_version_is_read(self):
        self.assertEqual(self.probe(0, "2.1.354 (Claude Code)\n"), (2, 1, 354))

    def test_a_failed_probe_is_no_version(self):
        self.assertIsNone(self.probe(1, "2.1.354 (Claude Code)\n"))

    def test_an_unreadable_answer_is_no_version(self):
        self.assertIsNone(self.probe(0, "claude: command not found\n"))

    def test_the_harness_stops_on_an_unknown_version(self):
        with mock.patch.object(_client, "version", return_value=None), self.assertRaises(RuntimeError):
            R._client_version()


class MissingNotificationTests(unittest.TestCase):
    """run_scenario with a fake client run: no notification came, and a request leaks."""

    def run_without_notification(self, version, sc=None, leak=None, count=None):
        cfg = Path(tempfile.mkdtemp(prefix="ms-bg-client-"))
        leak = leak or {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1",
                                                      "content": f"TOKEN={R.MARK}"}]}

        def fake_run(argv, **kw):
            if "-p" not in argv:
                return subprocess.CompletedProcess(argv, 0, "", "")
            Path(argv[argv.index("--debug-file") + 1]).write_text("Registered 3 hooks from 1 plugins\n"
                                                                  "hooks modules not loaded\n")
            out = Path(kw["cwd"]).parent / "out"
            (out / "request_00.json").write_text(json.dumps({"messages": [{"role": "user", "content": "go"}, leak],
                                                             "tools": [{"name": "Bash"}, {"name": "Read"}]}))
            if count:
                (out / "count_tokens_00.json").write_text(json.dumps({"messages": [{"role": "user",
                                                                                    "content": count}]}))
            return subprocess.CompletedProcess(argv, 0, "", "")
        sc = sc or {"needs_notification": True, "prompt": "go", "turns": [{"text": "done"}], "expect_requests": [1]}
        with mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": str(cfg)}), \
                mock.patch.object(R, "start_server", return_value=mock.Mock()), \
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

    def test_an_older_client_keeps_the_negative_checks_of_the_scenario(self):
        # background_notice_masked names CRON_VALUE, which the general scan does not know
        leak = {"role": "user", "content": f"<task-notification>NOTICE-CHECK of {R.CRON_VALUE}</task-notification>"}
        fails = self.run_without_notification((2, 1, 284), dict(R.SCENARIOS["background_notice_masked"]), leak)
        self.assertTrue(any(f.startswith("LEAK:") and R.CRON_VALUE[-6:] in f for f in fails), fails)

    def test_the_negative_checks_read_the_token_count_requests_too(self):
        sc = dict(R.SCENARIOS["background_notice_masked"])
        fails = self.run_without_notification((2, 1, 284), sc, {"role": "user", "content": "clean"},
                                              count=f"<task-notification>NOTICE-CHECK of {R.CRON_VALUE}")
        self.assertTrue(any(R.CRON_VALUE[-6:] in f for f in fails), fails)

    def test_a_marker_of_the_result_hook_in_a_token_count_request_fails(self):
        sc = {"prompt": "go", "turns": [{"text": "done"}], "expect_requests": [1]}
        fails = self.run_without_notification((2, 1, 354), sc, {"role": "user", "content": "clean"},
                                              count="[maisecrets: result checked " + "0123456789abcdef" * 2 + "]")
        self.assertIn("a marker of the result hook reached the model", fails)

    def test_run_scenario_gives_the_token_counts_to_the_channel_checks(self):
        sc = {"prompt": "go", "turns": [{"text": "done"}], "expect_requests": [1], "expect_notice_without": ["TOKEN="]}
        fails = self.run_without_notification((2, 1, 354), sc, {"role": "user", "content": "clean"},
                                              count="<task-notification>\n<summary>TOKEN="
                                                    "masked-elsewhere</summary>\n</task-notification>")
        self.assertTrue(any("a notification holds 'TOKEN='" in f for f in fails), fails)

    def test_a_leak_in_a_token_count_request_fails(self):
        # the model requests are clean; only the token count request carries the marker upstream
        sc = {"prompt": "go", "turns": [{"text": "done"}], "expect_requests": [1]}
        fails = self.run_without_notification((2, 1, 354), sc, {"role": "user", "content": "clean"},
                                              count=f"TOKEN={R.MARK}")
        self.assertTrue(any(f.startswith("LEAK:") for f in fails), fails)

if __name__ == "__main__":
    unittest.main()
