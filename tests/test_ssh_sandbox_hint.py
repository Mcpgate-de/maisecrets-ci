"""#184: an ssh command that fails with a sign of the Claude Code sandbox (hidden ~/.ssh, refused agent) gets one
hint per session that names the sandbox and sandbox.filesystem.allowRead. Other failures, other commands, a success
and Codex get none; the answer the hook built stays, and a busy record never delays it."""
from __future__ import annotations

import json
import os
import sys
import threading
import time
import unittest
import uuid
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import hooks, ssh_sandbox  # noqa: E402
from maisecrets.home import _lock_for  # noqa: E402
from maisecrets.vault import HOME  # noqa: E402
import _hygiene  # noqa: E402
from _hygiene import CLAUDE, CODEX  # noqa: E402

SIGNS = {
    "alias": "ssh: Could not resolve hostname buildbox: nodename nor servname provided, or not known",
    "publickey": "git@example.invalid: Permission denied (publickey).\nfatal: Could not read from remote repository.",
    "agent": "Error connecting to agent: Operation not permitted",
    "config": "Can't open user config file /home/u/.ssh/config: Operation not permitted",
    "enclave": "sign_and_send_pubkey: signing failed for ECDSA-SK \"key\" from agent: device not found",
}
WRAPPED = ("\n[maisecrets: the command ended with exit code 255. maisecrets reports it as 0, so that it can mask a "
           "value in this output]\n")
# assembled, so the repository's own scan does not take the fixture for a secret
TOKEN = "glpat-" + "SandboxHintXyz12345678"


def setUpModule():  # noqa: N802 - unittest hook
    Path(HOME, "config.json").write_text('{"backend": "jsonfile", "allow_plaintext_store": true}')


def tearDownModule():  # noqa: N802 - unittest hook
    for f in ("index.json", "vault.json", "audit.log", "hooks.log", ssh_sandbox._SESSIONS):
        try:
            os.unlink(Path(HOME, f))
        except FileNotFoundError:
            pass
    _hygiene.assert_pristine()


def _failed_payload(command: str, error: str, session: str, client: dict = CLAUDE, **tool_input) -> dict:
    return {"hook_event_name": "PostToolUseFailure", "tool_name": "Bash", "tool_use_id": "t1",
            "tool_input": {"command": command, **tool_input}, "error": error, "session_id": session, **client}


def _failed(command: str, error: str, session: str, client: dict = CLAUDE, **tool_input) -> dict:
    return hooks.HANDLERS["post-tool-failure"](_failed_payload(command, error, session, client, **tool_input))


def _ran(command: str, stderr: str, session: str, stdout: str = "") -> dict:
    return hooks.HANDLERS["post-tool"]({
        "hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_use_id": "t2", "tool_input": {"command": command},
        "tool_response": {"stdout": stdout, "stderr": stderr, "interrupted": False}, "session_id": session, **CLAUDE})


def _has_hint(out: dict) -> bool:
    ctx = (out.get("hookSpecificOutput") or {}).get("additionalContext") or ""
    return ssh_sandbox.HINT in ctx and ssh_sandbox.HINT in (out.get("systemMessage") or "")


def _session() -> str:
    return "ssh-sandbox-" + uuid.uuid4().hex


class SandboxHintTests(unittest.TestCase):
    def test_each_sign_after_an_ssh_command_gives_the_hint_once(self):
        for name, error in SIGNS.items():
            with self.subTest(sign=name):
                session = _session()
                out = _failed("ssh buildbox uptime", error, session)
                self.assertTrue(_has_hint(out), out)
                self.assertEqual(out["hookSpecificOutput"]["hookEventName"], "PostToolUseFailure")
                self.assertFalse(_has_hint(_failed("ssh buildbox uptime", error, session)), "a second failure")

    def test_the_ssh_type_commands_get_it(self):
        for command in ("scp a.txt buildbox:/tmp/", "sftp buildbox", "rsync -a -e ssh src/ buildbox:dst/",
                        "git push origin main", "git -C repo fetch", "git clone git@example.invalid:o/r.git",
                        "git -c core.sshCommand=x push", "git --no-pager pull", "git remote update",
                        "ssh-add -l", "ssh-keygen -Y sign -f k file", "gh repo clone o/r"):
            with self.subTest(command=command):
                self.assertTrue(_has_hint(_failed(command, SIGNS["publickey"], _session())))

    def test_other_git_and_ssh_words_get_no_hint(self):
        for command in ("git status", "git log --format=%h", "git remote -v", "ssh-agentless-tool run",
                        "echo git-push"):
            with self.subTest(command=command):
                self.assertFalse(_has_hint(_failed(command, SIGNS["publickey"], _session())))

    def test_the_hint_holds_nothing_of_the_output_or_the_command(self):
        out = _failed("ssh buildbox uptime", SIGNS["alias"], _session())
        self.assertNotIn("buildbox", out["hookSpecificOutput"]["additionalContext"])
        self.assertNotIn("buildbox", out["systemMessage"])

    def test_a_non_ssh_command_gets_no_hint(self):
        for error in SIGNS.values():
            with self.subTest(error=error):
                self.assertFalse(_has_hint(_failed("cat notes.txt >&2; exit 1", error, _session())))

    def test_another_ssh_failure_gets_no_hint(self):
        for error in ("ssh: connect to host buildbox port 22: Connection refused",
                      "ssh: Could not resolve hostname host.example.invalid: Name or service not known",
                      "mount: /mnt/usb: special device not found."):
            with self.subTest(error=error):
                self.assertFalse(_has_hint(_failed("ssh buildbox 'mount /mnt/usb'", error, _session())))

    def test_a_success_gets_no_hint(self):
        # a remote log that holds the words, and the command ended with 0
        self.assertFalse(_has_hint(_ran("ssh buildbox 'tail auth.log'", SIGNS["publickey"], _session())))
        # the marker line only in the remote output, not as the last line of stderr
        self.assertFalse(_has_hint(_ran("ssh buildbox 'cat x.log'", SIGNS["publickey"] + WRAPPED + "done\n",
                                        _session())))

    def test_a_wrapped_failure_in_post_tool_use_gets_the_hint(self):
        out = _ran("ssh buildbox uptime", SIGNS["publickey"] + WRAPPED, _session())
        self.assertTrue(_has_hint(out), out)
        self.assertEqual(out["hookSpecificOutput"]["hookEventName"], "PostToolUse")

    def test_codex_and_a_command_outside_the_sandbox_get_no_hint(self):
        self.assertFalse(_has_hint(_failed("ssh buildbox uptime", SIGNS["alias"], _session(), CODEX)))
        self.assertFalse(_has_hint(_failed("ssh buildbox uptime", SIGNS["alias"], _session(),
                                           dangerouslyDisableSandbox=True)))

    def test_no_session_gets_no_hint(self):
        self.assertFalse(_has_hint(_failed("ssh buildbox uptime", SIGNS["alias"], "")))


class TheAnswerStaysTests(unittest.TestCase):
    def test_a_masked_wrapped_failure_keeps_its_mask_and_gets_the_hint(self):
        out = _ran("ssh buildbox env", SIGNS["publickey"] + WRAPPED, _session(), stdout=f"TOKEN={TOKEN}\n")
        hso = out["hookSpecificOutput"]
        self.assertNotIn(TOKEN, json.dumps(hso["updatedToolOutput"]))
        self.assertIn("SECRET_c", json.dumps(hso["updatedToolOutput"]))
        self.assertNotEqual(hso["additionalContext"], ssh_sandbox.HINT, "the mask text stays")
        self.assertTrue(hso["additionalContext"].endswith(ssh_sandbox.HINT))
        self.assertTrue(_has_hint(out))

    def test_a_failed_call_with_a_value_keeps_its_lines_and_gets_the_hint(self):
        out = _failed("ssh buildbox env", f"TOKEN={TOKEN}\n" + SIGNS["publickey"], _session())
        self.assertIn("printed 1 value(s)", out["systemMessage"])
        self.assertIn("Do not repeat, copy or use these values", out["hookSpecificOutput"]["additionalContext"])
        self.assertTrue(_has_hint(out))


class TheHintNeverWaitsTests(unittest.TestCase):
    def test_a_busy_record_lock_leaves_the_answer_byte_identical_and_fast(self):
        payload = _failed_payload("ssh buildbox env", f"TOKEN={TOKEN}\n" + SIGNS["publickey"], _session())
        lock = _lock_for(HOME / ".ssh-sandbox-hints.lock")
        held, done = threading.Event(), threading.Event()

        def hold():
            with lock:
                held.set()
                done.wait(10)

        holder = threading.Thread(target=hold, daemon=True)
        holder.start()
        self.assertTrue(held.wait(5))
        try:
            with mock.patch.object(ssh_sandbox, "hint", wraps=ssh_sandbox.hint) as spy:
                base = hooks.post_tool_failure(dict(payload))
                start = time.monotonic()
                out = hooks.HANDLERS["post-tool-failure"](dict(payload))
                took = time.monotonic() - start
        finally:
            done.set()
            holder.join(5)
        self.assertTrue(spy.called, "the hint ran and found the lock busy")
        self.assertEqual(json.dumps(out, sort_keys=True), json.dumps(base, sort_keys=True))
        self.assertLess(took, 2.0)

    def test_the_record_lock_does_not_wait(self):
        lock = _lock_for(HOME / ".ssh-sandbox-hints.lock")
        held, done = threading.Event(), threading.Event()

        def hold():
            with lock:
                held.set()
                done.wait(10)

        holder = threading.Thread(target=hold, daemon=True)
        holder.start()
        self.assertTrue(held.wait(5))
        try:
            start = time.monotonic()
            claimed = ssh_sandbox._claim(_session())
            took = time.monotonic() - start
        finally:
            done.set()
            holder.join(5)
        self.assertFalse(claimed)
        self.assertLess(took, 1.0)

    def test_a_stalled_record_costs_the_hint_only(self):
        release = threading.Event()
        with mock.patch.object(ssh_sandbox, "_claim", side_effect=lambda s: release.wait(5)):
            start = time.monotonic()
            out = _failed("ssh buildbox uptime", SIGNS["alias"], _session())
            took = time.monotonic() - start
        release.set()
        self.assertFalse(_has_hint(out))
        self.assertLess(took, 2.0)

    def test_near_the_hook_deadline_no_record_is_tried(self):
        with mock.patch("maisecrets.vault.hook_window", return_value=(time.monotonic() - 9.5, 10.0)), \
                mock.patch.object(ssh_sandbox, "_claim") as claim:
            out = _failed("ssh buildbox uptime", SIGNS["alias"], _session())
        claim.assert_not_called()
        self.assertFalse(_has_hint(out))


if __name__ == "__main__":
    unittest.main()
