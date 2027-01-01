"""#184: an ssh command that fails with a sign of the Claude Code sandbox (hidden ~/.ssh, refused agent) gets one
hint per session that names the sandbox and sandbox.filesystem.allowRead. Other failures, other commands, a success
and Codex get none."""
from __future__ import annotations

import os
import sys
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import hooks, ssh_sandbox  # noqa: E402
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
WRAPPED = "\n[maisecrets: the command ended with exit code 255. maisecrets reports it as 0, so that it can mask]\n"


def setUpModule():  # noqa: N802 - unittest hook
    Path(HOME, "config.json").write_text('{"backend": "jsonfile", "allow_plaintext_store": true}')


def tearDownModule():  # noqa: N802 - unittest hook
    for f in ("index.json", "vault.json", "audit.log", "hooks.log", ssh_sandbox._SESSIONS):
        try:
            os.unlink(Path(HOME, f))
        except FileNotFoundError:
            pass
    _hygiene.assert_pristine()


def _failed(command: str, error: str, session: str, client: dict = CLAUDE, **tool_input) -> dict:
    return hooks.HANDLERS["post-tool-failure"]({
        "hook_event_name": "PostToolUseFailure", "tool_name": "Bash", "tool_use_id": "t1",
        "tool_input": {"command": command, **tool_input}, "error": error, "session_id": session, **client})


def _ran(command: str, stderr: str, session: str) -> dict:
    return hooks.HANDLERS["post-tool"]({
        "hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_use_id": "t2", "tool_input": {"command": command},
        "tool_response": {"stdout": "", "stderr": stderr, "interrupted": False}, "session_id": session, **CLAUDE})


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
                        "git push origin main", "git -C repo fetch", "git clone git@example.invalid:o/r.git"):
            with self.subTest(command=command):
                self.assertTrue(_has_hint(_failed(command, SIGNS["publickey"], _session())))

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
                      "ssh: Could not resolve hostname host.example.invalid: Name or service not known"):
            with self.subTest(error=error):
                self.assertFalse(_has_hint(_failed("ssh buildbox uptime", error, _session())))

    def test_a_success_gets_no_hint(self):
        # a remote log that holds the words, and the command ended with 0
        self.assertFalse(_has_hint(_ran("ssh buildbox 'tail auth.log'", SIGNS["publickey"], _session())))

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

    def test_the_prompt_path_is_unchanged(self):
        out = hooks.user_prompt({"hook_event_name": "UserPromptSubmit", "session_id": _session(),
                                 "prompt": "ssh says: " + SIGNS["publickey"], **CLAUDE})
        self.assertNotIn(ssh_sandbox.HINT, str(out))


if __name__ == "__main__":
    unittest.main()
