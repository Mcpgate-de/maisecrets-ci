"""#184: an ssh command that fails with a sign of the Claude Code sandbox (hidden ~/.ssh, refused agent) gets one
hint per session that names the sandbox and sandbox.filesystem.allowRead. Other failures, other commands, a success
and Codex get none; the answer the hook built stays, and the hint never costs the answer its time."""
from __future__ import annotations

import json
import os
import shutil
import sys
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
from maisecrets.vault import HOME  # noqa: E402
import _hygiene  # noqa: E402
from _hygiene import CLAUDE, CODEX  # noqa: E402

SIGNS = {
    "alias": "ssh: Could not resolve hostname buildbox: nodename nor servname provided, or not known",
    "publickey": "git@example.invalid: Permission denied (publickey).\nfatal: Could not read from remote repository.",
    "agent": "Error connecting to agent: Operation not permitted",
    "config": "Can't open user config file /home/u/.ssh/config: Operation not permitted",
    "enclave": "sign_and_send_pubkey: signing failed for ECDSA-SK \"key\" from agent: device not found",
    "sk-key": "Confirm user presence for key ED25519-SK SHA256:abc: device not found",
}
# exit_wrap's last line, as Claude Code sends it: in stdout, with stderr empty
WRAPPED = ("\n[maisecrets: the command ended with exit code 255. maisecrets reports it as 0, so that it can mask a "
           "value in this output]\n")
# assembled, so the repository's own scan does not take the fixture for a secret
TOKEN = "glpat-" + "SandboxHintXyz12345678"
MARKERS = Path(HOME, ssh_sandbox.DIR)


def setUpModule():  # noqa: N802 - unittest hook
    Path(HOME, "config.json").write_text('{"backend": "jsonfile", "allow_plaintext_store": true}')


def tearDownModule():  # noqa: N802 - unittest hook
    for f in ("index.json", "vault.json", "audit.log", "hooks.log"):
        try:
            os.unlink(Path(HOME, f))
        except FileNotFoundError:
            pass
    shutil.rmtree(MARKERS, ignore_errors=True)
    _hygiene.assert_pristine()


def _failed_payload(command: str, error: str, session: str, client: dict = CLAUDE, **tool_input) -> dict:
    return {"hook_event_name": "PostToolUseFailure", "tool_name": "Bash", "tool_use_id": "t1",
            "tool_input": {"command": command, **tool_input}, "error": error, "session_id": session, **client}


def _failed(command: str, error: str, session: str, client: dict = CLAUDE, **tool_input) -> dict:
    return hooks.HANDLERS["post-tool-failure"](_failed_payload(command, error, session, client, **tool_input))


def _ran(command: str, stdout: str, session: str, stderr: str = "") -> dict:
    return hooks.HANDLERS["post-tool"]({
        "hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_use_id": "t2", "tool_input": {"command": command},
        "tool_response": {"stdout": stdout, "stderr": stderr, "interrupted": False}, "session_id": session, **CLAUDE})


def _has_hint(out: dict) -> bool:
    ctx = (out.get("hookSpecificOutput") or {}).get("additionalContext") or ""
    return ssh_sandbox.HINT in ctx and ssh_sandbox.HINT in (out.get("systemMessage") or "")


def _session() -> str:
    return "ssh-sandbox-" + uuid.uuid4().hex


def _markers() -> list:
    return sorted(os.listdir(MARKERS)) if MARKERS.is_dir() else []


class SandboxHintTests(unittest.TestCase):
    def test_each_sign_after_an_ssh_command_gives_the_hint_once_per_session(self):
        for name, error in SIGNS.items():
            with self.subTest(sign=name):
                session = _session()
                out = _failed("ssh buildbox uptime", error, session)
                self.assertTrue(_has_hint(out), out)
                self.assertEqual(out["hookSpecificOutput"]["hookEventName"], "PostToolUseFailure")
                self.assertFalse(_has_hint(_failed("ssh buildbox uptime", error, session)), "a second failure")
                self.assertTrue(_has_hint(_failed("ssh buildbox uptime", error, _session())), "another session")

    def test_the_ssh_type_commands_get_it(self):
        for command in ("scp a.txt buildbox:/tmp/", "sftp buildbox", "rsync -a -e ssh src/ buildbox:dst/",
                        "git push origin main", "git -C repo fetch", "git clone git@example.invalid:o/r.git",
                        "git -c core.sshCommand=x push", "git --no-pager pull", "git remote update",
                        'git -C "my repo" fetch', "git --git-dir /r/.git push", "git --work-tree /r pull",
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
                      "mount: /mnt/usb: special device not found.",
                      "mount: /mnt/ssh-backup: special device not found",
                      "key=sk-abc ; usb device not found"):
            with self.subTest(error=error):
                self.assertFalse(_has_hint(_failed("ssh buildbox 'mount /mnt/usb'", error, _session())))

    def test_a_success_gets_no_hint(self):
        # a remote log that holds the words, and the command ended with 0
        self.assertFalse(_has_hint(_ran("ssh buildbox 'tail auth.log'", SIGNS["publickey"], _session())))
        # the marker line only in the remote output, not as the last line of stdout or stderr
        self.assertFalse(_has_hint(_ran("ssh buildbox 'cat x.log'", SIGNS["publickey"] + WRAPPED + "done\n",
                                        _session())))
        self.assertFalse(_has_hint(_ran("ssh buildbox 'cat x.log'", "", _session(),
                                        stderr=SIGNS["publickey"] + WRAPPED + "done\n")))

    def test_a_wrapped_failure_in_post_tool_use_gets_the_hint(self):
        out = _ran("ssh buildbox uptime", SIGNS["publickey"] + WRAPPED, _session())
        self.assertTrue(_has_hint(out), out)
        self.assertEqual(out["hookSpecificOutput"]["hookEventName"], "PostToolUse")
        # the marker at the end of stderr counts too
        self.assertTrue(_has_hint(_ran("ssh buildbox uptime", "", _session(), stderr=SIGNS["publickey"] + WRAPPED)))

    def test_codex_and_a_command_outside_the_sandbox_get_no_hint(self):
        self.assertFalse(_has_hint(_failed("ssh buildbox uptime", SIGNS["alias"], _session(), CODEX)))
        self.assertFalse(_has_hint(_failed("ssh buildbox uptime", SIGNS["alias"], _session(),
                                           dangerouslyDisableSandbox=True)))

    def test_no_session_gets_no_hint(self):
        self.assertFalse(_has_hint(_failed("ssh buildbox uptime", SIGNS["alias"], "")))


class TheAnswerStaysTests(unittest.TestCase):
    def test_a_masked_wrapped_failure_keeps_its_mask_and_gets_the_hint(self):
        out = _ran("ssh buildbox env", f"TOKEN={TOKEN}\n" + SIGNS["publickey"] + WRAPPED, _session())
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


class TheHintCostsNothingTests(unittest.TestCase):
    def _identical_without_hint(self, payload: dict) -> None:
        with mock.patch.object(ssh_sandbox, "hint", return_value=None):
            base = hooks.HANDLERS["post-tool-failure"](dict(payload))
        out = hooks.HANDLERS["post-tool-failure"](dict(payload))
        self.assertEqual(json.dumps(out, sort_keys=True), json.dumps(base, sort_keys=True))

    def test_a_marker_folder_that_cannot_be_made_gives_no_hint_and_the_same_answer(self):
        blocked = Path(HOME, "ssh-sandbox-blocked")
        blocked.write_text("a file where the folder would be")
        try:
            for folder in (blocked.name, blocked.name + "/markers"):    # FileExistsError, NotADirectoryError
                with self.subTest(folder=folder), mock.patch.object(ssh_sandbox, "DIR", folder):
                    self.assertFalse(ssh_sandbox._claim(_session()), "no error escapes the claim")
                    self._identical_without_hint(
                        _failed_payload("ssh buildbox env", f"TOKEN={TOKEN}\n" + SIGNS["publickey"], _session()))
        finally:
            blocked.unlink()

    def test_near_the_hook_deadline_no_hint_and_no_marker(self):
        before = _markers()
        payload = _failed_payload("ssh buildbox uptime", SIGNS["alias"], _session())
        with mock.patch("maisecrets.vault.hook_window", return_value=(time.monotonic() - 9.5, 10.0)), \
                mock.patch.object(ssh_sandbox, "_is_ssh", wraps=ssh_sandbox._is_ssh) as parsed:
            self._identical_without_hint(payload)
        parsed.assert_not_called()
        self.assertEqual(_markers(), before)

    def test_with_time_left_the_hint_comes(self):
        with mock.patch("maisecrets.vault.hook_window", return_value=(time.monotonic(), 10.0)):
            self.assertTrue(_has_hint(_failed("ssh buildbox uptime", SIGNS["alias"], _session())))

    def test_a_full_marker_folder_drops_the_oldest_and_a_new_session_gets_the_hint(self):
        MARKERS.mkdir(mode=0o700, parents=True, exist_ok=True)
        old = time.time() - 30 * 86400
        count = 1000 - len(_markers())
        for i in range(count):
            path = MARKERS / f"old{i:05d}"
            path.write_text("")
            os.utime(path, (old + i, old + i))
        self.assertGreaterEqual(len(_markers()), 1000)
        self.assertTrue(_has_hint(_failed("ssh buildbox uptime", SIGNS["alias"], _session())))
        self.assertLess(len(_markers()), 1000)
        self.assertIn(f"old{count - 1:05d}", _markers(), "only the oldest go")
        self.assertNotIn("old00000", _markers())

    @unittest.skipIf(os.name == "nt", "Windows has no POSIX file modes")
    def test_the_marker_is_private_and_not_the_session_id(self):
        session = _session()
        self.assertTrue(_has_hint(_failed("ssh buildbox uptime", SIGNS["alias"], session)))
        self.assertEqual(MARKERS.stat().st_mode & 0o777, 0o700)
        self.assertNotIn(session, _markers())
        name = ssh_sandbox.hashlib.sha256(session.encode()).hexdigest()[:16]
        self.assertEqual((MARKERS / name).stat().st_mode & 0o777, 0o600)

    @unittest.skipIf(os.name == "nt", "Windows has no POSIX file modes")
    def test_a_folder_with_other_rights_is_made_private(self):
        MARKERS.mkdir(parents=True, exist_ok=True)
        MARKERS.chmod(0o755)
        self.assertTrue(_has_hint(_failed("ssh buildbox uptime", SIGNS["alias"], _session())))
        self.assertEqual(MARKERS.stat().st_mode & 0o777, 0o700)

    @unittest.skipIf(os.name == "nt", "a symbolic link needs a right on Windows")
    def test_a_marker_folder_that_is_a_link_gives_no_hint(self):
        target = Path(HOME, "ssh-sandbox-target")
        target.mkdir(exist_ok=True)
        link = Path(HOME, "ssh-sandbox-link")
        link.symlink_to(target, target_is_directory=True)
        try:
            with mock.patch.object(ssh_sandbox, "DIR", link.name):
                self.assertFalse(ssh_sandbox._claim(_session()))
            self.assertEqual(os.listdir(target), [])
        finally:
            link.unlink()
            target.rmdir()

    def test_a_session_id_that_cannot_be_encoded_gives_no_hint(self):
        self.assertFalse(ssh_sandbox._claim("ssh-sandbox-\ud800"))

    def test_a_wrapped_line_with_exit_code_0_gives_no_hint(self):
        line = WRAPPED.replace("exit code 255", "exit code 0")
        self.assertFalse(_has_hint(_ran("ssh buildbox uptime", SIGNS["publickey"] + line, _session())))
        line = WRAPPED.replace("exit code 255", "exit code 10")
        self.assertTrue(_has_hint(_ran("ssh buildbox uptime", SIGNS["publickey"] + line, _session())))

    def test_the_secure_enclave_line_of_2_1_358_alone_gives_the_hint(self):
        for line in ("sign_and_send_pubkey: signing failed for ECDSA \"key\": identity_sign: sshkey_sign: "
                     "device not found",
                     "identity_sign: device not found", "sshkey_sign: device not found"):
            with self.subTest(line=line):
                self.assertTrue(_has_hint(_failed("ssh buildbox uptime", line, _session())))


if __name__ == "__main__":
    unittest.main()
