"""An agent that starts `codex exec` while Codex does not run the maisecrets hooks gets a refusal that names the step.

Field case (#145, 2026-12-04): after a Codex update a review run with `codex exec` ended with exit code 0, the line
"hook: UserPromptSubmit Blocked" and no review. The trust the person gave the hooks no longer matched, and no hook of
maisecrets ran to say so. In Claude Code the maisecrets PreToolUse hook sees the command first; it reads the same
trust check as /maisecrets status (codex_trust.status_lines) and refuses the run with the step in /hooks.
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one
from _hygiene import CLAUDE  # noqa: E402
from maisecrets import codex_trust, codex_vault, hooks, status_verdict  # noqa: E402
from test_codex_trust import FIXTURE_DECLARATION, write_fixture  # noqa: E402

KEY = "maisecrets@fxm:hooks/hooks.json:user_prompt_submit:0:0"


class CodexRunCommandTests(unittest.TestCase):
    def test_the_commands_that_start_a_codex_run_with_no_person(self):
        for command in ("codex exec 'review the diff'", "codex e -", "codex review --base main",
                        "codex exec review --uncommitted", "codex -m gpt-5.5 exec 'x'",
                        "codex -c model_reasoning_effort=high exec - < brief.md",
                        "/opt/homebrew/bin/codex exec 'x'", "cd /tmp && codex exec 'x' > out.txt 2>&1",
                        "timeout 600 codex exec 'x'", "bash -lc 'codex exec x'", "timeout 600 bash -c \"codex e -\"",
                        "CODEX_HOME=/tmp/h codex exec 'x'", "nohup env -i codex review &", "(codex exec x)"):
            with self.subTest(command=command):
                self.assertTrue(codex_trust.runs_codex_exec(command))

    def test_a_mention_or_another_codex_command_is_no_run(self):
        for command in ("git commit -m 'fix the codex exec brief'", "echo 'codex exec'", "codex --version",
                        "codex plugin add maisecrets@maisecrets", "ls codex-exec-logs", "grep -rn codex_exec src",
                        "cat <<'EOF' > notes.md\ncodex exec runs the review\nEOF", "mycodex exec x",
                        "echo codex exec", "grep -rn codex review src", "which codex e", "ls ~/src/codex e",
                        "git log --grep codex review"):
            with self.subTest(command=command):
                self.assertFalse(codex_trust.runs_codex_exec(command))


class CodexRunRefusalTests(unittest.TestCase):
    def setUp(self):
        try:
            import tomllib  # noqa: F401
        except ImportError:
            self.skipTest("tomllib is Python 3.11+")
        self.home = Path(tempfile.mkdtemp(prefix="maisecrets-codex-home-"))
        self.addCleanup(shutil.rmtree, self.home, True)
        self.root = self.home / "plugins" / "cache" / "fxm" / "maisecrets" / "1.0.0"
        write_fixture(self.root)
        # the fixture hook has no onFailure: the status needs no codex version, and none is asked
        patcher = mock.patch.object(codex_trust, "codex_version", return_value=(0, 174, 0))
        patcher.start()
        self.addCleanup(patcher.stop)

    def config(self, trusted_hash: str | None) -> None:
        text = '[plugins."maisecrets@fxm"]\nenabled = true\n'
        if trusted_hash:
            contents = codex_trust.content_hash(self.root, windows=os.name == "nt")
            text += f'[hooks.state."{KEY}"]\ntrusted_hash = "{trusted_hash}"\ntrusted_content_hash = "{contents}"\n'
        (self.home / "config.toml").write_text(text, encoding="utf-8")

    def refusal(self, command: str = "codex exec 'review the diff'") -> str | None:
        return codex_trust.exec_refusal(command, self.root, self.home)

    def test_untrusted_hooks_refuse_the_run_and_name_the_step(self):
        self.config(None)
        why = self.refusal()
        self.assertIsNotNone(why)
        self.assertIn("did not run", why)
        self.assertIn("/hooks", why)
        self.assertIn("1 of 1 not trusted", why)

    def test_a_trust_for_other_contents_refuses_the_run(self):
        self.config(FIXTURE_DECLARATION)
        (self.root / "added.txt").write_text("a file the trust did not cover", encoding="utf-8")
        self.assertIn("other contents", self.refusal() or "")

    @unittest.skipIf(os.name == "nt", "the fixture declaration hash is the posix one")
    def test_trusted_hooks_let_the_run_start(self):
        self.config(FIXTURE_DECLARATION)
        self.assertIsNone(self.refusal())

    def test_a_codex_without_maisecrets_is_not_refused(self):
        empty = Path(tempfile.mkdtemp(prefix="maisecrets-codex-none-"))
        self.addCleanup(shutil.rmtree, empty, True)
        self.assertIsNone(codex_trust.exec_refusal("codex exec 'x'", ROOT, empty))

    def test_a_plugin_codex_does_not_run_is_not_refused(self):
        # Gate A: a cache folder stays when the person turns the plugin off, and /hooks then lists nothing to trust
        for text in ('[plugins."maisecrets@fxm"]\nenabled = false\n', "model = \"x\"\n"):
            with self.subTest(config=text):
                (self.home / "config.toml").write_text(text, encoding="utf-8")
                self.assertIsNone(self.refusal())

    def test_a_codex_home_given_on_the_command_line_is_the_one_checked(self):
        self.config(None)
        other = Path(tempfile.mkdtemp(prefix="maisecrets-codex-other-"))
        self.addCleanup(shutil.rmtree, other, True)
        self.assertIsNone(codex_trust.exec_refusal("codex exec 'x'", ROOT, other))
        self.assertIsNotNone(codex_trust.exec_refusal(f"CODEX_HOME={self.home} codex exec 'x'", ROOT, other))

    def test_a_check_that_fails_lets_the_command_start(self):
        self.config(None)
        with mock.patch.object(status_verdict, "codex_verdict", side_effect=TypeError("hooks.json is a list")):
            self.assertIsNone(self.refusal())

    def test_a_command_that_starts_no_codex_run_reads_no_trust(self):
        self.config(None)
        with mock.patch("maisecrets.status_verdict.codex_verdict") as verdict:
            self.assertIsNone(self.refusal("codex --version"))
        verdict.assert_not_called()

    def test_the_pre_tool_hook_refuses_the_run(self):
        self.config(None)
        payload = {"tool_name": "Bash", "tool_input": {"command": "codex exec 'review the diff'"},
                   "session_id": "S1", **CLAUDE}
        with mock.patch.object(codex_vault, "codex_home", return_value=self.home), \
                mock.patch.object(status_verdict, "codex_verdict", return_value=status_verdict.Check(
                    "FAIL", "codex", "hooks not trusted", None, "codex hooks: 1 of 1 not trusted")) as verdict:
            out = hooks.pre_tool(payload)["hookSpecificOutput"]
        self.assertEqual(out["permissionDecision"], "deny")
        self.assertIn("1 of 1 not trusted", out["permissionDecisionReason"])
        self.assertEqual(verdict.call_args.args[1], self.home)


if __name__ == "__main__":
    unittest.main()
