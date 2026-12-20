"""#231 review round 2 (Gate A and Gate B) and the second field replay: limits, write targets ssh reads, a sourced
file of plain settings, and the question when the check of the ssh files fails."""
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401

from test_ssh_files import CODEX, CONFIG, _Home  # noqa: E402

from maisecrets import ssh_files  # noqa: E402

# field case of the second replay (#225): settings sourced from a file, then an issue body with ssh words as text
CURL = ("set -a; source {env}; set +a; curl -s -X POST -H \"PRIVATE-TOKEN: $TOKEN\" "
        "\"https://gitlab.example/api/v4/projects/x/issues\" --data-urlencode \"title=ssh files\" "
        "--data-urlencode \"description=GIT_SSH and ~/.ssh/config are data here\"")


class LimitTests(_Home):
    def many(self, n: int) -> None:
        (self.ssh / "many").mkdir(exist_ok=True)
        for k in range(n):
            (self.ssh / "many" / f"h{k:03d}").write_text(f"Host h{k}\n")
        self.write("config", CONFIG + "Include ~/.ssh/many/*\n")

    def test_a_baseline_made_with_a_limit_asks_at_the_first_command(self):
        self.many(ssh_files.MAX_FILES + 6)
        self.start()
        self.assertIn("hit a limit of the check", self.reason(self.pre("ls", call="L1")),
                      "R2-3: a limit is never accepted silently")
        self.post("L1")
        self.assertEqual(self.decision(self.pre("ls", call="L2")), "none")

    def test_a_change_past_the_limit_still_asks(self):
        self.many(ssh_files.MAX_FILES + 6)
        self.start()
        self.pre("ls", call="L1")
        self.post("L1")
        (self.ssh / "many" / f"h{ssh_files.MAX_FILES + 5:03d}").write_text("Host x\n  ProxyCommand nc 192.0.2.9 22\n")
        reason = self.reason(self.pre("ls", call="L3"))
        self.assertIn("changed past the limit of the check", reason)


class WriteTargetTests(_Home):
    def kind(self, command: str) -> str:
        from maisecrets import ssh_consent
        from test_ssh_files import parse
        return ssh_consent.classify(command, parse, quiet_path=ssh_files.quiet_path).kind

    def test_a_text_file_that_ssh_reads_is_no_quiet_target(self):
        work = Path(self.home, "work", "sshcfg")
        work.mkdir(parents=True)
        self.write("config", CONFIG + f"Include {work}/*\n")
        bin_ = Path(self.home, "bin")
        bin_.mkdir()
        self.start()
        body = "<<'EOF'\nDOCKER_HOST is data\nEOF"
        self.assertEqual(self.kind(f"cat > {self.home}/notes.md {body}"), "none")
        with mock.patch.dict(os.environ, {"PATH": f"{bin_}:/usr/bin:/bin"}):
            for target in (f"{work}/notes.md", f"{bin_}/notes.md", f"{self.ssh}/notes.md",
                           "/etc/ssh/ssh_config.d/x.md"):
                with self.subTest(target):
                    self.assertEqual(self.kind(f"cat > {target} {body}"), "unknown")


class SourcedSettingsTests(_Home):
    def kind_why(self, command: str):
        from maisecrets import ssh_consent
        from test_ssh_files import parse
        v = ssh_consent.classify(command, parse, quiet_path=ssh_files.quiet_path)
        return v.kind, v.why

    def env(self, text: str) -> str:
        Path(self.home, ".env.x").write_text(text)
        return "~/.env.x"

    def test_a_file_of_plain_settings_runs_no_text(self):
        env = self.env("# synthetic\nTOKEN=my-test-token\nexport PROJECT='x y'\nURL=\"https://gitlab.example\"\n\n")
        self.assertEqual(self.kind_why(CURL.format(env=env)), ("none", ""))
        self.assertEqual(self.kind_why(CURL.format(env="$HOME/.env.x"))[0], "none")

    def test_any_other_file_asks_and_names_the_line_not_the_value(self):
        for text, line in (("TOKEN=my-test-token\nGIT_SSH_COMMAND=ssh-proxy-value\n", 2),
                           ("A=1\nB=2\nPATH=/tmp/pathvalue\n", 3), ("X=$(id-value)\n", 1), ("X=a;b-value\n", 1),
                           ("echo hello-value\n", 1), ("export DOCKER_HOST=ssh://web9\n", 1),
                           ("X=`id-value`\n", 1), ("X=\"a$B-value\"\n", 1)):
            with self.subTest(text):
                kind, why = self.kind_why(CURL.format(env=self.env(text)))
                self.assertEqual(kind, "unknown")
                self.assertIn(f"its line {line} is no plain setting", why)
                self.assertNotIn("value", why.replace("plain setting", ""))
        for env, reason in (("~/.env.missing", "cannot open or read it"), ("./.env.x", "no literal absolute or ~ path"),
                            ("$ENVFILE", "no literal absolute or ~ path")):
            with self.subTest(env):
                kind, why = self.kind_why(CURL.format(env=env))
                self.assertEqual(kind, "unknown")
                self.assertIn(reason, why)


class FailedCheckTests(_Home):
    posix_only = False                          # a check that fails asks on every system

    def test_a_check_that_fails_says_so_and_accepts_nothing(self):
        self.start()
        with mock.patch.object(ssh_files, "check", side_effect=OSError("synthetic")):
            out = self.pre("ls", call="F1")
            self.assertEqual(self.decision(out), "ask")
            self.assertIn("could not check the files", self.reason(out))
            self.assertNotIn("changed since", self.reason(out))
            self.assertIn("does not accept them", self.reason(out))
            codex = self.pre("ls", client=CODEX, call="F2")
            self.assertIn("could not check the files", self.reason(codex))
            self.assertIn("no code can accept", self.reason(codex))
            self.assertNotIn("accept ssh files", self.reason(codex))


if __name__ == "__main__":
    unittest.main()
