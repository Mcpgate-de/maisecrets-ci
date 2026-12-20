"""#231: ssh_consent checks the files that decide where ssh connects at every Bash command (A), and a PATH change asks
only when it changes a program that an ssh-family call starts (B).

Field cases (an ordinary agent, plugin 0.9.35; host and paths synthetic): F3 put a venv's bin before $PATH and then
ran a read over ssh; F5 ran a python heredoc that held a key path below ~/.ssh as text and changed a repository file.
Each asked. The other tests are the findings of the plan review (B1, B3, H3, H5, M2, M6, M7).

Every test uses a synthetic home (MAISECRETS_SSH_HOME and HOME set to a temp directory with its own ~/.ssh), never
the real one, and no system ssh_config."""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import consent_store, hooks, ssh_consent, ssh_files, ssh_line  # noqa: E402
from maisecrets.vault import HOME  # noqa: E402
from _hygiene import CLAUDE, CODEX  # noqa: E402

ON = {"ssh_consent": True}
TEST_CONFIG = '{"backend": "jsonfile", "allow_plaintext_store": true}'
CONFIG = "Host web1\n  HostName 192.0.2.10\n  User deploy\n\nInclude hosts_extra\nInclude ~/.ssh/hosts.d/*\n"
# F5, as the agent wrote it (the file and the key name are synthetic)
F5 = ("python3 - <<'EOF'\nfrom pathlib import Path\np = Path('docs/setup.md')\n"
      "t = p.read_text().replace('KEYFILE', '~/.ssh/id_ed25519')\np.write_text(t)\nEOF")
# a key path as text that no program keeps as data (part D does not cover it): the key name rule decides
KEYTEXT = "cat <<'EOF'\nAdd ~/.ssh/id_ed25519 to the agent.\nEOF"
# F3, as the agent wrote it (the venv and host are synthetic)
F3 = "export PATH=~/.venvs/tools/bin:$PATH; python -m pytest -q tests/x; ssh web1 'uptime'"


# The checks of parts A, B and C are off on Windows (ssh_files.checks_here); WindowsTests shows that every ssh start
# asks there and that no rule of these parts lets a command pass
OFF_ON_WINDOWS = "C21 parts A, B and C do not run on Windows; WindowsTests covers what holds there"


def parse(text: str):
    ctxs = hooks._shell_contexts(text)
    return hooks._segments(text, ctxs), ctxs


class _Home(unittest.TestCase):
    """A synthetic home with ~/.ssh/config, an Include file and an Include folder; no system ssh_config."""
    posix_only = True                           # a class that needs the checks of parts A, B and C

    def setUp(self):
        if self.posix_only and not ssh_files.checks_here():
            self.skipTest(OFF_ON_WINDOWS)
        self._clear()
        cfg = Path(HOME, "config.json")
        old = cfg.read_text() if cfg.exists() else None
        cfg.write_text(TEST_CONFIG)
        self.addCleanup(lambda: cfg.write_text(old) if old is not None else cfg.unlink(missing_ok=True))
        self.addCleanup(self._clear)            # a baseline left behind would ask in the next test module
        self.home = tempfile.mkdtemp(prefix="ms-sshhome-")
        self.addCleanup(shutil.rmtree, self.home, True)
        env = mock.patch.dict(os.environ, {"MAISECRETS_SSH_HOME": self.home, "HOME": self.home})
        env.start()
        self.addCleanup(env.stop)
        sysc = mock.patch.object(ssh_files, "system_configs", return_value=[])
        sysc.start()
        self.addCleanup(sysc.stop)
        self.ssh = Path(self.home, ".ssh")
        (self.ssh / "hosts.d").mkdir(parents=True)
        self.write("config", CONFIG)
        self.write("hosts_extra", "Host db1\n  HostName 192.0.2.20\n")
        self.write("hosts.d/lab", "Host lab1\n  HostName 192.0.2.30\n")
        self.write("id_ed25519", "not a key\n")

    @staticmethod
    def _clear() -> None:
        for f in (ssh_files.STORE, "ssh-consent.json"):
            try:
                os.unlink(Path(HOME, f))
            except FileNotFoundError:
                pass

    def write(self, name: str, text: str) -> None:
        (self.ssh / name).write_text(text)

    def start(self, **payload) -> bool:
        with mock.patch("maisecrets.file_reads.nested_client", return_value=False):
            return ssh_files.note_session_start({"session_id": "S1", "source": "startup", **payload})

    def pre(self, command: str, client: dict = CLAUDE, call: str | None = "tu1", cfg: dict | None = None) -> dict:
        payload = {"tool_name": "Bash", "tool_input": {"command": command}, "session_id": "S1", **client}
        if call:
            payload["tool_use_id"] = call
        with mock.patch.object(hooks, "load_config", return_value={**hooks.load_config(), **ON, **(cfg or {})}):
            return hooks.pre_tool(payload)

    def post(self, call: str, failed: bool = False) -> None:
        payload = {"tool_name": "Bash", "tool_input": {"command": "true"}, "session_id": "S1", "tool_use_id": call,
                   **CLAUDE}
        if failed:
            hooks.HANDLERS["post-tool-failure"]({**payload, "error": "Exit code 1"})
        else:
            hooks.HANDLERS["post-tool"]({**payload, "tool_response": {"stdout": "", "stderr": ""}})

    @staticmethod
    def decision(out: dict) -> str:
        return out.get("hookSpecificOutput", {}).get("permissionDecision", "none")

    @staticmethod
    def reason(out: dict) -> str:
        return out.get("hookSpecificOutput", {}).get("permissionDecisionReason", "")

    def kind(self, command: str) -> str:
        return ssh_consent.classify(command, parse, quiet_path=ssh_files.quiet_path).kind


class MentionOfASshPathTests(_Home):
    """A2: a key path below ~/.ssh as text data no longer asks, with a baseline; the config, its Include files and a
    redirect into ~/.ssh keep asking."""

    def test_field_case_f5_asks_nothing_with_a_baseline(self):
        self.assertTrue(self.start())
        for command in (F5, KEYTEXT):
            self.assertEqual(self.kind(command), "none")
            self.assertEqual(self.decision(self.pre(command)), "none")

    def test_without_a_baseline_the_mention_asks_as_before(self):
        self.assertEqual(self.kind(KEYTEXT), "unknown")
        self.assertEqual(self.decision(self.pre(KEYTEXT)), "ask")
        self.assertEqual(self.kind(F5), "none", "part D: a Python program that only edits a repository file")

    def test_the_config_an_include_file_and_an_include_pattern_keep_asking(self):
        self.start()
        for path in ("~/.ssh/config", "~/.ssh/config.d/x", "~/.ssh/hosts_extra", "~/.ssh/hosts.d/new",
                     "~/.ssh/hosts.d", "~/.ssh/", "~/.ssh/*", "~/.ssh/../.bashrc", "$HOME/.ssh/$K"):
            with self.subTest(path):
                self.assertNotEqual(self.kind(KEYTEXT.replace("~/.ssh/id_ed25519", path)), "none")

    def test_a_mention_beside_an_ssh_call_or_outside_quotes_keeps_asking(self):
        self.start()
        for command in (KEYTEXT + "\nssh web1 uptime", "cp /tmp/k ~/.ssh/id_ed25519", "rm ~/.ssh/id_ed25519",
                        "python3 -c 'print(1)' ~/.ssh/id_ed25519"):
            with self.subTest(command):
                self.assertEqual(self.kind(command), "unknown")

    def test_gate_b_writes_and_files_that_are_no_key_keep_asking(self):
        self.write("config", CONFIG + "Host *\n  ControlPath ~/.ssh/id_cm-%r@%h\n")
        self.start()
        py_ak = ("python3 - <<'EOF'\nimport os\nwith open(os.path.expanduser('~/.ssh/authorized_keys'), 'a') as f:\n"
                 "    f.write('ssh-ed25519 AAAA x\\n')\nEOF")
        py_cfg = ("python3 - <<'EOF'\nimport os\np = os.path.expanduser('~/.ssh/c') + 'onfig'\n"
                  "open(p, 'a').write('Host x\\n  ProxyCommand nc 192.0.2.9 22\\n')\nEOF\ngit push origin main")
        for command in ("echo 'ssh-ed25519 AAAA x' | tee -a \"$HOME/.ssh/authorized_keys\"",
                        "cp /tmp/kh \"$HOME/.ssh/known_hosts\"", "ln -sf /tmp/k \"$HOME/.ssh/id_ed25519\"",
                        "rm -f \"$HOME/.ssh/id_ed25519\"", py_ak, py_cfg,
                        "sh -c 'cat /tmp/k >> ~/.ssh/authorized_keys'",
                        "bash <<'EOF'\ncat /tmp/k >> ~/.ssh/id_ed25519\nEOF",
                        "python3 -c \"open('$HOME/.ssh/id_ed25519','a').write('k')\"",
                        "cp /tmp/x \"$HOME/.ssh/HOSTS.D/id_x\"", "echo \"$HOME/.ssh/HOSTS_EXTRA\"",
                        "echo \"$HOME/.ssh/id_cm-u@h\"", "echo \"$HOME/.ssh/rc\"", "echo \"$HOME/.ssh/environment\"",
                        "echo \"$HOME/.ssh/notes.txt\"",
                        KEYTEXT + "\ngit push origin main", KEYTEXT + "\nmake deploy", KEYTEXT + "\n./deploy.sh",
                        "echo '~/.ssh/id_x'\ngit push origin main",
                        KEYTEXT.replace("id_ed25519", "known_hosts"), KEYTEXT.replace("id_ed25519", "authorized_keys"),
                        KEYTEXT.replace("id_ed25519", "config.d/id_x"),
                        KEYTEXT.replace("id_ed25519", "authorized_keys.pub"),
                        KEYTEXT.replace("id_ed25519", "known_hosts.pem"), "echo '~/.ssh/id_x' | xargs rm"):
            with self.subTest(command):
                self.assertEqual(self.kind(command), "unknown")

    def test_key_file_names_as_text_pass(self):
        self.start()
        for command in (KEYTEXT, KEYTEXT.replace("id_ed25519", "deploy.pub"), KEYTEXT.replace("id_ed25519", "ID_RSA"),
                        "echo 'add ~/.ssh/id_ed25519.pub to the server'"):
            with self.subTest(command):
                self.assertEqual(self.kind(command), "none")

    def test_h5_a_redirect_into_authorized_keys_still_asks(self):
        self.start()
        for command in ("echo 'ssh-ed25519 AAAA x' >> ~/.ssh/authorized_keys",
                        "printf '%s' \"$K\" > \"$HOME/.ssh/id_ed25519\""):
            with self.subTest(command):
                self.assertEqual(self.kind(command), "unknown")


class SystemConfigTests(unittest.TestCase):
    """H1 of Gate B: Homebrew links bin/ssh into its Cellar, and its ssh reads <prefix>/etc/ssh/ssh_config."""

    @unittest.skipIf(os.name == "nt", OFF_ON_WINDOWS)
    def test_the_homebrew_prefix_config_is_found_through_the_link(self):
        prefix = tempfile.mkdtemp(prefix="ms-brew-")
        self.addCleanup(shutil.rmtree, prefix, True)
        cellar = Path(prefix, "Cellar", "openssh", "9.9", "bin")
        cellar.mkdir(parents=True)
        (cellar / "ssh").write_text("#!/bin/sh\n")
        (cellar / "ssh").chmod(0o755)
        Path(prefix, "bin").mkdir()
        os.symlink(cellar / "ssh", Path(prefix, "bin", "ssh"))
        Path(prefix, "etc", "ssh").mkdir(parents=True)
        Path(prefix, "etc", "ssh", "ssh_config").write_text("Host *\n")
        with mock.patch.dict(os.environ, {"PATH": str(Path(prefix, "bin"))}):
            self.assertIn(os.path.join(prefix, "etc", "ssh", "ssh_config"), ssh_files.system_configs())

    def test_the_test_home_counts_only_with_the_test_marker(self):
        with mock.patch.dict(os.environ, {"MAISECRETS_SSH_HOME": "/tmp/fake-home"}):
            self.assertEqual(ssh_files.home(), "/tmp/fake-home")
            with mock.patch.dict(os.environ, {"MAISECRETS_TEST_HOME_OWNED": "/elsewhere"}):
                self.assertEqual(ssh_files.home(), os.path.expanduser("~"), "M4 of Gate B")


class FingerprintTests(_Home):
    """A3-A7: a change of the files asks at the next Bash command, whatever it runs; the baseline moves only by a
    commit of the fingerprint the question named."""

    def test_b1_a_config_change_asks_at_the_next_command_and_names_it(self):
        self.start()
        self.write("config", CONFIG + "Host web1\n  ProxyCommand nc 192.0.2.99 22\n")
        for command in ("git push origin main", "ls", "ssh web1 uptime"):
            with self.subTest(command):
                out = self.pre(command)
                self.assertEqual(self.decision(out), "ask")
                self.assertIn("~/.ssh/config changed (Host web1: ProxyCommand added)", self.reason(out))
                self.assertNotIn("192.0.2.99", self.reason(out), "no directive value")

    def test_an_include_file_change_and_a_new_include_match_ask(self):
        self.start()
        self.write("hosts_extra", "Host db1\n  HostName 192.0.2.21\n")
        self.assertIn("~/.ssh/hosts_extra changed (Host db1: HostName changed)", self.reason(self.pre("ls")))
        self.assertFalse(self.start(), "the baseline exists: a session start does not move it")
        self.write("hosts.d/new", "Host x\n")
        reason = self.reason(self.pre("ls"))
        self.assertIn("~/.ssh/hosts.d/new is new", reason)
        self.assertIn("~/.ssh/hosts_extra changed (Host db1: HostName changed)", reason)

    def test_unchanged_files_ask_nothing(self):
        self.start()
        os.utime(self.ssh / "config", ns=(1, 10 ** 18))          # mtime moved, content the same
        self.assertEqual(self.decision(self.pre("ls")), "none")

    def test_a_same_size_edit_with_the_same_times_asks(self):
        # CI on Linux (python:3.12-slim): a rewrite in the same clock tick kept size, mtime and ctime, and the check
        # took the old hash. A file read within RACY_NS of its times is read again
        self.start()
        path = str(self.ssh / "hosts_extra")
        old = os.stat(path)
        self.write("hosts_extra", "Host db1\n  HostName 192.0.2.21\n")         # the same size
        real = os.stat

        def same_times(p, *a, **k):
            st = real(p, *a, **k)
            if str(p) != path:
                return st
            return mock.Mock(st_mode=st.st_mode, st_size=old.st_size, st_mtime_ns=old.st_mtime_ns,
                             st_ctime_ns=old.st_ctime_ns, st_ino=st.st_ino, st_dev=st.st_dev)   # an edit in place
        self.assertEqual(os.path.getsize(path), old.st_size)
        with mock.patch.object(ssh_files.os, "stat", side_effect=same_times):
            reason = self.reason(self.pre("ls"))
        self.assertIn("~/.ssh/hosts_extra changed (Host db1: HostName changed)", reason)

    def test_an_inode_of_0_never_takes_the_stored_hash(self):
        # some file systems and Python builds give st_ino 0: the identity is unknown, so the file is read again
        path = str(self.ssh / "hosts_extra")
        old = os.stat(path)
        real = os.stat

        def no_inode(p, *a, **k):
            st = real(p, *a, **k)
            if str(p) != path:
                return st
            return mock.Mock(st_mode=st.st_mode, st_size=old.st_size, st_mtime_ns=old.st_mtime_ns,
                             st_ctime_ns=old.st_ctime_ns, st_ino=0, st_dev=old.st_dev)
        later = time.time_ns() + 10 * 10 ** 9            # past the racy window: only the inode rule reads it again
        with mock.patch.object(ssh_files.os, "stat", side_effect=no_inode), \
                mock.patch.object(ssh_files, "_now", return_value=later):
            self.start()
            self.write("hosts_extra", "Host db1\n  HostName 192.0.2.21\n")     # the same size
            reason = self.reason(self.pre("ls"))
        self.assertIn("~/.ssh/hosts_extra changed (Host db1: HostName changed)", reason)

    def test_a_listed_file_with_an_inode_of_0_is_hashed(self):
        fresh = self.ssh / "hosts.d" / "lab"
        real = os.stat

        def no_inode(p, *a, **k):
            st = real(p, *a, **k)
            if str(p) != str(fresh):
                return st
            return mock.Mock(st_mode=st.st_mode, st_size=st.st_size, st_mtime_ns=st.st_mtime_ns,
                             st_ctime_ns=st.st_ctime_ns, st_ino=0, st_dev=st.st_dev)
        later = time.time_ns() + 10 * 10 ** 9
        with mock.patch.object(ssh_files.os, "stat", side_effect=no_inode), \
                mock.patch.object(ssh_files, "_now", return_value=later):
            _digest, _hashes, racy = ssh_files._listing(str(self.ssh / "hosts.d" / "*"))
        self.assertEqual(list(racy), [str(fresh)], "an unknown identity is hashed, like a file in the racy window")

    def test_an_include_link_repointed_to_a_file_with_the_same_size_and_times_asks(self):
        # Gate B round 13, R13-1: os.stat follows the link; the two files share one coarse clock tick on Linux. The
        # stored hash counts only for the same inode, device and real path
        later = time.time_ns() + 10 * 10 ** 9
        good, other = os.path.join(self.home, "good.conf"), os.path.join(self.home, "other.conf")
        Path(good).write_text("Host db1\n  HostName 192.0.2.21\n")
        Path(other).write_text("Host db1\n  HostName 192.0.2.99\n")       # the same size
        link = self.ssh / "hosts_extra"
        link.unlink()
        os.symlink(good, link)
        g = os.stat(good)
        real = os.stat

        def same_tick(p, *a, **k):
            st = real(p, *a, **k)
            if os.path.realpath(str(p)) == os.path.realpath(other):
                return mock.Mock(st_mode=st.st_mode, st_size=g.st_size, st_mtime_ns=g.st_mtime_ns,
                                 st_ctime_ns=g.st_ctime_ns, st_ino=st.st_ino, st_dev=st.st_dev)
            return st
        with mock.patch.object(ssh_files, "_now", return_value=later):
            self.start()
            link.unlink()
            os.symlink(other, link)
            with mock.patch.object(ssh_files.os, "stat", side_effect=same_tick):
                reason = self.reason(self.pre("ls", call="tu-l"))
        self.assertIn("~/.ssh/hosts_extra changed (Host db1: HostName changed)", reason)

    def test_a_file_read_again_after_the_racy_window_is_read_no_more(self):
        self.start()                                     # the files were written just now: each read is in the window
        later = time.time_ns() + 10 * 10 ** 9
        with mock.patch.object(ssh_files, "_read", wraps=ssh_files._read) as read, \
                mock.patch.object(ssh_files, "_now", return_value=later):
            self.assertEqual(self.decision(self.pre("ls", call="tu-r1")), "none")
            first = read.call_count
            self.assertGreater(first, 0, "a file read in the window is read again")
            self.assertEqual(self.decision(self.pre("ls", call="tu-r2")), "none")
            self.assertEqual(read.call_count, first, "the later read time is in the baseline: no further read")

    def test_a_touched_file_is_read_once_and_then_no_more(self):
        later = time.time_ns() + 10 * 10 ** 9           # each read comes later than RACY_NS after the file times
        with mock.patch.object(ssh_files, "_now", return_value=later):
            self.start()
        os.utime(self.ssh / "config", ns=(1, 10 ** 18))
        with mock.patch.object(ssh_files, "_read", wraps=ssh_files._read) as read, \
                mock.patch.object(ssh_files, "_now", return_value=later):
            self.assertEqual(self.decision(self.pre("ls", call="tu-t1")), "none")
            self.assertEqual(read.call_count, 1, "the touched file is read once")
            self.assertEqual(self.decision(self.pre("ls", call="tu-t2")), "none")
            self.assertEqual(read.call_count, 1, "its new times are in the baseline: no second read")

    def test_the_post_of_the_asked_call_commits_and_a_declined_one_does_not(self):
        self.start()
        self.write("config", CONFIG + "Host new1\n  HostName 192.0.2.40\n")
        self.assertEqual(self.decision(self.pre("ls", call="tu-declined")), "ask")
        self.assertEqual(self.decision(self.pre("ls", call="tu-2")), "ask", "a declined question changes nothing")
        self.post("tu-2")
        self.assertEqual(self.decision(self.pre("ls", call="tu-3")), "none")

    def test_m2_a_failed_call_commits_too(self):
        self.start()
        self.write("config", CONFIG + "Host new1\n  HostName 192.0.2.40\n")
        self.pre("ls", call="tu-f")
        self.post("tu-f", failed=True)
        self.assertEqual(self.decision(self.pre("ls", call="tu-g")), "none")

    def test_h3_a_write_after_the_question_is_not_accepted_at_post(self):
        self.start()
        self.write("config", CONFIG + "Host new1\n  HostName 192.0.2.40\n")
        self.pre("ssh web1 uptime; python3 x.py", call="tu-h")
        self.write("config", CONFIG + "Host new1\n  HostName 192.0.2.40\n  ProxyJump 192.0.2.66\n")
        self.post("tu-h")
        out = self.pre("ls", call="tu-i")
        self.assertEqual(self.decision(out), "ask")
        self.assertIn("ProxyJump added", self.reason(out))

    def test_a_post_without_a_question_commits_nothing(self):
        self.start()
        self.post("tu-none")
        self.write("config", CONFIG + "Host new1\n")
        self.post("tu-none")
        self.assertEqual(self.decision(self.pre("ls", call="tu-j")), "ask")

    def test_an_autonomous_or_approved_host_still_asks(self):
        self.start()
        write = "ssh web1 'systemctl restart nginx'"
        auto = {"ssh_autonomous_hosts": ["web1"]}
        self.assertEqual(self.decision(self.pre(write, cfg=auto)), "none", "autonomous, files unchanged: no question")
        consent_store.grant_typed("S1", ["web2"])
        self.assertEqual(self.decision(self.pre("ssh web2 'systemctl restart nginx'")), "none", "approved")
        self.write("config", CONFIG + "Host web1\n  ProxyCommand nc 192.0.2.99 22\n")
        for command, cfg in ((write, auto), ("ssh web2 'systemctl restart nginx'", None)):
            with self.subTest(command):
                out = self.pre(command, cfg=cfg)
                self.assertEqual(self.decision(out), "ask")
                self.assertIn("~/.ssh/config changed (Host web1: ProxyCommand added)", self.reason(out))

    def test_b3_no_baseline_from_a_compaction_or_a_nested_client(self):
        self.assertFalse(self.start(source="compact"))
        with mock.patch("maisecrets.file_reads.nested_client", return_value=True):
            self.assertFalse(ssh_files.note_session_start({"session_id": "S2", "source": "startup"}))
        self.assertIsNone(ssh_files.baseline())
        self.write("config", CONFIG + "Host web1\n  ProxyCommand nc x 22\n")
        self.assertEqual(self.decision(self.pre("ls")), "none", "no baseline: the rules of classify alone")

    def test_a_file_included_twice_is_no_loop(self):
        self.write("common", "Host *\n  ServerAliveInterval 30\n")
        self.write("config", CONFIG + "Host w-*\n  Include ~/.ssh/common\nHost l-*\n  Include ~/.ssh/common\n")
        self.start()
        self.assertEqual(ssh_files.baseline()["limit"], "")
        self.assertEqual(self.decision(self.pre("ls")), "none")

    def test_an_include_loop_asks_until_the_person_accepts_it_once(self):
        self.start()
        self.write("hosts_extra", "Include config\n")
        out = self.pre("ls", call="tu-l1")
        self.assertIn("hit a limit of the check: an Include loop through ~/.ssh/config", self.reason(out))
        self.assertEqual(self.decision(self.pre("ls", call="tu-l2")), "ask", "a declined question moves nothing")
        self.post("tu-l2")
        self.assertEqual(self.decision(self.pre("ls", call="tu-l3")), "none", "an accepted limit is no change")
        self.write("hosts.d/lab", "Host lab1\n  HostName 192.0.2.31\n")
        self.assertEqual(self.decision(self.pre("ls", call="tu-l4")), "ask", "a change beside the limit asks")

    def test_a_loop_through_a_second_name_of_a_file_is_a_loop(self):
        os.symlink(self.ssh / "config", self.ssh / "cfglink")
        self.write("hosts_extra", "Include cfglink\n")
        self.assertEqual(ssh_files.fingerprint("salt")["limit"], "loop")

    def test_the_glob_of_an_include_stops_after_the_file_limit(self):
        taken = []

        def many(_pat):
            taken.append(0)
            for k in range(ssh_files.MAX_LISTING + 500):
                taken[-1] += 1
                yield str(self.ssh / "hosts.d" / f"h{k:05d}")
        with mock.patch.object(ssh_files.glob, "iglob", many):
            fp = ssh_files.fingerprint("salt")
        self.assertEqual(fp["limit"], "files")
        self.assertLessEqual(taken[0], ssh_files.MAX_FILES + 1, "the glob was read past the file limit")
        self.assertLessEqual(taken[1], ssh_files.MAX_LISTING + 1, "the listing was read past its limit")

    def test_a_file_over_the_size_limit_names_the_cause(self):
        self.start()
        self.write("hosts_extra", "#" * (ssh_files.MAX_BYTES + 10))
        self.assertIn("~/.ssh/hosts_extra is larger than 1 MiB", self.reason(self.pre("ls")))

    def test_a_same_tick_edit_past_the_file_limit_asks(self):
        # Gate B round 13, LOW: a listing past the file limit reads no content, except for a file in the racy window,
        # as git does; a same-size edit with the same times then changes its hash, and the next check reads it too
        fresh = self.ssh / "hosts.d" / "fresh"
        self.write("hosts.d/fresh", "Host x\n  HostName 192.0.2.50\n")
        pat = str(self.ssh / "hosts.d" / "*")
        old = os.stat(fresh)
        digest, _hashes, racy = ssh_files._listing(pat)
        self.assertIn(str(fresh), racy, "a file written just now is in the racy window")
        base = {"listings": {pat: digest}, "listing_racy": {pat: racy}}
        self.write("hosts.d/fresh", "Host x\n  HostName 192.0.2.51\n")           # the same size
        real = os.stat

        def same_times(p, *a, **k):
            st = real(p, *a, **k)
            if str(p) != str(fresh):
                return st
            return mock.Mock(st_mode=st.st_mode, st_size=old.st_size, st_mtime_ns=old.st_mtime_ns,
                             st_ctime_ns=old.st_ctime_ns, st_ino=st.st_ino, st_dev=st.st_dev)
        later = time.time_ns() + 10 * 10 ** 9                  # the next check comes after the window
        with mock.patch.object(ssh_files.os, "stat", side_effect=same_times), \
                mock.patch.object(ssh_files, "_now", return_value=later):
            digest2, hashes2, racy2 = ssh_files._listing(pat, racy)
        self.assertEqual(digest2, digest, "names, sizes and times repeat")
        self.assertEqual(racy2, {}, "after the window no file is stored as racy")
        cur = {"listings": {pat: digest2}, "listing_hashes": {pat: hashes2}}
        self.assertTrue(ssh_files.changes(base, cur), "the stored racy file is read again and differs")
        with mock.patch.object(ssh_files, "_now", return_value=later):
            digest3, hashes3, _ = ssh_files._listing(pat, {str(fresh): hashes2[str(fresh)]})
        self.assertEqual(ssh_files.changes({"listings": {pat: digest3}, "listing_racy": {pat: {str(fresh): hashes2[
            str(fresh)]}}}, {"listings": {pat: digest3}, "listing_hashes": {pat: hashes3}}), [], "no edit: no change")

    def test_a_glob_over_the_file_limit_reads_a_bounded_number(self):
        for k in range(ssh_files.MAX_FILES + 5):
            self.write(f"hosts.d/h{k:03d}", "Host x\n")
        fp = ssh_files.fingerprint("salt")
        self.assertEqual(fp["limit"], "files")
        self.assertLessEqual(len(fp["files"]), ssh_files.MAX_FILES)

    def test_a_file_unreadable_now_asks_and_unreadable_in_both_is_unchanged(self):
        # the read refuses for this path (chmod 000 does not stop root, and CI runs as root); the touch makes the
        # check read it again
        self.start()
        path = str(self.ssh / "hosts_extra")
        os.utime(path, ns=(1, 10 ** 18))
        real = ssh_files._read

        def refused(p):
            if str(p) == path:
                raise PermissionError(13, "Permission denied", p)
            return real(p)
        with mock.patch.object(ssh_files, "_read", side_effect=refused):
            self.assertIn("can no longer be read", self.reason(self.pre("ls", call="tu-u")))
            self.post("tu-u")
            self.assertEqual(self.decision(self.pre("ls", call="tu-v")), "none")

    def test_codex_refuses_with_a_code_that_the_typed_sentence_redeems(self):
        self.start()
        self.write("config", CONFIG + "Host web1\n  ProxyCommand nc 192.0.2.99 22\n")
        out = self.pre("ls", client=CODEX)
        self.assertEqual(self.decision(out), "deny")
        self.assertNotIn("web1", self.reason(out), "a refusal the model reads names no Host pattern")
        code = self.reason(out).rsplit(" ", 1)[-1]
        self.assertRegex(code, r"^\d{6}$")
        with mock.patch.object(hooks, "load_config", return_value={**hooks.load_config(), **ON}):
            other = "000000" if code != "000000" else "000001"
            wrong = hooks.user_prompt({"prompt": "maisecrets: accept ssh files " + other, "session_id": "S1", **CODEX})
            self.assertIn("not valid", wrong.get("reason", ""))
            out = self.pre("ls", client=CODEX)
            code = self.reason(out).rsplit(" ", 1)[-1]
            ok = hooks.user_prompt({"prompt": "maisecrets: accept ssh files " + code, "session_id": "S1", **CODEX})
        self.assertIn("accepted these changes", ok.get("reason", ""))
        self.assertIn("~/.ssh/config changed (Host web1: ProxyCommand added)", ok.get("reason", ""),
                      "the person sees what changed, with the host")
        self.assertEqual(self.decision(self.pre("ls", client=CODEX)), "none")

    def test_codex_accepts_a_limit_with_its_code_and_the_refusal_names_no_include_file(self):
        self.start()
        self.write("hosts_extra", "Include config\nHost db1\n  HostName 192.0.2.29\n")
        out = self.pre("ls", client=CODEX)
        self.assertNotIn("hosts_extra", self.reason(out), "an Include file name can name a customer")
        self.assertIn("an Include loop", self.reason(out))
        self.assertIn("an Include file changed", self.reason(out))
        code = self.reason(out).rsplit(" ", 1)[-1]
        with mock.patch.object(hooks, "load_config", return_value={**hooks.load_config(), **ON}):
            ok = hooks.user_prompt({"prompt": "maisecrets: accept ssh files " + code, "session_id": "S1", **CODEX})
        self.assertIn("accepted these changes", ok.get("reason", ""))
        self.assertEqual(self.decision(self.pre("ls", client=CODEX)), "none")

    def test_a_command_that_carries_the_sentence_is_refused(self):
        self.start()
        out = self.pre("echo 'maisecrets: accept ssh files 123456'")
        self.assertEqual(self.decision(out), "deny")


class PathChangeTests(_Home):
    """B: a literal directory before or after $PATH that holds no program of the line's ssh call asks nothing; every
    other form asks as before."""

    def setUp(self):
        super().setUp()
        self.bin = Path(self.home, ".venvs", "tools", "bin")
        self.bin.mkdir(parents=True)
        self.exe("python")
        self.exe("pytest")

    def exe(self, name: str) -> None:
        f = self.bin / name
        f.write_text("#!/bin/sh\n")
        f.chmod(0o755)

    def test_field_case_f3_asks_nothing(self):
        self.assertEqual(self.kind(F3), "read")
        self.assertEqual(self.decision(self.pre(F3)), "none")

    def test_the_literal_forms_that_pass(self):
        for command in ("PATH=~/.venvs/tools/bin:$PATH; ssh web1 uptime",
                        "PATH=$HOME/.venvs/tools/bin:${PATH}; ssh web1 uptime",
                        f"export PATH=$PATH:{self.bin}; ssh web1 uptime",
                        "export PATH=\"$HOME/.venvs/tools/bin:$PATH\"; ssh web1 uptime",
                        "PATH+=:~/.venvs/tools/bin; ssh web1 uptime",
                        "declare -x PATH=~/.venvs/tools/bin:$PATH; ssh web1 uptime"):
            with self.subTest(command):
                self.assertEqual(self.kind(command), "read")

    def test_a_program_of_the_call_in_the_directory_asks(self):
        for name in ("ssh", "git", "timeout"):
            with self.subTest(name):
                self.exe(name)
                self.assertEqual(self.kind("export PATH=~/.venvs/tools/bin:$PATH; timeout 5 ssh web1 uptime"),
                                 "unknown")
                (self.bin / name).unlink()

    def test_a_proxycommand_program_in_the_directory_asks(self):
        self.write("config", CONFIG + "Host web1\n  ProxyCommand nc %h %p\n")
        self.assertEqual(self.kind(F3), "read")
        self.exe("nc")
        self.assertEqual(self.kind(F3), "unknown")

    def test_a_wrapped_proxycommand_program_in_the_directory_asks(self):
        for pc, prog in (('sh -c "aws ssm start-session --target %h"', "aws"), ("exec nc %h %p", "nc"),
                         ("/usr/bin/env nc %h %p", "nc"), ("bash -lc 'nc %h %p'", "nc"),
                         ("command nc %h %p", "nc"), ("env -S 'nc %h %p'", "nc"), ("env -S'nc %h %p'", "nc")):
            with self.subTest(pc):
                self.write("config", CONFIG + f"Host web1\n  ProxyCommand {pc}\n")
                self.assertEqual(self.kind(F3), "read")
                self.exe(prog)
                self.assertEqual(self.kind(F3), "unknown")
                (self.bin / prog).unlink()
        for pc in ('sh -c "cd /x; nc %h %p"', "sh /tmp/proxy.sh", "nc %h %p; true"):
            with self.subTest(pc):
                self.write("config", CONFIG + f"Host web1\n  ProxyCommand {pc}\n")
                self.assertEqual(self.kind(F3), "unknown", "a program the check cannot tell asks")

    def test_the_line_names_the_directory_or_a_parent_or_installs(self):
        for extra in ("cp /tmp/x ~/.venvs/tools/bin/", "tar -C ~/.venvs -xf a.tar", "ln -s /tmp/x bin/ssh",
                      "mkdir -p ~/.venvs/tools/bin", "pip install x", "python -m venv ~/.venvs/other", "cd ~",
                      "uv sync", "go install example.com/x@latest", "conda install -y openssh", "poetry install",
                      "make install PREFIX=x", "mamba install x", "pixi install", "mise install", "bun install",
                      "deno install x", "cpanm X", "cabal install x", "stack install", "dotnet tool install x",
                      "apt-get install -y x", "brew install x", "pacman -S x", "dnf install x"):
            with self.subTest(extra):
                self.assertEqual(self.kind(f"export PATH=~/.venvs/tools/bin:$PATH; {extra}; ssh web1 uptime"),
                                 "unknown")

    def test_m6_m7_other_path_forms_ask(self):
        for value in ("$X:$PATH", "bin:$PATH", "/usr/local/x", "~/.venvs/tools/bin", "~/.venvs/tools/bin::$PATH",
                      ":~/.venvs/tools/bin:$PATH", "$PATH:~/.venvs/tools/bin:$PATH", "\"~/.venvs/tools/bin:$PATH\"",
                      "~/.venvs/*/bin:$PATH", "~/.venvs/tools/bin:$PATH:", "'~/.venvs/tools/bin':$PATH",
                      "~/.venvs/missing/bin:$PATH", "$(pwd)/bin:$PATH"):
            with self.subTest(value):
                self.assertEqual(self.kind(f"export PATH={value}; ssh web1 uptime"), "unknown")
        for command in ("export PATH=~/.venvs/tools/bin:$PATH LD_PRELOAD=/tmp/x.so; ssh web1 uptime",
                        "PATH=~/.venvs/tools/bin:$PATH ssh web1 uptime",
                        "local PATH=~/.venvs/tools/bin:$PATH; ssh web1 uptime",
                        "HOME=/tmp/h; export PATH=$HOME/.venvs/tools/bin:$PATH; ssh web1 uptime",
                        "export HOME=/tmp/h PATH=$HOME/.venvs/tools/bin:$PATH; ssh web1 uptime"):
            with self.subTest(command):
                self.assertEqual(self.kind(command), "unknown")


class WindowsTests(_Home):
    """On Windows the ssh file check is off (checks_here): ssh_consent acts as before #231 (the rules of classify alone,
    approved and autonomous hosts as before, Codex as before), and no rule of parts A, B and C lets a command pass.
    Each test patches checks_here, so it runs on every system; each one fails when its guard is removed."""
    posix_only = False

    def setUp(self):
        super().setUp()
        self.good = mock.patch.object(ssh_files, "checks_here", return_value=True)
        self.win = mock.patch.object(ssh_files, "checks_here", return_value=False)
        # the control with the check on needs POSIX paths and homes: on Windows only the half with the check off runs
        self.control = os.name != "nt"

    def test_a_read_and_an_approved_or_autonomous_host_pass_as_before(self):
        auto = {"ssh_autonomous_hosts": ["web1"]}
        consent_store.grant_typed("S1", ["web2"])
        with self.win:
            for command, cfg in (("ssh web1 'uptime'", None), ("ssh web1 'systemctl restart nginx'", auto),
                                 ("ssh web2 'systemctl restart nginx'", None)):
                with self.subTest(command):
                    self.assertEqual(self.decision(self.pre(command, cfg=cfg)), "none")
            out = self.pre("ssh web3 'systemctl restart nginx'")
        self.assertEqual(self.decision(out), "ask")
        self.assertNotIn("files that decide where ssh connects", self.reason(out))

    def test_codex_acts_as_before(self):
        with self.win:
            self.assertEqual(self.decision(self.pre("ssh web1 'uptime'", client=CODEX)), "none")
            out = self.pre("ssh web3 'systemctl restart nginx'", client=CODEX)
        self.assertEqual(self.decision(out), "deny")
        self.assertNotIn("files that decide where ssh connects", self.reason(out))

    def test_a_changed_ssh_file_is_not_reported(self):
        # a stated limit on Windows, as before #231: no baseline is made there, and a stored one is not read
        if self.control:
            with self.good:
                self.assertTrue(self.start())
        self.write("config", CONFIG + "Host web1\n  ProxyCommand nc 192.0.2.99 22\n")
        if self.control:
            with self.good:
                self.assertEqual(self.decision(self.pre("ls", call="tu-w0")), "ask", "control: the check reports it")
        with self.win:
            self.assertEqual(self.decision(self.pre("ls", call="tu-w1")), "none")
            self.assertEqual(self.decision(self.pre("ssh web1 'uptime'", call="tu-w2")), "none")

    def test_a_command_with_no_ssh_start_does_not_ask_and_the_deny_list_holds(self):
        with self.win:
            self.assertEqual(self.decision(self.pre("ls -la")), "none")
            self.assertEqual(self.decision(self.pre("ssh web1 'rm -rf /'")), "deny")

    def test_quiet_path_is_false(self):
        if self.control:
            with self.good:
                self.assertTrue(self.start())
                self.assertTrue(ssh_files.quiet_path("id_ed25519"))
        with self.win:
            self.assertFalse(ssh_files.quiet_path("id_ed25519"))

    def test_a_sourced_file_asks_with_the_reason_5(self):
        Path(self.home, "plain.env").write_text("A=1\n")
        command = "source ~/plain.env; cat > notes.md <<'EOF'\nDOCKER_HOST is data\nEOF"
        if self.control:
            with self.good:
                self.assertEqual(ssh_line._read_env_file("~/plain.env"), 0)
        with self.win:
            self.assertEqual(ssh_line._read_env_file("~/plain.env"), -5)
            why = ssh_consent.classify(command, parse, quiet_path=ssh_files.quiet_path).why
        self.assertIn("does not read a sourced file on Windows", why)

    def test_ssh_reads_is_true_for_every_path(self):
        if self.control:
            with self.good:
                self.assertFalse(ssh_files.ssh_reads("~/notes/plain.txt"))
        with self.win:
            self.assertTrue(ssh_files.ssh_reads("~/notes/plain.txt"))

    def test_no_baseline_is_made_at_the_session_start(self):
        with self.win:
            self.assertFalse(self.start())
        self.assertIsNone(ssh_files.baseline())

    def test_a_stored_baseline_is_not_read(self):
        if self.control:
            with self.good:
                self.assertTrue(self.start())
                self.write("hosts_extra", "Host db1\n  HostName 192.0.2.99\n")
                self.assertIsNotNone(ssh_files.check())
        with self.win:
            self.assertIsNone(ssh_files.check())

    def test_config_programs_is_none(self):
        if self.control:
            with self.good:
                self.assertIsNotNone(ssh_files.config_programs())
        with self.win:
            self.assertIsNone(ssh_files.config_programs())


if __name__ == "__main__":
    unittest.main()
