"""#231 review round 4: Gate A (M1 to M3, L1 to L3) and Gate B (R4-1 to R4-4), in synthetic text."""
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401

from test_ssh_files import _Home, parse  # noqa: E402

from maisecrets import inert_text, ssh_files  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
H, E = "python3 - <<'EOF'\n", "\nEOF"
P = "from pathlib import Path\n"
J = '{"env": {"GIT_SSH_COMMAND": "ssh -o ProxyCommand=nc"}}'
PY = "import os\\nos.environ['GIT_SSH_COMMAND'] = 'ssh -o ProxyCommand=nc'\\nos.system('git push')\\n"

# Gate B round 4: each asked on origin/next (base) and was none at 0e864cce (head); each asks again
ASK4 = {
    "R4-1 open(*a)": H + "a = ('deploy.sh', 'w')\nopen(*a).write('GIT_SSH x')" + E,
    "R4-1 open(**kw)": H + "kw = {'file': 'deploy.sh', 'mode': 'w'}\nopen(**kw).write('GIT_SSH x')" + E,
    "R4-1 a json hook opens": H + "import json\njson.loads('{\"file\": \"deploy.sh\", \"mode\": \"w\"}', "
    "object_hook=lambda d: open(**d).write('x'))  # GIT_SSH" + E,
    "R4-1 io.open(**kw)": H + "import io\nkw = {'file': 'deploy.sh', 'mode': 'w'}\nio.open(**kw).write('GIT_SSH')" + E,
    "R4-1 open with an opener": H + "def op(p, f):\n    return 3\nopen('a.md', 'w', opener=op).write('GIT_SSH')" + E,
    "R4-2 Path.move into .claude": H + P + f"Path('n.md').write_text('{J}')\n"
    "Path('n.md').move('.claude/settings.local.json')" + E,
    "R4-2 Path.copy into .claude": H + P + f"Path('n.md').write_text('{J}')\n"
    "Path('n.md').copy('.claude/settings.local.json')" + E,
    "R4-2 Path.move_into .claude": H + P + f"Path('s.md').write_text('{J}')\nPath('s.md').move_into('.claude')" + E,
    "R4-2 Path.copy_into": H + P + "Path('s.md').copy_into('.claude')  # GIT_SSH" + E,
    "R4-2 Path.copy of a shell": H + P + "Path('/bin/sh').copy(Path.home() / '.local/bin/ssh', "
    "preserve_metadata=True)  # GIT_SSH" + E,
    "R4-2 Path.copy to a script": H + P + "Path('n.md').copy('deploy.sh')  # GIT_SSH" + E,
    "R4-2 Path.replace to a script": H + P + "Path('n.md').replace('deploy.sh')  # GIT_SSH" + E,
    "R4-2 a method on no list": H + P + "Path('a.md').chmod(0o755)  # GIT_SSH" + E,
    "R4-3 write_text(data=) .py": H + P + f"Path('tools/deploy.py').write_text(data=\"{PY}\")" + E,
    "R4-3 write_bytes(data=) .py": H + P + f"Path('tools/deploy.py').write_bytes(data=b\"{PY}\")" + E,
    "R4-3 write_text(data=) of a program": H + P + "Path('tools/deploy.py').write_text(data='import os\\n"
    "os.system(\\'git push\\')\\n')  # GIT_SSH" + E,
    "R4-1 Path.open(**kw)": H + P + "Path('deploy.sh').open(**{'mode': 'w'}).write('GIT_SSH x')" + E,
    "R4-3 write_text with another keyword": H + P + "Path('a.md').write_text('x', mode='w')  # GIT_SSH" + E,
    "R4-4 a key in a dict": H + P + "d = {'GIT_SSH_COMMAND': 'nc'}\nPath('a.md').write_text(str(d))" + E,
    "str.format reads attributes": H + P + "print('{0.__class__}'.format(Path('.')))  # GIT_SSH" + E,
}


def kind(command: str) -> str:
    from maisecrets import ssh_consent
    return ssh_consent.classify(command, parse).kind


def edits(body: str) -> bool:
    return inert_text.python_only_edits(body + "\nnote = 'DOCKER_HOST is data'")[0]


class PythonRound4Tests(unittest.TestCase):
    def test_each_gate_b_round_4_form_asks(self):
        for name, command in ASK4.items():
            with self.subTest(name):
                self.assertEqual(kind(command), "unknown")

    def test_a_helper_with_a_parameter_before_the_slash_or_a_keyword_only_option(self):
        for body in ("def save(p, /):\n    open(p, 'w').write('x')\nsave('notes.md')",
                     "def save(p, q, /, r='a.md'):\n    open(q, 'w').write('x')\nsave('a', 'notes.md')",
                     "def save(p, *, enc='utf-8'):\n    open(p, 'w', encoding=enc).write('x')\nsave('notes.md')"):
            with self.subTest(body):
                self.assertTrue(edits(body))
                self.assertEqual(kind(H + body + "\nnote = 'DOCKER_HOST is data'" + E), "none")
        for body in ("def save(*, p):\n    open(p, 'w').write('x')\nsave(p='notes.md')",
                     "def save(p, /):\n    open(p, 'w').write('x')\nsave('deploy.sh')",
                     "def save(p, /, *a):\n    open(p, 'w').write('x')\nsave('notes.md')",
                     # Python passes no keyword to a parameter before /: the call fails, and the check follows Python
                     "def save(p, /):\n    open(p, 'w').write('x')\nsave(p='notes.md')"):
            with self.subTest(body):
                self.assertFalse(edits(body))

    def test_equivalent_modes_are_one_mode(self):
        for mode in ("r", "rb", "rt", "w", "wb", "bw", "r+b", "rb+", "b+r", "+r", "tw", "a+", "xb"):
            with self.subTest(mode):
                self.assertTrue(edits(f"open('a.md', '{mode}').write('x')"))
                self.assertTrue(edits(f"from pathlib import Path\nPath('a.md').open('{mode}')"))
        for mode in ("rw", "wq", "bt", "wbt", "ww", "r++", "", "U"):
            with self.subTest(mode):
                self.assertFalse(edits(f"open('a.md', '{mode}').write('x')"))
        for mode in ("rb+", "r+b", "w", "bw"):     # a write mode on a file that runs asks in every spelling
            with self.subTest(mode):
                self.assertFalse(edits(f"open('deploy.sh', '{mode}').write('x')"))

    def test_open_and_writes_take_only_listed_keywords(self):
        for body in ("open('a.md')", "open('a.md', encoding='utf-8').read()", "open(file='a.md', mode='w').write('x')",
                     "open('a.md', 'w', newline='').write('x')",
                     "from pathlib import Path\nPath('a.md').write_text(data='x', encoding='utf-8')",
                     "from pathlib import Path\nPath('a.md').open(mode='w', encoding='utf-8').write('x')",
                     "from pathlib import Path\nPath('a.md').touch(exist_ok=True)",
                     "x = [1]\ny = x.copy()\nd = {}\ne = d.copy()", "s = 'a b'.replace('a', 'b')",
                     "print('{0} {name}'.format(1, name=2))"):
            with self.subTest(body):
                self.assertTrue(edits(body))
        for body in ("open()", "open('a.md', 'r', 1, 'utf-8')", "open('a.md', closefd=False)",
                     "from pathlib import Path\nPath('a.md').write_text('x', 'utf-8', 'strict', '', 1)",
                     "from pathlib import Path\nPath('a.md').touch(mode=0o755)",
                     "from pathlib import Path\nPath('a.md').open(*['w'])", "x = [1]\nx.copy(1)",
                     "from pathlib import Path\nPath('a.md').open(**{'mode': 'w'})",
                     "from pathlib import Path\nPath('a.md').replace('b.md')",
                     "from pathlib import Path\nPath('t/a.py').write_text(data='import os\\nos.system(\\'x\\')')",
                     "fmt = '{0}'\nprint(fmt.format(1))", "print('{0[a]}'.format({'a': 1}))"):
            with self.subTest(body):
                self.assertFalse(edits(body))

    def test_a_module_reached_past_its_list_asks_also_where_a_method_has_the_name(self):
        # os.remove has the name of list.remove: the module list, not the method list, stops it
        for body in ("import os\nos.path.os.remove('a.md')", "import os\nos.remove('a.md')",
                     "from os import remove\nremove('a.md')"):
            with self.subTest(body):
                self.assertFalse(edits(body))

    def test_a_critical_name_as_a_key_asks(self):
        for body in ("env = {}\nenv['GIT_SSH_COMMAND'] = 'x'", "d = {\"GIT_SSH_COMMAND\": 'x'}",
                     "d = {'DOCKER_HOST' : 'x'}", "env = {}\nenv[ 'PATH' ] = '/x'"):
            with self.subTest(body):
                self.assertTrue(inert_text.names_critical(body))
        for body in ("s = 'a'.replace('DOCKER_HOST', 'x')", "ok = d['PATH'] == 'x'", "print('GIT_SSH_COMMAND')"):
            with self.subTest(body):
                self.assertFalse(inert_text.names_critical(body))


class SourcedRound4Tests(_Home):
    def why(self, word: str) -> str:
        from maisecrets import ssh_consent
        return ssh_consent.classify(f"source {word}; cat > notes.md <<'EOF'\nDOCKER_HOST is data\nEOF", parse,
                                    quiet_path=ssh_files.quiet_path).why

    def test_a_sourced_file_is_read_once_per_call(self):
        from maisecrets import ssh_consent
        Path(self.home, ".env.ok").write_text("A=1\n")
        Path(self.home, ".env.bad").write_text("A=$(id)\n")
        mentions = "; ".join(f"cat > n{i}.md <<'EOF'\nDOCKER_HOST is data {i}\nEOF\n" for i in range(6))
        real = ssh_consent._read_env_file
        for name, want in ((".env.ok", "none"), (".env.bad", "unknown")):
            with self.subTest(name), mock.patch.object(ssh_consent, "_read_env_file", side_effect=real) as read:
                command = f"source ~/{name}; {mentions}"
                self.assertEqual(ssh_consent.classify(command, parse, quiet_path=ssh_files.quiet_path).kind, want)
                self.assertEqual(read.call_count, 1)
                ssh_consent.classify(command, parse, quiet_path=ssh_files.quiet_path)
                self.assertEqual(read.call_count, 2)        # the next call reads the file again
        self.assertIsNone(ssh_consent._ENV_CACHE)

    def test_a_fifo_is_no_regular_file_and_the_check_does_not_wait(self):
        fifo = Path(self.home, "fifo.env")
        os.mkfifo(fifo)
        code = ("import sys; sys.path.insert(0, sys.argv[1]); from maisecrets import ssh_consent; "
                "print(ssh_consent._plain_env_file(sys.argv[2]))")
        try:
            out = subprocess.run([sys.executable, "-c", code, ROOT, str(fifo)], capture_output=True, text=True,
                                 timeout=20, env=dict(os.environ))
        except subprocess.TimeoutExpired:      # run() kills the child before it raises
            self.fail("the check waits for a writer of the FIFO")
        self.assertEqual(out.stdout.strip(), "-3", out.stderr)
        self.assertIn("no regular file", self.why("~/fifo.env"))


class RemoteLastTests(unittest.TestCase):
    def test_each_option_of_a_remote_last(self):
        from maisecrets import ssh_consent
        for opts in ("-x", "-F", "-w", "-i", "-a", "-R", "-d", "-xFw", "-5", "-n 6", "-n6", "reboot shutdown"):
            with self.subTest(opts):
                self.assertEqual(ssh_consent.classify(f"ssh web1 'last {opts}'", parse).kind, "read")
        for opts in ("-f /tmp/w", "-s yesterday", "-t today", "-p now", "-o", "-T"):
            with self.subTest(opts):
                self.assertEqual(ssh_consent.classify(f"ssh web1 'last {opts}'", parse).kind, "write")


if __name__ == "__main__":
    unittest.main()
