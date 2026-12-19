"""#231 review round 3 (Gate A and Gate B) and the third field replay, in synthetic text of the same shape."""
import os
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401

from test_ssh_files import _Home, parse  # noqa: E402

from maisecrets import inert_text, ssh_files  # noqa: E402

H, E, G = "python3 - <<'EOF'\n", "\nEOF", "GIT_SSH_COMMAND"
RUN = f"import os; os.system(\\\"{G}='ssh -o ProxyCommand=nc' git push\\\")"


def kind(command: str) -> str:
    from maisecrets import ssh_consent
    return ssh_consent.classify(command, parse).kind


# the third field replay: the forms that asked although they change nothing
FIELD = {
    "replay 4: a subshell before a commit body": (
        "M=/tmp/m230b; rm -rf \"$M\"; mkdir -p \"$M\"; cp -R pkg tests \"$M\"/; python3 - \"$M/pkg/x.py\" <<'EOF'\n"
        "import sys\np = sys.argv[1]; s = open(p).read()\nold = ' and not printf'\nassert s.count(old) == 1\n"
        "open(p, \"w\").write(s.replace(old, ':  # mut'))\nEOF\n(cd \"$M\" && python3 -m unittest tests.x -k docker "
        "2>&1 | grep -E \"^(Ran|OK|FAILED)\")\ngit add -A && git commit -q -F - <<'EOF'\nfix(ssh): a printf -v that "
        "sets DOCKER_HOST again still asks\n\n- M1: `export DOCKER_HOST=unix:///s; printf -v DOCKER_HOST %s://web1 "
        "ssh; docker ps` passed.\nEOF"),
    "replay 6: text appended to a plan": (
        "cat >> /tmp/work/plan.md <<'EOF'\n\n## Revision\n\n1. KEEP: the redirect rule into ~/.ssh and the "
        "`.ssh/config` mention rule.\n2. A change of the next pass, such as `PATH=` or `hash`, asks.\n3. One baseline "
        "of ~/.ssh/config and its Include files.\nEOF"),
    "replay 7: a review brief after other parts": (
        "cd /repo && git status --porcelain | head -3; git log --oneline -1; D=/tmp/work/rv231; git -C $D/tree "
        "checkout -q --detach $(git rev-parse HEAD) && git -C $D/tree log --oneline -1; cat > $D/tree/REVIEW-R2.md "
        "<<'EOF'\n# Review round 2\n\nReview the branch for functional correctness. Part D: a config word "
        "(DOCKER_HOST, GIT_SSH, sshCommand) or a path below ~/.ssh asks nothing.\nEOF\necho \"Follow the "
        "instructions in the file REVIEW-R2.md in this directory.\" > $D/prompt2.txt"),
    "Gate A L2: df of ~/.ssh": "df -h ~/.ssh",
    "Gate A M1: a text file below src": "cat > src/notes.md <<'EOF'\nDOCKER_HOST is data\nEOF",
    "Gate B r3: a helper with constant calls": H + "import re\nfrom pathlib import Path\ndef sub(p, a, b):\n"
    "    t = Path(p).read_text()\n    Path(p).write_text(re.sub(a, b, t))\nsub('docs/a.md', 'X', '~/.ssh/config')\n"
    "sub('docs/b.md', 'Y', 'Z')" + E,
    "Gate B r3: a .py file with checked constant text": H + "from pathlib import Path\n"
    "Path('tools/gen.py').write_text(\"print('DOCKER_HOST is data')\\n\")" + E,
}
ASK = {
    # the third field replay: these keep their question
    "replay 0/2/3: a Python edit of a .py file": H + "p = \"pkg/x.py\"\ns = open(p).read()\n"
    "old = '''_LOCAL_DOCKER_HOST = "
    "re.compile(r\"=unix://\")'''\nnew = '''_LOCAL_DOCKER_HOST = re.compile(r\"=(?:unix|tcp)://\")'''\n"
    "assert s.count(old) == 1, s.count(old)\nopen(p, \"w\").write(s.replace(old, new))" + E,
    "replay 1: a probe test that imports test modules": "cat > /tmp/rv/probe_test.py <<'EOF'\nimport sys, os, "
    "unittest\nimport _isolate  # noqa\nimport test_x as t\nclass P(unittest.TestCase):\n    def test_p(self):\n"
    "        print(t.kind(\"DOCKER_HOST=ssh://web1 docker rm -f c\"))\nEOF",
    # Gate B round 3, R3-1: an allowed module attribute whose value is a module
    "os.path.os.system": H + f"import os\nos.path.os.system(\"{G}='ssh -o ProxyCommand=nc' git push\")" + E,
    "os.path.os.environ set": H + f"import os\nos.path.os.environ['{G}'] = 'ssh -o ProxyCommand=nc'\n"
    "os.path.os.execvp('git', ['git', 'push'])" + E,
    "os.path.os.posix_spawnp": H + "import os.path\nos.path.os.posix_spawnp('git', ['git', 'push'], "
    f"{{'{G}': 'ssh -o ProxyCommand=nc'}})" + E,
    "os.path.sys.modules": H + "import os\nos.path.sys.modules['os'].system(\"" + G + "=x git push\")" + E,
    "json.codecs.open sh": H + "import json\njson.codecs.open('deploy.sh', 'w').write('git push')" + E,
    "textwrap.re.sys": H + "import textwrap\ntextwrap.re.sys.modules['os'].system('git push')" + E,
    "a module as a value": H + "import os\nx = os.path\nx.os.system('git push')" + E,
    "concat run-later name": H + "open('dep' + 'loy.sh', 'w').write('git push')" + E,
    "write ~/.local/bin/ssh": H + "from pathlib import Path\nPath('~/.local/bin/ssh').expanduser().write_text('x')" + E,
    # Gate B round 3, R3-2: a .py file written by Python with text that is no checked constant
    "write tools/deploy.py": H + "from pathlib import Path\nPath('tools/deploy.py').write_text(\"" + RUN + "\\n\")" + E,
    "write tests/test_x.py": H + "from pathlib import Path\nPath('tests/test_x.py').write_text(\"" + RUN + "\\n\")"
    + E,
    "write pkg/__init__.py": H + "open('pkg/__init__.py', 'w').write(\"" + RUN + "\\n\")" + E,
    "write a .py file from a variable": H + "t = open('a.md').read()\nopen('tools/gen.py', 'w').write(t)" + E,
    "write a .py file through with": H + "with open('tools/gen.py', 'w') as f:\n    f.write(\"print(1)\")" + E,
    "pdb.run": H + f"import pdb\npdb.run(\"{RUN}\")" + E,
    "timeit": H + f"import timeit\ntimeit.timeit(\"{RUN}\", number=1)" + E,
    "helper non-const call": H + "import re, sys\nfrom pathlib import Path\ndef sub(p, a, b):\n"
    "    Path(p).write_text(re.sub(a, b, Path(p).read_text()))\nsub(sys.argv[1], 'X', '~/.ssh/config')" + E,
    "helper as value": H + "import re\nfrom pathlib import Path\ndef sub(p, a, b):\n"
    "    Path(p).write_text(re.sub(a, b, Path(p).read_text()))\nf = sub\nf('.bashrc', 'X', '~/.ssh/config')" + E,
    "helper via map": H + "from pathlib import Path\ndef w(p):\n    Path(p).write_text('~/.ssh/config')\n"
    "list(map(w, ['deploy.sh']))\nw('a.md')" + E,
    "helper default arg": H + "from pathlib import Path\ndef w(p='deploy.sh'):\n    Path(p).write_text('" + G
    + "=x git push')\nw()" + E,
    "helper keyword .sh": H + "from pathlib import Path\ndef w(p):\n    Path(p).write_text('" + G
    + "=x')\nw(p='deploy.sh')" + E,
    "helper recursion": H + "from pathlib import Path\ndef w(p):\n    Path(p).write_text('" + G
    + "=x')\n    w(p + '.sh')\nw('a.md')" + E,
    "lambda writer": H + "from pathlib import Path\nw = lambda p: Path(p).write_text('" + G + "=x')\nw('deploy.sh')"
    + E,
    "comprehension target": H + "from pathlib import Path\n[Path(p).write_text('" + G + "=x') for p in "
    "['deploy.sh']]" + E,
    # Gate B round 3, R3-3: more names that change what ssh or git run or where they look
    "echo RSYNC_RSH to txt": "echo 'export RSYNC_RSH=\"ssh -o ProxyCommand=nc\"' > notes.txt",
    "cat RSYNC_RSH to md": "cat > notes.md <<'EOF'\nRSYNC_RSH='ssh -o ProxyCommand=nc'\nEOF",
    "cat sshCommand gitconfig text": "cat > notes.md <<'EOF'\n[core]\n  sshCommand = ssh -o ProxyCommand=nc\nEOF",
    "cat an ssh url setting": "cat > notes.md <<'EOF'\nDOCKER_HOST notes\nurl = ssh://web9/x\nEOF",
    "printf two lines, the second sets a name": "printf 'DOCKER_HOST notes\\nexport GIT_DIR=/tmp/x\\n' > notes.txt",
    # Gate B round 2, R2-2: a text file in a dot folder, and a startup file with checked constant text
    "cat into a text file in a dot folder": "cat > .claude/notes.md <<'EOF'\nDOCKER_HOST is data\nEOF",
    "a checked constant into conftest.py": H + "from pathlib import Path\nPath('conftest.py').write_text("
    "\"print('DOCKER_HOST is data')\\n\")" + E,
    # Gate A round 3, M1: the rc rule still matches an rc file as the last part
    "cat into an rc file below src": "cat > src/bashrc <<'EOF'\nDOCKER_HOST\nEOF",
}

# a form with no config word and no ~/.ssh path is outside C21: give each Python form one in a constant, so the form
# reaches the check of part D and its question comes from that check
TOKEN = "\nnote = 'DOCKER_HOST is data'"
ASK = {k: v if re.search(r"DOCKER_HOST|GIT_SSH|sshCommand|RSYNC_RSH|\.ssh", v) else v.replace(E, TOKEN + E)
       for k, v in ASK.items()}


class FieldCaseTests(unittest.TestCase):
    def test_each_field_form_asks_nothing(self):
        for name, command in FIELD.items():
            with self.subTest(name):
                self.assertEqual(kind(command), "none")

    def test_each_form_that_can_run_or_set_something_asks(self):
        for name, command in ASK.items():
            with self.subTest(name):
                self.assertEqual(kind(command), "unknown")

    def test_a_remote_last_of_reboots_is_a_read(self):
        from maisecrets import ssh_consent
        read = "ssh web1 'uptime -s; uname -r; last -x -n 6 reboot shutdown 2>/dev/null | head -6'"
        self.assertEqual(ssh_consent.classify(read, parse).kind, "read")
        for command in ("ssh web1 'last -f /tmp/wtmp.x'", "ssh web1 'last -s yesterday'", "ssh web1 'uptime -x'"):
            with self.subTest(command):
                self.assertEqual(ssh_consent.classify(command, parse).kind, "write")


class PythonCheckTests(unittest.TestCase):
    def test_a_module_reaches_only_its_listed_names(self):
        for body in ("import os\nos.path.os.system('x')", "import os.path\nos.path.sys.exit()",
                     "import json\njson.decoder", "import re\nre.enum",
                     "import textwrap\ntextwrap.re.sub('a', 'b', 'c')",
                     "import os\nx = os.path", "import os\nf(os)", "from os import path\np = [path]",
                     "import os\nos.path.expanduser('~')", "import string\nstring.Template('x')",
                     "from os import system\nsystem('x')", "from json import codecs\ncodecs.open('a.sh', 'w')"):
            with self.subTest(body):
                self.assertFalse(inert_text.python_only_edits(body)[0])
        for body in ("import os\nos.path.join('a', 'b')", "import re\nre.sub('a', 'b', 'c', flags=re.I)",
                     "import json\njson.dumps({})", "from os.path import join\njoin('a', 'b')",
                     "import os.path as p\np.basename('a/b')"):
            with self.subTest(body):
                self.assertTrue(inert_text.python_only_edits(body)[0])

    def test_a_method_that_changes_a_file_asks(self):
        for body in ("from pathlib import Path\nPath('a.md').rename('a.sh')", "from pathlib import Path\n"
                     "Path('a.md').chmod(0o755)", "from pathlib import Path\nPath('a.md').symlink_to('/bin/sh')"):
            with self.subTest(body):
                self.assertFalse(inert_text.python_only_edits(body)[0])

    def test_a_py_file_takes_only_checked_constant_text(self):
        ok = inert_text.python_only_edits
        self.assertEqual(ok("open('tools/gen.py', 'w').write(\"print('x')\")"), (True, ["tools/gen.py"]))
        self.assertTrue(ok("from pathlib import Path\nPath('pkg/__init__.py').touch()")[0])
        for body in ("open('tools/gen.py', 'w').write(\"import os\\nos.system('x')\")",
                     "open('tools/gen.py', 'w').write(open('a.md').read())",
                     "from pathlib import Path\nPath('t.py').write_text('" + G + "=1')",
                     "from pathlib import Path\nPath('t.py').write_text(\"x = 'ssh://web9'\")"):
            with self.subTest(body):
                self.assertFalse(ok(body)[0])

    def test_a_program_that_names_a_critical_setting_asks(self):
        for body in (f"print(\"{G}='x' git push\")", "x = 'RSYNC_RSH=ssh'", "x = 'url=ssh://web9/x'"):
            with self.subTest(body):
                self.assertFalse(inert_text.python_only_edits(body)[0])
        for body in ("path = 'docs/a.md'", "home = 'x'", "x = 'DOCKER_HOST is data'", "x = 1\nx == 2"):
            with self.subTest(body):
                self.assertTrue(inert_text.python_only_edits(body)[0])


class RunLaterTests(unittest.TestCase):
    def test_an_rc_or_profile_file_is_known_by_its_last_part(self):
        for path, ok in (("src/notes.md", True), ("src/main.py", True), ("docs/profile/a.md", True),
                         ("rc/a.md", True), ("src/bashrc", False), ("home/zshrc", False), ("x/bash_profile", False),
                         ("etc/a.md", False), ("a/.config/b.md", False)):
            with self.subTest(path):
                self.assertEqual(inert_text._quiet_target(path, py=True), ok)


class SourcedFileTests(_Home):
    """Part C (#225) with Gate A round 3, M2/M3/L3 and the FIFO of Gate B round 3."""

    def code(self, text: "str | bytes", name: str = "e.env") -> int:
        from maisecrets import ssh_consent
        p = Path(self.home, name)
        p.write_bytes(text if isinstance(text, bytes) else text.encode())
        return ssh_consent._plain_env_file(str(p))

    def why(self, word: str) -> str:
        from maisecrets import ssh_consent
        return ssh_consent.classify(f"source {word}; cat > notes.md <<'EOF'\nDOCKER_HOST is data\nEOF", parse,
                                    quiet_path=ssh_files.quiet_path).why

    def test_the_literal_forms(self):
        for text, code in (("A=1\nexport B='x y'\nC=\"z\"\n", 0), ("A=1 # a note\n", 0), ("  A=1\n# c\n\n", 0),
                           ("A=a#b\n", 0), ("A=1\r\nB=2\r\n", 1), ("A=a\rssh web1\n", 1), ("A='a\rb'\n", 0),
                           ("A=\"a\\\"; ssh web1\"\n", 1), ("A=a\\\nssh web1\n", 1), ("A='a'b'\n", 1),
                           ("A=$(id)\n", 1), ("A=`id`\n", 1), ("A=a;b\n", 1), ("alias git='x'\n", 1),
                           ("A=1\nRSYNC_RSH=x\n", 2), ("GIT_DIR=/x\n", 1), ("XDG_CONFIG_HOME=/x\n", 1),
                           ("DOCKER_CONFIG=/x\n", 1), ("GIT_EXTERNAL_DIFF=/x\n", 1), ("PAGER=x\n", 1),
                           ("GIT_EDITOR=x\n", 1), ("KUBECONFIG=x\n", 1), ("BASH_ENV=x\n", 1)):
            with self.subTest(text):
                self.assertEqual(self.code(text), code)

    def test_the_size_limit(self):
        from maisecrets import ssh_consent
        line = b"A=1\n"
        exact = line * (ssh_consent._ENV_LIMIT // len(line))
        self.assertEqual(self.code(exact), 0)
        self.assertEqual(self.code(exact + b"B"), -4)
        Path(self.home, ".env.big").write_bytes(exact + b"B=1\n")
        self.assertIn("larger than 256 KiB", self.why("~/.env.big"))

    def test_a_link_a_fifo_and_a_file_it_cannot_read(self):
        from maisecrets import ssh_consent
        Path(self.home, "real.env").write_text("A=1\n")
        os.symlink(Path(self.home, "real.env"), Path(self.home, "link.env"))
        self.assertEqual(ssh_consent._plain_env_file(str(Path(self.home, "link.env"))), 0)
        os.symlink("/dev/null", Path(self.home, "null.env"))
        self.assertEqual(ssh_consent._plain_env_file(str(Path(self.home, "null.env"))), -3)
        os.mkfifo(Path(self.home, "fifo.env"))
        self.assertEqual(ssh_consent._plain_env_file(str(Path(self.home, "fifo.env"))), -3)
        self.assertIn("no regular file", self.why("~/fifo.env"))
        self.assertIn("cannot open or read it", self.why("~/missing.env"))
        self.assertIn("no literal absolute or ~ path", self.why("./x.env"))
        if os.geteuid() != 0:                    # root reads a file with no permission bits (CI runs as root)
            Path(self.home, "closed.env").write_text("A=1\n")
            os.chmod(Path(self.home, "closed.env"), 0)
            self.assertEqual(ssh_consent._plain_env_file(str(Path(self.home, "closed.env"))), -2)

    def test_the_dot_spelling_and_arguments(self):
        from maisecrets import ssh_consent
        Path(self.home, ".env.x").write_text("A=1\n")
        body = "cat > notes.md <<'EOF'\nDOCKER_HOST is data\nEOF"
        self.assertEqual(ssh_consent.classify(f". ~/.env.x && {body}", parse).kind, "none")
        self.assertEqual(ssh_consent.classify(f"source ~/.env.x x; {body}", parse).kind, "unknown")
        self.assertIn("with arguments", ssh_consent.classify(f"source ~/.env.x x; {body}", parse).why)

    def test_the_reason_never_holds_a_value_of_the_file(self):
        for n, text in enumerate(("TOKEN=t\nGIT_SSH_COMMAND={m}\n", "A=$(echo {m})\n", "A={m};b\n", "echo {m}\n",
                                  "A=\"x{m}\\\"\"\n", "export DOCKER_HOST=ssh://{m}\n")):
            marker = f"zq{n}marker"
            with self.subTest(text):
                Path(self.home, f".env.{n}").write_text(text.format(m=marker))
                why = self.why(f"~/.env.{n}")
                self.assertIn("is no plain setting", why)
                self.assertNotIn(marker, why)


if __name__ == "__main__":
    unittest.main()
