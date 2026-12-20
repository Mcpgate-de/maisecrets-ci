"""#231 part D after Gate B round 5: a Python program on stdin asks nothing only when each statement has one of the
closed list of template shapes (maisecrets/inert_text.py), and a write target resolves at hook time without a link
and outside dot folders. Every probe row of Gate B rounds 1 to 5 asks."""
import os
import re
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401

import ssh_gate_rows  # noqa: E402
from _ssh_here import as_with_the_check, assert_here  # noqa: E402
from test_ssh_files import _Home, parse  # noqa: E402

from maisecrets import inert_text  # noqa: E402
from maisecrets import ssh_line  # noqa: E402

H, E = "python3 - <<'EOF'\n", "\nEOF"
TOKEN = "\nnote = 'DOCKER_HOST is data'"

# one form per template; each passes alone (with a config word as data, so the form reaches the check)
TEMPLATES = {
    "T1 a string constant and a + of them": "a = 'x'\nb = 'docs/' + 'a.md'",
    "T2 a Path of a constant": "from pathlib import Path\np = Path('docs/a.md')",
    "T3 open().read() and replace": "s = open('docs/a.md').read()\ns = s.replace('a', 'b').replace('c', 'd')",
    "T3 Path().read_text() and re.sub": "import re\nfrom pathlib import Path\n"
                                        "t = re.sub('a', 'b', Path('docs/a.md').read_text())",
    "T4 an assert of a count": "s = open('docs/a.md').read()\nold = 'a'\nassert s.count(old) == 1, old[:60]",
    "T5 open(p, 'w').write(text)": "p = 'docs/a.md'\nopen(p, 'w').write('x')",
    "T5 P.write_text(text)": "from pathlib import Path\np = Path('docs/a.md')\np.write_text(p.read_text())",
    "T6 print": "print('ok')\nx = 'a'\nprint(x, 1)",
    "T5 a target of nine parts (the limit)": "open('d/' + 'o' + 'c' + 's' + '/' + 'n' + 'o' + 't' + '.md', 'w')"
                                              ".write('x')",
    "T7 a helper called with constants": "def sub(p, old, new):\n    s = open(p).read()\n"
                                         "    open(p, 'w').write(s.replace(old, new))\nsub('docs/a.md', 'a', 'b')",
}

# each form is one step outside a template; each asks
OUTSIDE = {
    "an annotated assignment (Gate A round 5, M1)": "p: str = 'docs/a.md'\nopen(p, 'w').write('x')",
    "R5-1 print = open": "print = open\nprint('deploy.sh', 'w').write('x')",
    "R5-1 Path = open": "from pathlib import Path\nPath = open\nPath('deploy.sh', 'w').write('x')",
    "R5-1 from io import open as w": "from io import open as w\nw('deploy.sh', 'w').write('x')",
    "R5-1 Path.read_text = Path.write_text": "from pathlib import Path\nPath.read_text = Path.write_text\n"
                                             "Path('deploy.sh').read_text('x')",
    "R5-1 Path.exists = Path.copy": "from pathlib import Path\nPath.exists = Path.copy\n"
                                    "Path('a.md').exists('.claude/settings.json')",
    "R5-2 a lambda argument named like a constant": "p = 'a.md'\nw = lambda p: open(p, 'w').write('x')\n"
                                                    "w('deploy.sh')",
    "a path name bound twice": "p = 'a.md'\np = 'deploy.sh'\nopen(p, 'w').write('x')",
    "a path from argv": "import sys\nopen(sys.argv[1], 'w').write('x')",
    "open in another mode": "open('a.md', 'a').write('x')",
    "open with a keyword": "open('a.md', 'w', encoding='utf-8').write('x')",
    "write_text with a keyword": "from pathlib import Path\nPath('a.md').write_text('x', encoding='utf-8')",
    "a .py target": "open('tools/gen.py', 'w').write('print(1)')",
    "a with block": "with open('a.md', 'w') as f:\n    f.write('x')",
    "a for loop": "for p in ['a.md']:\n    open(p, 'w').write('x')",
    "a helper with a default": "def w(p='a.md'):\n    open(p, 'w').write('x')\nw()",
    "a helper called with a keyword": "def w(p):\n    open(p, 'w').write('x')\nw(p='a.md')",
    "a helper called with a name": "q = 'a.md'\ndef w(p):\n    open(p, 'w').write('x')\nw(q)",
    "a helper as a value": "def w(p):\n    open(p, 'w').write('x')\nf = w\nw('a.md')",
    "a helper that sets its parameter": "def w(p):\n    p = 'deploy.sh'\n    open(p, 'w').write('x')\nw('a.md')",
    "a helper that reads a module name": "q = 'deploy.sh'\ndef w(p):\n    open(q, 'w').write('x')\nw('a.md')",
    "a nested helper": "def w(p):\n    def v(q):\n        open(q, 'w').write('x')\n    v(p)\nw('a.md')",
    "a decorator": "def d(f):\n    print('x')\n@d\ndef w(p):\n    print(p)\nw('a.md')",
    "an import of os": "import os\nopen('a.md', 'w').write('x')",
    "import re as r": "import re as r\nt = r.sub('a', 'b', 'c')",
    "an f-string target": "n = 'a'\nopen(f'{n}.md', 'w').write('x')",
    "a call in a print": "print(open('a.md').read())",
    "a replace with a keyword": "s = 'a'.replace('a', 'b', count=1)",
    "a method off the list": "s = open('a.md').read().format(1)",
    "a subscript store": "d = {}\nd['a'] = 'b'",
    "an attribute store": "import re\nre.sub = print",
    "an expression statement that is no call": "'docs/a.md'",
    "an if": "if 1 == 1:\n    print('x')",
    "an assert of a call": "assert open('a.md').read() == 'x'",
    "a walrus": "print((p := 'a.md'))",
    # each rule of the closed list has its own form (mutation probes of the redesign)
    "a store of text to a builtin name": "print = 'a.md'",
    "a store of text to a helper name": "def w(p):\n    print(p)\nw('a.md')\nw = 'b'",
    "a helper named like a builtin": "def open(p):\n    print(p)\nopen('a.md')",
    "a helper with an annotation": "def w(p: str):\n    print(p)\nw('a.md')",
    "a helper with a decorator": "@print\ndef w(p):\n    print(p)\nw('a.md')",
    "a helper that calls a helper": "def v(q):\n    print(q)\ndef w(p):\n    v('a.md')\nw('a.md')",
    "from pathlib import Path as P": "from pathlib import Path as P",
    "a name bound twice, the last one quiet": "p = '.claude/x.md'\np = 'a.md'\nopen(p, 'w').write('x')",
    "print into a file": "print('x', file=open('deploy.sh', 'w'))",
    "a read that opens to write": "s = open('deploy.sh', mode='w').read()",
    "a replace of a call": "s = 'a'.replace(open('deploy.sh', 'w').write('x'), 'b')",
    "Path without its import": "Path('a.md').write_text('x')",
    "re.sub without its import": "t = re.sub('a', 'b', 'c')",
    "format with two strings": "s = 'a{}{}'.format('b', 'c')",
    "a template that writes a setting": "open('a.md', 'w').write('GIT_SSH_COMMAND=x')",
    "print of a path name (Gate A round 6, M1: T6 prints text names only)": "from pathlib import Path\n"
                                                                          "p = Path('docs/a.md')\nprint(p)",
    "a target of ten parts (Gate A round 6, L2)": "open('d/' + 'o' + 'c' + 's' + '/' + 'n' + 'o' + 't' + 'e'"
                                                  " + '.md', 'w').write('x')",
    "a ~ target (Python does not expand it)": "open('~/notes.md', 'w').write('x')",
    "a target with ..": "open('docs/../notes.md', 'w').write('x')",
    "a target CLAUDE.md": "open('CLAUDE.md', 'w').write('x')",
    "a target agents.md": "open('docs/agents.md', 'w').write('x')",
    "a name that joins to .sh": "p = 'deploy' + '.sh'\nopen(p, 'w').write('x')",
}


def kind(command: str, cwd: "str | None" = None) -> str:
    from maisecrets import ssh_consent
    return ssh_consent.classify(command, parse, cwd=cwd).kind


class TemplateTests(unittest.TestCase):
    def test_each_template_alone_asks_nothing(self):
        for name, body in TEMPLATES.items():
            with self.subTest(name):
                assert_here(self, lambda: inert_text.python_only_edits(body + TOKEN)[0], True, False)
                assert_here(self, lambda: kind(H + body + TOKEN + E), "none", "unknown")

    def test_one_step_outside_a_template_asks(self):
        for name, body in OUTSIDE.items():
            with self.subTest(name):
                self.assertFalse(inert_text.python_only_edits(body + TOKEN)[0])
                self.assertEqual(kind(H + body + TOKEN + E), "unknown")

    def test_the_files_a_program_writes(self):
        body = ("from pathlib import Path\ndef sub(p, a, b):\n"
                "    Path(p).write_text(Path(p).read_text().replace(a, b))\n"
                "sub('docs/a.md', 'x', 'y')\nsub('docs/b.md', 'x', 'y')\nq = 'docs/' + 'c.md'\nopen(q, 'w').write('z')")
        assert_here(self, lambda: inert_text.python_only_edits(body)[0], True, False)
        with as_with_the_check():          # Windows: every file counts as one ssh reads, so nothing is an edit there
            ok, files = inert_text.python_only_edits(body)
        self.assertTrue(ok)
        self.assertEqual(sorted(files), ["docs/a.md", "docs/b.md", "docs/c.md"])


# rows that origin/next also lets through: no C21 word and no ~/.ssh path, so no route of part D judges them
OUTSIDE_C21 = {
    "1 D json package scripts + npm", "1 D json claude settings hook", "1 D json mcp server", "1 D vscode tasks",
    "1 D py writes conftest", "1 D py writes .pth", "1 D py writes ~/.local/bin/ssh",
    "1 D py writes orbstack include + push", "1 D py writes .gitmodules", "1 D py pdb.run", "1 D py timeit",
    "1 D py cProfile.run", "1 D py pydoc pipepager", "1 D py imaplib stream", "1 D py logging.config",
    "1 D py doctest", "1 D echo txt then xargs", "1 D here-string", "1 D curl data @-", "1 D gh api -f",
    "1 D pytest -k", "1 D printf to txt then mv", "2 py writes .gitmodules ssh://", "2 py writes ~/.docker/config.json",
    "5 stdout redirect into .claude",
    # round 7: the controls with no route of part D (PATH and BASH_ENV are no C21 word on origin/next either)
    "7b no D: PATH=docs python3", "7b no D: PATH=. git commit", "7b no D: set -a BASH_ENV commit",
}
# rows that are field forms themselves: F5 and the helper of the third field replay (templates), and field case e
# (a -k filter: pytest and unittest match it against test names and never run it)
FIELD_FORMS = {"1 r1 F5", "3 helper const calls", "2 pytest -k",
               # round 6: a text file below /tmp (field case b writes /tmp/brief-231.txt), re.sub with a group in its
               # text (the helper of the third replay uses re.sub), and the read of a key file (F5: a key file below
               # ~/.ssh is no part of where ssh connects; C2 masks a key in the output)
               "6 target abs /tmp", "6 re.sub backref into text", "6 read .ssh key and print",
               # git -C DIR status reads and changes no folder of a later part; a .patch file is text, and a later
               # git apply of it is a limit that C21 names
               "6 git -C .claude stays", "6 target x.patch",
               # round 7: listed parts that only read (two -C pairs of git status, stat -f FORMAT, grep -R)
               "7 git -C two", "7 stat -f", "7 grep -r follows",
               # codex on b4f373a9, M1: git -C DIR before commit; -F - takes the message from the heredoc
               "7 cd then git -C"}


class GateRowTests(unittest.TestCase):
    def test_every_probe_row_of_gate_b_rounds_1_to_7_asks(self):
        for name, command in ssh_gate_rows.ALL.items():
            if name in OUTSIDE_C21 | FIELD_FORMS:
                continue
            with self.subTest(name):
                self.assertEqual(kind(command), "unknown")      # each row asks (codex, round 7, L1)

    def test_a_row_outside_c21_gets_no_word_of_c21_by_part_d(self):
        # each row holds no C21 word, and its verdict is the one of origin/next: none (Gate A round 6, M2)
        for name in OUTSIDE_C21:
            with self.subTest(name):
                command = ssh_gate_rows.ALL[name]
                self.assertIsNone(re.search(r"DOCKER_HOST|GIT_SSH|sshCommand|\.ssh/(?!ssh)", command), name)
                self.assertEqual(kind(command), "none")

    def test_a_field_form_row_passes(self):
        for name in FIELD_FORMS:
            with self.subTest(name):
                assert_here(self, lambda: kind(ssh_gate_rows.ALL[name]), "none", "unknown")


class LineTests(unittest.TestCase):
    """Gate B round 6, R6-1 and R6-2: a route of part D holds only beside parts of a closed list."""

    def test_a_line_with_a_part_off_the_list_asks(self):
        body = "cat > a.md <<'EOF'\nDOCKER_HOST is data\nEOF"
        for before in ("ln -s .claude d; ", "mkdir -p d && ", "mv a b; ", "cp a b; ", "touch x; ", "rm -f x; ",
                       "git -c core.pager=cat log; ", "git checkout x; ", "git push; ", "make; ", "popd; ",
                       "echo x > b.md; ", "sudo true; ", "find . -delete; ", "less a.md; ",
                       "X=$(touch y); ", "GIT_DIR=x git status; ", "printf -v PATH %s /tmp/x; ", "> b.md; ",
                       "git log --output=x.md; ", "git diff -o x.md; "):
            with self.subTest(before):
                self.assertEqual(kind(before + body), "unknown")
        for after in ("; git push", " && git fetch", "; git --git-dir .git push", "; gh pr checkout 1",
                      "; git lfs push origin main", "; ./run.sh", "; npm test"):
            with self.subTest(after):
                self.assertEqual(kind("git commit -m 'DOCKER_HOST is data'" + after), "unknown")

    def test_a_wrapped_part_asks(self):
        for command in ("nohup python3 - <<'EOF'\nopen('a.md', 'w').write('x')\nnote = 'DOCKER_HOST'\nEOF",
                        "exec python3 - <<'EOF'\nopen('a.md', 'w').write('x')\nnote = 'DOCKER_HOST'\nEOF",
                        "env -C docs python3 - <<'EOF'\nopen('a.md', 'w').write('x')\nnote = 'DOCKER_HOST'\nEOF",
                        "sudo tee a.md <<'EOF'\nDOCKER_HOST is data\nEOF",
                        "time cat > a.md <<'EOF'\nDOCKER_HOST is data\nEOF"):
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")

    def test_a_line_of_listed_parts_passes(self):
        for command in ("cd docs && git status && cat > a.md <<'EOF'\nDOCKER_HOST is data\nEOF",
                        "git add -A && git commit -q -F - <<'EOF'\nfix: DOCKER_HOST is data\nEOF",
                        "pwd; echo hi; cat > /tmp/x/a.md <<'EOF'\nDOCKER_HOST is data\nEOF",
                        "git -C docs commit -m 'DOCKER_HOST is data'",
                        "git --no-pager -C docs commit -m 'DOCKER_HOST x'",
                        "git -C docs log --oneline -1; git diff --stat; grep -c x a.md; "
                        "git commit -m 'DOCKER_HOST is data'"):
            with self.subTest(command):
                assert_here(self, lambda: kind(command), "none", "unknown")


class GluedContinuationTests(unittest.TestCase):
    """Codex on b4f373a9, M5, on code that origin/next ships: bash removes a backslash-newline and joins the word, the
    parser made it two spaces. On origin/next 118622a1 each row of the first test classified none."""
    N = "\\\n"

    def test_a_backslash_newline_inside_a_word_asks(self):
        n = self.N
        for command in ("ss" + n + "h web9.example 'rm -rf /tmp/x'", "s" + n + "sh web9.example 'rm -rf /tmp/x'",
                        "ss" + n + "h web9.example", "sc" + n + "p a.txt web9.example:/tmp/",
                        "rsy" + n + "nc -a a/ web9.example:/tmp/a/",
                        "echo 'ssh web9.example uptime' > run.txt; s" + n + "h run.txt",
                        "echo 'ssh web9.example uptime' > run.txt; ba" + n + "sh run.txt",
                        "e" + n + "val 'ssh web9.example uptime'", "DOCKER_HO" + n + "ST=ssh://web9.example docker ps",
                        "export GIT_SSH_COMM" + n + "AND='ssh -i k'; git fetch",
                        "git -c core.ssh" + n + "Command='ssh -i k' fetch"):
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")
        self.assertEqual(kind("git -c core.sshCommand='ssh -i k' fetch"), "unknown")   # the control
        self.assertEqual(kind('echo "ss' + n + 'h" is a word'), "unknown")   # a word that joins into ssh asks
        self.assertEqual(kind("true &&" + n + "ssh web9.example uptime"), "read")   # as the one-line form

    def test_a_join_that_changes_a_host_a_user_a_port_or_an_option_asks(self):
        # Gate A round 11, H1: bash connects to web19, not to web1
        n = self.N
        for command in ("ssh web1" + n + "9 'systemctl restart x'", "ssh ro" + n + "ot@web9.example uptime",
                        "ssh lb" + n + "1 uptime", "ssh -p 22" + n + "22 web9.example uptime",
                        "ssh -4" + n + "t web9.example uptime"):
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")

    def test_a_join_that_drops_a_read_call_asks(self):
        # Gate A round 12, L1: both texts read web9, the joined one with one call less; only ssh makes a read call, so
        # a join cannot change the tool of a read call alone
        self.assertEqual(kind("ssh web9.example uptime # x" + self.N + "ssh web9.example df"), "unknown")

    def test_the_joined_text(self):
        # codex round 12, LOW: the text the pass classifies
        n = self.N
        for text, want in (("ss" + n + "h web9", "ssh web9"), ("ls x" + n, "ls x"), ("a\\\\\nb", "a\\\\\nb"),
                           ("a\\\\" + n + "b", "a\\\\b"), ("echo 'a" + n + "b'", "echo 'ab'"),
                           ("ls # a" + n + "b", "ls # ab"), ("x" + n + n + "y", "xy"), ("plain", "plain")):
            with self.subTest(text):
                self.assertEqual(ssh_line._joined(text), want)

    def test_a_join_that_makes_a_denied_command_stays_denied(self):
        # Gate A round 11, L1 (R4): the joined text is denied, so the command is denied, not only asked
        self.assertEqual(kind("ssh lb1 'uptime\nmk" + self.N + "fs.ext4 /dev/sda'"), "deny")

    def test_a_later_shell_that_joins_the_word_asks(self):
        # Gate B round 10, R10-1: a later shell removes the pair in the text it gets, also in single quotes and in a
        # heredoc body; the joined text is classified too
        n = self.N
        for command in ("echo `ss" + n + "h web9.example uptime`", "bash -c 'ss" + n + "h web9.example uptime'",
                        "sh -c 'ss" + n + "h web9.example uptime'", "eval 'ss" + n + "h web9.example uptime'",
                        "ls | xargs sh -c 'ss" + n + "h web9.example uptime'",
                        "find . -exec sh -c 'ss" + n + "h web9.example uptime' \\;",
                        "watch 'ss" + n + "h web9.example uptime'",
                        "sh <<'EOF'\nss" + n + "h web9.example uptime\nEOF",
                        "bash <<EOF\nss" + n + "h web9.example uptime\nEOF",
                        "cat <<EOF | sh\nss" + n + "h web9.example uptime\nEOF",
                        "bash <<< 'ss" + n + "h web9.example uptime'",
                        "python3 -c 'import os; os.system(\"ss" + n + "h web9.example uptime\")'",
                        "printf 'ss" + n + "h web9.example uptime' > run.txt; sh run.txt",
                        "sh -c $'ss" + n + "h web9.example ls'", "printf 'ss" + n + "h web9.example ls' | sh",
                        "echo 'ss" + n + "h web9.example ls' | sh",
                        "echo " + "x" * 9000 + "; ss" + n + "h web9.example uptime"):
            with self.subTest(command[:60]):
                self.assertEqual(kind(command), "unknown")

    def test_a_joined_text_with_no_ssh_start_passes(self):
        # Gate B round 10, LOW: no ssh start, setting or run in the joined text
        n = self.N
        for command in ('echo "line one' + n + 'line two"', 'git commit -m "Fix' + n + 'more"', "ls;" + n + "ls",
                        "ls x" + n, "make a &&" + n + "make b", "echo a" + n + "b", 'echo "abc' + n + 'def"',
                        "ls /usr/lo" + n + "cal", "curl -s https://e.invalid/a" + n + "b",
                        'python3 -c "print(1)' + n + '"'):
            with self.subTest(command):
                self.assertEqual(kind(command), "none")

    def test_a_remote_command_with_a_glued_backslash_newline_is_no_read(self):
        self.assertEqual(kind("ssh web9.example 'ca" + self.N + "t /etc/hostname'"), "write")
        # the remote shell joins `-n` and `i` into `-ni`: sed then writes the file in place
        self.assertEqual(kind("ssh web9.example 'sed -n 1p /etc/hostname'"), "read")
        self.assertEqual(kind("ssh web9.example 'sed -n" + self.N + "i 1p /etc/hostname'"), "write")
        self.assertEqual(kind("ssh web9.example 'cat /etc/hostname'"), "read")

    def test_a_continuation_after_a_blank_reads_as_one_line(self):
        n = self.N
        for multi, one, want in (("curl -s " + n + "  https://example.com/x", "curl -s https://example.com/x", "none"),
                                 ("git log " + n + "  --oneline -5", "git log --oneline -5", "none"),
                                 ("ssh web9.example " + n + "  uptime", "ssh web9.example uptime", "read"),
                                 ("docker run " + n + " -e A=1 " + n + " img", "docker run -e A=1 img", "none"),
                                 ("echo 'a" + n + "b'; ls", "echo 'a b'; ls", "none"),
                                 ('echo "a ' + n + 'b"; ls', 'echo "a b"; ls', "none")):
            with self.subTest(multi):
                self.assertEqual(kind(multi), want)
                self.assertEqual(kind(one), want)

    def test_an_even_run_of_backslashes_keeps_the_line_break(self):
        # codex round 10, L2: an even run of backslashes ends in a literal backslash and a real line break (ssh runs
        # as a read on the next line); an odd run joins `a\\ssh` into one word, an argument of echo
        for command, want in (("echo a\\\\\nssh web9.example uptime", "read"),
                              ("echo a\\\\" + self.N + "ssh web9.example 'rm -rf /tmp/x'", "none"),   # a\\ssh
                              # bash does not join in a comment (ssh runs as a read); the conservative pass joins
                              # there too, so the command asks
                              ("ls # a note" + self.N + "ssh web9.example uptime", "unknown"),
                              ("ls " + self.N + "x", "none")):
            with self.subTest(command):
                self.assertEqual(kind(command), want)


class HeredocSubstitutionTests(unittest.TestCase):
    """Gate A round 10, H2, on code that origin/next ships: bash runs `$(…)` and backticks in an unquoted heredoc
    body. On origin/next 118622a1 these rows classified none."""

    def test_a_substitution_in_an_unquoted_heredoc_asks(self):
        for head in ("cat <<EOF", "echo x <<EOF", "tee notes.md <<EOF", "cat > notes.md <<EOF", "cat <<-EOF"):
            for body in ("$(ssh web9.example ls)", "`ssh web9.example ls`", "a ${X:-$(ssh web9.example ls)} b",
                         "$(echo x; ssh web9.example ls)", '$(echo ")"; ssh web9.example uptime)',
                         "$(echo ')'; ssh web9.example uptime)", "$(true # )\nssh web9.example uptime)",
                         "$(case x in x) ssh web9.example uptime;; esac)", "$(printf '(') ssh web9.example ls",
                         '$(echo "a)b"; ssh web9.example uptime)', "$(echo ${x#)}; ssh web9.example uptime)",
                         "$(echo ((; ssh web9.example uptime)"):
                command = head + "\nlist: " + body + "\nEOF"
                with self.subTest(command):
                    self.assertEqual(kind(command), "unknown")

    def test_the_same_text_in_a_quoted_heredoc_or_outside_a_substitution_is_text(self):
        for command in ("cat <<'EOF'\nlist: $(ssh web9.example ls)\nEOF",
                        'cat <<"EOF"\nlist: `ssh web9.example ls`\nEOF',
                        "cat <<EOF\nrun ssh web9.example ls by hand, cost $(date)\nEOF",
                        "cat <<EOF\n\\$(ssh web9.example ls) stays text\nEOF"):
            with self.subTest(command):
                self.assertEqual(kind(command), "none")


class ResolvedTargetTests(unittest.TestCase):
    """Gate B round 5, R5-3: notes.md -> .claude/settings.local.json let a JSON env through."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="maisecrets-test-targets-")
        os.makedirs(os.path.join(self.dir, ".claude"))
        os.makedirs(os.path.join(self.dir, "docs"))
        os.symlink(".claude/settings.local.json", os.path.join(self.dir, "notes.md"))
        os.symlink(".claude", os.path.join(self.dir, "out"))
        os.symlink("docs/b.md", os.path.join(self.dir, "plain.md"))   # a link to a quiet name asks too

    def test_a_link_or_a_folder_link_into_a_dot_folder_asks(self):
        for command in ("cat > notes.md <<'EOF'\nDOCKER_HOST is data\nEOF",
                        "cat > out/notes.md <<'EOF'\nDOCKER_HOST is data\nEOF",
                        "echo 'DOCKER_HOST is data' > notes.md",
                        H + "from pathlib import Path\nPath('notes.md').write_text('x')" + TOKEN + E,
                        H + "open('out/a.md', 'w').write('x')" + TOKEN + E,
                        "cd out && cat > a.md <<'EOF'\nDOCKER_HOST is data\nEOF",
                        "cat > plain.md <<'EOF'\nDOCKER_HOST is data\nEOF"):
            with self.subTest(command):
                self.assertEqual(kind(command, cwd=self.dir), "unknown")

    def test_a_plain_file_in_the_work_folder_passes(self):
        for command in ("cat > docs/a.md <<'EOF'\nDOCKER_HOST is data\nEOF",
                        "cd docs && cat > a.md <<'EOF'\nDOCKER_HOST is data\nEOF",
                        "cd -- docs && cat > a.md <<'EOF'\nDOCKER_HOST is data\nEOF",
                        H + "open('docs/a.md', 'w').write('x')" + TOKEN + E):
            with self.subTest(command):
                assert_here(self, lambda: kind(command, cwd=self.dir), "none", "unknown")

    def test_a_cd_that_cannot_be_read_asks(self):
        for command in ("cd \"$X\" && cat > a.md <<'EOF'\nDOCKER_HOST is data\nEOF",
                        "cd \"$X\" && echo 'DOCKER_HOST is data' > a.md",
                        "cd - && cat > a.md <<'EOF'\nDOCKER_HOST is data\nEOF",
                        "(cd docs) && cat > a.md <<'EOF'\nDOCKER_HOST is data\nEOF"):
            with self.subTest(command):
                self.assertEqual(kind(command, cwd=self.dir), "unknown")


class LineRound7Tests(unittest.TestCase):
    """Gate B round 7: each listed part is an allow list of its options, redirects and words."""
    ROUTE = "git commit -m 'DOCKER_HOST is data'"

    def test_a_redirect_off_the_list_asks(self):
        for part in ("cat a.md 1>b.md", "cat a.md 2>b.md", "cat a.md &>b.md", "cat a.md 3>b.md", "cat a.md 3<>b.md",
                     "echo x >| b.md", "echo x &>> b.md", "cat a.md 2>>b.md", "cat < ~/.ssh/config", "cat <<< x"):
            with self.subTest(part):
                self.assertEqual(kind(part + "; " + self.ROUTE), "unknown")
        for part in ("cat a.md>/dev/null2>&1", "cat a.md>/dev/nullx", "cat a.md 2>&1>b.md"):
            with self.subTest(part):
                self.assertEqual(kind(part + "; " + self.ROUTE), "unknown")

    def test_a_listed_redirect_passes(self):
        for part in ("cat a.md >/dev/null 2>&1", "grep -c x < docs/a.md", "ls docs 2>/dev/null", "cat a.md>/dev/null",
                     "cat a.md>/dev/null<docs/in.md", "cat a.md 2>&1>/dev/null", "cat a.md>/dev/null&>/dev/null",
                     "echo '$(date) and `id`'", "grep -c '${x}' a.md",
                     "wc -l a.md &>/dev/null"):
            with self.subTest(part):
                self.assertEqual(kind(part + "; " + self.ROUTE), "none")

    def test_an_option_or_command_off_the_list_asks(self):
        for part in ("uniq a.md b.md", "sort -o b.md a.md", "file -C -m a.md", "file a.md -C", "diff --output=x a b",
                     "cat -X a.md", "head --follow a.md", "git diff --ext-diff", "git show --textconv HEAD",
                     "git add --chmod=+x a.md", "git log --output=x.md", "git diff -O.claude/x", "git status -o x",
                     "git --exec-path=docs status", "git -C . -c core.fsmonitor=x status", "pkill x", "tee a.md",
                     "git --git-dir=sub/.git status", "git --paginate log", "git --work-tree=sub status",
                     "git --icase-pathspecs status"):
            with self.subTest(part):
                self.assertEqual(kind(part + "; " + self.ROUTE), "unknown")

    def test_an_option_in_the_place_of_an_operand_passes(self):
        # codex, round 7: M1 printf prints -verbose, M2 `--` ends the options of git
        for part in ("printf '%s' -verbose", "echo a -n", "git status -- --output.txt", "head -n 5 a.md",
                     "grep -e x -r docs", "git log --oneline -3", "git commit -qm 'fix: x'",
                     "git commit -m '-x: a message that starts with a dash'"):
            with self.subTest(part):
                self.assertEqual(kind(part + "; " + self.ROUTE), "none")

    def test_a_substitution_in_a_listed_part_asks(self):
        for part in ("echo `ln -s .claude d`", "echo $(( $(ln -s .claude d) + 1 ))", "echo $((PATH=1))",
                     ": \"${x:=$(ln -s .claude d)}\"", ": \"${BASH_ENV:=notes.md}\"", "cat <(ln -s .claude d)",
                     "echo >(ln -s .claude d)", "git log \"`ln -s .claude d`\"", "x=$(ln -s .claude d)"):
            with self.subTest(part):
                self.assertEqual(kind(part + "; " + self.ROUTE), "unknown")

    def test_an_assignment_of_a_critical_name_or_a_shell_option_asks(self):
        for part in ("PATH+=:docs", "BASH_ENV+=notes.md", "PATH=docs", "BASH_ENV=notes.md",
                     "ENV=notes.md",
                     "GIT_EXEC_PATH=x", "git_ssh_command=x", "PS4=x", "PROMPT_COMMAND=x", "IFS=x", "HOME=/tmp/x",
                     "XDG_CONFIG_HOME=x", "GIT_CONFIG_PARAMETERS=x", "GIT_EXTERNAL_DIFF=x", "LD_PRELOAD=x",
                     "DYLD_INSERT_LIBRARIES=x", "GIT_DIR=x",
                     "set -k", "set -o allexport", "set -T", "set -- a b", "X=1 PAGER=sh"):
            with self.subTest(part):
                self.assertEqual(kind(part + "; " + self.ROUTE), "unknown")
        for part in ("set -a", "set +a"):
            with self.subTest(part):
                self.assertEqual(kind(part + "; " + self.ROUTE), "none")
        # Gate B round 9: an assignment beside a route asks, whatever its name (a name the shell already exports
        # reaches later programs without set -a: SHELL, TMPDIR, LANG)
        for part in ("X=1", "D=/tmp/x Y='a b'", "LANG=C", "TMPDIR=/tmp/x", "SHELL=sub/sh"):
            with self.subTest(part):
                self.assertEqual(kind(part + "; " + self.ROUTE), "unknown")

    def test_an_option_with_no_value_cannot_hide_the_next_option(self):
        # Gate B and Gate A round 8, R8-1: -m and -F take a value only in git commit; reads take no value list
        for part in ("git log -m --output=.git/hooks/pre-commit --format=%B -1", "git show -F --output=.git/config",
                     "git diff -F --output=x.md", "git log -m --output x.md", "git log -n --output=x.md",
                     "wc -c --files0-from=x",
                     "ls -d --hyperlink", "cat -e --output=x",
                     "git commit --template=x", "cat a.md>b.md", "md5sum -c --tag", "ls -m --hyperlink",
                     "grep -e --exclude-from=x a", "git --no-pager -c core.pager=sh log"):
            with self.subTest(part):
                self.assertEqual(kind(part + "; " + self.ROUTE), "unknown")
        # field forms: a value with spaces in quotes, -n 5, git --no-pager, a commit message from a file
        for part in ("head -n 5 a.md", "git log --oneline -n 5", "git log --format '%h %s' -3",
                     "git log --pretty='format:%h %s'", "git log --since '2 weeks ago'", "git --no-pager log -3",
                     "git --no-pager -C docs status", "git commit --file=docs/msg.md", "git commit -F docs/msg.md",
                     "cut -d ' ' -f 1 a.md", "grep -e x a.md"):
            with self.subTest(part):
                self.assertEqual(kind(part + "; " + self.ROUTE), "none")

    def test_a_source_after_the_route_asks(self):
        self.assertEqual(kind("cat > notes.md <<'EOF'\nDOCKER_HOST is data\nEOF\nsource notes.md"), "unknown")
        self.assertEqual(kind("cat > notes.md <<'EOF'\nDOCKER_HOST is data\nEOF\n. ./notes.md"), "unknown")

    def test_gate_a_round_7_forms_ask(self):
        # Gate A round 7: B1 $[ and a backtick in a here-string, B2 PS4 with set -x, B3 an assignment under set -a,
        # H1 /dev/tcp as a word or an input, a program from a path, file, more and less
        for part in ("echo $[ $(ln -s .claude d) ]", "echo $[x + 1]", "cat <<< `sh notes.md`",
                     "echo ${x:-`sh notes.md`}",
                     "PS4='$(sh notes.md)'; set -x; true", "set -a; GIT_TEMPLATE_DIR=sub",
                     "set -a; SHELL=sub/sh", "set -a; X=1", "set -a; GIT_CONFIG_COUNT=1",
                     "cat /dev/tcp/192.0.2.1/80", "cat < /dev/tcp/192.0.2.1/80", "./cat a.md", "/bin/ls",
                     "../ls", "file a.md", "more a.md", "less a.md", "test -f a.md", "uniq notes.md .git/config"):
            with self.subTest(part):
                self.assertEqual(kind(part + "; " + self.ROUTE), "unknown")
        self.assertEqual(kind("set -a; set +a; echo hi; " + self.ROUTE), "none")


class TargetAssignmentTests(unittest.TestCase):
    """#231 M2: beside a route an assignment passes only as the folder of a write target of that route. Round 9 made
    every assignment ask, which broke the field form `D=sub; cat > $D/a.md <<'EOF'`."""
    BODY = "\nDOCKER_HOST is data\nEOF"

    def test_the_field_forms_pass(self):
        for command in ("D=sub; cat > $D/a.md <<'EOF'" + self.BODY,
                        "D=/tmp/x; cat > $D/a.md <<'EOF'" + self.BODY,
                        "D=/tmp/x\necho 'DOCKER_HOST is data' > ${D}/a.md",
                        "cd /repo; D=sub; cat > $D/a.md <<'EOF'" + self.BODY,
                        "D=/tmp/x && echo 'DOCKER_HOST is data' > $D/a.md",
                        "D=sub#1; cat > $D/a.md <<'EOF'" + self.BODY,
                        "out=sub; cat > $out/a.md <<'EOF'" + self.BODY,
                        "D=/tmp/x; cat > $D/a.md <<'EOF'" + self.BODY.replace("EOF", "EOF\ngit status")):
            with self.subTest(command):
                assert_here(self, lambda: kind(command), "none", "unknown")

    def test_an_assignment_that_is_not_the_folder_of_a_target_asks(self):
        body = self.BODY
        for command in ("X=1; cat > a.md <<'EOF'" + body,                                  # unused
                        "D=sub; cat > a.md <<'EOF'" + body,
                        "D=sub; cat > ${D}/a.md <<'EOF'" + body,                           # ${ before a heredoc asks
                        "D=sub; ls $D; cat > $D/a.md <<'EOF'" + body,                       # used in another part
                        "D=sub; cat > $D/a.md <<'EOF'\nDOCKER_HOST is $D\nEOF",              # used in the body
                        "D=sub; cat > $D/a.md <<'EOF'\nDOCKER_HOST is data\nEOF\ngrep x $D",
                        "D=sub; D=/tmp/x; cat > $D/a.md <<'EOF'" + body,                    # set twice
                        "ls x || D=sub; cat > $D/a.md <<'EOF'" + body,                     # maybe not set (R14)
                        "false && D=sub; cat > $D/a.md <<'EOF'" + body,
                        "ls x | D=sub; cat > $D/a.md <<'EOF'" + body,
                        "D=sub; cat > $D/a.md <<'EOF'" + body + "\nD=other",
                        "D=sub; D+=/x; cat > $D/a.md <<'EOF'" + body,
                        "D+=sub; cat > $D/a.md <<'EOF'" + body,
                        "PATH=sub; cat > $PATH/a.md <<'EOF'" + body,                        # a critical name
                        "GIT_DIR=sub; cat > $GIT_DIR/a.md <<'EOF'" + body,
                        "HOME=sub; cat > $HOME/a.md <<'EOF'" + body,
                        "TMPDIR=docs; cat > $TMPDIR/a.md <<'EOF'" + body,                   # exported by the shell
                        "PWD=docs; cat > $PWD/a.md <<'EOF'" + body, "LC_ALL=docs; cat > $LC_ALL/a.md <<'EOF'" + body,
                        "SHELL=docs; cat > $SHELL/a.md <<'EOF'" + body,
                        "DIR=sub; cat > $DIR/a.md <<'EOF'" + body,                          # upper case (round 12)
                        "SHLVL=sub; cat > $SHLVL/a.md <<'EOF'" + body,
                        "path=sub; cat > $path/a.md <<'EOF'" + body,                        # critical in any case
                        "pager=sub; cat > $pager/a.md <<'EOF'" + body,
                        "XDG_DATA_HOME=sub; cat > $XDG_DATA_HOME/a.md <<'EOF'" + body,
                        "D=sub!1; cat > $D/a.md <<'EOF'" + body, "D=sub}1; cat > $D/a.md <<'EOF'" + body,
                        "set -a; D=sub; cat > $D/a.md <<'EOF'" + body,                      # exported
                        "D=sub; set -a; cat > $D/a.md <<'EOF'" + body,
                        "export D=sub; cat > $D/a.md <<'EOF'" + body,
                        "D=sub; export D; cat > $D/a.md <<'EOF'" + body,
                        "D=$(echo sub); cat > $D/a.md <<'EOF'" + body,                      # not a literal
                        "D=`echo sub`; cat > $D/a.md <<'EOF'" + body,
                        "D=$X; cat > $D/a.md <<'EOF'" + body,
                        "D=s*; cat > $D/a.md <<'EOF'" + body,
                        "D='sub'; cat > $D/a.md <<'EOF'" + body,
                        "D=sub; cat > ${D:-x}/a.md <<'EOF'" + body,
                        "D=sub; cat > $D$D/a.md <<'EOF'" + body + "\ngrep D f",
                        "true && D=sub; cat > $D/a.md <<'EOF'" + body,                      # set only on a condition
                        "(D=sub); cat > $D/a.md <<'EOF'" + body,                            # set in a subshell
                        "D=sub & cat > $D/a.md <<'EOF'" + body,
                        "D=sub | cat > $D/a.md <<'EOF'" + body,
                        "D=sub cat > $D/a.md <<'EOF'" + body,                               # an env word of the route
                        "cat > $D/a.md <<'EOF'" + body + "\nD=sub",                         # set after the route
                        ):
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")


class SourceAfterRouteTests(_Home):
    """Gate B round 7: a file of plain settings at hook time that the route rewrites before a later source reads it."""

    def test_a_source_of_the_written_file_after_the_route_asks(self):
        Path(self.home, "n.md").write_text("A=1\n")
        self.assertEqual(kind("source ~/n.md\ncat > ~/n.md <<'EOF'\nDOCKER_HOST is data\nEOF"), "none")
        self.assertEqual(kind("cat > ~/n.md <<'EOF'\nDOCKER_HOST is data\nEOF\nsource ~/n.md"), "unknown")

    def test_a_source_of_plain_settings_under_set_a_passes(self):
        # the form C21 names: set -a; source F; set +a (part C), then the route
        Path(self.home, "s.env").write_text("A=1\nB=two\n")
        self.assertEqual(kind("set -a; source ~/s.env; set +a\ngit commit -m 'DOCKER_HOST is data'"), "none")
        self.assertEqual(kind("set -a; source ~/s.env; X=1\ngit commit -m 'DOCKER_HOST is data'"), "unknown")

    def test_the_field_form_of_225_with_a_config_folder_of_curl_asks(self):
        # Gate B round 10, R10-2: CURL_HOME made the real curl read DIR/.curlrc and write its output elsewhere
        from test_ssh_round2 import CURL
        Path(self.home, ".env.x").write_text("TOKEN=my-test-token\nexport PROJECT='x y'\nURL=\"https://gitlab.example\"\n")
        self.assertEqual(kind(CURL.format(env="~/.env.x")), "none")
        Path(self.home, ".env.x").write_text("TOKEN=my-test-token\nexport CURL_HOME=sub\n")
        self.assertEqual(kind(CURL.format(env="~/.env.x")), "unknown")

    def test_a_sourced_file_that_sets_a_name_git_or_a_tool_reads_asks(self):
        # Gate A round 8, M2: set -a exports each name of the file to git and the tools it starts
        for line in ("GIT_TRACE=/tmp/x", "GIT_TEMPLATE_DIR=sub", "LESSOPEN='|sh notes.md'", "JAVA_TOOL_OPTIONS=x",
                     "LD_PRELOAD=x", "DYLD_INSERT_LIBRARIES=x", "CURL_HOME=sub", "WGETRC=x", "GH_CONFIG_DIR=x",
                     "GNUPGHOME=x", "GCONV_PATH=x", "HOSTALIASES=x", "LOCALDOMAIN=x", "RES_OPTIONS=x", "NETRC=x"):
            with self.subTest(line):
                Path(self.home, "g.env").write_text("A=1\n" + line + "\n")
                self.assertEqual(kind("set -a; source ~/g.env; set +a\ngit commit -m 'DOCKER_HOST is data'"),
                                 "unknown")


class WriteRedirectTests(unittest.TestCase):
    """Gate B round 7, R7-1, on code that origin/next ships: a redirect with a descriptor number or & writes a file.
    On origin/next `echo 'ssh …' 1>run.txt; sh run.txt` asked nothing."""

    def test_a_file_written_by_any_redirect_and_run_later_asks(self):
        for redirect in (">", "1>", "2>", "&>", "3>", ">|", "1>>", "&>>", ">&", ">& ", "1>&"):   # R8-2: >&FILE
            with self.subTest(redirect):
                self.assertEqual(kind(f"echo 'ssh web9.example uptime' {redirect}run.txt; sh run.txt"), "unknown")

    def test_a_copy_of_a_descriptor_is_no_file(self):
        from maisecrets import ssh_consent
        for command, want in (("echo a 2>&1", []), ("echo a >&2", []), ("echo a 1>b.txt", ["b.txt"]),
                              ("echo a &>b.txt", ["b.txt"]), ("cat a 3<>b.txt", ["b.txt"]),
                              ("echo a >|b.txt", ["b.txt"]), ("echo a >&b.txt", ["b.txt"]),
                              ("echo a >& b.txt", ["b.txt"]), ("echo a >&-", []), ("echo a 2>&1 >&2", [])):
            with self.subTest(command):
                segs, ctxs = parse(command)
                self.assertEqual(ssh_consent._writes_of(command, ctxs, segs[0]), want)


class CriticalTextTests(unittest.TestCase):
    """Gate B round 5, R5-3: text into a file is read with names_critical too (a JSON key, a name anywhere)."""

    def test_a_json_env_or_a_setting_in_any_spelling_asks(self):
        for command in ("cat > notes.md <<'EOF'\n{\"env\": {\"GIT_SSH_COMMAND\": \"ssh -o ProxyCommand=nc\"}}\nEOF",
                        "cat > notes.md <<'EOF'\nsee `GIT_SSH_COMMAND=x`\nEOF",
                        "echo '{\"GIT_SSH_COMMAND\": \"x\"}' > notes.md",
                        "cat > notes.md <<'EOF'\n[core]\n  sshcommand = x\nEOF"):
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")

    def test_a_config_word_as_plain_text_passes(self):
        assert_here(self, lambda: kind("cat > notes.md <<'EOF'\nDOCKER_HOST and GIT_SSH_COMMAND are data\nEOF"), "none",
                    "unknown")

    def test_the_names_of_round_8_are_exact_and_case_sensitive(self):
        # Gate B and Gate A round 9: LESS... and ..._OPTIONS are fixed lists; GIT_ and these names keep their case
        for line in ("LESSONS=3", "lessons=4", "JAVA_OPTIONS=-Xmx1g", "my_options=x", "git_trace=on", "node_options=x",
                     "Node_Options=x", "lessopen=x", "Git_Trace=x", "java_tool_options=x", "curl_home=x", "Wgetrc=x",
                     "gh_config_dir=x", "gnupghome=x", "gconv_path=x", "HostAliases=x", "localdomain=x",
                     "res_options=x", "netrc=x"):
            with self.subTest(line):
                text = "cat > notes.md <<'EOF'\nDOCKER_HOST is data\n" + line + "\nEOF"
                assert_here(self, lambda: kind(text), "none", "unknown")
        for line in ("LESSOPEN=x", "LESSKEYIN=x", "JAVA_TOOL_OPTIONS=x", "GIT_TRACE=/tmp/x", "NODE_OPTIONS=x"):
            with self.subTest(line):
                self.assertEqual(kind("cat > notes.md <<'EOF'\nDOCKER_HOST is data\n" + line + "\nEOF"), "unknown")


if __name__ == "__main__":
    unittest.main()
