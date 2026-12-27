"""#286 and #287: a command word that a quoted substitution masks, a variable program after xargs or find -exec, and
a zsh function or alias table. Each line was none on next 4afc28a0 and ran an ssh write; each asks now. Synthetic text,
classified only, never run."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401

from maisecrets import ssh_consent  # noqa: E402
from maisecrets.shell_commands import _parse_for_consent as parse  # noqa: E402


def kind(command: str) -> str:
    return ssh_consent.classify(command, parse).kind


# #286: the quoted "$(…)" makes the parser fall back to its masked words, so the command word "$C" reads "QQQ
HIDDEN_WORD = (
    'C=ssh; "$C" web9.example "$(echo rm x)"',
    'C=ssh; `echo $C` web9.example "$(echo rm x)"',
    'C=ssh; timeout 5 "$C" web9.example "$(echo rm x)"',
    'C=ssh; nohup "$C" web9.example "$(echo rm x)"',
    'C=ssh; "$C" \\\nweb9.example "$(echo rm x)"',          # a joined line: the joined pass reads it
    '"$CMD" -o ssh "$(date)"',                               # the word in the arguments of the hidden word
    "trap 'ssh web9.example uptime' EXIT; \"$C\" \"$(date)\"",
    '"ssh" web9.example "$(echo rm x)"',
)
# #286: the program of xargs, parallel or find -exec is a variable
LAUNCHED_WORD = (
    "C=ssh; echo web9.example | xargs -I{} \"$C\" {} 'rm x'",
    "C=ssh; echo web9.example | xargs -I{} $C {} 'rm x'",
    'C=ssh; echo web9.example | xargs "$C"',
    "C=ssh; echo web9.example | parallel \"$C\" {} 'rm x'",
    "C=ssh; find . -exec \"$C\" web9.example 'rm x' \\;",
    "C=ssh; find . -exec $C web9.example 'rm x' \\;",
    "C=ssh; find . -exec \"$C\" web9.example 'rm x' {} +",
    "C=ssh; find . -execdir \"$C\" web9.example 'rm x' \\;",
)
# #287: zsh defines a function or an alias through its parameter tables
ZSH_TABLE = (
    "functions[ls]='ssh web9.example rm x'; ls",
    "functions+=( ls 'ssh web9.example rm x' ); ls",
    'functions[ls]="ssh web9.example rm x"; ls',
    "functions=( ls 'ssh web9.example rm x' ); ls",
    "typeset -A functions; functions[ls]='ssh web9.example rm x'; ls",
    "dis_functions[ls]='ssh web9.example rm x'; ls",
    "aliases[ls]='ssh web9.example rm x'; ls",
    "galiases[ls]='ssh web9.example rm x'; ls",
    "V='ssh web9.example rm x'; functions[ls]=$V; ls",
    ": ${functions[ls]::='ssh web9.example rm x'}; ls",
)
# ordinary commands keep their verdicts: a quoted substitution with a literal command word, find -exec grep, xargs cat
KEEP = (
    ('echo "$(date)"; ssh web9.example uptime', "read"),
    ('git log --format="%h $(date)"; ssh web9.example uptime', "read"),
    ("find . -exec grep \"$PAT\" {} \\; ; ssh web9.example uptime", "read"),
    ("ls | xargs -I{} cat {}; ssh web9.example uptime", "read"),
    ('ls | xargs -I{} grep "$X" {}; ssh web9.example uptime', "read"),
    ("find . -name '*.py' -exec grep -l ssh {} \\;", "none"),
    ('grep -rn "functions[ls]" src; ssh web9.example uptime', "read"),
    ("echo aliases; ssh web9.example uptime", "read"),
    ('grep -n " functions[ls]=" notes.md; echo ssh', "none"),     # a quoted table name is text
    ('"$HOME/bin/tool" "$(date)"; echo done', "none"),
    # a variable path to a named program, and a $ in single quotes, build no command word
    ('"$HOME/bin/tool" "$(date)"; ssh web9.example uptime', "read"),
    ("'$tool' \"$(date)\"; ssh web9.example uptime", "read"),
)


class HiddenCommandWordTests(unittest.TestCase):
    def test_a_variable_command_word_beside_a_quoted_substitution_asks(self):
        for command in HIDDEN_WORD:
            with self.subTest(command):
                self.assertNotEqual(kind(command), "none")

    def test_a_variable_program_of_xargs_parallel_or_find_asks(self):
        for command in LAUNCHED_WORD:
            with self.subTest(command):
                self.assertNotEqual(kind(command), "none")

    def test_a_read_beside_a_hidden_variable_command_word_asks(self):
        # the same hidden word changes a read that the line holds: it is no read any more
        for command in ('ssh web9.example uptime; "$C" "$(date)"', 'ssh web9.example uptime; ls | xargs "$C"',
                        "ssh web9.example uptime; find . -exec \"$C\" {} \\;"):
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")


class ZshTableTests(unittest.TestCase):
    def test_a_function_or_alias_from_a_zsh_table_asks(self):
        for command in ZSH_TABLE:
            with self.subTest(command):
                self.assertNotEqual(kind(command), "none")

    def test_a_table_assignment_beside_a_read_asks(self):
        for command in ("functions[ssh]='rm x'; ssh web9.example uptime",
                        "functions+=( ssh 'rm x' ); ssh web9.example uptime",
                        "aliases[ssh]='rm x'; ssh web9.example uptime"):
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")


class DataTextBesideAHiddenProgramTests(unittest.TestCase):
    def test_text_kept_as_data_asks_in_a_line_that_can_run_it(self):
        # #231 D keeps a request body, a test filter and a commit message as data; a line that defines a function
        # from a table or runs a variable program can run that text
        body = "curl -s -d 'ssh web9.example rm x' https://api.example.com/notes; "
        for command in (body + 'ls | xargs "$C"', body + 'functions[ls]="$(cat body)"; ls',
                        body + 'C=x; "$C" "$(date)"', "pytest -k 'ssh' tests; ls | xargs \"$C\"",
                        "git commit -m 'ssh web9.example rm x'; functions[ls]=\"$(git log -1 --format=%B)\"; ls",
                        "git commit -m 'ssh web9.example rm x'; C=x; find . -exec \"$C\" {} \\;"):
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")
        for command in (body + 'echo "$(date)"', 'pytest -k ssh tests; echo "$(date)"',
                        "git commit -m 'ssh web9.example rm x'; echo \"$(date)\""):
            with self.subTest(command):
                self.assertEqual(kind(command), "none")


class OrdinaryCommandsKeepTheirVerdictTests(unittest.TestCase):
    def test_ordinary_commands_keep_their_verdict(self):
        for command, want in KEEP:
            with self.subTest(command):
                self.assertEqual(kind(command), want)


if __name__ == "__main__":
    unittest.main()
