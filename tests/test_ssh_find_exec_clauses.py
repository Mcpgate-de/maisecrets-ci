"""#295: a find line with many -exec clauses and no end. Each clause ran to the end of the line, so each was a new text
for classify(), and the cost grew with the square of the line: 4.9 s of CPU for 900 clauses (8,119 characters) on
next ef0df385. The client stops the hook after 10 s and lets the command pass. Synthetic text, classified only, never
run."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401

from _timing import assert_linear  # noqa: E402
from maisecrets import ssh_consent  # noqa: E402
from maisecrets.shell_commands import _parse_for_consent as parse  # noqa: E402


def kind(command: str) -> str:
    return ssh_consent.classify(command, parse).kind


# (the repeated clause, the count for a line just below the read limit of 8,192 characters)
SHAPES = (
    ("-exec sh ", 900),
    ("-execdir sh ", 640),
    ("-exec sh -c ", 640),
    ("-exec env sh ", 600),
)

# lines with a few clauses: the verdicts of next ef0df385
FEW = (
    ("find . -exec sh -exec sh ssh h uptime", "unknown"),
    ("find . -exec sh -exec sh -exec sh -exec sh ssh h uptime", "unknown"),
    ("find . -exec sh -c 'ssh h uptime' \\;", "unknown"),
    ("find . -execdir sh -c 'scp a h:b' {} +", "unknown"),
    ("find . -exec env ssh h \\; -print", "unknown"),
    ("find . -exec ssh h uptime \\;", "unknown"),
    ("find . -exec grep ssh {} +", "none"),
    ("find . -name x -exec sh -c 'echo ssh' \\;", "none"),
)


class FindExecClausesTests(unittest.TestCase):
    def test_a_find_line_with_many_exec_clauses_reads_in_linear_time(self):
        for unit, n in SHAPES:
            def make(count, unit=unit):
                return "find . " + unit * count + "ssh h uptime"

            with self.subTest(unit=unit):
                self.assertLess(len(make(n)), ssh_consent.MAX_READ)
                assert_linear(self, kind, make, n)
                self.assertEqual(kind(make(n)), "unknown")

    def test_the_clauses_read_are_at_most_4_times_the_part(self):
        read = []
        real = ssh_consent.classify

        def counted(command, *args, **kw):
            read.append(len(command))
            return real(command, *args, **kw)

        line = "find . " + "-exec sh " * 900 + "ssh h uptime"
        ssh_consent.classify = counted
        try:
            self.assertEqual(kind(line[:1] + line[1:]), "unknown")
        finally:
            ssh_consent.classify = real
        self.assertLessEqual(sum(read[1:]), 4 * len(line), f"{len(read) - 1} clauses read")

    def test_a_find_line_with_few_exec_clauses_keeps_its_verdict(self):
        for command, want in FEW:
            with self.subTest(command=command):
                self.assertEqual(kind(command), want)

    def test_up_to_7_clauses_with_no_end_keep_the_verdict_of_next(self):
        # the budget is 4 times the part, not less: 7 clauses read 4 times less than 8 of them (Gate B, MEDIUM)
        for n in range(2, 8):
            with self.subTest(n=n):
                self.assertEqual(kind("find . " + "-exec sh -c 'echo ssh' " * n), "none")

    def test_a_deny_stays_a_deny_when_the_budget_is_spent(self):
        many = "-exec sh " * 900
        self.assertEqual(kind("ssh web1 'rm -rf /'; find . " + many + "ssh h uptime"), "deny")
        self.assertEqual(kind("find . " + many + "ssh h 'rm -rf /'"), "deny")


# #299: the parser ends a part at the ; of \;, so the clause after it was a part with the command word -exec, and a
# nested shell there started ssh with no question (find . -exec true \; -exec sh -c 'ssh h reboot' \;)
ENDS = ("\\;", "';'", '";"', "+")
LATER = ("ssh h reboot", "scp a h:/etc/b", "rsync a h:/etc/b", "sh -c 'ssh h reboot'", "bash -c 'scp a h:/etc/b'",
         "sh -c 'rsync a h:/b'", "env ssh h reboot")
DENY = ("ssh h 'rm -rf /'", "sh -c \"ssh h 'rm -rf /'\"")


# a find word between the clauses (Gate B of #299, blocker 1: the part after \; started with -name, not -exec)
BETWEEN = ("", "-name y ", "-o ", "-a ", ", ", "-not -name y ", "! ", "-type f ", "-print ", "-true ", "-prune -o ",
           "-maxdepth 1 ", "-newer x ", "-path '*' -o ")


class FindLaterClauseTests(unittest.TestCase):
    def test_a_later_clause_after_a_find_word_asks(self):
        for end in ("\\;", "+"):
            for word in BETWEEN:
                for program in ("sh -c 'ssh h reboot'", "bash -c 'scp a h:/etc/b'", "env sh -c 'ssh h reboot'",
                                "sudo sh -c 'ssh h reboot'", "xargs sh -c 'ssh h reboot'", "ssh h reboot"):
                    command = f"find . -exec true {end} {word}-okdir {program} {end}"
                    with self.subTest(command=command):
                        self.assertEqual(kind(command), "unknown")

    def test_a_later_clause_asks_after_each_end(self):
        for end in ENDS:
            for flag in ("-exec", "-execdir", "-ok", "-okdir"):
                for program in LATER:
                    for before in (f"-exec true {end} ", f"-exec true {end} -name y -execdir echo x {end} "):
                        command = f"find . {before}{flag} {program} {end}"
                        with self.subTest(command=command):
                            self.assertEqual(kind(command), "unknown")
                for program in DENY:
                    command = f"find . -exec true {end} -exec echo x {end} -exec {program} {end}"
                    with self.subTest(command=command):
                        self.assertEqual(kind(command), "deny")

    def test_a_semicolon_or_plus_in_the_quoted_code_does_not_end_the_clause(self):
        # Codex, Gate A of #299: the ; in the code ended the clause, and the code read as an open quote
        for body in ("bash -lc 'ssh h rm -r x ; true'", "bash -c 'true ; ssh h reboot'", "sh -c 'a + b; ssh h'",
                     'bash -lc "ssh h; true"', "bash -ic 'ssh h reboot'", "bash -xc 'ssh h reboot'",
                     "bash -ec 'ssh h reboot'", "bash -euxc 'ssh h reboot'"):
            for command in (f"find . -exec {body} \\;", f"find . -exec {body} +",
                            f"find . -exec true \\; -a -exec {body} \\;",
                            f"find . -exec true ';' -name y -okdir {body} ';'"):
                with self.subTest(command=command):
                    self.assertEqual(kind(command), "unknown")

    def test_each_word_of_the_family_is_read_on_its_own(self):
        # the clauses of a part are read once per word, not once for the part: grep scp does not hide sh -c 'ssh …'
        self.assertEqual(kind("find . -exec grep scp {} \\; -exec sh -c 'ssh h reboot' \\;"), "unknown")

    def test_a_later_clause_that_starts_no_ssh_asks_nothing(self):
        for command in ("find . -exec true \\; -exec sh -c 'echo ssh' \\;",
                        "find . -exec true \\; -exec sh -c 'echo ssh' {} +"):
            with self.subTest(command=command):
                self.assertEqual(kind(command), "none")


class EscapedOperatorTests(unittest.TestCase):
    # Gate B of #299, blocker 2: bash reads \; \& \| as a character of a word, so sh -c '…' \; runs sh with $0=';'.
    # The parser split there, and the code word of the shell was masked
    def test_a_nested_shell_before_an_escaped_operator_asks(self):
        for program in ("sh -c 'ssh h reboot'", "bash -c 'ssh h reboot'", "bash -lc 'ssh h reboot'",
                        "env sh -c 'ssh h reboot'", "sudo sh -c 'ssh h reboot'", "eval 'ssh h reboot'"):
            for end in ("\\;", "\\&", "\\|"):
                for command in (f"{program} {end}", f"true; {program} {end}", f"{program} {end} x"):
                    with self.subTest(command=command):
                        self.assertEqual(kind(command), "unknown")

    def test_the_parts_of_next_stay_a_view(self):
        # read with the escape as a word character only, these ask nothing; the stricter view keeps the ask of next
        for op in ";&|()":
            for command in (f"echo x \\{op} sh -c 'ssh h reboot'", f"ls \\{op} ssh h reboot"):
                with self.subTest(command=command):
                    self.assertNotEqual(kind(command), "none")

    def test_a_nested_view_reads_the_parts_of_next_too(self):
        # Gate B on d5863fc2: the #288 view and a nested code word were read with the new parts only
        for shell in ("bash -c", "sh -c", "sudo bash -c", "eval"):
            for code in ("echo a\necho x \\; ssh h reboot", "true\nls \\& ssh h reboot",
                         "echo a\nxargs -I{} find {} -exec true \\; -exec ssh h reboot \\;",
                         "echo a\nxargs -I{} find {} -exec true \\; -exec scp a h:b \\;"):
                command = f"{shell} '{code}'"
                with self.subTest(command=command):
                    self.assertNotEqual(kind(command), "none")
        for op in ";&|":     # the #288 view of the line itself, with the parts of next: bash -c is a part there
            command = f"echo x \\{op} bash -c 'cd /srv\nssh h rm x'"
            with self.subTest(command=command):
                self.assertNotEqual(kind(command), "none")

    def test_the_escape_after_an_even_run_of_backslashes_ends_the_part(self):
        # bash: \\; is a backslash and an end; \; is a semicolon in a word
        self.assertEqual(len(parse("echo a\\\\; ssh h reboot")[0]), 2)
        self.assertEqual(len(parse("echo a\\; ssh h reboot")[0]), 1)
        self.assertEqual(len(parse.split("echo a\\; ssh h reboot")[0]), 2)

    def test_the_second_view_asks_when_its_budget_is_spent(self):
        line = "echo a \\; echo ssh"
        self.assertEqual(kind(line), "none")
        budget = ssh_consent._SPLIT_BUDGET
        ssh_consent._SPLIT_BUDGET = 1
        try:
            self.assertEqual(kind(line), "unknown")
            self.assertEqual(kind("echo a \\; echo x"), "none")       # no ssh word: no question
            self.assertEqual(kind("echo 'a \\;' echo ssh"), "none")   # the escape in quotes: no second view
        finally:
            ssh_consent._SPLIT_BUDGET = budget


    def test_each_code_of_a_program_is_read(self):
        # the codes of a part are read once each (#299: xargs find with 300 -c clauses); a later one still counts
        self.assertEqual(kind("foo -c 'echo ssh' -c 'ssh h reboot'"), "unknown")
        self.assertEqual(kind("foo -c 'ssh h reboot' -c 'echo ssh'"), "unknown")


class FindUnderALauncherTests(unittest.TestCase):
    # Gate B on d5863fc2 (also on next): the clauses of a find that xargs or another launcher starts were not read
    LAUNCHERS = ("xargs ", "xargs -I{} ", "xargs -0 ", "parallel ", "nice ", "timeout 5 ", "nohup ", "env X=1 ",
                 "sudo ", "sudo -u r ", "command ", "exec ")

    def test_a_clause_of_a_launched_find_asks(self):
        for pre in self.LAUNCHERS:
            for clauses in ("-exec ssh h reboot \\;", "-exec bash -lc 'ssh h reboot' \\;",
                            "-exec true \\; -exec bash -lc 'ssh h rm -r x ; true' \\;",
                            "-name y -exec sh -c 'ssh h' +"):
                command = f"{pre}find {{}} {clauses}"
                with self.subTest(command=command):
                    self.assertEqual(kind(command), "unknown")

    def test_a_launched_find_that_starts_no_ssh_asks_nothing(self):
        for pre in self.LAUNCHERS:
            for clauses in ("-exec grep ssh {} +", "-name ssh", "-name x -exec grep -e ssh {} \\;"):
                command = f"{pre}find . {clauses}"
                with self.subTest(command=command):
                    self.assertEqual(kind(command), "none")


if __name__ == "__main__":
    unittest.main()
