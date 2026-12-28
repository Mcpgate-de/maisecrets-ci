"""#301, #294, #300: a substitution that stands in the place of the program, and a -c body the hook cannot read.

#301: a= $(x) (a blank ends the assignment), a=$(t)echo $(x) (one word to bash, two parts to the parser) and a sudo
behind a launcher, a backslash or a path (nice sudo $(x), \\sudo $(x), /usr/bin/sudo $(x)) make $(x) the program. The
walk took the arguments after it for the arguments of echo: none. #294: $(x)=$(t), `x`=$(t), ${x}=$(t) are no
assignment, and env --split-string=$(x) builds the command. #300: bash -c $'…' and bash -c "$(…)" run code that the
parser shows only masked. Each line gave none on 4d455388 and asks now. Synthetic text, classified only, never run."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401

from _timing import assert_linear  # noqa: E402
from maisecrets import ssh_consent  # noqa: E402
from maisecrets.shell_commands import _parse_for_consent as parse  # noqa: E402
from test_ssh_substitution_chain import _assert_valid_bash  # noqa: E402


def kind(command: str) -> str:
    return ssh_consent.classify(command, parse).kind


TAIL = " echo $(true) ssh h rm -rf /srv"


class LauncherBeforeSubstitutionTests(unittest.TestCase):
    def test_an_assignment_before_a_substitution_leaves_it_the_program(self):
        for line in ("a= $(printf 'env -u')" + TAIL,                       # #301, Opus Gate B on #289
                     "a=$(true)echo $(printf 'env -u') x ssh h rm -rf /srv",
                     "a=1 b= $(printf 'env -u')" + TAIL,
                     "x=$(echo) $(printf 'env -u')" + TAIL,
                     "a=$(true) $(printf 'env -u')" + TAIL,
                     "true; a= $(t)" + TAIL,
                     "if true; then a= $(t)" + TAIL + "; fi"):
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "unknown")

    def test_a_launcher_before_a_substitution_leaves_it_the_program(self):
        # #289 fixed the plain sudo $(…) only; each launcher of the list, and sudo as \\sudo, 'sudo', a path, reach it
        for head in ("nice sudo", "time sudo", "env sudo", "\\sudo", "/usr/bin/sudo", "'sudo'", '"sudo"',
                     "nohup sudo", "timeout 5 sudo", "stdbuf -oL sudo", "command sudo", "exec sudo", "busybox sudo",
                     "toybox sudo", "nice -n 5 sudo -u root", "env A=1 sudo", "sudo -u root env -u X nice",
                     "nice \\\n sudo"):
            line = head + " $(printf 'env -u')" + TAIL
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "unknown")

    def test_a_word_before_the_equals_sign_that_is_no_name_is_no_assignment(self):
        # #294: bash runs $(x)=$(t) as a command word built at run time; env --split-string= builds the command
        for line in ("$(x)=$(true) echo $(true) ssh h rm -r x", "`x`=$(true) echo $(true) ssh h rm -r x",
                     "${x}=$(true) echo $(true) ssh h rm -r x", "env --split-string=$(b) echo $(c) ssh h rm -r x",
                     "true; $(x)=$(true) echo $(true) ssh h rm -r x"):
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "unknown")

    def test_a_c_body_the_parser_shows_masked_asks(self):
        # #300, Opus Gate B on #299: an ANSI-C body and a body built by a substitution run code nobody read
        for line in ("bash -c $'sh -c \\'ssh h reboot\\''", "bash -c \"$(printf %s 'ssh h reboot')\"",
                     "sh -c \"$(echo ssh h reboot)\"", "bash -lc $'ssh h \\'rm -rf /srv\\''",
                     "bash -c \"$x\" _ ssh h reboot", "bash -c `printf ssh`",
                     # Gate B on #299: the flag and the body as bash reads them, after quote removal
                     "sh -c 's''sh h reboot'", "bash $'-c' 'ssh h reboot'", "bash $(:) -c 'ssh h reboot'",
                     "bash -c s\"sh\"' h reboot'", "bash $'-lc' $'ssh h reboot'", "true; sh -c 's''cp' a h:/b",
                     # a read before it, and both forms at once: each view still reaches the nested write
                     "ssh h uptime; bash $'-c' 'ssh h reboot'", "ssh h uptime; bash $(:) -c 'ssh h reboot'",
                     "bash $'-c' 's''sh h reboot'", "bash $(:) -c 's''sh h reboot'"):
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "unknown")

    def test_the_forms_that_stay(self):
        # an argument of echo stays an argument; an assignment glued to its substitution is still an assignment
        for line, want in (("echo a= $(x) echo $(y) ssh h uptime", "none"),
                           ("echo sudo $(a) echo $(b) ssh h uptime", "none"),
                           ("nice echo $(a) ssh h uptime", "none"),
                           ("true a\nx=$(true) echo $(true) ssh h rm -r x", "none"),
                           ("echo then $(a) echo $(b) ssh h uptime", "none"),
                           ("echo x=$(date) ssh h uptime", "read"),
                           ("x=$(date) ssh h uptime", "read"),
                           ("bash -c 'printf %s \"$1\"' _ ssh", "none"),
                           ("bash -c 'echo hi' ssh", "none"),
                           ("bash -c \"echo $HOME\" _ ssh", "none"),          # a body that only starts plain
                           # the joined view only adds a question; next asked here, and so does this branch
                           ("bash $(:) -c 'printf %s \"$1\"' _ ssh", "unknown"),
                           ("bash $'-c' 'echo hi' ssh", "unknown"),
                           ("sh -c 'e''cho hi'", "none")):
            with self.subTest(line):
                self.assertEqual(kind(line), want)

    def test_an_assignment_the_parser_keeps_as_a_word_leaves_the_program_built(self):
        # round 2, Opus Gate B on b740e8e1: a+=1, a[1]=x and the tail of a="$(t)" are assignments to bash, not to the
        # parser; behind \⏎ the joined view asked on next, and this branch gave write (144 lines weaker)
        for pre in ("a+=1", "a[1]=x", 'a="$(t)"', "a=(1 2)", "a+=1 b[2]+=y"):
            for mid in (" sudo \\\n ", " sudo ", " nice sudo ", " ", " \\\n ", " \\sudo \\\n ", " \\sudo "):
                line = pre + mid + "$(printf 'env -u')" + TAIL
                with self.subTest(line):
                    _assert_valid_bash(self, line)
                    self.assertEqual(kind(line), "unknown")
        # a="$(t)"$x is one assignment to bash too, but a tail with an expansion keeps the question of next
        for line in ('a="$(t)"$x echo $(true) ssh h rm -rf /srv', 'a="$(t)"\\\n$x echo $(true) ssh h rm -rf /srv',
                     'a="$(t)"`t` echo $(true) ssh h rm -rf /srv'):
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "unknown")

    def test_a_nested_write_after_a_read_still_asks(self):
        # round 2: the quote-removal reading ran only for a line with no call; a read before it hid the write
        for line in ("ssh h uptime; sh -c 's''sh h reboot'", "ssh h uptime && bash -c 's''sh h reboot'",
                     "ssh h ls; eval 's''sh h reboot'", "ssh h ls; busybox sh -c 's''sh h reboot'",
                     "ssh h uptime\nsh -c 's'$'sh h reboot'"):
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "unknown")
        self.assertEqual(kind("ssh h uptime; sh -c 'e''cho hi'"), "read")
        self.assertEqual(kind("ssh h uptime; bash -c 'ssh h uptime'"), "unknown")     # as on 4d455388

    def test_the_shell_words_after_quote_removal(self):
        # round 2: each form gave none on 4d455388 and on b740e8e1
        for line in ("bash `:` -c 'ssh h reboot'", "bash $x -c 'ssh h reboot'", "bash -c$(:) 'ssh h reboot'",
                     "bash -c 's'$'sh h reboot'", "bash $'-c' ssh\\ h\\ reboot", "busybox sh -c 's''sh h reboot'",
                     "toybox sh -c 's''sh h reboot'", "eval 's''sh h reboot'", "xargs sh -c 's''sh h reboot'",
                     "xargs -n 1 sh -c 's''sh h reboot'", "sudo -u root sh -c 's''sh h reboot'",
                     "bash $(:) -x $(:) -c 's''sh h reboot'", "bash ${x} -c 'ssh h reboot'"):
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "unknown")
        for line, want in (("bash $x -c 'echo hi'", "none"), ("xargs sh -c 'e''cho hi'", "none"),
                           ("eval 'e''cho ssh'", "none"), ("bash -c$(:) 'echo hi'", "none")):
            with self.subTest(line):
                self.assertEqual(kind(line), want)

    def test_more_heads_before_a_substitution(self):
        # round 2: the parser removes these heads and shows $ as the command word; env -S $x builds the program
        for line in ("a='x y' sudo $(t)" + TAIL, "env A='x y' sudo $(t)" + TAIL, "2>/dev/null nice sudo $(t)" + TAIL,
                     "<x nice sudo $(t)" + TAIL, "case a in x) nice sudo $(t)" + TAIL + ";; esac",
                     "coproc nice sudo $(t)" + TAIL, "if true; then ! sudo $(t)" + TAIL + "; fi",
                     "$'nice' sudo $(t)" + TAIL, "env -S $x" + TAIL, "env -S `t`" + TAIL,
                     "env --split-string=`t`" + TAIL, "true && sudo $(t)" + TAIL):
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "unknown")
        for line, want in (("echo $(a) $(b) ssh h uptime", "none"), ("echo $(a) $(b) $(c) ssh h uptime", "none"),
                           ("echo sudo $(t) echo $(u) ssh h uptime", "none"), ("env -S 'echo x'" + TAIL, "none")):
            with self.subTest(line):
                self.assertEqual(kind(line), want)

    def test_each_opening_keyword_ends_the_walk(self):
        # behind \⏎ the walk reads the words before $(…) itself (the parser view does not decide there)
        x = "nice sudo \\\n $(t)" + TAIL
        for line in ("if " + x + "; then :; fi", "while " + x + "; do :; done", "until " + x + "; do :; done",
                     "if a; then " + x + "; fi", "while a; do " + x + "; done", "if a; then :; else " + x + "; fi",
                     "if a; then :; elif " + x + "; then :; fi", "! " + x, "{ " + x + "; }"):
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "unknown")

    def test_the_new_paths_grow_linearly(self):
        # both sizes below MAX_READ (a longer line gets the length answer and never reaches the walk), and the large
        # one reaches the helper named with it
        from unittest import mock

        from maisecrets import ssh_line
        for helper, make in (
                ("_program_place", lambda n: "nice " * (n // 5) + "sudo \\\n $(t) echo $(u) ssh h uptime"),
                ("_parser_program", lambda n: "nice " * (n // 5) + "sudo $(t) echo $(u) ssh h uptime"),
                ("_parser_program", lambda n: "a= " * (n // 3) + "$(t) echo $(u) ssh h uptime"),
                ("_subst_program", lambda n: "a= " * (n // 3) + "a= \\\n $(t) echo $(u) ssh h uptime"),
                ("_parser_program", lambda n: "a=$(t) " * (n // 7) + "$(u) echo $(v) ssh h uptime"),
                ("_subst_program", lambda n: "env " * (n // 4) + "--split-string=$(b) echo $(c) ssh h uptime"),
                ("_parser_program", lambda n: "echo " + "a=$(t) $(u) " * (n // 12) + "ssh h uptime"),
                ("_parser_program", lambda n: "echo " + "x) $(u) " * (n // 8) + "ssh h uptime"),
                ("_parser_program", lambda n: "echo " + "sudo $(u) " * (n // 10) + "ssh h uptime"),
                ("_word_starts", lambda n: "a+=1 " * (n // 5) + "sudo \\\n $(t) echo $(u) ssh h uptime"),
                ("_hidden_program", lambda n: "a+=1 " * (n // 5) + "sudo $(t) echo $(u) ssh h uptime"),
                # (bash -c 'printf …' _ ssh ssh … and bash -c "$(printf %s 'ssh …')" grow quadratically on 4d455388
                # too, one walk per ssh word: not this change)
                ("_built_code", lambda n: "bash -c $'ssh h \\'" + "a " * (n // 2) + "\\''"),
                ("_shell_view", lambda n: "bash $(:) -c 'printf %s \"$1\"' _ " + "ssh " * (n // 4)),
                ("_shell_view", lambda n: "bash $'-e' " * (n // 11) + "-c 'printf %s \"$1\"' _ ssh"),
                ("_shell_view", lambda n: "bash " + "-e " * (n // 6) + "$(:) -x " * (n // 16) + "-c 'ssh h reboot'"),
                ("_nested_codes", lambda n: "sh -c 's''sh h reboot'; " * (n // 24)),
                ("_nested_codes", lambda n: "bash " + "-e " * (n // 6) + "$(:) -x " * (n // 16) + "-c 'e''cho hi'"),
                ("_nested_codes", lambda n: "ssh h uptime; " + "sh -c 'e''cho hi'; " * (n // 20)),
                ("_nested_codes", lambda n: "xargs " + "-n 1 " * (n // 5) + "sh -c 's''sh h reboot'")):
            with self.subTest(make(16)):
                big = make(8000)
                self.assertLessEqual(len(big), ssh_consent.MAX_READ)
                with mock.patch.object(ssh_line, helper, wraps=getattr(ssh_line, helper)) as seen:
                    kind(big[:1] + big[1:])
                self.assertTrue(seen.called, helper)
                assert_linear(self, kind, make, 8000)


if __name__ == "__main__":
    unittest.main()
