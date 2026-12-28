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

    def test_the_new_paths_grow_linearly(self):
        for make in (lambda n: "nice " * (n // 5) + "sudo $(t) echo $(u) ssh h uptime",
                     lambda n: "a= " * (n // 3) + "$(t) echo $(u) ssh h uptime",
                     lambda n: "a=$(t) " * (n // 7) + "$(u) echo $(v) ssh h uptime",
                     lambda n: "env " * (n // 4) + "--split-string=$(b) echo $(c) ssh h uptime",
                     lambda n: "echo " + "a=$(t) $(u) " * (n // 12) + "ssh h uptime",
                     lambda n: "echo " + "x) $(u) " * (n // 8) + "ssh h uptime",
                     lambda n: "echo " + "sudo $(u) " * (n // 10) + "ssh h uptime",
                     lambda n: "bash -c 'printf %s \"$1\"' _ " + "ssh " * (n // 4),
                     lambda n: "bash -c \"$(printf %s '" + "ssh " * (n // 4) + "')\"",
                     lambda n: "bash $(:) -c 'printf %s \"$1\"' _ " + "ssh " * (n // 4),
                     lambda n: "bash $'-e' " * (n // 11) + "-c 'printf %s \"$1\"' _ ssh",
                     lambda n: "sh -c 's''sh h reboot'; " * (n // 24)):
            with self.subTest(make(16)):
                assert_linear(self, kind, make, 16000)


if __name__ == "__main__":
    unittest.main()
