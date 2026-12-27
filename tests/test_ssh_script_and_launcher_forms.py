"""#288: forms from the review of #286/#287 where an ssh start stayed unread. Each line of the ask lists was none or
read on next a88db597 and asks now (unknown): a sh -c script over several lines, find -exec \\ssh, a launcher option
cluster or env -S before a variable program, an arithmetic shift that the parser reads as a heredoc, and a / inside
${…}. Synthetic text, classified only, never run."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401

from _timing import SLACK, cpu_best, cpu_per_call  # noqa: E402
from maisecrets import ssh_consent  # noqa: E402
from maisecrets.shell_commands import _parse_for_consent as parse  # noqa: E402


def kind(command: str) -> str:
    return ssh_consent.classify(command, parse).kind


# form 1: the parser cut the code word of sh -c at its first line break, so the lines after it named no program
SCRIPT = (
    "bash -c 'cat <<EOF\nx\nEOF\nssh web9.example rm x'",
    "sh -c 'cat <<EOF\nx\nEOF\nssh web9.example rm x'",
    "bash -c 'cat <<EOF; ssh web9.example rm x\nx\nEOF'",
    "bash -c 'cd /srv\nssh web9.example rm x'",
    'bash -c "cd /srv\nssh web9.example rm x"',
    "bash -lc 'cd /srv\nssh web9.example rm x'",
    "bash -c -- 'cd /srv\nssh web9.example rm x'",
    "bash -euo pipefail -c 'cd /srv\nssh web9.example rm x'",
    "/bin/bash -c 'cd /srv\nssh web9.example rm x'",
    "sudo bash -c 'cd /srv\nssh web9.example rm x'",
    "timeout 5 sh -c 'cd /srv\nssh web9.example rm x'",
    "zsh -c 'cd /srv\nssh web9.example rm x'",
    "xargs sh -c 'cd /srv\nssh web9.example rm x'",
    "find . -exec sh -c 'cd /srv\nssh web9.example rm x' \\;",
    "bash -c 'cat <<EOF\nx\nEOF\nssh web9.example uptime'",
)
# form 2: the program of find -exec with a backslash before it
BACKSLASH = (
    "find . -exec \\ssh web9.example rm x \\;",
    "find . -execdir \\ssh web9.example rm x \\;",
    "ssh web9.example uptime; find . -exec \\ssh web9.example rm x \\;",
)
# form 3: an option cluster whose last letter takes the next word (sudo -iu root), and env -S with a variable program
CLUSTER = (
    "C=ssh; sudo -iu root \"$C\" web9.example 'rm x'",
    "C=ssh; sudo -Eu root \"$C\" web9.example 'rm x'",
    "C=ssh; doas -nu root \"$C\" web9.example 'rm x'",
    "ssh web9.example uptime; sudo -iu root \"$C\" \"$(date)\"",
    "C=ssh; env -S\"$C web9.example rm x\"",
    "C=ssh; env -S \"$C web9.example rm x\"",
    "C=ssh; env -iS\"$C web9.example rm x\"",
    "C=ssh; env --split-string=\"$C web9.example rm x\"",
    "ssh web9.example uptime; env -S\"$C web9.example rm x\"",
)
# form 4: bash reads ((x=1<<EOF)) as a shift; the parser reads a heredoc, and the next line as its text
SHIFT = (
    "C=ssh; ((x=1<<EOF))\n\"$C\" web9.example \"$(echo rm x)\"",
    "ssh web9.example uptime; ((x=1<<EOF))\n\"$C\" web9.example \"$(echo rm x)\"",
    "ssh web9.example uptime; ((x=1<<EOF))\n\"$C\" web9.example 'rm x'",
)
# form 5: a / inside ${…} is part of the expansion, not of a path
EXPANSION = (
    "C=ssh; xargs \"${C/xyz/abc}\" web9.example 'rm x'",
    "C=ssh; \"${C/xyz/abc}\" web9.example \"$(echo rm x)\"",
    "C=ssh; find . -exec \"${C//q/}\" web9.example 'rm x' \\;",
    "ssh web9.example uptime; ls | xargs \"${C/a/b}\"",
)
KEEP = (
    ("cat <<EOF\nhello\nEOF\nssh web9.example uptime", "read"),
    ("bash -c 'cat <<EOF\nhello\nEOF'\nssh web9.example uptime", "read"),
    ("bash -c 'echo a\necho b'; ssh web9.example uptime", "read"),
    ("bash -c 'for f in *; do\n  wc -l \"$f\"\ndone'", "none"),
    ("bash -c 'echo ssh\necho b'", "none"),
    ("bash script.sh -c 'a\nb'; ssh web9.example uptime", "read"),
    ("find . -exec \\grep -n x {} \\; ; ssh web9.example uptime", "read"),
    ("sudo -u deploy ls /srv; ssh web9.example uptime", "read"),
    ("sudo -iu deploy ls /srv; ssh web9.example uptime", "read"),
    ("sudo -uroot ls /srv; ssh web9.example uptime", "read"),
    ("env -i PATH=/bin ls; ssh web9.example uptime", "read"),
    ("x=$((1<<2)); ssh web9.example uptime", "read"),
    ("(( x = 1 << 3 )); ssh web9.example uptime", "read"),
    ("cat <<EOF\n$C x\nEOF\nssh web9.example uptime", "read"),
    ("[ -f x ] && cat <<EOF\n$USER logged in\nEOF\nssh web9.example uptime", "read"),
    ("if [ -f x ]; then cat <<EOF\n\"$USER\" logged in\nEOF\nfi; ssh web9.example uptime", "read"),
    ('ls | xargs "${HOME}/bin/tool"; ssh web9.example uptime', "read"),
    ('ls | xargs "${TOOLS:-/usr/bin}/tool"; ssh web9.example uptime', "read"),
)


class ScriptOverLinesTests(unittest.TestCase):
    def test_an_ssh_line_in_a_sh_c_script_asks(self):
        for command in SCRIPT:
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")


class LauncherFormTests(unittest.TestCase):
    def test_find_exec_with_a_backslash_program_asks(self):
        for command in BACKSLASH:
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")

    def test_a_launcher_option_cluster_or_env_split_before_a_variable_program_asks(self):
        for command in CLUSTER:
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")

    def test_a_variable_program_after_an_arithmetic_shift_asks(self):
        for command in SHIFT:
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")

    def test_a_slash_inside_a_parameter_expansion_asks(self):
        for command in EXPANSION:
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")


class OrdinaryCommandsKeepTheirVerdictTests(unittest.TestCase):
    def test_ordinary_commands_keep_their_verdict(self):
        for command, want in KEEP:
            with self.subTest(command):
                self.assertEqual(kind(command), want)


class CostTests(unittest.TestCase):
    # the joined code word is read once by the nested shell, and each launcher cluster is walked once. Many quoted
    # line breaks in one part and many lines of an unsure heredoc grow faster than linear on a88db597 already; the
    # commit message gives their times, base against this change
    def _linear(self, shape, n):
        small, whole = cpu_per_call(kind, shape(n // 8)), cpu_best(kind, shape(n))
        self.assertLess(whole, 16 * small + SLACK, f"{small * 1000:.1f} ms, then {whole * 1000:.1f} ms")

    def test_a_long_sh_c_script_grows_linearly(self):
        self._linear(lambda n: "ssh web9.example uptime; bash -c '" + "echo a\n" * n + "ssh web9.example uptime'", 1120)

    def test_many_launcher_clusters_grow_linearly(self):
        self._linear(lambda n: "ssh web9.example uptime; sudo" + " -iu x" * n + " true", 640)


if __name__ == "__main__":
    unittest.main()
