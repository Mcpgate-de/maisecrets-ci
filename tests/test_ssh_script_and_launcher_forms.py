"""#288: two ordinary agent forms where an ssh start stayed unread. Each line of the ask lists was none or read on next
a88db597 and asks now (unknown): a sh -c script over several lines, and a launcher option cluster or env -S before a
variable program. classify reads the script in a second view and keeps the stricter verdict, so no line of
NOT_WEAKER gets weaker than on a88db597. Synthetic text, classified only, never run."""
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
KEEP = (
    ("cat <<EOF\nhello\nEOF\nssh web9.example uptime", "read"),
    ("bash -c 'cat <<EOF\nhello\nEOF'\nssh web9.example uptime", "read"),
    ("bash -c 'echo a\necho b'; ssh web9.example uptime", "read"),
    ("bash -c 'for f in *; do\n  wc -l \"$f\"\ndone'", "none"),
    ("bash -c 'echo ssh\necho b'", "none"),
    ("bash script.sh -c 'a\nb'; ssh web9.example uptime", "read"),
    ("sudo -u deploy ls /srv; ssh web9.example uptime", "read"),
    ("sudo -iu deploy ls /srv; ssh web9.example uptime", "read"),
    ("sudo -uroot ls /srv; ssh web9.example uptime", "read"),
    ("env -i PATH=/bin ls; ssh web9.example uptime", "read"),
    ("ssh web9.example uptime; bash -c 'x' 'a\nb'", "read"),
    ("ssh web9.example uptime; echo 'a\nb'\"c\nd\"", "read"),
)
# form 1 also when the code word has more quoted pieces: each piece of the word keeps its line breaks
PIECES = (
    "ssh web9.example uptime; sh -c 'a\nb''\nssh web9.example rm x'",
    "ssh web9.example uptime; sh -c 'a\nb'\"\nssh web9.example rm x\"",
    "bash -c \"cd $D\"'\nssh web9.example rm x'",
    "ssh web9.example uptime; sh -c x'\nssh web9.example rm x'",
    "ssh web9.example uptime; sh -c 'a\nssh web9.example rm x'\"\ntrue\"",
    "sh -c 'cd /srv\nssh web9.example rm x'\"\necho $D\"",
)
# the verdict of a88db597 for each line, which the second view must not weaken (review probes of round 2)
NOT_WEAKER = (
    ("bash -euo pipefail -c 'cmd=$1; \"$cmd\" h rm x' _ ssh", "unknown"),
    ("ssh web9.example uptime; bash -c 'f=$1\n\"$f\" web9.example rm x' x ssh", "unknown"),
    ("ssh web9.example uptime; bash -c 'cd /srv\n\"$SSH_BIN\" web9.example rm x'", "unknown"),
    ("export C=ssh; sh -c 'cd /srv\n\"$C\" web9.example rm x'; ssh web9.example uptime", "unknown"),
    ("ssh web9.example uptime; bash -c 'cmd=$(echo c3No | base64 -d)\n$cmd web9.example rm x'", "unknown"),
    ("ssh web9.example uptime\nxargs sh -c 'cd /srv\n\"$C\" web9.example rm x'", "unknown"),
    ("ssh web9.example uptime\nfind . -exec sh -c 'cd /srv\n$C web9.example rm x' \\;", "unknown"),
    ("ssh web9.example uptime; sh -c 'a\nssh web9.example rm x''\n''true'", "write"),
    ("ssh web9.example uptime; sh -c 'a\nssh web9.example''\n''rm x'", "write"),
)


class ScriptOverLinesTests(unittest.TestCase):
    def test_an_ssh_line_in_a_sh_c_script_asks(self):
        for command in SCRIPT:
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")

    def test_an_ssh_line_in_any_quoted_piece_of_the_code_word_asks(self):
        for command in PIECES:
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")

    def test_the_script_view_never_weakens_the_line_as_read_before(self):
        for command, want in NOT_WEAKER:
            with self.subTest(command):
                self.assertEqual(kind(command), want)

    def test_up_to_64_option_words_before_the_code_word_are_read(self):
        line = "ssh web9.example uptime; bash {}-c 'cd /srv\nssh web9.example rm x'"
        self.assertEqual(kind(line.format("-e " * 63)), "unknown")      # 64 option words with -c
        self.assertEqual(kind(line.format("-e " * 64)), "read")         # 65: the gap in docs/KNOWN-GAPS.md

    def test_many_fish_code_options_in_a_script_do_not_crash(self):
        command = "bash -c 'echo ok\nfish " + "-C x " * 1600 + "-c ssh'"
        self.assertLess(len(command), 8192)
        self.assertEqual(kind(command), "unknown")
        self.assertEqual(ssh_consent._shell_code(["fish", "-C", "a", "-C", "b", "-c", "c"], "fish"), "a\nb\nc")


class LauncherFormTests(unittest.TestCase):
    def test_a_launcher_option_cluster_or_env_split_before_a_variable_program_asks(self):
        for command in CLUSTER:
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")


class OrdinaryCommandsKeepTheirVerdictTests(unittest.TestCase):
    def test_ordinary_commands_keep_their_verdict(self):
        for command, want in KEEP:
            with self.subTest(command):
                self.assertEqual(kind(command), want)


class CostTests(unittest.TestCase):
    # the joined code word is read once by the nested shell, and each launcher cluster is walked once. Many quoted
    # line breaks in one part grow faster than linear on a88db597 already; the commit message gives the times
    def _linear(self, shape, n):
        small, whole = cpu_per_call(kind, shape(n // 8)), cpu_best(kind, shape(n))
        self.assertLess(whole, 16 * small + SLACK, f"{small * 1000:.1f} ms, then {whole * 1000:.1f} ms")

    def test_a_long_sh_c_script_grows_linearly(self):
        self._linear(lambda n: "ssh web9.example uptime; bash -c '" + "echo a\n" * n + "ssh web9.example uptime'", 1120)

    def test_many_launcher_clusters_grow_linearly(self):
        self._linear(lambda n: "ssh web9.example uptime; sudo" + " -iu x" * n + " true", 640)

    def test_a_script_with_many_ssh_mentions_is_classified_once(self):
        # each mention asks whether the script starts ssh; the script is classified once per call, so the line costs
        # about the script itself twice (the script alone grows with the square of its mentions on a88db597 already)
        n = 200
        script = "echo ok; " + "echo ssh; " * n
        alone, nested = cpu_best(kind, script), cpu_best(kind, "bash -c 'echo ok\n" + "echo ssh; " * n + "'")
        self.assertLess(nested, 4 * alone + SLACK, f"{alone * 1000:.1f} ms, then {nested * 1000:.1f} ms")

    def test_many_quoted_pieces_with_line_breaks_grow_linearly(self):
        # the words of a part and the word starts are read once for all its quotes
        self._linear(lambda n: "ssh web9.example uptime; bash -c 'x' " + "'a\nb' " * n, 1120)


if __name__ == "__main__":
    unittest.main()
