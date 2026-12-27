"""#289: a long chain of command substitutions before ssh (echo $(a) $(a) … ssh h uptime). The walk back over the
substitutions was a recursion of one level per substitution: a RecursionError from about 1000 of them (6 KB), which the
hook turned into "an internal error". It is a walk now, and a RecursionError that is left gives unknown with a reason.
Synthetic text, classified only, never run."""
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


class SubstitutionChainTests(unittest.TestCase):
    def test_a_long_substitution_chain_keeps_its_verdict_and_does_not_crash(self):
        # none at 800 substitutions (4 KB) on d528841c, RecursionError at 1200 and 1600: ssh is an argument of echo
        for n in (800, 1200, 1600):
            with self.subTest(n=n):
                self.assertEqual(kind("echo " + "$(a) " * n + "ssh h uptime"), "none")
        for command, want in (("echo " + "$(a) b " * 1150 + "ssh h uptime", "none"),     # words between
                              ("echo " + "$(a) \\\n" * 1100 + "ssh h uptime", "none"),   # joined lines
                              ("echo " + "$(a) " * 1600 + "ssh h uptime | sh", "unknown"),
                              ("echo " + "$(a) " * 1600 + "\nssh h rm x", "unknown")):
            with self.subTest(command[-20:]):
                self.assertLess(len(command), ssh_consent.MAX_READ)
                self.assertEqual(kind(command), want)

    def test_a_substitution_chain_in_a_sh_c_script_is_read(self):
        # the script view: a RecursionError there gave unknown on d528841c; 4 KB of the same script gave none
        self.assertEqual(kind("bash -c 'true\necho " + "$(a) " * 1600 + "ssh h uptime'"), "none")
        self.assertEqual(kind("bash -c 'true\necho " + "$(a) " * 1600 + "ssh h uptime | sh'"), "unknown")

    def test_the_walk_reads_each_part_a_bounded_number_of_times(self):
        # each step of the recursion looked for its outer part from the first part: the reads grew with the square
        count = [0]

        class Counted(dict):
            def __getitem__(self, key):
                count[0] += 1
                return dict.__getitem__(self, key)

        def counted(text):
            segs, ctxs = parse(text)
            return [Counted(sg) for sg in segs], ctxs

        reads = {}
        for n in (300, 600):
            count[0] = 0
            ssh_consent.classify("echo " + "$(a) " * n + "ssh h uptime", counted)
            reads[n] = count[0]
        self.assertLess(reads[600], 2.5 * reads[300], f"{reads[300]} reads, then {reads[600]}")

    def test_each_ssh_word_of_a_chain_shares_the_steps_of_the_walk(self):
        # echo $(a) ssh $(a) ssh …: each ssh word walked back to echo; 112 s at 8 KB on d528841c
        steps, real = [0], ssh_consent._outer_at

        def counted(*args):
            steps[0] += 1
            return real(*args)

        ssh_consent._outer_at = counted
        try:
            got = kind("echo " + "$(a) ssh " * 200 + "ssh h uptime")
        finally:
            ssh_consent._outer_at = real
        self.assertEqual(got, "none")
        self.assertTrue(200 <= steps[0] < 3 * 200, f"{steps[0]} steps")
        self.assertEqual(ssh_consent._WALKS, {})     # the walks of one call hold its parts; the call ends them

    def test_a_substitution_chain_grows_linearly(self):
        small, whole = (cpu_per_call(kind, "echo " + "$(a) " * 200 + "ssh h uptime"),
                        cpu_best(kind, "echo " + "$(a) " * 1600 + "ssh h uptime"))
        self.assertLess(whole, 16 * small + SLACK, f"{small * 1000:.1f} ms, then {whole * 1000:.1f} ms")

    def test_a_recursion_error_in_the_first_view_asks_or_denies(self):
        # a RecursionError inside the first view (a line with no line break has no second view, and no nesting, so
        # not the _NEST_MAX path): unknown with a reason, not the hook's internal error; a deny pattern still denies
        real = ssh_consent._fixed_host_loop

        def deep(*args):
            raise RecursionError("maximum recursion depth exceeded")

        ssh_consent._fixed_host_loop = deep
        try:
            plain = ssh_consent.classify("ssh h rm x", parse)
            denied = ssh_consent.classify("ssh h mkfs /dev/sda", parse)
        finally:
            ssh_consent._fixed_host_loop = real
        self.assertEqual((plain.kind, plain.why), ("unknown", ssh_consent._DEEP_WHY))
        self.assertEqual(denied.kind, "deny")
        self.assertEqual(kind("ssh h mkfs /dev/sda"), "deny")      # the same as without the error

    def test_a_recursion_error_denies_a_deny_of_the_joined_line_and_of_the_script_view(self):
        def raises(*args):
            raise RecursionError("maximum recursion depth exceeded")

        real_loop, real_joined = ssh_consent._fixed_host_loop, ssh_consent._with_joined
        ssh_consent._fixed_host_loop = raises
        try:
            # the deny shows only with the backslash-newline removed, as _with_joined reads the line
            joined = ssh_consent.classify("ssh h mk\\\nfs /dev/sda", parse)
        finally:
            ssh_consent._fixed_host_loop = real_loop

        def second_view_raises(*args):
            if ssh_consent._SHELL_VIEW:
                raise RecursionError("maximum recursion depth exceeded")
            return real_joined(*args)

        line = "echo 'mkfs /dev/sda'; bash -c 'true\nssh h uptime'"
        first = kind(line)                                    # the echo text is data: no deny without the error
        ssh_consent._with_joined = second_view_raises
        try:
            script = ssh_consent.classify(line, parse)
        finally:
            ssh_consent._with_joined = real_joined
        self.assertEqual(joined.kind, "deny")
        self.assertNotEqual(first, "deny")
        self.assertEqual(script.kind, "deny")

    def test_a_substitution_as_command_word_is_no_quiet_outer_command(self):
        # $(x) echo $(y) ssh …: x prints the program and the rest are its arguments. unknown on next a88db597 and
        # 1f84abea with a line break, none on c17d58d3; the ; and the continued forms were none on next and ask now
        for line in ("true a\n$(true) echo $(true) ssh h uptime", "true a\n$(true) echo $(true) ssh h rm -r x",
                     "true a\n$(b) printf %s $(c) ssh h rm -r x", "ls\n$(x) echo $(y) scp a h:/etc/b",
                     "true a; $(true) echo $(true) ssh h uptime", "true a\n \\\n$(true) echo $(true) ssh h rm -r x",
                     "true a; \\\n$(true) echo $(true) ssh h rm -r x", "$(true) echo $(true) ssh h uptime"):
            with self.subTest(line):
                self.assertEqual(kind(line), "unknown")
        # an assignment, then the command: echo runs and ssh is its argument (none on every tree)
        self.assertEqual(kind("true a\nx=$(true) echo $(true) ssh h rm -r x"), "none")

    def test_a_line_break_before_a_substitution_ends_the_command_as_semicolon_does(self):
        # #291: the blank run before $( skipped the line break, so `$(true) ssh …` on a new line was an argument of
        # echo (none on 1f84abea); with ; it asked
        for tail in ("$(true) ssh h rm -r x", "$(true) scp x h:/etc/y", "$(true) ssh -R 80:x:80 h"):
            for head in ("echo a", "printf a"):
                with self.subTest(head + " " + tail):
                    semi = kind(head + "; " + tail)
                    self.assertNotEqual(semi, "none")
                    self.assertEqual(kind(head + "\n" + tail), semi)
                    self.assertEqual(kind(head + "\n  " + tail), semi)
                    self.assertEqual(kind(head + "\n \\\n" + tail), semi)            # a continued blank line
                    # a backslash continues the line: the same words as with a blank
                    self.assertEqual(kind(head + " \\\n" + tail), kind(head + " " + tail))

    def test_the_walk_table_edges(self):
        # the walk itself, not a verdict. `echo $(a)$(b) ssh`: the opener of $(b) follows the part `a` (end + 1)
        def walk(line, k):
            segs = parse(line)[0]
            got = ssh_consent._continues_args(line, segs, k)
            return None if got is None else segs.index(got)
        self.assertEqual(walk("echo $(a)$(b) ssh h", 4), 1)
        # `echo a))$(b) ssh`: no part ends right before the opener; the part that starts at the opener is no outer part
        self.assertIsNone(walk("echo a))$(b) ssh h", 3))
        # `echo $(a) $(b) ssh`: back to the first part, echo, not the nearer ` $`
        self.assertEqual(walk("echo $(a) $(b) ssh h", 4), 0)
        # a continued line before a command-word substitution is blank: the walk goes on to the ; and gives no outer
        # part (without the skip it gave the `$` part; the verdict is the same, as that part is no text command)
        for sep in ("; \\\n", "\n \\\n"):
            with self.subTest(sep=sep):
                self.assertIsNone(walk("true a" + sep + "$(true) echo $(true) ssh h", 5))


if __name__ == "__main__":
    unittest.main()
