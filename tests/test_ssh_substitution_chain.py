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
            kind("echo " + "$(a) ssh " * 200 + "ssh h uptime")
        finally:
            ssh_consent._outer_at = real
        self.assertLess(steps[0], 3 * 200, f"{steps[0]} steps")
        self.assertEqual(ssh_consent._WALKS, {})     # the walks of one call hold its parts; the call ends them

    def test_a_substitution_chain_grows_linearly(self):
        small, whole = (cpu_per_call(kind, "echo " + "$(a) " * 200 + "ssh h uptime"),
                        cpu_best(kind, "echo " + "$(a) " * 1600 + "ssh h uptime"))
        self.assertLess(whole, 16 * small + SLACK, f"{small * 1000:.1f} ms, then {whole * 1000:.1f} ms")

    def test_a_recursion_error_in_the_first_view_asks(self):
        # a stack too small for the first view (a line with no line break has no second view): unknown with a reason,
        # not the hook's internal error
        line, old = "eval " * 40 + "ssh h rm x", sys.getrecursionlimit()
        f, depth = sys._getframe(), 0
        while f:
            f, depth = f.f_back, depth + 1
        sys.setrecursionlimit(depth + 80)
        try:
            got = ssh_consent.classify(line, parse)
        finally:
            sys.setrecursionlimit(old)
        self.assertEqual(got.kind, "unknown")
        self.assertIn("too deep to read", got.why)


if __name__ == "__main__":
    unittest.main()
