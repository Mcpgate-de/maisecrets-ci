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


if __name__ == "__main__":
    unittest.main()
