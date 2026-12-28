"""#298 and #296: C21 reads the mentions of ssh in a line, a loop over a host list and the assignments before a write
target in linear time. Before, each mention read the part or the line up to it again (`echo ssh ssh … ; ssh h uptime`
took 6.5 s at 8 KB), a loop built each pass with a copy of the body per reference and host, and each part looked up
its assignments with a scan of the line. Synthetic text, classified only, never run."""
import os
import random
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401

from _timing import assert_linear  # noqa: E402
from maisecrets import ssh_consent, ssh_line  # noqa: E402
from maisecrets.shell_commands import _parse_for_consent as parse  # noqa: E402

HOSTS = " ".join(f"w{i}" for i in range(32))
SHAPES = {    # name: (the command for n, n of the large case, the verdict)
    "mention": (lambda n: "echo " + "ssh " * n + "; ssh h uptime", 2000, "read"),
    "single quotes": (lambda n: "echo '" + "ssh " * n + "'; ssh h uptime", 2000, "read"),
    "double quotes": (lambda n: "echo \"" + "ssh " * n + "\" > notes.txt; ssh h uptime", 2000, "read"),
    "redirects": (lambda n: "echo " + "ssh " * n + "> a > b; ssh h uptime", 2000, "read"),
    "grep": (lambda n: "grep " + "ssh " * n + "x.txt; ssh h uptime", 2000, "read"),
    "parts": (lambda n: "echo ssh; " * n + "ssh h uptime", 800, "read"),
    "written parts": (lambda n: "echo ssh > a; " * n + "ssh h uptime", 580, "read"),
    "heredoc": (lambda n: "cat > x.txt <<'EOF'\n" + "ssh " * n + "\nEOF\nssh h uptime", 2000, "read"),
    "unquoted heredoc": (lambda n: "cat > x.txt <<EOF\n" + "ssh " * n + "$(date)\nEOF\nssh h uptime", 2000, None),
    "nested shell": (lambda n: "bash -c 'echo " + "ssh " * n + "'; ssh h uptime", 2000, "read"),
    "xargs": (lambda n: "xargs grep " + "ssh " * n + "; ssh h uptime", 2000, "read"),
    "substitution": (lambda n: "echo $(echo " + "ssh " * n + "); ssh h uptime", 2000, "read"),
    "git message": (lambda n: "git commit -m 'x " + "ssh " * n + "'; ssh h uptime", 2000, "read"),
    "paths": (lambda n: "echo " + "a/ssh " * n + "; ssh h uptime", 1300, "read"),
    "pipe chain": (lambda n: "echo ssh " + "| grep x " * n + "; ssh h uptime", 800, None),
    "parts with .ssh": (lambda n: "cat .ssh/x; " * n + "ssh h uptime", 640, None),
    "a quoted word into a long pipe": (lambda n: "echo 'ssh h' " + "|cat " * n + "; ssh h uptime", 1600, None),
    "an alias": (lambda n: "alias go=ssh; echo " + "ssh " * n + "; go h", 2000, None),
    "loop": (lambda n: "for h in " + HOSTS + "; do ssh $h echo " + "$h" * n + "; done", 3900, None),
    "assignments": (lambda n: "".join(f"d{i}=a; " for i in range(n)) + "cat > " + "".join(f"$d{i}/" for i in range(n))
                    + "x.md <<'EOF'\nssh h uptime\nEOF", 512, "none"),
    "assignments of an echo": (lambda n: "".join(f"d{i}=a; " for i in range(n)) + "echo 'ssh h' > "
                               + "".join(f"$d{i}/" for i in range(n)) + "x.txt", 512, "none"),
}


def kind(command: str) -> str:
    return ssh_consent.classify(command, parse).kind


class MentionsLinear(unittest.TestCase):
    def test_each_shape_is_read_in_linear_time(self):
        for name, (make, n, verdict) in SHAPES.items():
            with self.subTest(name):
                if verdict:
                    self.assertEqual(kind(make(64)), verdict)
                assert_linear(self, kind, make, n)

    def test_a_loop_over_the_host_list_still_reads_each_pass(self):
        self.assertEqual(kind("for h in w1 w2; do ssh $h uptime; done"), "read")
        self.assertEqual(kind("for h in w1 w2; do ssh $h 'rm -rf /'; done"), "deny")
        self.assertEqual(kind("for h in w1 w2; do ssh \\$h uptime; done"), "unknown")


class ReadBack(unittest.TestCase):
    """Each check that read the text up to a word with a pattern now reads back from the word through tables of the
    line. Random text over the characters the patterns test gives the same answer as the pattern."""

    def test_the_url_word_and_the_option_value_equal_the_patterns(self):
        pieces = ["-", "--", "-m", "--message", "-a_b", "=", " ", "\t", "\n", "'", "\"", "a", "://", ":/", "/", "x_",
                  "é", "ssh"]
        rnd = random.Random(2981)
        for _ in range(30000):               # 3347 url words, 127 option values, 64 messages are True
            command = "".join(rnd.choice(pieces) for _ in range(rnd.randint(1, 10)))
            s = rnd.randint(0, len(command))
            pos = rnd.randint(s, len(command))
            self.assertEqual(ssh_line._url_word(command, pos),
                             "://" in re.split(r"[\s'\"]", command[:pos])[-1], (command, pos))
            self.assertEqual(ssh_line._option_value(command, pos),
                             bool(re.search(r"(?:^|\s)-{1,2}[\w-]+=['\"]?$", command[:pos])), (command, pos))
            self.assertEqual(ssh_line._in_message(command, s, pos), bool(re.search(
                r"(?:^|\s)(?:-m|--message)[=\s]*['\"][^'\"]*$", command[s:pos])), (command, s, pos))
            last = re.search(r"(?<!\S)(\S+)\s+$", command[s:pos])
            self.assertEqual(ssh_line._last_word(command, s, pos), last.group(1) if last else "", (command, s, pos))

    def test_the_program_option_equals_the_pattern(self):
        """_program_option(command, s, pos) reads back from pos; the pattern before #298 searched command[s:pos]."""
        pieces = ["--exec", "--pre", "-x", "-I", "--a-filter", "--compress-prog9", "--execx", "x-I", "=", " ", "  ",
                  "\t", "\n", "'", "\"", "a", "/", ".", "~", "-", "ssh", "b/", "é"]
        rnd = random.Random(298)
        for _ in range(20000):               # 77 are True
            command = "".join(rnd.choice(pieces) for _ in range(rnd.randint(1, 12)))
            s = rnd.randint(0, len(command))
            pos = rnd.randint(s, len(command))
            want = bool(ssh_line._PROGRAM_OPTION.search(command[s:pos]))
            self.assertEqual(ssh_line._program_option(command, s, pos), want, (command, s, pos))


if __name__ == "__main__":
    unittest.main()
