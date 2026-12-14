"""scripts/run_tests_parallel.py: one process per test file, one log, the exit of the whole suite."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNNER = ROOT / "scripts" / "run_tests_parallel.py"


def run_in(files: dict, *extra: str) -> subprocess.CompletedProcess:
    with tempfile.TemporaryDirectory() as d:
        Path(d, "tests").mkdir()
        for name, body in files.items():
            Path(d, "tests", name).write_text(textwrap.dedent(body), encoding="utf-8")
        return subprocess.run([sys.executable, str(RUNNER), "-j", "2", *extra], cwd=d, capture_output=True, text=True,
                              timeout=120)


class ParallelRunnerTests(unittest.TestCase):
    def test_a_file_that_prints_an_inner_summary_counts_its_own(self):
        # test_guard runs unittest in a child, whose "Ran 0 tests" came first: the runner took it for the file's
        # own and failed a green file on Windows (2026-11-01)
        p = run_in({"test_inner.py": """\
            import unittest
            class T(unittest.TestCase):
                def test_prints_a_child_summary(self):
                    import sys
                    sys.stderr.write("\\nRan 0 tests in 0.000s\\n\\nNO TESTS RAN\\n")   # before the file's own
                    print("Ran 0 tests in 0.000s")                                # stdout: after it
            """})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("Ran 1 tests\nOK", p.stdout)

    def test_a_red_test_a_crash_and_a_file_without_tests_each_fail_the_run(self):
        for name, body in (("test_red.py", "import unittest\nclass T(unittest.TestCase):\n"
                                           "    def test_x(self):\n        self.fail('no')\n"),
                           ("test_crash.py", "raise ImportError('broken')\n"),
                           ("test_empty.py", "import unittest\n")):
            with self.subTest(name=name):
                p = run_in({name: body, "test_ok.py": "import unittest\nclass T(unittest.TestCase):\n"
                                                        "    def test_y(self):\n        pass\n"})
                self.assertEqual(p.returncode, 1, p.stdout)
                self.assertIn("FAILED: " + name[:-3], p.stdout)

    def test_shards_run_every_file_once_including_an_unmeasured_file(self):
        names = ["test_cli_matrix", "test_sref_client", "test_a_new_file", "test_other"]
        files = {f"{name}.py": f"import unittest\nclass T(unittest.TestCase):\n"
                               f"    def test_{name}(self):\n        pass\n" for name in names}
        outputs = []
        for shard in (1, 2, 3):
            p = run_in(files, "--shard", str(shard), "--shards", "3")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            outputs.append(p.stdout)
        for name in names:
            self.assertEqual(sum(f"test_{name} ({name}.T" in output for output in outputs), 1)
        p = run_in(files, "--shard", "4", "--shards", "3")
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
    def test_the_serial_file_finishes_before_the_others_and_counts_once(self):
        p = run_in({"test_z_measure.py": """\
            import unittest
            from pathlib import Path
            class T(unittest.TestCase):
                def test_measure(self):
                    marker = Path("measure-done")
                    self.assertFalse(marker.exists())
                    marker.touch()
            """, "test_a_other.py": """\
            import unittest
            from pathlib import Path
            class T(unittest.TestCase):
                def test_starts_after_measure(self):
                    self.assertTrue(Path("measure-done").exists())
            """}, "--serial-first", "test_z_measure")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("Ran 2 tests\nOK", p.stdout)

    def test_only_the_shard_with_the_serial_file_runs_it_alone(self):
        files = {f"{name}.py": "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): pass\n"
                 for name in ("test_a", "test_b")}
        outputs = [run_in(files, "--shard", str(shard), "--shards", "2", "--serial-first", "test_a")
                   for shard in (1, 2)]
        for p in outputs:
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("Ran 1 tests\nOK", p.stdout)
        self.assertIn("running test_a alone", outputs[0].stderr)
        self.assertNotIn("running test_a alone", outputs[1].stderr)

    def test_a_file_that_hangs_fails_with_its_stack_and_the_run_ends(self):
        # a unit job hung 50 min without a line on 2026-11-24: the hang now names its file and line
        p = run_in({"test_hang.py": """\
            import threading, unittest
            class T(unittest.TestCase):
                def test_waits_forever(self):
                    threading.Event().wait()
            """, "test_ok.py": "import unittest\nclass T(unittest.TestCase):\n    def test_y(self):\n        pass\n"},
            "--file-timeout", "3")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("FAILED: test_hang", p.stdout)
        # the file's own stack dump ended it, and the stack names the line that waited
        self.assertIn("Timeout (0:00:03)!", p.stdout)
        self.assertIn('line 4 in test_waits_forever', p.stdout)
        self.assertRegex(p.stderr, r"\d+/2 test_ok \d+ s\n")    # the progress line of a finished file


if __name__ == "__main__":
    unittest.main()
