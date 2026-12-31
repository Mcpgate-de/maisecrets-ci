"""The scope of a merge request into next (scripts/mr_scope.py and the rules of .gitlab-ci.yml): measurement results
and the format-watch snapshot alone run baseline_only, and every other path, .gitlab-ci.yml included, runs every test
job. A path set that the rules let past the suites but that is not of the class results turns the guard red, and so
does a symlink, a submodule, an unknown file type or a binary that is no gzip.

Run: python3 -m unittest tests.test_mr_scope -v
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import mr_scope as S  # noqa: E402

CI = (ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8")
RUN = "tests.test_mr_scope"

RESULT = "bench/results/2026-11-19-v3-0.9.18/measured.json"
SNAPSHOT = "docs/format-watch.txt"
CODE = "maisecrets/hooks.py"
DOC = "docs/USING.md"
GZ = b"\x1f\x8b\x08\x00"


def tracked() -> list[str]:
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, text=True).stdout
    return [n for n in out.split("\0") if n]


def listed(anchor: str, indent: str) -> list[str]:
    """The quoted patterns of a YAML list that starts after `anchor`."""
    rest = CI[CI.index(anchor) + len(anchor):].splitlines()[1:]
    out = []
    for line in rest:
        if not line.startswith(indent + "- "):
            break
        out.append(line[len(indent) + 2:].strip().strip("'"))
    return out


class ClassifyTests(unittest.TestCase):
    def test_measurement_results_and_the_snapshot_are_results(self):
        for paths in ([RESULT], ["bench/HOLDOUT-LOG.md", "docs/coverage.json"], [SNAPSHOT, "docs/format-watch-fp.txt"],
                      [RESULT, SNAPSHOT], ["bench/results/2026-11-04-json-0.8.19/summary.json"],
                      ["bench/results/2026-10-19-v0.6.39.md"]):
            with self.subTest(paths=paths):
                self.assertEqual(S.classify(paths), "results")

    def test_every_other_path_set_is_code(self):
        for paths in ([], [".gitlab-ci.yml"], [".gitlab-ci.yml", "docs/REPO-STANDARDS.md"], [DOC], [CODE],
                      [RESULT, CODE], [RESULT, ".gitlab-ci.yml"], ["bench/run.py"], ["bench/results"],
                      ["docs/coverage.json.bak"], ["docs/format-watch.txt/x"], ["new-top-level-file"],
                      ["bench/results/../maisecrets/core.py"], ["bench/results/./x"], ["/bench/results/x"],
                      ["bench/results//x"], ["bench\\results\\x"]):
            with self.subTest(paths=paths):
                self.assertEqual(S.classify(paths), "code")


class RefusedTests(unittest.TestCase):
    """The guard reads more than the names: the mode, the file type and whether git sees a binary."""

    def test_the_entries_of_a_baseline_pass(self):
        run = "bench/results/2026-11-19-v3-0.9.18/"
        ok = [S.Entry(run + "measured.json.gz", "100644", True, GZ), S.Entry(run + "a.json.log", "100644", False),
              S.Entry(run + "summary.json", "100644", False), S.Entry(run + "cases.jsonl", "100644", False),
              S.Entry(run + "README.md", "100644", False), S.Entry(run + "trees.txt", "100644", False),
              S.Entry(run + "SHA256SUMS", "100644", False), S.Entry("bench/HOLDOUT-LOG.md", "100644", False),
              S.Entry("docs/coverage.json", "100644", False), S.Entry(SNAPSHOT, "100644", False),
              S.Entry("bench/results/2026-01-01-v3-0.0.1/old.csv", "000000", False)]
        self.assertEqual(S.refused(ok), [])

    def test_a_symlink_a_submodule_an_unknown_type_and_a_binary_are_refused(self):
        run = "bench/results/2026-11-19-v3-0.9.18/"
        bad = [S.Entry(run + "link.json", "120000", False), S.Entry(run + "sub", "160000", False),
               S.Entry(run + "run.json", "100755", False), S.Entry(run + "tool.py", "100644", False),
               S.Entry(run + "table.csv", "100644", False), S.Entry(run + "x.json", "100644", True, b"MZ\0\0"),
               S.Entry(run + "fake.json.gz", "100644", True, b"PK\x03\x04"),
               # text that git does not call binary, under a gzip name
               S.Entry(run + "text.json.gz", "100644", False, b"not "), S.Entry(run + "empty.json.gz", "100644", False),
               S.Entry("docs/coverage.json", "100644", True, b"\0\0"), S.Entry(CODE, "100644", False),
               S.Entry(".gitlab-ci.yml", "100644", False)]
        got = S.refused(bad)
        self.assertEqual(len(got), len(bad), got)

class CheckTests(unittest.TestCase):
    """The guard of baseline_only on the diff BASE..HEAD of a real repository: modes and binaries from git."""

    def test_the_guard_passes_results_and_refuses_the_rest(self):
        with tempfile.TemporaryDirectory() as tmp:
            def git(*args, check=True):
                return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                                       "-c", "core.symlinks=true", *args], cwd=tmp, capture_output=True,
                                      text=True, check=check).stdout.strip()

            def commit(msg):
                # plumbing: a commit hook of the machine has no say in a test repository
                git("add", "-A")
                parent = ["-p", git("rev-parse", "HEAD")] if git("rev-parse", "--verify", "-q", "HEAD^{commit}",
                                                                 check=False) else []
                git("update-ref", "HEAD", git("commit-tree", git("write-tree"), *parent, "-m", msg))

            def check(base):
                return subprocess.run([sys.executable, str(ROOT / "scripts" / "mr_scope.py"), "check", base],
                                      cwd=tmp, capture_output=True, text=True)

            def write(rel, data: bytes):
                (Path(tmp) / rel).parent.mkdir(parents=True, exist_ok=True)
                (Path(tmp) / rel).write_bytes(data)

            git("init", "-q")
            write(RESULT, b"a\n")
            write(CODE, b"a\n")
            commit("base")
            base = git("rev-parse", "HEAD")
            self.assertEqual(check(base).returncode, 1, "no change is no class")
            write(RESULT, b"b\n")
            write("bench/results/2026-11-19-v3-0.9.18/measured.json.gz", GZ + b"\0\0data")
            # the magic bytes and no NUL byte: git calls it text, and the guard reads its head all the same
            write("bench/results/2026-11-19-v3-0.9.18/small.json.gz", b"\x1f\x8b\x08\x08abc")
            commit("result")
            done = check(base)
            self.assertEqual(done.returncode, 0, done.stdout)
            step = git("rev-parse", "HEAD")
            for rel, data, why in (("bench/results/2026-11-19-v3-0.9.18/x.json", b"MZ\0\0\0", "binary"),
                                   ("bench/results/2026-11-19-v3-0.9.18/t.json.gz", b"not gzip text\n", "magic"),
                                   (".gitlab-ci.yml", b"b\n", "no measurement result")):
                write(rel, data)
                commit(rel)
                done = check(base)
                self.assertEqual(done.returncode, 1, rel)
                self.assertIn(why, done.stdout)
                git("rm", "-q", rel)
                commit("undo")
            # a symlink, by its mode in the index: no file system needs to make one
            blob = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=tmp, input="../../maisecrets",
                                  capture_output=True, text=True, check=True).stdout.strip()
            git("update-index", "--add", "--cacheinfo", f"120000,{blob},bench/results/2026-11-19-v3-0.9.18/l.json")
            git("update-ref", "HEAD", git("commit-tree", git("write-tree"), "-p", step, "-m", "link"))
            done = check(base)
            self.assertEqual(done.returncode, 1)
            self.assertIn("mode 120000", done.stdout)


class GlobTests(unittest.TestCase):
    def test_the_matcher_follows_gitlab(self):
        # File.fnmatch? with FNM_PATHNAME | FNM_DOTMATCH | FNM_EXTGLOB
        self.assertTrue(S.glob_match("docs/**/*", "docs/a.md"))
        self.assertTrue(S.glob_match("docs/**/*", "docs/a/b.md"))
        self.assertFalse(S.glob_match("docs/*", "docs/a/b.md"))
        self.assertTrue(S.glob_match("*", ".gitignore"))
        self.assertTrue(S.glob_match("{a,b[!x]*}", "by"))
        self.assertFalse(S.glob_match("{a,b[!x]*}", "bx"))
        self.assertFalse(S.glob_match("[!.-]*", "-x"))
        self.assertFalse(S.glob_match("?", "/"))

    def test_the_ci_file_holds_the_generated_patterns(self):
        self.assertEqual(listed(".code_paths: &code_paths", "  "), S.code_globs(),
                         "regenerate: python3 scripts/mr_scope.py globs")
        job = CI[CI.index("\nwindows_macos:"):]
        bench = [line.strip()[2:].strip("'") for line in job[:job.index("\n  variables:")].splitlines()
                 if line.strip().startswith("- 'bench/")]
        # without the third: a folder named like a light file names no file of the tree
        self.assertEqual(bench, [g for g in S.code_globs() if g.startswith("bench/")][:2])

    def test_the_patterns_match_exactly_the_paths_outside_the_light_files(self):
        odd = ["bench/resultsX/a", "bench/result", "bench/Hx", "bench/HOLDOUT-LOG.md.bak", "docs/coverage.jsonx",
               "docs/c", "docs/format-watch", "docs/sub/x", ".gitlab-ci.yml", "bench", "docs", "x", "b", "benchx/y",
               "docs2/y", "bench/results", "docs/coverage.json/a", "bench/HOLDOUT-LOG.md/a", "docs/REPO-STANDARDS.md",
               "docs/format-watch-fp.txt.orig"]
        globs = S.code_globs()
        paths = tracked() + odd
        self.assertGreater(len(paths), 1000, "the premise: the tree")
        for p in paths:
            self.assertEqual(any(S.glob_match(g, p) for g in globs), not S.is_result(p), p)


def _if(expr: str, env: dict) -> bool:
    """The forms of GitLab rules:if that the test jobs use: ||, &&, parentheses, ==, !=, =~, !~, a bare variable, and
    == or != between two variables."""
    def regex(m: re.Match) -> str:
        return str(bool(re.search(m[3].replace("\\/", "/"), env.get(m[1], ""))) == (m[2] == "=~"))

    def compare(m: re.Match) -> str:
        return str((env.get(m[1], "") == m[3]) == (m[2] == "=="))

    out = re.sub(r"\$(\w+)\s*(=~|!~)\s*/((?:[^/\\]|\\.)*)/", regex, expr)
    out = re.sub(r"\$(\w+)\s*(==|!=)\s*\$(\w+)",
                 lambda m: str((env.get(m[1], "") == env.get(m[3], "")) == (m[2] == "==")), out)
    out = re.sub(r'\$(\w+)\s*(==|!=)\s*"([^"]*)"', compare, out)
    out = re.sub(r"\$(\w+)", lambda m: str(bool(env.get(m[1]))), out)
    out = out.replace("&&", " and ").replace("||", " or ")
    if not re.fullmatch(r"[\s()]*(?:(?:True|False|and|or)[\s()]*)+", out):
        raise AssertionError(f"the test does not know this rule: {expr}")
    return bool(eval(out))  # noqa: S307 - only True, False, and, or and parentheses are left


class RuleTests(unittest.TestCase):
    """The test jobs that a pipeline creates, from the rules of .gitlab-ci.yml as GitLab reads them."""

    @classmethod
    def setUpClass(cls):
        try:
            import yaml
        except ImportError:
            raise unittest.SkipTest("PyYAML is not installed (CI installs PyYAML)")
        cls.doc = yaml.safe_load(CI)

    def _get(self, name: str, key: str):
        job = self.doc[name]
        if key in job:
            return job[key]
        parent = job.get("extends")
        return self._get(parent, key) if parent else None

    def jobs(self, env: dict, paths: list[str]) -> set[str]:
        out = set()
        for name, job in self.doc.items():
            if not isinstance(job, dict) or name.startswith(".") or self._get(name, "stage") != "test":
                continue
            for rule in self._get(name, "rules") or []:
                if "if" in rule and not _if(rule["if"], env):
                    continue
                if "changes" in rule:
                    globs = rule["changes"]["paths"] if isinstance(rule["changes"], dict) else rule["changes"]
                    if not any(S.glob_match(g, p) for g in globs for p in paths):
                        continue
                if rule.get("when", "on_success") != "never":
                    out.add(name)
                break
        return out

    def mr(self, paths: list[str], target="next", source="feat/x", labels="", fork=False) -> set[str]:
        return self.jobs({"CI_PIPELINE_SOURCE": "merge_request_event", "CI_MERGE_REQUEST_TARGET_BRANCH_NAME": target,
                          "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME": source, "CI_MERGE_REQUEST_LABELS": labels,
                          "CI_MERGE_REQUEST_PROJECT_ID": "100", "CI_PROJECT_ID": "200" if fork else "100",
                          "CI_MERGE_REQUEST_SOURCE_PROJECT_ID": "200" if fork else "100"}, paths)

    SUITES = {"unit", "unit_python39"}
    LONG = SUITES | {"beliefs_can_fail_replay", "harness_claude", "harness_codex", "windows_macos",
                     "unit_free_threaded"}

    def test_results_and_the_snapshot_run_baseline_only(self):
        for paths in ([RESULT], [SNAPSHOT], ["bench/HOLDOUT-LOG.md", "docs/coverage.json", RESULT]):
            with self.subTest(paths=paths):
                self.assertEqual(self.mr(paths), {"baseline_only"})

    def test_the_ci_file_runs_every_test_job(self):
        # it holds the commands of every gate and the pinned versions the harnesses test
        self.assertEqual(self.mr([".gitlab-ci.yml"]), self.LONG)
        self.assertEqual(self.mr([".gitlab-ci.yml", RESULT]), self.LONG)

    def test_documentation_alone_runs_the_suites_as_before(self):
        for paths in ([DOC], ["docs/REPO-STANDARDS.md"], ["docs/REPO-STANDARDS.md", RESULT]):
            with self.subTest(paths=paths):
                self.assertEqual(self.mr(paths), self.SUITES)

    def test_code_runs_every_test_job(self):
        self.assertEqual(self.mr([CODE]), self.LONG)
        self.assertEqual(self.mr(["bench/run.py", RESULT]), self.SUITES | {"windows_macos"})

    def test_no_path_set_skips_the_suites_without_the_guard(self):
        reps = [RESULT, SNAPSHOT, ".gitlab-ci.yml", "docs/REPO-STANDARDS.md", DOC, CODE, "bench/run.py",
                "new-top-level-file", ".github/workflows/ci.yml", "docs/coverage-rules.txt", "bench/HOLDOUT-LOG.md.bak"]
        sets = [[a] for a in reps] + [[a, b] for i, a in enumerate(reps) for b in reps[i + 1:]]
        sets += [[p] for p in tracked()[::7]]
        for paths in sets:
            got, cls = self.mr(paths), S.classify(paths)
            with self.subTest(paths=paths, cls=cls, jobs=sorted(got)):
                if cls == "code":
                    self.assertLessEqual(self.SUITES, got)
                    self.assertNotIn("baseline_only", got)
                else:
                    self.assertEqual(got, {"baseline_only"})

    def test_main_tags_schedules_and_the_release_merge_request_stay_as_they_were(self):
        main = {"CI_PIPELINE_SOURCE": "push", "CI_COMMIT_BRANCH": "main"}
        # main runs no replay of the Python beliefs (#319): the release does not wait for it
        self.assertEqual(self.jobs(main, [CODE]), self.LONG - {"windows_macos", "beliefs_can_fail_replay"})
        self.assertEqual(self.jobs(main, [RESULT]), self.LONG - {"windows_macos", "beliefs_can_fail_replay"})
        # a version tag runs the full replay once, and nothing else of the test stage
        self.assertEqual(self.jobs({"CI_PIPELINE_SOURCE": "push", "CI_COMMIT_TAG": "v1.2.3"}, [CODE]),
                         {"beliefs_can_fail_replay_release"})
        self.assertEqual(self.jobs({"CI_PIPELINE_SOURCE": "push", "CI_COMMIT_TAG": "v1.2.3-rc1"}, [CODE]), set())
        self.assertEqual(self.jobs({"CI_PIPELINE_SOURCE": "schedule"}, [CODE]), set())
        # the schedule nightly-replay replays nothing since #319
        self.assertEqual(self.jobs({"CI_PIPELINE_SOURCE": "schedule", "MAISECRETS_SCHEDULE": "nightly-replay",
                                    "NIGHTLY_REPLAY": "true"}, [CODE]), set())
        self.assertEqual(self.mr([CODE, RESULT, ".gitlab-ci.yml"], target="main", source="next"), {"windows_macos"})
        # a branch "next" of a fork is no release merge request (Gate A, #319): every job, the replay included
        self.assertEqual(self.mr([CODE], target="main", source="next", fork=True), self.LONG)
        # a hotfix into main: every job
        self.assertEqual(self.mr([".gitlab-ci.yml"], target="main", source="fix/x"), self.LONG)
        self.assertEqual(self.mr([RESULT], target="main", source="fix/x"), self.SUITES | {"windows_macos"})

    def test_the_full_replay_runs_once_per_release_and_blocks_nothing(self):
        # #319: the replay of a merge request is the selection, also for a change of this file; the full replay runs in
        # the tag pipeline, allowed to fail, and one replay runs at a time across the pipelines (#317)
        names = {n for n, job in self.doc.items() if isinstance(job, dict) and not n.startswith(".")
                 and "replay_can_fail.py" in str(self._get(n, "script")) and "--mod" not in str(self._get(n, "script"))}
        self.assertEqual(names, {"beliefs_can_fail_replay", "beliefs_can_fail_replay_release"})
        for name in names:
            with self.subTest(name):
                self.assertEqual(self._get(name, "resource_group"), "beliefs-replay")
        release = "beliefs_can_fail_replay_release"
        # only a verified failed belief (exit 4) is a warning; a crash, a replay that did not finish (exit 3) or a setup
        # that failed (pip's own exit 1, in before_script, outside the mapping of the script) is red
        self.assertEqual(self._get(release, "allow_failure"), {"exit_codes": [4]})
        self.assertIn("pip install", str(self._get(release, "before_script")))
        self.assertNotIn("pip install", str(self.doc[release].get("script")))
        # it waits for verify_release alone: nothing it needs may hold the release or wait for a test job
        self.assertEqual(self._get(release, "needs"), ["verify_release"])
        self.assertNotIn("--changed-since", str(self._get(release, "script")))
        self.assertIn("replay-summary.txt", self._get(release, "artifacts")["paths"])
        self.assertEqual(self._get(release, "artifacts").get("when"), "always")
        self.assertIsNone(self._get("beliefs_can_fail_replay", "allow_failure"), "a merge request's replay blocks")
        # nothing waits for a replay: not the release, not the mirror, not any job of the tag pipeline
        for name, job in self.doc.items():
            needs = job.get("needs") if isinstance(job, dict) else None
            text = str(needs or "")
            with self.subTest(needs_of=name):
                self.assertNotIn("beliefs_can_fail_replay", text)
        # a merge request into next that changes this file or the replay runs the selection, not every belief
        script = "\n".join(self._get("beliefs_can_fail_replay", "script"))
        job = CI[CI.index("\nbeliefs_can_fail_replay:"):CI.index("\nbeliefs_can_fail_replay_release:")]
        self.assertIn("*replay_selection", job)
        self.assertIn("$SELECT", script)
        import replay_select
        belief = {"belief": "x", "control": "C9", "runner": ["tests/test_x.py::T::t"],
                  "proof": {"file": "maisecrets/x.py"}}
        for path in (".gitlab-ci.yml", "scripts/replay_can_fail.py", "scripts/replay_select.py",
                     "scripts/_run_tests_json.py"):
            with self.subTest(path=path):
                self.assertIn("beliefs_can_fail_replay", self.mr([path]))
                self.assertEqual(replay_select.select([belief], [path], ROOT), ([], {}, ""))

    def test_the_wait_of_the_matrix_has_the_rules_of_the_push_each_one_delayed(self):
        # windows_macos_wait (#122) must run in exactly the pipelines of windows_macos, or a merge request merges
        # without the matrix, or the wait fails for a push that never happened
        push, wait = self._get("windows_macos", "rules"), self._get("windows_macos_wait", "rules")
        self.assertEqual(len(push), len(wait))
        self.assertGreaterEqual(len(push), 5, "the premise: the rules")
        for a, b in zip(push, wait):
            with self.subTest(rule=a.get("if")):
                self.assertEqual(a.get("if"), b.get("if"))
                self.assertEqual(a.get("changes"), b.get("changes"))
                if a.get("when") == "never":
                    self.assertEqual(b.get("when"), "never")
                else:
                    self.assertEqual((b.get("when"), b.get("start_in")), ("delayed", "8 minutes"))
        self.assertEqual(self._get("windows_macos_wait", "needs"), ["windows_macos"])
        # an artifact, not a dotenv report: a pipeline variable outranks a dotenv variable
        self.assertEqual(self._get("windows_macos", "artifacts")["paths"], ["matrix.json"])

    def test_the_wait_of_the_matrix_outlasts_a_slow_macos_runner(self):
        # #310: a GitHub macOS job sometimes waits over 30 minutes for a runner; a failed wait cancels the merge
        # request pipeline (auto_cancel on_job_failure) and its replay. Nominal: 8 minutes of delay and 62 of polling;
        # a runner miss near the end extends the polling by the rerun grace and one more look
        import wait_for_github_checks as W
        polling = int(self._get("windows_macos_wait", "variables")["MATRIX_TIMEOUT_MIN"])
        timeout = self._get("windows_macos_wait", "timeout")
        self.assertRegex(timeout, r"^\d+m$")
        self.assertEqual((polling, timeout), (62, "75m"))
        self.assertGreater(int(timeout[:-1]) * 60, polling * 60 + W.RERUN_GRACE_S + 60,
                           "the job must end after the longest polling, not before it")

    def test_a_baseline_branch_runs_baseline_only_as_before(self):
        for paths in ([RESULT], [CODE], [".gitlab-ci.yml"]):
            with self.subTest(paths=paths):
                self.assertEqual(self.mr(paths, source="chore/baseline-0.9.19"), {"baseline_only"})

    def test_the_guard_uses_the_target_tip_in_a_merged_results_pipeline(self):
        job = CI[CI.index("\nbaseline_only:"):CI.index("\nunit:")]
        self.assertIn('BASE="${CI_MERGE_REQUEST_TARGET_BRANCH_SHA:-$CI_MERGE_REQUEST_DIFF_BASE_SHA}"', job)
        self.assertLess(job.index('git fetch --quiet origin "$BASE"'), job.index('git cat-file -e "$BASE^{commit}"'))
        self.assertLess(job.index('git cat-file -e "$BASE^{commit}"'), job.index('mr_scope.py check "$BASE"'))


@unittest.skipIf(os.name == "nt" or not shutil.which("bash"), "the job script is a bash script of the runner")
class TagReplayScriptTests(unittest.TestCase):
    """The script and after_script of beliefs_can_fail_replay_release, run as the runner runs them (bash -eo
    pipefail), with a stub in place of the replay: the exit code and replay-summary.txt for each way it can end."""

    # the last line of a run whose main() returned (replay_can_fail.FINISHED; tests/test_replay_can_fail.py checks that
    # this file's job script names the same text)
    END = "replay_can_fail: main returned\n"
    GREEN = ("[OK ] a: red under the mutation, green restored\n"
             "2 of 2 beliefs proven; failures: 0 (2 job(s))\n" + END, 0)
    # a parallel run prints a failed belief twice: its result line and a "failed:" line at the end; the line of the
    # mod's beliefs follows the count line, as in the real run
    RED = ("[FAIL] b: the owning tests stayed GREEN\nprogress: 1 of 2 tasks done after 60 s; running: a (green run)\n"
           "[OK ] a: red under the mutation, green restored\nfailed: b: the owning tests stayed GREEN\n"
           "1 of 2 beliefs proven; failures: 1 (2 job(s))\n"
           "3 belief(s) of the mod left to --mod, which needs the claude binary (the harness_claude job)\n" + END, 1)
    RED_2 = "[FAIL] a: the owning tests stayed GREEN\n[FAIL] b: the owning tests stayed GREEN\n" \
            "0 of 2 beliefs proven; failures: 2 (2 job(s))\n" + END
    CRASH = ("[OK ] a: red under the mutation, green restored\nTraceback (most recent call last):\n"
             "RuntimeError: no copy of the tree is left to replay in\n", 1)
    USAGE = ("usage: replay_can_fail.py [-h]\nreplay_can_fail.py: error: unrecognized arguments\n", 2)
    # a count line, but an exit code the replay never gives with one (a kill after the last line)
    KILLED = ("2 of 2 beliefs proven; failures: 0 (2 job(s))\n", 137)
    # a crash after a count line without failures: the exit 1 is no failed belief
    COUNT_THEN_CRASH = ("2 of 2 beliefs proven; failures: 0 (2 job(s))\nTraceback (most recent call last):\n"
                        "OSError: no space left on device\n", 1)
    # a count line without "failures:" is no count line of the replay
    NO_FAILURES = ("2 of 2 beliefs proven\n" + END, 0)
    # two count lines: only the last one counts
    TWO_COUNTS_RED = ("2 of 2 beliefs proven; failures: 0 (2 job(s))\n"
                      "1 of 2 beliefs proven; failures: 1 (2 job(s))\n" + END, 1)
    TWO_COUNTS_GREEN = ("1 of 2 beliefs proven; failures: 1 (2 job(s))\n"
                        "2 of 2 beliefs proven; failures: 0 (2 job(s))\n" + END, 0)

    @classmethod
    def setUpClass(cls):
        try:
            import yaml
        except ImportError:
            raise unittest.SkipTest("PyYAML is not installed (CI installs PyYAML)")
        doc = yaml.safe_load(CI)
        job = doc["beliefs_can_fail_replay_release"]
        cls.script, cls.after = "\n".join(job["script"]), "\n".join(job["after_script"])
        cls.allowed = job["allow_failure"]["exit_codes"]
        cls.setup = "\n".join(doc[job["extends"]]["before_script"])

    def run_job(self, output: str, code: int, script: str | None = None):
        d = Path(tempfile.mkdtemp(prefix="maisecrets-tag-replay-"))
        self.addCleanup(shutil.rmtree, d, True)
        (d / "bin").mkdir()
        (d / "out.txt").write_text(output, encoding="utf-8")
        stub = d / "bin" / "python"
        stub.write_text(f'#!/bin/sh\necho "$@" > "{d}/args.txt"\ncat "{d}/out.txt"\nexit {code}\n', encoding="utf-8")
        stub.chmod(0o755)
        env = {"PATH": f"{d / 'bin'}{os.pathsep}{os.environ.get('PATH', '')}", "CI_COMMIT_TAG": "v1.2.3"}
        r = subprocess.run(["bash", "-eo", "pipefail", "-c", self.script if script is None else script], cwd=d,
                           env=env, capture_output=True, text=True, timeout=60)
        summary = (d / "replay-summary.txt").read_text(encoding="utf-8") if (d / "replay-summary.txt").exists() else ""
        args = (d / "args.txt").read_text(encoding="utf-8") if (d / "args.txt").exists() else ""
        return r, summary, args, d

    def test_a_green_replay_is_complete_and_exits_0(self):
        r, summary, args, _d = self.run_job(*self.GREEN)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(summary, "full replay of v1.2.3: exit 0\nstatus: complete\n"
                                  "2 of 2 beliefs proven; failures: 0 (2 job(s))\n")
        self.assertIn(summary, r.stdout, "the summary goes to the job log")
        self.assertIn("2 of 2 beliefs proven", r.stdout, "the whole log goes to the job log as it runs")
        self.assertEqual(args.split(), ["-u", "scripts/replay_can_fail.py", "--scope-file",
                                        "replay-scope-python.json"])

    def test_a_red_replay_names_each_failed_belief_once_and_exits_4(self):
        r, summary, _args, d = self.run_job(*self.RED)
        self.assertEqual(r.returncode, 4, r.stdout + r.stderr)
        self.assertEqual(summary, "full replay of v1.2.3: exit 1\nstatus: complete-with-failures\n"
                                  "[FAIL] b: the owning tests stayed GREEN\n"
                                  "1 of 2 beliefs proven; failures: 1 (2 job(s))\n")
        self.assertEqual((d / "replay.log").read_text(encoding="utf-8"), self.RED[0])

    def test_a_red_count_line_needs_the_exit_code_1(self):
        # the exit-4 branch checks the exit code too: a kill or another code after a red count line is no verified run
        for code in (0, 2, 137):
            with self.subTest(code=code):
                r, summary, _args, _d = self.run_job(self.RED[0], code)
                self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
                self.assertIn("status: incomplete", summary)

    def test_a_kill_after_a_red_count_line_is_incomplete(self):
        r, summary, _args, _d = self.run_job(self.RED_2, 137)
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertEqual(summary.splitlines()[:2], ["full replay of v1.2.3: exit 137", "status: incomplete"])

    def test_a_complete_outcome_needs_the_marker_as_the_last_line(self):
        red_count = "[FAIL] b: the owning tests stayed GREEN\n1 of 2 beliefs proven; failures: 1 (2 job(s))\n"
        crash = "Traceback (most recent call last):\nOSError: no space left on device\n"
        # a diagnostic prints a multiline proof path verbatim: a count-shaped line and even the marker text
        diag = "[FAIL] b: anchor not found in a\n1 of 2 beliefs proven; failures: 1 (2 job(s))\n" + self.END
        green = self.GREEN[0].replace(self.END, "")
        for name, output, code, want in (("red with the marker", red_count + self.END, 1, 4),
                                         ("red, then a crash", red_count + crash, 1, 3),
                                         ("a count-shaped diagnostic, then a crash", diag + crash, 1, 3),
                                         ("green with the marker", self.GREEN[0], 0, 0),
                                         ("green without the marker", green, 0, 3)):
            with self.subTest(name):
                r, summary, _args, _d = self.run_job(output, code)
                self.assertEqual(r.returncode, want, r.stdout + r.stderr)
                if want == 3:
                    self.assertIn("status: incomplete", summary)

    def test_exit_0_after_a_red_count_line_is_incomplete(self):
        r, summary, _args, _d = self.run_job(self.RED_2, 0)
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertEqual(summary.splitlines()[:2], ["full replay of v1.2.3: exit 0", "status: incomplete"])

    def test_only_a_verified_failed_belief_is_allowed(self):
        self.assertEqual(self.allowed, [4])
        for name, (output, code) in (("green", self.GREEN), ("crash", self.CRASH), ("usage", self.USAGE),
                                     ("killed", self.KILLED), ("count then crash", self.COUNT_THEN_CRASH),
                                     ("no failures", self.NO_FAILURES)):
            with self.subTest(name):
                self.assertNotIn(self.run_job(output, code)[0].returncode, self.allowed)

    def test_only_the_last_count_line_counts(self):
        r, summary, _args, _d = self.run_job(*self.TWO_COUNTS_RED)
        self.assertEqual(r.returncode, 4, r.stdout + r.stderr)
        self.assertEqual(summary.splitlines()[-1], "1 of 2 beliefs proven; failures: 1 (2 job(s))")
        r, summary, _args, _d = self.run_job(*self.TWO_COUNTS_GREEN)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(summary.splitlines()[1], "status: complete")

    def test_a_replay_that_did_not_finish_is_incomplete_and_exits_3(self):
        for name, (output, code) in (("crash", self.CRASH), ("usage", self.USAGE), ("killed", self.KILLED),
                                     ("count then crash", self.COUNT_THEN_CRASH), ("no failures", self.NO_FAILURES)):
            with self.subTest(name):
                r, summary, _args, _d = self.run_job(output, code)
                self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
                lines = summary.splitlines()
                self.assertEqual(lines[:2], [f"full replay of v1.2.3: exit {code}", "status: incomplete"])
                if name in ("crash", "usage"):
                    self.assertEqual(lines[-1], "no final count line: the replay did not finish")

    def test_a_setup_that_failed_ends_the_job_with_a_code_that_is_not_allowed(self):
        # the runner runs before_script and script as one bash -eo pipefail; pip fails as it does without a network
        d = Path(tempfile.mkdtemp(prefix="maisecrets-tag-setup-"))
        self.addCleanup(shutil.rmtree, d, True)
        (d / "bin").mkdir()
        for tool, code in (("apt-get", 0), ("pip", 1), ("python", 0)):
            (d / "bin" / tool).write_text(f"#!/bin/sh\necho {tool} >> \"{d}/ran.txt\"\nexit {code}\n", encoding="utf-8")
            (d / "bin" / tool).chmod(0o755)
        env = {"PATH": f"{d / 'bin'}{os.pathsep}{os.environ.get('PATH', '')}", "CI_COMMIT_TAG": "v1.2.3"}
        r = subprocess.run(["bash", "-eo", "pipefail", "-c", self.setup + "\n" + self.script], cwd=d, env=env,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertNotIn(r.returncode, self.allowed)
        self.assertNotIn("python", (d / "ran.txt").read_text(encoding="utf-8"), "the replay never started")

    def test_the_after_script_marks_a_job_that_never_wrote_a_status(self):
        # a setup that failed: no summary at all
        _r, summary, _args, _d = self.run_job("", 0, script=self.after)
        self.assertEqual(summary, "status: incomplete (the replay did not finish)\n")
        # after a finished script it changes nothing
        r, summary, _args, d = self.run_job(*self.GREEN)
        r2 = subprocess.run(["bash", "-eo", "pipefail", "-c", self.after], cwd=d, capture_output=True, text=True,
                            timeout=60)
        self.assertEqual(r2.returncode, 0)
        self.assertEqual((d / "replay-summary.txt").read_text(encoding="utf-8"), summary)


class ReaderTests(unittest.TestCase):
    """baseline_only runs the modules that read the result files, found here with grep: a reader of a file names it,
    a reader of the whole tree runs git ls-files, and a test of a script that reads the file names it."""

    TOKENS = r'bench/results|"bench"\s*/\s*"results"|HOLDOUT-LOG|coverage\.json|format-watch'

    def test_every_reader_runs_in_baseline_only(self):
        scripts = sorted(p.stem for p in (ROOT / "scripts").glob("*.py")
                         if p.stem != "mr_scope" and re.search(self.TOKENS, p.read_text(encoding="utf-8")))
        self.assertTrue(scripts)
        pattern = re.compile("|".join([self.TOKENS, "ls-files"] + [rf"\b{s}\b" for s in scripts]))
        readers = {f"tests.{p.stem}" for p in (ROOT / "tests").glob("test_*.py")
                   if pattern.search(p.read_text(encoding="utf-8"))}
        self.assertGreater(len(readers), 3)
        self.assertLessEqual(readers, set(S.TESTS), "add them to TESTS in scripts/mr_scope.py")
        self.assertIn(RUN, S.TESTS)

    def test_every_listed_module_exists(self):
        for mod in S.TESTS:
            self.assertTrue((ROOT / (mod.replace(".", "/") + ".py")).is_file(), mod)


if __name__ == "__main__":
    unittest.main()
