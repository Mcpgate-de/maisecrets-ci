"""scripts/format_queue_issue.py: the Monday format queue as one issue per ISO week (#307).

Run: python3 -m unittest tests.test_format_queue_issue -v
No network: a fake GitLab answers the issue list and records each write. No value of a token anywhere.
"""
from __future__ import annotations

import datetime
import email.message
import io
import json
import sys
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import format_queue_issue as fq  # noqa: E402
import sort_format_watch as sfw  # noqa: E402

JOB = "https://gitlab.example.com/group/project/-/jobs/123"


def intake(items=None, unread=None, job_url=JOB):
    return {"items": items if items is not None else [
        {"kind": "watch-new", "source": "gitleaks", "item": "acme-key", "url": "", "date": "2026-12-28"},
        {"kind": "feed", "source": "acme-blog", "item": "New API key format", "url": "https://example.com/p",
         "date": "2026-12-20"}], "unread": unread or [], "job_url": job_url}


def drift(gaps=(("gitleaks", "gap-rule"),), candidates=(("noseyparker", "np.cand.1"),), unread=None):
    return {"gaps": [list(g) for g in gaps], "candidates": [list(c) for c in candidates], "unread": unread or {},
            "job_url": JOB}


class FakeGitLab:
    """The issue list ({title, state, iid}) and the writes; `post_fails` makes the first POSTs raise these errors,
    `made_anyway` puts the issue into the list although its POST failed (a 5xx after the server made it)."""

    def __init__(self, issues=(), post_fails=(), made_anyway=False):
        self.issues, self.writes = [dict(i) for i in issues], []
        self.post_fails, self.made_anyway = list(post_fails), made_anyway

    def request(self, method, path, data=None, deadline=None):
        if method == "GET":
            return list(self.issues), {"X-Next-Page": ""}
        self.writes.append((method, path, data))
        if method == "POST":
            if self.post_fails:
                failure = self.post_fails.pop(0)
                if self.made_anyway:
                    self.issues.append({"title": data["title"], "state": "opened", "iid": 41})
                raise failure
            iid = 40 + len(self.issues)
            self.issues.append({"title": data["title"], "state": "opened", "iid": iid})
            return {"iid": iid}, {}
        return {}, {}


def error(code):
    return urllib.error.HTTPError("https://gitlab.example.com/x", code, "x", email.message.Message(), None)


class TextTests(unittest.TestCase):
    def test_the_title_names_the_iso_week(self):
        self.assertEqual(fq.week_title(datetime.date(2026, 12, 28)), "Format intake: week 2026-W53")
        self.assertEqual(fq.week_title(datetime.date(2027, 1, 4)), "Format intake: week 2027-W01")
        self.assertEqual(fq.week_title(datetime.date(2026, 12, 31)), fq.week_title(datetime.date(2027, 1, 3)))

    def test_gaps_come_first_then_candidates_then_the_intake(self):
        text = fq.description(intake(), drift(), ["acme-key  acme_(?:x)[a-z]{8}"])
        at = [text.index(s) for s in ("## Gaps", "gap-rule", "## Candidates", "np.cand.1", "## Intake (2)",
                                      "acme-key", "New API key format", "## Drafted prefix rules (1)",
                                      "## Artifacts")]
        self.assertEqual(at, sorted(at))
        self.assertIn(f"{JOB}/artifacts/browse", text)
        self.assertIn("https://example.com/p", text)

    def test_nothing_for_a_person_files_nothing(self):
        self.assertIsNone(fq.description(None, None, []))
        self.assertIsNone(fq.description(intake(items=[]), drift(gaps=(), candidates=()), ["a  b"]),
                          "the drafts alone open no issue: they are drafted every week")
        self.assertIsNotNone(fq.description(intake(items=[], unread=["feed acme: HTTPError"]), None, []),
                             "a source not read is for a person")
        self.assertIsNotNone(fq.description(None, drift(gaps=(), candidates=(), unread={"gitlab": "abc"}), []))

    def test_upstream_text_cannot_mention_reference_or_act(self):
        bad = "`@someone /close #12 ![x](https://evil.example)`\n/label ~x"
        text = fq.description(intake(items=[{"kind": "feed", "source": bad, "item": bad,
                                             "url": "https://example.com/@someone", "date": "x"}]),
                              drift(gaps=[(bad, bad)]), [])
        for line in text.splitlines():
            self.assertFalse(line.startswith("/"), line)
            for token in ("@someone", "#12", "/close"):
                if token in line:   # only inside an inline code span
                    spans = line.split("`")
                    self.assertTrue(all(token not in s for s in spans[0::2]), line)
        self.assertNotIn("https://example.com/@someone", text, "a link with a mention is left out")
        self.assertNotIn("artifacts/browse", fq.description(intake(job_url="https://evil.example/x"), None, []))

    def test_a_long_section_is_cut_and_names_the_rest(self):
        many = [("gitleaks", f"r{i}") for i in range(fq.MAX_LINES + 7)]
        text = fq.description(None, drift(gaps=many), [])
        self.assertIn("- and 7 more in the artifact of coverage_drift", text)
        self.assertNotIn(f"`r{fq.MAX_LINES}`", text)


class FileTests(unittest.TestCase):
    TITLE = "Format intake: week 2026-W53"

    def file(self, gitlab):
        with mock.patch.object(sfw, "_request", gitlab.request), redirect_stdout(io.StringIO()):
            return fq.file_issue(self.TITLE, "text")

    def test_a_new_week_opens_one_issue(self):
        gl = FakeGitLab([{"title": "Format intake: week 2026-W52", "state": "closed", "iid": 3}])
        self.file(gl)
        self.assertEqual([(m, p, d["title"]) for m, p, d in gl.writes], [("POST", "/issues", self.TITLE)])

    def test_the_issue_of_the_week_is_updated_not_doubled(self):
        for state in ("opened", "closed"):
            with self.subTest(state=state):
                gl = FakeGitLab([{"title": self.TITLE, "state": state, "iid": 9}])
                self.file(gl)
                self.assertEqual(gl.writes, [("PUT", "/issues/9", {"description": "text"})])
        gl = FakeGitLab([{"title": self.TITLE, "state": "closed", "iid": 8},
                         {"title": self.TITLE, "state": "opened", "iid": 9}])
        self.file(gl)
        self.assertEqual(gl.writes, [("PUT", "/issues/9", {"description": "text"})], "the open one first")

    def test_a_similar_title_is_another_issue(self):
        gl = FakeGitLab([{"title": self.TITLE + " (old)", "state": "opened", "iid": 9},
                         {"title": "format intake: week 2026-W53", "state": "opened", "iid": 10}])
        self.file(gl)
        self.assertEqual([m for m, _p, _d in gl.writes], ["POST"])

    def test_a_post_that_fails_busy_reads_the_list_before_a_second_post(self):
        gl = FakeGitLab(post_fails=[error(502)], made_anyway=True)
        self.file(gl)
        self.assertEqual([m for m, _p, _d in gl.writes], ["POST", "PUT"], "the server made it: no second issue")
        gl = FakeGitLab(post_fails=[urllib.error.URLError("reset")])
        self.file(gl)
        self.assertEqual([m for m, _p, _d in gl.writes], ["POST", "POST"])
        self.assertEqual(len([i for i in gl.issues if i["title"] == self.TITLE]), 1)

    def test_a_refused_or_rate_limited_post_fails_at_once(self):
        for code in (400, 403, 429):
            with self.subTest(code=code):
                gl = FakeGitLab(post_fails=[error(code)])
                with self.assertRaises(urllib.error.HTTPError):
                    self.file(gl)
                self.assertEqual(len(gl.writes), 1)

    def test_a_post_that_fails_twice_fails(self):
        gl = FakeGitLab(post_fails=[error(503), error(503)])
        with self.assertRaises(urllib.error.HTTPError):
            self.file(gl)
        self.assertEqual(len(gl.writes), 2)


class MainTests(unittest.TestCase):
    def run_main(self, files, gitlab=None):
        gitlab = gitlab or FakeGitLab()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for name, text in files.items():
                (base / name).parent.mkdir(parents=True, exist_ok=True)
                (base / name).write_text(text, encoding="utf-8")
            with mock.patch.object(sfw, "_request", gitlab.request), redirect_stdout(io.StringIO()) as out, \
                    mock.patch.dict(sfw.os.environ, {"FORMAT_WATCH_TOKEN": "test-token-not-real"}):
                code = fq.main(["--intake", str(base / "format-intake"), "--drift", str(base / "drift.json"),
                                "--drafts", str(base / "format-drafts")])
        return code, gitlab.writes, out.getvalue()

    def test_the_artifacts_of_both_jobs_become_one_issue(self):
        files = {"format-intake/queue.jsonl": "".join(json.dumps(i) + "\n" for i in intake()["items"]),
                 "format-intake/source.json": json.dumps({"job_url": JOB, "unread": []}),
                 "drift.json": json.dumps(drift()), "format-drafts/prefixes-draft.txt": "acme-key  acme_[a-z]{8}\n"}
        code, writes, _ = self.run_main(files)
        self.assertEqual((code, [(m, d["title"][:19]) for m, _p, d in writes]), (0, [("POST", "Format intake: week")]))
        text = writes[0][2]["description"]
        self.assertIn("gap-rule", text)
        self.assertIn("acme_[a-z]{8}", text)

    def test_no_artifact_files_nothing_and_stays_green(self):
        self.assertEqual(self.run_main({})[:2], (0, []))

    def test_one_job_without_a_queue_files_the_other(self):
        code, writes, _ = self.run_main({"drift.json": json.dumps(drift())})
        self.assertEqual((code, len(writes)), (0, 1))
        self.assertIn("format_intake wrote no queue", writes[0][2]["description"])

    def test_an_artifact_that_is_no_queue_is_red_and_files_nothing(self):
        for files in ({"drift.json": "{not json"}, {"drift.json": json.dumps({"gaps": [["a"]]})},
                      {"drift.json": json.dumps({"gaps": "x"})}, {"format-intake/queue.jsonl": "[1]\n"},
                      {"format-intake/queue.jsonl": "", "format-intake/source.json": json.dumps({"unread": [1]})}):
            with self.subTest(files=files):
                self.assertEqual(self.run_main(files)[:2], (1, []))

    def test_a_link_is_no_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp, "real.json")
            real.write_text(json.dumps(drift()), encoding="utf-8")
            Path(tmp, "drift.json").symlink_to(real)
            with self.assertRaises(fq.Unreadable):
                fq.load_drift(Path(tmp, "drift.json"))


if __name__ == "__main__":
    unittest.main()
