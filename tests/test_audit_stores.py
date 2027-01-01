"""The AI history audit reads every store of Claude Code and Codex where a typed or tool value stays as text, not only
the session transcripts (#267): the prompt history, the paste cache, the file history, the debug logs, the blocked
calls of the auto mode, the saved tool output and the shell snapshots of Claude Code, and the prompt history and the
log of Codex. The report counts the values per store, never a value. Every value here is built at run time in a temp
CLAUDE_CONFIG_DIR and CODEX_HOME."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _isolate  # noqa: E402,F401  first: no client environment, a temp home and temp dir
import _tokens  # noqa: E402
SCRIPTS = ROOT / "skills" / "secret-hygiene" / "scripts"
sys.path.insert(0, str(SCRIPTS))
import audit_transcripts as at  # noqa: E402

UUID = "0a1b2c3d-1111-4222-8333-444455556666"
OLD = time.time() - 3600


def _env(base: Path) -> dict:
    home = base / "home"
    home.mkdir(exist_ok=True)
    (home / "config.json").write_text('{"backend": "jsonfile", "allow_plaintext_store": true}\n', encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("CLAUDE", "CODEX", "GIT_"))}
    env.update(MAISECRETS_HOME=str(home), PYTHONUTF8="1", CLAUDE_CONFIG_DIR=str(base / "claude"),
               CODEX_HOME=str(base / "codex"))
    return env


def _put(path: Path, text, mtime: float = OLD) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
        with open(path, "w", encoding="utf-8", newline="") as fh:   # no CRLF on Windows: the offsets stay as built
            fh.write(text)
    os.utime(path, (mtime, mtime))
    return path


def _ms(days_ago: float) -> int:
    return int((time.time() - days_ago * 86400) * 1000)


class StoreLayout:
    """One distinct GitLab token in each store, and a transcript with a token of its own."""

    def build(self, base: Path) -> dict:
        tok = {name: _tokens.gitlab_pat() for name in (
            "transcript", "history", "history_old", "paste", "filehistory", "debug", "blocked", "toolout",
            "snapshot", "codex_history", "codex_log")}
        claude, codex = base / "claude", base / "codex"
        proj = claude / "projects" / "-Users-x-repo"
        _put(proj / f"{UUID}.jsonl", json.dumps(
            {"type": "user", "timestamp": "2026-11-10T10:00:00Z", "message": {"content": f"use {tok['transcript']}"}})
            + "\n")
        # history.jsonl: one record per typed prompt, a paste in pastedContents; the old one is 90 days old
        _put(claude / "history.jsonl", "".join(json.dumps(r) + "\n" for r in (
            {"display": "deploy it [Pasted text #1]", "timestamp": _ms(2), "project": "/x/repo",
             "pastedContents": {"1": {"id": 1, "type": "text", "content": f"GITLAB_TOKEN={tok['history']}"}}},
            {"display": f"old prompt with {tok['history_old']}", "timestamp": _ms(90), "project": "/x/repo"})))
        _put(claude / "paste-cache" / "9f86d081884c7d65.txt", f"line one\nexport GITLAB_TOKEN={tok['paste']}\n")
        _put(claude / "file-history" / UUID / "3b18e512dba79e4c@v2", f"# config\n\ntoken = \"{tok['filehistory']}\"\n")
        _put(claude / "file-history" / UUID / "aa00bb11cc22dd33@v1", b"\x89PNG\r\n\x1a\n\x00\x00" + b"\x00" * 64)
        debug = _put(claude / "debug" / f"{UUID}.txt",
                     f"2026-12-20T10:00:00.000Z [DEBUG] Hook input: GITLAB_TOKEN={tok['debug']}\n")
        (claude / "debug" / "latest").symlink_to(debug)
        _put(proj / UUID / "auto-mode-classifier-error.txt",
             f"Blocked: curl -H 'PRIVATE-TOKEN: {tok['blocked']}' https://gitlab.example.com/api/v4/user\n")
        _put(proj / UUID / "tool-results" / "b1x2y3z4.txt", f"env dump\nGITLAB_TOKEN={tok['toolout']}\n")
        _put(claude / "shell-snapshots" / "snapshot-zsh-1766000000000-abc123.sh",
             f"# Snapshot file\nexport GITLAB_TOKEN={tok['snapshot']}\n")
        _put(codex / "history.jsonl", json.dumps(
            {"session_id": UUID, "ts": int(time.time()) - 86400, "text": f"try {tok['codex_history']}"}) + "\n")
        _put(codex / "log" / "codex-tui.log", f"2026-12-20 INFO request header token={tok['codex_log']}\n")
        return tok


class AuditStoresTests(unittest.TestCase, StoreLayout):
    @classmethod
    def setUpClass(cls):
        cls.base = Path(tempfile.mkdtemp(prefix="maisecrets-audit-stores-"))
        cls.env = _env(cls.base)
        cls.tok = cls.build(cls, cls.base)
        cls.runs = {}
        for name, extra in (("default", ()), ("all", ("--all",)), ("claude", ("--claude",)),
                            ("full", ("--full",))):
            report = cls.base / f"report-{name}.txt"
            r = subprocess.run([sys.executable, str(SCRIPTS / "audit_transcripts.py"), "--workers", "1",
                                "--out", str(report), *extra], capture_output=True, text=True, encoding="utf-8",
                               env=cls.env, timeout=180)
            cls.runs[name] = (r, report.read_text(encoding="utf-8") if report.exists() else "")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.base, True)

    def by_store(self, run: str) -> dict:
        """{store label: distinct values} from the BY STORE part of the report."""
        r, full = self.runs[run]
        self.assertIn("BY STORE", full, r.stdout + r.stderr)
        part = full[full.index("BY STORE"):].splitlines()[1:]
        out = {}
        for line in part:
            if not line.startswith("  "):
                break
            label, _, rest = line.strip().partition(": ")
            out[label] = int(rest.split()[0])
        return out

    def test_each_store_kind_is_read_and_counted(self):
        self.assertEqual(self.by_store("default"), {
            "Claude session transcript": 1, "Claude prompt history": 1, "Claude paste cache": 1,
            "Claude file history": 1, "Claude debug log": 1, "Claude blocked call (auto mode)": 1,
            "Claude saved tool output": 1, "Claude shell snapshot": 1,
            "Codex prompt history": 1, "Codex debug log": 1})

    def test_the_fast_and_the_full_scan_read_the_same_stores(self):
        self.assertEqual(self.by_store("full"), self.by_store("default"))

    def test_a_prompt_history_record_counts_by_its_own_date(self):
        default, everything = self.by_store("default"), self.by_store("all")
        self.assertEqual(default["Claude prompt history"], 1, "the record of 90 days ago is outside --days 30")
        self.assertEqual(everything["Claude prompt history"], 2)

    def test_claude_alone_reads_no_codex_store(self):
        stores = self.by_store("claude")
        self.assertNotIn("Codex prompt history", stores)
        self.assertNotIn("Codex debug log", stores)
        self.assertEqual(stores["Claude paste cache"], 1)

    def test_a_value_only_in_a_store_stays_on_this_computer_and_the_summary_names_the_stores(self):
        r, full = self.runs["default"]
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        # only the transcript's token was sent; the store copies are local records
        self.assertIn("AI history, last 30 days: 1 real token(s) reached Anthropic. Rotate them:", r.stdout)
        self.assertRegex(r.stdout, r"Also kept on this computer: 9 value\(s\) outside the transcripts \(")
        self.assertIn("Reached the AI provider: 1 distinct value(s). Only in local records: 9.", full)

    def test_the_report_names_what_it_does_not_read(self):
        _r, full = self.runs["default"]
        self.assertIn("audit_approvals.py", full)
        self.assertIn("SQLite", full)

    def test_no_value_and_no_store_path_in_the_output(self):
        for name, (r, full) in self.runs.items():
            text = r.stdout + r.stderr + full
            for value in self.tok.values():
                self.assertNotIn(value, text, name)
                self.assertNotIn(value[6:], text, name)
            for part in ("paste-cache", "file-history", "9f86d081884c7d65", "3b18e512dba79e4c", "snapshot-zsh",
                         "b1x2y3z4", "9f86d081", "3b18e512", str(self.base)):
                self.assertNotIn(part, text, f"{name}: a file name or folder of a store is printed")

    def test_a_binary_file_and_a_link_are_not_read_as_text(self):
        _r, full = self.runs["default"]
        self.assertIn("Not scanned: 1 binary file(s).", full)
        self.assertEqual(self.by_store("default")["Claude debug log"], 1)
        rows = [ln for ln in full.splitlines() if ln.startswith("  S") and "Claude debug log" in ln]
        self.assertEqual(len(rows), 1)
        self.assertIn("in 1 local file(s)", rows[0], "debug/latest is a link to the same log, read once")
        self.assertIn("Not read: 1 link(s) in the client folders (Claude debug log); a link is never followed.", full)

    def test_a_value_only_in_a_store_names_no_provider_and_no_session(self):
        _r, full = self.runs["default"]
        part = full[full.index("Only in local records:\n"):full.index("BY STORE")]
        rows = [ln for ln in part.splitlines() if ln.startswith("  S")]
        self.assertEqual(len(rows), 9, part)
        for row in rows:
            self.assertNotIn(" to Anthropic", row)
            self.assertNotIn(" to OpenAI", row)
            self.assertNotIn("session(s)", row)
            self.assertIn(" kept ", row)
            self.assertIn("local file(s) [1 ", row)


class ScrubTests(unittest.TestCase, StoreLayout):
    def test_scrub_changes_only_the_transcripts_and_counts_the_other_files(self):
        base = Path(tempfile.mkdtemp(prefix="maisecrets-audit-stores-scrub-"))
        self.addCleanup(shutil.rmtree, base, True)
        env = _env(base)
        tok = self.build(base)
        paste = base / "claude" / "paste-cache" / "9f86d081884c7d65.txt"
        before = paste.read_bytes()
        r = subprocess.run([sys.executable, str(SCRIPTS / "audit_transcripts.py"), "--workers", "1", "--scrub",
                            "--yes"], capture_output=True, text=True, encoding="utf-8", env=env, timeout=180)
        self.assertEqual(paste.read_bytes(), before)
        session = base / "claude" / "projects" / "-Users-x-repo" / f"{UUID}.jsonl"
        self.assertNotIn(tok["transcript"], session.read_text(encoding="utf-8"), r.stdout + r.stderr)
        self.assertIn("9 file(s) of other stores hold a found value; --scrub does not change them", r.stdout)
        for value in tok.values():
            self.assertNotIn(value, r.stdout + r.stderr)


class StoreListTests(unittest.TestCase):
    def test_a_store_file_older_than_the_period_is_left_out(self):
        base = Path(tempfile.mkdtemp(prefix="maisecrets-audit-stores-age-"))
        self.addCleanup(shutil.rmtree, base, True)
        _put(base / "paste-cache" / "new.txt", "x\n")
        _put(base / "paste-cache" / "old.txt", "x\n", time.time() - 60 * 86400)
        got = {p.name for _c, p in at.store_files(base, None, time.time() - 30 * 86400)}
        self.assertEqual(got, {"new.txt"})

    def test_a_store_label_never_holds_a_file_name(self):
        at._UNNAMED.clear()
        self.assertEqual(at.session_label("claude:paste", Path("/c/paste-cache/0123abcd.txt")), "Claude paste cache 1")
        self.assertEqual(at.session_label("claude:filehistory", Path(f"/c/file-history/{UUID}/ff@v3")),
                         "Claude file history 0a1b2c3d")
        self.assertEqual(at.session_label("codex:history", Path("/x/history.jsonl")), "Codex prompt history")


class SeparateEvidenceTests(unittest.TestCase):
    """Gate A of #267: a local copy never changes where a value went, when, in which sessions, or its verdict; a file is
    read in one class only; a prompt history record counts by its own time against the same moment as the files."""

    @classmethod
    def setUpClass(cls):
        cls.base = base = Path(tempfile.mkdtemp(prefix="maisecrets-audit-stores-mixed-"))
        cls.env = _env(base)
        cls.tok = tok = {n: _tokens.gitlab_pat() for n in ("shared", "in_test", "jsonl_out", "recent", "before",
                                                           "after")}
        claude, codex = base / "claude", base / "codex"
        proj = claude / "projects" / "-Users-x-repo"
        rows = [{"type": "user", "timestamp": "2026-11-10T10:00:00Z", "message": {"content": f"use {tok['shared']}"}},
                {"type": "user", "timestamp": "2026-11-11T10:00:00Z",
                 "message": {"content": [{"type": "tool_result", "content": f"TOKEN = '{tok['in_test']}'"}]},
                 "toolUseResult": {"type": "text", "file": {"filePath": "/repo/tests/test_login.py",
                                                            "content": f"TOKEN = '{tok['in_test']}'"}}}]
        _put(proj / f"{UUID}.jsonl", "".join(json.dumps(r) + "\n" for r in rows))
        _put(codex / "history.jsonl", json.dumps({"session_id": UUID, "ts": int(time.time()) - 86400,
                                                  "text": f"try {tok['shared']}"}) + "\n")
        _put(claude / "paste-cache" / "9f86d081884c7d65.txt", f"TOKEN = '{tok['in_test']}'\n")
        cls.jsonl_out = _put(proj / UUID / "tool-results" / "b1x2y3z4.jsonl",
                             json.dumps({"stdout": f"GITLAB_TOKEN={tok['jsonl_out']}"}) + "\n")
        day = 86400 * 1000
        _put(claude / "history.jsonl", "".join(json.dumps(r) + "\n" for r in (
            {"display": f"a {tok['recent']}", "timestamp": _ms(2)},
            {"display": f"b {tok['before']}", "timestamp": _ms(30) - day // 24},    # an hour before the period
            {"display": f"c {tok['after']}", "timestamp": _ms(30) + day // 24})),     # an hour inside it
             time.time() - 60 * 86400)   # the file is older than the period; its records are not
        cls.report = base / "report.txt"
        cls.r = subprocess.run([sys.executable, str(SCRIPTS / "audit_transcripts.py"), "--workers", "1", "--out",
                                str(cls.report)], capture_output=True, text=True, encoding="utf-8", env=cls.env,
                               timeout=180)
        cls.full = cls.report.read_text(encoding="utf-8") if cls.report.exists() else ""

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.base, True)

    def rows(self) -> list:
        return [ln for ln in self.full.splitlines() if ln.startswith("  S")]

    def test_a_shared_value_reached_only_the_provider_of_its_transcript(self):
        self.assertEqual(self.r.returncode, 1, self.r.stdout + self.r.stderr)
        self.assertIn("AI history, last 30 days: 1 real token(s) reached Anthropic. Rotate them:", self.r.stdout)
        real = [ln for ln in self.rows() if " REAL " in ln]
        self.assertEqual(len(real), 1, self.full)
        self.assertIn("to Anthropic ", real[0])
        self.assertIn("2026-11-10..2026-11-10 in 1 session(s) [1 prompt]", real[0])
        self.assertTrue(real[0].endswith("; local copies in other stores: 1"), real[0])
        stores = _stores(self.full)
        self.assertEqual(stores.get("Claude session transcript"), 2, self.full)
        self.assertEqual(stores.get("Codex prompt history"), 1, self.full)

    def test_a_local_copy_does_not_change_the_verdict_of_a_value_seen_only_in_test_code(self):
        rows = [ln for ln in self.rows() if "(provider format, only in test code)" in ln]
        self.assertEqual(len(rows), 1, self.full)
        self.assertIn(" UNKNOWN ", rows[0])
        self.assertIn("[2 tool result]", rows[0])   # the result and the client's copy of the read file

    def test_a_prompt_history_record_counts_by_its_time_also_in_an_old_file(self):
        stores = {}
        part = self.full[self.full.index("BY STORE"):].splitlines()[1:]
        for line in part:
            if not line.startswith("  "):
                break
            label, _, rest = line.strip().partition(": ")
            stores[label] = int(rest.split()[0])
        self.assertEqual(stores["Claude prompt history"], 2, "the recent record and the one an hour inside the period")
        self.assertEqual(stores, {"Claude session transcript": 2, "Codex prompt history": 1, "Claude paste cache": 1,
                                  "Claude saved tool output": 1, "Claude prompt history": 2})

    def test_a_jsonl_file_in_tool_results_is_saved_tool_output_only(self):
        with mock_env(self.env):
            found = at.sources(True, True, 0)
        paths = [str(p) for _c, p in found]
        self.assertEqual(len(paths), len(set(paths)), "a file is read in one class only")
        self.assertEqual([c for c, p in found if p == self.jsonl_out], ["claude:toolout"])

    def test_scrub_leaves_a_jsonl_tool_output(self):
        base = Path(tempfile.mkdtemp(prefix="maisecrets-audit-stores-mixed-scrub-"))
        self.addCleanup(shutil.rmtree, base, True)
        shutil.copytree(self.base / "claude", base / "claude", symlinks=True)
        shutil.copytree(self.base / "codex", base / "codex", symlinks=True)
        out = base / "claude" / "projects" / "-Users-x-repo" / UUID / "tool-results" / "b1x2y3z4.jsonl"
        os.utime(out, (OLD, OLD))
        before = out.read_bytes()
        env = _env(base)
        r = subprocess.run([sys.executable, str(SCRIPTS / "audit_transcripts.py"), "--workers", "1", "--scrub",
                            "--yes", "--all"], capture_output=True, text=True, encoding="utf-8", env=env, timeout=180)
        self.assertEqual(out.read_bytes(), before, r.stdout + r.stderr)
        self.assertIn("Replaced the values in 1 file(s).", r.stdout)


class mock_env:
    """CLAUDE_CONFIG_DIR and CODEX_HOME of a test env for a call in this process."""

    def __init__(self, env: dict):
        self.patch = mock.patch.dict(os.environ, {k: env[k] for k in ("CLAUDE_CONFIG_DIR", "CODEX_HOME")})

    def __enter__(self):
        self.patch.start()

    def __exit__(self, *exc):
        self.patch.stop()


class BoundedTextJobTests(unittest.TestCase):
    """Gate A of #267: a text store is read in parts of at most JOB_BYTES plus the overlap, also in one long line, and a
    value across a part's edge is found whole and once."""

    def test_a_long_line_is_read_in_bounded_parts_and_a_value_on_an_edge_counts_once(self):
        import random
        import tracemalloc
        base = Path(tempfile.mkdtemp(prefix="maisecrets-audit-stores-long-"))
        self.addCleanup(shutil.rmtree, base, True)
        tok = _tokens.gitlab_pat()
        rnd = random.Random(267)
        words = " ".join("".join(rnd.choice("abcdefghij") for _ in range(rnd.randint(2, 8))) for _ in range(900_000))
        edge = at.JOB_BYTES - len(tok) // 2          # the token stands across the first edge
        text = words[:edge] + " " + tok + " " + words[edge:]
        self.assertNotIn("\n", text)
        f = _put(base / "debug" / "one-line.txt", text)
        jobs = list(at._jobs([("claude:debug", f)]))
        self.assertGreater(len(jobs), 5)
        self.assertEqual(sum(sum(s) for _j, s in jobs), f.stat().st_size)
        for job, _sizes in jobs:
            kind, _start, length, head, tail = job[2]
            self.assertEqual(kind, "text")
            self.assertLessEqual(length, at.JOB_BYTES)
            self.assertLessEqual(head + tail, 2 * at.TEXT_OVERLAP)
        detect = at._detector.load()
        at._detector._worker_init(at._detector.secret_rules(detect), "fast")
        at.worker_jsonl(jobs[-1][0])   # warm: the first scan of a process loads and compiles the rules
        values, peak = [], 0
        for job, _sizes in jobs:
            tracemalloc.start()
            _tag, rows, notes = at.worker_jsonl(job)
            peak = max(peak, tracemalloc.get_traced_memory()[1])
            tracemalloc.stop()
            self.assertEqual(notes, {})
            values += [r[5] for r in rows]
        self.assertEqual(values.count(tok), 1, "the value on the edge is found once, whole")
        self.assertEqual([v for v in values if v != tok and tok.startswith(v[:6])], [], "no cut piece of it")
        # a part is ~0.5 MB of text (measured: a peak of about 4 MB); one job of the whole 5.4 MB line peaked at 27 MB
        self.assertLess(peak, f.stat().st_size, f"peak {peak / 1e6:.1f} MB for one part")

    def test_a_part_never_ends_inside_a_letter_of_several_bytes(self):
        base = Path(tempfile.mkdtemp(prefix="maisecrets-audit-stores-utf8-"))
        self.addCleanup(shutil.rmtree, base, True)
        # an odd byte first, then letters of two bytes: an edge at an even byte is inside a letter
        f = _put(base / "debug" / "umlauts.txt", "x" + "\u00fc" * (2 * at.JOB_BYTES))
        jobs = list(at._jobs([("claude:debug", f)]))
        self.assertGreater(len(jobs), 2)
        for job, _sizes in jobs:
            text, (lo, hi, _reach) = at._read_text(str(f), *job[2][1:])
            self.assertNotIn("\ufffd", text[lo:hi], f"a part cut inside a letter at byte {job[2][1]}")

    def test_a_file_with_a_nul_in_its_first_bytes_is_one_binary_job(self):
        base = Path(tempfile.mkdtemp(prefix="maisecrets-audit-stores-bin-"))
        self.addCleanup(shutil.rmtree, base, True)
        f = _put(base / "file-history" / "x@v1", b"\x89PNG\x00" + b"a" * (3 * at.JOB_BYTES))
        jobs = list(at._jobs([("claude:filehistory", f)]))
        self.assertEqual([j[2] for j, _s in jobs], [("binary",)])
        at._detector._worker_init(at._detector.secret_rules(at._detector.load()), "fast")
        self.assertEqual(at.worker_jsonl(jobs[0][0])[2], {"binary": 1})


class SpreadTests(unittest.TestCase):
    def test_the_order_is_a_round_over_the_folders_and_its_time_grows_with_the_files(self):
        files = [("claude", Path(f"/p/{g}/{n}.jsonl")) for g, k in (("a", 3), ("b", 1), ("c", 2)) for n in range(k)]
        self.assertEqual([f"{p.parent.name}{p.stem}" for _c, p in at.spread(files)],
                         ["a0", "b0", "c0", "a1", "c1", "a2"])
        # many folders of one file and one large folder: a round over the folders left takes a few steps per file;
        # folders x the largest folder takes 4e6. A step clock (the lines run in audit_transcripts), not wall time: a
        # slow Windows runner read 2.11 s for the linear order (GitHub run 51653839984)
        many = [("claude:filehistory", Path(f"/c/file-history/s{i}/f")) for i in range(2_000)]
        many += [("claude:filehistory", Path(f"/c/file-history/big/f{i}")) for i in range(2_000)]
        budget = 40 * len(many)
        steps = [0]
        source = at.spread.__code__.co_filename

        class OverBudget(Exception):
            pass

        def tracer(frame, event, _arg):
            if frame.f_code.co_filename != source:
                return None
            if event == "line":
                steps[0] += 1
                if steps[0] > budget:
                    raise OverBudget
            return tracer

        old = sys.gettrace()
        sys.settrace(tracer)
        try:
            out = at.spread(many)
        except OverBudget:
            out = None
        finally:
            sys.settrace(old)
        self.assertIsNotNone(out, f"spread ran more than {budget} lines for {len(many)} files")
        self.assertEqual(len(out), len(many))
        self.assertGreater(steps[0], len(many), "the step clock counts the lines of spread")


def _pem(seed: int) -> str:
    """A synthetic RSA key block, built at run time (scan_tree): DER start bytes, then random bytes."""
    import base64
    import random
    r = random.Random(seed)
    body = base64.b64encode(b"\x30\x82" + bytes(r.randrange(256) for _ in range(1190))).decode()
    lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    dashes, kind = "-" * 5, "RSA " + "PRIVATE " + "KEY"
    return f"{dashes}BEGIN {kind}{dashes}\n{lines}\n{dashes}END {kind}{dashes}"


_VALUE_RND = __import__("random").Random(325)


def _value() -> str:
    """A password-like value that names no test word, whose paragraph makes a cut of _cut before it, and that the
    detector finds whole after a password label with no edge near it. The tests judge the edges and the stores, not the
    detector: a draw the detector takes for a word (letters alone, a repeated run) made the edge test fail by chance
    (#325). A fixed seed gives each run the same values."""
    import string
    import zlib
    from maisecrets.detection import core
    while True:
        v = "Kv" + "".join(_VALUE_RND.choice(string.ascii_letters + string.digits) for _ in range(18))
        if at._TEST_WORD_RE.search("-" + v) or zlib.crc32(v[:64].encode()) % 8:
            continue
        if [m.value for m in core.scan("aa bbb DB_PASSWORD=" + v + " ff\n", None, "tool")] == [v]:
            return v


def _straddling(value: str) -> str:
    """A label and its value with a cut of _cut between them (as tests/test_audit_speed.py builds it)."""
    filler = "\n\n".join(" ".join(f"word{i}x{j}" for j in range(12)) for i in range(40))
    log = "\n".join(f"deploy step {i} finished in {i * 7} ms on the build host" for i in range(30))
    return filler + "\n\n" + log + "\nThe database password:\n\n" + value + "\n\n" + filler + "\n"


def _stores(full: str) -> dict:
    out = {}
    if "BY STORE" not in full:
        return out
    for line in full[full.index("BY STORE"):].splitlines()[1:]:
        if not line.startswith("  "):
            break
        label, _, rest = line.strip().partition(": ")
        out[label] = int(rest.split()[0])
    return out


class GateBTests(unittest.TestCase):
    """Gate B of #267: a key across a part's edge in both modes, a JSON-escaped key, a label and its value across a
    cut, the date of a store row (a future time counts as now), a Codex record of 90 days ago, a history record with no
    time, an archived Codex session, and the progress line."""

    @classmethod
    def setUpClass(cls):
        cls.base = base = Path(tempfile.mkdtemp(prefix="maisecrets-audit-stores-gateb-"))
        cls.env = _env(base)
        claude, codex = base / "claude", base / "codex"
        cls.edge_key, cls.escaped_key = _pem(1), _pem(2)
        cls.password = _value()
        cls.tok = {n: _tokens.gitlab_pat() for n in ("snapshot", "future", "codex_old", "codex_new", "no_time",
                                                     "archived")}
        line = "2026-12-20T10:00:00.000Z [DEBUG] step ok, nothing to report here at all\n"
        head = line * (511_524 // len(line))
        log = head + cls.edge_key + "\n" + line * ((760_000 - len(head)) // len(line))
        assert len(head) < 512_000 < len(head) + len(cls.edge_key)
        _put(claude / "debug" / f"{UUID}.txt", log)
        escaped = json.dumps({"tool_input": {"command": f"cat > key.pem <<EOF\n{cls.escaped_key}\nEOF"}})
        _put(claude / "debug" / "1b2c3d4e-1111-4222-8333-444455556666.txt", f"[DEBUG] Hook input: {escaped}\n")
        _put(claude / "projects" / "-p" / f"{UUID}.jsonl", json.dumps(
            {"type": "user", "timestamp": "2026-11-10T10:00:00Z", "message": {"content": [
                {"type": "tool_result", "content": cls.escaped_key}]}}) + "\n")
        _put(claude / "paste-cache" / "aa11bb22cc33dd44.txt", _straddling(cls.password))
        cls.snap_day = time.strftime("%Y-%m-%d", time.gmtime(time.time() - 10 * 86400))
        _put(claude / "shell-snapshots" / "snapshot-zsh-1.sh", f"export GITLAB_TOKEN={cls.tok['snapshot']}\n",
             time.time() - 10 * 86400)
        _put(claude / "file-history" / UUID / "ff00ee11@v1", f"token = '{cls.tok['future']}'\n",
             time.time() + 5 * 86400)
        _put(claude / "history.jsonl", json.dumps({"display": f"x {cls.tok['no_time']}"}) + "\n",
             time.time() - 60 * 86400)
        _put(codex / "history.jsonl", "".join(json.dumps(r) + "\n" for r in (
            {"session_id": UUID, "ts": int(time.time()) - 90 * 86400, "text": f"old {cls.tok['codex_old']}"},
            {"session_id": UUID, "ts": int(time.time()) - 86400, "text": f"new {cls.tok['codex_new']}"})))
        _put(codex / "archived_sessions" / f"rollout-2026-12-01T10-00-00-{UUID}.jsonl", json.dumps(
            {"type": "response_item", "timestamp": "2026-12-01T10:00:00Z", "payload": {
                "type": "message", "role": "user", "content": [{"type": "input_text",
                                                                "text": f"use {cls.tok['archived']}"}]}}) + "\n")
        cls.runs = {}
        for name, extra in (("default", ()), ("full", ("--full",)), ("all", ("--all",))):
            report = base / f"report-{name}.txt"
            r = subprocess.run([sys.executable, str(SCRIPTS / "audit_transcripts.py"), "--workers", "1", "--out",
                                str(report), *extra], capture_output=True, text=True, encoding="utf-8", env=cls.env,
                               timeout=300)
            cls.runs[name] = (r, report.read_text(encoding="utf-8") if report.exists() else "")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.base, True)

    def rows(self, run: str, needle: str) -> list:
        return [ln for ln in self.runs[run][1].splitlines() if ln.startswith("  S") and needle in ln]

    def test_a_key_across_the_first_part_edge_is_found_once_in_both_modes(self):
        for run in ("default", "full"):
            rows = self.rows(run, f"Claude debug log {UUID[:8]}")
            self.assertEqual(len(rows), 1, f"{run}: {self.runs[run][1]}")
            self.assertIn("private-key", rows[0].split()[3], rows[0])

    def test_a_json_escaped_key_keeps_the_id_of_the_same_key_in_a_transcript(self):
        for run in ("default", "full"):
            rows = self.rows(run, "1b2c3d4e")
            self.assertEqual(rows, [], f"{run}: the escaped copy got an id of its own")
            sent = self.rows(run, "local copies in other stores: 1")
            self.assertEqual(len(sent), 1, self.runs[run][1])

    def test_a_label_and_its_value_across_a_cut_are_found(self):
        self.assertTrue(any(b.endswith("password:") for b in at._cut(_straddling(self.password))))
        for run in ("default", "full"):
            self.assertEqual(_stores(self.runs[run][1]).get("Claude paste cache"), 1, self.runs[run][1])

    def test_a_store_row_has_the_date_of_its_file_and_a_future_time_counts_as_now(self):
        rows = self.rows("default", "Claude shell snapshot")
        self.assertEqual(len(rows), 1)
        self.assertIn(f"{self.snap_day}..{self.snap_day}", rows[0])
        today = time.strftime("%Y-%m-%d", time.gmtime())
        rows = self.rows("default", "Claude file history")
        self.assertEqual(len(rows), 1)
        self.assertIn(f"{today}..{today}", rows[0])

    def test_a_codex_record_of_90_days_ago_and_a_history_record_with_no_time_in_an_old_file(self):
        default, everything = _stores(self.runs["default"][1]), _stores(self.runs["all"][1])
        self.assertEqual(default.get("Codex prompt history"), 1)
        self.assertEqual(everything.get("Codex prompt history"), 2)
        self.assertNotIn("Claude prompt history", default, "a record with no time counts by its file's time")
        self.assertEqual(everything.get("Claude prompt history"), 1)

    def test_an_archived_codex_session_is_a_transcript(self):
        r, full = self.runs["default"]
        self.assertEqual(_stores(full).get("Codex session transcript"), 1, full)
        self.assertIn("reached OpenAI", r.stdout.replace("Anthropic and OpenAI", "OpenAI"))

    def test_the_progress_counts_the_other_files(self):
        r, _full = self.runs["default"]
        # transcripts: the Claude session and the archived Codex one; others: 2 debug logs, paste, snapshot, file
        # history, and both prompt history files
        self.assertIn("Scanning 2 transcript file(s) and 7 other file(s) of the clients,", r.stderr)

    def test_no_value_in_any_output(self):
        for name, (r, full) in self.runs.items():
            text = r.stdout + r.stderr + full
            for value in (*self.tok.values(), self.password, self.edge_key[40:80], self.escaped_key[40:80]):
                self.assertNotIn(value, text, name)


class FileKindTests(unittest.TestCase):
    """Gate B of #267: a FIFO is never opened (the read would block), a store folder that is a link is not read and
    is named, and a file that cannot be opened is named under "Not scanned"."""

    def test_fifos_links_and_unreadable_files(self):
        root = getattr(os, "geteuid", lambda: -1)() == 0   # root reads a file of mode 000 (CI runs as root)
        self.kinds(readable=root)

    def test_the_same_layout_as_root_reads_it_names_the_links_next_to_a_finding(self):
        self.kinds(readable=True)   # the closed file readable, as root reads it: the summary has a finding

    def kinds(self, readable: bool):
        if not hasattr(os, "mkfifo"):
            self.skipTest("no FIFO on this system")
        base = Path(tempfile.mkdtemp(prefix="maisecrets-audit-stores-kinds-"))
        self.addCleanup(shutil.rmtree, base, True)
        claude = base / "claude"
        (claude / "paste-cache").mkdir(parents=True)
        os.mkfifo(claude / "paste-cache" / "fifo.txt")
        os.mkfifo(claude / "history.jsonl")
        (claude / "projects" / "-p").mkdir(parents=True)
        os.mkfifo(claude / "projects" / "-p" / f"{UUID}.jsonl")
        outside = base / "outside"
        tok = _tokens.gitlab_pat()
        _put(outside / "snapshot-zsh-1.sh", f"export GITLAB_TOKEN={tok}\n")
        (claude / "shell-snapshots").symlink_to(outside, target_is_directory=True)
        inner = _tokens.gitlab_pat()
        closed = _put(claude / "paste-cache" / "closed.txt", f"GITLAB_TOKEN={inner}\n")
        if not readable:
            os.chmod(closed, 0)
            self.addCleanup(os.chmod, closed, 0o600)
        report = base / "report.txt"
        r = subprocess.run([sys.executable, str(SCRIPTS / "audit_transcripts.py"), "--workers", "1", "--out",
                            str(report)], capture_output=True, text=True, encoding="utf-8", env=_env(base), timeout=60)
        full = report.read_text(encoding="utf-8")
        self.assertNotIn(tok, r.stdout + r.stderr + full)
        self.assertNotIn(inner, r.stdout + r.stderr + full)
        link = "Not read: 1 link(s) in the client folders (Claude shell snapshot); a link is never followed."
        self.assertEqual(full.count(link), 1, full)
        self.assertIn(link, r.stdout, "the summary names the links, with a finding or without one")
        self.assertIn("Full report:", r.stdout)
        if readable:
            self.assertEqual(_stores(full), {"Claude paste cache": 1}, full)
            self.assertIn("Also kept on this computer: 1 value(s)", r.stdout)
            self.assertNotIn("could not be opened", full)
        else:
            self.assertEqual(_stores(full), {}, full)
            self.assertIn("Not scanned: 1 file(s) or folder(s) that could not be opened or listed.", r.stdout)
            self.assertIn("none of the 1 file(s) could be read; nothing was checked.", r.stdout)

def _long_pem(seed: int, body_bytes: int, width: int = 64) -> str:
    """A synthetic RSA key block of about body_bytes * 4 / 3 characters in lines of `width`, built at run time
    (scan_tree)."""
    import base64
    import random
    r = random.Random(seed)
    body = base64.b64encode(b"\x30\x82" + bytes(r.randrange(256) for _ in range(body_bytes))).decode()
    lines = "\n".join(body[i:i + width] for i in range(0, len(body), width))
    dashes, kind = "-" * 5, "RSA " + "PRIVATE " + "KEY"
    return f"{dashes}BEGIN {kind}{dashes}\n{lines}\n{dashes}END {kind}{dashes}"


def _raw_values(f: Path, client: str, mode: str) -> list:
    """Every value the workers return for f, one per hit, in the given scan mode."""
    at._detector._worker_init(at._detector.secret_rules(at._detector.load()), mode)
    out = []
    for job, _s in at._jobs([(client, f)]):
        _tag, rows, _notes = at.worker_jsonl(job)
        out += [r[5] for r in rows]
    return out


class CodexRound2Tests(unittest.TestCase):
    """Codex round 2 of #267: a key longer than the overlap across a part's edge, a value that decodes to no valid text,
    JSON escapes only inside a JSON string, links below a store folder and a scan of links only, a folder that cannot
    be listed."""

    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="maisecrets-audit-stores-r2-"))
        self.addCleanup(shutil.rmtree, self.base, True)
        self.addCleanup(at._detector._worker_init, None, "fast")

    def test_the_overlap_is_longer_than_any_key_the_detector_finds_in_a_part(self):
        """A key across an edge is found whole only when the overlap holds it. In a text of a part's size the
        detector gives back a key block of at most 8,191 characters (--full) or _fast.PEM_LINES lines (fast); the
        overlap must be longer than both. A longer block is not found in one unsplit part either."""
        line = "2026-12-20T10:00:00.000Z [DEBUG] step ok, nothing to report here at all\n"
        filler = line * (at.JOB_BYTES // len(line))
        longest = _long_pem(3, (at._fast.PEM_LINES - 2) * 48)      # the longest block the fast scan reads
        self.assertLess(len(longest), at.TEXT_OVERLAP)
        too_long = _long_pem(4, at.TEXT_OVERLAP)                    # a block longer than the overlap
        self.assertGreater(len(too_long), at.TEXT_OVERLAP)
        for mode in ("fast", "full"):
            at._detector._worker_init(at._detector.secret_rules(at._detector.load()), mode)
            detect, enabled = at._detector._W["detect"], at._detector._W["enabled"]
            self.assertEqual(at._text_rows(detect, enabled, filler + too_long + "\n", {}), [],
                             f"{mode}: the detector finds a key longer than the overlap: make the overlap longer")
        # the longest block the fast scan reads, 32 bytes before the first edge: once, whole
        head = line * ((at.JOB_BYTES - 32) // len(line))
        head += "x" * (at.JOB_BYTES - 32 - len(head) - 1) + "\n"
        f = _put(self.base / "debug" / "long-key.txt", head + longest + "\n" + line * 4000)
        values = _raw_values(f, "claude:debug", "fast")
        self.assertEqual(values.count(longest), 1)
        self.assertEqual([v for v in values if v != longest and "PRIVATE" in v], [], "no piece of it")

    def test_the_key_on_the_first_edge_is_one_raw_hit_in_both_modes(self):
        key = _pem(1)
        line = "2026-12-20T10:00:00.000Z [DEBUG] step ok, nothing to report here at all\n"
        head = line * (511_524 // len(line))
        self.assertLess(len(head), at.JOB_BYTES)
        self.assertGreater(len(head) + len(key), at.JOB_BYTES)
        f = _put(self.base / "debug" / "edge.txt", head + key + "\n" + line * 3000)
        for mode in ("fast", "full"):
            self.assertEqual(_raw_values(f, "claude:debug", mode).count(key), 1, mode)

    def test_json_escapes_are_decoded_only_inside_a_json_string(self):
        bs = "\\"
        value = "Kv7r" + bs + "nQ2" + bs + "t9x"
        decoded = "Kv7r\nQ2\t9x"
        for text in ('{"cmd": "export PGPASSWORD=' + value + ' && psql"}',
                     '[DEBUG] Hook input: {"tool_input": {"password": "' + value + '"}}',
                     '"password": "' + value + '"'):
            self.assertEqual(at._unescaped(value, text, text.index(value)), decoded, text)
        for text in ("export PGPASSWORD=" + value,
                     "export PGPASSWORD='" + value + "'",
                     'echo "PGPASSWORD=' + value + '"',
                     'say "a" then ' + value + ' and "b"'):
            self.assertEqual(at._unescaped(value, text, text.index(value)), value, text)
        for esc, ch in (("b", "\b"), ("f", "\f")):
            v = "Kv7r" + bs + esc + "Q2x"
            text = '{"password": "' + v + '"}'
            self.assertEqual(at._unescaped(v, text, text.index(v)), "Kv7r" + ch + "Q2x")

    def test_a_value_that_decodes_to_no_valid_text_is_kept_as_found(self):
        lone = "\\" + "u" + "d8" + "00"
        value = "Kv7rQ2" + lone + "9xA"
        text = '{"password": "' + value + '"}'
        got = at._unescaped(value, text, text.index(value))
        self.assertEqual(got, value)
        got.encode("utf-8")

    def test_a_malformed_value_does_not_end_the_store_comparison_of_the_others(self):
        good = _value()
        code = (f"import sys; sys.path.insert(0, {str(ROOT)!r}); sys.path.insert(0, {str(SCRIPTS)!r})\n"
                "from maisecrets.vault import Vault; Vault().put(sys.argv[1], 'SECRET', 'label-password')\n"
                "import audit_transcripts as at\n"
                "held, note = at.store_matches([sys.argv[1], sys.argv[1][:-1] + chr(0xD800)])\n"
                "print(sys.argv[1] in held, len(held), note.startswith('compared'))")
        r = subprocess.run([sys.executable, "-c", code, good], env=_env(self.base), capture_output=True, text=True,
                           encoding="utf-8", timeout=60)
        self.assertEqual(r.stdout.split(), ["True", "1", "True"], r.stderr[-2000:])
        self.assertNotIn(good, r.stdout + r.stderr)
        self.assertFalse(at._encodes("Kv7rQ2" + chr(0xD800) + "9xA"))

    def test_links_below_a_store_folder_and_in_tool_results_are_named(self):
        claude = self.base / "claude"
        outside = _put(self.base / "outside" / "a.txt", "nothing here\n")
        _put(claude / "paste-cache" / "real.txt", "nothing here either\n")
        (claude / "paste-cache" / "sub").mkdir()
        (claude / "paste-cache" / "sub" / "linked.txt").symlink_to(outside)
        (claude / "paste-cache" / "dirlink").symlink_to(outside.parent, target_is_directory=True)
        session = claude / "projects" / "-p" / UUID
        _put(session.parent / f"{UUID}.jsonl", json.dumps({"type": "user", "message": {"content": "hi"}}) + "\n")
        (session / "tool-results").mkdir(parents=True)
        (session / "tool-results" / "out.txt").symlink_to(outside)
        linked: list = []
        files = at.store_files(claude, None, 0, linked)
        self.assertEqual([f.name for _c, f in files], ["real.txt"])
        self.assertEqual(sorted((c, p.name) for c, p in linked),
                         [("claude:paste", "dirlink"), ("claude:paste", "linked.txt"), ("claude:toolout", "out.txt")])

    def test_a_scan_of_links_only_names_them(self):
        claude = self.base / "claude"
        outside = _put(self.base / "outside" / "h.jsonl", "{}\n")
        claude.mkdir()
        (claude / "history.jsonl").symlink_to(outside)
        (claude / "paste-cache").symlink_to(outside.parent, target_is_directory=True)
        report = self.base / "report.txt"
        r = subprocess.run([sys.executable, str(SCRIPTS / "audit_transcripts.py"), "--claude", "--out", str(report)],
                           capture_output=True, text=True, encoding="utf-8", env=_env(self.base), timeout=60)
        self.assertIn("no transcripts found.", r.stdout)
        self.assertIn("Not read: 2 link(s) in the client folders (Claude paste cache, Claude prompt history)",
                      r.stdout)
        self.assertIn("Not read: 2 link(s)", report.read_text(encoding="utf-8"))

    def test_a_folder_that_cannot_be_listed_is_named_with_the_report_in_the_summary(self):
        # The reason text is on the CI list of allowed skips (scripts/no_unexpected_skips.py); the GitHub macOS
        # runner runs this test.
        if os.name == "nt" or os.geteuid() == 0:
            self.skipTest("root and Windows ignore the mode bits: a folder of mode 000 can still be listed")
        claude = self.base / "claude"
        _put(claude / "projects" / "-p" / f"{UUID}.jsonl",
             json.dumps({"type": "user", "message": {"content": "hello"}}) + "\n")
        closed = claude / "paste-cache" / "closed"
        _put(closed / "x.txt", "nothing\n")
        os.chmod(closed, 0)
        self.addCleanup(os.chmod, closed, 0o700)
        report = self.base / "report.txt"
        r = subprocess.run([sys.executable, str(SCRIPTS / "audit_transcripts.py"), "--claude", "--out", str(report)],
                           capture_output=True, text=True, encoding="utf-8", env=_env(self.base), timeout=60)
        self.assertIn("no secret found in 1 session file(s)", r.stdout)
        self.assertIn("Not scanned: 1 file(s) or folder(s) that could not be opened or listed.", r.stdout)
        self.assertIn("Full report:", r.stdout)


class GateBRound2Tests(unittest.TestCase):
    """Gate B round 2 of #267: a value that is no valid text never ends the audit, a label and its value across an
    edge, a Codex prompt history file older than the period, a \\u escape, the date of a history row, a file that
    goes away before its worker reads it, the same Codex session in both session folders, a linked projects/ folder,
    and an ISO time in a history record."""

    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="maisecrets-audit-stores-gb2-"))
        self.addCleanup(shutil.rmtree, self.base, True)
        self.addCleanup(at._detector._worker_init, None, "fast")

    def run_audit(self, *extra) -> tuple:
        report = self.base / f"report-{len(list(self.base.glob('report-*')))}.txt"
        r = subprocess.run([sys.executable, str(SCRIPTS / "audit_transcripts.py"), "--workers", "1", "--out",
                            str(report), *extra], capture_output=True, text=True, encoding="utf-8",
                           env=_env(self.base), timeout=180)
        return r, report.read_text(encoding="utf-8") if report.exists() else ""

    def test_a_lone_surrogate_escape_never_ends_the_audit(self):
        bs = chr(92)
        lone = bs + "u" + "d8" + "00"
        claude = self.base / "claude"
        tok = _tokens.gitlab_pat()
        password = "Kv7rQ2" + lone + "x9mPa4LbN"
        # a text store and a transcript; json.loads turns the escape of the transcript into a lone surrogate
        _put(claude / "debug" / f"{UUID}.txt",
             '[DEBUG] Hook input: {"tool_input": {"password": "' + password + '"}}\n'
             '[DEBUG] {"env": "DB_PASSWORD=' + password + '"}\n')
        _put(claude / "projects" / "-p" / f"{UUID}.jsonl",
             '{"type": "user", "timestamp": "2026-11-10T10:00:00Z", "message": {"content": "DB_PASSWORD='
             + password + ' and GITLAB_TOKEN=' + tok + '"}}\n')
        for mode in ((), ("--full",)):
            r, full = self.run_audit(*mode)
            self.assertNotIn("Traceback", r.stderr, f"{mode}: {r.stderr[-3000:]}")
            self.assertEqual(r.returncode, 1, f"{mode}: {r.stdout}{r.stderr[-2000:]}")
            self.assertIn("BY STORE", full)
            self.assertNotIn(tok, r.stdout + r.stderr + full)

    def test_a_value_that_a_step_cannot_judge_is_unknown_and_the_audit_ends_with_its_report(self):
        f = _put(self.base / "claude" / "projects" / "-p" / f"{UUID}.jsonl", "{}\n")
        bad, good = "Kv7rQ2" + chr(0xD800) + "x9mPa4LbN", _value()
        rows = [(0, "prompt", "2026-11-01", "SECRET", "label-password", v, None, False) for v in (bad, good)]
        real = at.verdict_of

        def judge(e, value, held):
            if value == bad:
                value.encode("utf-8")   # a library step encodes the value (#268)
            return real(e, value, held)
        report = self.base / "report.txt"
        with mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": str(self.base / "claude")}), \
                mock.patch.object(at, "run", lambda *a, **k: iter([((str(f), 0), rows, {}, 10)])), \
                mock.patch.object(at, "verdict_of", judge), \
                mock.patch("sys.stdout", new=__import__("io").StringIO()), \
                mock.patch("sys.stderr", new=__import__("io").StringIO()):
            rc = at.main(["--claude", "--out", str(report)])
        self.assertEqual(rc, 1)
        rows_out = [ln for ln in report.read_text(encoding="utf-8").splitlines() if ln.startswith("  S")]
        self.assertEqual(len(rows_out), 2)
        self.assertIn("(could not be judged)", rows_out[0] + rows_out[1])

    def test_a_label_before_an_edge_and_its_value_after_it_are_found_once_in_both_modes(self):
        import random
        rnd = random.Random(2)
        filler = " ".join("".join(rnd.choice("abcdefghij") for _ in range(rnd.randint(2, 8)))
                          for _ in range(200_000))
        cases = []
        for i, d in enumerate((0, -1, 1, -5, 5)):
            v = _value()
            lab = " DB_PASSWORD="
            at_ = at.JOB_BYTES + d
            text = filler[:at_ - len(lab)] + lab + v + " " + filler[at_ - len(lab):]
            self.assertEqual(text.index(v), at_)
            cases.append((v, _put(self.base / "debug" / f"edge-{i}.txt", text)))
        for mode in ("fast", "full"):
            for v, f in cases:
                self.assertEqual(_raw_values(f, "claude:debug", mode).count(v), 1, f"{mode}: {f.name}")

    def test_a_codex_prompt_history_file_older_than_the_period_is_read_by_its_records(self):
        tok = _tokens.gitlab_pat()
        _put(self.base / "codex" / "history.jsonl", json.dumps(
            {"session_id": UUID, "ts": int(time.time()) - 86400, "text": f"try {tok}"}) + "\n",
             time.time() - 90 * 86400)
        with mock_env(_env(self.base)):
            self.assertEqual([c for c, _f in at.sources(False, True, 30)], ["codex:history"])
        r, full = self.run_audit("--codex")
        self.assertEqual(_stores(full).get("Codex prompt history"), 1, r.stdout + r.stderr)
        day = time.strftime("%Y-%m-%d", time.gmtime(time.time() - 86400))
        rows = [ln for ln in full.splitlines() if ln.startswith("  S")]
        self.assertEqual(len(rows), 1, full)
        self.assertIn(f" kept {day}..{day} ", rows[0], "a history row has the date of its record, no time")

    def test_a_unicode_escape_in_a_json_string_is_decoded(self):
        bs = chr(92)
        value = "Kv7r" + bs + "u0041Q2x9"
        text = '{"password": "' + value + '"}'
        self.assertEqual(at._unescaped(value, text, text.index(value)), "Kv7rAQ2x9")

    def test_a_file_that_goes_away_before_its_worker_reads_it_is_unreadable(self):
        f = _put(self.base / "debug" / "gone.txt", "nothing\n")
        jobs = list(at._jobs([("claude:debug", f)]))
        f.unlink()
        at._detector._worker_init(at._detector.secret_rules(at._detector.load()), "fast")
        self.assertEqual(at.worker_jsonl(jobs[0][0])[2], {"unreadable": 1})

    def test_the_same_codex_session_in_both_session_folders_is_read_once(self):
        name = f"rollout-2026-12-01T10-00-00-{UUID}.jsonl"
        row = json.dumps({"type": "response_item", "timestamp": "2026-12-01T10:00:00Z", "payload": {
            "type": "message", "role": "user", "content": [{"type": "input_text", "text": "hello"}]}}) + "\n"
        _put(self.base / "codex" / "sessions" / "2026" / "12" / "01" / name, row)
        _put(self.base / "codex" / "archived_sessions" / name, row)
        _put(self.base / "codex" / "archived_sessions" / f"rollout-2026-12-02T10-00-00-{UUID[:-1]}7.jsonl", row)
        with mock_env(_env(self.base)):
            files = at.sources(False, True, 0)
        self.assertEqual(sorted(f.parent.name for c, f in files if c == "codex"), ["01", "archived_sessions"])

    def test_a_linked_projects_folder_is_named_for_the_stores_it_hides(self):
        outside = self.base / "outside"
        _put(outside / "-p" / UUID / "tool-results" / "a.txt", "nothing\n")
        (self.base / "claude").mkdir()
        (self.base / "claude" / "projects").symlink_to(outside, target_is_directory=True)
        linked: list = []
        at.store_files(self.base / "claude", None, 0, linked)
        self.assertEqual(sorted(c for c, _p in linked), ["claude:blocked", "claude:toolout"])
        self.assertEqual(at._not_read(linked, set(), [])[0],
                         "Not read: 1 link(s) in the client folders (Claude blocked call (auto mode), Claude saved "
                         "tool output); a link is never followed.")

    def test_an_iso_time_in_a_history_record_counts(self):
        self.assertEqual(at._stamp({"timestamp": "2026-12-20T10:11:12.345Z"}, "history"), "2026-12-20T10:11:12Z")
        self.assertEqual(at._stamp({"timestamp": "yesterday"}, "history"), "")


def _transcript_row(ts, text: str) -> str:
    """One Claude Code transcript line with a user prompt; `ts` is put in as given (a str is JSON text)."""
    stamp = ts if isinstance(ts, str) else json.dumps(ts)
    return '{"type": "user", "timestamp": ' + stamp + ', "message": {"content": ' + json.dumps(text) + '}}\n'


class CodexRound3Tests(unittest.TestCase):
    """Codex round 3 of #267: a transcript time that is no time (a lone surrogate escape, a password) neither ends the
    audit nor reaches the report; an ISO offset counts; no link under the transcript folders is followed; an expired
    active Codex session does not hide its archived copy; a key that only the job after an edge reads whole."""

    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="maisecrets-audit-stores-r3-"))
        self.addCleanup(shutil.rmtree, self.base, True)
        self.addCleanup(at._detector._worker_init, None, "fast")

    def run_audit(self, *extra) -> tuple:
        report = self.base / f"report-{len(list(self.base.glob('report-*')))}.txt"
        r = subprocess.run([sys.executable, str(SCRIPTS / "audit_transcripts.py"), "--workers", "1", "--out",
                            str(report), *extra], capture_output=True, text=True, encoding="utf-8",
                           env=_env(self.base), timeout=180)
        return r, report.read_text(encoding="utf-8") if report.exists() else ""

    def test_a_transcript_time_with_a_lone_surrogate_never_ends_the_audit(self):
        lone = chr(92) + "u" + "d8" + "00"
        tok = _tokens.gitlab_pat()
        proj = self.base / "claude" / "projects" / "-p"
        _put(proj / f"{UUID}.jsonl", _transcript_row('"2026-11-1' + lone + 'T10:00:00Z"', f"GITLAB_TOKEN={tok}")
             + _transcript_row('"2026-11-12T10:00:00Z"', "hello"), time.time() - 3600)
        for mode in ((), ("--full",)):
            r, full = self.run_audit("--all", *mode)
            self.assertNotIn("Traceback", r.stderr, f"{mode}: {r.stderr[-2000:]}")
            self.assertEqual(r.returncode, 1, f"{mode}: {r.stdout}")
            self.assertEqual(len([ln for ln in full.splitlines() if ln.startswith("  S")]), 1, full)
            self.assertNotIn(tok, r.stdout + r.stderr + full)

    def test_a_transcript_time_that_holds_other_text_is_not_shown(self):
        word = "Kv7r" + "Q2x9mP" + "zzAb"
        tok = _tokens.gitlab_pat()
        _put(self.base / "claude" / "projects" / "-p" / f"{UUID}.jsonl",
             _transcript_row(json.dumps(word), f"GITLAB_TOKEN={tok}"))
        r, full = self.run_audit("--all")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertNotIn(word[:10], r.stdout + r.stderr + full)
        self.assertNotIn(word[:6], r.stdout + full)

    def test_a_time_is_built_from_its_numbers_and_honours_its_offset(self):
        self.assertEqual(at._stamp({"timestamp": "2026-12-20T23:30:00-05:00"}, "history"), "2026-12-21T04:30:00Z")
        self.assertEqual(at._stamp({"timestamp": "2026-12-20T23:30:00.123+0100"}, ""), "2026-12-20")
        self.assertEqual(at._stamp({"timestamp": "2026-12-20T10:00:00Z"}, ""), "2026-12-20")
        self.assertEqual(at._stamp({"timestamp": "2026-12-20"}, ""), "2026-12-20")
        self.assertEqual(at._stamp({"ts": 1766000000}, "history"), "2025-12-17T19:33:20Z")
        for bad in ("Kv7rQ2x9mPzz", "2026-13-40T10:00:00Z", "2026-11-1" + chr(0xD800), "", None, True, ["x"]):
            self.assertEqual(at._stamp({"timestamp": bad}, ""), "", repr(bad)[:12])
            self.assertEqual(at._stamp({"timestamp": bad}, "history"), "")

    def test_the_report_writer_never_fails_on_a_character_with_no_utf8_form(self):
        out = self.base / "r.txt"
        self.assertTrue(at.save_report(out, "a" + chr(0xD800) + "b\n", False))
        self.assertEqual(out.read_text(encoding="utf-8"), "a?b\n")
        boom = UnicodeEncodeError("utf-8", "x", 0, 1, "no form")
        with mock.patch.object(at, "write_report", side_effect=boom), \
                mock.patch("sys.stdout", new=__import__("io").StringIO()) as shown:
            self.assertFalse(at.save_report(out, "x", False))
        self.assertIn("could not be written (UnicodeEncodeError)", shown.getvalue())

    def test_a_key_in_a_file_with_crlf_line_ends_is_found_once_whole_at_an_edge_in_both_modes(self):
        key = _long_pem(5, 13_600, width=100)
        line = "2026-12-20T10:00:00.000Z [DEBUG] step ok, nothing to report here at all\n"
        head = line * ((at.JOB_BYTES - 40) // len(line))
        head += "x" * (at.JOB_BYTES - 40 - len(head) - 1) + "\n"
        f = _put(self.base / "debug" / "crlf.txt", (head + key + "\n" + line * 20).replace("\n", "\r\n").encode())
        for mode in ("fast", "full"):
            values = _raw_values(f, "claude:debug", mode)
            self.assertEqual(values.count(key.replace("\n", "\r\n")), 1, mode)   # the value as the file holds it
            self.assertEqual(len([v for v in values if "PRIVATE" in v]), 1, f"{mode}: no piece of it")

    def test_a_history_record_with_an_invalid_offset_counts_by_its_files_time(self):
        for bad in ("+01:99", "+24:00", "-99:00", "+0160"):
            self.assertEqual(at._stamp({"timestamp": "2026-12-20T10:00:00" + bad}, "history"), "", bad)
        tok = _tokens.gitlab_pat()
        inside = time.gmtime(time.time() - 30 * 86400 + 3600)   # an hour inside the period, before the offset
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S", inside) + "+01:99"
        _put(self.base / "claude" / "history.jsonl", json.dumps({"display": f"x {tok}", "timestamp": stamp}) + "\n",
             time.time() - 3600)
        r, full = self.run_audit("--claude")
        self.assertEqual(_stores(full).get("Claude prompt history"), 1, r.stdout + r.stderr)
        self.assertNotIn(tok, r.stdout + r.stderr + full)

    def test_no_link_under_the_transcript_folders_is_followed(self):
        outside = self.base / "outside"
        _put(outside / "-q" / f"{UUID}.jsonl", "{}\n")
        _put(outside / "rollout-x.jsonl", "{}\n")
        claude, codex = self.base / "claude", self.base / "codex"
        _put(claude / "projects" / "-p" / f"{UUID}.jsonl", "{}\n")
        (claude / "projects" / "-p" / "linked.jsonl").symlink_to(outside / "rollout-x.jsonl")
        (claude / "projects" / "linked-project").symlink_to(outside / "-q", target_is_directory=True)
        codex.mkdir()
        (codex / "sessions").symlink_to(outside, target_is_directory=True)
        (codex / "archived_sessions").symlink_to(outside, target_is_directory=True)
        linked: list = []
        with mock_env(_env(self.base)):
            files = at.sources(True, True, 0, linked=linked)
        self.assertEqual([(c, f.name) for c, f in files], [("claude", f"{UUID}.jsonl")])
        self.assertEqual(sorted((c, p.name) for c, p in linked), [
            ("claude", "linked-project"), ("claude", "linked.jsonl"), ("codex", "archived_sessions"),
            ("codex", "sessions")])
        r, _full = self.run_audit("--all")
        self.assertIn("Not read: 4 link(s) in the client folders (Claude session transcript, Codex session "
                      "transcript); a link is never followed.", r.stdout)

    def test_an_expired_active_codex_session_does_not_hide_its_archived_copy(self):
        def row(text):
            return json.dumps({"type": "response_item", "timestamp": "2026-12-01T10:00:00Z", "payload": {
                "type": "message", "role": "user", "content": [{"type": "input_text", "text": text}]}}) + "\n"
        codex = self.base / "codex"
        _put(codex / "sessions" / "old.jsonl", row("a"), time.time() - 90 * 86400)
        _put(codex / "archived_sessions" / "old.jsonl", row("a"))
        _put(codex / "sessions" / "same.jsonl", row("b"))
        _put(codex / "archived_sessions" / "same.jsonl", row("b"))
        _put(codex / "sessions" / "differ.jsonl", row("c"))
        _put(codex / "archived_sessions" / "differ.jsonl", row("c") + row("d"))
        with mock_env(_env(self.base)):
            files = sorted((f.parent.name, f.name) for _c, f in at.sources(False, True, 30))
        self.assertEqual(files, [("archived_sessions", "differ.jsonl"), ("archived_sessions", "old.jsonl"),
                                 ("sessions", "differ.jsonl"), ("sessions", "same.jsonl")])

    def test_a_key_that_only_the_job_after_an_edge_reads_whole_is_found_once_in_both_modes(self):
        key = _long_pem(5, 13_600, width=100)              # 18,379 bytes in lines of 100 characters
        self.assertGreater(len(key), at.TEXT_OVERLAP)
        line = "2026-12-20T10:00:00.000Z [DEBUG] step ok, nothing to report here at all\n"
        head = line * ((at.JOB_BYTES - 40) // len(line))
        head += "x" * (at.JOB_BYTES - 40 - len(head) - 1) + "\n"
        short = _put(self.base / "debug" / "short.txt", head + key + "\n" + line * 20)
        long_ = _put(self.base / "debug" / "long.txt", head + key + "\n" + line * 4000)
        for f, modes in ((short, ("fast", "full")), (long_, ("fast",))):
            for mode in modes:
                values = _raw_values(f, "claude:debug", mode)
                self.assertEqual(values.count(key), 1, f"{mode} {f.name}")
                self.assertEqual([v for v in values if v != key and "PRIVATE" in v], [], f"{mode}: no piece")


class FullModeTests(unittest.TestCase):
    def test_full_scans_each_part_of_a_text_store_whole(self):
        base = Path(tempfile.mkdtemp(prefix="maisecrets-audit-stores-fullmode-"))
        self.addCleanup(shutil.rmtree, base, True)
        f = _put(base / "debug" / "x.txt", _straddling(_value()))
        self.assertGreater(len(at._cut(f.read_text(encoding="utf-8"))), 1, "premise: the fast scan cuts it")
        seen = []
        real = at.record_hits

        def spy(detect, segs, *a, **k):
            seen.append(len(segs))
            return real(detect, segs, *a, **k)
        at._detector._worker_init(at._detector.secret_rules(at._detector.load()), "full")
        self.addCleanup(at._detector._worker_init, None, "fast")
        with mock.patch.object(at, "record_hits", spy):
            for job, _s in at._jobs([("claude:debug", f)]):
                at.worker_jsonl(job)
        self.assertEqual(seen, [1])


if __name__ == "__main__":
    unittest.main()
