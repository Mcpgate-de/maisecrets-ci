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
        path.write_text(text, encoding="utf-8")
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
                         "b1x2y3z4", str(self.base)):
                self.assertNotIn(part, text, f"{name}: a file name or folder of a store is printed")

    def test_a_binary_file_and_a_link_are_not_read_as_text(self):
        _r, full = self.runs["default"]
        self.assertIn("Not scanned: 1 binary file(s).", full)
        self.assertEqual(self.by_store("default")["Claude debug log"], 1)
        rows = [ln for ln in full.splitlines() if ln.startswith("  S") and "Claude debug log" in ln]
        self.assertEqual(len(rows), 1)
        self.assertIn("in 1 session(s)", rows[0], "debug/latest is a link to the same log, read once")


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


if __name__ == "__main__":
    unittest.main()
