#!/usr/bin/env python3
"""The Monday format queue as one issue per week (#307).

    python3 scripts/format_queue_issue.py [--intake DIR] [--drift FILE] [--drafts DIR] [--dry-run]

On Mondays format_intake (scripts/format_intake.py --hand-over) and coverage_drift (scripts/coverage_drift.py --queue,
then scripts/draft_format_rules.py) write their queues as artifacts. Until #307 each turned red on an item, every
Monday, and the queue stayed an artifact nobody opened. This script, the job format_queue_publish, reads only those
artifacts and opens or updates ONE issue for the ISO week, titled "Format intake: week 2026-W53":

- the gaps first: new catalog rules that maisecrets misses even after a label;
- then the candidates: new catalog rules it finds only after a label;
- then the intake items: new and changed entries of the format lists, open format reports, changelog posts;
- the sources and catalogs that were not read, the drafted prefix rules (format-drafts/), and the job artifacts.

An issue opens only for a gap, a candidate, an intake item or a source not read; the drafts alone open none (they
are drafted for every rule found only after a label, also the ones decided long ago). No duplicate: the issue of the
week is found by its title among all issues, open or closed, and its description is replaced. A POST that ends in a
5xx or a broken connection reads the issue list again before it tries once more, as the server may have made it.

The drafts do not go into a merge request: a line of prefixes-draft.txt is the long form of
maisecrets/detection/rules/prefixes.txt and is not committable as it is. Each needs its class template in
tests/test_catalog_prefixes.py, a check against the rule ids already in prefixes.txt, the FP bank, CredData and the
gate (docs/DETECTION-COVERAGE.md, CONTRIBUTING.md); a person or an agent takes them from the issue.

The token is FORMAT_WATCH_TOKEN, as in scripts/sort_format_watch.py --publish, whose GitLab requests (and their waits
after a 429, a 5xx or a broken read) this script uses. It exits 0 when the issue is filed or nothing is to file, and 1
on its own failure: an artifact that is no queue as the jobs write it, or a request that fails. Every upstream text
goes into the issue as inline code, so it cannot mention a person, reference an issue or start a quick action.
"""
from __future__ import annotations

import argparse
import datetime
import http.client
import json
import os
import re
import sys
import time
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import _fetch_retry  # noqa: E402
import sort_format_watch as sfw  # noqa: E402

MAX_LINES = 300   # lines per section; the rest is in the artifact
MAX_FILE = 5_000_000   # bytes of one artifact file
MAX_DESCRIPTION = 900_000   # characters; GitLab takes up to 1,048,576
WINDOW = 600   # seconds after which no request waits to try again
JOB_URL = re.compile(r"https://[A-Za-z0-9.-]+(?::[0-9]+)?/[\w.-]+(?:/[\w.-]+)*/-/jobs/[0-9]+")
ITEM_URL = re.compile(r"https://[A-Za-z0-9.-]+(?::[0-9]+)?(?:/[\w.~%+=&?#:,-]*)*")   # no @: no mention in a link
INTAKE_KINDS = (("watch-new", "new entries of the format lists"), ("watch-changed", "changed entries of the format "
                "lists"), ("report", "open format reports"), ("feed", "changelog posts about token formats"))


class Unreadable(Exception):
    """An artifact that is no queue as the jobs write it."""


def week_title(day: datetime.date) -> str:
    year, week, _ = day.isocalendar()
    return f"Format intake: week {year}-W{week:02d}"


def code(value) -> str:
    """Upstream text as inline code on one line: no mention, reference or quick action, no way out of the span."""
    text = re.sub(r"\s+", " ", str(value)).strip().replace("`", "'")[:200]
    return f"`{text}`" if text else "`(empty)`"


def read(path: Path) -> str | None:
    """The text of an artifact file, None when it is absent."""
    if not os.path.lexists(path):
        return None
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_FILE:
        raise Unreadable(f"{path} is no regular file of at most {MAX_FILE} bytes")
    return path.read_text(encoding="utf-8")


def _strings(values, n: int, where: str) -> list:
    if not isinstance(values, list) or not all(isinstance(v, list) and len(v) == n and all(isinstance(x, str)
                                                                                            for x in v)
                                               for v in values):
        raise Unreadable(f"{where}: no list of {n} strings each")
    return values


def load_intake(d: Path) -> dict | None:
    """{items, job_url, unread} of format-intake/, or None without a queue."""
    text = read(d / "queue.jsonl")
    if text is None:
        return None
    items = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except ValueError as e:
            raise Unreadable(f"queue.jsonl line {n}: {type(e).__name__}") from None
        if not isinstance(item, dict) or not all(isinstance(item.get(k, ""), str)
                                                 for k in ("kind", "source", "item", "url", "date")):
            raise Unreadable(f"queue.jsonl line {n}: no item")
        items.append(item)
    meta = json.loads(read(d / "source.json") or "{}")
    if not isinstance(meta, dict) or not isinstance(meta.get("job_url", ""), str) \
            or not all(isinstance(p, str) for p in meta.get("unread", [])):
        raise Unreadable("source.json: no job URL and list of sources")
    return {"items": items, "job_url": meta.get("job_url", ""), "unread": list(meta.get("unread", []))}


def load_drift(f: Path) -> dict | None:
    """{gaps, candidates, unread, job_url} of coverage_drift --queue, or None without one."""
    text = read(f)
    if text is None:
        return None
    try:
        data = json.loads(text)
    except ValueError as e:
        raise Unreadable(f"{f.name}: {type(e).__name__}") from None
    if not isinstance(data, dict) or not isinstance(data.get("job_url", ""), str) \
            or not isinstance(data.get("unread", {}), dict) \
            or not all(isinstance(k, str) and isinstance(v, str) for k, v in data.get("unread", {}).items()):
        raise Unreadable(f"{f.name}: no drift queue")
    return {"gaps": _strings(data.get("gaps", []), 2, "gaps"),
            "candidates": _strings(data.get("candidates", []), 2, "candidates"),
            "unread": data.get("unread", {}), "job_url": data.get("job_url", "")}


def load_drafts(d: Path) -> list:
    text = read(d / "prefixes-draft.txt")
    return [line for line in (text or "").splitlines() if line.strip()]


def _capped(lines: list, artifact: str) -> list:
    if len(lines) <= MAX_LINES:
        return lines
    return lines[:MAX_LINES] + [f"- and {len(lines) - MAX_LINES} more in the artifact of {artifact}"]


def _artifact(job_url: str) -> str:
    return f"{job_url}/artifacts/browse" if JOB_URL.fullmatch(job_url or "") else ""


def description(intake: dict | None, drift: dict | None, drafts: list, pipeline_url: str = "") -> str | None:
    """The issue text, or None when there is nothing for a person."""
    gaps = (drift or {}).get("gaps", [])
    candidates = (drift or {}).get("candidates", [])
    items = (intake or {}).get("items", [])
    unread = [f"catalog {code(c)}: 0 rules read at {code(commit)}; its layout changed"
              for c, commit in sorted((drift or {}).get("unread", {}).items())]
    unread += [f"intake source {code(p)}" for p in (intake or {}).get("unread", [])]
    if not (gaps or candidates or items or unread):
        return None
    out = ["The weekly format queue (scripts/format_queue_issue.py). Work it from the top: a gap first, then a "
           "candidate, then the intake (docs/DETECTION-COVERAGE.md, loops 2 and 3). Close the issue when the week's "
           "queue is worked; the next Monday opens the next week's issue.", ""]
    if pipeline_url and ITEM_URL.fullmatch(pipeline_url):
        out += [f"Pipeline: {pipeline_url}", ""]
    out += [f"## Gaps: new catalog rules that maisecrets misses even after a label ({len(gaps)})", ""]
    out += _capped([f"- {code(c)} {code(r)}" for c, r in gaps], "coverage_drift") or ["- none"]
    out += ["", f"## Candidates: new catalog rules found only after a label ({len(candidates)})", ""]
    out += _capped([f"- {code(c)} {code(r)}" for c, r in candidates], "coverage_drift") or ["- none"]
    out += ["", f"## Intake ({len(items)})", ""]
    if intake is None:
        out += ["- format_intake wrote no queue: see its job", ""]
    for kind, head in INTAKE_KINDS + tuple((k, k) for k in sorted({i.get("kind", "") for i in items}
                                                                       - {k for k, _ in INTAKE_KINDS})):
        rows = [i for i in items if i.get("kind", "") == kind]
        if rows:
            out += [f"### {head} ({len(rows)})", ""]
            out += _capped([f"- {code(i.get('source', ''))}: {code(i.get('item', ''))}"
                            + (f" {i['url']}" if ITEM_URL.fullmatch(i.get("url", "")) else "")
                            + (f", {code(i['date'])}" if i.get("date") else "") for i in rows], "format_intake")
            out.append("")
    if unread:
        out += [f"## Not read ({len(unread)})", ""] + [f"- {u}" for u in unread] + [""]
    if drafts:
        shown = drafts[:MAX_LINES]
        out += [f"## Drafted prefix rules ({len(drafts)})", "",
                "scripts/draft_format_rules.py drafts one for every catalog rule found only after a label, new or "
                "not. A draft is not committable as it is: it needs its class template in "
                "tests/test_catalog_prefixes.py (templates-draft.txt holds it), a check against the ids already in "
                "prefixes.txt, the FP bank, CredData and the gate. No job opens a merge request for them.", "",
                *sfw.fenced("\n".join(shown))]
        if len(drafts) > len(shown):
            out.append(f"- and {len(drafts) - len(shown)} more in format-drafts/prefixes-draft.txt")
        out.append("")
    links = [(name, _artifact(src.get("job_url", ""))) for name, src in (("format_intake", intake or {}),
                                                                          ("coverage_drift", drift or {}))]
    links = [(n, u) for n, u in links if u]
    if links:
        out += ["## Artifacts", ""] + [f"- {n}: {u}" for n, u in links] + [""]
    out.append("Written by scripts/format_queue_issue.py; it never holds an example value.")
    text = "\n".join(out) + "\n"
    if len(text) > MAX_DESCRIPTION:
        text = text[:MAX_DESCRIPTION] + "\n\n(cut: the rest is in the artifacts)\n"
    return text


def file_issue(title: str, text: str) -> str:
    """Open the issue of the week, or replace the description of the one that exists (open first, else closed)."""
    for attempt in range(2):
        known = sfw.Issues()
        mine = known.titled(title, "opened") or known.titled(title, "closed")
        if mine:
            sfw._api("PUT", f"/issues/{mine[0]['iid']}", {"description": text})
            return f"issue updated: #{mine[0]['iid']} {title}"
        try:
            made = sfw._api("POST", "/issues", {"title": title, "description": text, "labels": sfw.LABEL})
            return f"issue opened: #{made['iid']} {title}"
        except (urllib.error.URLError, OSError, http.client.HTTPException) as e:
            # a 429 was waited out by _request already; after a 5xx or a broken connection the issue may exist, so
            # the list is read again before a second POST
            if attempt or getattr(e, "code", None) == 429 or not _fetch_retry.transient(e):
                raise
            print(f"opening the issue failed ({_fetch_retry.describe(e)}): reading the issue list again")
    raise AssertionError("unreachable")


def main(argv: list) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--intake", type=Path, default=Path("format-intake"))
    ap.add_argument("--drift", type=Path, default=Path("coverage-drift-queue.json"))
    ap.add_argument("--drafts", type=Path, default=Path("format-drafts"))
    ap.add_argument("--dry-run", action="store_true", help="print the issue, send nothing")
    a = ap.parse_args(argv)
    try:
        intake, drift, drafts = load_intake(a.intake), load_drift(a.drift), load_drafts(a.drafts)
    except (Unreadable, ValueError, UnicodeDecodeError) as e:
        print(f"the queue is no queue as the jobs write it: {e}; nothing filed")
        return 1
    text = description(intake, drift, drafts, os.environ.get("CI_PIPELINE_URL", ""))
    title = week_title(datetime.datetime.now(datetime.timezone.utc).date())
    if text is None:
        print("nothing in the format queue this week: no issue")
        return 0
    if a.dry_run:
        print(f"{title}\n\n{text}")
        return 0
    sfw._deadline = time.monotonic() + WINDOW
    try:
        print(file_issue(title, text))
    finally:
        sfw._deadline = None
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
