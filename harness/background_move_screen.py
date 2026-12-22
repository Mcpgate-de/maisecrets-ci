"""A command that the client moves to the background after a minute (#242): the real interactive claude client in a
pseudo-terminal, with this plugin and its mod, against the fake upstream (harness/fake_anthropic.py).

    python3 harness/background_move_screen.py   # needs pyte (pip install pyte==0.8.2), a POSIX pty and claude on PATH

From Claude Code 2.1.352 an interactive session moves a foreground command that is over a minute old to the background
when a message waits for the model and telemetry is off (not in `claude -p`). Its PostToolUse hook then sees an empty
success with no output. The fake model runs a command that prints a synthetic token and sleeps 75 s; after 65 s the
person types a message. When the task notification comes, the model reads the output file. Measured on 2.1.354: the
moved result and the notification hold no output, only the path of the output file. Checks:

- the client moved the command for the message (else the scenario tested nothing);
- a successful Read of the output file that the client named for that Bash call reached the model, with the token
  masked and the line printed after the move (tool calls and results joined by tool_use_id);
- the token is in no model request, no transcript and no debug log (each must exist), on every path: the moved
  result, the notification, and the Read of the output file;
- the run reached its end in time.

A client before 2.1.352 skips (exit 0). `--disable-background-tasks` runs the same scenario with
CLAUDE_CODE_DISABLE_BACKGROUND_TASKS=1: the command must then not move, and its Bash result must reach the model
masked. A failed or unreadable `claude --version` fails.

Exit 0 when every check holds. Each run writes into a temp folder; nothing of the person's own config is read.
"""
from __future__ import annotations

import fcntl
import json
import os
import pty
import re
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import termios
import time
import urllib.request
from pathlib import Path

import pyte

import _client
import run as R
import screen as S
from _settle import settle
from fake_anthropic import OUTPUT_FILE

ROOT = Path(__file__).resolve().parent.parent
PORT = int(os.environ.get("MAISECRETS_HARNESS_PORT") or 8791) + 23
TOKEN = "glpat-" + "HARNESSmove1234567890abc"   # synthetic: a GitLab token shape, split so the repo scan stays clean
QUEUE = 65          # s: the person's message comes when the command is over a minute old
SLEEP = 75          # s: the command runs on after the move
END = "BGMOVE-42"   # printed as BGMOVE-$((40+2)): the command text never holds it
MOVED = "moved to the background (ID: "
FOR_MESSAGE = "so that a message that arrived while it was running can reach you"


def run(disable: bool) -> list[str]:
    run_dir = Path(tempfile.mkdtemp(prefix="ms-bgmove-screen-"))
    cwd, out, cfg, home, dump = (run_dir / n for n in ("proj", "upstream", "config", "home", "dump"))
    for d in (cwd, out, cfg, home, dump):
        d.mkdir()
    (cwd / "tok.txt").write_text(f"TOKEN={TOKEN}\n")
    (home / "config.json").write_text(json.dumps({"backend": "jsonfile", "allow_plaintext_store": True}))
    (cfg / ".claude.json").write_text(json.dumps({
        "hasCompletedOnboarding": True, "theme": "dark", "numStartups": 5,
        "customApiKeyResponses": {"approved": [S.KEY[-20:]], "rejected": []},
        "projects": {str(cwd.resolve()): {"hasTrustDialogAccepted": True, "hasCompletedProjectOnboarding": True}},
    }))
    dump_cmd = f"{sys.executable} {ROOT / 'harness' / 'dump_hook.py'}"
    (run_dir / "settings.json").write_text(json.dumps({"hooks": {
        ev: [{"hooks": [{"type": "command", "command": dump_cmd}]}] for ev in ("PostToolUse", "UserPromptSubmit")}}))
    (run_dir / "scenario.json").write_text(json.dumps({"turns": [
        {"match": "BGMOVE-CHECK", "tool": "Bash",
         "input": {"command": f"cat tok.txt; sleep {SLEEP}; echo BGMOVE-$((40+2))", "description": "run the check"}},
        # the notification names the output file; the model reads it, as the client tells it to
        {"match": "<task-notification>", "tool": "Read", "input": {"file_path": "/missing.output"},
         "input_from": {"file_path": OUTPUT_FILE}},
        {"match": END, "text": "BGMOVE-DONE"},
        {"match": "BGMOVE-QUEUED", "text": "noted"},
        {"text": "waiting"}, {"text": "waiting"}, {"text": "waiting"}]}))
    srv = subprocess.Popen([sys.executable, str(ROOT / "harness" / "fake_anthropic.py"), str(run_dir / "scenario.json"),
                            str(out), str(PORT)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{PORT}/", timeout=0.2)
                break
            except Exception:  # noqa: BLE001 - not up yet
                time.sleep(0.1)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("CLAUDE", "ANTHROPIC", "MAISECRETS"))}
        env.update(ANTHROPIC_BASE_URL=f"http://127.0.0.1:{PORT}", ANTHROPIC_API_KEY=S.KEY, CLAUDE_CONFIG_DIR=str(cfg),
                   CLAUDE_CODE_MAX_RETRIES="0", CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1", DISABLE_TELEMETRY="1",
                   TERM="xterm-256color", COLORTERM="truecolor", COLUMNS=str(S.COLS), LINES=str(S.ROWS),
                   MAISECRETS_HOME=str(home), MAISECRETS_GUARD_CLIPBOARD="off", MAISECRETS_DUMP=str(dump))
        if disable:
            env["CLAUDE_CODE_DISABLE_BACKGROUND_TASKS"] = "1"
        args = [shutil.which("claude") or "claude", "--plugin-dir", str(ROOT), "--permission-mode", "default",
                "--allowedTools", "Bash,Read", "--settings", str(run_dir / "settings.json"),
                "--debug-file", str(run_dir / "debug.log")]
        failures = _drive(args, env, cwd, out, disable)
    finally:
        srv.terminate()
    failures += check(run_dir, disable)
    if failures:
        failures.append(f"run folder: {run_dir}")
    else:
        shutil.rmtree(run_dir, ignore_errors=True)
    return failures


# the checks of harness/run.py background_failures, per variant. With the move: a successful Read of the output file
# after the notification named it, with the token masked and the line printed after the move; the moved call's
# result and the notification hold no output. Without it: the Bash result itself, masked
MOVED_EXPECT = {"expect_output_read": ["TOKEN"], "output_read_extra": [END], "output_read_after_notice": True,
                "expect_bash_result_not": ["TOKEN=", END], "expect_notice_without": ["TOKEN=", END]}
KEPT_EXPECT = {"expect_bash_result": ["TOKEN"], "bash_result_extra": [END]}


def reached(paths: list, disable: bool) -> list[str]:
    """What the model must have got at the end of the variant. The failures, or none."""
    return R.background_failures(KEPT_EXPECT if disable else MOVED_EXPECT, paths)


def moved_payload_failures(posts: list, moved_ids: set) -> list[str]:
    """The PostToolUse payload of the moved call (by its tool_use_id) must be the empty success of 2.1.352: a
    tool_response with stdout and stderr, both empty."""
    mine = [p for p in posts if p.get("tool_use_id") in moved_ids]
    if moved_ids and not mine:
        return ["no PostToolUse payload of the moved call (by its tool_use_id): the hook's view of it was not checked"]
    fails = []
    for p in mine:
        resp = p.get("tool_response")
        if not isinstance(resp, dict) or "stdout" not in resp or "stderr" not in resp:
            fails.append("the PostToolUse payload of the moved call has no tool_response with stdout and stderr: "
                         "find out what changed")
        elif str(resp["stdout"]).strip() or str(resp["stderr"]).strip():
            fails.append("PostToolUse of the moved call got output, not the empty success of 2.1.352: find out "
                         "what changed and update docs/THREAT-MODEL.md")
    return fails


def check(run_dir: Path, disable: bool) -> list[str]:
    failures = []
    paths = sorted((run_dir / "upstream").glob("request_*.json"))
    calls = [(c, R._decoded(r.get("content"))) for c, r in R.tool_exchanges(paths) if c.get("name") == "Bash" and r]
    results = [t for _c, t in calls]
    moved_ids = {c.get("id") for c, t in calls if MOVED in t}
    moved = bool(moved_ids)
    posts = [json.loads(p.read_text()) for p in sorted((run_dir / "dump").glob("*PostToolUse_Bash.json"))]
    bash_out = [str((p.get("tool_response") or {}).get("stdout", "")) for p in posts]
    print(f"     moved={moved} requests={len(paths)} PostToolUse Bash stdout={bash_out!r}")
    for r in sorted(set(results)):
        print(f"     Bash result: {r[:220]!r}")
    failures += reached(paths, disable)
    if not posts:
        failures.append("no PostToolUse payload of the Bash call was recorded: the hook's view was not checked")
    if disable:
        if moved:
            failures.append("CLAUDE_CODE_DISABLE_BACKGROUND_TASKS=1 and the command still moved to the background")
    else:
        if not moved or not any(FOR_MESSAGE in r for r in results):
            failures.append("the client did not move the command for the waiting message: the scenario tested "
                            "nothing (a client before 2.1.352, or the move has another condition now)")
        failures += moved_payload_failures(posts, moved_ids)
    transcripts = list((run_dir / "config" / "projects").rglob("*.jsonl"))
    if not transcripts:
        failures.append("no transcript was written: the check of the transcript would read nothing")
    if not (run_dir / "debug.log").is_file():
        failures.append("no debug log was written: the check of the debug log would read nothing")
    counts = sorted((run_dir / "upstream").glob("count_tokens_*.json"))
    places = {"a request to the upstream": paths + counts, "the transcript": transcripts,
              "the debug log": [run_dir / "debug.log"]}
    for where, files in places.items():
        hits = sum(f.read_text(errors="replace").count(TOKEN) for f in files if f.is_file())
        if hits:
            failures.append(f"LEAK: the token is in {where} ({hits} times)")
    return failures


def _drive(args, env, cwd, out, disable) -> list[str]:
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(cwd)
        os.execvpe(args[0], args, env)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", S.ROWS, S.COLS, 0, 0))
    scr = S._Screen(S.COLS, S.ROWS)
    stream = pyte.ByteStream(scr)

    def pump(secs):
        got = False
        end = time.time() + secs
        while time.time() < end:
            r, _, _ = select.select([fd], [], [], 0.1)
            if r:
                try:
                    b = os.read(fd, 65536)
                except OSError:
                    return None
                stream.feed(re.sub(rb"\x1b\[[<>?][0-9;]*[mu]", b"", b))
                got = True
        return got

    def done() -> bool:
        return not reached(sorted(out.glob("request_*.json")), disable)

    try:
        pump(10)   # the start: no sign tells when the client reads keys
        for c in "BGMOVE-CHECK: run the check":
            os.write(fd, c.encode())
            pump(0.02)
        pump(0.4)
        os.write(fd, b"\r")
        # a message of the person while the command runs: the client moves the command so that it reaches the model
        pump(QUEUE)
        for c in "BGMOVE-QUEUED: and then?":
            os.write(fd, c.encode())
            pump(0.02)
        pump(0.4)
        os.write(fd, b"\r")
        # the command runs SLEEP s; then the notification, the read and its answer
        ended = settle(pump, SLEEP + 60, done, quiet=4.0)
    finally:
        for b in (b"\x03", b"\x03"):
            try:
                os.write(fd, b)
            except OSError:
                pass
            pump(0.8)
        try:
            os.kill(pid, 9)
        except OSError:
            pass
    if not ended:
        return [f"the run did not reach its end in {SLEEP + 60} s (the client ended, or the last answer never came)"]
    return []


def main() -> int:
    version = _client.version()
    if version is None:
        print("FAIL `claude --version` failed or named no version: nothing was tested")
        return 1
    if version < (2, 1, 352):
        # the move for a waiting message comes with 2.1.352; an older client has nothing of it to test
        print(f"SKIP  this client ({'.'.join(map(str, version))}) does not move a command for a message")
        return 0
    variants = [True] if "--disable-background-tasks" in sys.argv else [False]
    failures = []
    for disable in variants:
        print(f"[run] CLAUDE_CODE_DISABLE_BACKGROUND_TASKS={'1' if disable else 'unset'}")
        failures += run(disable)
    for f in failures:
        print("FAIL", f)
    if not failures:
        print("OK  the moved command's output reached the model only masked; no request, transcript or debug log "
              "holds the token")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
