"""The redact adapter (bench/adapters/redact.py): what it sends to `evaluate -creddetx` and how it reads the answer.

Run: python3 -m unittest tests.test_bench_redact_adapter -v
A small Python script stands in for the Go binary; the real binary is built from source (the adapter's docstring).
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp home, never the real one

from bench.adapters import _proc, redact  # noqa: E402

# a stand-in for `evaluate -creddetx`: it refuses an empty id or text as the real one does, and reports the span of
# each "KEY" in the text, in code points (a Python str index is one)
_STANDIN = """import json, sys
assert sys.argv[1:] == ["-creddetx"], sys.argv
for n, line in enumerate(sys.stdin, 1):
    r = json.loads(line)
    if not r.get("id") or not r.get("text"):
        sys.stderr.write(f"row {n} requires id and text\\n"); sys.exit(1)
    t, spans, i = r["text"], [], r["text"].find("KEY")
    while i >= 0:
        spans.append({"start": i, "end": i + 3}); i = t.find("KEY", i + 1)
    print(json.dumps({"id": r["id"], "spans": spans}))
"""
_FIXTURE = "test-fixture-value"      # names itself; stands for a case value that must not show in an error


def _case(text: str) -> dict:
    return {"id": "x", "text": text, "channel": "tool", "context": {}, "spans": []}


def _record(rev: str = redact.COMMIT, modified: str = "false", path: str = redact.PACKAGE, extra: str = "",
            flags: int = 2, newline: bool = True, longer: int = 0) -> bytes:
    """A build record as Go writes it into a binary (debug/buildinfo): the magic at a 16-byte boundary, pointer size,
    flags 2 (strings inline), then the Go version and the module text between 16 sentinel bytes, each with its length
    as a varint."""
    lines = f"path\t{path}\nmod\t{path}\t(devel)\t\nbuild\tvcs=git\n"
    if rev:
        lines += f"build\tvcs.revision={rev}\n"
    if modified:
        lines += f"build\tvcs.modified={modified}\n"
    text = (lines + extra) if newline else (lines + extra).rstrip("\n")
    mod = bytes.fromhex("3077af0c9274080241e1c107e6d618e6") + text.encode() + \
        bytes.fromhex("f932433186182072008242104116d8f2")

    def var(n: int) -> bytes:
        out = b""
        while n >= 0x80:
            out, n = out + bytes([n & 0x7F | 0x80]), n >> 7
        return out + bytes([n])
    return redact._MAGIC + bytes([8, flags]) + b"\0" * 16 + var(8) + b"go1.27.5" + var(len(mod) + longer) + mod


# the stand-in is a sh script, which Windows cannot start; the parser and the build record are tested there too
_STARTS_A_STAND_IN = unittest.skipIf(os.name == "nt", "the stand-in for the binary is a sh script")


class RedactAdapter(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="bench-redact-test-")
        self.bin = os.path.join(self.dir, "evaluate")
        self.n = 0
        redact._SNAPSHOT.clear()
        self.write(_STANDIN)
        env = mock.patch.dict(os.environ, {redact.ENV: self.bin})
        env.start()
        self.addCleanup(env.stop)
        self.addCleanup(redact._SNAPSHOT.clear)

    def write(self, src: str, record=None, to: str = ""):
        """A stand-in at `to` (default: BENCH_REDACT's file). `src` is its Python program, in a file of its own, run
        by a sh wrapper; after the wrapper's exec line, which sh never reads past, the build record (default: the
        pinned one; b"" for none)."""
        self.n += 1
        script = os.path.join(self.dir, f"standin{self.n}.py")
        with open(script, "w", encoding="utf-8") as fh:
            fh.write(src)
        head = f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n'.encode()
        head += b"#" * (-len(head) % 16)
        with open(to or self.bin, "wb") as fh:
            fh.write(head + (_record() if record is None else record))
        os.chmod(to or self.bin, 0o700)

    def echo(self, out: str, err: bytes = b""):
        """A stand-in that reads its input, prints `out` as it is and `err` to stderr, with exit code 0."""
        self.write(f"import sys\nsys.stdin.read()\nsys.stdout.write({out!r})\nsys.stderr.buffer.write({err!r})\n")

    @_STARTS_A_STAND_IN
    def test_the_spans_map_back_to_their_cases_in_code_points_and_an_empty_case_is_not_sent(self):
        cases = [_case("\U0001F600 KEY \u00f6"), _case(""), _case("no hit"), _case("KEY and KEY")]
        found, timing = redact.scan(cases)
        # after one character outside the BMP: code point 2 (it would be 3 in UTF-16 units, 5 in UTF-8 bytes)
        self.assertEqual(found, [[(2, 5, "secret", "redact")], [], [],
                                 [(0, 3, "secret", "redact"), (8, 11, "secret", "redact")]])
        self.assertEqual(timing["findings"], 3)

    def test_no_case_or_only_empty_cases_start_no_tool(self):
        self.write("import sys\nsys.exit(9)\n")                                       # would fail if started
        self.assertEqual(redact.scan([])[0], [])
        self.assertEqual(redact.scan([_case(""), _case("")])[0], [[], []])

    def test_the_description_names_the_commit_only_when_the_build_record_holds_it(self):
        d = redact.describe()
        self.assertEqual((d["commit"], d["version"]), (redact.COMMIT, redact.COMMIT[:7]))
        with open(self.bin, "rb") as fh:
            self.assertEqual(d["binary_sha256"], __import__("hashlib").sha256(fh.read()).hexdigest())
        self.assertEqual(d["scope"], ["secret."])
        # no record; a record without a revision; loose bytes that look like one but are no record; a record that is
        # not at a 16-byte boundary
        loose = b"\tvcs.revision=" + redact.COMMIT.encode() + b"\n\tvcs.modified=false\n"
        # Go reads no record from: flags without inline strings, a header cut off at the end of the file, a module text
        # without its newline before the end sentinel
        for rec in (b"", _record(rev="", modified=""), loose, b"#" + _record(), _record(flags=0),
                    redact._MAGIC + b"\x08", _record(newline=False)):
            with self.subTest(rec=rec):
                self.write(_STANDIN, record=rec)
                d = redact.describe()
                self.assertIsNone(d["commit"])
                self.assertIn("not checked", d["version"])
                self.assertIn("not checked", d["configuration"])
                self.assertNotIn("at the commit", d["detectors"])

    def test_a_binary_of_another_package_commit_or_a_changed_tree_or_two_records_is_refused(self):
        two = _record() + b"\0" * (-len(_record()) % 16) + _record()
        for rec in (_record(rev="0" * 40), _record(rev=redact.COMMIT + "0"), _record(modified="true"),
                    _record(modified=""), _record(path="example.com/other"), two,
                    _record(extra="build\tvcs.revision=" + "1" * 40 + "\n"),
                    _record(extra="build\tvcs.revision=" + redact.COMMIT + "\n"),     # a setting twice
                    _record(rev="", modified="", path="example.com/other"),          # another package, no commit data
                    _record(rev="", modified="true"),                                # a changed tree, no revision
                    _record(longer=1000),                                            # a length past the end of the file
                    redact._MAGIC + bytes([8, 2]) + b"\0" * 16 + b"\x80" * 12):      # a length that never ends
            with self.subTest(rec=rec):
                self.write(_STANDIN, record=rec)
                with self.assertRaises(_proc.AdapterError):
                    redact.describe()
                with self.assertRaises(_proc.AdapterError):
                    redact.scan([_case("KEY")])

    @_STARTS_A_STAND_IN
    def test_scan_runs_the_copy_that_describe_checked(self):
        d = redact.describe()
        self.write("import sys\nsys.exit(9)\n")                       # the file changes after the description
        other = os.path.join(self.dir, "other")
        self.write("import sys\nsys.exit(9)\n", to=other)
        with mock.patch.dict(os.environ, {redact.ENV: other}):         # and BENCH_REDACT names another file
            found, _ = redact.scan([_case("KEY")])
        self.assertEqual(found, [[(0, 3, "secret", "redact")]])
        self.assertEqual(d["binary"], os.path.realpath(self.bin))

    @_STARTS_A_STAND_IN
    def test_malformed_output_is_an_error_that_shows_no_case_value(self):
        cases = [_case("a " + _FIXTURE), _case("b")]
        row1 = '{"id": "c1", "spans": []}\n'
        bad = [
            '{"id": "c5", "spans": [{"start": 0, "end": 1}]}\n' + row1,      # a row for no case
            '{"id": "c00", "spans": []}\n' + row1,                           # not the id it was given
            '{"id": "c\u0660", "spans": []}\n' + row1,                       # a digit that is not ASCII
            '{"id": "c0", "spans": []}\n{"id": "c0", "spans": []}\n' + row1,  # a double row
            '{"id": "c0", "spans": []}\n',                                   # a missing row
            '{"id": "c0"}\n' + row1,                                         # no spans
            '{"id": "c0", "spans": false}\n' + row1,
            '{"id": "c0", "spans": false, "spans": []}\n' + row1,            # a key twice
            '["c0"]\n' + row1,                                               # not an object
            '{"id": "c0", "spans": [1]}\n' + row1,                           # a span that is not an object
            '{"id": "c0", "spans": [{"start": false, "end": 2}]}\n' + row1,
            '{"id": "c0", "spans": [{"start": 0, "end": 2.5}]}\n' + row1,
            '{"id": "c0", "spans": [{"start": "%s", "end": 2}]}\n' % _FIXTURE + row1,
            _FIXTURE + "\n" + row1,                                          # not JSON
            "[" * 1000000 + "]" * 1000000 + "\n" + row1,                   # nested deeper than the recursion limit
        ]
        for out in bad:
            with self.subTest(out=out[:60]):
                self.echo(out)
                with self.assertRaises(_proc.AdapterError) as cm:
                    redact.scan(cases)
                self.assertNotIn(_FIXTURE, str(cm.exception))
                self.assertIsNone(cm.exception.__cause__)
                self.assertTrue(cm.exception.__suppress_context__ or cm.exception.__context__ is None)

    def test_parse_itself_refuses_an_offset_that_is_a_bool(self):
        with self.assertRaises(_proc.AdapterError):
            redact.parse([_case("ab")], '{"id": "c0", "spans": [{"start": false, "end": 1}]}\n')

    @_STARTS_A_STAND_IN
    def test_a_byte_that_is_not_utf8_in_the_output_is_no_decode_error(self):
        self.write("import sys\nsys.stdin.read()\nsys.stdout.buffer.write(b'\\xff\\n')\n")
        with self.assertRaises(_proc.AdapterError):                  # not JSON, not a UnicodeDecodeError
            redact.scan([_case("a")])
        self.echo('{"id": "c0", "spans": []}\n', err=b"\xff\n")       # stderr only: the scan goes through
        self.assertEqual(redact.scan([_case("a")])[0], [[]])

    def test_a_lone_surrogate_is_refused_before_the_tool_starts(self):
        for text in ("a \ud800 KEY", "a \udc00 KEY", "\udfff"):
            with self.subTest(text=ascii(text)), mock.patch.object(_proc, "run") as run:
                with self.assertRaises(_proc.AdapterError):
                    redact.scan([_case(text)])
                run.assert_not_called()

    @_STARTS_A_STAND_IN
    def test_a_failing_tool_is_an_error_that_shows_no_case_value(self):
        self.write("import sys\nsys.stderr.write(sys.stdin.read()); sys.exit(3)\n")
        with self.assertRaises(_proc.AdapterError) as cm:
            redact.scan([_case(_FIXTURE)])
        self.assertNotIn(_FIXTURE, str(cm.exception))

    @_STARTS_A_STAND_IN
    def test_the_case_ids_never_reach_the_tool(self):
        seen = os.path.join(self.dir, "seen.jsonl")
        self.write(f"import sys, json\nrows = sys.stdin.read()\n"
                   f"open({seen!r}, 'w', encoding='utf-8').write(rows)\n"
                   "for l in rows.splitlines():\n    print(json.dumps({'id': json.loads(l)['id'], 'spans': []}))\n")
        c = _case("text \u00e4")
        c["id"] = "case-id-that-must-stay"
        redact.scan([c])
        with open(seen, encoding="utf-8") as fh:
            self.assertEqual([json.loads(x) for x in fh], [{"id": "c0", "text": "text \u00e4"}])

if __name__ == "__main__":
    unittest.main()
