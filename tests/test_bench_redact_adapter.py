"""The redact adapter (bench/adapters/redact.py): what it sends to `evaluate -creddetx` and how it reads the answer.

Run: python3 -m unittest tests.test_bench_redact_adapter -v
A small Python script stands in for the Go binary; the real binary is built from source (the adapter's docstring).
"""
from __future__ import annotations

import json
import os
import stat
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
_STANDIN = """#!{py}
import json, sys
assert sys.argv[1:] == ["-creddetx"], sys.argv
for n, line in enumerate(sys.stdin, 1):
    r = json.loads(line)
    if not r.get("id") or not r.get("text"):
        sys.stderr.write(f"row {{n}} requires id and text\\n"); sys.exit(1)
    t, spans, i = r["text"], [], r["text"].find("KEY")
    while i >= 0:
        spans.append({{"start": i, "end": i + 3}}); i = t.find("KEY", i + 1)
    print(json.dumps({{"id": r["id"], "spans": spans}}))
"""
_FIXTURE = "test-fixture-value"      # names itself; stands for a case value that must not show in an error


def _case(text: str) -> dict:
    return {"id": "x", "text": text, "channel": "tool", "context": {}, "spans": []}


def _record(rev: str = redact.COMMIT, modified: str = "false") -> str:
    # the lines Go writes into a binary's build record, read by redact.build_commit()
    return f"# build\tvcs.revision={rev}\n# build\tvcs.modified={modified}\n"


class RedactAdapter(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="bench-redact-test-")
        self.bin = os.path.join(self.dir, "evaluate")
        self.write(_STANDIN.format(py=sys.executable) + _record())
        env = mock.patch.dict(os.environ, {redact.ENV: self.bin})
        env.start()
        self.addCleanup(env.stop)
        described = mock.patch.dict(redact._DESCRIBED, clear=True)
        described.start()
        self.addCleanup(described.stop)

    def write(self, src: str):
        with open(self.bin, "w", encoding="utf-8") as fh:
            fh.write(src)
        os.chmod(self.bin, os.stat(self.bin).st_mode | stat.S_IXUSR)

    def echo(self, out: str):
        """A stand-in that reads its input and prints `out` as it is, with exit code 0."""
        self.write(f"#!{sys.executable}\nimport sys\nsys.stdin.read()\nsys.stdout.write({out!r})\n" + _record())

    def test_the_spans_map_back_to_their_cases_in_code_points_and_an_empty_case_is_not_sent(self):
        cases = [_case("\U0001F600 KEY \u00f6"), _case(""), _case("no hit"), _case("KEY and KEY")]
        found, timing = redact.scan(cases)
        # after one character outside the BMP: code point 2 (it would be 3 in UTF-16 units, 5 in UTF-8 bytes)
        self.assertEqual(found, [[(2, 5, "secret", "redact")], [], [],
                                 [(0, 3, "secret", "redact"), (8, 11, "secret", "redact")]])
        self.assertEqual(timing["findings"], 3)

    def test_no_case_or_only_empty_cases_start_no_tool(self):
        self.write(f"#!{sys.executable}\nimport sys\nsys.exit(9)\n" + _record())      # would fail if started
        self.assertEqual(redact.scan([])[0], [])
        self.assertEqual(redact.scan([_case(""), _case("")])[0], [[], []])

    def test_the_description_names_the_commit_only_when_the_build_record_holds_it(self):
        d = redact.describe()
        self.assertEqual(d["commit"], redact.COMMIT)
        self.assertEqual(len(d["binary_sha256"]), 64)
        self.assertEqual(d["scope"], ["secret."])
        self.write(_STANDIN.format(py=sys.executable))                                # no record
        d = redact.describe()
        self.assertIsNone(d["commit"])
        self.assertIn("not checked", d["configuration"])

    def test_a_binary_of_another_commit_or_a_changed_tree_is_refused(self):
        for rec in (_record(rev="0" * 40), _record(modified="true"), _record() + _record(rev="1" * 40)):
            with self.subTest(rec=rec):
                self.write(_STANDIN.format(py=sys.executable) + rec)
                with self.assertRaises(_proc.AdapterError):
                    redact.describe()
                with self.assertRaises(_proc.AdapterError):
                    redact.scan([_case("KEY")])

    def test_a_binary_that_changed_after_its_description_is_refused(self):
        redact.describe()
        self.write(_STANDIN.format(py=sys.executable) + _record() + "# another build\n")
        with self.assertRaises(_proc.AdapterError):
            redact.scan([_case("KEY")])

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
            '["c0"]\n' + row1,                                               # not an object
            '{"id": "c0", "spans": [1]}\n' + row1,                           # a span that is not an object
            '{"id": "c0", "spans": [{"start": false, "end": 2}]}\n' + row1,
            '{"id": "c0", "spans": [{"start": 0, "end": 2.5}]}\n' + row1,
            '{"id": "c0", "spans": [{"start": "%s", "end": 2}]}\n' % _FIXTURE + row1,
            _FIXTURE + "\n" + row1,                                          # not JSON
        ]
        for out in bad:
            with self.subTest(out=out):
                self.echo(out)
                with self.assertRaises(_proc.AdapterError) as cm:
                    redact.scan(cases)
                self.assertNotIn(_FIXTURE, str(cm.exception))
                self.assertIsNone(cm.exception.__cause__)
                self.assertTrue(cm.exception.__suppress_context__ or cm.exception.__context__ is None)

    def test_a_byte_that_is_not_utf8_in_the_output_is_no_decode_error(self):
        self.write(f"#!{sys.executable}\nimport sys\nsys.stdin.read()\nsys.stdout.buffer.write(b'\\xff\\n')\n"
                   + _record())
        with self.assertRaises(_proc.AdapterError):                  # not JSON, not a UnicodeDecodeError
            redact.scan([_case("a")])

    def test_a_lone_surrogate_is_refused_before_the_tool_starts(self):
        with mock.patch.object(_proc, "run") as run:
            with self.assertRaises(_proc.AdapterError):
                redact.scan([_case("a \ud800 KEY")])
        run.assert_not_called()

    def test_a_failing_tool_is_an_error_that_shows_no_case_value(self):
        self.write(f"#!{sys.executable}\nimport sys\nsys.stderr.write(sys.stdin.read()); sys.exit(3)\n" + _record())
        with self.assertRaises(_proc.AdapterError) as cm:
            redact.scan([_case(_FIXTURE)])
        self.assertNotIn(_FIXTURE, str(cm.exception))

    def test_the_case_ids_never_reach_the_tool(self):
        seen = os.path.join(self.dir, "seen.jsonl")
        self.write(f"#!{sys.executable}\nimport sys, json\nrows = sys.stdin.read()\n"
                   f"open({seen!r}, 'w', encoding='utf-8').write(rows)\n"
                   "for l in rows.splitlines():\n    print(json.dumps({'id': json.loads(l)['id'], 'spans': []}))\n"
                   + _record())
        c = _case("text \u00e4")
        c["id"] = "case-id-that-must-stay"
        redact.scan([c])
        with open(seen, encoding="utf-8") as fh:
            self.assertEqual([json.loads(x) for x in fh], [{"id": "c0", "text": "text \u00e4"}])


if __name__ == "__main__":
    unittest.main()
