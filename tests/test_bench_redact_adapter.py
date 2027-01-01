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
# each "KEY" in the text, in code points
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


def _case(text: str) -> dict:
    return {"id": "x", "text": text, "channel": "tool", "context": {}, "spans": []}


class RedactAdapter(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="bench-redact-test-")
        self.bin = os.path.join(self.dir, "evaluate")
        with open(self.bin, "w", encoding="utf-8") as fh:
            fh.write(_STANDIN.format(py=sys.executable))
        os.chmod(self.bin, os.stat(self.bin).st_mode | stat.S_IXUSR)
        self.env = mock.patch.dict(os.environ, {redact.ENV: self.bin})
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_the_spans_map_back_to_their_cases_in_code_points_and_an_empty_case_is_not_sent(self):
        cases = [_case("ä KEY ö"), _case(""), _case("no hit"), _case("KEY and KEY")]
        found, timing = redact.scan(cases)
        self.assertEqual(found, [[(2, 5, "secret", "redact")], [], [],
                                 [(0, 3, "secret", "redact"), (8, 11, "secret", "redact")]])
        self.assertEqual(cases[0]["text"][2:5], "KEY", "offsets in code points, as Python indexes a str")
        self.assertEqual(timing["findings"], 3)

    def test_the_description_pins_the_commit_and_hashes_the_binary(self):
        d = redact.describe()
        self.assertEqual(d["commit"], redact.COMMIT)
        self.assertEqual(len(d["binary_sha256"]), 64)
        self.assertEqual(d["scope"], ["secret."])

    def test_a_row_for_no_case_a_double_row_or_a_missing_row_is_an_error(self):
        cases = [_case("a"), _case("b")]
        for out in ('{"id": "c5", "spans": []}\n',
                    '{"id": "c0", "spans": []}\n{"id": "c0", "spans": []}\n{"id": "c1", "spans": []}\n',
                    '{"id": "c0", "spans": []}\n',
                    '{"id": "x0", "spans": []}\n{"id": "c1", "spans": []}\n'):
            with self.subTest(out=out), self.assertRaises(_proc.AdapterError):
                redact.parse(cases, out)

    def test_a_failing_tool_is_an_error_that_shows_no_case_value(self):
        with open(self.bin, "w", encoding="utf-8") as fh:
            fh.write(f"#!{sys.executable}\nimport sys\nsys.stderr.write(sys.stdin.read()); sys.exit(3)\n")
        with self.assertRaises(_proc.AdapterError) as cm:
            redact.scan([_case("a value")])
        self.assertNotIn("a value", str(cm.exception))

    def test_the_case_ids_never_reach_the_tool(self):
        seen = os.path.join(self.dir, "seen.jsonl")
        with open(self.bin, "w", encoding="utf-8") as fh:
            fh.write(f"#!{sys.executable}\nimport sys, json\nrows = sys.stdin.read()\n"
                     f"open({seen!r}, 'w').write(rows)\n"
                     "for l in rows.splitlines():\n    print(json.dumps({'id': json.loads(l)['id'], 'spans': []}))\n")
        c = _case("text")
        c["id"] = "secret-case-id"
        redact.scan([c])
        with open(seen, encoding="utf-8") as fh:
            self.assertEqual([json.loads(x) for x in fh], [{"id": "c0", "text": "text"}])


if __name__ == "__main__":
    unittest.main()
