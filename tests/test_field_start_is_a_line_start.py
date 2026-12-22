"""A field start counts as a line start for every rule that anchors at a line start (#245).

Since #208 and #232 a record scan (findings_by_leaf) and a scan with fields= took the start of a field's string as a
line start only for a password export, a secret table and a table of personal columns. Every other rule that anchors
at a line start (`^` in multi-line mode, or a lookbehind on a line break) needed a real line break before the string.
Behind `notes: ` a Redis `AUTH <value>`, a Kubernetes env entry, a Markdown key/value row or a key/value block that
starts with a person key stayed text. The ai-gateway therefore scanned each record with a line break once more, its
label on a line of its own, and took both scans: 42 to 46 % more CPU on answers with line breaks.

The oracle is that second scan. For the 16 shapes of the gateway's difference probe (a description field and a note
body, the library's label and the caller's label, and the scan with fields=), the single scan gives exactly what the
gateway gets from both scans: no finding less, none more. A text with no field start inside a line is read as before,
and the cost stays linear: the rules read the text and one copy of it, never each field again. Synthetic values only.

Run: python3 -m unittest tests.test_field_start_is_a_line_start -v
"""
from __future__ import annotations

import base64
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one
from _timing import assert_linear  # noqa: E402

from maisecrets.detection import (NO_REFERENCES, NO_SOURCES, Active, Detector, Host, Sources,  # noqa: E402
                                  leaves, user_rule)

SAMPLE = "Synth-Pass-424242-Kp7x"
SSN = "078-05-1120"     # the SSN printed on a sample card in 1938: a known non-personal example
# two keys of Strapi's APP_KEYS: the base64 of 17 bytes each, words that name themselves
KEYS = ",".join(base64.b64encode(f"synthetic-key-00{i}".encode()).decode() for i in (1, 2))
SHAPES = {
    "app_keys": f"APP_KEYS={KEYS}\nAPP_ENV=local\n",
    "redis_auth": f"AUTH {SAMPLE}\nOK\n",
    "redis_auth_user": f"AUTH default {SAMPLE}\nOK\n",
    "k8s_env": f"- name: DB_PASSWORD\n  value: \"{SAMPLE}\"\n",
    "k8s_env_indented": f"  - name: DB_PASSWORD\n    value: \"{SAMPLE}\"\n",
    "md_key_value_row": "| Date of Birth | 14.03.1985 |\n| City | Musterstadt |\n",
    "md_key_value_row_bold": "| **Date of Birth** | 14.03.1985 |\n| **City** | Musterstadt |\n",
    "person_key": f"SSN: {SSN}\nname: synthetic\n",
    "person_key_crlf": f"SSN: {SSN}\r\nname: synthetic\r\n",
    "person_key_leading_space": f" SSN: {SSN}\n name: synthetic\n",
    "person_key_env": f"SSN={SSN}\nAPP_ENV=local\n",
    "person_key_yaml_list": f"- SSN: {SSN}\n  city: Musterstadt\n",
    "person_key_yaml_indented": f"  SSN: {SSN}\n  city: Musterstadt\n",
    "person_key_compose": f"- SSN={SSN}\n- APP_ENV=local\n",
    "person_key_print_r_ssn": f"    [ssn] => {SSN}\n    [city] => Musterstadt\n",
    "person_key_print_r_tax_id": "    [tax_id] => 12345678901\n    [city] => Musterstadt\n",
}
CONTAINERS = {
    "description": lambda t: {"issue": {"title": "synthetic", "description": t}},
    "note_body": lambda t: [{"id": 7, "body": t, "author": "synthetic"}],
}


def detector() -> Detector:
    return Detector(regions=Active(regions=("generic", "de"), languages=("en", "de"), source="test"),
                    sources=NO_SOURCES, references=NO_REFERENCES, host=Host(user="", year=2026))


def _strings(obj, kp=()):
    if isinstance(obj, str):
        yield kp, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _strings(v, kp + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _strings(v, kp + (i,))


def _label_lines(obj):
    """The gateway's copy for its second scan: a string with a line break starts with one more (detector_shadow)."""
    if isinstance(obj, str):
        return "\n" + obj if "\n" in obj or "\r" in obj else obj
    if isinstance(obj, dict):
        return {k: _label_lines(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_label_lines(v) for v in obj]
    return obj


def last_key(path) -> str:
    return next((str(k) for k in reversed(path) if not isinstance(k, int)), "")


def record(d, obj, label=None) -> set:
    kw = {"label": label} if label else {}
    return {(tuple(leaf.path), m.start, m.end) for leaf, m in leaves.findings_by_leaf(d, obj, "tool", **kw)
            if leaf is not None and m.end > m.start}


def gateway_record(d, obj, label=None) -> set:
    """Both record scans of the gateway today, the second in the string's coordinates (from_label_lines)."""
    texts = dict(_strings(obj))
    out = record(d, obj, label)
    for p, s, e in record(d, _label_lines(obj), label):
        if "\n" in texts[p] or "\r" in texts[p]:
            if e <= 1:
                continue
            s, e = max(s, 1) - 1, e - 1
        out.add((p, s, e))
    return out


def with_fields(d, prefix: str, text: str, path) -> set:
    key = prefix + text
    return {(m.start - len(prefix), m.end - len(prefix))
            for m in d.findings(key, "tool", fields=[(len(prefix), len(key), path)]) if m.end > len(prefix)}


class GatewayShapes(unittest.TestCase):
    """The 16 shapes of the gateway's difference probe: one scan gives what both scans give."""

    @classmethod
    def setUpClass(cls):
        cls.d = detector()

    def test_a_record_scan_finds_each_shape_at_a_field_start_as_the_second_scan_does(self):
        for name, text in SHAPES.items():
            for cname, make in CONTAINERS.items():
                obj = make(text)
                path = next(p for p, t in _strings(obj) if t == text)
                for mode, label in (("library", None), ("caller", last_key)):
                    with self.subTest(shape=name, container=cname, label=mode):
                        want = gateway_record(self.d, obj, label)
                        self.assertTrue(any(p == path for p, _s, _e in want), "premise: the second scan finds it")
                        self.assertEqual(record(self.d, obj, label), want)

    def test_a_scan_with_fields_finds_each_shape_at_its_span_as_with_a_line_break_after_the_label(self):
        for name, text in SHAPES.items():
            for path in (("issue", "description"), (0, "body")):
                with self.subTest(shape=name, path=path):
                    prefix = f"{path[-1]}: "
                    want = with_fields(self.d, prefix, text, path) | with_fields(self.d, prefix + "\n", text, path)
                    self.assertTrue(want, "premise: the label on a line of its own finds it")
                    self.assertEqual(with_fields(self.d, prefix, text, path), want)

    def test_a_name_above_a_bank_block_at_the_start_of_a_span_is_found(self):
        # beyond the probe: the holder line (#94) took a record's string start, not the start of a fields= span
        body = "Synthia Testperson\nIBAN: DE89 3704 0044 0532 0130 00\nBIC: COBADEFFXXX\n"
        want = with_fields(self.d, "notes: ", body, ("notes",)) | with_fields(self.d, "notes: \n", body, ("notes",))
        self.assertIn((0, 18), want, "premise: the label on a line of its own finds the holder")
        self.assertEqual(with_fields(self.d, "notes: ", body, ("notes",)), want)

    def test_a_test_marker_in_another_field_hides_no_shape_at_a_field_start(self):
        # the copy keeps the fields of the record: a test marker counts only inside its own field there too
        obj = {"code": "def test_login():\n    assert True\n", "notes": f"AUTH {SAMPLE}\nOK\n"}
        want = gateway_record(self.d, obj)
        self.assertIn((("notes",), 5, 5 + len(SAMPLE)), want, "premise: the second scan finds it")
        self.assertEqual(record(self.d, obj), want)

    def test_a_string_of_one_line_keeps_its_reading(self):
        # the gateway's second scan read only strings with a line break; a one-line string costs no second pass here
        for text in (f"AUTH {SAMPLE}", "| Date of Birth | 14.03.1985 |", f"APP_KEYS={KEYS}"):
            with self.subTest(text=text[:12]):
                # the oracle is the same lines as plain text, which has no field start: the gateway took only its first
                # scan for such a string, and that scan must not change
                obj = {"title": "synthetic", "notes": text, "author": "synthetic"}
                lead = "title: synthetic\nnotes: "
                plain = {(("notes",), m.start - len(lead), m.end - len(lead))
                         for m in self.d.findings(lead + text + "\nauthor: synthetic", "tool")
                         if len(lead) <= m.start < len(lead) + len(text)}
                self.assertEqual(record(self.d, obj), plain)
                # with fields= as without: `notes` names nothing, and the span of one line starts no line
                plain = {(m.start - 7, m.end - 7) for m in self.d.findings("notes: " + text, "tool") if m.end > 7}
                self.assertEqual(with_fields(self.d, "notes: ", text, ("notes",)), plain)

    def test_a_text_with_no_field_start_inside_a_line_is_read_as_before(self):
        # the label on a line of its own already: the value starts a line, nothing more to read
        for name, text in SHAPES.items():
            with self.subTest(shape=name):
                obj = {"notes": "\n" + text}
                self.assertEqual(record(self.d, obj), gateway_record(self.d, obj))
        # in a sentence the forms stay text: the field start is not inside the sentence
        obj = {"notes": f"run it with AUTH {SAMPLE} later", "body": f"the SSN: {SSN} rule\nis prose"}
        self.assertEqual(record(self.d, obj), gateway_record(self.d, obj))

    def test_the_same_text_without_its_span_is_read_as_plain_text_again(self):
        # the field starts are kept per text, record fields and spans: a text scanned again with no span (the same
        # string object) gets no line start that the span gave before
        text = "notes: " + SHAPES["redis_auth"]
        span = [(len("notes: "), len(text), ("notes",))]
        plain = [(m.start, m.end) for m in self.d.findings(text, "tool")]
        self.assertNotEqual([(m.start, m.end) for m in self.d.findings(text, "tool", fields=span)], plain,
                            "premise: the span gives a line start")
        self.assertEqual([(m.start, m.end) for m in self.d.findings(text, "tool")], plain)


class EveryAnchoredRule(unittest.TestCase):
    """Not a list of rules: a rule of the caller's own that anchors at a line start gets the field start too."""

    def test_a_user_rule_with_a_line_anchor_matches_at_a_field_start(self):
        for pattern in (r"(?m)^[ \t]*SYNTH-TICKET-(\d{6})\b", r"(?<![^\n])SYNTH-TICKET-(\d{6})\b"):
            with self.subTest(pattern=pattern):
                rule = user_rule("synth-ticket", "SECRET", pattern, keywords=("synth-ticket",), secret_group=1)

                class Given(Sources):
                    def user_rules(self, rule=rule):
                        return [rule]
                d = Detector(regions=Active(regions=("generic",), languages=("en",), source="test"),
                             sources=Given(), references=NO_REFERENCES,
                             host=Host(user="", year=2026))
                obj = {"notes": "SYNTH-TICKET-424242 is open\nnext line", "title": "x SYNTH-TICKET-434343"}
                got = record(d, obj)
                self.assertIn((("notes",), 13, 19), got)
                self.assertNotIn(("title",), {p for p, _s, _e in got}, "inside a line the anchor still holds")
                self.assertEqual(got, gateway_record(d, obj))


    def test_a_match_that_needs_the_line_break_of_the_copy_inside_it_counts_nowhere(self):
        # the copy writes a line break where the label's space stood; a match that reads that break is no match of the
        # text, and the gateway's second scan (a space, then the break) gives none either
        rule = user_rule("synth-ticket", "SECRET", r"(?m)^notes:\nSYNTH-TICKET-(\d{6})\b", keywords=("synth-ticket",),
                         secret_group=1)

        class Given(Sources):
            def user_rules(self):
                return [rule]
        d = Detector(regions=Active(regions=("generic",), languages=("en",), source="test"), sources=Given(),
                     references=NO_REFERENCES, host=Host(user="", year=2026))
        obj = {"title": "synthetic", "notes": "SYNTH-TICKET-424242 is open\nnext line"}
        self.assertEqual(record(d, obj), set())
        self.assertEqual(record(d, obj), gateway_record(d, obj))

    def test_only_a_rule_that_anchors_at_a_line_start_reads_the_copy(self):
        # the cost stays with these rules: a caret in a class, or without multi-line mode, anchors at no field start
        from maisecrets.detection import text_index
        for pattern, anchored in ((r"(?m)^[ \t]*AUTH\b", True), (r"(?im:^x)", True), (r"(?<![^\n])default", True),
                                  (r"(?<=\n)x", True), (r"(?:^|[^A-Za-z0-9_-])tok_\w+", False),
                                  (r"[\w!#$%&*+\-@^~?.]+", False), (r"[^\s]{8}", False), (r"\^x", False)):
            with self.subTest(pattern=pattern):
                self.assertIs(text_index._anchored(user_rule("probe", "SECRET", pattern).regex), anchored)


class Cost(unittest.TestCase):
    """The view of the text is made once per scan and read once per rule: the cost grows with the text."""

    @classmethod
    def setUpClass(cls):
        cls.d = detector()

    def test_many_fields_that_each_start_with_a_shape_cost_linear_time(self):
        rows = list(SHAPES.values())

        def make(n):
            return [{"id": i, "body": rows[i % len(rows)], "note": f"AUTH {SAMPLE}{i}\n"} for i in range(n)]
        assert_linear(self, lambda obj: leaves.findings_by_leaf(self.d, obj, "tool"), make, 512, wall=20.0)

    def test_one_long_field_with_many_lines_costs_linear_time(self):
        def make(n):
            return {"export": "".join(f"SSN: {SSN}\nname: synthetic{i}\n" for i in range(n))}
        assert_linear(self, lambda obj: leaves.findings_by_leaf(self.d, obj, "tool"), make, 2048, wall=20.0)


if __name__ == "__main__":
    unittest.main()
