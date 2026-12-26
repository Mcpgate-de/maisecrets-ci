"""A field start counts as a line start for every rule that anchors at a line start (#245).

Since #208 and #232 a record scan (findings_by_leaf) and a scan with fields= took the start of a field's string as a
line start only for a password export, a secret table and a table of personal columns. Every other rule that anchors
at a line start (`^` in multi-line mode, or a lookbehind on a line break) needed a real line break before the string.
Behind `notes: ` a Redis `AUTH <value>`, a Kubernetes env entry, a Markdown key/value row or a key/value block that
starts with a person key stayed text. The ai-gateway therefore scanned each record with a line break once more, its
label on a line of its own, and took both scans: 42 to 46 % more CPU on answers with line breaks.

The oracle is that second scan, frozen on 075bdc37 (FROZEN_*: the record scan and both scans, each apart; the code
under test enters no expectation). For the 16 shapes of the gateway's difference probe (a description field and a note
body, the library's label and the caller's label, and the scan with fields=) and for the review cases, the single scan
gives exactly what the gateway gets from both scans. The scan of before runs first and stays as it is; then each
string with a line break that stands after its label is read alone, after a line break, by the rules that read a line
start, and a hit is added only where no finding lies. The string alone is no record: on other texts the step can find
a value that both scans miss (a key/value line that the record scan joined with the line before it). The cost stays
linear. Synthetic values only.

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

from maisecrets.detection import (NO_REFERENCES, NO_SOURCES, Active, Detector, Host, Match,  # noqa: E402
                                  ScanIncomplete, Sources, leaves, user_rule)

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
# rules of the caller's own from the review of the first fix (Gate A of #245): pattern, secret group, record
REPRODUCERS = {
    "a text match the copy would displace": (r"(?m)(?:^SYNTH-TICKET-|TICKET-123 )(\d{4} \d{4}|\d{3} \d{4})",
                                             {"notes": "SYNTH-TICKET-123 4242 5678\nok"}),
    "a match through the next field's start": (r"(?m)^BEGIN\nOK\nbody:\nSYNTH-TICKET-(\d{6})",
                                               {"notes": "BEGIN\nOK", "body": "SYNTH-TICKET-424242\nok"}),
    "the same match with another capture": (r"(?m)(?:^SYNTH-TICKET-|SYNTH-TICKET-123)(\d+)\b",
                                            {"notes": "SYNTH-TICKET-123424242\nok"}),
    "a lookbehind on \\x0a": (r"(?<=\x0a)SYNTH-TICKET-(\d{6})", {"notes": "SYNTH-TICKET-424242\nok"}),
    "a lookbehind on [^\\n] in a group": (r"(?:(?<![^\n])|(?<=,))SYNTH-TICKET-(\d{6})",
                                         {"notes": "SYNTH-TICKET-424242\nok", "title": "x SYNTH-TICKET-434343"}),
    "a match into the next field's label": (r"(?m)^BEGIN\n(OK)\nbody",
                                            {"notes": "BEGIN\nOK", "body": "SYNTH-TICKET-424242\nok"}),
    "a rule before it holds a part": ((r"TICKET-\d{3}\.(\d{3})", r"(?m)^SYNTH-TICKET-(\d{3}\.\d)"),
                                      {"notes": "SYNTH-TICKET-424.242 x\nok"}),
}
# records of the second review (Gate B of #245) where a match at a field start took a span first and a finding of
# before was lost: a key block whose header stands in two fields, and a name the record spreads (label: the
# caller's own)
KEY_HEADER = "-----" + "BEGIN PRIVATE " + "KEY-----"
TEXT_FIRST = {
    "a key block in two fields": ({"name0": "  " + KEY_HEADER, "title": {
        "body": {"user7": "AUTH default Synth4Token9Value2Xy\n"}, "password": KEY_HEADER}}, False),
    "a name the record spreads": ({"b4": "| Name | Synthia Testperson", "name": f"SSN: {SSN}name: Synthia Testperson"
                                   "\nemail: synthia@example.org"}, True),
}
# the second review of Codex (#245): a hit of a rule of your own that a reader at the field start would cut, a capture
# in a lookahead past the span, a key/value record whose second row lies past the span
LATER_RULE = (r"SSN: (\d{3}-\d\d-\d{4}\nname: SYNTH-TICKET)", {"notes": SHAPES["person_key"].replace(
    "synthetic", "SYNTH-TICKET")})
PAST = "notes: BEGIN\nOK\nrest SYNTH-TICKET-424242"
PAST_THE_SPAN = {
    "a capture in a lookahead": (r"(?m)^BEGIN\n(?=OK\nrest SYNTH-TICKET-(\d{6}))", PAST),
    "a lookahead past the span": (r"(?m)^BEGIN\n(OK)(?=\nrest)", PAST),
}
# Gate B, round 2: a step that read the string again changed the rule of a finding of before (a name after its label
# became a key/value cell)
KIND_KEPT = {"title": "t", "f": "first_name: Synthia\nlast_name: Testperson\nbirthday: 14.03.1985\n"}
# the gateway's oracle, frozen on 075bdc37 per case: (the record scan, the record scan and the second scan); the code
# under test enters no expectation (Codex review 3 of #245)
SPREAD = "synthetic-testpass-424242"
GATEWAY_CASES = {
    "a test marker in another field": (None, {"code": "def test_login():\n    assert True\n",
                                              "notes": SHAPES["redis_auth"]}),
    "a sentence": (None, {"notes": f"run it with AUTH {SAMPLE} later", "body": f"the SSN: {SSN} rule\nis prose"}),
    "a rule of your own with ^": (r"(?m)^[ \t]*SYNTH-TICKET-(\d{6})\b",
                                  {"notes": "SYNTH-TICKET-424242 is open\nnext line",
                                   "title": "x SYNTH-TICKET-434343"}),
    "a rule of your own with a lookbehind": (r"(?<![^\n])SYNTH-TICKET-(\d{6})\b",
                                             {"notes": "SYNTH-TICKET-424242 is open\nnext line",
                                              "title": "x SYNTH-TICKET-434343"}),
    "a positive lookbehind on a line break": (r"(?<=\n)SYNTH-TICKET-(\d{6})", {"notes": "SYNTH-TICKET-424242\nnext"}),
    "a match that needs the label": (r"(?m)^notes:\nSYNTH-TICKET-(\d{6})\b",
                                     {"title": "synthetic", "notes": "SYNTH-TICKET-424242 is open\nnext line"}),
    "an end of text after the string": (r"(?m)^SYNTH-TICKET-(\d{6})\nEND\Z",
                                        {"notes": "SYNTH-TICKET-424242\nEND", "body": "more"}),
    "a value spreads to another string": (None, {"description": f"AUTH {SPREAD}\nOK", "note": SPREAD}),
    "a value spreads in its own string": (None, {"description": f"AUTH {SPREAD}\nOK {SPREAD}"}),
    **{f"a line break first: {name}": (None, {"notes": "\n" + text}) for name, text in SHAPES.items()},
}
CONTAINERS = {
    "description": lambda t: {"issue": {"title": "synthetic", "description": t}},
    "note_body": lambda t: [{"id": 7, "body": t, "author": "synthetic"}],
}


# The oracle, frozen: what the gateway's two scans gave on origin/next (075bdc37, before this change), computed there
# with gateway_record and with_fields below. A finding of this code never enters its own expectation.
FROZEN_RECORD = {
 ('app_keys', 'description', 'caller'): [(('issue', 'description'), 9, 33), (('issue', 'description'), 34, 58)],
 ('app_keys', 'description', 'library'): [(('issue', 'description'), 9, 33), (('issue', 'description'), 34, 58)],
 ('app_keys', 'note_body', 'caller'): [((0, 'body'), 9, 33), ((0, 'body'), 34, 58)],
 ('app_keys', 'note_body', 'library'): [((0, 'body'), 9, 33), ((0, 'body'), 34, 58)],
 ('k8s_env', 'description', 'caller'): [(('issue', 'description'), 30, 52)],
 ('k8s_env', 'description', 'library'): [(('issue', 'description'), 30, 52)],
 ('k8s_env', 'note_body', 'caller'): [((0, 'body'), 30, 52)],
 ('k8s_env', 'note_body', 'library'): [((0, 'body'), 30, 52)],
 ('k8s_env_indented', 'description', 'caller'): [(('issue', 'description'), 34, 56)],
 ('k8s_env_indented', 'description', 'library'): [(('issue', 'description'), 34, 56)],
 ('k8s_env_indented', 'note_body', 'caller'): [((0, 'body'), 34, 56)],
 ('k8s_env_indented', 'note_body', 'library'): [((0, 'body'), 34, 56)],
 ('md_key_value_row', 'description', 'caller'): [(('issue', 'description'), 18, 28)],
 ('md_key_value_row', 'description', 'library'): [(('issue', 'description'), 18, 28)],
 ('md_key_value_row', 'note_body', 'caller'): [((0, 'body'), 18, 28)],
 ('md_key_value_row', 'note_body', 'library'): [((0, 'body'), 18, 28)],
 ('md_key_value_row_bold', 'description', 'caller'): [(('issue', 'description'), 22, 32)],
 ('md_key_value_row_bold', 'description', 'library'): [(('issue', 'description'), 22, 32)],
 ('md_key_value_row_bold', 'note_body', 'caller'): [((0, 'body'), 22, 32)],
 ('md_key_value_row_bold', 'note_body', 'library'): [((0, 'body'), 22, 32)],
 ('person_key', 'description', 'caller'): [(('issue', 'description'), 5, 16)],
 ('person_key', 'description', 'library'): [(('issue', 'description'), 5, 16)],
 ('person_key', 'note_body', 'caller'): [((0, 'body'), 5, 16)],
 ('person_key', 'note_body', 'library'): [((0, 'body'), 5, 16)],
 ('person_key_compose', 'description', 'caller'): [(('issue', 'description'), 6, 17)],
 ('person_key_compose', 'description', 'library'): [(('issue', 'description'), 6, 17)],
 ('person_key_compose', 'note_body', 'caller'): [((0, 'body'), 6, 17)],
 ('person_key_compose', 'note_body', 'library'): [((0, 'body'), 6, 17)],
 ('person_key_crlf', 'description', 'caller'): [(('issue', 'description'), 5, 16)],
 ('person_key_crlf', 'description', 'library'): [(('issue', 'description'), 5, 16)],
 ('person_key_crlf', 'note_body', 'caller'): [((0, 'body'), 5, 16)],
 ('person_key_crlf', 'note_body', 'library'): [((0, 'body'), 5, 16)],
 ('person_key_env', 'description', 'caller'): [(('issue', 'description'), 4, 15)],
 ('person_key_env', 'description', 'library'): [(('issue', 'description'), 4, 15)],
 ('person_key_env', 'note_body', 'caller'): [((0, 'body'), 4, 15)],
 ('person_key_env', 'note_body', 'library'): [((0, 'body'), 4, 15)],
 ('person_key_leading_space', 'description', 'caller'): [(('issue', 'description'), 6, 17)],
 ('person_key_leading_space', 'description', 'library'): [(('issue', 'description'), 6, 17)],
 ('person_key_leading_space', 'note_body', 'caller'): [((0, 'body'), 6, 17)],
 ('person_key_leading_space', 'note_body', 'library'): [((0, 'body'), 6, 17)],
 ('person_key_print_r_ssn', 'description', 'caller'): [(('issue', 'description'), 13, 24)],
 ('person_key_print_r_ssn', 'description', 'library'): [(('issue', 'description'), 13, 24)],
 ('person_key_print_r_ssn', 'note_body', 'caller'): [((0, 'body'), 13, 24)],
 ('person_key_print_r_ssn', 'note_body', 'library'): [((0, 'body'), 13, 24)],
 ('person_key_print_r_tax_id', 'description', 'caller'): [(('issue', 'description'), 16, 27)],
 ('person_key_print_r_tax_id', 'description', 'library'): [(('issue', 'description'), 16, 27)],
 ('person_key_print_r_tax_id', 'note_body', 'caller'): [((0, 'body'), 16, 27)],
 ('person_key_print_r_tax_id', 'note_body', 'library'): [((0, 'body'), 16, 27)],
 ('person_key_yaml_indented', 'description', 'caller'): [(('issue', 'description'), 7, 18)],
 ('person_key_yaml_indented', 'description', 'library'): [(('issue', 'description'), 7, 18)],
 ('person_key_yaml_indented', 'note_body', 'caller'): [((0, 'body'), 7, 18)],
 ('person_key_yaml_indented', 'note_body', 'library'): [((0, 'body'), 7, 18)],
 ('person_key_yaml_list', 'description', 'caller'): [(('issue', 'description'), 7, 18)],
 ('person_key_yaml_list', 'description', 'library'): [(('issue', 'description'), 7, 18)],
 ('person_key_yaml_list', 'note_body', 'caller'): [((0, 'body'), 7, 18)],
 ('person_key_yaml_list', 'note_body', 'library'): [((0, 'body'), 7, 18)],
 ('redis_auth', 'description', 'caller'): [(('issue', 'description'), 5, 27)],
 ('redis_auth', 'description', 'library'): [(('issue', 'description'), 5, 27)],
 ('redis_auth', 'note_body', 'caller'): [((0, 'body'), 5, 27)],
 ('redis_auth', 'note_body', 'library'): [((0, 'body'), 5, 27)],
 ('redis_auth_user', 'description', 'caller'): [(('issue', 'description'), 13, 35)],
 ('redis_auth_user', 'description', 'library'): [(('issue', 'description'), 13, 35)],
 ('redis_auth_user', 'note_body', 'caller'): [((0, 'body'), 13, 35)],
 ('redis_auth_user', 'note_body', 'library'): [((0, 'body'), 13, 35)]}
FROZEN_FIELDS = {('app_keys', 'body'): [(9, 33), (34, 58)],
 ('app_keys', 'description'): [(9, 33), (34, 58)],
 ('k8s_env', 'body'): [(30, 52)],
 ('k8s_env', 'description'): [(30, 52)],
 ('k8s_env_indented', 'body'): [(34, 56)],
 ('k8s_env_indented', 'description'): [(34, 56)],
 ('md_key_value_row', 'body'): [(18, 28)],
 ('md_key_value_row', 'description'): [(18, 28)],
 ('md_key_value_row_bold', 'body'): [(22, 32)],
 ('md_key_value_row_bold', 'description'): [(22, 32)],
 ('person_key', 'body'): [(5, 16)],
 ('person_key', 'description'): [(5, 16)],
 ('person_key_compose', 'body'): [(6, 17)],
 ('person_key_compose', 'description'): [(6, 17)],
 ('person_key_crlf', 'body'): [(5, 16)],
 ('person_key_crlf', 'description'): [(5, 16)],
 ('person_key_env', 'body'): [(4, 15)],
 ('person_key_env', 'description'): [(4, 15)],
 ('person_key_leading_space', 'body'): [(6, 17)],
 ('person_key_leading_space', 'description'): [(6, 17)],
 ('person_key_print_r_ssn', 'body'): [(13, 24)],
 ('person_key_print_r_ssn', 'description'): [(13, 24)],
 ('person_key_print_r_tax_id', 'body'): [(16, 27)],
 ('person_key_print_r_tax_id', 'description'): [(16, 27)],
 ('person_key_yaml_indented', 'body'): [(7, 18)],
 ('person_key_yaml_indented', 'description'): [(7, 18)],
 ('person_key_yaml_list', 'body'): [(7, 18)],
 ('person_key_yaml_list', 'description'): [(7, 18)],
 ('redis_auth', 'body'): [(5, 27)],
 ('redis_auth', 'description'): [(5, 27)],
 ('redis_auth_user', 'body'): [(13, 35)],
 ('redis_auth_user', 'description'): [(13, 35)]}
FROZEN_REPRODUCERS = {'a lookbehind on [^\\n] in a group': ([], [(('notes',), 13, 19)]),
 'a lookbehind on \\x0a': ([], [(('notes',), 13, 19)]),
 "a match into the next field's label": ([], [(('notes',), 6, 8)]),
 "a match through the next field's start": ([], []),
 'a rule before it holds a part': ([(('notes',), 17, 20)], [(('notes',), 17, 20)]),
 'a text match the copy would displace': ([(('notes',), 17, 26)], [(('notes',), 13, 21), (('notes',), 17, 26)]),
 'the same match with another capture': ([(('notes',), 16, 22)], [(('notes',), 13, 22), (('notes',), 16, 22)])}
FROZEN_NESTED = []
FROZEN_TEXT_FIRST = {'a key block in two fields': [(('name0',), 2, 29)],
 'a name the record spreads': [(('b4',), 9, 27), (('name',), 22, 40)]}
FROZEN_LATER_RULE = ([(('notes',), 5, 35)], [(('notes',), 5, 16), (('notes',), 5, 35)])
FROZEN_PAST_THE_SPAN = {'a capture in a lookahead': [], 'a lookahead past the span': []}
FROZEN_ROW_PAST = []
FROZEN_KIND_KEPT = [(('f',), 12, 19, 'name-single-after-label'), (('f',), 31, 41, 'kv-personal-field'),
                    (('f',), 52, 62, 'birth-date-after-label')]

FROZEN_GATEWAY = {'a line break first: app_keys': ([(('notes',), 10, 34), (('notes',), 35, 59)],
                                  [(('notes',), 10, 34), (('notes',), 35, 59)]),
 'a line break first: k8s_env': ([(('notes',), 31, 53)], [(('notes',), 31, 53)]),
 'a line break first: k8s_env_indented': ([(('notes',), 35, 57)], [(('notes',), 35, 57)]),
 'a line break first: md_key_value_row': ([(('notes',), 19, 29)], [(('notes',), 19, 29)]),
 'a line break first: md_key_value_row_bold': ([(('notes',), 23, 33)], [(('notes',), 23, 33)]),
 'a line break first: person_key': ([(('notes',), 6, 17)], [(('notes',), 6, 17)]),
 'a line break first: person_key_compose': ([(('notes',), 7, 18)], [(('notes',), 7, 18)]),
 'a line break first: person_key_crlf': ([(('notes',), 6, 17)], [(('notes',), 6, 17)]),
 'a line break first: person_key_env': ([(('notes',), 5, 16)], [(('notes',), 5, 16)]),
 'a line break first: person_key_leading_space': ([(('notes',), 7, 18)], [(('notes',), 7, 18)]),
 'a line break first: person_key_print_r_ssn': ([(('notes',), 14, 25)], [(('notes',), 14, 25)]),
 'a line break first: person_key_print_r_tax_id': ([(('notes',), 17, 28)], [(('notes',), 17, 28)]),
 'a line break first: person_key_yaml_indented': ([(('notes',), 8, 19)], [(('notes',), 8, 19)]),
 'a line break first: person_key_yaml_list': ([(('notes',), 8, 19)], [(('notes',), 8, 19)]),
 'a line break first: redis_auth': ([(('notes',), 6, 28)], [(('notes',), 6, 28)]),
 'a line break first: redis_auth_user': ([(('notes',), 14, 36)], [(('notes',), 14, 36)]),
 'a match that needs the label': ([], []),
 'a positive lookbehind on a line break': ([], [(('notes',), 13, 19)]),
 'a rule of your own with ^': ([], [(('notes',), 13, 19)]),
 'a rule of your own with a lookbehind': ([], [(('notes',), 13, 19)]),
 'a sentence': ([], []),
 'a test marker in another field': ([], [(('notes',), 5, 27)]),
 'a value spreads in its own string': ([], [(('description',), 5, 30), (('description',), 34, 59)]),
 'a value spreads to another string': ([], [(('description',), 5, 30), (('note',), 0, 25)]),
 'an end of text after the string': ([], [])}

_BUDGET: list = []


def setUpModule():
    # the rules of your own here are about where a line starts, not about their time. Their budget
    # (core.USER_RULE_BUDGET, wall time) took one out on a loaded host while the belief replay ran its jobs in
    # parallel. The tests of the budget set it to 0.0 themselves
    from unittest import mock
    from maisecrets.detection import core
    _BUDGET.append(mock.patch.object(core, "USER_RULE_BUDGET", 60.0))
    _BUDGET[-1].start()


def tearDownModule():
    while _BUDGET:
        _BUDGET.pop().stop()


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
    """Both record scans of the gateway today, the second in the string's coordinates (from_label_lines). It freezes
    the oracle on 075bdc37 (FROZEN_GATEWAY); a test compares with the frozen value, never with this on the code under
    test."""
    texts = dict(_strings(obj))
    out = record(d, obj, label)
    for p, s, e in record(d, _label_lines(obj), label):
        if "\n" in texts[p] or "\r" in texts[p]:
            if e <= 1:
                continue
            s, e = max(s, 1) - 1, e - 1
        out.add((p, s, e))
    return out



def union(key) -> set:
    """The findings of both record scans of the gateway on 075bdc37 for a case of GATEWAY_CASES."""
    return set(FROZEN_GATEWAY[key][1])

def given(patterns) -> Detector:
    """A detector with rules of your own, in this order: one pattern or a tuple of them."""
    patterns = (patterns,) if isinstance(patterns, str) else patterns
    rules = [user_rule(f"synth-ticket-{i}", "SECRET", p, keywords=("synth-ticket",), secret_group=1)
             for i, p in enumerate(patterns)]

    class Given(Sources):
        def user_rules(self):
            return rules
    return Detector(regions=Active(regions=("generic",), languages=("en",), source="test"), sources=Given(),
                    references=NO_REFERENCES, host=Host(user="", year=2026))


def covered(found) -> set:
    return {(p, i) for p, s, e in found for i in range(s, e)}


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
                        want = set(FROZEN_RECORD[(name, cname, mode)])
                        self.assertTrue(any(p == path for p, _s, _e in want), "premise: the second scan finds it")
                        self.assertEqual(record(self.d, obj, label), want)

    def test_a_scan_with_fields_finds_each_shape_at_its_span_as_with_a_line_break_after_the_label(self):
        for name, text in SHAPES.items():
            for path in (("issue", "description"), (0, "body")):
                with self.subTest(shape=name, path=path):
                    prefix = f"{path[-1]}: "
                    want = set(FROZEN_FIELDS[(name, path[-1])])
                    self.assertTrue(want, "premise: the label on a line of its own finds it")
                    self.assertEqual(with_fields(self.d, prefix, text, path), want)

    def test_a_name_above_a_bank_block_at_the_start_of_a_span_is_found(self):
        # beyond the probe: the holder line (#94) took a record's string start, not the start of a fields= span
        body = "Synthia Testperson\nIBAN: DE89 3704 0044 0532 0130 00\nBIC: COBADEFFXXX\n"
        want = with_fields(self.d, "notes: ", body, ("notes",)) | with_fields(self.d, "notes: \n", body, ("notes",))
        self.assertIn((0, 18), want, "premise: the label on a line of its own finds the holder")
        self.assertEqual(with_fields(self.d, "notes: ", body, ("notes",)), want)

    def test_a_test_marker_in_another_field_hides_no_shape_at_a_field_start(self):
        # the string is read alone: a test marker in another field does not count there
        obj = GATEWAY_CASES["a test marker in another field"][1]
        want = union("a test marker in another field")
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
        for name in SHAPES:
            with self.subTest(shape=name):
                key = f"a line break first: {name}"
                self.assertEqual(record(self.d, GATEWAY_CASES[key][1]), union(key))
        # in a sentence the forms stay text: the field start is not inside the sentence
        self.assertEqual(record(self.d, GATEWAY_CASES["a sentence"][1]), union("a sentence"))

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

    @classmethod
    def setUpClass(cls):
        cls.d = detector()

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
                key = "a rule of your own with ^" if pattern.startswith("(?m)") else \
                    "a rule of your own with a lookbehind"
                self.assertEqual(GATEWAY_CASES[key][1], obj)
                self.assertEqual(got, union(key))


    def test_a_match_that_needs_a_line_break_before_the_string_counts_nowhere(self):
        # the string alone has nothing before its start: a match that reads the label before it is no match, and the
        # gateway's second scan (a space, then the break) gives none either
        rule = user_rule("synth-ticket", "SECRET", r"(?m)^notes:\nSYNTH-TICKET-(\d{6})\b", keywords=("synth-ticket",),
                         secret_group=1)

        class Given(Sources):
            def user_rules(self):
                return [rule]
        d = Detector(regions=Active(regions=("generic",), languages=("en",), source="test"), sources=Given(),
                     references=NO_REFERENCES, host=Host(user="", year=2026))
        obj = {"title": "synthetic", "notes": "SYNTH-TICKET-424242 is open\nnext line"}
        self.assertEqual(record(d, obj), set())
        self.assertEqual(union("a match that needs the label"), set())

    def test_the_review_cases_keep_the_text_and_stay_inside_both_scans(self):
        # Gate A of #245: a match at a field start never displaces a match of the text and never reads past its own
        # string; a second capture of the same match counts, and a lookbehind on a line break counts in any spelling.
        # A match that the gateway's record scan read on into the next field is no match of the string alone
        for name, (pattern, obj) in REPRODUCERS.items():
            with self.subTest(case=name):
                base, union = FROZEN_REPRODUCERS[name]
                d = given(pattern)
                got = record(d, obj)
                self.assertLessEqual(covered(base), covered(got), "every character the text's scan covered")
                self.assertLessEqual(covered(got), covered(union), "no character beyond both scans")
                if name.startswith("a lookbehind"):
                    self.assertEqual(got, set(union), "the capture of the second scan")
                for leaf, m in leaves.findings_by_leaf(d, obj, "tool"):
                    self.assertEqual(m.value, leaf.value[m.start:m.end], "a part keeps its own value")

    def test_a_match_at_a_span_start_through_a_nested_span_counts_nowhere(self):
        # fields= spans may nest: the inner span's start is no line start of the outer span's string. Each span alone
        # after its label on a line of its own finds nothing here (on 075bdc37)
        text = "notes: BEGIN\nOK x SYNTH-TICKET-424242\nok"
        inner = text.index("SYNTH")
        d = given(r"(?m)^BEGIN\nOK x\nSYNTH-TICKET-(\d{6})")
        self.assertEqual(FROZEN_NESTED, [])
        self.assertEqual(d.findings(text, "tool", fields=[(7, len(text), ("notes",)), (inner, len(text), ("id",))]),
                         FROZEN_NESTED)
        # and a match from a span's start ends with the span: its string alone holds no more
        text = "notes: BEGIN\nOK\nrest SYNTH-TICKET-424242"
        self.assertEqual(given(r"(?m)^BEGIN\n(OK)\nrest").findings(text, "tool", fields=[(7, 15, ("notes",))]), [])

    def test_a_hit_at_a_field_start_hides_no_finding_of_before(self):
        # the hits at a field start come after the whole scan of before and only where no finding lies (Gate B)
        d = detector()
        for name, (obj, labelled) in TEXT_FIRST.items():
            with self.subTest(case=name):
                base = FROZEN_TEXT_FIRST[name]
                self.assertTrue(base, "premise: the scan of 075bdc37 finds it")
                got = record(d, obj, last_key if labelled else None)
                self.assertLessEqual(covered(base), covered(got))

    def test_a_reader_at_a_field_start_cuts_no_hit_of_a_rule_of_your_own(self):
        # the step runs after the whole scan of before, rules of your own included (Codex review 2 of #245)
        pattern, obj = LATER_RULE
        base, union = FROZEN_LATER_RULE
        self.assertTrue(base, "premise: the scan of 075bdc37 finds it")
        got = record(given(pattern), obj)
        self.assertLessEqual(covered(base), covered(got))
        self.assertLessEqual(covered(got), covered(union))

    def test_a_match_at_a_span_start_reads_nothing_past_the_span(self):
        # the string alone ends at the span's end: a lookahead or a group past it finds nothing (Codex review 2)
        for name, (pattern, text) in PAST_THE_SPAN.items():
            with self.subTest(case=name):
                self.assertEqual(FROZEN_PAST_THE_SPAN[name], [], "premise: 075bdc37 finds nothing")
                self.assertEqual(given(pattern).findings(text, "tool", fields=[(7, 15, ("notes",))]), [])

    def test_a_record_at_a_span_start_takes_no_row_past_the_span(self):
        # a key/value record needs two rows: a row past the span is no row of the string alone (Codex review 2)
        text = "notes: " + SHAPES["person_key"]
        end = text.index("\n") + 1
        self.assertEqual(FROZEN_ROW_PAST, [], "premise: 075bdc37 finds nothing")
        self.assertEqual([(m.start, m.end) for m in self.d.findings(text, "tool", fields=[(7, end, ("notes",))])], [])

    def test_each_finding_of_before_keeps_its_rule_and_span(self):
        # the scan of before is committed whole: each of its findings stays with its span and its rule (Gate B, round 2)
        got = {(tuple(leaf.path), m.start, m.end, m.kind)
               for leaf, m in leaves.findings_by_leaf(self.d, KIND_KEPT, "tool") if leaf is not None}
        self.assertTrue(FROZEN_KIND_KEPT, "premise: 075bdc37 finds them")
        self.assertLessEqual({tuple(x) for x in FROZEN_KIND_KEPT}, got)

    def test_a_shape_in_a_test_file_stays_a_fixture(self):
        # the string alone is checked for the fixtures of a pasted test as the text is: in a test file nothing is added
        text = "notes: " + SHAPES["redis_auth"]
        path = "tests/test_redis_login.py"
        self.assertEqual(self.d.findings(text, "tool", path), [], "premise: a fixture in the text's scan")
        self.assertNotEqual(self.d.findings(text, "tool", fields=[(7, len(text), ("notes",))]), [],
                            "premise: the span gives the shape outside a test file")
        self.assertEqual(self.d.findings(text, "tool", path, fields=[(7, len(text), ("notes",))]), [])
        # and in a record scan of that file
        obj = {"title": "synthetic", "notes": SHAPES["redis_auth"]}
        self.assertTrue(record(self.d, obj), "premise: the string gives the shape outside a test file")
        self.assertEqual(leaves.findings_by_leaf(self.d, obj, "tool", path=path), [])

    def test_a_rule_your_budget_took_out_reads_no_string_alone(self):
        # a rule of your own over its time budget leaves the scan; the last step does not run it again (Codex review 2)
        from unittest import mock
        from maisecrets.detection import core
        pattern = r"(?m)^SYNTH-TICKET-(\d{6})\b"
        d, real, calls = given(pattern), core._matches, []

        def spy(rule, text, channel="prompt"):
            if rule.regex.pattern == pattern:
                calls.append(text)
            return real(rule, text, channel)
        with mock.patch.object(core, "_matches", spy), mock.patch.object(core, "USER_RULE_BUDGET", 0.0), \
                mock.patch.object(core, "USER_RULE_BUDGET_PER_MB", 0.0):
            got = record(d, {"title": "synthetic", "notes": "SYNTH-TICKET-424242 is open\nnext line"})
        self.assertEqual(len(calls), 1, "the scan of the record only")
        self.assertNotIn((("notes",), 13, 19), got)
        self.assertNotIn(pattern, [r.regex.pattern for r in d.rules()], "premise: the budget took it out")

    def test_a_match_at_a_span_start_that_a_finding_covers_in_part_adds_nothing(self):
        # a rule that the step does not run may take that part in the string alone too: only a whole hit is added
        text = "notes: SYNTH-TICKET-123 4242 5678\nok"
        d = given(REPRODUCERS["a text match the copy would displace"][0])
        before = [(m.start, m.end) for m in d.findings(text, "tool")]
        got = d.findings(text, "tool", fields=[(7, len(text), ("notes",))])
        self.assertTrue(before, "premise: the text's match")
        self.assertEqual([(m.start, m.end) for m in got], before)
        for m in got:
            self.assertEqual(m.value, text[m.start:m.end])

    def test_each_read_of_a_rule_of_your_own_runs_inside_its_timing(self):
        # the time budget of a rule of your own (core._timed) sees the read of the string alone too (Gate A of #245)
        import threading
        from unittest import mock
        from maisecrets.detection import core
        pattern = r"(?m)^SYNTH-TICKET-(\d{6})\b"
        d, real, seen = given(pattern), core._matches, []

        def spy(rule, text, channel="prompt"):
            if rule.regex.pattern != pattern:
                return real(rule, text, channel)

            def run():
                running = core._det()._running.get(threading.get_ident())
                seen.append(running is not None and running[0] is rule)
                yield from real(rule, text, channel)
            return run()
        with mock.patch.object(core, "_matches", spy):
            got = record(d, {"title": "synthetic", "notes": "SYNTH-TICKET-424242 is open\nnext line"})
        self.assertIn((("notes",), 13, 19), got)
        self.assertGreaterEqual(len(seen), 2, "premise: the record and the string alone are read")
        self.assertTrue(all(seen), "each pass while the rule's clock runs")
        ids = [rid for rid, rule in d._regex_rule.items() if rule.regex.pattern == pattern]
        self.assertTrue(ids and d._regex_time.get(ids[0], 0) > 0, "the rule's regex time is counted")

    def test_only_a_rule_that_anchors_at_a_line_start_reads_the_string_alone(self):
        # the cost stays with these rules: a caret in a class, or without multi-line mode, anchors at no field start
        from maisecrets.detection import field_lines
        for pattern, anchored in ((r"(?m)^[ \t]*AUTH\b", True), (r"(?im:^x)", True), (r"(?<![^\n])default", True),
                                  (r"(?<=\n)x", True), (r"(?<=\x0a)x", True), (r"(?:(?<![^\n])|,)x", True),
                                  (r"(?<![\d ])x", True), (r"(?<![^\r\n])x", True), (r"(?<!\S)x", False),
                                  (r"(?<![A-Za-z0-9])x", False),
                                  (r"(?m)(?-m:^)x", False), (r"^x", False), (r"(?:^|[^A-Za-z0-9_-])tok_\w+", False),
                                  (r"[\w!#$%&*+\-@^~?.]+", False), (r"[^\s]{8}", False), (r"\^x", False)):
            with self.subTest(pattern=pattern):
                self.assertIs(field_lines._anchored(user_rule("probe", "SECRET", pattern).regex), anchored)

    def test_a_span_that_starts_a_line_is_not_read_again(self):
        # the scan of the text read it at a line start already: the last step reads only a span inside a line
        from unittest import mock
        from maisecrets.detection import field_lines
        text = "title\nSYNTH-TICKET-424242 is open\nnext line"
        d, real, read = given(r"(?m)^SYNTH-TICKET-(\d{6})\b"), field_lines._alone, []

        def spy(part, *a, **k):
            read.append(part)
            return real(part, *a, **k)
        with mock.patch.object(field_lines, "_alone", spy):
            at_line = d.findings(text, "tool", fields=[(6, len(text), ("notes",))])
            inside = d.findings("notes: " + text[6:], "tool", fields=[(7, len(text) + 1, ("notes",))])
        self.assertEqual(read, [text[6:]], "only the span inside a line")
        self.assertEqual([(m.start, m.end) for m in at_line], [(19, 25)])
        self.assertEqual([(m.start, m.end) for m in inside], [(20, 26)])

    def test_the_string_alone_runs_no_late_step_of_its_own(self):
        # the late step (late_rules) runs once, on the whole text; the reads of the strings alone are scans inside it
        from unittest import mock
        from maisecrets.detection import core, field_lines
        text = "notes: | Key | Value |\n| password | synthetic-pass-word-424242 |\n| AUTH | x |\n"
        d, real, calls = detector(), core._late.added, []

        def spy(*a, **k):
            calls.append(a[0])
            return real(*a, **k)
        with mock.patch.object(core._late, "added", spy):
            d.findings(text, "tool", fields=[(7, len(text), ("notes",))])
            with_step = list(calls)
            calls.clear()
            with mock.patch.object(field_lines, "added", lambda text, hits, *_a: hits):
                d.findings(text, "tool", fields=[(7, len(text), ("notes",))])
        self.assertTrue(calls, "premise: the late step runs")
        self.assertEqual(with_step, calls, "the step adds no run of the late step")


class ThirdReview(unittest.TestCase):
    """The findings of Codex review 3 of #245, each against the oracle frozen on 075bdc37."""

    @classmethod
    def setUpClass(cls):
        cls.d = detector()

    def case(self, key) -> set:
        pattern, obj = GATEWAY_CASES[key]
        return record(self.d if pattern is None else given(pattern), obj)

    def test_a_value_found_at_a_field_start_spreads_as_after_the_second_scan(self):
        # B1: the gateway's second scan spreads what it finds; the step spreads its new values too
        for key in ("a value spreads to another string", "a value spreads in its own string"):
            with self.subTest(case=key):
                self.assertEqual(len(union(key)), 2, "premise: both places on 075bdc37")
                self.assertEqual(self.case(key), union(key))

    def test_a_positive_lookbehind_on_a_line_break_matches_at_a_field_start(self):
        # H1: the string alone is read after a line break, as the second scan reads it
        key = "a positive lookbehind on a line break"
        self.assertEqual(union(key), {(("notes",), 13, 19)})
        self.assertEqual(self.case(key), union(key))
        d, text = given(GATEWAY_CASES[key][0]), "notes: SYNTH-TICKET-424242\nnext"
        self.assertEqual([(m.start, m.end) for m in d.findings(text, "tool", fields=[(7, len(text), ("notes",))])],
                         [(20, 26)])

    def test_the_end_of_a_string_is_no_end_of_the_text(self):
        # M2: the string alone is read before what follows it (a line break in a record, the next characters with
        # fields=), so an end-of-text anchor does not match at its end
        key = "an end of text after the string"
        self.assertEqual(union(key), set(), "premise: neither scan of 075bdc37 finds it")
        self.assertEqual(self.case(key), set())
        d, text = given(GATEWAY_CASES[key][0]), "notes: SYNTH-TICKET-424242\nEND\nbody: more"
        span = [(7, text.index("\nbody"), ("notes",))]
        self.assertEqual(d.findings(text, "tool", fields=span), [])
        # at the true end of the text it is the end of the text
        text = "notes: SYNTH-TICKET-424242\nEND"
        self.assertEqual([(m.start, m.end) for m in d.findings(text, "tool", fields=[(7, len(text), ("notes",))])],
                         [(20, 26)])

    def test_a_span_without_a_label_starts_a_line_too(self):
        # M3: fields.checked drops a field whose name is no label; its span still starts a line
        text = SHAPES["redis_auth"]
        want = with_fields(self.d, "x: ", text, ("notes",))
        self.assertEqual(want, {(5, 5 + len(SAMPLE))}, "premise: a field with a label")
        for path in (("items",), ("nextPageToken",), ("",), (0,)):
            with self.subTest(path=path):
                self.assertEqual(with_fields(self.d, "x: ", text, path), want)

    def test_a_deadline_in_the_last_step_raises_with_the_strings_read(self):
        # B2: the step stops at the deadline like the rest of the scan: ScanIncomplete, never a normal answer
        import time
        from unittest import mock
        from maisecrets.detection import ScanIncomplete, core, field_lines

        def cut(*_a, **_k):
            raise core.ScanIncomplete([])
        obj = {"title": "synthetic", "notes": SHAPES["redis_auth"]}
        with mock.patch.object(field_lines, "_alone", cut):
            with self.assertRaises(ScanIncomplete) as got:
                leaves.findings_by_leaf(self.d, obj, "tool", deadline=time.monotonic() + 60)
            read = [leaf.path for leaf in got.exception.read]
            self.assertIn(("title",), read)
            self.assertNotIn(("notes",), read, "the string the step did not read is not complete")
            self.assertIsNotNone(got.exception.timing)
            text = "notes: " + SHAPES["redis_auth"]
            with self.assertRaises(ScanIncomplete):
                self.d.findings(text, "tool", fields=[(7, len(text), ("notes",))], deadline=time.monotonic() + 60)

    def test_a_detector_that_wraps_one_takes_no_last_step(self):
        # Codex round 4, H2: a detector of the caller without _run does not take the step in a record: its findings()
        # of a text made for the step ran every rule of it, also one that reads the start of the text (\\A)
        class Allow(Sources):
            def allow_list(self):
                return frozenset({SAMPLE}), frozenset()
        allowing = Detector(regions=Active(regions=("generic",), languages=("en",), source="test"), sources=Allow(),
                            references=NO_REFERENCES, host=Host(user="", year=2026))

        class Wrap:
            def __init__(self, inner):
                self.inner = inner

            def findings(self, text, channel="prompt", **kw):
                return self.inner.findings(text, channel, **kw)
        obj = {"title": "synthetic", "notes": SHAPES["redis_auth"]}
        self.assertIn((("notes",), 5, 5 + len(SAMPLE)), record(self.d, obj), "premise: the step finds it")
        self.assertEqual(record(Wrap(self.d), obj), set())
        self.assertEqual(record(Wrap(allowing), obj), set())
        d = given(r"\ASYNTH-TICKET-(\d{6})|\A\nSYNTH-TICKET-(\d{6})")
        obj = {"title": "synthetic", "notes": "see SYNTH-TICKET-424242\nnext line"}
        self.assertEqual(record(d, obj), set())
        self.assertEqual(record(Wrap(d), obj), set())

    def test_a_span_apart_from_nested_spans_is_always_read(self):
        # H4: the cap on the reads of nested spans leaves a span apart from them alone
        prose = "".join(f"line {i} of synthetic prose text\n" for i in range(200))
        text = "a: " + prose + "notes: " + SHAPES["redis_auth"]
        at = text.index("AUTH")
        spans = [(3 + i, at - 7, ("a",)) for i in range(12)] + [(at, len(text), ("notes",))]
        self.assertIn((at + 5, at + 5 + len(SAMPLE)), [(m.start, m.end) for m in self.d.findings(text, "tool",
                                                                                                    fields=spans)])

    def test_a_rule_retired_by_one_string_alone_does_not_read_the_next(self):
        # M1: a rule of your own that goes over its time budget while the step reads one string is not read on the
        # strings after it (the scan that measured it still reports, as everywhere)
        from unittest import mock
        from maisecrets.detection import core, field_lines
        pattern = r"(?m)^SYNTH-TICKET-(\d{6})\b"
        d, real, real_alone, calls = given(pattern), core._matches, field_lines._alone, []

        def spy(rule, text, channel="prompt"):
            if rule.regex.pattern == pattern and text.startswith("\n"):
                calls.append(text)
            return real(rule, text, channel)

        def alone(*a, **k):   # the budget ends once the step reads: the first read takes the rule out
            with mock.patch.object(core, "USER_RULE_BUDGET", 0.0), \
                    mock.patch.object(core, "USER_RULE_BUDGET_PER_MB", 0.0):
                return real_alone(*a, **k)
        obj = {"a": "SYNTH-TICKET-424242 is open\nnext line", "b": "SYNTH-TICKET-434343 is open\nnext line"}
        with mock.patch.object(core, "_matches", spy), mock.patch.object(field_lines, "_alone", alone):
            got = record(d, obj)
        self.assertEqual(len(calls), 1, calls)
        self.assertIn((("a",), 13, 19), got, "the read that measured it still reports")

    def test_a_test_marker_before_a_span_makes_its_hit_a_fixture(self):
        # Gate B round 3, HIGH-1: the fixture check of a hit at a span start reads the whole text, as the scan of the
        # text does: pasted test code that holds the span keeps its value a fixture
        cases = (("import pytest\n\ndef test_auth():\n    payload = {'notes': '", SHAPES["redis_auth"], "'}\n"),
                 ("import unittest\n\nclass TestEnv(unittest.TestCase):\n    def test_env(self):\n"
                  "        m = \"\"\"env: ",
                  SHAPES["k8s_env"], '\"\"\"\n'))
        for pre, value, post in cases:
            text = pre + value + post
            with self.subTest(value=value[:10]):
                self.assertEqual(self.d.findings(text, "tool", fields=[(len(pre), len(pre) + len(value), ("notes",))]),
                                 [])
                # the premise: without the test code the value is found at the span start
                plain = "notes: " + value
                self.assertTrue(self.d.findings(plain, "tool", fields=[(7, len(plain), ("notes",))]))

    def test_findings_with_and_fields_takes_the_step_too(self):
        # Gate B round 3, M-2: Detector.findings_with holds the late step back and calls findings() inside it
        text = "notes: " + SHAPES["redis_auth"]
        span = [(7, len(text), ("notes",))]
        want = [(m.start, m.end) for m in self.d.findings(text, "tool", fields=span)]
        self.assertEqual(want, [(12, 12 + len(SAMPLE))])
        self.assertEqual([(m.start, m.end) for m in self.d.findings_with(text, "tool", fields=span).findings], want)

    def test_a_string_whose_first_line_is_blank_is_not_read_again(self):
        # Gate B round 3, L-4: such a string starts a line in the record already; reading it alone costs time only
        from unittest import mock
        from maisecrets.detection import field_lines
        real, read = field_lines._alone, []

        def spy(part, *a, **k):
            read.append(part)
            return real(part, *a, **k)
        with mock.patch.object(field_lines, "_alone", spy):
            got = record(self.d, {"a": "\n" + SHAPES["redis_auth"], "b": " \n" + SHAPES["redis_auth"],
                                  "c": SHAPES["redis_auth"]})
        self.assertEqual(read, [SHAPES["redis_auth"]])
        self.assertEqual({p for p, _s, _e in got}, {("a",), ("b",), ("c",)})


class FourthReview(unittest.TestCase):
    """Codex round 4 on 490ad49b: each reproducer, with the answer of 075bdc37 frozen where it gives one."""

    def setUp(self):
        self.d = detector()

    def test_findings_with_keeps_every_late_finding_whole(self):
        # B1: findings_with ran the step before the key parts of the late rules; a hit of the step split the late
        # finding, and its rest fell below the minimum. 075bdc37 gives [(42, 65)] through both entry points
        d = given(r"(?m)^SYNTH-TICKET Authorization: bEaReR .{7}(.{8})")
        # in parts: scan_tree reads this file
        text = "notes: SYNTH-TICKET Authorization: bEaReR " + "SYNTHabc-12345-xyz12345\nnext line"
        f = [(7, len(text), ("notes",))]
        want = [(42, 65, "auth-scheme-any-case")]
        self.assertEqual([(m.start, m.end, m.kind) for m in d.findings(text, "tool", fields=f)], want)
        self.assertEqual([(m.start, m.end, m.kind) for m in d.findings_with(text, "tool", fields=f).findings], want)

    def test_a_match_counts_only_inside_its_span_and_with_the_real_text_after_it(self):
        # H1: the span was read with two characters after it; a match could run past the span, and a cut tail read as
        # the end of the text. 075bdc37 finds none of these. The text after the span: 1, 2 or 3 characters
        for n in (1, 2, 3):
            text = "notes: SYNTH-TICKET-424242\nEND" + "XYZ"[:n]
            f = [(7, len(text) - n, ("notes",))]
            for pattern, want in ((r"(?m)^SYNTH-TICKET-(\d{6})\nENDXY\Z", []),   # runs past the span
                                  (r"(?m)^SYNTH-TICKET-(\d{6})\nEND(?!XYZ)", [(20, 26)] if n < 3 else []),
                                  (r"(?m)^SYNTH-TICKET-(\d{6})\nEND(?=XYZ)", [])):   # needs what follows: not read
                with self.subTest(n=n, pattern=pattern[-9:]):
                    got = given(pattern).findings(text, "tool", fields=f)
                    self.assertEqual([(m.start, m.end) for m in got], want)

    def test_an_int_subclass_as_a_span_edge_starts_a_line_too(self):
        # M1: fields.checked takes an int subclass (not a bool); the step read only an exact int
        class Edge(int):
            pass
        text = "notes: " + SHAPES["redis_auth"]
        want = [(m.start, m.end) for m in self.d.findings(text, "tool", fields=[(7, len(text), ("notes",))])]
        self.assertEqual(want, [(12, 12 + len(SAMPLE))])
        got = self.d.findings(text, "tool", fields=[(Edge(7), Edge(len(text)), ("notes",))])
        self.assertEqual([(m.start, m.end) for m in got], want)

    def test_a_cut_in_the_step_of_findings_with_carries_its_timing(self):
        # Gate B round 4, LOW-1: the ScanIncomplete of the step in findings_with had no timing record
        import time
        from unittest import mock
        from maisecrets.detection import field_lines

        def alone(*a, **k):
            raise ScanIncomplete([])
        text = "notes: " + SHAPES["redis_auth"]
        with mock.patch.object(field_lines, "_alone", alone):
            with self.assertRaises(ScanIncomplete) as e:
                self.d.findings_with(text, "tool", fields=[(7, len(text), ("notes",))], deadline=time.monotonic() + 60)
        self.assertIsNotNone(e.exception.timing)

    def assert_read_is_whole(self, d, obj, cut):
        """Each leaf in the read of a cut scan has the findings of the scan that ran to its end (deadline.py)."""
        from maisecrets.detection import leaves
        full: dict = {}
        for leaf, m in leaves.findings_by_leaf(d, obj, "tool"):
            full.setdefault(leaf.path, set()).add((m.start, m.end))
        with cut:
            with self.assertRaises(ScanIncomplete) as e:
                leaves.findings_by_leaf(d, obj, "tool")
        part: dict = {}
        for leaf, m in e.exception.findings:
            part.setdefault(leaf.path, set()).add((m.start, m.end))
        read = [leaf.path for leaf in e.exception.read]
        for path in read:
            self.assertEqual(part.get(path, set()), full.get(path, set()), path)
        return read, full

    def test_a_cut_before_the_last_step_leaves_its_strings_out_of_read(self):
        # B2 (a): a cut in the late step of a later field listed an earlier string as read whose read alone had not run
        from unittest import mock
        from maisecrets.detection import late_rules
        real = late_rules.final
        token = "Bearer " + "synthetic-token-" + "424242-abcdef"   # in parts: scan_tree reads this file

        def final(text, *a, **k):
            if text == token:
                raise ScanIncomplete([])
            return real(text, *a, **k)
        obj = {"notes": SHAPES["redis_auth"], "headers": {"Authorization": token}, "title": "synthetic"}
        read, full = self.assert_read_is_whole(self.d, obj, mock.patch.object(late_rules, "final", final))
        self.assertIn(("notes",), full, "premise: the step finds the value")
        self.assertNotIn(("notes",), read)
        self.assertIn(("title",), read)
        # a cut at the end of the scan itself, whose read lists every string
        from maisecrets.detection import leaves
        real_layout = leaves._scan_layout

        def layout(*a, **k):
            found, every, jtext = real_layout(*a, **k)
            raise ScanIncomplete(found, "deadline", list(every))
        read, _full = self.assert_read_is_whole(self.d, obj, mock.patch.object(leaves, "_scan_layout", layout))
        self.assertNotIn(("notes",), read)
        self.assertIn(("title",), read)

    def test_a_cut_in_the_last_step_spreads_what_it_found_or_leaves_it_out_of_read(self):
        # B2 (b): a cut after the step read a string listed a string with the same value as read without its finding
        from unittest import mock
        from maisecrets.detection import field_lines
        real = field_lines._alone

        def alone(part, *a, **k):
            if part.startswith("second"):
                raise ScanIncomplete([])
            return real(part, *a, **k)
        obj = {"a": SHAPES["redis_auth"], "b": SHAPES["redis_auth"], "c": f"the value {SAMPLE} again",
               "d": "second string\nof prose", "title": "synthetic"}
        read, full = self.assert_read_is_whole(self.d, obj, mock.patch.object(field_lines, "_alone", alone))
        self.assertTrue({("a",), ("b",), ("c",)} <= set(full), "premise: the step finds it, the spread carries it")
        self.assertNotIn(("d",), read)
        self.assertIn(("c",), read, "the spread of what the step found ran")

    def test_a_spread_past_its_deadline_raises_with_the_strings_it_searched(self):
        # H3: the spread of the step's values ran past the deadline and returned as if complete
        import time
        from maisecrets.detection import leaves
        every = [leaves.Leaf(("a",), SHAPES["redis_auth"], 0, 0, ()), leaves.Leaf(("b",), f"x {SAMPLE} y", 0, 0, ())]
        m = Match("label-redis-auth", "SECRET", SAMPLE, 5, 5 + len(SAMPLE))
        out = [(every[0], m)]
        self.assertEqual(len(leaves._spread(out, every, out)), 2, "premise: it spreads")
        with self.assertRaises(ScanIncomplete) as e:
            leaves._spread(out, every, out, time.monotonic() - 1)
        self.assertEqual(e.exception.read, [])



class FifthReview(unittest.TestCase):
    """Gate B and Codex round 5 on 88225898: a cut at each tick of a fake clock, and the cut of each long loop."""

    def setUp(self):
        self.d = detector()

    def test_a_cut_of_findings_with_at_any_tick_keeps_what_it_found_before(self):
        # Gate B MEDIUM-1: the step raised without the key parts found before it: a DER key before the last finding
        # was dropped. At each tick of a fake clock, no finding of the whole call before the last one raised is lost
        import base64
        import time
        from unittest import mock
        der = base64.b64encode(bytes.fromhex("302e020100300506032b657004220420") + bytes(range(32))).decode()
        v1, v2 = "Synth" + "4Token9Value2Xy", "Synth" + "7Value8Abc3Qz"
        text = f"key {der}\nnotes: AUTH {v1}\nOK\nmore: AUTH {v2}\nOK\nbody: y"
        a1, b1 = text.index("AUTH"), text.index("\nmore")
        a2, b2 = text.index("AUTH", b1), text.index("\nbody")
        fields = [(a1, b1, ("notes",)), (a2, b2, ("more",))]
        whole = [(m.kind, m.start, m.end) for m in
                 self.d.findings_with(text, "tool", fields=fields, deadline=time.monotonic() + 600).findings]
        self.assertTrue(any(k.startswith("label-redis") for k, _a, _b in whole), "premise: the step finds them")
        clock = [0.0]

        def tick():
            clock[0] += 1.0
            return clock[0]
        from maisecrets.detection import field_lines
        real_added, in_step = field_lines.added, []

        def added(*a, **k):   # a cut that the step raises: the key parts came before it
            try:
                return real_added(*a, **k)
            except ScanIncomplete:
                in_step.append(True)
                raise
        key = [x for x in whole if x[0] == "private-key-der-base64"]
        self.assertTrue(key, "premise: a key part")
        with mock.patch.object(time, "monotonic", tick):
            self.d.findings_with(text, "tool", fields=fields, deadline=1e18)
        cuts, step_cuts, total = 0, 0, int(clock[0])
        for cut in range(1, total + 2):   # each tick of a whole call
            clock[0] = 0.0
            in_step.clear()
            with mock.patch.object(time, "monotonic", tick), mock.patch.object(field_lines, "added", added):
                try:
                    self.d.findings_with(text, "tool", fields=fields, deadline=float(cut))
                    continue
                except ScanIncomplete as e:
                    got = [(m.kind, m.start, m.end) for m in e.findings]
            cuts += 1
            last = max((b for _k, _a, b in got), default=0)
            with self.subTest(cut=cut):
                self.assertEqual([x for x in whole if x not in got and x[2] <= last], [])
                if in_step:
                    step_cuts += 1
                    self.assertEqual([x for x in key if x not in got], [], "a cut in the step keeps the key part")
        self.assertGreater(step_cuts, 10, "premise: the clock cuts the step at many places")

    def test_a_deadline_that_passes_while_the_step_checks_its_hits_loses_none(self):
        # Codex round 6, LOW, and Gate B round 7: a cut of the fixture check dropped the hits not yet checked, and in
        # test code the check of each hit scans it, which raised past the deadline. The check runs to its end with no
        # deadline: one index of the text and one test per hit read
        import time
        from maisecrets.detection import core, field_lines
        lines = [f"AUTH Synth{i:03d}Token9Value2Xy\nOK\n" for i in range(300)]
        text, todo, at = "".join(lines), [], 0
        for line in lines:
            value = line[5:line.index("\n")]
            todo.append((at, [Match("label-redis-auth", "SECRET", value, 5, 5 + len(value))]))
            at += len(line)
        for path in ("", "tests/test_a.py"):   # in test code the check of each hit scans it
            whole = field_lines._kept(text, path, field_lines._Taken([], len(text)), todo)
            token = core._deadline.set_for(time.monotonic() - 1)
            try:
                got = field_lines._kept(text, path, field_lines._Taken([], len(text)), todo)
            finally:
                core._deadline.reset(token)
            with self.subTest(path=path):
                self.assertEqual(got, whole)
                if not path:   # outside test code no hit is a fixture
                    self.assertEqual(len(got), len(todo))

    def test_a_cut_in_a_later_field_keeps_the_hits_of_the_fields_read_before(self):
        # Codex round 6, HIGH 1: a cut while the step read the second field dropped the hits of the first one, while
        # the key part after both stayed. At each tick: the step's hits kept are the first ones of the whole call, in
        # order, and a cut in the step keeps the key part
        import base64
        import time
        from unittest import mock
        from maisecrets.detection import field_lines
        der = base64.b64encode(bytes.fromhex("302e020100300506032b657004220420") + bytes(range(32))).decode()
        v1, v2 = "Synth" + "4Token9Value2Xy", "Synth" + "7Value8Abc3Qz"
        text = f"notes: AUTH {v1}\nOK\nmore: AUTH {v2}\nOK\nkey {der}\nbody: y"
        a1, b1 = text.index("AUTH"), text.index("\nmore")
        a2, b2 = text.index("AUTH", b1), text.index("\nkey")
        fields = [(a1, b1, ("notes",)), (a2, b2, ("more",))]
        whole = [(m.kind, m.start, m.end) for m in
                 self.d.findings_with(text, "tool", fields=fields, deadline=time.monotonic() + 600).findings]
        steps = [x for x in whole if x[0].startswith("label-redis")]
        key = [x for x in whole if x[0] == "private-key-der-base64"]
        self.assertTrue(len(steps) >= 2 and key, "premise: a hit in each field and a key part after them")
        clock = [0.0]

        def tick():
            clock[0] += 1.0
            return clock[0]
        real_added, in_step = field_lines.added, []

        def added(*a, **k):
            try:
                return real_added(*a, **k)
            except ScanIncomplete:
                in_step.append(True)
                raise
        with mock.patch.object(time, "monotonic", tick):
            self.d.findings_with(text, "tool", fields=fields, deadline=1e18)
        first_only, total = 0, int(clock[0])
        for cut in range(1, total + 2):   # each tick of a whole call
            clock[0] = 0.0
            in_step.clear()
            with mock.patch.object(time, "monotonic", tick), mock.patch.object(field_lines, "added", added):
                try:
                    self.d.findings_with(text, "tool", fields=fields, deadline=float(cut))
                    continue
                except ScanIncomplete as e:
                    got = [(m.kind, m.start, m.end) for m in e.findings]
            if not in_step:
                continue
            kept = [x for x in got if x[0].startswith("label-redis")]
            with self.subTest(cut=cut):
                self.assertEqual(kept, steps[:len(kept)], "the hits kept are the first ones, none skipped")
                self.assertEqual([x for x in key if x not in got], [], "a cut in the step keeps the key part")
            first_only += 0 < len(kept) < len(steps)
        self.assertGreater(first_only, 0, "premise: a cut in the second field after the first one was read")

    def test_a_cut_in_test_code_keeps_every_finding_before_the_last_one(self):
        # Gate B round 7, HIGH: the fixture check of a hit in test code scans the hit; it ran past the deadline with the
        # deadline still set, raised an empty ScanIncomplete, and dropped every hit and the token before the key part.
        # At each tick of a fake clock, with a test path: no finding of the whole call before the last one is lost
        import base64
        import time
        from unittest import mock
        der = base64.b64encode(bytes.fromhex("302e020100300506032b657004220420") + bytes(range(32))).decode()
        v1, v2 = "Synth" + "4Token9Value2Xy", "Synth" + "7Value8Abc3Qz"
        token = "ghp_" + "Synth4Abc9Def2Ghi7Jkl3Mno8Pqr1Stu6Vw"
        text = f"tok {token}\nkey {der}\nnotes: AUTH {v1}\nOK\nmore: AUTH {v2}\nOK\nbody: y"
        a1, b1 = text.index("AUTH"), text.index("\nmore")
        a2, b2 = text.index("AUTH", b1), text.index("\nbody")
        fields, path = [(a1, b1, ("notes",)), (a2, b2, ("more",))], "tests/test_a.py"
        whole = [(m.kind, m.start, m.end) for m in self.d.findings_with(
            text, "tool", path, fields=fields, deadline=time.monotonic() + 600).findings]
        self.assertTrue(any(k.startswith("github") for k, _a, _b in whole), "premise: the token")
        self.assertTrue(any(k == "private-key-der-base64" for k, _a, _b in whole), "premise: the key part")
        clock = [0.0]

        def tick():
            clock[0] += 1.0
            return clock[0]
        with mock.patch.object(time, "monotonic", tick):
            self.d.findings_with(text, "tool", path, fields=fields, deadline=1e18)
        cuts, total = 0, int(clock[0])
        for cut in range(1, total + 2):   # each tick of a whole call
            clock[0] = 0.0
            with mock.patch.object(time, "monotonic", tick):
                try:
                    self.d.findings_with(text, "tool", path, fields=fields, deadline=float(cut))
                    continue
                except ScanIncomplete as e:
                    got = [(m.kind, m.start, m.end) for m in e.findings]
            cuts += 1
            last = max((b for _k, _a, b in got), default=0)
            with self.subTest(cut=cut):
                self.assertEqual([x for x in whole if x not in got and x[2] <= last], [])
                self.assertEqual([x for x in got if x not in whole], [])
        self.assertGreater(cuts, 100, "premise: the clock cuts the call at many places")

    def test_a_spread_cut_inside_a_short_string_leaves_that_string_out_of_read(self):
        # a short string with a crowded run takes the loop of before (one search per value) and counts its steps per
        # 512 values (MR !969): a cut between two such counts leaves the string out of read
        import time
        from unittest import mock
        from maisecrets.detection import leaves
        values = _shared_values(1500)
        source = leaves.Leaf(("a",), " ".join(values), 0, 0, ())
        every = [leaves.Leaf(("b",), " ".join(values[::8]), 0, 0, ())]   # 188 values from each 512 of them
        out, at = [], 0
        for v in values:
            out.append((source, Match("label-redis-auth", "SECRET", v, at, at + len(v))))
            at += len(v) + 1
        self.assertEqual(len(leaves._spread(out, every, out)) - len(out), 188, "premise: each value of b is found")
        clock, cuts = [0.0], 0

        def tick():
            clock[0] += 1.0
            return clock[0]
        for cut in range(1, 40):
            clock[0] = 0.0
            with mock.patch.object(time, "monotonic", tick):
                try:
                    leaves._spread(out, every, out, float(cut))
                    break
                except ScanIncomplete as e:
                    found_b = sum(1 for leaf, _m in e.findings if leaf.path == ("b",))
                    cuts += 0 < found_b < 188
                    with self.subTest(cut=cut):
                        self.assertTrue(found_b == 188 or ("b",) not in [x.path for x in e.read], found_b)
        self.assertGreater(cuts, 0, "premise: a cut falls inside the string")

    def test_a_spread_cut_inside_a_string_leaves_that_string_out_of_read(self):
        # Codex MEDIUM: one string's places of a value ran without a check of the deadline. At each tick of a fake
        # clock, each string in read has the findings of the spread that ran to its end
        import time
        from unittest import mock
        from maisecrets.detection import leaves
        every = [leaves.Leaf(("a",), SHAPES["redis_auth"], 0, 0, ()),
                 leaves.Leaf(("b",), (SAMPLE + " ") * 2000, 0, 0, ()),
                 leaves.Leaf(("c",), f"x {SAMPLE} y", 0, 0, ())]
        out = [(every[0], Match("label-redis-auth", "SECRET", SAMPLE, 5, 5 + len(SAMPLE)))]
        whole: dict = {}
        for leaf, m in leaves._spread(out, every, out):
            whole.setdefault(leaf.path, set()).add((m.start, m.end))
        clock = [0.0]

        def tick():
            clock[0] += 1.0
            return clock[0]
        seen_b_out = False
        for cut in range(1, 20):
            clock[0] = 0.0
            with mock.patch.object(time, "monotonic", tick):
                try:
                    leaves._spread(out, every, out, float(cut))
                    break
                except ScanIncomplete as e:
                    part: dict = {}
                    for leaf, m in e.findings:
                        part.setdefault(leaf.path, set()).add((m.start, m.end))
                    read = [x.path for x in e.read]
            seen_b_out = seen_b_out or (("b",) not in read and len(part.get(("b",), ())) > 0)
            for path in read:
                with self.subTest(cut=cut, path=path):
                    self.assertEqual(part.get(path, set()), whole.get(path, set()))
        self.assertTrue(seen_b_out, "a cut inside the string of 2,000 places")

    def test_a_spread_cut_fires_while_it_tries_the_places_of_a_crowded_run(self):
        # Codex round 6, MEDIUM: only a place that held the value counted towards the check of the deadline; values
        # that share their only run tried every place of it with no check. A fake clock that ends at its second read
        # now stops the spread inside that string
        import time
        from unittest import mock
        from maisecrets.detection import leaves
        values = _shared_values(256)
        every = [leaves.Leaf(("a",), " ".join(values), 0, 0, ()),
                 leaves.Leaf(("b",), "Shared7Run;; " * 4000, 0, 0, ())]
        out, at = [], 0
        for v in values:
            out.append((every[0], Match("label-redis-auth", "SECRET", v, at, at + len(v))))
            at += len(v) + 1
        clock = [0.0]

        def tick():
            clock[0] += 1.0
            return clock[0]
        with mock.patch.object(time, "monotonic", tick), self.assertRaises(ScanIncomplete) as e:
            leaves._spread(out, every, out, 2.5)
        self.assertNotIn(("b",), [x.path for x in e.exception.read])


    def test_the_spread_reads_the_clock_for_the_places_and_the_values_it_tries(self):
        # Codex round 6, MEDIUM: a place that did not hold the value, and a search that found nothing, did not count
        # towards the check of the deadline. Values that share their only run: at its 8 places (each place tried),
        # and in a string where it stands 100 times in 1,300 characters (one search per value); a search of 520,000
        # characters counts once per 4,096 of them (Gate B round 7, LOW 1)
        import time
        from unittest import mock
        from maisecrets.detection import leaves
        for places, n, tries in ((8, 4096, 4096 * 8), (100, 8192, 8192), (40000, 600, 600 * 100)):
            values = _shared_values(n)
            source = leaves.Leaf(("a",), " ".join(values), 0, 0, ())   # not searched: its index reads the clock too
            every = [leaves.Leaf(("b",), "Shared7Run;; " * places, 0, 0, ())]
            out, at = [], 0
            for v in values:
                out.append((source, Match("label-redis-auth", "SECRET", v, at, at + len(v))))
                at += len(v) + 1
            reads = [0]

            def clock():
                reads[0] += 1
                return 0.0
            with mock.patch.object(time, "monotonic", clock):
                leaves._spread(out, every, out, 1e18)
            with self.subTest(places=places):
                self.assertGreaterEqual(reads[0], tries // 512)

class GzipPool(unittest.TestCase):
    """The last step reads a string again. A gzip run in it gives the output the record scan inflated from its pool:
    the step inflates nothing again (MR !969 pipeline: 101 inflates for 100 records; with a different run in each
    record, 200 inflates and 6.6 MB, 50 times the pool bound of #116)."""

    @classmethod
    def setUpClass(cls):
        cls.d = detector()

    @staticmethod
    def b64gz(data: bytes) -> str:
        import gzip
        import io
        out = io.BytesIO()
        with gzip.GzipFile(fileobj=out, mode="wb", mtime=0) as f:
            f.write(data)
        return base64.b64encode(out.getvalue()).decode()

    def inflated(self, obj, step=True):
        """(the inflates, their bytes, the findings of the record scan); step=False: without the last step. An inflate
        is one that the pool charges, also one that zlib's memo answers (#250)."""
        from unittest import mock
        from maisecrets.detection import field_lines, normalise
        got, real = [], normalise._inflate_once

        def spy(*a):
            out = real(*a)
            got.append(out[1])
            return out
        with mock.patch.object(normalise, "_inflate_once", spy), \
                mock.patch.object(field_lines, "record_added", field_lines.record_added if step else lambda *a: []):
            found = record(self.d, obj)
        return len(got), sum(got), found

    def test_records_with_a_different_gzip_run_each_inflate_each_run_once_from_one_pool(self):
        obj = [{"f": "x\nKEY=" + self.b64gz(b"a" * 70000 + str(i).encode())} for i in range(100)]
        calls, total, _found = self.inflated(obj)
        self.assertEqual(calls, 100, "once per record: the step reads the output of the record scan")
        self.assertLessEqual(total, 65_536 + 4 * sum(len(r["f"]) for r in obj), "the pool bound of #116")

    def test_a_shape_in_a_gzip_run_at_a_field_start_is_found_with_one_inflate(self):
        # what the gateway's second scan finds there: the run after a line break, where the inflated text starts a line.
        # The record scan alone inflates some runs twice (a second copy of the text); the step adds no inflate
        seen = 0
        for name, text in SHAPES.items():
            with self.subTest(shape=name):
                obj = {"f": self.b64gz(text.encode()) + "\nend"}
                calls, _total, found = self.inflated(obj)
                second = {(p, s - 1, e - 1) for p, s, e in record(self.d, _label_lines(obj)) if e > 1}
                seen += bool(second)
                self.assertTrue(second <= found, (second, found))
                self.assertEqual(calls, self.inflated(obj, step=False)[0])
        self.assertGreaterEqual(seen, 14, "premise: the second scan finds the shapes (not the two table rows)")


def _shared_values(n: int) -> list:
    """n values that share their only run: Shared7Run and a distinct tail of punctuation."""
    marks = "!#$%&+=?@^"
    return ["Shared7Run" + "".join(marks[int(d)] for d in f"{i:06d}") for i in range(n)]


def _least_times(*fns, rounds: int = 3, batch: float = 0.2) -> list:
    """Seconds of one call of each fn: the least of `rounds` batches of wall time (perf_counter), the fns in turns, so
    that a wave of load meets each of them. Only a batch of at least `batch` seconds counts: a shorter one doubles its
    count of calls (or grows it by at most 4 times from a reading over 0) and runs again, so a reading of 0 or of one
    step of a coarse clock (Windows: 15.6 ms) is never taken. Two steps of such a clock are under 16 % of a batch."""
    import math
    import time
    for fn in fns:
        fn()   # a first call compiles what a first call compiles
    calls, done, best = [1] * len(fns), [0] * len(fns), [math.inf] * len(fns)
    while min(done) < rounds:
        for i, fn in enumerate(fns):
            if done[i] >= rounds:
                continue
            t = time.perf_counter()
            for _ in range(calls[i]):
                fn()
            took = time.perf_counter() - t
            if took >= batch:
                best[i], done[i] = min(best[i], took / calls[i]), done[i] + 1
            elif calls[i] >= 4096:
                raise AssertionError(f"4096 calls took {took} s, under the batch of {batch} s")
            elif took <= 0:
                calls[i] *= 2
            else:
                calls[i] = min(4096, max(calls[i] + 1, min(4 * calls[i], math.ceil(1.2 * batch / took * calls[i]))))
    return best


class Work(unittest.TestCase):
    """The work of the spread, counted with no clock: it reads the clock once per 512 of its steps (a place tried, a run
    indexed, a value searched; a search of the whole string counts once per 4,096 characters). The cost tests measure
    time; these count the same work exactly, so a loaded host cannot turn them red (the belief replay runs them in
    parallel jobs)."""

    @staticmethod
    def reads(n_values, strings, source_too=False, values=None):
        import time
        from unittest import mock
        from maisecrets.detection import leaves
        values = values or _shared_values(n_values)
        source = leaves.Leaf(("a",), " ".join(values), 0, 0, ())
        every = [leaves.Leaf(("b", i), text, 0, 0, ()) for i, text in enumerate(strings)]
        if source_too:
            every.append(source)
        out, at = [], 0
        for v in values:
            out.append((source, Match("label-redis-auth", "SECRET", v, at, at + len(v))))
            at += len(v) + 1
        count = [0]

        def clock():
            count[0] += 1
            return 0.0
        with mock.patch.object(time, "monotonic", clock):
            found = leaves._spread(out, every, out, 1e18)
        return count[0], len(found) - len(out)

    def test_short_strings_with_a_crowded_run_search_each_value_once(self):
        # Gate B round 7, LOW 2: 64 places of a shared run in a string of 448 characters took the path of the places,
        # 64 tries per value and string. One search per value and string: 200 x 500 steps
        reads, added = self.reads(200, ["Shared7Run; " * 64] * 500)
        self.assertEqual(added, 0)
        self.assertLess(reads, 2 * 200 * 500 // 512 + 2 * 500)

    def test_values_that_share_a_crowded_run_search_the_string_once_each(self):
        # Codex round 6, HIGH 2: values that share their only run tried each of its 20,000 places. One search per
        # value: 512 values x (1 + 260,000 // 4,096) steps
        reads, added = self.reads(512, ["Shared7Run;; " * 20000])
        self.assertEqual(added, 0)
        self.assertLess(reads, 2 * 512 * 64 // 512 + 10)

    def test_each_place_of_a_spread_value_is_tested_against_the_index_of_the_string(self):
        # Codex round 4, H3: each place of a value was tested against every place taken before it in the string, a
        # list scan. Each place goes to the index of the string (one bisect and one read of its own characters)
        from unittest import mock
        from maisecrets.detection import field_lines, leaves
        value = "Zq7v" + "123456" + "Xk"
        every = [leaves.Leaf(("a",), value, 0, 0, ()), leaves.Leaf(("b",), (value + " ") * 300, 0, 0, ())]
        out = [(every[0], Match("label-redis-auth", "SECRET", value, 0, len(value)))]
        real, places = field_lines._Taken.take, []

        def take(index, x, y):
            places.append((x, y))
            return real(index, x, y)
        with mock.patch.object(field_lines._Taken, "take", take):
            found = leaves._spread(out, every, out)
        self.assertEqual(len(found), 301)
        self.assertEqual(len(places), 301, "its place in its own string and the 300 in the other")

    def test_the_index_of_the_text_is_built_a_few_times_not_once_per_span(self):
        # Gate B round 4, HIGH-1: the fixture check of each hit read the whole text while each read alone had replaced
        # its index: the index of the text was built once per span with a hit. 200 spans, a different value each
        from unittest import mock
        from maisecrets.detection import text_index
        parts = ["notes: AUTH " + "Zq7vR2mXk9Lp" + f"{i:06d}" + "\nOK\n" for i in range(200)]
        spans, at = [], 0
        for part in parts:
            spans.append((at + 7, at + len(part), ("notes",)))
            at += len(part) + 1
        text, real, builds = " ".join(parts), text_index._NL_RE, [0]

        class Counting:
            def finditer(self, s, *a):
                builds[0] += s is text
                return real.finditer(s, *a)

            def __getattr__(self, name):
                return getattr(real, name)
        with mock.patch.object(text_index, "_NL_RE", Counting()):
            found = detector().findings(text, "tool", fields=spans)
        self.assertEqual(len(found), len(spans))
        self.assertLess(builds[0], 10)

    def test_values_with_a_rare_run_are_tried_at_its_places(self):
        # Codex round 5, HIGH: each value was searched in the whole string, which holds 16,384 values: a key run that
        # stands once is tried there, 1 step per value and place instead of a search of 200,000 characters
        values = ["Zq7v" + f"{i:06d}" + "Xk" for i in range(16384)]
        reads, added = self.reads(0, [" ".join(reversed(values))], values=values)
        self.assertEqual(added, len(values))
        self.assertLess(reads, 4 * 16384 // 512 + 100)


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

    def test_nested_spans_cost_linear_time(self):
        # fields= spans may nest: a span from each position to the end of the text. The step reads at most twice the
        # text in strings alone, and tests each span for a line break with one bisect (Gate A of #245)
        from maisecrets.detection import field_lines
        tail = "AUTH " + SAMPLE + "\nOK\n"

        def make(n):
            text = " " * n + tail
            return text, [(i, len(text)) for i in range(1, n)]

        def run(arg):
            text, spans = arg
            self.d._run(field_lines.added, text, [], spans, "tool")
        assert_linear(self, run, make, 65536, wall=20.0)

    def test_spans_with_a_different_value_each_cost_linear_time(self):
        # Gate B round 4, HIGH-1: the fixture check of each hit read the whole text while each read alone had replaced
        # its index: the index was built once per hit. A different value per span: no read comes from the cache
        def make(n):
            parts = ["notes: AUTH " + "Zq7vR2mXk9Lp" + f"{i:06d}" + "\nOK\n" for i in range(n)]
            spans, at = [], 0
            for part in parts:
                spans.append((at + 7, at + len(part), ("notes",)))
                at += len(part) + 1
            return " ".join(parts), spans

        def run(arg):
            text, spans = arg
            self.assertEqual(len(self.d.findings(text, "tool", fields=spans)), len(spans))
        # the work that the bug multiplied, counted with no clock: the characters that the index of line breaks reads.
        # 8 times the spans: linear is 8 times, an index per hit 64 times
        from unittest import mock
        from maisecrets.detection import text_index
        real, read = text_index._NL_RE, [0]

        class Counting:
            def finditer(self, s, *a):
                read[0] += len(s)
                return real.finditer(s, *a)

            def __getattr__(self, name):
                return getattr(real, name)
        counts = []
        for n in (256, 2048):
            arg, read[0] = make(n), 0
            with mock.patch.object(text_index, "_NL_RE", Counting()):
                run(arg)
            counts.append(read[0])
        self.assertLess(counts[1], 10 * counts[0], counts)
        assert_linear(self, run, make, 2048, hang=7.0, wall=20.0)   # Windows CI: 3.4 s of CPU for the big input

    def test_spread_values_in_another_order_than_in_the_string_cost_linear_time(self):
        # Codex round 5, HIGH: the places taken were a list with an insertion per place; values found in one order
        # and standing in the other order in a string each went to the front of it
        from maisecrets.detection import leaves

        def make(n):
            values = ["Zq7v" + f"{i:06d}" + "Xk" for i in range(n)]
            source = " ".join(values)
            every = [leaves.Leaf(("a",), source, 0, 0, ()),
                     leaves.Leaf(("b",), " ".join(reversed(values)), 0, 0, ())]
            out, at = [], 0
            for v in values:
                out.append((every[0], Match("label-redis-auth", "SECRET", v, at, at + len(v))))
                at += len(v) + 1
            return every, out

        def run(arg):
            every, out = arg
            self.assertEqual(len(leaves._spread(out, every, out)), 2 * len(out))
        assert_linear(self, run, make, 16384)

    def test_spread_values_that_share_their_only_run_cost_linear_time_in_each_dimension(self):
        # Codex round 6, HIGH 2: values that share their only run each tried every place of it in a string: values
        # times places. In the places, linear; in the values, linear as a search per value (as before #245). The
        # string that holds the values is not searched here: it holds the shared run once per value, so its own
        # search grows with the square of the values, on 075bdc37 too
        from maisecrets.detection import leaves

        def make(places, n):
            values = _shared_values(n)
            source = leaves.Leaf(("a",), " ".join(values), 0, 0, ())
            every = [leaves.Leaf(("b",), "Shared7Run;; " * places, 0, 0, ())]
            out, at = [], 0
            for v in values:
                out.append((source, Match("label-redis-auth", "SECRET", v, at, at + len(v))))
                at += len(v) + 1
            return every, out

        def run(arg):
            every, out = arg
            self.assertEqual(len(leaves._spread(out, every, out)), len(out))
        assert_linear(self, run, lambda k: make(k, 64), 65536)
        assert_linear(self, run, lambda k: make(2048, k), 8192)

    def test_values_that_share_a_crowded_run_cost_no_more_than_one_search_each(self):
        # Codex round 6, HIGH 2 and Gate B: values that share their only run tried each of its 20,000 places in
        # Python, 4 times the time of one str.find per value (075bdc37: 1.1 times). The least of batches of wall time,
        # against the same searches in the same process (_least_times)
        from maisecrets.detection import leaves
        values = _shared_values(512)
        source = leaves.Leaf(("a",), " ".join(values), 0, 0, ())
        every = [leaves.Leaf(("b",), "Shared7Run;; " * 20000, 0, 0, ())]
        out, at = [], 0
        for v in values:
            out.append((source, Match("label-redis-auth", "SECRET", v, at, at + len(v))))
            at += len(v) + 1
        text = every[0].value
        self.assertEqual(len(leaves._spread(out, every, out)), len(out))

        def searches():
            for v in values:
                text.find(v)
        before, spread = _least_times(searches, lambda: leaves._spread(out, every, out))
        self.assertLess(spread / before, 2.5, (before, spread))

    def test_short_strings_with_a_crowded_run_cost_no_more_than_the_search_of_before(self):
        # Gate B round 7, LOW 2: 64 places of a shared run in a string of 448 characters took the path of the places:
        # 12 times one str.find per value and string. Against the loop of 075bdc37 in the same process (per string its
        # runs and the values that hold them, then per value a search). MR !969 on the Linux CI: 2.1
        # times a loop without the work per string; on a Linux host 1.06 times the spread of a7691acf after the fix.
        # The exact guard is Work.test_short_strings_with_a_crowded_run_search_each_value_once. The least of batches of
        # wall time (_least_times)
        from maisecrets.detection import leaves
        values = _shared_values(200)
        source = leaves.Leaf(("a",), " ".join(values), 0, 0, ())
        every = [leaves.Leaf(("b", i), "Shared7Run; " * 64, 0, 0, ()) for i in range(500)]
        out, at = [], 0
        for v in values:
            out.append((source, Match("label-redis-auth", "SECRET", v, at, at + len(v))))
            at += len(v) + 1
        found, order = {m.value: m for _s, m in out}, {v: i for i, v in enumerate(values)}
        runs_of = {v: leaves._RUN.findall(v) for v in values}
        by_run = {"Shared7Run": values}
        self.assertEqual(len(leaves._spread(out, every, out)), len(out))

        def loop_of_before():
            for leaf in every:
                text = leaf.value
                here = set(leaves._RUN.findall(text))
                hits = {v for run in here for v in by_run.get(run, ()) if here.issuperset(runs_of[v])}
                for v in sorted(hits, key=order.__getitem__):
                    _m, at = found[v], text.find(v)
                    while at >= 0:
                        at = text.find(v, at + 1)
        before, spread = _least_times(loop_of_before, lambda: leaves._spread(out, every, out))
        self.assertLess(spread / before, 1.5, (before, spread))

    def test_a_spread_value_many_times_in_a_string_costs_linear_time(self):
        # Codex round 4, H3: each place of a value was tested against every place taken before it in the string
        from maisecrets.detection import leaves
        m = Match("label-redis-auth", "SECRET", SAMPLE, 5, 5 + len(SAMPLE))

        def make(n):
            every = [leaves.Leaf(("a",), SHAPES["redis_auth"], 0, 0, ()),
                     leaves.Leaf(("b",), (SAMPLE + " ") * n, 0, 0, ())]
            return every, [(every[0], m)]

        def run(arg):
            every, out = arg
            self.assertEqual(len(leaves._spread(out, every, out)), int(len(every[1].value) / (len(SAMPLE) + 1)) + 1)
        assert_linear(self, run, make, 16384)

    def test_many_disjoint_spans_with_findings_cost_linear_time(self):
        # each span adds a finding; the overlap test is one bisect in an index built once (Codex review 3 of #245).
        # The strings are the same, so the step's cache reads one: what grows is the overlap test
        from maisecrets.detection import field_lines
        part = "notes: " + SHAPES["redis_auth"]

        def make(n):
            return part * n, [(i * len(part) + 7, (i + 1) * len(part)) for i in range(n)]

        def run(arg):
            got = self.d._run(field_lines.added, arg[0], [], arg[1], "tool")
            self.assertEqual(len(got), len(arg[1]))
        assert_linear(self, run, make, 8192, wall=20.0)

    def test_one_long_field_with_many_lines_costs_linear_time(self):
        def make(n):
            return {"export": "".join(f"SSN: {SSN}\nname: synthetic{i}\n" for i in range(n))}
        assert_linear(self, lambda obj: leaves.findings_by_leaf(self.d, obj, "tool"), make, 2048, wall=20.0)


if __name__ == "__main__":
    unittest.main()
