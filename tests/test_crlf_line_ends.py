"""A CR line end is a line end (#253, #257).

The rules end a line at `\\n`. With `\\r\\n` line ends a `\\r` stood before each `\\n`, so `AUTH <value>\\r` was no
line of its own and a value after its label was cut or lost (a password after `password:` was masked up to a `#`, a
Redis AUTH value not at all). Every entry point now reads a text with a CR line end twice: as given (the path of the
release before), then in its LF form, whose hits only add the characters no hit covers (line_ends.py): the record
scan (layouts lines and json, a caller's label), findings() with and without fields=, findings_with() and scan(), on
both channels. A decoded run with CR line ends is read as before. The oracle is the same text with `\\n`: each
form masks the same characters there. #257 (a lone `\\r` in a text with `\\n`) stays open. Synthetic values only,
built from parts.

Run: python3 -m unittest tests.test_crlf_line_ends -v
"""
from __future__ import annotations

import os
import re
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one
from _timing import assert_linear  # noqa: E402

from maisecrets.detection import NO_REFERENCES, NO_SOURCES, Active, Detector, Host, ScanIncomplete  # noqa: E402
from maisecrets.detection import leaves, line_ends  # noqa: E402
from maisecrets.detection.remote import RemoteStatus  # noqa: E402

D = Detector(regions=Active(regions=("generic", "de"), languages=("en", "de"), source="crlf-test"),
             sources=NO_SOURCES, references=NO_REFERENCES, host=Host(user="", year=2026))
ENDS = ("\n", "\r\n", "\r")
AUTH = "Kd" + "Dv&~8LvsR"
PW_HASH = "Sun" + "flower!2024Blue#x"            # cut at the # with \r\n before #253
PW_COLON = "WpE9A6Jn" + "8CF*5%Gm-rXk="          # lost whole after a lone \r in a record before #253
STREET = "12 Harbour Road, " + "Springfield"
# (template with {e} for each line end, the key of the record, the value that must be masked whole)
SHAPES = (
    ("x{e}AUTH " + AUTH + "{e}user: alice", "notes", AUTH),
    ("password: " + PW_HASH + "{e}user: alice", "private_key", PW_HASH),
    ("x{e}password: " + PW_COLON + "{e}user: alice", "private_key", PW_COLON),
    ("note:{e}AUTH " + AUTH + "{e}x", "body", AUTH),
    ("AUTH " + AUTH + "{e}x", "notes", AUTH),         # the string starts with the line: after its label (#245)
    ("AUTH " + AUTH + "{e}", "text", AUTH),
)


def scans(text: str, key: str, channel: str):
    """(name, findings in the coordinates of `text`) of each entry point."""
    yield "scan", D.scan(text, channel=channel)
    yield "findings", D.findings(text, channel=channel)
    yield "fields", D.findings(text, channel=channel, fields=[(0, len(text), (key,))])
    yield "findings_with", D.findings_with(text, channel, fields=[(0, len(text), (key,))]).findings
    yield "record", [m for leaf, m in leaves.findings_by_leaf(D, {"a": "x", key: text}, channel=channel)
                     if leaf is not None and leaf.path == (key,)]
    yield "record json", [m for leaf, m in leaves.findings_by_leaf(D, {key: text}, channel=channel, layout="json")
                          if leaf is not None]
    yield "record label", [m for leaf, m in leaves.findings_by_leaf(D, [{"id": 1, key: text}], channel=channel,
                                                                    label=lambda p: str(p[-1]))
                           if leaf is not None and leaf.path[-1] == key]
    lead = key + ": "
    yield "after its label", [m.__class__(m.kind, m.type, m.value, m.start - len(lead), m.end - len(lead))
                              for m in D.findings(lead + text, channel=channel,
                                                  fields=[(len(lead), len(lead) + len(text), (key,))])
                              if m.start >= len(lead)]


def lf_spans(text: str, found) -> list:
    """The findings as (start, end, kind) in the coordinates of the text with \\n line ends."""
    def lf(i):
        return len(text[:i].replace("\r\n", "\n"))
    return sorted((lf(m.start), lf(m.end), m.kind) for m in found)


def lf_chars(text: str, found) -> set:
    """The characters the findings cover, in the coordinates of the text with \\n line ends; a CR of a CRLF counts
    as its LF."""
    return {i for a, b, _k in lf_spans(text, found) for i in range(a, b)}


class EachLineEnd(unittest.TestCase):
    def test_each_shape_masks_the_characters_of_its_lf_form_at_every_entry_point(self):
        # a hit of the text as given stays as it is; the LF form adds the rest of a cut value as a hit of its own
        for tmpl, key, value in SHAPES:
            for channel in ("tool", "prompt"):
                want = dict(scans(tmpl.format(e="\n"), key, channel))
                for e in ENDS:
                    text = tmpl.format(e=e)
                    for name, found in scans(text, key, channel):
                        with self.subTest(shape=tmpl, channel=channel, end=repr(e), entry=name):
                            self.assertEqual(lf_chars(text, found), lf_chars(tmpl.format(e="\n"), want[name]))
                            if name != "record json":   # a JSON text writes a line break as two characters
                                at = text.index(value)
                                self.assertLessEqual(set(range(at, at + len(value))), covered(found),
                                                     "the value is masked whole")
                            for m in found:
                                self.assertEqual(m.value, text[m.start:m.end])

    def test_a_redis_auth_line_with_crlf_is_found(self):
        # the issue list of #253: label-redis-auth missed `AUTH <s>\r\n`
        for text in ("AUTH " + AUTH + "\r\n", "x\r\nAUTH " + AUTH + "\r\nOK\r\n", "AUTH " + AUTH + "\r"):
            for channel in ("tool", "prompt"):
                with self.subTest(text=repr(text), channel=channel):
                    found = D.findings(text, channel=channel)
                    self.assertEqual([(m.kind, m.value) for m in found], [("label-redis-auth", AUTH)])

    def test_a_lone_cr_keeps_the_span_of_the_text_as_given(self):
        # #257 stays open: the address runs past a lone \r as in the release before; the LF form only adds
        for e in ENDS:
            text = "address: " + STREET + e + "name: synthetic"
            for channel in ("tool",):
                for name, found in scans(text, "notes", channel):
                    if name == "record json":   # there an address runs over the escaped line break (DETECTION.md)
                        continue
                    with self.subTest(end=repr(e), entry=name):
                        want = [STREET + e + "name: synthetic"] if e == "\r" else [STREET]
                        self.assertEqual([m.value for m in found], want)

    def test_a_span_at_a_line_end_leaves_out_its_cr_and_one_over_lines_holds_each_crlf(self):
        body = "\n".join("MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" + "Q2xhdWRlU3ludGhldGljVGVzdEtleTA" + str(i)
                         for i in range(4))
        pem = "-----BEGIN " + "PRIVATE KEY-----\n" + body + "\n-----END " + "PRIVATE KEY-----"
        for e in ENDS:
            text = ("key:\n" + pem + "\nAUTH " + AUTH + "\nuser: alice").replace("\n", e)
            found = D.findings(text, channel="tool")
            with self.subTest(end=repr(e)):
                self.assertEqual([m.value for m in found], [pem.replace("\n", e), AUTH])
                self.assertEqual(found[0].start, len("key:" + e))
                self.assertEqual(text[found[1].end:found[1].end + len(e)], e, "the CR after the value stays out")


class TheWayBack(unittest.TestCase):
    def test_each_offset_maps_into_the_lf_form_and_back(self):
        # the CR of a CRLF is dropped; a lone CR and a CR CR LF in a text with LF stay as they are
        text = "a\r\nb\rc\r\r\nd\r\n"
        ends = line_ends.LineEnds(text)
        self.assertEqual(ends.lf, "a\nb\rc\r\r\nd\n")
        self.assertEqual([ends.into(i) for i in range(len(text) + 1)], [0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 9, 10])
        self.assertEqual([ends.start(j) for j in range(len(ends.lf) + 1)], [0, 1, 3, 4, 5, 6, 7, 8, 9, 10, 12])
        self.assertEqual([ends.end(j) for j in range(1, len(ends.lf) + 1)], [1, 3, 4, 5, 6, 7, 8, 9, 10, 12])
        for a in range(len(ends.lf)):
            for b in range(a + 1, len(ends.lf) + 1):
                got = "".join(text[i] for i in range(ends.start(a), ends.end(b)) if i not in (1, 10))
                self.assertEqual(got, ends.lf[a:b])

    def test_a_lone_cr_is_a_line_end_only_in_a_text_without_lf(self):
        self.assertEqual(line_ends.LineEnds("a\rb\r").lf, "a\nb\n")
        for text in ("a\nb\rc", "50%\rsvc1 | x\n", "a\n\rb"):
            with self.subTest(text=repr(text)):
                self.assertIs(line_ends.LineEnds(text).lf, text)
                self.assertIs(line_ends.lf_form(text), text)

    def test_a_cr_cr_lf_stays_as_before(self):
        # CR CR LF (a CRLF file through a text mode): the table rules read it as one line end, a keyword rule as two
        self.assertIs(line_ends.LineEnds("x\r\r\ny\r\r\n").lf, "x\r\r\ny\r\r\n")
        pw = "Kp7%" + "synth" + "004711" + "!Zx"
        text = "title,username,password\nshop,u1,Aa1#bQz!x\r\r\ntitle,password,username\ndb," + pw + ",root1"
        self.assertEqual([m.value for m in D.findings(text, channel="tool")], ["Aa1#bQz!x", pw])
        a, b = "Xy7%" + "synth", "Kq47" + "!zzW"
        text = "username,password\r\r\npassword: " + a + "," + b
        self.assertIn(a + "," + b, [m.value for m in D.findings(text, channel="tool")])

    def test_a_progress_line_inside_a_table_keeps_the_rows_after_it(self):
        # a lone CR in a text with LF line ends is a terminal's carriage return: the table goes on, with CRLF too
        pw = "Kp7%" + "synth" + "004711" + "!Zx"
        for nl in ("\n", "\r\n"):
            text = "service | password\nsvc0 | Aa1#bQz!x\n50%\rsvc1 | Bb2#bQz!y\nsvc2 | " + pw + "\n"
            text = text.replace("\n", nl)
            with self.subTest(nl=repr(nl)):
                self.assertIn(pw, [m.value for m in D.findings(text, channel="tool")])

    def test_a_fields_span_maps_into_the_lf_form(self):
        text = "notes: AUTH " + AUTH + "\r\nuser: alice"
        a = text.index("AUTH")
        ends = line_ends.LineEnds(text)
        self.assertEqual(ends.fields([(a, len(text), ("notes",)), (a - 1, a + 4, ("n", 0))]),
                         [(a, len(text) - 1, ("notes",)), (a - 1, a + 4, ("n", 0))])
        cr = text.index("\r")
        self.assertEqual(ends.fields([(cr, cr + 1, ("x",))]), [], "a span of a dropped CR alone is left out")
        self.assertIsNone(ends.fields(None))

    def test_a_text_without_a_cr_takes_no_lf_form(self):
        with mock.patch.object(line_ends, "LineEnds", side_effect=AssertionError("no CR: no LF form")):
            for channel in ("tool", "prompt"):
                self.assertTrue(D.findings("x\nAUTH " + AUTH + "\n", channel=channel))
                self.assertTrue(D.scan("x\nAUTH " + AUTH + "\n", channel=channel))
                self.assertTrue(D.findings_with("AUTH " + AUTH + "\n", channel).findings)
                self.assertTrue(leaves.findings_by_leaf(D, {"n": "AUTH " + AUTH + "\n"}, channel=channel))


class Records(unittest.TestCase):
    def test_each_leaf_holds_its_own_string_and_its_key_as_given(self):
        obj = {"notes\r": "AUTH " + AUTH + "\r\nAUTH " + AUTH + "x\r\n", "same": ["x\r\nAUTH " + AUTH + "\r\n"],
               "plain": "no value"}
        got = leaves.findings_by_leaf(D, obj)
        self.assertEqual(sorted((leaf.path, m.value) for leaf, m in got),
                         [(("notes\r",), AUTH), (("notes\r",), AUTH + "x"), (("same", 0), AUTH)])
        for leaf, m in got:
            self.assertIs(type(leaf.value), str)
            self.assertEqual(leaf.value[m.start:m.end], m.value)
            self.assertEqual(leaf.value, obj[leaf.path[0]] if len(leaf.path) == 1 else obj["same"][0])
        firsts = [leaf for leaf, _m in got if leaf.path == ("notes\r",)]
        self.assertIs(firsts[0], firsts[1], "one leaf per string")
        self.assertEqual(obj["notes\r"].count("\r"), 2, "the object of the caller stays as it was")

    def test_a_deadline_cut_of_a_record_gives_its_spans_and_leaves_in_the_strings(self):
        obj = [{"notes": f"x\r\nAUTH Synth{i:03d}" + "Token9Value2Xy\r\nOK"} for i in range(40)]
        whole = {(leaf.path, m.start, m.end, m.value) for leaf, m in leaves.findings_by_leaf(D, obj)}
        self.assertEqual(len(whole), 40, "premise: one value per record")
        clock = [0.0]

        def tick():
            clock[0] += 1.0
            return clock[0]
        cuts = 0
        for cut in range(5, 4000, 37):
            clock[0] = 0.0
            with mock.patch.object(time, "monotonic", tick):
                try:
                    leaves.findings_by_leaf(D, obj, deadline=float(cut))
                    break
                except ScanIncomplete as e:
                    got, read = e.findings, e.read
            cuts += 1
            with self.subTest(cut=cut):
                for leaf, m in got:
                    self.assertIn((leaf.path, m.start, m.end, m.value), whole)
                    self.assertEqual(leaf.value, obj[leaf.path[0]]["notes"])
                for leaf in read or ():
                    self.assertIn("\r", leaf.value, "a leaf of read holds the string of the caller")
        self.assertGreater(cuts, 3, "premise: the clock cuts the scan")

    def test_a_deadline_cut_in_the_lf_read_gives_the_callers_leaves_in_read(self):
        # Gate B of #253: strings without an AUTH line stay in read, so the way back of read is seen
        obj = [{"notes": f"line {i}\r\nmore words here\r\nend"} for i in range(8)]
        clock = [0.0]

        def tick():
            clock[0] += 1.0
            return clock[0]
        runs, before = 0, False
        for cut in range(5, 8000, 17):
            clock[0] = 0.0
            with mock.patch.object(time, "monotonic", tick):
                try:
                    leaves.findings_by_leaf(D, obj, deadline=float(cut))
                    break
                except ScanIncomplete as e:
                    read = e.read or []
            runs += bool(read) and not before   # a run of cuts with leaves in read: one in each read
            before = bool(read)
            with self.subTest(cut=cut):
                for leaf in read:
                    self.assertEqual(leaf.value, obj[leaf.path[0]]["notes"], "the caller's string")
                    self.assertEqual(len(leaf.places), len(leaf.value) + 1)
        self.assertGreaterEqual(runs, 2, "premise: a cut with leaves in read in the read of the LF copy too")

    def test_a_deadline_cut_of_findings_gives_its_spans_in_the_text(self):
        text = "".join(f"x\r\nAUTH Synth{i:03d}" + "Token9Value2Xy\r\nOK\r\n" for i in range(60))
        whole = {(m.start, m.end, m.value) for m in D.findings(text, channel="tool")}
        self.assertEqual(len(whole), 60)
        clock = [0.0]

        def tick():
            clock[0] += 1.0
            return clock[0]
        partial = 0
        for cut in range(2, 4000, 7):   # the first read of the text as given, then the read of its LF form
            clock[0] = 0.0
            with mock.patch.object(time, "monotonic", tick):
                try:
                    D.findings(text, channel="tool", deadline=float(cut))
                    break
                except ScanIncomplete as e:
                    got = e.findings
            partial += bool(got)
            with self.subTest(cut=cut):
                for m in got:
                    self.assertIn((m.start, m.end, m.value), whole)
        self.assertGreater(partial, 0, "premise: a cut with findings")

    def test_a_later_cut_masks_no_less(self):
        # a cut in the read of the LF form keeps every hit of the first read, which ran to its end
        mail = "@" + "kruemel" + "werk-test.de"
        text = "".join(f"x\r\nmail: lena.weber{i:03d}{mail}\r\nAUTH Synth{i:03d}" + "Token9Value2Xy\r\n"
                       for i in range(30))
        clock = [0.0]

        def tick():
            clock[0] += 1.0
            return clock[0]
        last, cuts = set(), 0
        for cut in range(2, 6000, 11):
            clock[0] = 0.0
            with mock.patch.object(time, "monotonic", tick):
                try:
                    D.findings(text, channel="tool", deadline=float(cut))
                    break
                except ScanIncomplete as e:
                    got = {i for m in e.findings for i in range(m.start, m.end)}
            cuts += 1
            with self.subTest(cut=cut):
                self.assertTrue(last <= got, "a later cut keeps each character an earlier one masked")
            last = got
        self.assertGreater(cuts, 3, "premise: the clock cuts the scan")


class FakeRemote:
    """A remote detector that finds NAME and checks the text up to `stop` characters (all with None)."""
    format = "fake"
    NAME = "Lena" + " Weber"

    def __init__(self, stop=None):
        self.stop, self.texts = stop, []

    def ask(self, text, occupied, deadline=None, **kw):
        self.texts.append(text)
        at = text.find(self.NAME)
        spans = [(at, at + len(self.NAME), "NAME", 0.97)] if at >= 0 else []
        to = len(text) if self.stop is None else self.stop
        return spans, RemoteStatus(format="fake", state="ok" if to == len(text) else "partial", checked_to=to,
                                   total=len(text))


def covered(found) -> set:
    return {i for m in found for i in range(m.start, m.end)}


class NeverLessThanBefore(unittest.TestCase):
    """The text as given is read first, as in the release before; its LF form only adds (Gate A of #253)."""

    def test_a_quoted_value_over_a_lone_cr_stays_masked_whole(self):
        v = "Kd" + "Dv&~8LvsR"
        for lead in ('password: "', 'password="', 'token: "'):
            text = lead + v + "\rExtra9!part" + '"'
            for channel in ("tool", "prompt"):
                with self.subTest(lead=lead, channel=channel):
                    self.assertTrue(set(range(len(lead), len(text) - 1)) <= covered(D.findings(text, channel=channel)))

    def test_each_leaf_is_the_callers_leaf_also_with_number_keys(self):
        mail = "fake" + "user" + "@gm" + "ail.com"
        obj = {1: {"notes": "x\r\n " + mail}, "1": {"notes": "y\n " + mail + "\r\nAUTH " + AUTH + "\r\n"},
               "2": ["a\rb " + mail]}
        for layout in ("lines", "json"):
            pairs = leaves.findings_by_leaf(D, obj, layout=layout)
            with self.subTest(layout=layout):
                strings = {obj[1]["notes"], obj["1"]["notes"], obj["2"][0]}
                hit = {}
                for leaf, m in pairs:
                    if leaf is None:
                        continue
                    self.assertIn(leaf.value, strings)
                    self.assertEqual(len(leaf.places), len(leaf.value) + 1)
                    self.assertEqual(leaf.value[m.start:m.end], m.value)
                    hit.setdefault(leaf.value, set()).update(range(m.start, m.end))
                for value in strings:
                    at = value.index(mail)
                    self.assertTrue(set(range(at, at + len(mail))) <= hit.get(value, set()), repr(value))
                same = [leaf for leaf, _m in pairs if leaf is not None and leaf.value == obj["1"]["notes"]]
                self.assertTrue(all(x is same[0] for x in same), "one leaf object per string")

    def test_a_document_that_names_its_standard_after_auth_gets_no_new_finding(self):
        # the LF form must not add AUTH <standard> (a CR line end hid it before); the text as given reads as before.
        # The first red case ends the test: under a mutation each of the 896 cases can fail, and the test took 79 s to
        # fail (the replay cuts at 600 s). A green run still reads every case
        for text, channel in self._auth_standard_cases():
            clean = False
            with self.subTest(text=repr(text), channel=channel):
                kinds = [m.kind for m in D.findings(text, channel=channel)]
                self.assertEqual(kinds, [], "the cases after it were not read")
                clean = True
            if not clean:
                return

    @staticmethod
    def _auth_standard_cases():
        for name in ("RFC-4954", "RFC4616", "rfc-4954", "HTTP/1.1", "PLAIN", "XOAUTH2", "CRAM-MD5", "OAUTH10A",
                     "oauthbearer", "SCRAM-" + "SHA-256-PLUS", "Digest-MD5", "ECDH-" + "X25519-CHALLENGE",
                     "ECDSA-" + "NIST256P-CHALLENGE", "kerberos_v5", "GS2-" + "KRB5-PLUS", "OPENID20"):
            for sign in ("", ".", ",", ";", ":", "!", ")."):
                for body in ("SMTP extension references\nAUTH " + name + sign + "\n", "AUTH " + name + sign + "\nx"):
                    for e in ("\r\n", "\r"):
                        for channel in ("tool", "prompt"):
                            yield body.replace("\n", e), channel

    def test_a_word_that_only_starts_like_a_mechanism_is_masked_as_with_lf(self):
        # codex review: X?OAUTH[A-Z0-9]* also took OAUTHabc123; the filter is the IANA list, not a prefix
        for value in ("OAUTH" + "abc123", "PLAIN" + "x9Kq", "rfc" + "-4954x"):
            text = "AUTH user " + value + "\n"
            want = {m.value for m in D.findings(text, channel="tool")}
            self.assertIn(value, want, "premise: the rule takes it with LF")
            for e in ("\r\n", "\r"):
                with self.subTest(value=value, end=repr(e)):
                    self.assertEqual({m.value for m in D.findings(text.replace("\n", e), channel="tool")}, want)

    def test_the_first_read_is_the_rule_of_the_release_before(self):
        # Gate A of c3fa52b1: AUTH <user> <value> where the value looks like a standard is masked as before
        value = "RFC-" + "4954"
        for text in ("AUTH alice " + value + "\nOK\r\n", "AUTH alice " + value + "\nOK\n"):
            for channel in ("tool", "prompt"):
                for name, found in scans(text, "notes", channel):
                    if name in ("record json", "after its label"):
                        continue
                    with self.subTest(text=repr(text), channel=channel, entry=name):
                        self.assertTrue(set(range(11, 19)) <= covered(found))

    def test_an_added_hit_of_another_type_takes_no_place(self):
        from maisecrets.detection.core import Match
        before = [Match("remote:x", "NAME", "Lena", 5, 10)]
        bigger = [Match("label-redis-auth", "SECRET", "x" * 19, 5, 24)]
        self.assertEqual(line_ends.union(before, bigger), before)
        cut = Match("ds", "SECRET", "x" * 5, 5, 10)
        self.assertEqual(line_ends.union([cut], bigger), [cut, Match("label-redis-auth", "SECRET", "x" * 14, 10, 24)])
        # a hit of its type first, one of another type later inside it: nothing is added either
        name = Match("remote:x", "NAME", "Lena", 18, 22)
        self.assertEqual(line_ends.union([cut, name], bigger), [cut, name])
        # hits of two types that touch: nothing is added over them
        touch = Match("remote:x", "NAME", "Lena", 10, 14)
        self.assertEqual(line_ends.union([cut, touch], [Match("lf", "SECRET", "x" * 9, 5, 14)]), [cut, touch])

    def test_each_hit_of_the_first_read_stays_and_only_uncovered_characters_are_added(self):
        from maisecrets.detection.core import Match
        v = "abcdefghijklmnopqrstuvwxyz"

        def m(kind, a, b, typ="SECRET"):
            return Match(kind, typ, v[a:b], a, b)
        a, b = m("one", 2, 6), m("two", 10, 14)
        for added, want in (
                ([m("lf", 4, 9)], [a, m("lf", 6, 9), b]),                     # a partial overlap adds its rest
                ([m("lf", 0, 20)], [m("lf", 0, 2), a, m("lf", 6, 10), b, m("lf", 14, 20)]),   # each gap
                ([m("lf", 3, 5)], [a, b]),                                    # held: nothing to add
                ([m("lf", 16, 18)], [a, b, m("lf", 16, 18)]),                 # overlaps nothing: added whole
                ([m("lf", 4, 9, "NAME")], [a, b]),                            # another type: nothing
                ([m("lf", 4, 9), m("lf2", 5, 12)], [a, m("lf", 6, 9), m("lf2", 9, 10), b])):   # no part overlaps
            with self.subTest(added=[(x.start, x.end, x.type) for x in added]):
                got = line_ends.union([a, b], added)
                self.assertEqual([(x.kind, x.start, x.end, x.value) for x in got],
                                 [(x.kind, x.start, x.end, x.value) for x in want])
                self.assertIs(got[got.index(a)], a)
        text = "ab  cd"
        self.assertEqual(line_ends.union([Match("x", "SECRET", "ab", 0, 2), Match("x", "SECRET", "cd", 4, 6)],
                                         [Match("y", "SECRET", text, 0, 6)])[1:2],
                         [Match("x", "SECRET", "cd", 4, 6)], "a part of white space only is no hit")

    def test_a_fixture_filter_after_the_scan_keeps_what_the_release_before_kept(self):
        # the tool result path of hooks.py: detect.scan, then each hit is_fixture drops (Gate B of #253)
        from maisecrets import detect
        stripe = "sk_" + "live_" + "Qm7Lx2Rt9Vb4Nc8Hs3Kd6Fj1"
        for e in ("\r\n", "\r"):
            s = "def test_a():" + e + "    AUTH pw:" + stripe + "#b" + e + "    assert x" + e
            for path in ("tests/test_a.py", ""):
                with self.subTest(end=repr(e), path=path):
                    found = detect.scan(s, channel="tool", path=path)
                    kept = [x for x in found if not detect.is_fixture(x, s, path)]
                    at = s.index(stripe)
                    self.assertLessEqual(set(range(at, at + len(stripe))), covered(kept))

    def test_the_merge_costs_linear_time(self):
        from maisecrets.detection.core import Match

        def make(n):
            found = [Match("a", "SECRET", "x", 10 * i, 10 * i + 3) for i in range(n)]
            added = [Match("b", "SECRET", "x", 10 * i + 5, 10 * i + 8) for i in range(n)] + \
                [Match("c", "SECRET", "x", 10 * i, 10 * i + 4) for i in range(n)]
            return found, added
        assert_linear(self, lambda fa: line_ends.union(*fa), make, 4000)

    def test_the_merge_costs_linear_time_with_a_type_for_each_hit(self):
        from maisecrets.detection.core import Match

        def make(n):
            found = [Match("a", "T%d" % i, "x", 10 * i, 10 * i + 3) for i in range(n)]
            added = [Match("b", "U%d" % i, "x", 10 * i + 5, 10 * i + 8) for i in range(n)] + \
                [Match("c", "T%d" % i, "x", 10 * i, 10 * i + 4) for i in range(n)]
            return found, added
        assert_linear(self, lambda fa: line_ends.union(*fa), make, 4000)

    def test_the_merge_stops_at_its_deadline_inside_one_long_addition(self):
        # a clock of the merge alone that counts its reads: the deadline falls after the preparation, inside the one
        # addition that spans every hit of the first read. 6000 hits give 71 reads (46 of them in the preparation); with
        # 60000 a mutant that slices the whole rest per hit took 106 s here
        import types

        from maisecrets.detection.core import Match
        n = 6000
        found = [Match("a", "SECRET", "x", 4 * i, 4 * i + 2) for i in range(n)]
        added = [Match("b", "SECRET", "y" * (4 * n), 0, 4 * n)]
        tick = [0]

        def clock():
            tick[0] += 1
            return float(tick[0])
        with mock.patch.object(line_ends, "time", types.SimpleNamespace(monotonic=clock)):
            whole = line_ends.union(found, added, deadline=1e12)
            reads = tick[0]
            tick[0] = 0
            with self.assertRaises(ScanIncomplete) as cm:
                line_ends.union(found, added, deadline=float(reads - reads // 4))
        parts = [x for x in cm.exception.findings if x.kind == "b"]
        self.assertTrue(0 < len(parts) < len(whole) - n, "the cut falls inside the addition")
        self.assertTrue(covered(found) <= covered(cm.exception.findings))

    def test_the_merge_stops_at_its_deadline_and_keeps_the_first_read(self):
        from maisecrets.detection.core import Match
        found = [Match("a", "SECRET", "x", 10 * i, 10 * i + 3) for i in range(2000)]
        added = [Match("b", "SECRET", "x", 10 * i + 5, 10 * i + 8) for i in range(2000)]
        with self.assertRaises(ScanIncomplete) as cm:
            line_ends.union(found, added, deadline=time.monotonic() - 1)
        self.assertTrue(covered(found) <= covered(cm.exception.findings))


class SecondReadCut(unittest.TestCase):
    """A ScanIncomplete of the second read carries every hit of the first (Gate B of #253)."""

    def test_read_lf_gives_the_first_read_its_fields_and_keeps_its_hits_on_a_cut(self):
        from maisecrets.detection.core import Match
        text = "a\r\nb"
        first = [Match("k", "SECRET", "a", 0, 1)]
        calls = []

        def run(t, f):
            calls.append((t, f))
            if len(calls) == 2:
                raise ScanIncomplete([], "deadline")
            return first
        fields = [(0, 6, ("n",))]
        with self.assertRaises(ScanIncomplete) as cm:
            line_ends.read_lf(text, fields, run)
        self.assertIs(calls[0][1], fields, "the first read is the call of the release before")
        self.assertEqual(calls[0][0], text)
        self.assertEqual(cm.exception.findings, first)

    def test_read_lf_with_keeps_the_first_read_on_a_cut(self):
        from maisecrets.detection.core import Match
        import dataclasses
        first = dataclasses.replace(D.findings_with("x", "tool"), findings=[Match("k", "SECRET", "a", 0, 1)])

        def local(t, f):
            raise ScanIncomplete([], "deadline")
        with self.assertRaises(ScanIncomplete) as cm:
            line_ends.read_lf_with("a\r\nb", None, lambda t, f: first, local)
        self.assertEqual(cm.exception.findings, first.findings)

    def test_findings_by_leaf_keeps_the_first_read_on_a_cut(self):
        class CutSecond:
            calls = 0

            def findings(self, text, channel="tool", **kw):
                CutSecond.calls += 1
                if CutSecond.calls == 2:
                    raise ScanIncomplete([], "deadline")
                return D.findings(text, channel=channel, **kw)
        obj = {"notes": "y\r\n", "password": "Sun" + "flower!2024Blue"}
        with self.assertRaises(ScanIncomplete) as cm:
            leaves.findings_by_leaf(CutSecond(), obj, layout="json")
        self.assertIn("Sun" + "flower!2024Blue", [m.value for _leaf, m in cm.exception.findings])

    def test_the_keys_1_and_text_1_keep_their_own_leaf_in_either_order(self):
        v = "Kd" + "Dv&~8LvsR"
        for obj in ({1: "a\r\nAUTH " + v + "\r\n", "1": "plain text, nothing here at all"},
                    {"1": "plain text, nothing here at all", 1: "a\r\nAUTH " + v + "\r\n"}):
            got = leaves.findings_by_leaf(D, obj, channel="tool")
            with self.subTest(order=list(obj)):
                self.assertEqual([(leaf.value[m.start:m.end], m.value) for leaf, m in got], [(v, v)])


class FindingsWith(unittest.TestCase):
    def test_the_remote_reads_the_text_as_given_and_its_status_stays(self):
        text = "a\r\nb\r\nnote: " + FakeRemote.NAME + "\r\nAUTH " + AUTH + "\r\n"
        remote = FakeRemote()
        res = D.findings_with(text, "tool", remote=remote)
        self.assertEqual(remote.texts, [text], "one call, on the text as given: the LF form reads the rules only")
        self.assertEqual(sorted(m.value for m in res.findings), sorted([FakeRemote.NAME, AUTH]))
        for m in res.findings:
            self.assertEqual(text[m.start:m.end], m.value)
        self.assertEqual((res.remote.checked_to, res.remote.total), (len(text), len(text)))
        part = D.findings_with(text, "tool", remote=FakeRemote(stop=4)).remote
        self.assertEqual((part.checked_to, part.total), (4, len(text)))

    def test_a_status_of_the_callers_own_passes_as_it_is(self):
        class Opaque:
            format = "fake"

            def ask(self, *args, **kwargs):
                return [], None
        res = D.findings_with("x\r\nAUTH " + AUTH + "\r\n", "tool", remote=Opaque())
        self.assertIsNone(res.remote)
        self.assertEqual([m.value for m in res.findings], [AUTH])

    def test_json_fields_are_put_in_the_json_text_of_the_lf_copy(self):
        pw = "Sun" + "flower!2024Blue"
        for obj in ({"notes": "x\r\n", "password": pw}, {"a": "1\r\n2\r\n", "notes": "y\r\n", "password": pw}):
            text = leaves.json_text(obj)[0]
            for fields in ([(0, len(text), ("notes",))], [(text.index('"password"'), len(text), ("password",))]):
                for channel in ("tool", "prompt"):
                    with self.subTest(obj=list(obj), fields=fields, channel=channel):
                        got = leaves.findings_by_leaf(D, obj, channel=channel, layout="json", fields=fields)
                        self.assertIn(pw, [m.value for _leaf, m in got])

    def test_the_second_json_read_gets_fields_of_its_own_text(self):
        calls = []

        class Spy:
            def findings(self, text, channel="tool", **kw):
                f = kw.get("fields")
                calls.append((len(text), [(a, b, n) for a, b, n in f] if f else f,
                              [text[a:b].count('"password"') for a, b, _n in f or ()]))
                return D.findings(text, channel=channel, **kw)
        obj = {"a": "1\r\n2\r\n", "notes": "y\r\n", "password": "Sun" + "flower!2024Blue"}
        text = leaves.json_text(obj)[0]
        start = text.index('"password"')
        leaves.findings_by_leaf(Spy(), obj, layout="json", fields=[(start, len(text), ("password",))])
        self.assertEqual(len(calls), 2)
        (n1, f1, k1), (n2, f2, k2) = calls
        self.assertEqual((n1 - n2, f1[0][1] - f2[0][1], k1, k2), (6, 6, [1], [1]), "the same span in the copy")

    def test_a_failed_second_read_leaves_the_hits_of_the_first(self):
        class FailsSecond:
            calls = 0

            def findings(self, text, channel="tool", **kw):
                FailsSecond.calls += 1
                if FailsSecond.calls == 2:
                    raise RuntimeError("the second read")
                return D.findings(text, channel=channel, **kw)
        obj = {"notes": "y\r\n", "password": "Sun" + "flower!2024Blue"}
        got = leaves.findings_by_leaf(FailsSecond(), obj, layout="json")
        self.assertEqual(FailsSecond.calls, 2)
        self.assertIn("Sun" + "flower!2024Blue", [m.value for _leaf, m in got])

    def test_the_label_of_a_path_is_asked_once(self):
        calls = []
        leaves.findings_by_leaf(D, {"notes": "x\r\nAUTH " + AUTH + "\r\n"}, label=lambda p: calls.append(p) or "n")
        self.assertEqual(calls, [("notes",)])

    def test_fields_are_checked_before_the_lf_form(self):
        text = "x\r\nAUTH " + AUTH + "\r\n"
        for fields, error in (([(3, 2, ("notes",))], ValueError), ([(False, 3, ("notes",))], TypeError)):
            for name, call in (("findings_with", lambda f: D.findings_with(text, "tool", fields=f)),
                               ("findings", lambda f: D.findings(text, channel="tool", fields=f)),
                               ("scan", lambda f: D.scan(text, channel="tool", fields=f))):
                with self.subTest(name, fields=fields), self.assertRaises(error):
                    call(fields)


class SecondReadFails(unittest.TestCase):
    """An ordinary failure of the second read leaves the result of the first, at each entry point (codex review)."""

    def test_each_entry_point_keeps_the_first_read_when_the_second_fails(self):
        text = "a\r\npassword: " + "Sun" + "flower!2024Blue" + "\r\nb"
        want = {"scan": D.scan(text, channel="tool"), "findings": D.findings(text, channel="tool"),
                "findings_with": D.findings_with(text, "tool").findings}
        with mock.patch.object(line_ends.LineEnds, "fields", side_effect=RuntimeError("the second read")):
            got = {"scan": D.scan(text, channel="tool"), "findings": D.findings(text, channel="tool")}
            res = D.findings_with(text, "tool")
            got["findings_with"] = res.findings
        for name in want:
            with self.subTest(name):
                self.assertTrue(got[name], "premise: the first read finds the password")
                self.assertLessEqual(covered(got[name]), covered(want[name]))
                self.assertTrue(covered(got[name]))
        self.assertEqual(res.remote, D.findings_with(text, "tool").remote)

    def test_the_merge_gets_the_deadline_of_the_caller_at_each_entry_point(self):
        text = "x\r\nAUTH " + AUTH + "\r\nOK"
        seen = []
        real = line_ends.union

        def spy(found, added, deadline=None):
            seen.append(deadline)
            return real(found, added, deadline)
        far = time.monotonic() + 3600
        with mock.patch.object(line_ends, "union", spy):
            for name, call in (("findings", lambda: D.findings(text, channel="tool", deadline=far)),
                               ("record", lambda: leaves.findings_by_leaf(D, {"notes": text}, deadline=far))):
                seen.clear()
                call()
                with self.subTest(name):
                    self.assertTrue(seen)
                    self.assertTrue(all(d == far for d in seen), seen)

    def test_a_merge_cut_of_a_record_keeps_the_first_read_and_its_finished_leaves(self):
        pw = "Sun" + "flower!2024Blue"
        obj = {"a": "x\r\nAUTH " + AUTH + "\r\nOK", "b": "plain words", "c": "password: " + pw}

        def cut(found, added, deadline=None):
            raise ScanIncomplete(list(found), "deadline")
        with mock.patch.object(line_ends, "union", cut), self.assertRaises(ScanIncomplete) as cm:
            leaves.findings_by_leaf(D, obj)
        e = cm.exception
        self.assertIn(pw, [m.value for _leaf, m in e.findings], "the first read stays")
        paths = {leaf.path for leaf in e.read}
        self.assertIn(("b",), paths, "a leaf the second read added nothing to is read")
        self.assertNotIn(("a",), paths, "the leaf whose merge was cut is not")

    def test_hits_of_two_types_that_touch_take_no_addition(self):
        # Gate B of #253: a SECRET at [2,5) touches an EMAIL at [5,10); a SECRET over [0,5) adds nothing there
        from maisecrets.detection.core import Match
        found = [Match("a", "SECRET", "x" * 3, 2, 5), Match("b", "EMAIL", "y" * 5, 5, 10)]
        self.assertEqual(line_ends.union(found, [Match("c", "SECRET", "z" * 5, 0, 5)]), found)
        apart = [Match("a", "SECRET", "x" * 3, 2, 5), Match("b", "EMAIL", "y" * 4, 6, 10)]
        self.assertEqual(len(line_ends.union(apart, [Match("c", "SECRET", "z" * 5, 0, 5)])), 3, "premise")

    def test_a_short_merge_past_its_deadline_stops_too(self):
        from maisecrets.detection.core import Match
        found = [Match("a", "SECRET", "x", 0, 1)]
        with self.assertRaises(ScanIncomplete) as cm:
            line_ends.union(found, [Match("b", "SECRET", "yy", 0, 2)], deadline=time.monotonic() - 1)
        self.assertIn(found[0], cm.exception.findings)

    def test_the_work_after_a_cut_has_a_short_grace(self):
        import types
        clock = types.SimpleNamespace(monotonic=lambda: 100.0)
        with mock.patch.object(line_ends, "time", clock):
            self.assertIsNone(line_ends.recovery(None))
            for deadline in (50.0, 100.0, 101.0):
                with self.subTest(deadline=deadline):
                    grace = line_ends.recovery(deadline) - max(deadline, 100.0)
                    self.assertTrue(0.05 <= grace <= 2.0, grace)

    def test_putting_back_pairs_and_fields_stops_at_the_deadline(self):
        from maisecrets.detection.core import Match
        obj = {"a": "x\r\n" + "y" * 400}
        lf, _changed = line_ends.lf_object(obj)
        both = line_ends.Both(obj, lf, lambda o: leaves.json_text(o)[1])
        leaf = both.lf_leaves[0]
        pairs = [(leaf, Match("k", "SECRET", "y", 2 + i % 300, 3 + i % 300)) for i in range(300)]
        self.assertEqual(len(both.pairs(pairs, time.monotonic() + 3600)), 300, "premise")
        with self.assertRaises(ScanIncomplete):
            both.pairs(pairs, time.monotonic() - 1)
        start = both.raw[0].start
        fields = [(start + 1 + i, start + 2 + i, ("a",)) for i in range(300)]
        with self.assertRaises(ScanIncomplete):
            both.fields(fields, time.monotonic() - 1)

    def test_many_hits_in_one_string_compare_it_once(self):
        # Gate B of #253, L2: each hit compared the whole string of its leaf again (a lone CR keeps the length, so
        # each compare read up to the late CR)
        from maisecrets.detection.core import Match
        obj = {"a": "y" * 400 + "\rz"}
        lf, _changed = line_ends.lf_object(obj)
        both = line_ends.Both(obj, lf, lambda o: leaves.json_text(o)[1])
        real = both.lf_leaves[0]
        reads = [0]

        class Counted:
            start, places = real.start, real.places

            @property
            def value(self):
                reads[0] += 1
                return real.value
        leaf = Counted()
        both.lf_leaves[0] = leaf
        got = both.pairs([(leaf, Match("k", "SECRET", "y", i, i + 1)) for i in range(300)], time.monotonic() + 3600)
        self.assertEqual(len(got), 300)
        self.assertLessEqual(reads[0], 1)

    def test_many_fields_in_one_string_compare_it_once(self):
        # codex review of #253, H2: each field end compared the string as given with its LF form
        obj = {"a": "y" * 400 + "\rz"}
        lf, _changed = line_ends.lf_object(obj)
        both = line_ends.Both(obj, lf, lambda o: leaves.json_text(o)[1])
        reads = [0]

        class Counted:
            def __init__(self, leaf):
                self._leaf = leaf

            def __getattr__(self, name):
                if name == "value":
                    reads[0] += 1
                return getattr(self._leaf, name)
        both.raw[0], both.lf_leaves[0] = Counted(both.raw[0]), Counted(both.lf_leaves[0])
        start = both.raw[0].start
        self.assertEqual(len(both.fields([(start + 1 + i, start + 2 + i, ("a",)) for i in range(300)])), 300)
        self.assertLessEqual(reads[0], 4)

    def test_the_copy_of_an_object_stops_at_the_deadline(self):
        # codex review of #253, round 5: the walk and the copy ran whole past an expired deadline
        obj = {"k%d" % i: ["a\r\nb"] for i in range(600)}
        self.assertTrue(line_ends.lf_object(obj, time.monotonic() + 3600)[1], "premise")
        with self.assertRaises(ScanIncomplete):
            line_ends.lf_object(obj, time.monotonic() - 1)
        late = {"z": "a\r\nb"}   # the walk takes it last
        late.update({"k%d" % i: ["plain"] for i in range(600)})
        self.assertTrue(line_ends.lf_object(late, time.monotonic() + 3600)[1], "premise")
        with self.assertRaises(ScanIncomplete):
            line_ends.lf_object(late, time.monotonic() - 1)
        plain = {"k%d" % i: ["plain"] for i in range(600)}   # no copy at all: the walk alone looks at the clock
        self.assertFalse(line_ends.lf_object(plain, time.monotonic() + 3600)[1], "premise")
        with self.assertRaises(ScanIncomplete):
            line_ends.lf_object(plain, time.monotonic() - 1)

    def test_a_cut_of_the_copy_reads_the_object_as_the_release_before(self):
        dom = "@kruemel" + "werk-test.de"
        obj = {"a": "x\r\nmail u1" + dom + "\r\n"}
        with mock.patch.object(line_ends, "lf_object", lambda o, deadline=None: (o, False)):
            want = leaves.findings_by_leaf(D, obj, deadline=time.monotonic() + 3600)

        def cut(o, deadline=None):
            raise ScanIncomplete([], "deadline", [])
        with mock.patch.object(leaves, "lf_object", cut):
            got = leaves.findings_by_leaf(D, obj, deadline=time.monotonic() + 3600)
        self.assertTrue(want, "premise")
        self.assertEqual([(leaf.path, m.start, m.end) for leaf, m in got],
                         [(leaf.path, m.start, m.end) for leaf, m in want])

    def test_a_cut_while_the_second_read_is_prepared_keeps_the_first_read(self):
        # the deadline passes after the first walk of Both: the first read comes back as the release before gave it
        import types
        dom = "@kruemel" + "werk-test.de"
        obj = {"a": "x\r\nmail u1" + dom + "\r\n", "b": ["y\r\nu2" + dom]}
        with mock.patch.object(line_ends, "lf_object", lambda o, deadline=None: (o, False)):
            want = leaves.findings_by_leaf(D, obj, deadline=time.monotonic() + 3600)
        self.assertTrue(want, "premise")
        for walks in (0, 1):
            with self.subTest(walks=walks):
                flag = [False]
                real = line_ends.Both.__init__
                calls = [0]

                def walk_then_late(o, w=None):
                    calls[0] += 1
                    if calls[0] > walks:
                        flag[0] = True
                    return leaves.json_text(o)[1]

                def init(self, o, lf, walk, deadline=None):
                    real(self, o, lf, walk_then_late, deadline)
                clock = types.SimpleNamespace(monotonic=lambda: 1e12 if flag[0] else 0.0)
                with mock.patch.object(line_ends.Both, "__init__", init), \
                        mock.patch.object(line_ends, "time", clock):
                    got = leaves.findings_by_leaf(D, obj, deadline=time.monotonic() + 3600)
                self.assertEqual([(leaf.path, m.start, m.end) for leaf, m in got],
                                 [(leaf.path, m.start, m.end) for leaf, m in want])
                self.assertEqual(calls[0], walks + 1, "no walk after the deadline")

    def test_a_cut_while_the_fields_are_put_in_the_copy_keeps_the_first_read(self):
        obj = {"notes": "a\r\n" * 400}
        text = leaves.json_text(obj)[0]
        fields = [(i, i + 1, ("notes",)) for i in range(text.index('"a') + 1, text.rindex('"'))]
        with mock.patch.object(line_ends, "lf_object", lambda o, deadline=None: (o, False)):
            want = leaves.findings_by_leaf(D, obj, layout="json", fields=fields, deadline=time.monotonic() + 3600)
        real = line_ends.Both.fields

        def late(self, f, deadline=None):
            return real(self, f, time.monotonic() - 1)
        with mock.patch.object(line_ends.Both, "fields", late):
            got = leaves.findings_by_leaf(D, obj, layout="json", fields=fields, deadline=time.monotonic() + 3600)
        self.assertEqual([(leaf.path, m.start, m.end) for leaf, m in got],
                         [(leaf.path, m.start, m.end) for leaf, m in want])

    def test_a_cut_while_the_pairs_are_put_back_keeps_each_one_in_its_place(self):
        # codex review: the cut handler put the converted part back a second time ([3,5) became [4,6))
        import types
        dom = "@kruemel" + "werk-test.de"
        obj = {"a": "y\r\nzz\r\n" + "".join("AUTH Synth%03d" % i + "Token9Value2Xy\r\n" for i in range(300)),
               "b": "x\r\n" + "".join("u%d%s\r\n" % (i, dom) for i in range(300))}
        flag = [False]
        clock = types.SimpleNamespace(monotonic=lambda: 1e9 if flag[0] else 0.0)
        real = line_ends.Both.pairs

        def pairs(self, items, deadline=None):
            flag[0] = True
            return real(self, items, deadline)
        with mock.patch.object(line_ends, "time", clock), mock.patch.object(line_ends.Both, "pairs", pairs), \
                self.assertRaises(ScanIncomplete) as cm:
            leaves.findings_by_leaf(D, obj, deadline=time.monotonic() + 3600)
        got = [m.value for _leaf, m in cm.exception.findings if "ynth" in m.value or "oken9" in m.value]
        self.assertTrue(got, "the converted part is merged")
        for value in got:   # put back twice, a span moves by the CRs before it and cuts the value
            self.assertRegex(value, r"^Synth[0-9]{3}Token9Value2Xy$")

    def test_json_fields_with_one_late_lone_cr_cost_linear_time(self):
        # codex review: a lone CR keeps the length, so a compare per field end read the whole string
        def make(n):
            obj = {"notes": "a b " * n + "\rz"}
            text = leaves.json_text(obj)[0]
            at = text.index('"a') + 1
            return obj, [(i, i + 1, ("notes",)) for i in range(at, text.rindex('"'))]
        # 1000, not 2000: the large input took 3.2 s of CPU on the Windows runner, over the 3 s hang bound (#331)
        assert_linear(self, lambda of: leaves.findings_by_leaf(D, of[0], layout="json", fields=of[1]), make, 1000,
                      wall=20.0)

    def test_json_fields_of_many_spans_cost_linear_time(self):
        def make(n):
            obj = {"notes": "a\r\n" * n}
            text = leaves.json_text(obj)[0]
            at = text.index('"a') + 1
            return obj, [(i, i + 1, ("notes",)) for i in range(at, text.rindex('"'))]   # one per JSON character
        assert_linear(self, lambda of: leaves.findings_by_leaf(D, of[0], layout="json", fields=of[1]), make, 800,
                      wall=20.0)


class HookFinalText(unittest.TestCase):
    """The rewritten tool result of hooks.post_tool, not only the hits: a stored value that a rule hit only in part is
    masked whole (codex review of #253: `AUTH <user> <password>` of one stored value kept the user in clear, also on
    origin/next with \\n line ends). Each case starts with an empty store."""
    USER, PW = "alice9xy", "Sun" + "flower!24"

    def setUp(self):
        import _hygiene
        from maisecrets import hooks
        _hygiene.watch_children(self)
        _hygiene.patch(self, hooks, "_clipboard", lambda text: True)
        _hygiene.patch(self, hooks, "_scrub_transcript_later", lambda *a, **kw: None)
        self.hooks = hooks

    def fresh(self):
        import shutil
        from pathlib import Path

        from maisecrets.vault import Vault
        for name in ("index.json", "vault.json", "audit.log", "events.log", "hooks.log"):
            Path(_isolate.HOME, name).unlink(missing_ok=True)
        shutil.rmtree(Path(_isolate.HOME, "pending"), ignore_errors=True)
        self.hooks._live_cache.clear()
        return Vault()

    def bash(self, stdout: str) -> str:
        """The stdout the model sees (the text as given when the hook changes nothing)."""
        from _hygiene import CLAUDE
        self.hooks._live_cache.clear()
        out = self.hooks.post_tool({
            "tool_name": "Bash", "session_id": "s1", **CLAUDE, "tool_input": {"command": "x"},
            "tool_response": {"stdout": stdout, "stderr": "", "interrupted": False, "isImage": False}})
        return out["hookSpecificOutput"]["updatedToolOutput"]["stdout"] if out else stdout

    def test_a_stored_value_that_a_rule_hits_in_part_is_masked_whole(self):
        line = "AUTH " + self.USER + " " + self.PW
        # resolved in this session (found as a substring), or only stored and found by fingerprint (the exact pass
        # takes a whole line as one candidate)
        for resolve, value in ((True, line[5:]), (False, line)):
            for end in ENDS:
                for lead, tail in (("", end), ("x" + end, "")):
                    with self.subTest(resolve=resolve, end=repr(end), lead=repr(lead)):
                        v = self.fresh()
                        e = v.put(value, "SECRET", "manual", session="s1")
                        if resolve:
                            self.assertEqual(v.record_resolve(e.key, "s1", "Bash", "test"), "ok")
                        got = self.bash(lead + line + tail)
                        self.assertEqual(got, lead + line.replace(value, e.ref) + tail)

    def test_a_chain_of_resolved_values_and_a_rule_hit_leaves_no_character_in_clear(self):
        # [0,11) and [10,23) overlap, the rule hit [14,26) overlaps the second: the hit grows over the whole chain
        line = "AUTH " + self.USER + " " + self.PW
        for end in ENDS:
            for first, second in ((line[0:11], line[10:23]), (line[10:23], line[0:11])):
                with self.subTest(end=repr(end), order=first[:4]):
                    v = self.fresh()
                    for value in (first, second):
                        e = v.put(value, "SECRET", "manual", session="s1")
                        self.assertEqual(v.record_resolve(e.key, "s1", "Bash", "test"), "ok")
                    got = self.bash(line + end)
                    self.assertTrue(got.endswith(end))
                    self.assertRegex(got[:-len(end)], "^(\u27e6[A-Z_]+_c[0-9]+\u27e7)+$", "every character masked")

    def test_a_hit_inside_a_grown_one_is_masked_alone_in_a_later_result(self):
        # Gate B of #253, HIGH-1: the part a rule found is stored too; a later output that holds it alone is masked
        line = "AUTH " + self.USER + " " + self.PW
        for end in ENDS:
            with self.subTest(end=repr(end)):
                v = self.fresh()
                e = v.put(line[5:], "SECRET", "manual", session="s1")
                self.assertEqual(v.record_resolve(e.key, "s1", "Bash", "test"), "ok")
                self.assertNotIn(self.PW, self.bash(line + end))
                later = self.bash("the value " + self.PW + " here" + end)
                self.assertNotIn(self.PW, later)
                self.assertRegex(later, "^the value \u27e6[A-Z_]+_c[0-9]+\u27e7 here")

    def test_a_stored_token_over_a_resolved_value_and_a_hit_leaves_no_character_in_clear(self):
        # Gate B of #253, MEDIUM-1: stored "mailbox-<user>", resolved "<user> <password>"; the fingerprint token is
        # read on the text as it came, before the resolved value hides it
        box = "mailbox-" + self.USER
        line = "AUTH " + box + " " + self.PW
        for end in ENDS:
            with self.subTest(end=repr(end)):
                v = self.fresh()
                v.put(box, "SECRET", "manual", session="s1")
                e = v.put(self.USER + " " + self.PW, "SECRET", "manual", session="s1")
                self.assertEqual(v.record_resolve(e.key, "s1", "Bash", "test"), "ok")
                got = self.bash(line + end)
                self.assertTrue(got.startswith("AUTH "), got)
                self.assertRegex(got[5:len(got) - len(end)], "^(\u27e6[A-Z_]+_c[0-9]+\u27e7 ?)+$")

    def test_many_hits_and_many_places_of_a_stored_value_cost_linear_time(self):
        # codex review of #253, H3: each hit is checked against the places of the stored values in one sweep
        v = self.fresh()
        short = "Zq7" + "x"
        e = v.put(short, "SECRET", "manual", session="s1")
        self.assertEqual(v.record_resolve(e.key, "s1", "Bash", "test"), "ok")
        dom = "@kruemel" + "werk-test.de"

        def make(n):
            return "".join("u%d%s %s %s\n" % (i, dom, short, short) for i in range(n))
        self.bash(make(3000))   # every address stored once before the clock starts
        assert_linear(self, self.bash, make, 3000, wall=20.0)

    def test_a_password_cut_at_its_line_end_is_masked_whole_in_the_final_text(self):
        pw = "Zq#" + "Kd" + "Dv&~8LvsR"
        for end in ENDS:
            with self.subTest(end=repr(end)):
                self.fresh()
                got = self.bash('{"private_key": "password: ' + pw + end + 'user: alice"}' + end)
                head, _sep, rest = got.partition("password: ")
                self.assertEqual(head, '{"private_key": "')
                self.assertRegex(rest, "^(\u27e6SECRET_c[0-9]+\u27e7)+" + re.escape(end + 'user: alice"}' + end) + "$")


class Cost(unittest.TestCase):
    def test_many_cr_line_ends_cost_linear_time(self):
        def make(n):
            return "".join(("AUTH Synth" + "Token9Value2Xy\r\nOK\r" if i % 7 == 0 else "word\r\n") for i in range(n))
        assert_linear(self, lambda t: D.findings(t, channel="tool"), make, 4000)

    def test_a_text_with_many_hits_and_crlf_costs_linear_time(self):
        dom = "@kruemel" + "werk-test.de"

        def make(n):
            return "".join("u%d%s v%d%s\r\n" % (i, dom, i, dom) for i in range(n))
        assert_linear(self, lambda t: D.findings(t, channel="prompt"), make, 6000, hang=15.0, wall=30.0)

    def test_one_leaf_with_many_hits_and_crlf_costs_linear_time(self):
        dom = "@kruemel" + "werk-test.de"

        def make(n):
            return {"body": "".join("u%d%s,v%d%s\r\n" % (i, dom, i, dom) for i in range(n))}
        assert_linear(self, lambda o: leaves.findings_by_leaf(D, o), make, 6000, hang=15.0, wall=30.0)

    def test_a_record_of_many_strings_with_cr_costs_linear_time(self):
        def make(n):
            return [{"notes": "x\r\nAUTH Synth" + "Token9Value2Xy\r\nOK", "n": "a\rb"} for _ in range(n)]
        assert_linear(self, lambda o: leaves.findings_by_leaf(D, o), make, 800)


class CutInsideTheConversion(unittest.TestCase):
    """A cut inside the conversion of the second read's hits keeps the first read's hits and the part converted so
    far, at each entry point (Gate B of #253, MEDIUM-3: the survivors C1 to C5)."""

    TEXT = "a\r\npassword: " + "Sun" + "flower!2024Blue" + "\r\nb"

    def hit(self, start: int, end: int):
        from maisecrets.detection.core import Match
        return Match("k", "SECRET", self.TEXT[start:end], start, end)

    def test_the_conversion_looks_at_the_clock(self):
        ends = line_ends.LineEnds(self.TEXT)
        many = [self.hit(0, 1)] * 600
        self.assertEqual(len(ends.matches(many, time.monotonic() + 3600)), 600, "premise")
        with self.assertRaises(ScanIncomplete) as cm:
            ends.matches(many, time.monotonic() - 1)
        self.assertLess(len(cm.exception.findings), 600)

    def test_a_cut_of_the_conversion_keeps_the_first_read(self):
        first, part = self.hit(0, 1), self.hit(4, 12)

        def run(text, fields):
            return [first] if "\r" in text else [self.hit(4, 12)]

        def cut(self_, found, deadline=None):
            raise ScanIncomplete([part], "deadline")
        with mock.patch.object(line_ends.LineEnds, "matches", cut), self.assertRaises(ScanIncomplete) as cm:
            line_ends.read_lf(self.TEXT, None, run, time.monotonic() + 3600)
        self.assertIn(first, cm.exception.findings, "the first read stays")
        self.assertIn(part, cm.exception.findings, "the part converted so far stays")

    def test_a_cut_of_the_second_read_keeps_the_part_its_conversion_made(self):
        first, part = self.hit(0, 1), self.hit(4, 12)

        def run(text, fields):
            if "\r" in text:
                return [first]
            raise ScanIncomplete([self.hit(4, 12)], "deadline")

        def cut(self_, found, deadline=None):
            raise ScanIncomplete([part], "deadline")
        with mock.patch.object(line_ends.LineEnds, "matches", cut), self.assertRaises(ScanIncomplete) as cm:
            line_ends.read_lf(self.TEXT, None, run, time.monotonic() + 3600)
        self.assertIn(first, cm.exception.findings)
        self.assertIn(part, cm.exception.findings, "the conversion's part after the cut")

    def test_a_cut_of_the_conversion_keeps_the_first_read_of_findings_with(self):
        import dataclasses as dc
        first, part = self.hit(0, 1), self.hit(4, 12)

        @dc.dataclass
        class Res:
            findings: list

        def cut(self_, found, deadline=None):
            raise ScanIncomplete([part], "deadline")
        with mock.patch.object(line_ends.LineEnds, "matches", cut), self.assertRaises(ScanIncomplete) as cm:
            line_ends.read_lf_with(self.TEXT, None, lambda t, f: Res([first]), lambda t, f: Res([self.hit(4, 12)]),
                                   time.monotonic() + 3600)
        self.assertIn(first, cm.exception.findings)
        self.assertIn(part, cm.exception.findings)

    def test_a_cut_of_a_records_conversion_keeps_the_first_read(self):
        pw = "Sun" + "flower!2024Blue"
        obj = {"a": "x\r\nAUTH " + AUTH + "\r\nOK", "c": "password: " + pw}

        def cut(self_, pairs, deadline=None):
            raise ScanIncomplete([], "deadline")
        with mock.patch.object(line_ends.Both, "pairs", cut), self.assertRaises(ScanIncomplete) as cm:
            leaves.findings_by_leaf(D, obj, deadline=time.monotonic() + 3600)
        self.assertIn(pw, [m.value for _leaf, m in cm.exception.findings], "the first read stays")


if __name__ == "__main__":
    unittest.main()
