"""#282: after an Authorization or Proxy-Authorization label, the scheme words Token (Django REST framework, several
SaaS APIs) and OAuth (Transifex and other providers whose token_type is "OAuth") read in any case as Bearer and Basic
do: auth-scheme-any-case masks the value after them with the same value class, minimum length and filter. Digest
carries a list of key=value pairs (RFC 7616); the rule masks its response= digest and reads no lone value after
the word. With no label, all of these words are prose."""
from __future__ import annotations

import io
import json
import os
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402  first: a temp vault home, never the real one
Path(_isolate.HOME).mkdir(parents=True, exist_ok=True)
Path(_isolate.HOME, "config.json").write_text('{"backend": "jsonfile", "allow_plaintext_store": true}')

from maisecrets import detect, hooks  # noqa: E402
from maisecrets.detection import late_rules, leaves, remote  # noqa: E402
import _auth_scheme_corpus  # noqa: E402
from _hygiene import CLAUDE  # noqa: E402

RULE = "auth-scheme-any-case"
# synthetic, self-naming values, built from parts (scan_tree)
VALUE = "tok" + "entest" + "9f3a7c1e5b" * 3
OAUTH_VALUE = "1/" + "oauthtest" + "7c1e5b9f3a" * 3
WORDS = ("Token", "token", "TOKEN", "tOkEn", "OAuth", "oauth", "OAUTH")
HEADERS = ("Authorization: {s} {t}", "Authorization: {s} {t}\nnext line", "Authorization: '{s} {t}'",
           '{{"authorization": "{s} {t}"}}', '{{\\"authorization\\": \\"{s} {t}\\"}}', "Authorization:\t{s}\t{t}",
           "curl -H 'Authorization: {s} {t}' https://example.invalid/x", "> Authorization: {s} {t}",
           "Proxy-Authorization: {s} {t}", "headers['Authorization'] = '{s} {t}'", "{{'Authorization': '{s} {t}'}}",
           "AUTHORIZATION={s} {t}", "GET /x HTTP/1.1\\r\\nAuthorization: {s} {t}\\r\\n")
# a Digest credential (RFC 7616 3.4): response is the digest of the password, the nonce and the request
DIGEST_MD5 = "6629fae4" + "9393a053" + "97450978" + "507c4ef1"
DIGEST_SHA256 = "753927fa" * 8
DIGEST = ('{s} username="Mufasa", realm="http-auth@example.org", uri="/dir/index.html", algorithm=MD5, '
          'nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", nc=00000001, '
          'cnonce="f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ", qop=auth, response="{r}", '
          'opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"')


def spans(text: str, channel: str, **kw) -> list:
    return [(m.start, m.end, m.kind) for m in detect.findings(text, channel=channel, **kw)]


def run_hook(event: str, payload: dict) -> dict:
    hooks._live_cache.clear()
    buf = io.StringIO()
    with mock.patch.object(sys, "stdin", io.StringIO(json.dumps(payload))), redirect_stdout(buf):
        rc = hooks.main(["hook", event])
    assert rc == 0, rc
    return json.loads(buf.getvalue()) if buf.getvalue() else {}


class TokenAndOAuthSchemeTests(unittest.TestCase):

    def test_a_value_after_token_or_oauth_in_any_case_after_the_label_is_one_hit(self):
        for v in (VALUE, OAUTH_VALUE):
            for f in HEADERS:
                for s in WORDS:
                    text = f.format(s=s, t=v)
                    at = text.index(v)
                    for channel in ("tool", "prompt"):
                        with self.subTest(text=text, channel=channel):
                            got = spans(text, channel)
                            want = (at, at + len(v))
                            self.assertEqual([g[:2] for g in got], [want])
                            if got[0][2] != "curl-auth-header":   # curl -H: the rule of next takes it first
                                self.assertIn(got[0][2], (RULE, "label-prose-key"))

    def test_the_rule_itself_reads_token_and_oauth_in_any_case(self):
        # label-prose-key of next takes `Authorization: Token <value>` in a header line; the late rule alone must
        # read it too (the JSON value, the escaped JSON value, an assignment are no prose label)
        rule = [r for r in detect.rules() if r.id == RULE]
        for s in WORDS:
            for f in HEADERS:
                text = f.format(s=s, t=VALUE)
                at = text.index(VALUE)
                with self.subTest(text=text):
                    self.assertEqual([(m.start, m.end) for m in detect.scan(text, channel="tool", rule_list=rule)],
                                     [(at, at + len(VALUE))])

    def test_every_entry_point_reads_a_field_named_authorization(self):
        for s in WORDS:
            text = s + " " + VALUE
            at = text.index(VALUE)
            want = [(at, len(text))]
            for path in (("authorization",), ("headers", "Proxy-Authorization"), ("h", 0, "AUTHORIZATION")):
                f = [(0, len(text), path)]
                obj: object = text
                for part in reversed(path):
                    obj = [obj] if isinstance(part, int) else {part: obj}
                with self.subTest(text=text, path=path):
                    self.assertEqual([(m.start, m.end) for m in detect.scan(text, channel="tool", fields=f)], want)
                    self.assertEqual([(m.start, m.end) for m in detect.findings(text, channel="tool", fields=f)],
                                     want)
                    self.assertEqual([(m.start, m.end) for m in detect.findings(text, channel="prompt", fields=f)],
                                     want)
                    got = detect.Detector().findings_with(text, "tool", fields=f)
                    self.assertEqual([(m.start, m.end) for m in got.findings], want)
                    for layout in ("lines", "json"):
                        got = leaves.findings_by_leaf(detect.Detector(), obj, "tool", layout=layout)
                        self.assertEqual([(m.start, m.end) for _leaf, m in got], want, layout)

    def test_a_scheme_word_later_in_an_authorization_field_reads_as_bearer(self):
        # label-prose-key of next reads `token <value>` first; the late rule reads the part alone too
        rule = [r for r in detect.rules() if r.id == RULE]
        for s in ("token", "OAuth", "TOKEN"):
            text = "x " + s + " " + VALUE
            at = text.index(VALUE)
            f = [(0, len(text), ("authorization",))]
            with self.subTest(s=s):
                self.assertEqual([g[:2] for g in spans(text, "tool", fields=f)], [(at, len(text))])
                self.assertEqual([(m.start, m.end) for m in detect.scan(text, channel="tool", fields=f,
                                                                         rule_list=rule)], [(at, len(text))])

    def test_the_hook_masks_the_value_in_a_command_output_and_a_tool_result(self):
        responses = {
            "Bash": {"stdout": "> GET /api HTTP/1.1\n> Authorization: Token " + VALUE + "\n", "stderr": "",
                     "interrupted": False, "isImage": False},
            "mcp__srv__get": json.dumps({"request": {"headers": {"Authorization": "OAuth " + OAUTH_VALUE}}}),
        }
        for tool, response in responses.items():
            with self.subTest(tool=tool):
                payload = {"tool_name": tool, "session_id": "S1", "tool_input": {"command": "x"},
                           "tool_response": response, "transcript_path": "", **CLAUDE}
                answer = json.dumps(run_hook("post-tool", payload))
                self.assertNotIn(VALUE, answer)
                self.assertNotIn(OAUTH_VALUE, answer)
                self.assertIn("Token \\u27e6SECRET_c" if tool == "Bash" else "OAuth \\u27e6SECRET_c", answer)

    def test_every_gate_value_after_token_or_oauth_reads_as_after_the_exact_word_bearer(self):
        # the precision guard of #243: the same value class, minimum length and filter. Each value that a review
        # named (names, paths, versions, words) gives the span that auth-scheme gives after Bearer, and nothing else
        # (the rule alone against auth-scheme alone; in the full findings the rule adds no span beyond them)
        mine = [r for r in detect.rules() if r.id == RULE]
        exact = [r for r in detect.rules() if r.id == "auth-scheme"]
        for v in _auth_scheme_corpus.VALUES:
            for f in ("Authorization: {s} {t}", '{{"authorization": "{s} {t}"}}'):
                base = f.format(s="Bearer", t=v)
                want = [(m.start - 6, m.end - 6) for m in detect.scan(base, channel="tool", rule_list=exact)]
                for s in ("Token", "token", "OAuth", "OAUTH"):
                    text = f.format(s=s, t=v)
                    shift = len(s)
                    with self.subTest(text=text):
                        got = [(m.start - shift, m.end - shift)
                               for m in detect.scan(text, channel="tool", rule_list=mine)]
                        self.assertEqual(got, want)
                        full = [(m.start - shift, m.end - shift) for m in detect.findings(text, channel="tool")
                                if m.kind == RULE]
                        self.assertLessEqual(set(full), set(want))

    def test_prose_and_a_line_with_no_label_give_no_hit_of_the_rule(self):
        no_label = ("Token based auth", "Token: none", "Token expired " + VALUE, "token " + VALUE, "OAuth " + VALUE,
                    "the token " + VALUE + " is old", "2026-12-26 INFO Token " + VALUE + " refreshed",
                    "Authorization-Type: Token " + VALUE, "x-authorization: OAuth " + VALUE,
                    "preauthorization: token " + VALUE, "Token " + VALUE + " (no authorization header)")
        labelled = ("Authorization: Token expired", "Authorization: Token based auth",
                    "Authorization: Token authentication-is-required", "Authorization: Token <your-token-here>",
                    "Authorization: Token ${API_TOKEN}", "Authorization: OAuth {access_token}",
                    "Authorization: Token none", "Authorization: OAuth access-token-goes-here",
                    "Authorization: Token " + "x" * 15)
        for text in no_label + labelled:
            for channel in ("tool", "prompt"):
                with self.subTest(text=text, channel=channel):
                    self.assertNotIn(RULE, [g[2] for g in spans(text, channel)])
        for text in labelled:
            with self.subTest(text=text):
                self.assertEqual(spans(text, "tool"), [])

    def test_an_oauth_one_header_is_no_value_after_the_word(self):
        # OAuth 1.0 (RFC 5849 3.5.1) puts a list after the word: the rule takes no part of it (an underscore is no
        # character of the value class), and the rules of next read its pairs as before
        for s in ("OAuth", "oauth", "Token"):
            for text in ('Authorization: ' + s + ' oauth_consumer_key="ck", oauth_signature_method="HMAC-SHA1"',
                         '{"Authorization": "' + s + ' OAUTH_consumer_key=\\"ck\\", oauth_nonce=\\"n\\""}'):
                with self.subTest(text=text):
                    self.assertNotIn(RULE, [g[2] for g in spans(text, "tool")])
                    self.assertNotIn(RULE, [g[2] for g in spans(text, "tool", fields=[(0, len(text), ("a",))])])

    def test_a_rails_token_list_keeps_its_value_masked_by_the_rules_of_next(self):
        # ActionController::HttpAuthentication::Token: `Token token="<value>", nonce="..."`; `token=` is shorter
        # than the minimum, so the rule takes nothing, and the value stays masked as before
        text = 'Authorization: Token token="' + VALUE + '", nonce="def"'
        at = text.index(VALUE)
        got = spans(text, "tool")
        self.assertNotIn(RULE, [g[2] for g in got])
        self.assertIn((at, at + len(VALUE)), [g[:2] for g in got])

    def test_an_auth_scheme_word_oauth_before_a_stand_in_is_no_person(self):
        text = "OAuth \u27e6SECRET_c1\u27e7"
        self.assertTrue(remote.is_auth_scheme_before_stand_in(text, 0, 5))
        self.assertFalse(remote.is_auth_scheme_before_stand_in("OAuth was here", 0, 5))

    def test_the_late_hint_of_a_field_reads_the_new_words(self):
        for s in ("token", "OAUTH", "Digest"):
            self.assertTrue(late_rules.hinted(s + " " + VALUE, True), s)


class DigestTests(unittest.TestCase):
    """Digest (RFC 7616): the response is the digest of the password, the nonce and the request. With the nonce,
    the realm and the user in the same header it allows an offline guess of the password, so it is masked. A lone
    value after the word is no Digest credential: the rule does not read it (a known token shape is still masked by
    its own rule)."""

    def test_the_response_of_a_digest_header_is_masked_in_any_case(self):
        for r in (DIGEST_MD5, DIGEST_SHA256, DIGEST_MD5.upper()):
            for s in ("Digest", "digest", "DIGEST"):
                cred = DIGEST.format(s=s, r=r)
                for text in ("Authorization: " + cred, "Proxy-Authorization: " + cred + "\nnext",
                             json.dumps({"authorization": cred}), json.dumps(json.dumps({"Authorization": cred}))):
                    at = text.index(r)
                    for channel in ("tool", "prompt"):
                        with self.subTest(text=text[:40], r=r, channel=channel):   # the user name: rules of next
                            self.assertEqual([g for g in spans(text, channel) if g[2] == RULE or g[1] > at],
                                             [(at, at + len(r), RULE)])

    def test_the_response_of_a_digest_field_is_masked_at_every_entry_point(self):
        cred = DIGEST.format(s="Digest", r=DIGEST_MD5)
        at = cred.index(DIGEST_MD5)
        want = [(at, at + len(DIGEST_MD5))]
        f = [(0, len(cred), ("headers", "Authorization"))]

        def mine(ms):
            return [(m.start, m.end) for m in ms if m.kind == RULE]
        self.assertEqual(mine(detect.findings(cred, channel="tool", fields=f)), want)
        self.assertEqual(mine(detect.findings(cred, channel="prompt", fields=f)), want)
        self.assertEqual(mine(detect.Detector().findings_with(cred, "tool", fields=f).findings), want)
        for layout in ("lines", "json"):
            got = leaves.findings_by_leaf(detect.Detector(), {"Authorization": cred}, "tool", layout=layout)
            self.assertEqual(mine(m for _leaf, m in got), want, layout)

    def test_a_lone_value_after_digest_and_a_digest_list_with_no_label_give_no_hit_of_the_rule(self):
        cred = DIGEST.format(s="Digest", r=DIGEST_MD5)
        for text in ("Authorization: Digest " + VALUE, "Authorization: Digest " + DIGEST_MD5, cred,
                     "WWW-Authenticate: " + cred, "Authorization: Digest authentication",
                     'Authorization: Digest username="u", response="short"',
                     'Authorization: Digest username="u", response="' + "zq9f3a7c1e5b" * 3 + '"',
                     'Authorization: Digest username="u", xresponse="' + DIGEST_MD5 + '"'):
            for channel in ("tool", "prompt"):
                with self.subTest(text=text[:60], channel=channel):
                    self.assertNotIn(RULE, [g[2] for g in spans(text, channel)])

    def test_the_digest_list_scans_in_linear_time(self):
        # the run after Digest is bounded at 400 characters: long lists, many labels on one line, many lines
        from _timing import assert_linear
        scan = lambda t: detect.findings(t, channel="tool")   # noqa: E731
        assert_linear(self, scan, lambda n: "Authorization: Digest " + "a=b, " * (n // 5) + "response=x", 64000)
        assert_linear(self, scan, lambda n: ("Authorization: Digest x " * (n // 24 + 1))[:n], 64000)
        line = "Authorization: Digest " + DIGEST.format(s="", r=DIGEST_MD5)[:300] + "\n"
        assert_linear(self, scan, lambda n: (line * (n // len(line) + 1))[:n], 64000)

    def test_a_lone_value_after_digest_with_a_token_shape_is_masked_by_its_shape(self):
        tok = "gh" + "p_" + "Dg282" + "a1B2c3D4e5" * 3 + "z"
        text = "Authorization: Digest " + tok
        at = text.index(tok)
        self.assertEqual([g[:2] for g in spans(text, "tool")], [(at, len(text))])


if __name__ == "__main__":
    unittest.main()
