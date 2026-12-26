"""Gitea and Forgejo credentials in tool output and prompts (#258).

Run: python3 -m unittest tests.test_forgejo_tokens -v
An OAuth2 client secret is gto_ and 32 random bytes in lower-case base32 without padding. A personal access token is
40 hex digits, the shape of a git commit id, so only its context finds it: the line of the admin command, the API
answer that creates it, a key name with gitea, forgejo or codeberg (also as the key of a structured field), an
Authorization header, a token label. The four Gitea rules are `late: last` (maisecrets/detection/late_rules.py): they
only add where no other hit is, after the other late rules too, so a password, a URL credential or an Authorization
value around a value keeps its whole span (codex reviews of 80ea292c and a91112d6). A commit id in git output, a
lockfile, a URL, CI output or a label that names a revision stays text.

The values are made the way the servers make them (base32 and hex of random bytes, json.dumps of the answer), not
from the rules' own patterns. Every value is built at run time.
"""
from __future__ import annotations

import base64
import collections
import json
import os
import random
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

import _forgejo_corpus  # noqa: E402
from _timing import assert_linear  # noqa: E402
from maisecrets import detect  # noqa: E402
from maisecrets.detection import late_rules, leaves  # noqa: E402

CHANNELS = ("tool", "prompt")
LATE = ("gitea-oauth2-client-secret", "gitea-access-token-created", "gitea-access-token-api",
        "gitea-access-token-label")


def client_secret(seed: int) -> str:
    """As GenerateClientSecret: 32 random bytes, base32 in lower case, no padding, after the prefix."""
    raw = random.Random(seed).getrandbits(256).to_bytes(32, "big")
    return "gt" + "o_" + base64.b32encode(raw).decode().lower().rstrip("=")


def access_token(seed: int) -> str:
    """As Gitea makes a token: the hex of 20 random bytes."""
    return random.Random(seed).getrandbits(160).to_bytes(20, "big").hex()


def tuples(found) -> list:
    return sorted((m.start, m.end, m.kind, m.type) for m in found)


def chars(found) -> set:
    return {i for m in found for i in range(m.start, m.end)}


def values(text: str, channel: str) -> list:
    return [m.value for m in detect.scan(text, channel=channel)]


def _no_gitea(_text, _covered, _late):
    return []   # late_rules.last_added without the four Gitea rules; the other late rules run as on 8d845f94


class StepClock:
    """time.monotonic() for a deadline that passes at one step of the scan, not by wall time: the real clock until
    a test calls expire(), then an hour later. `until` lies half an hour ahead, so a slow runner does not reach it."""

    def __init__(self):
        self.real, self.late = time.monotonic, False
        self.until = self.real() + 1800

    def __call__(self) -> float:
        return self.real() + (3600 if self.late else 0)

    def expire(self) -> None:
        self.late = True

    def patch(self):
        return mock.patch("time.monotonic", self)


class ClientSecretTests(unittest.TestCase):
    def test_a_client_secret_is_found_whole_bare_and_masked_whole_in_context(self):
        for seed in range(8):
            sec = client_secret(2580 + seed)
            for channel in CHANNELS:
                with self.subTest(seed=seed, channel=channel):
                    self.assertIn(("gitea-oauth2-client-secret", sec),
                                  [(m.kind, m.value) for m in detect.scan(sec, channel=channel)])
                for text in (f"Client secret: {sec}\n", f"the secret is {sec}. thanks", f'{{"client_secret":"{sec}"}}',
                             f"FORGEJO_OAUTH_SECRET={sec}\n", f"see\\n{sec}\\n", f"here it is: {sec} thanks"):
                    with self.subTest(seed=seed, channel=channel, text=text[:8]):
                        self.assertIn(sec, values(text, channel))

    def test_sentence_punctuation_stays_out_and_half_a_secret_is_no_hit(self):
        sec = client_secret(2593)
        for end in ".,;:)!?":
            for channel in CHANNELS:
                with self.subTest(end=end, channel=channel):
                    self.assertIn(sec, values(f"my key is {sec}{end} thanks", channel))
        self.assertNotIn("gitea-oauth2-client-secret", [m.kind for m in detect.scan(f"see {sec[:40]} there")])

    def test_a_non_canonical_end_or_another_length_is_no_hit_of_the_rule(self):
        # 32 bytes in base32 leave 4 zero bits in the last character: only a (0) or q (16) can end a real secret
        base = client_secret(2590)
        others = {f"end-{c}": base[:-1] + c for c in "bcdefghijklmnoprstuvwxyz234567"}
        others.update({"short": base[:-2] + "a",
                  "long": base + "a", "upper": base[:4] + base[4:].upper(), "word-before": "x" + base})
        good = client_secret(2594)
        for label, text in others.items():
            # a canonical secret in the same text: the late step runs, and only its span is a hit of the rule
            line = f"see {text} and {good} there"
            with self.subTest(case=label):
                self.assertEqual([m.value for m in detect.scan(line) if m.kind == "gitea-oauth2-client-secret"],
                                 [good])


class BaseSpanTests(unittest.TestCase):
    """The comparison with the base itself (codex reviews of 6f8b7fad and 741f03fb): tests/forgejo_base_spans.json
    holds the spans that the base (its `source` commit, next at the last merge) masked in each composite text
    (tests/_forgejo_corpus.py); every one stays masked."""

    def test_every_character_that_the_base_masked_stays_masked(self):
        with open(ROOT / "tests" / "forgejo_base_spans.json", encoding="utf-8") as f:
            fixture = json.load(f)
        base, source = fixture["spans"], fixture["source"]
        texts = _forgejo_corpus.texts()
        self.assertEqual(len(base), 2 * len(texts), f"the corpus changed: write the file again from {source}")
        head = _forgejo_corpus.spans(detect)
        lost = {k: sorted({i for a, b in base[k] for i in range(a, b)} - {i for a, b in head[k] for i in range(a, b)})
                for k in base}
        lost = {k: v for k, v in lost.items() if v}
        self.assertEqual(lost, {}, f"characters that {source} masked went clear")
        added = set()
        for k, text in texts.items():
            for ch in _forgejo_corpus.CHANNELS:
                covered = {i for a, b in base[f"{ch}|{k}"] for i in range(a, b)}
                added |= {m.kind for m in detect.scan(text, channel=ch)
                          if m.kind in LATE and not set(range(m.start, m.end)) <= covered}
        self.assertEqual(added, set(LATE), f"each of the four rules masks characters that {source} left clear")


class AddOnlyTests(unittest.TestCase):
    """The Gitea rules only add: every hit of the scan without them stays, with its span, rule and type; the other
    late rules (the DER body, auth-scheme-any-case) run in both. This is the merge step alone; BaseSpanTests
    compares with the base."""

    def assert_adds(self, run):
        head = tuples(run())
        with mock.patch.object(late_rules, "last_added", _no_gitea):
            base = tuples(run())
        self.assertEqual(collections.Counter(base) - collections.Counter(head), collections.Counter(),
                         "a hit of the base changed or went")
        new = sorted((collections.Counter(head) - collections.Counter(base)).elements())
        for t in new:
            self.assertIn(t[2], LATE)
            self.assertFalse(any(o[0] < t[1] and t[0] < o[1] for o in base), f"{t} overlaps a hit of the base")
        return base, head

    def test_a_value_inside_a_longer_password_or_url_credential_keeps_the_whole_span(self):
        """codex review of 80ea292c: the prefix rule took the inner value and `abc.` and `.xyz` went clear."""
        sec, tok = client_secret(2591), access_token(2591)
        created = "Access token was successfully created: " + tok
        api = json.dumps({"sha1": tok, "token_last_eight": tok[-8:]})
        texts = []
        for v in (sec, created, api):
            texts += [f"password=abc.{v}.xyz\n", f"password={v}!xyz\n", f"https://user:{v}!xyz@example.com/x",
                      f'password="abc {v} xyz"\n', f"password: x{v}\n", f'{{"password": "{v}#1"}}',
                      f"token: {v}-tail\n", f"export DB_PASSWORD='{v};x'\n", f"mysql -u root -p'{v}&x'"]
        for text in texts:
            for channel in CHANNELS:
                for entry in (detect.scan, detect.findings):
                    with self.subTest(text=text[:14], channel=channel, entry=entry.__name__):
                        base, head = self.assert_adds(lambda: entry(text, channel=channel))
                        self.assertLessEqual(chars_of(base), chars_of(head))

    def test_a_value_inside_an_authorization_value_keeps_the_late_hit_of_the_header(self):
        """codex review of a91112d6: the secret split the late Authorization hit, and both 4-character rests went."""
        sec, tok = client_secret(2596), access_token(2596)
        for v in (sec, f"FORGEJO_PAT={tok}"):   # a value with no blank: an Authorization value ends at one
            value = f"bEaReR abc.{v}.xyz"
            fields = ((0, len(value), ("headers", "authorization")),)
            runs = {"scan": lambda ch: detect.scan("Authorization: " + value, channel=ch),
                    "findings": lambda ch: detect.findings("Authorization: " + value, channel=ch),
                    "fields": lambda ch: detect.findings(value, channel=ch, fields=fields),
                    "findings_with": lambda ch: detect.Detector().findings_with(value, channel=ch,
                                                                                 fields=fields).findings,
                    "by_leaf": lambda ch: [m for _l, m in leaves.findings_by_leaf(detect.Detector(),
                                                                                  {"authorization": value}, ch)]}
            for name, run in runs.items():
                for channel in CHANNELS:
                    with self.subTest(value=v[:12], entry=name, channel=channel):
                        base, head = self.assert_adds(lambda: run(channel))
                        self.assertTrue(base, "the late Authorization rule ran in the base")
                        self.assertLessEqual(chars_of(base), chars_of(head))

    def test_a_password_that_holds_a_token_name_stays_masked_whole(self):
        """The composite differential of round 2: the label rule took the token, and the name before it went clear."""
        tok = access_token(2595)
        for inner in (f"GITEA_PAT={tok}", f"FORGEJO_KEY={tok}", f"forgejo_access_token={tok}"):
            for text in (f'{{"password": "{inner}"}}', f'{{"password": "{inner};x"}}'):
                a = text.index(inner)
                for channel in CHANNELS:
                    with self.subTest(text=text[:20], channel=channel):
                        self.assertLessEqual(set(range(a, a + len(inner))), chars(detect.scan(text, channel=channel)))

    def test_a_bare_value_is_a_late_hit_and_nothing_else(self):
        sec, tok = client_secret(2592), access_token(2592)
        for text in (sec, f"Access token was successfully created: {tok}\n",
                     json.dumps({"id": 1, "sha1": tok, "token_last_eight": tok[-8:]}), f"GITEA_PAT={tok}\n"):
            with self.subTest(text=text[:10]):
                base, head = self.assert_adds(lambda: detect.scan(text, channel="tool"))
                self.assertEqual(base, [])
                self.assertEqual(len(head), 1)


class LastAddedTests(unittest.TestCase):
    def test_a_gitea_hit_that_another_hit_covers_in_part_adds_its_rest(self):
        sec = client_secret(2605)
        text = f"x {sec} y"
        a = text.index(sec)
        late = [detect.Match("gitea-oauth2-client-secret", "SECRET", sec, a, a + len(sec))]
        covered = [detect.Match("other", "SECRET", text[a:a + 10], a, a + 10)]
        got = late_rules.last_added(text, covered, late)
        self.assertEqual([(m.start, m.end, m.kind) for m in got],
                         [(a + 10, a + len(sec), "gitea-oauth2-client-secret")])
        self.assertEqual(late_rules.last_added(text, [], late)[0].value, sec)


def chars_of(ts) -> set:
    return {i for a, b, _k, _t in ts for i in range(a, b)}


class AccessTokenTests(unittest.TestCase):
    def assert_masked(self, text: str, tok: str) -> None:
        a = text.index(tok)
        for channel in CHANNELS:
            with self.subTest(channel=channel, text=text[:40]):
                self.assertLessEqual(set(range(a, a + len(tok))), chars(detect.scan(text, channel=channel)))

    def test_the_line_of_the_admin_command_is_masked(self):
        # forgejo (and gitea) admin user generate-access-token prints this line; with --raw only the bare value
        tok = access_token(2581)
        for text in (f"Access token was successfully created: {tok}\n",
                     f"$ forgejo admin user generate-access-token -u ci\nAccess token was successfully created: {tok}",
                     f'{{"stdout": "Access token was successfully created: {tok}\\n"}}',
                     f'{{"out": "x\\nAccess token was successfully created: {tok}"}}'):
            self.assert_masked(text, tok)

    def test_the_api_answer_that_creates_a_token_is_masked(self):
        # POST /api/v1/users/{name}/tokens: the value is "sha1", right before "token_last_eight" (Go keeps the order
        # of the struct; jq -S and sort_keys keep the two next to each other)
        tok = access_token(2582)
        answer = {"id": 7, "name": "ci", "sha1": tok, "token_last_eight": tok[-8:], "scopes": ["all"]}
        forms = {
            "compact": json.dumps(answer, separators=(",", ":")),
            "spaced": json.dumps(answer),
            "indented": json.dumps(answer, indent=2),
            "sorted": json.dumps(answer, indent=4, sort_keys=True),
            "crlf": json.dumps(answer, indent=2).replace("\n", "\r\n"),
            "tabs": json.dumps(answer, indent="\t"),
            "in-a-string": json.dumps({"output": json.dumps(answer, indent=2)}),
            "two-spaces": f'{{"sha1":  "{tok}","token_last_eight":"{tok[-8:]}"}}',
            "space-before-colon": f'{{"sha1" : "{tok}" , "token_last_eight" : "{tok[-8:]}"}}',
            "line-break-after-colon": f'{{"sha1":\n  "{tok}",\n"token_last_eight":\n"{tok[-8:]}"}}',
            "python-print": str(answer),
            "line-breaks-in-a-string": json.dumps({"output": f'{{"sha1"\n:\n"{tok}"\n,\n"token_last_eight"\n:\n"x"}}'}),
        }
        for label, text in forms.items():
            with self.subTest(form=label):
                self.assert_masked(text, tok)

    def test_a_key_name_with_gitea_forgejo_or_codeberg_is_masked(self):
        tok = access_token(2583)
        for key in ("GITEA_TOKEN", "FORGEJO_TOKEN", "FORGEJO_KEY", "forgejo_access", "forgejo.secret", "FORGEJO_PAT",
                    "GITEA_PAT", "forgejo-pat", "CODEBERG_PAT", "codeberg_key", "forgejoToken", "FORGEJO_API_TOKEN",
                    "forgejo_access_token", "FORGEJO_RUNNER_TOKEN", "MY_FORGEJO_PAT"):
            for text in (f"{key}={tok}\n", f'{key}: "{tok}"\n', f'{{"{key}": "{tok}"}}'):
                self.assert_masked(text, tok)

    def test_the_new_key_names_are_hits_of_the_label_rule(self):
        # names with "pat": no rule took them on 8d845f94 (FORGEJO_KEY and forgejo_access were generic label hits)
        tok = access_token(2584)
        for key in ("FORGEJO_PAT", "GITEA_PAT", "CODEBERG_PAT", "forgejo-pat", "MY_FORGEJO_PAT", "forgejoPat",
                    "codebergCiPat"):
            for text in (f"{key}={tok}\n", f"https://git.example.com/api/v1/user?{key}={tok}&page=2"):
                with self.subTest(key=key, text=text[:12]):
                    self.assertIn(("gitea-access-token-label", tok),
                                  [(m.kind, m.value) for m in detect.scan(text, channel="tool")])

    def test_a_structured_field_named_for_a_token_is_masked(self):
        """codex review of a91112d6: the key of a field is the name; the late step saw the bare hex only."""
        tok, sha = access_token(2597), access_token(2598)
        for key in ("FORGEJO_PAT", "gitea_token", "forgejoToken", "CODEBERG_KEY", "MY_FORGEJO_PAT", "CI_GITEA_PAT",
                    "RENOVATE_FORGEJO_PAT", "woodpecker_gitea_pat", "app.forgejo.pat", "x-gitea-pat"):
            fields = ((0, 40, ("env", key)),)
            for channel in CHANNELS:
                with self.subTest(key=key, channel=channel):
                    self.assertEqual([m.value for m in detect.findings(tok, channel=channel, fields=fields)], [tok])
                    got = detect.Detector().findings_with(tok, channel=channel, fields=fields).findings
                    self.assertEqual([m.value for m in got], [tok])
                    for layout in ("lines", "json"):
                        got = leaves.findings_by_leaf(detect.Detector(), {"cfg": {key: tok, "rev": sha}}, channel,
                                                      layout)
                        self.assertEqual([m.value for _l, m in got], [tok], layout)
        for key in ("FORGEJO_SHA", "FORGEJO_COMPAT", "forgejo_pat_rev", "notgitea_pat", "GITEAX_PAT", "MY_FORGEJO_SHA",
                    "x_forgejo_pat_rev", "forgejomonkey_pat", "GITEAHOST_PAT"):
            with self.subTest(key=key):
                self.assertEqual(leaves.findings_by_leaf(detect.Detector(), {key: sha}, "tool"), [])

    def test_a_string_that_only_the_gitea_hint_names_is_read_at_each_entry_point(self):
        """Gate B review of 6f8b7fad: no test failed without the Gitea hint in hinted()."""
        sec, tok = client_secret(2608), access_token(2608)
        line = f"Access token was successfully created: {tok}\n"
        for obj, want in (({"x": sec}, sec), ([sec], sec), ({"stdout": line}, tok)):
            for channel in CHANNELS:
                for layout in ("lines", "json"):
                    with self.subTest(obj=str(obj)[:12], channel=channel, layout=layout):
                        got = leaves.findings_by_leaf(detect.Detector(), obj, channel, layout)
                        self.assertIn(want, [m.value for _l, m in got])
                text = sec if want == sec else line
                with self.subTest(text=text[:12], channel=channel):
                    self.assertIn(want, [m.value for m in detect.Detector().findings_with(text, channel=channel)
                                         .findings])

    def test_a_field_and_its_name_in_the_text_give_one_hit(self):
        """Gate B review of 6f8b7fad: the label in the text and the named field find one value twice."""
        tok = access_token(2609)
        text = f"FORGEJO_PAT={tok}"
        fields = ((12, 52, ("env", "FORGEJO_PAT")), (0, 52, ("env", "FORGEJO_PAT")))
        for channel in CHANNELS:
            with self.subTest(channel=channel):
                self.assertEqual([m.value for m in detect.findings(text, channel=channel, fields=fields)], [tok])

    def test_a_record_cut_by_the_deadline_reads_no_gitea_string(self):
        """Gate B review of 6f8b7fad: a string whose late step did not run is not read whole, a Gitea one too."""
        from maisecrets.detection import core
        det = detect.Detector()
        real, calls = det.findings, []

        def second_cut(text, *a, **k):
            calls.append(text)
            if len(calls) == 2:
                raise core.ScanIncomplete([])
            return real(text, *a, **k)
        # a token under a key that names it: only the field gives the hint, the value alone has none
        obj = [{"FORGEJO_PAT": access_token(2610), "name": "plain words"}, {"text": "the second record"}]
        with mock.patch.object(det, "findings", second_cut):
            with self.assertRaises(core.ScanIncomplete) as got:
                leaves.findings_by_leaf(det, obj, "tool")
        self.assertEqual([leaf.path for leaf in got.exception.read], [(0, "name")])

    def test_a_named_field_makes_no_copy_past_the_deadline(self):
        """codex review of 7b08284a: an expired deadline and a long field of disguise characters returned normally after
        the copy (130 ms)."""
        v = "a\u200b" * 50_000
        auth = [(0, len(v), "MY_FORGEJO_PAT")]
        with mock.patch.object(late_rules, "_plain", side_effect=AssertionError("a copy past the deadline")):
            with self.assertRaises(late_rules._deadline.ScanIncomplete) as got:
                late_rules.final(v, [], "tool", "", deadline=time.monotonic() - 1, auth=auth)
            self.assertEqual(got.exception.findings, [])
            token = late_rules._deadline.set_for(time.monotonic() - 1)
            try:
                self.assertTrue(late_rules.hinted(v, auth, "tool"))   # the scan after the hint stops at the deadline
            finally:
                late_rules._deadline.reset(token)

    def test_a_deadline_that_passes_before_the_named_field_stops_the_scan(self):
        """codex review of 8f1a40ad: the deadline passed after the hints made their copies and before the field check;
        the field was skipped and the late step returned no finding as a complete scan."""
        tok = access_token(2623)
        v = tok[:20] + "\u200b" + tok[20:]
        auth = [(0, len(v), "MY_FORGEJO_PAT")]
        calls = []

        def passed(*a):   # the hints of authorization and of the Gitea names check first, then the field
            calls.append(1)
            return len(calls) > 2
        from maisecrets.detection import core
        hit = core.Match("email", "EMAIL", "x", 0, 1)   # a hit of an earlier step stays in the incomplete result
        with mock.patch.object(late_rules._deadline, "passed", side_effect=passed):
            with self.assertRaises(late_rules._deadline.ScanIncomplete) as got:
                late_rules.final(v, [hit], "tool", "", auth=auth)
        self.assertEqual(len(calls), 3)
        self.assertEqual(got.exception.findings, [hit])

    def test_a_field_name_has_a_length_limit_and_ascii_from_the_provider(self):
        """Gate B review of 8f1a40ad: the limit of 64 characters, and a Kelvin sign in the name (it matches k in any
        case) gives no name."""
        self.assertEqual(late_rules.last_field(("a", "A" * 52 + "_FORGEJO_PAT")), "A" * 52 + "_FORGEJO_PAT")
        self.assertEqual(late_rules.last_field(("a", "A" * 53 + "_FORGEJO_PAT")), "")
        self.assertEqual(late_rules.last_field(("a", "FORGEJO_\u212aEY")), "")

    def test_findings_by_leaf_past_the_deadline_makes_no_copy_and_stops(self):
        """codex review of 741f03fb: the hints of findings_by_leaf ran outside the deadline of the late step; past it,
        text with a non-ASCII character, & or ESC was copied twice and the call returned as complete. The deadline
        passes between the scan of the layout and the late step here, by a step clock (StepClock), not by wall time:
        a slow runner cut the scan of the layout itself (CI of !977 and !978)."""
        for layout in ("json", "lines"):
            for text in ("Grüße aus München", "a=1&b=2", "\x1b[1mbold"):
                det, clock, after = detect.Detector(), StepClock(), []
                real, until = det.findings, clock.until

                def slow(t, *a, **k):
                    got = real(t, *a, **k)
                    clock.expire()
                    return got
                plain = late_rules._plain

                def counted(x):
                    after.append(clock.late)
                    return plain(x)
                obj = {"note": text, "mail": "jane.roe@mailbox.org"}
                with self.subTest(layout=layout, text=text), mock.patch.object(det, "findings", slow), \
                        mock.patch.object(late_rules, "_plain", counted), clock.patch():
                    with self.assertRaises(late_rules._deadline.ScanIncomplete) as got:
                        leaves.findings_by_leaf(det, obj, "tool", layout, deadline=until)
                    self.assertEqual([m.kind for _l, m in got.exception.findings], ["email"])
                    self.assertEqual([x.path for x in got.exception.read], [("mail",)])
                    self.assertFalse(any(after))

    def test_findings_with_past_the_deadline_makes_no_copy_and_stops(self):
        """Gate B review of 741f03fb: findings_with checked the hint of its key step outside the deadline. The deadline
        passes when the key step starts (StepClock)."""
        real_keys, clock, after = late_rules.keys, StepClock(), []
        until = clock.until

        def late_keys(*a, **k):
            clock.expire()
            return real_keys(*a, **k)
        plain = late_rules._plain

        def counted(x):
            after.append(clock.late)
            return plain(x)
        text = "Grüße aus München, mail jane.roe@mailbox.org"
        with mock.patch.object(late_rules, "keys", late_keys), mock.patch.object(late_rules, "_plain", counted), \
                clock.patch():
            with self.assertRaises(late_rules._deadline.ScanIncomplete) as got:
                detect.Detector().findings_with(text, "tool", deadline=until)
        self.assertEqual([m.kind for m in got.exception.findings], ["email"])
        self.assertFalse(any(after))

    def test_a_disguised_authorization_word_past_the_deadline_stops_the_auth_rule_alone(self):
        """Gate B review of 741f03fb: with only the auth rule on, a disguised authorization word past the deadline
        stops the scan; the hint does not read it as absent."""
        text = "Authori\u200bzation: bearer " + "Zk3" + "Qp9" + "Lm2Xv7Rt5Wn8Yb4Hc6Jd"
        token = late_rules._deadline.set_for(time.monotonic() - 1)
        try:
            with self.assertRaises(late_rules._deadline.ScanIncomplete):
                late_rules.added(text, [], {late_rules.AUTH_ID}, None, "tool", "")
        finally:
            late_rules._deadline.reset(token)

    def test_a_cut_layout_scan_past_the_deadline_reads_its_strings_with_no_copy(self):
        """codex review of 741f03fb: the read of a cut layout scan (ScanIncomplete.read) checked each string's hint
        outside the deadline, with a copy of a string with a non-ASCII character. The deadline passes when the scan of
        the layout ends (StepClock)."""
        real_scan, clock, after = leaves._scan_layout, StepClock(), []
        until = clock.until

        def cut(*a, **k):
            found, every, _jtext = real_scan(*a, **k)
            clock.expire()
            raise late_rules._deadline.ScanIncomplete(found, "deadline", list(every))
        plain = late_rules._plain

        def counted(x):
            after.append(clock.late)
            return plain(x)
        obj = {"note": "Grüße aus München", "mail": "jane.roe@mailbox.org"}
        with mock.patch.object(leaves, "_scan_layout", cut), mock.patch.object(late_rules, "_plain", counted), \
                clock.patch():
            with self.assertRaises(late_rules._deadline.ScanIncomplete) as got:
                leaves.findings_by_leaf(detect.Detector(), obj, "tool", "json", deadline=until)
        self.assertEqual([x.path for x in got.exception.read], [("mail",)])   # the note may hold a late hit
        self.assertFalse(any(after))

    def test_a_camel_prefix_gives_no_name(self):
        """Gate B review of 241d2f03: a known gap (docs/KNOWN-GAPS.md), pinned so that a change is seen."""
        tok = access_token(2615)
        self.assertEqual(late_rules.last_field(("cfg", "myForgejoPat")), "")
        self.assertNotIn("gitea-access-token-label",
                         [m.kind for m in detect.scan(f"myForgejoPat={tok}\n", channel="tool")])

    def test_a_disguised_token_in_a_named_field_is_masked_in_the_tool_channel(self):
        """codex review of 241d2f03: a zero-width space inside the token hid the 40 hex digits from the field check."""
        tok = access_token(2614)
        v = tok[:20] + "\u200b" + tok[20:]
        fields = ((0, len(v), ("env", "MY_FORGEJO_PAT")),)
        self.assertEqual([(m.start, m.end) for m in detect.findings(v, channel="tool", fields=fields)], [(0, 41)])
        self.assertEqual([(m.start, m.end) for m in detect.Detector().findings_with(v, channel="tool",
                                                                                    fields=fields).findings], [(0, 41)])
        for layout in ("lines", "json"):
            got = leaves.findings_by_leaf(detect.Detector(), {"MY_FORGEJO_PAT": v}, "tool", layout)
            self.assertEqual(len(got), 1, layout)
        # the prompt channel reads no copy without disguises, so the field check makes none
        self.assertEqual(late_rules._named(v, [(0, len(v), "MY_FORGEJO_PAT")], "prompt"), [])
        self.assertEqual(late_rules._named(v, [(0, len(v), "MY_FORGEJO_PAT")], "tool"), [(0, len(v), "MY_FORGEJO_PAT")])

    def test_identical_named_fields_are_one_scan(self):
        """codex review of 6f8b7fad: 100 identical field descriptors scanned the value 100 times."""
        from maisecrets.detection import core
        tok = access_token(2607)
        counts = {}
        real = core._scan
        for n in (1, 100):
            calls = []

            def counting(t, *a, **k):
                calls.append(t)
                return real(t, *a, **k)
            with mock.patch.object(core, "_scan", counting):
                got = detect.findings(tok, channel="tool", fields=((0, 40, ("env", "FORGEJO_PAT")),) * n)
            self.assertEqual([m.value for m in got], [tok])
            counts[n] = sum(1 for t in calls if t.startswith("FORGEJO_PAT="))
        self.assertEqual(counts, {1: 1, 100: 1})

    def test_the_api_answer_as_an_object_of_findings_by_leaf_is_a_known_gap(self):
        """docs/KNOWN-GAPS.md: each field of a record is read alone, so "sha1" has no "token_last_eight" beside it.
        The JSON text of the same answer is masked (test_the_api_answer_that_creates_a_token_is_masked)."""
        tok = access_token(2603)
        answer = {"id": 7, "sha1": tok, "token_last_eight": tok[-8:]}
        for layout in ("lines", "json"):
            with self.subTest(layout=layout):
                got = leaves.findings_by_leaf(detect.Detector(), answer, "tool", layout)
                self.assertNotIn(tok, [m.value for _l, m in got], "the gap closed: change docs/KNOWN-GAPS.md")

    def test_a_disguised_client_secret_is_found_in_the_tool_channel(self):
        """codex review of a91112d6: a zero-width character hid the start from the hint, so the late step never ran."""
        sec = client_secret(2599)
        for mark in ("\u200b", "\u00ad", "\u2060"):
            text = f"secret is {sec[:20]}{mark}{sec[20:]} ok"
            with self.subTest(mark=repr(mark)):
                a = text.index(sec[:20])
                self.assertLessEqual(set(range(a, a + len(sec) + 1)), chars(detect.scan(text, channel="tool")))

    def test_a_random_token_with_a_run_of_digits_is_masked_and_a_fixture_is_not(self):
        """codex review of a91112d6: random_hex dropped a token with eight ascending digits inside."""
        tok = access_token(2600)
        for inner in ("01234567", "89abcdef", "fedcba98", "00000000"):
            v = tok[:12] + inner + tok[20:]
            with self.subTest(inner=inner):
                self.assertIn(v, values(f"FORGEJO_PAT={v}\n", "tool"))
        few = "".join(random.Random(2602).choice("0f3") for _ in range(40))   # three digits, no period, no step
        for v in ("a" * 40, ("0123456789abcdef" * 3)[:40], "deadbeef" * 5, "ab" * 20, ("fedcba9876543210" * 3)[:40],
                  few):
            with self.subTest(fixture=v[:10]):
                self.assertNotIn("gitea-access-token-label", [m.kind for m in detect.scan(f"FORGEJO_PAT={v}\n")])
        from maisecrets.detection import value_checks
        for v in ("0/8", "999.1.1.1", "", tok.upper() + "g"):   # the full suite's odd shapes: no exception
            self.assertFalse(value_checks._pat_hex(v), v)

    def test_the_api_answer_in_json_in_json_in_json_is_masked(self):
        tok = access_token(2604)
        text = json.dumps({"a": json.dumps({"b": json.dumps({"sha1": tok, "token_last_eight": tok[-8:]})})})
        self.assertIn(("gitea-access-token-api", tok), [(m.kind, m.value) for m in detect.scan(text, channel="tool")])

    def test_each_form_of_the_name_and_its_value_is_masked(self):
        """codex review of a91112d6: escaped quotes and a line break before the value were no hit."""
        tok = access_token(2601)
        plain = {"FORGEJO_PAT": tok}
        forms = {
            "json": json.dumps(plain), "json-in-json": json.dumps({"out": json.dumps(plain)}),
            "json-in-json-indented": json.dumps({"out": json.dumps(plain, indent=2)}),
            "yaml-indent": f"FORGEJO_PAT:\n      {tok}\n", "crlf": f"FORGEJO_PAT:\r\n  {tok}\r\n",
            "tab": f"FORGEJO_PAT\t=\t{tok}\n", "quoted-name": f"'FORGEJO_PAT' => '{tok}',\n",
            "escaped-in-a-string": json.dumps({"log": f"FORGEJO_PAT:\n  {tok}\n"}),
            "json-in-json-in-json": json.dumps({"a": json.dumps({"b": json.dumps(plain)})}),
            "end-of-text": f"FORGEJO_PAT={tok}", "escaped-line-break": json.dumps({"log": f"FORGEJO_PAT={tok}\n"}),
            "full-stop": f"set FORGEJO_PAT: {tok}. Done", "make": f"FORGEJO_PAT ?= {tok}\n",
            "go": f"FORGEJO_PAT := {tok}\n", "two-middle-words": f"FORGEJO_CI_RUNNER_PAT={tok}\n",
            "url-query": f"https://git.example.com/?FORGEJO_PAT={tok}&page=2",
            "line-break-before-the-separator-in-json-in-json": json.dumps(json.dumps(f"FORGEJO_PAT\n= {tok}")),
        }
        for label, text in forms.items():
            with self.subTest(form=label):
                self.assertIn(("gitea-access-token-label", tok),
                              [(m.kind, m.value) for m in detect.scan(text, channel="tool")])

    def test_an_authorization_header_and_a_token_label_are_masked(self):
        tok = access_token(2585)
        for text in (f"Authorization: token {tok}", f"> authorization: token {tok}\r\n",
                     f'curl -H "Authorization: token {tok}" https://git.example.com/api/v1/user',
                     f"token: {tok}\n", f"Token = {tok}", f"access_token={tok}",
                     f"https://git.example.com/api/v1/user?token={tok}", f"the forgejo token is {tok}"):
            self.assert_masked(text, tok)


class CommitIdTests(unittest.TestCase):
    def assert_clear(self, text: str, sha: str) -> None:
        # no hit may touch the commit id, at any place it stands: neither the whole value nor a part of it, nor a
        # wider span over it
        at = {i for a in range(len(text)) if text.startswith(sha, a) for i in range(a, a + len(sha))}
        self.assertTrue(at)
        for channel in CHANNELS:
            with self.subTest(channel=channel, text=text[:30]):
                self.assertFalse(at & chars(detect.scan(text, channel=channel)))

    def assert_name_masked(self, name: str, tok: str) -> None:
        """The value under `name` is a hit of the label rule in the text and the value of a named field, both
        channels."""
        fields = ((0, 40, ("cfg", name)),)
        for channel in CHANNELS:
            with self.subTest(name=name, channel=channel):
                self.assertIn(("gitea-access-token-label", tok),
                              [(m.kind, m.value) for m in detect.scan(f"{name}={tok}\n", channel=channel)])
                self.assertEqual([m.value for m in detect.findings(tok, channel=channel, fields=fields)], [tok])
                for layout in ("lines", "json"):
                    got = leaves.findings_by_leaf(detect.Detector(), {name: tok}, channel, layout)
                    self.assertEqual([m.value for _l, m in got], [tok])

    def assert_name_clear(self, name: str, sha: str) -> None:
        """The value under `name` stays clear at every entry point: the text, a JSON key, fields=, findings_with and
        findings_by_leaf in both layouts, both channels."""
        self.assert_clear(f"{name}={sha}\n", sha)
        self.assert_clear(json.dumps({name: sha}), sha)
        fields = ((0, 40, ("cfg", name)),)
        for channel in CHANNELS:
            with self.subTest(name=name, channel=channel):
                self.assertEqual(detect.findings(sha, channel=channel, fields=fields), [])
                self.assertEqual(detect.Detector().findings_with(sha, channel=channel, fields=fields).findings, [])
                for layout in ("lines", "json"):
                    self.assertEqual(leaves.findings_by_leaf(detect.Detector(), {name: sha}, channel, layout), [])

    def test_a_public_key_name_is_no_token_name_at_any_entry_point(self):
        """codex reviews of 6f8b7fad and 241d2f03: a word before key that names a public key, an id or a hash, at a
        separator or a camel boundary on either side."""
        sha = access_token(2606)
        for name in ("FORGEJO_PUBLIC_KEY", "ForgejoPublicKey", "FORGEJO_PUB_KEY", "ForgejoPubKey",
                     "FORGEJO_SSH_PUBLIC_KEY", "codeberg_pub_key", "forgejoPubKey", "MY_FORGEJO_PUBLIC_KEY",
                     "ForgejoPublic_Key", "forgejo_publicKey", "FORGEJO_PUBLICKey", "GITEA_SSH_PUBLICKey"):
            # ForgejoFingerprintKey and FORGEJO_SHA_TOKEN: generic label hits on 8d845f94 too
            self.assert_name_clear(name, sha)

    def test_a_hash_word_before_the_provider_refuses_the_name(self):
        """codex reviews of 241d2f03 and 7b08284a: a hash word as the segment right before the provider, or with of
        between them, names a digest of a token, not a token."""
        sha = access_token(2612)
        for name in ("HASH_OF_FORGEJO_PAT", "SHA256_OF_FORGEJO_PAT", "shaOf_FORGEJO_PAT", "SHA3_FORGEJO_PAT",
                     "HASH_FORGEJO_PAT", "sha1.forgejo.pat", "SHA256OF_FORGEJO_PAT", "Sha_Of_FORGEJO_PAT"):
            # digest-gitea-token: a hit of ds-keyword-equal-signs on 8d845f94 too
            self.assert_name_clear(name, sha)

    def test_a_hash_word_elsewhere_in_the_name_keeps_it(self):
        """codex review of 7b08284a: FP_GROWTH_FORGEJO_PAT was clear, masked on 241d2f03."""
        tok = access_token(2616)
        for name in ("FP_GROWTH_FORGEJO_PAT", "HASH_TABLE_FORGEJO_PAT", "ownerOf_FORGEJO_PAT", "ALPHASHA_FORGEJO_PAT",
                     "MY_FORGEJO_SHA256_PAT",
                     # codex review of 8f1a40ad: a short word alone may be a prefix of a company or a team; it masks
                     "SHA_FORGEJO_PAT", "ShA_FORGEJO_PAT", "FP_FORGEJO_PAT", "MD5_FORGEJO_PAT", "MY_FP_FORGEJO_PAT",
                     "sha.forgejo.pat", "ACMEMD5_FORGEJO_PAT", "myDigest_FORGEJO_PAT",
                     # the name starts at GITEA: the rule reads the first provider (accepted, pinned)
                     "GITEA_HASH_FORGEJO_PAT", "FORGEJO_URL_SHA_GITEA_PAT",
                     # Gate B review of 8f1a40ad: no digest word
                     "HMAC_FORGEJO_PAT", "CRC32_FORGEJO_PAT", "BLAKE2_FORGEJO_PAT",
                     # a prefix that is not ASCII: only the name from the provider on must be
                     "café_FORGEJO_PAT", "МОЙ_FORGEJO_PAT", "x\u00a0FORGEJO_PAT",
                     # codex review of 741f03fb: a plural and a digest word in parts are no digest word (KNOWN-GAPS)
                     "HASHES_FORGEJO_PAT", "SHA_256_SUM_FORGEJO_PAT"):
            self.assert_name_masked(name, tok)

    def test_a_hash_word_outside_the_name_refuses_nothing(self):
        """Gate B review of 7b08284a: a hash word before the name but not in it, and a refused name before a real one
        on the same line, keep the token masked."""
        tok = access_token(2620)
        for text in (f"verified the sha256 sum; FORGEJO_PAT={tok}\n", f"HASH_OF_FORGEJO_PAT=abc FORGEJO_PAT={tok}\n",
                     f"fp: 1\nFORGEJO_PAT={tok}\n", f"sha256 FORGEJO_PAT={tok}\n", f"md5;FORGEJO_PAT={tok}\n"):
            for channel in CHANNELS:
                with self.subTest(text=text[:24], channel=channel):
                    self.assertIn(tok, [m.value for m in detect.scan(text, channel=channel)])
                    self.assertIn(tok, [m.value for m in detect.findings(text, channel=channel)])
                    got = leaves.findings_by_leaf(detect.Detector(), {"note": text}, channel, "json")
                    self.assertIn(tok, [m.value for _l, m in got])

    def test_each_digest_word_refuses_the_name(self):
        """Gate B review of 7b08284a: one refusal test for each kind of digest word, and the sum words."""
        sha = access_token(2621)
        for name in ("DIGEST_FORGEJO_PAT", "CHECKSUM_FORGEJO_PAT", "FINGERPRINT_FORGEJO_PAT", "md5of_FORGEJO_PAT",
                     "MD5SUM_FORGEJO_PAT", "SHA1SUM_FORGEJO_PAT", "sha256.forgejo.pat", "fingerprintOf_FORGEJO_PAT",
                     # Gate B review of 8f1a40ad: each length, the sum words and sha_256
                     "SHA224_FORGEJO_PAT", "sha384_FORGEJO_PAT", "SHA_256_FORGEJO_PAT", "sha224sum_FORGEJO_PAT",
                     "md5sum_FORGEJO_PAT", "SHA-512_FORGEJO_PAT",
                     "SHA512_OF_GITEA_PAT"):
            # SHA512_OF_GITEA_TOKEN: a hit of the generic keyword rules, as on 8d845f94
            self.assert_name_clear(name, sha)

    def test_a_disguised_field_name_is_read_in_the_tool_channel(self):
        """Gate B review of 7b08284a: last_field needed an ASCII name, so FORGE<U+200B>JO_PAT was no name at fields= and
        findings_by_leaf, while the tool channel reads the text FORGE<U+200B>JO_PAT=<token>."""
        tok = access_token(2622)
        name = "FORGE\u200bJO_PAT"
        fields = ((0, 40, ("env", name)),)
        self.assertEqual([m.value for m in detect.findings(tok, channel="tool", fields=fields)], [tok])
        for layout in ("lines", "json"):
            got = leaves.findings_by_leaf(detect.Detector(), {name: tok}, "tool", layout)
            self.assertEqual([m.value for _l, m in got], [tok], layout)
        # as the text in the prompt channel; and the prompt channel runs no scan for such a field
        self.assertEqual(detect.findings(tok, channel="prompt", fields=fields), [])
        self.assertEqual(late_rules._named(tok, [(0, 40, name)], "prompt"), [])

    def test_a_hash_name_in_another_line_refuses_nothing(self):
        """codex review of 7b08284a: the exclusion read the last provider name of the original text, which belonged
        to another assignment; it is a part of the rule now, read where the rule reads."""
        tok = access_token(2617)
        text = f"HASH_OF_FORGEJO_PAT=abc\nFORGE\u200bJO_PAT={tok}\n"
        self.assertEqual([m.value for m in detect.scan(text, channel="tool")], [tok])
        self.assertEqual([m.value for m in detect.findings(text, channel="tool")], [tok])

    def test_a_word_before_pat_or_token_keeps_the_name(self):
        """codex review of 241d2f03: public names the scope of a token there (masked on 6f8b7fad, clear on
        f49dc468). No word before token, secret, access or pat is refused; before key only public and pub."""
        tok = access_token(2613)
        for name in ("FORGEJO_PUBLIC_PAT", "FORGEJO_PUBLIC_REPO_PAT", "GITEA_PUBLIC_PAT", "GITEA_PUBLIC_REPO_PAT",
                     "forgejoPublicToken", "HASHICORP_FORGEJO_PAT", "SHAPE_FORGEJO_PAT", "NATASHA_FORGEJO_PAT",
                     "FORGEJO_PUBKEY_PAT",
                     # Gate B round 4 on 241d2f03: each word that 241d2f03 refused, separated and camel
                     "FORGEJO_HASH_PAT", "GITEA_COMMIT_PAT", "FORGEJO_ID_PAT", "FORGEJO_SHA1_PAT", "codeberg_rev_pat",
                     "FORGEJO_DIGEST_PAT", "giteaHashPat", "ForgejoCommitPat", "FORGEJO_FP_PAT", "forgejo_ref_pat",
                     "FORGEJO_FINGERPRINT_PAT", "FORGEJO_SHA256_PAT",
                     # and words that start with one of them
                     "FORGEJO_PUBLISH_PAT", "FORGEJO_SHARED_PAT", "GITEA_IDENTITY_PAT", "FORGEJO_REFRESH_PAT",
                     "FORGEJO_COMMITTER_PAT", "FORGEJO_REVIEW_PAT", "FORGEJO_IDP_PAT", "forgejoPublishPat",
                     "giteaIdentityPat", "forgejoRefreshPat", "giteaReviewPat", "forgejoCommitterPat",
                     "giteaReferencePat"):
            fields = ((0, 40, ("cfg", name)),)
            for channel in CHANNELS:
                with self.subTest(name=name, channel=channel):
                    self.assertIn(("gitea-access-token-label", tok),
                                  [(m.kind, m.value) for m in detect.scan(f"{name}={tok}\n", channel=channel)])
                    self.assertEqual([m.value for m in detect.findings(tok, channel=channel, fields=fields)], [tok])
                    for layout in ("lines", "json"):
                        got = leaves.findings_by_leaf(detect.Detector(), {name: tok}, channel, layout)
                        self.assertEqual([m.value for _l, m in got], [tok])

    def test_a_commit_id_stays_text(self):
        sha = access_token(2586)
        for text in (
            f"commit {sha}\nAuthor: A Dev <dev@example.com>\n\n    fix the token refresh\n",
            f"{sha} refs/heads/main\n", f"HEAD is now at {sha[:7]} fix\n{sha}\n",
            f'"resolved": "git+https://git.example.com/a/b.git#{sha}",\n',
            f'source = "git+https://codeberg.org/a/b?rev=main#{sha}"\n',
            f"https://codeberg.org/forgejo/forgejo/commit/{sha}",
            f"CI_COMMIT_SHA={sha}\n", f"GITHUB_SHA={sha}\n", f"FORGEJO_SHA={sha}\n",
            f'{{"sha": "{sha}", "url": "https://git.example.com/api/v1/repos/a/b/git/commits/{sha}"}}',
            f'{{"sha1": "{sha}", "size": 1204}}', f"gitea_path={sha}\n", f"GITEA_COMMIT={sha}\n",
            f"forgejo_version: {sha}\n", f"Merge branch 'token-refresh' into main\n{sha}\n",
        ):
            self.assert_clear(text, sha)
        # Gitea writes the token in lower case: an upper-case value in the API shape is no token
        self.assert_clear(f'"sha1":"{sha.upper()}","token_last_eight":"1"\n', sha.upper())

    def test_a_key_name_with_a_wide_separator_is_masked(self):
        """codex review of 7b08284a: generic-api-key does not read these separators; 241d2f03 masked them."""
        tok = access_token(2618)
        for name in ("FORGEJO_KEY", "CODEBERG_KEY", "forgejoKey", "FORGEJO_DEPLOY_KEY", "FORGEJO_REPUBLIC_KEY"):
            for sep in (" " * 6 + "=" + " " * 12, "\\n=\\n", '\\n:\\n\\"', "\t\t:=\t"):
                text = f"{name}{sep}{tok}\n"
                for channel in CHANNELS:
                    with self.subTest(name=name, sep=sep, channel=channel):
                        self.assertIn(tok, [m.value for m in detect.scan(text, channel=channel)])

    def test_a_key_name_in_more_forms_is_masked(self):
        """Gate B review of 7b08284a: forms that 241d2f03 masked and 7b08284a left clear."""
        tok = access_token(2619)
        for text in (f"FORGEJO_KEY={tok}, next\n", f"(FORGEJO_KEY: {tok})\n", f"FORGEJO_KEY={tok}&x=1\n",
                     f"FORGEJO_KEY={tok}!\n", f'{{\\"FORGEJO_KEY\\":\\"{tok}\\"}}',
                     f'{{\\\\\\"FORGEJO_KEY\\\\\\":\\\\\\"{tok}\\\\\\"}}', f"FORGEJO_KEY:\n      {tok}\n",
                     f"FORGEJO_KEY:\\t {tok}\n"):
            for channel in CHANNELS:
                with self.subTest(text=text, channel=channel):
                    self.assertIn(tok, [m.value for m in detect.scan(text, channel=channel)])
        for channel in CHANNELS:
            got = leaves.findings_by_leaf(detect.Detector(), {"env": f'FORGEJO_KEY="{tok}"'}, channel, "json")
            self.assertIn(tok, [m.value for _l, m in got], channel)

    def test_a_gpg_or_signing_key_name_is_a_hit_of_generic_api_key(self):
        """Gate B review of 6f8b7fad, codex review of 241d2f03: generic-api-key masks these names, on 8d845f94 as here,
        before the label rule."""
        sha = access_token(2611)
        for name in ("giteaGpgKey", "giteaSigningKey", "FORGEJO_SIGN_KEY", "FORGEJO_GPG_KEY"):
            fields = ((0, 40, ("cfg", name)),)
            for channel in CHANNELS:
                with self.subTest(name=name, channel=channel):
                    for text in (f"{name}={sha}\n", json.dumps({name: sha})):
                        kinds = [m.kind for m in detect.scan(text, channel=channel)]
                        self.assertIn("generic-api-key", kinds)
                        self.assertNotIn("gitea-access-token-label", kinds)
                    kinds = [m.kind for m in detect.findings(sha, channel=channel, fields=fields)]
                    for layout in ("lines", "json"):
                        kinds += [m.kind for _l, m in leaves.findings_by_leaf(detect.Detector(), {name: sha}, channel,
                                                                              layout)]
                    self.assertNotIn("gitea-access-token-label", kinds)

    def test_a_label_that_names_a_revision_is_no_token_label(self):
        """codex review of 80ea292c: the extended label took these words and masked the commit id."""
        sha = access_token(2587)
        for label in ("FORGEJO_ACCESSIBILITY_SHA", "CODEBERG_KEYBOARD_REV", "FORGEJO_PAT_COMMIT_SHA", "forgejo-pat-rev",
                      "forgejo_commit", "FORGEJO_REF", "codeberg_patch", "gitea_pat_sha", "notgitea_pat",
                      "GITEA_PAT_HOME", "FORGEJO_MONKEY", "FORGEJO_COMPAT", "FORGEJO_COMMIT_COMPAT", "ForgejoCompat",
                      "forgejo_turkey", "GITEA_SPAT", "GITEAX_PAT",
                      "FORGEJO_PUBKEY", "FORGEJO_HOTKEY", "forgejomonkey_pat", "GITEAHOST_PAT"):
            # forgejo_token_sha, CODEBERG_KEY_DIGEST, FORGEJO_ACCESS_REV, codebergish_key and forgejo2_token: generic
            # label hits on 8d845f94 too
            for text in (f"{label}={sha}\n", f'{label}: "{sha}"\n', f"https://example.com/?{label}={sha}&a=1"):
                self.assert_clear(text, sha)

    def test_the_context_of_the_two_shapes_must_be_whole(self):
        """codex review of 80ea292c: the admin line wants a start of a word, the API answer the field and its colon."""
        sha = access_token(2588)
        for text in (f"xAccess token was successfully created: {sha}\n",
                     f'"sha1":"{sha}","token_last_eight"\n', f'"sha1":"{sha}","token_last_eight_x":"1"\n',
                     f'"sha1":"{sha}"\n"note": "token_last_eight"\n',
                     f'"sha1":"{sha}" "token_last_eight":"1"\n', f'"sha2":"{sha}","token_last_eight":"1"\n',
                     f'"sha1x":"{sha}","token_last_eight":"1"\n',
                     f"Access token was successfully created: {sha}abc\n",
                     f"Access token was successfully created: {sha}0f\n"):
            self.assert_clear(text, sha)


class ScanCostTests(unittest.TestCase):
    def test_white_space_between_the_api_fields_scans_in_linear_time(self):
        """codex review of 80ea292c: two runs of blanks around an optional part took 492 ms at 8,000 spaces."""
        tok = access_token(2589)
        for gap in (" ", "\t", "\\n", "\r\n"):
            with self.subTest(gap=repr(gap)):
                assert_linear(self, lambda text: detect.scan(text, channel="tool"),
                              lambda n, g=gap: f'{{"sha1":"{tok}",' + g * n + '"x":1,"token_last_eight":"1"}', 8000)
                assert_linear(self, lambda text: detect.scan(text, channel="tool"),
                              lambda n, g=gap: '{"sha1"' + g * n + ': "x","token_last_eight":1}', 8000)
                assert_linear(self, lambda text: detect.scan(text, channel="tool"),
                              lambda n, g=gap: "FORGEJO_PAT" + g * n + "= x", 8000)

    def test_repeated_starts_of_the_label_rule_scan_in_linear_time(self):
        for unit in ("forgejo_", "forgejo_access_", "codeberg-key ", "gitea.x."):
            with self.subTest(unit=unit):
                assert_linear(self, lambda text: detect.scan(text, channel="tool"),
                              lambda n, u=unit: u * n + "=x", 8000)


class KeywordStartTests(unittest.TestCase):
    """gitea-access-token-label and gitea-access-token-created open with look-behinds and then their keyword, so `re`
    tried each place of a text (0.44 s on 1 MB for the label rule, #67). They are tried only where the keyword search
    matches (core._at_keywords): the same matches as finditer over the whole text, at any length."""
    IDS = ("gitea-access-token-label", "gitea-access-token-created")

    def rules(self):
        from maisecrets.detection import core
        got = {r.id: r for r in core.rules() if r.id in self.IDS}
        self.assertEqual(set(got), set(self.IDS), "each audited rule is loaded")
        return got

    @staticmethod
    def found(it):
        return [(m.span(), m.groups()) for m in it]

    def test_the_rules_are_tried_only_where_their_keyword_stands(self):
        import dataclasses
        from maisecrets.detection import core
        tok = access_token(670)
        unit = {"gitea-access-token-label": ("x forgejo_monkey y GITEA-PAT: %s . codeberg\n" % tok, 3),
                "gitea-access-token-created": ("Access token was successfully created: %s\n" % tok, 1)}
        for rid, rule in self.rules().items():
            text, per = unit[rid]
            reps = core._KEYWORD_START_TRIES // 3   # under the turn to finditer
            text = text * reps

            class Spy(core._Lazy):   # counts each place tried; a scan of the whole text fails
                tried = []

                def _for(self, t):
                    rx = core._Lazy._for(self, t)

                    class Rx:
                        def match(_s, t, pos):
                            Spy.tried.append(pos)
                            return rx.match(t, pos)

                        def finditer(_s, t):
                            raise AssertionError("tried at every place")
                    return Rx()
            spy = dataclasses.replace(rule, regex=Spy(rule.regex.pattern))
            with self.subTest(rule=rid):
                got = self.found(core._matches(spy, text, "tool"))
                self.assertEqual(got, self.found(rule.regex._get().finditer(text)))
                self.assertTrue(got)
                self.assertEqual(len(Spy.tried), per * reps)   # once per keyword: never at the other places

    def test_the_keyword_places_find_what_finditer_finds(self):
        from maisecrets.detection import core
        rules = self.rules()
        r = random.Random(67)
        names = ("forgejo", "codeberg", "gitea", "FORGEJO", "GiTeA", "g\u0130tea", "g\u0131tea", "xgitea", "gitea2")
        heads = ("", "MY_", "sha256_", "SHA_OF_", "fp_", "hash.", "_", "-", "\u00e9_", "a.")
        # _gitea, Codeberg: a keyword inside a match, where no next try may start
        mids = ("", "_PUBLIC", "Pub", "Public", "_api", "_x_y", "Api", "_gitea", "Codeberg", "_forgejo_x")
        tails = ("_TOKEN", "_PAT", "_KEY", "Key", "Token", "PubKey", "_MONKEY", "_COMPAT", "_pubkey", "Secret", "")
        seps = ("=", ": ", ":=", "=>", '":"', '\\":\\"', "\\n:", "\r\n=\r\n", ",", "\n:\n", " ", "||", "?=")
        ends = ("", '"', "'", " ", "\r\n", ".", ". ", ",x", ";", "\\n", ")")
        hits = collections.Counter()
        for i in range(4000):
            parts = []
            for _ in range(r.randint(0, 6)):
                k = r.random()
                if k < 0.7:
                    val = access_token(i * 10 + len(parts))[:r.choice((40, 40, 39))]
                    parts.append(r.choice(heads) + r.choice(names) + r.choice(mids) + r.choice(tails)
                                 + r.choice(seps) + r.choice(("", '"', "\\\"")) + val + r.choice(ends))
                elif k < 0.85:
                    parts.append("Access token was successfully created: " + access_token(i) + r.choice(ends))
                else:
                    parts.append(r.choice(("x", "the gitea", "forgejo.org", "\n", " ", "token")) * r.randint(1, 3))
            text = r.choice(("", " ", "\n", "\r\n")).join(parts)
            if r.random() < 0.2:
                text = json.dumps(text)
            if r.random() < 0.05:
                text = "." * 5000 + text   # a long text too
            for rid, rule in rules.items():
                want = self.found(rule.regex._get().finditer(text))
                self.assertEqual(self.found(core._matches(rule, text, "tool")), want, (rid, text[:200]))
                hits[rid] += len(want)
        for rid in self.IDS:   # each rule on its own
            self.assertGreater(hits[rid], 500, (rid, hits))

    def test_a_text_dense_with_keywords_turns_to_finditer_and_finds_the_same(self):
        # one Python step per keyword cost more than finditer on "gitea" * N (Gate A and B of #67): after
        # _KEYWORD_START_TRIES keywords the rest is finditer from the same place
        import dataclasses
        from maisecrets.detection import core
        cap = core._KEYWORD_START_TRIES
        tok = access_token(671)
        unit = {"gitea-access-token-label": "x gitea GITEA_TOKEN=%s y forgejo " % tok,
                "gitea-access-token-created": "Access token was successfully created: %s gitea " % tok}
        dense = {"gitea-access-token-label": "gitea",
                 "gitea-access-token-created": "Access token was successfully created: x "}
        for rid, rule in self.rules().items():
            for n in (cap // 3 - 1, cap // 3, cap // 3 + 1, cap, 3 * cap):
                text = unit[rid] * n + dense[rid] * cap + unit[rid] * 3
                want = self.found(rule.regex._get().finditer(text))
                self.assertGreater(len(want), n, (rid, n))
                self.assertEqual(self.found(core._matches(rule, text, "tool")), want, (rid, n))
            # the turn falls next to a match: the next one starts where the last try ended
            glued = {"gitea-access-token-label": "GITEA_TOKEN=%s " % tok,
                     "gitea-access-token-created": "Access token was successfully created: %s " % tok}
            for n in (cap - 2, cap - 1, cap):
                text = dense[rid] * n + " " + glued[rid] * 4
                want = self.found(rule.regex._get().finditer(text))
                self.assertEqual(len(want), 4, (rid, n))
                self.assertEqual(self.found(core._matches(rule, text, "tool")), want, (rid, n))
            tried = []

            class Spy(core._Lazy):   # counts the keyword places tried before the turn to finditer
                def _for(self, t):
                    rx = core._Lazy._for(self, t)

                    class Rx:
                        def match(_s, t, pos):
                            tried.append(pos)
                            return rx.match(t, pos)

                        def finditer(_s, t, pos):
                            tried.append("finditer")
                            return rx.finditer(t, pos)
                    return Rx()
            spy = dataclasses.replace(rule, regex=Spy(rule.regex.pattern))
            list(core._matches(spy, dense[rid] * (4 * cap), "tool"))
            self.assertEqual(len(tried), cap + 1, rid)
            self.assertEqual(tried[-1], "finditer", rid)
            # keywords further apart keep the keyword path, at any count: a large text that names them often
            tried.clear()
            gap = core._KEYWORD_START_GAP
            sparse = (unit[rid] + "." * gap * 3) * (4 * cap)
            got = self.found(core._matches(spy, sparse, "tool"))
            self.assertNotIn("finditer", tried, rid)
            self.assertGreaterEqual(len(tried), 4 * cap, rid)
            self.assertEqual(got, self.found(rule.regex._get().finditer(sparse)), rid)

    def test_a_changed_pattern_or_a_rule_of_your_own_takes_the_whole_text(self):
        import dataclasses
        import re
        from maisecrets.detection import core
        for rule in self.rules().values():
            with self.subTest(rule=rule.id):
                self.assertIsNotNone(core._keyword_start(rule), "the audited pattern changed: audit it again")
                changed = dataclasses.replace(rule, regex=core._Lazy(rule.regex.pattern + "|zz"))
                self.assertIsNone(core._keyword_start(changed))
                compiled = dataclasses.replace(rule, regex=re.compile(rule.regex.pattern))
                self.assertIsNone(core._keyword_start(compiled))
                flagged = dataclasses.replace(rule, regex=core._Lazy(rule.regex.pattern, re.IGNORECASE))
                self.assertIsNone(core._keyword_start(flagged))


if __name__ == "__main__":
    unittest.main()
