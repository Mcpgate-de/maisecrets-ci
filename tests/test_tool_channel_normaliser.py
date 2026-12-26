"""The tool channel also looks through terminal and encoding disguises: an ANSI colour code or a zero-width character
inside a token, HTML entities, fullwidth letters, and a base64 or hex run that encodes text with a value in it. A hit
redacts the original span, hidden characters included; a value inside a decoded run takes the whole run. A typed
prompt keeps its decisions.

Adapted from a public fork of maisecrets (Apache-2.0, see NOTICE).

Run: python3 -m unittest tests.test_tool_channel_normaliser -v
Every value is built at run time from parts, so no literal sits in the tree and the tree scan stays clean.
"""
from __future__ import annotations

import base64
import collections
import contextlib
import gzip
import json
import os
import random
import re
import string
import struct
import sys
import unittest
import zlib
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import detect, normalise  # noqa: E402
from maisecrets.detection import late_rules, leaves  # noqa: E402

RNG = random.Random(4)
TOKEN = "gh" + "p_" + "".join(RNG.choice(string.ascii_letters + string.digits) for _ in range(36))
PASSWORD = "Qz8" + "".join(RNG.choice(string.ascii_letters + string.digits) for _ in range(13))
ZW = "​"
ESC = "\x1b"


def b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def gz(data: bytes, mtime: int = 0) -> bytes:
    """gzip with a fixed header time and level (#249): gzip.compress before Python 3.14 writes the clock into the
    header, and in about 1 % of the seconds the base64 of that header holds the start of a DER key
    (late_rules.hinted). The late rules then scan the string a second time, and the result's gzip pool pays each run
    twice (#250). Python 3.15 changed the default level from 9 to 6."""
    return gzip.compress(data, 9, mtime=mtime)


# the gzip runs of the masked-key test, frozen (#249): another zlib (zlib-ng, another level) gives other bytes, whose
# base64 can hold the hint of the late rules. The test decodes them back to their text
FROZEN_BLOB = (
    "H4sIAAAAAAAC/+3BMQEAAADCoErrn84aHkABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAwJ8BXaGPP+AoAQA="
)
FROZEN_KEY = (
    "H4sIAAAAAAAC/+3Wu04CURSF4Z6nOC9AMnvvcwYwsTHxQkygwZqoDBcVhBnAy9MbS8u/sFvJalf1Nb9XXvfN+j5KVl1Uv0vjyc00tc3h1HTH1D"
    "XtuVmkzS6Zp23X878Howenh6CHTA+FHmp6GNDDkB5G8GBU2qi0UWmj0kaljUoblTYqbVTaqLRTaafSTqWdSjuVdirtVNqptFNpp9JBpYNKB5UO"
    "Kh1UOqh0UOmg0kGlg0pnKp2pdKbSmUpnKp2pdKbSmUpnKp2pdKHShUoXKl2odKHShUoXKl2odKHShUqrvdXeam+1t9pb7a32VnurvdXeam+1t9"
    "pb7a32VnurvdXeam+1t9pb7a32VnurvdXeam+1t9pb7f0/7X07nt09XM1n0/vryeVqvZ8/7qrFIVbH+uVjtP1+3vuyK5vz8O3r6d2aNq9Pg9fP"
    "3g9WoAmiUioAAA=="
)


def spans(text: str, channel: str = "tool") -> list[tuple[str, str]]:
    return [(m.type, text[m.start:m.end]) for m in detect.scan(text, channel=channel)]


class DisguiseTests(unittest.TestCase):
    def test_each_disguise_hides_a_token_from_the_raw_scan_but_not_from_the_tool_channel(self):
        cases = {
            "zero-width": TOKEN[:10] + ZW + TOKEN[10:],
            "ansi": TOKEN[:10] + ESC + "[31m" + TOKEN[10:] + ESC + "[0m",
            "entity": "".join("&#%d;" % ord(c) if i < 4 else c for i, c in enumerate(TOKEN)),
            "fullwidth": "".join(chr(ord(c) + 0xFEE0) for c in TOKEN),
            "hex": TOKEN.encode().hex(),
            "zero-width as an entity": TOKEN[:12] + "&#8203;" + TOKEN[12:],
            "soft hyphen as an entity": TOKEN[:12] + "&shy;" + TOKEN[12:],
            "ansi as an entity": TOKEN[:12] + "&#27;[1m" + TOKEN[12:],
        }
        for name, disguised in cases.items():
            with self.subTest(name=name):
                text = f"token {disguised} end"
                self.assertEqual(spans(text, "prompt"), [], "a typed prompt keeps its decision")
                got = spans(text)
                self.assertEqual(len(got), 1, got)
                self.assertEqual(got[0][0], "SECRET")
                # the span is the original text: the hidden characters go with the value
                self.assertTrue(got[0][1].startswith(disguised[:4]), name)
                self.assertNotIn(got[0][1], ("token", "end"))
                self.assertIn(got[0][1].rstrip(ESC + "[0m"), disguised)

    def test_a_value_in_a_base64_run_takes_the_whole_run(self):
        for name, plain in (("url", f"postgres://app:{PASSWORD}@db.example.com/app"),
                            ("label", f"password={PASSWORD}\nuser=app\n")):
            with self.subTest(name=name):
                run = b64(plain)
                text = f"data:\n  config: {run}\n"
                self.assertEqual(spans(text, "prompt"), [])
                self.assertEqual(spans(text), [("SECRET", run)])

    def test_gzip_inside_base64_is_opened(self):
        run = base64.b64encode(gz(f"password={PASSWORD}\n".encode())).decode()
        self.assertEqual(spans(f"blob: {run}"), [("SECRET", run)])

    def test_a_disguised_value_far_down_a_long_output_is_found(self):
        lines = [f"10:00:{i % 60:02d} INFO request {i} ok" for i in range(2000)]
        lines[1500] = f"10:25:00 INFO token {TOKEN[:12]}{ZW}{TOKEN[12:]}"
        got = spans("\n".join(lines))
        self.assertEqual([t for t, _ in got], ["SECRET"])

    def test_a_context_word_lines_away_still_counts_for_a_disguised_value(self):
        # a card number needs a card word within 80 characters; the word stands two short lines above (Gate A)
        body = "4929" + "".join(RNG.choice(string.digits) for _ in range(11))
        total = 0
        for i, ch in enumerate(reversed(body)):
            d = int(ch)
            if i % 2 == 0:
                d = d * 2 - 9 if d * 2 > 9 else d * 2
            total += d
        card = body + str((10 - total % 10) % 10)
        grouped = " ".join(card[i:i + 4] for i in range(0, 16, 4))
        disguised = grouped[:6] + ESC + "[31m" + grouped[6:] + ESC + "[0m"
        text = "card\nx\n" + disguised + "\n"
        self.assertEqual(spans("card\nx\n" + grouped + "\n"), [("CARD", grouped)], "the raw text")
        self.assertEqual([t for t, _ in spans(text)], ["CARD"])
        # a line that held only ANSI codes pushed the word out of reach of the raw scan (Gate A, round 2)
        for gap in ("card\n" + (ESC + "[31m") * 20 + "\n", "card " + (ESC + "[31m") * 20 + "\n"):
            with self.subTest(gap=len(gap)):
                self.assertEqual([t for t, _ in spans(gap + grouped + "\n")], ["CARD"])

    def test_a_rule_that_reads_lines_back_still_sees_its_label(self):
        # an AWS secret may follow its key id four lines of up to 400 characters later (Gate A, round 3)
        key_id = "AK" + "IA" + "".join(RNG.choice(string.ascii_uppercase + "234567") for _ in range(16))
        secret = "".join(RNG.choice(string.ascii_letters + string.digits + "/+") for _ in range(40))
        gap = ("x" * 380 + "\n") * 3   # longer than the old 512 characters of context, within the rule's reach
        plain = key_id + "\n" + gap + secret + "\n"
        disguised = key_id + "\n" + gap + secret[:20] + ZW + secret[20:] + "\n"
        want = [k for k, _ in spans(plain)]
        self.assertEqual(len(want), 2, want)
        self.assertEqual([k for k, _ in spans(disguised)], want)

    def test_text_without_a_value_stays_text(self):
        cases = {
            "encoded prose": "note: " + b64("the retry timeout of the client is 200 ms, see the docs"),
            "html": "<p>Tom &amp; Jerry &quot;quoted&quot; caf&eacute; &#169; 2026</p>\n" * 20,
            "coloured test run": (ESC + "[32mPASSED" + ESC + "[0m tests/test_auth.py::test_token_refresh\n") * 30,
            "zero-width prose": f"Bitte{ZW} lies{ZW} die Doku zum Retry.",
            "hex of prose": "payload " + "a short note about the retry timeout".encode().hex(),
            "fullwidth word": "".join(chr(ord(c) + 0xFEE0) for c in "Note: test only"),
        }
        for name, text in cases.items():
            with self.subTest(name=name):
                self.assertEqual(spans(text), [])

    def test_the_raw_hits_keep_their_spans(self):
        text = f"a {TOKEN} b {TOKEN[:10]}{ZW}{TOKEN[10:]} c"
        got = detect.scan(text, channel="tool")
        self.assertEqual([(m.start, m.end) for m in got],
                         [(2, 2 + len(TOKEN)), (5 + len(TOKEN), 5 + 2 * len(TOKEN) + 1)])


    def test_a_base64_service_account_key_right_after_key_equals_is_decoded_and_masked(self):
        """#113: an unquoted .env line KEY=<base64 of a service-account JSON> stayed in clear text. The run after
        `KEY=` never started (the "=" before it was refused), so the JSON was never decoded; generic-api-key took
        the value only by chance: its stop words match a long base64 run (21 of 40 seeds of this shape, 29 of 39
        generated RSA keys). With seed 101 the old pattern leaves every form below in clear text."""
        sa = service_account_json(random.Random(101))
        value = b64(sa)
        self.assertGreater(len(value), 3000, "the real shape: more than 3000 base64 characters")
        for prefix in ("KEY=", "KEY:=", "export KEY=", "GCP_KMS_CREDENTIALS=", "X="):
            with self.subTest(prefix=prefix):
                text = prefix + value + "\n"
                self.assertIn('"service_account"', normalise.normalise(text, ("decode",)).text,
                              "the run after the = is decoded")
                got = spans(text)
                self.assertEqual([t for t, v in got], ["SECRET"], [t for t, v in got])
                self.assertEqual(got[0][1], value, "the whole run is masked")

    def test_a_base64_key_after_many_env_tokens_is_still_decoded(self):
        """#113: each KEY=<token> line of an .env file is a run now. A token decodes to bytes that are no text; it must
        not spend the budget, or the base64 key after 64 such lines stays encoded."""
        value = b64(service_account_json(random.Random(101)))
        r = random.Random(7)
        alphabet = string.ascii_letters + string.digits
        tokens = [f"SVC_{i}_TOKEN=" + "".join(r.choice(alphabet) for _ in range(40))
                  for i in range(normalise.MAX_CANDIDATES + 6)]
        text = "\n".join(tokens + ["GCP_KMS_CREDENTIALS=" + value]) + "\n"
        self.assertIn('"service_account"', normalise.normalise(text, ("decode",)).text)
        self.assertIn(("SECRET", value), spans(text))

    def test_a_disguised_label_before_base64_keeps_its_mask(self):
        """#113, Gate B: in colour, with a zero-width character or with an entity for "=", only the cleaned copy shows
        AUTH=<base64>. The decode stage replaces the run there with its text, and the rule that took the encoding no
        longer matches. A copy without the decode stage keeps the value masked."""
        value = b64(f"svc-user:{PASSWORD}")
        forms = {"ansi": "AUTH=" + ESC + "[0m" + value + ESC + "[0m\n", "zero-width": "AUTH=" + ZW + value + "\n",
                 "entity": "AUTH&#61;" + value + "\n"}
        for name, text in forms.items():
            with self.subTest(form=name):
                a = text.index(value)
                covered = set()
                for f in detect.scan(text, channel="tool"):
                    covered |= set(range(f.start, f.end))
                self.assertTrue(all(i in covered for i in range(a, a + len(value.rstrip("=")))), name)

    def test_an_ordinary_key_equals_line_gets_no_new_finding(self):
        """The run after `KEY=` decodes only what is base64 of text; ordinary values stay text (#113)."""
        values = ("true", "8080", "production", "https://example.com/api/v1/items", "/var/lib/app/data",
                  "Europe/Berlin", "com_example_feature_flag_enabled", "0123456789abcdef0123456789abcdef",
                  "550e8400-e29b-41d4-a716-446655440000", b64("hello world, this is a plain sentence"))
        for v in values:
            for form in ("APP_SETTING={v}", "export APP_SETTING={v}", "APP_SETTING:={v}"):
                with self.subTest(form=form, value=v):
                    self.assertEqual(spans(form.format(v=v)), [])


def service_account_json(r: random.Random) -> str:
    """A service-account key file of the real key set, with a generated PKCS#8 body of a 2048-bit RSA key's size."""
    dashes, kind = "-" * 5, "PRIVATE KEY"
    body = base64.b64encode(b"\x30\x82\x04\xbc" + bytes(r.randrange(256) for _ in range(1212))).decode()
    pem = "".join([dashes, "BEGIN ", kind, dashes, "\n", "\n".join(body[i:i + 64] for i in range(0, len(body), 64)),
                   "\n", dashes, "END ", kind, dashes, "\n"])
    project = "test-project-" + "".join(r.choice(string.digits) for _ in range(6))
    email = f"svc-test@{project}.iam.gserviceaccount.com"
    fields = {"type": "service" + "_account", "project_id": project,
              "private_key_id": "".join(r.choice("0123456789abcdef") for _ in range(40)), "private" + "_key": pem,
              "client_email": email, "client_id": "".join(r.choice(string.digits) for _ in range(21)),
              "auth_uri": "https://accounts.google.com/o/oauth2/auth", "token_uri": "https://oauth2.googleapis.com/token",
              "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
              "client_x509_cert_url": "https://www.googleapis.com/robot/v1/metadata/x509/" + email.replace("@", "%40")}
    import json
    return json.dumps(fields, indent=2) + "\n"


class RecordGzipPoolTests(unittest.TestCase):
    """#116: a record scan (leaves.findings_by_leaf) decodes each record with its own Budget, so a gzip run in base64
    expanded to MAX_DECODED in each record (100 records of 140 characters: 5.5 s of CPU, KEY=<run>: 10.4 s). The gzip
    output above GZIP_OWN per encoded character now comes from one pool per call; plain base64 shares nothing."""

    BOMB = base64.b64encode(gz(b"a" * 70000)).decode()

    def setUp(self):
        from maisecrets.detection import Active, Detector
        self.detector = Detector(regions=Active(regions=("generic", "de"), languages=("en", "de"), source="pool test"))

    def _inflated(self, obj) -> tuple:
        """The bytes every gzip inflate of one record scan made (also those of a broken stream or a refused output),
        the number of inflates, and the findings. An inflate is one that the pool charges, also one that zlib's memo
        answers (#250: the same run in every record is unpacked by zlib once)."""
        got = []
        real = normalise._inflate_once

        def spy(*a):
            out = real(*a)
            got.append(out[1])
            return out
        with mock.patch.object(normalise, "_inflate_once", spy):
            found = leaves.findings_by_leaf(self.detector, obj, channel="tool")
        return sum(got), len(got), found

    def test_a_record_scan_inflates_its_gzip_runs_from_one_pool(self):
        alone, _n, _f = self._inflated({"f": self.BOMB})
        self.assertGreaterEqual(alone, 60000, "premise: one text inflates the run to its own MAX_DECODED")
        for form in ("{}", "KEY={}", "KEY=" + ESC + "[0m{}" + ESC + "[0m"):
            with self.subTest(form=form):
                obj = [{"f": form.format(self.BOMB)} for _ in range(100)]
                total, calls, _found = self._inflated(obj)
                # once per record: the second copy of a coloured line (decodes) does not inflate the run again
                self.assertEqual(calls, 100, "premise: each record opens its run once")
                chars = sum(len(r["f"]) for r in obj)
                self.assertLessEqual(total, 65_536 + 4 * chars, "the stated bound, in numbers")
        with normalise.one_gzip_pool():   # a nested pool: the outer one holds
            with normalise.one_gzip_pool():
                normalise.normalise(self.BOMB + " " + self.BOMB, ("decode",))
            self.assertLess(len(normalise.normalise(self.BOMB, ("decode",)).text), 10_000,
                            "the inner pool did not refill the outer one")

    def test_a_run_after_an_authorization_label_inflates_once_per_record(self):
        # #243: the late scan of auth-scheme-any-case runs when a text holds the word authorization; its copy runs no
        # decode stage, so each record still opens its gzip run once, as before the rule
        # Gate B: also the value of an Authorization key, and the pool bound of one call holds there too
        for key, form in (("f", "Authorization: x\nKEY=" + ESC + "[0m{}" + ESC + "[0m"),
                          ("f", "authorization: bearer KEY={}"), ("Authorization", ESC + "[0m{}" + ESC + "[0m"),
                          ("Authorization", "&amp; {}")):
            with self.subTest(key=key, form=form):
                obj = [{key: form.format(self.BOMB)} for _ in range(100)]
                total, calls, _found = self._inflated(obj)
                self.assertEqual(calls, 100)
                self.assertLessEqual(total, 65_536 + 4 * sum(len(r[key]) for r in obj), "the stated bound, in numbers")

    def test_a_gzip_run_that_takes_the_last_candidate_is_not_inflated(self):
        """63 gzip runs take the gzip candidates of a record (#264: gzip has candidates of its own); the gzip run then
        takes the last for its bytes. It must not be inflated (it is a cut), or each record inflates with no candidate
        left. The count is zlib's own output, not the charge the code reports. Each record has a run of its own: zlib's
        memo unpacks equal runs once (#250), so the 63 small runs count once."""
        texts = " ".join([base64.b64encode(gz(b"abcdefghijklmnopqr")).decode()] * (normalise.MAX_CANDIDATES - 1))
        bombs = [base64.b64encode(gz(b"a" * 70000 + str(i).encode())).decode() for i in range(100)]
        cases = {"last": [{"f": texts + " " + bomb} for bomb in bombs],
                 "plain": [{"f": bomb} for bomb in bombs]}
        real = normalise.zlib.decompressobj
        for name, obj in cases.items():
            made = []

            class Counted:
                def __init__(self, *a):
                    self._d = real(*a)

                def decompress(self, *a):
                    got = self._d.decompress(*a)
                    made.append(len(got))
                    return got

                def __getattr__(self, attr):
                    return getattr(self._d, attr)
            with self.subTest(case=name), mock.patch.object(normalise.zlib, "decompressobj", Counted):
                leaves.findings_by_leaf(self.detector, obj, channel="tool")
                if name == "plain":
                    self.assertGreater(sum(made), 60_000, "premise: the counter sees the inflate")
                else:
                    self.assertLess(sum(made), 1000, "a gzip run that takes the last candidate is not inflated")
                self.assertLessEqual(sum(made), 65_536 + 4 * sum(len(r["f"]) for r in obj))

    def test_an_earlier_gzip_string_of_a_tool_result_hides_no_later_gzip_key_in_the_hook(self):
        """The result hook scans each string with its own budget and no shared pool (Gate B, round 2): a pool there let
        one ordinary gzip blob of 332 characters hide a compressed token in a later string of the same result. The
        hook cost of many gzip strings is #119."""
        from maisecrets import hooks
        token = "gh" + "p_" + "".join("abcdefghijklmnopqrstuvwxyz0123456789"[(i * 7) % 36] for i in range(36))
        log = "".join(f"2026-11-29 10:{i % 60:02d}:00 INFO request served in 12 ms\n" for i in range(220))
        key = base64.b64encode(gz((log + f"GITHUB_TOKEN={token}\n").encode())).decode()
        blob = base64.b64encode(gz(b"0" * 76000)).decode()
        self.assertGreater(len(log) // len(key), normalise.GZIP_OWN, "premise: the log compresses more than 4:1")
        payload = {"session_id": "s-gzip-hook", "hook_event_name": "PostToolUse", "tool_name": "mcp__x__list",
                   "tool_use_id": "t-gzip-hook", "tool_input": {}, "tool_response": {"items": [blob, key]}}
        out = json.dumps(hooks.post_tool(payload))
        self.assertIn("updatedToolOutput", out, "the key string is masked")
        self.assertNotIn(key[:40], out)

    def test_a_gzip_run_with_a_broken_trailer_pays_the_pool(self):
        """zlib checks the trailer after the inflate: a run whose check fails did the work and must pay for it, or each
        record inflates up to MAX_DECODED again (#116, Gate A)."""
        raw = bytearray(gz(b"a" * 60000))
        raw[-8] ^= 0xFF   # the CRC-32 of the trailer
        run = base64.b64encode(bytes(raw)).decode()
        self.assertIsNone(normalise.decode_run(run), "premise: the broken run decodes to nothing")
        with normalise.one_gzip_pool():
            normalise.normalise(run, ("decode",))
            left = normalise._POOL.get()[0]
        self.assertLessEqual(left, normalise.MAX_DECODED - (60000 - normalise.GZIP_OWN * len(run)))
        broken = base64.b64encode(bytes(gz(b"x")[:10]) + b"\xff" * 22).decode()   # breaks in its first block
        with normalise.one_gzip_pool():
            normalise.normalise(broken, ("decode",))
            self.assertGreaterEqual(normalise._POOL.get()[0], normalise.MAX_DECODED - (normalise._PIECE + 1) * 1032,
                                    "a stream that breaks at once pays one piece, not the whole pool")

    def test_a_record_that_empties_the_pool_keeps_no_key_of_a_later_record_from_being_decoded(self):
        """An attacker who writes the first records spends the whole pool. A key in a later record is still decoded:
        plain base64 takes nothing from the pool, and a gzip key inflates to less than GZIP_OWN per encoded
        character."""
        sa = service_account_json(random.Random(101))
        plain = b64(sa)
        zipped = base64.b64encode(gz(sa.encode())).decode()
        bombs = [{"f": "KEY=" + self.BOMB} for _ in range(20)]
        with normalise.one_gzip_pool():   # the outer pool holds, so the test can read it after the bombs
            leaves.findings_by_leaf(self.detector, bombs, channel="tool")
            self.assertLess(normalise._POOL.get()[0], 100, "premise: the bombs spend the pool")
            # the decode itself: a rule can take the encoded run by chance (generic-api-key, #113), and the bytes of
            # gzip.compress differ between zlib builds, so the mask alone does not show that the run was decoded
            for run in (zipped, plain):
                self.assertIn('"service_account"', normalise.normalise("GCP_KMS_CREDENTIALS=" + run, ("decode",)).text)
            found = leaves.findings_by_leaf(
                self.detector, [{"env": "GCP_KMS_CREDENTIALS=" + zipped}, {"env": "GCP_KMS_CREDENTIALS=" + plain}],
                channel="tool")
        masked = {leaf.value[m.start:m.end] for leaf, m in found if leaf is not None and m.type == "SECRET"}
        self.assertIn(zipped, masked, "the gzip key after a spent pool")
        self.assertIn(plain, masked, "the base64 key after a spent pool")


class LateAuthScanScopeTests(unittest.TestCase):
    """#243: the late scan of auth-scheme-any-case runs its own copies without the decode stage. A scan that a caller's
    code starts during it (a References callback), and a task that this code creates, decode as before."""

    TOKEN = "T243" + "9f3a7c1e5b" * 4
    ENCODED = base64.b64encode(("Authorization: Bearer " + TOKEN).encode()).decode()

    def test_a_scan_that_a_callback_starts_in_the_late_scan_decodes_its_copy(self):
        import asyncio
        from maisecrets.detection import Active, Detector, NO_REFERENCES, NO_SOURCES, References
        from maisecrets.detection.late_rules import LATE_PASS
        active = Active(regions=("generic", "de"), languages=("en", "de"), source="scope test")
        inner = Detector(regions=active, sources=NO_SOURCES, references=NO_REFERENCES)

        def kinds():
            return sorted(m.kind for m in inner.scan(self.ENCODED, channel="tool"))
        self.assertIn("auth-scheme", kinds(), "premise: the copy of the base64 run shows the exact scheme word")
        loop = asyncio.new_event_loop()
        self.addCleanup(loop.close)
        seen, tasks = [], []

        async def later():
            return kinds()

        class Calls(References):
            def hit_is_a_reference(self, text, start, secret):
                if LATE_PASS.get() and not seen:
                    seen.append(kinds())
                    tasks.append(loop.create_task(later()))   # the task copies the context of the late scan
                return False
        outer = Detector(regions=active, sources=NO_SOURCES, references=Calls())
        hits = outer.scan("authorization: bearer " + "U243" + "8e2b6d0f4a" * 4, channel="tool")
        self.assertIn("auth-scheme-any-case", [m.kind for m in hits], "premise: the late scan ran")
        self.assertTrue(seen, "premise: the late scan asked the callback")
        later_kinds = loop.run_until_complete(tasks[0])   # first, so that a failure leaves no task pending
        with self.subTest("a scan in the callback"):
            self.assertIn("auth-scheme", seen[0])
        with self.subTest("a task after the outer scan"):
            self.assertIn("auth-scheme", later_kinds)


class GzipMembersTests(unittest.TestCase):
    """#214: a base64 run of several gzip members (cat a.gz b.gz, BGZF blocks). Only the first member is inflated, as
    before; anything after it that starts like a gzip member counts as a cut, so the result hook withholds the text
    (#119), never passes it in part. Inflating each member was tried and refused (Gate A, codex): a binary later
    member hid a value of the first, and a broken later member inflated without paying the pool."""

    TOKEN = "gh" + "p_" + "".join("abcdefghijklmnopqrstuvwxyz0123456789"[(i * 23) % 36] for i in range(36))

    def _cuts(self, raw: bytes, size: int = 1_048_576) -> int:
        with normalise.one_gzip_pool(size):
            normalise.normalise("K=" + base64.b64encode(raw).decode(), ("decode",))
            return normalise.pool_cuts()

    def test_a_further_member_is_a_cut_also_far_below_the_cap(self):
        raw = gz(b"first member\n") + gz(f"GITHUB_TOKEN={self.TOKEN}\n".encode())
        self.assertEqual(self._cuts(raw), 1)
        self.assertEqual(self._cuts(gz(b"one member\n")), 0, "premise: one member is no cut")
        self.assertEqual(self._cuts(gz(b"one member\n") + b"trailing junk"), 1,
                         "bytes after the member that no inflate reads (Gate B)")
        self.assertEqual(self._cuts(gz(b"one\n") + b"\x1f\x8b" + b"\x00" * 30), 1, "a broken member too")

    def test_the_result_hook_withholds_a_text_whose_value_is_in_a_later_member(self):
        from maisecrets import hooks
        raw = gz(b"first member\n") + gz(f"GITHUB_TOKEN={self.TOKEN}\n".encode())
        run = base64.b64encode(raw).decode()
        out = hooks.post_tool({"session_id": "s-members", "hook_event_name": "PostToolUse", "tool_name": "mcp__x__list",
                               "tool_use_id": "t-members", "tool_input": {}, "tool_response": {"items": ["K=" + run]}})
        self.assertEqual(out["hookSpecificOutput"]["updatedToolOutput"]["items"], [hooks.GZIP_HELD])

    def test_zero_padding_between_members_hides_no_member(self):
        # Gate A (codex) round 2: gzip readers skip zero bytes between members
        second = gz(f"GITHUB_TOKEN={self.TOKEN}\n".encode())
        for pad in (b"\x00", b"\x00" * 10):
            with self.subTest(len(pad)):
                self.assertEqual(self._cuts(gz(b"first\n") + pad + second), 1)
        self.assertEqual(self._cuts(gz(b"first\n") + b"\x00" * 10), 0, "padding alone")
        self.assertEqual(self._cuts(gz(b"first\n") + b"\x00\x00junk"), 1, "padding and junk")

    def test_a_plain_value_after_the_member_is_a_cut(self):
        # Gate B (Opus): a gzip prefix of about 20 bytes hid a value that `base64 -d` shows in clear
        raw = gz(b"hello") + f"\nGITHUB_TOKEN={self.TOKEN}\n".encode()
        self.assertEqual(self._cuts(raw), 1)

    def test_a_gzip_run_past_the_gzip_candidates_is_a_cut(self):
        # Gate B (Opus): after 63 other runs no candidate is left and the gzip run was skipped with no cut. Since #264
        # gzip runs have candidates of their own: after 63 gzip runs it is a cut, after 63 runs of text it is read
        zipped = base64.b64encode(gz(f"GITHUB_TOKEN={self.TOKEN}\n".encode())).decode()
        gzips = " ".join(base64.b64encode(gz(f"gzip part {i:02d} of the list".encode())).decode() for i in range(63))
        runs = " ".join(base64.b64encode(f"plain text number {i:02d} of the list".encode()).decode() for i in range(63))
        for before, cut in ((gzips, 1), (runs, 0)):
            with self.subTest(cut=cut), normalise.one_gzip_pool(1_048_576):
                normalise.normalise(before + " K=" + zipped, ("decode",))
                self.assertEqual(normalise.pool_cuts(), cut)

    def test_a_first_member_past_the_texts_own_limit_is_a_cut(self):
        # Gate A (codex) round 2: the text's own limit ended the inflate with a fresh pool; the second member was
        # never seen. Any inflate a limit ends is a cut now
        raw = gz(b"a" * 70000) + gz(f"GITHUB_TOKEN={self.TOKEN}\n".encode())
        self.assertEqual(self._cuts(raw), 1)
        self.assertEqual(self._cuts(gz(b"a" * 70000)), 1, "one member past the limit too")
        self.assertEqual(self._cuts(gz(b"a" * 60000)), 0, "premise: under the limit no cut")

    def test_a_value_in_the_first_member_is_found_whatever_follows(self):
        # Gate A (codex) H1: a binary second member hid the value when the members were joined
        raw = gz(f"GITHUB_TOKEN={self.TOKEN}\n".encode()) + gz(b"\xff\xfe")
        run = base64.b64encode(raw).decode()
        self.assertIn(self.TOKEN, normalise.normalise("K=" + run, ("decode",)).text)
        self.assertTrue(any(m.type == "SECRET" for m in detect.scan("K=" + run, channel="tool")))


class ResultGzipPoolTests(unittest.TestCase):
    """#119: the result hook scans each string of a tool result inside one gzip pool of hooks.GZIP_POOL bytes. While
    it lasts each string decodes as alone; a string whose gzip the spent pool cuts short is withheld, never read in
    part (the fail-open case of #116 Gate B round 2). A string whose gzip is more than its own limit (MAX_DECODED) is
    withheld too (Gate A of #214), so the bombs here stay under it."""

    BOMB = base64.b64encode(gz(b"a" * 60000)).decode()

    @staticmethod
    def _payload(items: list) -> dict:
        return {"session_id": "s-gzip-pool", "hook_event_name": "PostToolUse", "tool_name": "mcp__x__list",
                "tool_use_id": "t-gzip-pool", "tool_input": {}, "tool_response": {"items": items}}

    @staticmethod
    def _items(out: dict) -> list:
        return out["hookSpecificOutput"]["updatedToolOutput"]["items"]

    def test_many_gzip_bombs_cost_one_pool_and_the_strings_past_it_are_withheld(self):
        """Each string has a bomb of its own: zlib's memo unpacks equal runs once (#250), which would hide work past
        the pool."""
        from maisecrets import hooks
        items = ["KEY=" + base64.b64encode(gz(b"a" * 60000 + str(i).encode())).decode() for i in range(100)]
        inflated = []
        real = normalise._inflate

        def spy(*a):
            got = real(*a)
            inflated.append(got[1])
            return got
        with mock.patch.object(normalise, "_inflate", spy):
            out = hooks.post_tool(self._payload(items))
        self.assertLessEqual(sum(inflated), hooks.GZIP_POOL + normalise.GZIP_OWN * sum(len(s) - 4 for s in items),
                             "the whole result inflates one pool and each run's own part")
        held = [s for s in self._items(out) if s == hooks.GZIP_HELD]
        self.assertGreater(len(held), 50, "the strings past the pool are withheld")
        self.assertLess(len(held), 100, "the strings inside the pool are read as before")

    def test_a_key_after_a_spent_pool_is_withheld_not_shown(self):
        from maisecrets import hooks
        token = "gh" + "p_" + "".join("abcdefghijklmnopqrstuvwxyz0123456789"[(i * 11) % 36] for i in range(36))
        log = "".join(f"2026-11-29 10:{i % 60:02d}:00 INFO request served in 12 ms\n" for i in range(220))
        key = base64.b64encode(gz((log + f"GITHUB_TOKEN={token}\n").encode())).decode()
        blob = base64.b64encode(gz(b"0" * 76000)).decode()
        self.assertGreater(len(log) // len(key), normalise.GZIP_OWN, "premise: the log compresses more than 4:1")
        out = hooks.post_tool(self._payload([blob] * 18 + [key]))   # 18 x 64 KB: more than 1 MB, less than 2 MB
        self.assertEqual(self._items(out)[-1], hooks.GZIP_HELD)
        self.assertNotIn(key[:40], json.dumps(out))

    def test_a_key_after_gzip_inside_the_pool_is_masked(self):
        """Eight blobs of 64 KB (512 KB) stay inside the pool of 1 MB: the key after them is decoded and masked, not
        withheld (a pool of 64 KB, the record scan's, would withhold it)."""
        from maisecrets import hooks
        token = "gh" + "p_" + "".join("abcdefghijklmnopqrstuvwxyz0123456789"[(i * 13) % 36] for i in range(36))
        log = "".join(f"2026-11-29 10:{i % 60:02d}:00 INFO request served in 12 ms\n" for i in range(220))
        key, blob = FROZEN_KEY, FROZEN_BLOB
        self.assertEqual(gzip.decompress(base64.b64decode(key)), (log + f"GITHUB_TOKEN={token}\n").encode())
        self.assertEqual(gzip.decompress(base64.b64decode(blob)), b"0" * 76000)
        self.assertFalse(late_rules.hinted(blob) or late_rules.hinted(key), "premise: each run inflates once (#249)")
        inflated = []
        real = normalise._inflate

        def spy(*a):
            got = real(*a)
            inflated.append(got[1])
            return got
        with mock.patch.object(normalise, "_inflate", spy):
            out = hooks.post_tool(self._payload([blob] * 8 + [key]))
        self.assertEqual(len(inflated), 2, "each distinct run is inflated once: the eight blobs are one (#250)")
        self.assertLess(8 * normalise.MAX_DECODED + inflated[-1], hooks.GZIP_POOL, "premise: inside the pool")
        last = self._items(out)[-1]
        self.assertNotEqual(last, hooks.GZIP_HELD)
        self.assertNotEqual(last, key, "the key string is masked")
        self.assertNotIn(key[:40], json.dumps(out))

    def test_a_run_costs_the_pool_its_output_above_its_own_part_once(self):
        """#249: the pool pays what a run inflates above its own part, once, and nothing for plain base64."""
        blob = FROZEN_BLOB
        plain = b64("plain log line without a value\n" * 40)
        with normalise.one_gzip_pool(1_048_576):
            normalise.normalise("K=" + plain, ("decode",))
            self.assertEqual(normalise._POOL.get()[0], 1_048_576, "plain base64 shares nothing")
            normalise.normalise("K=" + blob, ("decode",))
            out = normalise.MAX_DECODED - len(base64.b64decode(blob))   # the text's budget, after the run's own bytes
            self.assertEqual(normalise._POOL.get()[0], 1_048_576 - (out - normalise.GZIP_OWN * len(blob)))
            self.assertEqual(normalise.pool_cuts(), 1, "premise: 76000 bytes are more than the text's budget")

    def test_a_hinted_key_after_gzip_is_never_shown(self):
        """#249: a gzip header time can make the base64 of a run hold the hint of the late rules, which then scan the
        string again; that inflates each run a second time from the pool (#250). Past a spent pool the key is withheld;
        inside it the key is withheld (#250) or masked, never shown. The hint sits in the header's time bytes, so it
        does not depend on zlib."""
        from maisecrets import hooks
        token = "gh" + "p_" + "".join("abcdefghijklmnopqrstuvwxyz0123456789"[(i * 23) % 36] for i in range(36))
        log = "".join(f"2026-11-29 10:{i % 60:02d}:00 INFO request served in 12 ms\n" for i in range(220))
        key = base64.b64encode(gz((log + f"GITHUB_TOKEN={token}\n").encode(), 1797818816)).decode()
        blob = base64.b64encode(gz(b"0" * 76000, 1797818816)).decode()
        self.assertTrue(late_rules.hinted(blob) and late_rules.hinted(key), "premise: the hinted path")
        for n, held in ((18, True), (8, False)):
            with self.subTest(blobs=n):
                items = [blob] * n + [key]
                out = hooks.post_tool(self._payload(items))
                # no updated output: the client shows the result as the tool gave it
                last = out.get("hookSpecificOutput", {}).get("updatedToolOutput", {"items": items})["items"][-1]
                if held:
                    self.assertEqual(last, hooks.GZIP_HELD)
                self.assertNotEqual(last, key)
                self.assertNotIn(token, json.dumps(out))
                self.assertNotIn(key[:40], json.dumps(out))

    @staticmethod
    def _hinted_runs(seed: int) -> tuple:
        """A gzip blob and a gzip key whose base64 holds the late rules' hint (the header time, #249), and the token."""
        token = "gh" + "p_" + "".join("abcdefghijklmnopqrstuvwxyz0123456789"[(i * seed) % 36] for i in range(36))
        log = "".join(f"2026-11-29 10:{i % 60:02d}:00 INFO request served in 12 ms\n" for i in range(220))
        key = base64.b64encode(gz((log + f"GITHUB_TOKEN={token}\n").encode(), 1797818816)).decode()
        blob = base64.b64encode(gz(b"0" * 76000, 1797818816)).decode()
        return blob, key, token

    @staticmethod
    def _der_body() -> str:
        """The base64 of a synthetic Ed25519 PKCS#8 body (its key bytes 0 to 31)."""
        return base64.b64encode(bytes.fromhex("302e020100300506032b657004220420") + bytes(range(32))).decode()

    @staticmethod
    def _without_memo():
        """The inflate of next (8d845f94): each call runs zlib."""
        return mock.patch.object(normalise, "_inflate_once", lambda raw, cap, pool: normalise._inflate(raw, cap))

    @staticmethod
    def _counted(inflated: list):
        real = normalise._inflate

        def spy(*a):
            got = real(*a)
            inflated.append(got[1])
            return got
        return mock.patch.object(normalise, "_inflate", spy)

    @staticmethod
    def _plain_json(out) -> str:
        """The answer with the numbers of its placeholders taken out."""
        return re.sub("(\u27e6[A-Z_]+)_c[0-9]+", r"\1", json.dumps(out, sort_keys=True, ensure_ascii=False))

    def test_a_memo_inflate_answers_as_zlib_for_every_cap(self):
        """#250: _inflate_once gives what _inflate gives for the same bytes and cap, in any order of caps: a stream
        read whole, one cut by its cap, a cut stream, a broken trailer and a second member."""
        data = gz(b"line of a log\n" * 3000)
        cases = {"whole": data, "cut": data[:len(data) // 2], "trailer": data[:-8] + b"\x00" * 8,
                 "members": data + gz(b"second member\n")}
        caps = [10, 11, 41_999, 42_000, 1, 0x10000, 42_000, 42_001, 42_014, 5, 100_000, 42_000]
        for name, raw in cases.items():
            for order in (caps, caps[::-1]):
                with self.subTest(case=name, first=order[0]), normalise.one_gzip_pool(1_048_576):
                    pool = normalise._POOL.get()
                    for cap in order:
                        self.assertEqual(normalise._inflate_once(raw, cap, pool), normalise._inflate(raw, cap), cap)

    def test_the_memo_falls_back_to_zlib_where_it_does_not_hold_the_answer(self):
        """#250: zlib runs again after a smaller first cap and for a stream that breaks within the cap; the memo
        answers a smaller cap after a larger one and any cap after the whole output."""
        data = gz(b"line of a log\n" * 3000)   # 42,000 bytes
        broken = data[:-8] + b"\x00" * 8      # a wrong trailer: it breaks only at the end
        for name, raw, caps, runs in (("smaller first cap, then larger", data, [10, 20_000, 42_000], 3),
                                      ("larger first cap, then smaller", data, [20_000, 10, 19_999], 1),
                                      ("whole output first", data, [100_000, 10, 42_000, 5], 1),
                                      ("a stream that breaks within the cap", broken, [100_000, 100_000], 2),
                                      ("a broken stream read before its break", broken, [20_000, 10, 100_000], 2)):
            inflated: list = []
            with self.subTest(case=name), normalise.one_gzip_pool(1_048_576), self._counted(inflated):
                pool = normalise._POOL.get()
                for cap in caps:
                    normalise._inflate_once(raw, cap, pool)
                self.assertEqual(len(inflated), runs, "zlib runs")

    def test_the_memo_lives_only_in_its_pool(self):
        """#250: outside a pool, and after a pool closed, each inflate runs zlib."""
        blob = base64.b64encode(gz(b"0" * 30000)).decode()
        inflated: list = []
        with self._counted(inflated):
            normalise.normalise("K=" + blob, ("decode",))
            normalise.normalise("K=" + blob, ("decode",))
            self.assertEqual(len(inflated), 2, "no pool: zlib runs for each read")
            with normalise.one_gzip_pool(1_048_576):
                normalise.normalise("K=" + blob, ("decode",))
                normalise.normalise("K=" + blob, ("decode",))
            self.assertEqual(len(inflated), 3, "in a pool: once")
            normalise.normalise("K=" + blob, ("decode",))
            self.assertEqual(len(inflated), 4, "after the pool: zlib runs again")

    def test_a_repeated_run_leaves_the_pool_as_next_after_each_read(self):
        """#250: the same gzip run read again and again, in a pool that runs out: after each read the pool's balance and
        cuts are those of next; a read in read_again() takes nothing from the pool, as on next."""
        blob = base64.b64encode(gz(b"0" * 76000)).decode()   # each read takes the text's whole budget
        small = base64.b64encode(gz(b"1" * 20000)).decode()   # read whole while the pool lasts
        seen = {}
        for name in ("next", "head"):
            steps = []
            with normalise.one_gzip_pool(200_000), \
                    (self._without_memo() if name == "next" else contextlib.nullcontext()):
                for _ in range(5):
                    for run in (blob, small):
                        text = normalise.normalise("K=" + run, ("decode",)).text
                        steps.append((normalise._POOL.get()[0], normalise.pool_cuts(), len(text)))
                with normalise.read_again():
                    text = normalise.normalise("K=" + blob, ("decode",)).text
                    steps.append((normalise._POOL.get()[0], normalise.pool_cuts(), len(text)))
            seen[name] = steps
        self.assertEqual(seen["head"], seen["next"])
        self.assertEqual(seen["head"][-1][:2], seen["head"][-2][:2], "read_again() takes nothing from the pool")
        self.assertLess(seen["head"][-2][0], seen["head"][0][0], "premise: the pool runs out over the reads")

    @staticmethod
    def _last(out: dict, items: list) -> str:
        """The last string as the client shows it."""
        return out.get("hookSpecificOutput", {}).get("updatedToolOutput", {"items": items})["items"][-1]

    def test_a_hinted_string_inflates_each_gzip_run_once_and_charges_the_pool_once(self):
        """#250: the late rules scan a hinted string again; that scan reads the gzip output of the first one from the
        pool (read_again), with no inflate and no charge. The pool and its cuts are those of the scan without the late
        pass, and the key run is one hit, whole."""
        _blob, key, _token = self._hinted_runs(29)
        blob = base64.b64encode(gz(b"0" * 30000, 1797818816)).decode()
        text = "A=" + blob + "\nB=" + key
        self.assertTrue(late_rules.hinted(text), "premise: the hinted path")
        got = {}
        for name in ("no late pass", "head"):
            inflated: list = []
            with normalise.one_gzip_pool(1_048_576), self._counted(inflated), \
                    (mock.patch.object(late_rules, "added", lambda t, hits, *a, **k: hits) if name != "head"
                     else contextlib.nullcontext()):
                found = [(m.kind, m.type, m.start, m.end) for m in detect.scan(text, channel="tool")]
                got[name] = (found, normalise._POOL.get()[0], normalise.pool_cuts(), len(inflated))
        self.assertEqual(got["head"][3], 2, "each run is inflated once")
        self.assertEqual(got["head"][1:], got["no late pass"][1:], "the late pass charges and cuts nothing")
        key_at = text.index(key)
        self.assertIn(key_at, [a for _k, _t, a, b in got["head"][0] if b == key_at + len(key)],
                      "the key run is one hit, whole")

    def test_a_hinted_result_near_the_pool_is_answered_as_unhinted(self):
        """#250: 15 hinted blobs and a hinted key: zlib runs once per distinct run, and the pool is charged once, so the
        key is masked as in the same result without the hint (next withheld it: the late scan charged the pool a second
        time)."""
        from maisecrets import hooks
        blob, key, token = self._hinted_runs(31)
        self.assertTrue(late_rules.hinted(blob) and late_rules.hinted(key), "premise: the hinted path")
        items = [blob] * 15 + [key]
        inflated: list = []
        with self._counted(inflated):
            out = hooks.post_tool(self._payload(items))
        self.assertEqual(len(inflated), 2, "each distinct run is inflated once: the 15 blobs are one")
        last = self._last(out, items)
        self.assertRegex(last, "^\u27e6[A-Z_]+_c[0-9]+[^\u27e7]*\u27e7$", "masked whole, not withheld, not cut")
        self.assertNotIn(token, json.dumps(out))
        self.assertNotIn(key[:40], json.dumps(out))
        log = gzip.decompress(base64.b64decode(key))
        plain = [base64.b64encode(gz(b"0" * 76000)).decode()] * 15 + [base64.b64encode(gz(log)).decode()]
        self.assertFalse(late_rules.hinted(plain[0]) or late_rules.hinted(plain[-1]), "premise: no hint")
        self.assertNotIn(self._last(hooks.post_tool(self._payload(plain)), plain), (hooks.GZIP_HELD, plain[-1]),
                         "premise: the result without the hint is masked too")

    def test_a_hex_key_after_a_hinted_gzip_run_keeps_its_whole_hit(self):
        """#250, Gate A of 4cc29bc3: a memo that gave the late scan more gzip output than next's second inflate used up
        the text's budget, and a later hex-encoded private key body was no hit. Its hit is the whole hex run, as on
        next, alone and with the same gzip run in an earlier string of the record. Since #264 gzip output has a budget
        of its own and cannot take the hex run's budget: this stays a regression test, no proof of the memo belief."""
        blob = base64.b64encode(gz(b"0" * 76000, 1797818816)).decode()
        run = self._der_body().encode().hex()
        s = blob + " " + run
        self.assertTrue(late_rules.hinted(s), "premise: the hinted path")
        from maisecrets.detection import Active, Detector
        det = Detector(regions=Active(regions=("generic", "de"), languages=("en", "de"), source="pool test"))
        for obj in ({"data": s}, {"a": blob, "data": s}):
            with self.subTest(keys=list(obj)):
                got = {}
                for name in ("next", "head"):
                    with self._without_memo() if name == "next" else contextlib.nullcontext():
                        got[name] = sorted((x.path, m.kind, m.start, m.end)
                                           for x, m in leaves.findings_by_leaf(det, obj, channel="tool"))
                want = (("data",), "private-key-der-base64", len(blob) + 1, len(s))
                self.assertIn(want, [(tuple(p), k, a, b) for p, k, a, b in got["next"]], "premise: next finds it")
                self.assertEqual(got["head"], got["next"])

    def test_a_key_body_in_an_unhinted_gzip_run_is_masked(self):
        """#250: the late rules' DER hint is also read in the gzip output the pool holds for a string, so a private key
        body inside an unhinted gzip run is found in the copy and masked, alone and after hinted blobs (Gate A of
        4cc29bc3: a late scan that paid nothing left pool for it, and it reached the model; next withheld it)."""
        from maisecrets import hooks
        blob, _key, _token = self._hinted_runs(31)
        der = self._der_body()
        key = next(k for k in (base64.b64encode(gz(b"line\n" * (2000 + i) + der.encode() + b"\n", i)).decode()
                               for i in range(200)) if not late_rules.hinted(k))
        for items in ([key], [blob] * 15 + [key]):
            with self.subTest(strings=len(items)):
                out = hooks.post_tool(self._payload(items))
                self.assertNotIn(self._last(out, items), (key, hooks.GZIP_HELD), "masked")
                self.assertNotIn(key[:40], json.dumps(out))
        with normalise.one_gzip_pool(1_048_576):
            self.assertFalse(late_rules.hinted(key, channel="tool"), "premise: no inflate, no hint")
            normalise.normalise(key, ("decode",))
            self.assertTrue(late_rules.hinted(key, channel="tool"), "the pool's gzip output holds the hint")
        self.assertFalse(late_rules.hinted(key, channel="tool"), "outside a pool: no hint")

    def _der_gzip_key(self) -> str:
        der = self._der_body()
        return next(k for k in (base64.b64encode(gz(b"line\n" * (2000 + i) + der.encode() + b"\n", i)).decode()
                                for i in range(200)) if not late_rules.hinted(k))

    def test_a_key_body_in_a_disguised_gzip_run_is_masked(self):
        """#250, codex review of ffb7f0cb: the DER hint is read on what the first scan decoded, after the stages took
        off a disguise: a fullwidth or entity first letter, or an ANSI reset inside the run. Before, the hint was read
        on the raw string, the key body was no hit and no cut, and it reached the model."""
        from maisecrets import hooks
        blob, _key, _token = self._hinted_runs(31)
        key = self._der_gzip_key()
        disguised = {"fullwidth": chr(ord(key[0]) + 0xFEE0) + key[1:], "entity": "&#%d;" % ord(key[0]) + key[1:],
                     "ansi": key[:20] + ESC + "[0m" + key[20:]}
        for name, d in disguised.items():
            for items in ([d], [blob] * 15 + [d]):
                with self.subTest(disguise=name, strings=len(items)):
                    out = hooks.post_tool(self._payload(items))
                    last = self._last(out, items)
                    self.assertNotEqual(last, d)
                    self.assertNotIn(key[30:70], json.dumps(out), "no part of the run reaches the model")

    def test_a_cut_of_an_earlier_string_does_not_free_a_later_one(self):
        """#250, codex review of ffb7f0cb: a run of text the budget refuses, in a text with gzip, is a cut of that text,
        also when an earlier string of the result made a cut. Before, a later string with a gzip log, 64 runs of text
        and a base64 token was neither masked nor withheld after the 15 cuts of earlier strings."""
        from maisecrets import hooks
        blob = base64.b64encode(gz(b"0" * 76000, 3)).decode()
        log = base64.b64encode(gz(b"2026-11-29 10:00:00 INFO request served in 12 ms\n" * 40)).decode()
        runs = " ".join(b64("a plain line of text number %d for the run budget" % i) for i in range(64))
        target = log + " " + runs + " " + b64("GITHUB_TOKEN=" + TOKEN)
        for items in ([target], [blob] * 15 + [target], [blob] * 15 + [target, target]):
            with self.subTest(strings=len(items)):
                out = json.dumps(hooks.post_tool(self._payload(items)))
                self.assertNotIn(b64("GITHUB_TOKEN=" + TOKEN), out)
                self.assertNotIn(TOKEN, out)

    def test_the_hint_search_reads_each_output_byte_once(self):
        """#250, codex review of ffb7f0cb: the DER hint is searched once per byte of a run's output, not once per
        repeat of the run (6,000 repeats of a run with 65 KB of output searched 390 MB)."""
        run = base64.b64encode(gz(b"0" * 20000)).decode()
        text = " ".join([run] * 300)
        real, searched = normalise.DER_HINT_BYTES, []

        class Counted:
            def search(self, data, pos=0):
                searched.append(len(data) - pos)
                return real.search(data, pos)
        with mock.patch.object(normalise, "DER_HINT_BYTES", Counted()), normalise.one_gzip_pool(1_048_576):
            detect.scan(text, channel="tool")
            late_rules.hinted(text, channel="tool")
        self.assertLessEqual(sum(searched), 20000)

    def test_a_late_scan_reads_the_gzip_output_its_first_scan_got(self):
        """#250, codex review of ffb7f0cb: the same gzip run in a later string, when the pool is low, gives that string
        a shorter output; its read again gives that output, not the longest the pool holds."""
        blob = base64.b64encode(gz(b"0" * 60000)).decode()
        with normalise.one_gzip_pool(20_000):
            normalise.normalise("A=" + blob, ("decode",))
            first = len(normalise.normalise("B=" + blob, ("decode",)).text)
            with normalise.read_again():
                again = len(normalise.normalise("B=" + blob, ("decode",)).text)
        self.assertEqual(again, first)
        self.assertLess(first, 20000, "premise: the second string got less")

    def test_a_run_read_again_takes_its_text_budget(self):
        """#245, Gate B of #250: a run that the last step of a record scan reads again (read_again) gives its output cut
        to what its text may still decode, and that text's budget pays for it, as a new inflate would."""
        blob = base64.b64encode(gz(b"0" * 30000)).decode()
        raw = base64.b64decode(blob)
        with normalise.one_gzip_pool(1_048_576):
            self.assertEqual(normalise.decode_run(blob), "0" * 30000, "premise: the pool holds the whole output")
            with normalise.read_again():
                budget = normalise.Budget()
                budget.gz_decoded = 10_000
                out = normalise.decode_run(blob, budget=budget)
        self.assertEqual(out, "0" * (10_000 - len(raw)), "the output is cut to the text's gzip budget")
        # the run's bytes take a gzip candidate, its output only bytes (#263); the budget of text pays nothing (#264)
        self.assertEqual((budget.gz_decoded, budget.gz_candidates), (0, normalise.MAX_CANDIDATES - 1), "it pays")
        self.assertEqual((budget.decoded, budget.candidates), (normalise.MAX_DECODED, normalise.MAX_CANDIDATES))

    def test_the_pool_closes_on_an_error_inside_it(self):
        """Gate A M1: the pool of a result ends with the hook call, also when a step inside it raises."""
        from maisecrets import hooks, remote_layer
        with mock.patch.object(remote_layer, "note_result", side_effect=RuntimeError("inside")):
            with self.assertRaises(RuntimeError):
                hooks.post_tool(self._payload(["x"]))
        self.assertIsNone(normalise._POOL.get())

    def test_a_gzip_run_that_ends_at_the_cap_is_no_cut(self):
        """Gate A M2: a stream whose whole output fits its cap exactly is read whole and counts no cut; one byte more
        is a cut."""
        def run_of(n: int) -> str:
            return base64.b64encode(gz(b"a" * n)).decode()
        n = next(n for n in range(64, 4096) if normalise.GZIP_OWN * len(run_of(n)) == n)
        for size, cuts in ((n, 0), (n + 1, 1)):
            with self.subTest(size=size), normalise.one_gzip_pool(0):
                run = run_of(size)
                normalise.normalise("K=" + run, ("decode",))
                if size == n + 1:
                    self.assertEqual(normalise.GZIP_OWN * len(run), n, "premise: the same cap")
                self.assertEqual(normalise.pool_cuts(), cuts)

    def test_codex_rollout_loses_the_gzip_of_a_withheld_text(self):
        """Gate A H1: Codex wrote the raw result into its rollout; the gzip run of a withheld text is scrubbed there."""
        from maisecrets import hooks
        token = "gh" + "p_" + "".join("abcdefghijklmnopqrstuvwxyz0123456789"[(i * 17) % 36] for i in range(36))
        log = "".join(f"2026-11-29 10:{i % 60:02d}:00 INFO request served in 12 ms\n" for i in range(220))
        key = base64.b64encode(gz((log + f"GITHUB_TOKEN={token}\n").encode())).decode()
        blob = base64.b64encode(gz(b"0" * 76000)).decode()
        payload = {**self._payload([blob] * 18 + [key]), "turn_id": "t1", "model": "m", "cwd": "/tmp",
                   "transcript_path": "/tmp/none.jsonl"}
        payload.pop("hook_event_name")
        with mock.patch.object(hooks, "_scrub_transcript") as now, \
                mock.patch.object(hooks, "_scrub_transcript_later") as later:
            out = hooks.post_tool(payload)
        self.assertEqual(out.get("decision"), "block", "premise: a Codex answer")
        self.assertIn(key, now.call_args.args[1])
        self.assertIn(key, later.call_args.args[1])

    def test_codex_rollout_loses_a_plain_value_beside_the_withheld_gzip(self):
        """Gate B H1: the rules read a withheld text only in part, so its lines go from the rollout, not only its gzip
        run: a plain token beside the run went from it before the pool too."""
        from maisecrets import hooks
        token = "gh" + "p_" + "".join("abcdefghijklmnopqrstuvwxyz0123456789"[(i * 19) % 36] for i in range(36))
        log = "".join(f"2026-11-29 10:{i % 60:02d}:00 INFO request served in 12 ms\n" for i in range(220))
        key = base64.b64encode(gz(log.encode())).decode()
        text = f"GITHUB_TOKEN={token}\n{key}\nok"
        blob = base64.b64encode(gz(b"0" * 76000)).decode()
        payload = {**self._payload([blob] * 18 + [text]), "turn_id": "t1", "model": "m", "cwd": "/tmp",
                   "transcript_path": "/tmp/none.jsonl"}
        payload.pop("hook_event_name")
        with mock.patch.object(hooks, "_scrub_transcript") as now, mock.patch.object(hooks, "_scrub_transcript_later"):
            hooks.post_tool(payload)
        scrubbed = now.call_args.args[1]
        self.assertIn(f"GITHUB_TOKEN={token}", scrubbed)
        self.assertIn(key, scrubbed)
        self.assertNotIn("ok", scrubbed, "a short line stays")

    def test_the_person_sees_that_a_text_was_withheld(self):
        from maisecrets import hooks
        blob = base64.b64encode(gz(b"0" * 76000)).decode()
        log = "".join(f"2026-11-29 10:{i % 60:02d}:00 INFO request served in 12 ms\n" for i in range(220))
        key = base64.b64encode(gz(log.encode())).decode()
        out = hooks.post_tool(self._payload([blob] * 18 + [key]))
        self.assertEqual(self._items(out)[-1], hooks.GZIP_HELD, "premise")
        self.assertIn("withheld", out.get("systemMessage", ""))

    def test_the_second_net_scrubs_the_lines_of_a_withheld_text(self):
        """Gate B M2: the mod's second net masks the client's own record of the result; a withheld text goes too."""
        from maisecrets import hooks, second_net
        line = "GITHUB_TOKEN=" + "gh" + "p_" + "abcdefghijklmnopqrstuvwxyz0123456789"
        with mock.patch.object(hooks, "_scrub_transcript_later") as later:
            second_net._scrub_later([line + "\nok", "x"], [hooks.GZIP_HELD, "x"], "S1", None)
        self.assertIn(line, later.call_args.args[1])

    def test_a_truncated_stream_is_a_cut(self):
        """A stream that ends early is the first line of base64 wrapped at 76 or 64 columns: the other lines hold the
        rest, which no inflate reads, so it is a cut (Gate B round 2 of #214; #119 took it for none)."""
        text = "".join(f"line {i} of the log\n" for i in range(200)) + "GITHUB_TOKEN=" + GzipMembersTests.TOKEN + "\n"
        wrapped = base64.encodebytes(gz(text.encode())).decode()          # 76 columns
        self.assertGreater(wrapped.count("\n"), 2, "premise: wrapped into several lines")
        with normalise.one_gzip_pool(1_048_576):
            normalise.normalise("K=" + wrapped, ("decode",))
            self.assertGreaterEqual(normalise.pool_cuts(), 1)
        run = base64.b64encode(gz(os.urandom(3000))).decode()[:76]
        with normalise.one_gzip_pool(1_048_576):
            normalise.normalise("K=" + run, ("decode",))
            self.assertEqual(normalise.pool_cuts(), 1)

    def test_a_gzip_run_past_a_bound_is_a_cut_and_past_a_bound_of_text_is_read(self):
        """Gate B round 2 of #214: a gzip run over the length bound is a cut, not passed unread, in base64 and in hex.
        Since #264 a gzip run after 64 runs of text or after a spent budget of text is read on its own budget; a run of
        text past 64 runs in a text with gzip is a cut (Gate B of #264, as next). Gzip inside a decoded run is no cut
        (round 3: a Helm release secret, base64 of base64 gzip, would be
        withheld whole)."""
        zipped = base64.b64encode(gz(f"GITHUB_TOKEN={GzipMembersTests.TOKEN}\n".encode())).decode()

        def cuts(text: str) -> tuple[int, bool]:
            with normalise.one_gzip_pool(1_048_576):
                copy = normalise.normalise(text, ("decode",)).text
                return normalise.pool_cuts(), GzipMembersTests.TOKEN in copy
        for n, cut in ((63, 0), (64, 0), (100, 1)):
            with self.subTest(runs=n):
                runs = " ".join(base64.b64encode(f"plain text number {i:03d} of a list".encode()).decode()
                                for i in range(n))
                self.assertEqual(cuts(runs + " K=" + zipped), (cut, True))
        # the budget of text is left with less than the gzip run's own bytes: the gzip budget takes the run
        texts = " ".join(base64.b64encode(("x" * 11990 + f"{i:010d}").encode()).decode() for i in range(5))
        r = random.Random(7)
        printable = ("GITHUB_TOKEN=" + GzipMembersTests.TOKEN + "\n"
                     + "".join(r.choice(string.ascii_letters) for _ in range(9000))).encode()
        self.assertGreater(len(gz(printable)), normalise.MAX_DECODED - 60000, "premise: more than the text budget left")
        raw = base64.b64encode(gz(printable)).decode()
        self.assertEqual(cuts(texts + " K=" + raw), (0, True))
        big = base64.b64encode(gz(random.Random(13).randbytes(13000))).decode()
        self.assertGreater(len(big), normalise.MAX_RUN, "premise: over the length bound")
        self.assertEqual(cuts("K=" + big)[0], 1)
        # hex, lower and upper case (Gate B round 3, M4)
        hexed = gz(f"GITHUB_TOKEN={GzipMembersTests.TOKEN}\n".encode()).hex()
        for h in (hexed, hexed.upper()):
            with self.subTest(hex=h[:4]):
                runs = " ".join(base64.b64encode(f"plain text number {i:03d} of a list".encode()).decode()
                                for i in range(70))
                self.assertEqual(cuts(runs + " K=" + h), (1, True), "the gzip run is read; runs 65 to 70 are cuts")
        bighex = gz(os.urandom(9000)).hex()
        self.assertGreater(len(bighex), normalise.MAX_RUN, "premise: over the length bound")
        self.assertEqual(cuts("K=" + bighex)[0], 1)
        self.assertEqual(cuts("K=" + bighex.upper())[0], 1)
        inner = base64.b64encode(("data=" + zipped).encode()).decode()
        self.assertEqual(cuts("K=" + inner)[0], 0, "gzip inside a decoded run: no cut, as before (documented)")
        self.assertEqual(cuts("K=" + zipped), (0, True), "premise: a lone gzip run is read in full")

    def test_a_result_inside_the_pool_is_unchanged(self):
        from maisecrets import hooks
        small = base64.b64encode(gz(b"plain log line without a value\n" * 40)).decode()
        self.assertEqual(hooks.post_tool(self._payload([small, "x"])), {})


class GzipHasItsOwnBudgetTests(unittest.TestCase):
    """#264: a gzip run that is inflated spends a decode budget of its own (Budget.gz_candidates, gz_decoded), for its
    bytes and its output. Until #263 its output took a part of the budget of its text, and a plain base64 run of text
    after it that the rest refused reached the model unread; #263 withheld such a string, but a run after a larger
    refused one (A) and a run past 64 runs (B) still passed unread. Now gzip takes nothing from the runs of text: each
    text reads its runs of text as the same text without gzip does, so a key there is masked, not withheld. A gzip run
    past its own bounds stays a cut (#214)."""

    @staticmethod
    def _filler(n: int, seed: int = 7) -> str:
        r = random.Random(seed)
        return "".join(r.choice("0123456789abcdef") for _ in range(n))

    @staticmethod
    def _prose(n: int, seed: int = 1) -> str:
        r = random.Random(seed)
        words = "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima mike".split()
        return " ".join(r.choice(words) for _ in range(n // 4 + 1))[:n]

    @staticmethod
    def _blob(n: int = 60000) -> str:
        return base64.b64encode(gz(b"0" * n)).decode()

    @staticmethod
    def _small_gzip_lines(n: int) -> str:
        return "\n".join("G%d=%s" % (i, base64.b64encode(gz(b"small gzip part %d of a list\n" % i)).decode())
                         for i in range(n))

    @staticmethod
    def _item(out: dict, items: list) -> str:
        """The string as the client shows it: no updated output shows the result as the tool gave it."""
        return out.get("hookSpecificOutput", {}).get("updatedToolOutput", {"items": items})["items"][0]

    def _cuts(self, text: str) -> int:
        with normalise.one_gzip_pool(1_048_576):
            normalise.normalise(text, ("decode",))
            return normalise.pool_cuts()

    def _shown(self, text: str, run: str) -> str:
        """What the result hook shows of a string with the token run in it: withheld, leaked or masked."""
        from maisecrets import hooks
        items = [text]
        out = hooks.post_tool(ResultGzipPoolTests._payload(items))
        got = self._item(out, items)
        if got == hooks.GZIP_HELD:
            return "withheld"
        return "leaked" if run in got or TOKEN in json.dumps(out) else "masked"

    def test_a_broken_gzip_stream_with_a_token_is_withheld(self):
        """Gate B of #264: gzip -dc prints the data of a stream before its trailer fails, so a bad CRC, a bad length or
        a stored block with a bad CRC is a cut (withheld), with or without runs of text before it. It was neither
        masked nor withheld: _gunzip returned None with no cut."""
        good = gz(("log line\nGITHUB_TOKEN=" + TOKEN + "\n").encode())
        stored = zlib.compressobj(0, zlib.DEFLATED, -15)
        body = ("GITHUB_TOKEN=" + TOKEN + "\n").encode()
        stored = good[:10] + stored.compress(body) + stored.flush() + struct.pack("<II", zlib.crc32(body), len(body))
        self.assertEqual(gzip.decompress(stored), body, "premise: a valid stored block")
        broken = {"bad crc": good[:-8] + bytes([good[-8] ^ 1]) + good[-7:],
                  "bad length": good[:-4] + bytes([good[-4] ^ 1]) + good[-3:],
                  "stored, bad crc": stored[:-8] + bytes([stored[-8] ^ 1]) + stored[-7:]}
        runs = [b64("plain run %d of the log, nothing secret here at all" % i) for i in range(64)]
        for name, raw in broken.items():
            for n in (0, 63, 64):
                with self.subTest(name, runs=n):
                    self.assertGreater(self._cuts("\n".join(runs[:n] + [base64.b64encode(raw).decode()])), 0)
        self.assertEqual(self._cuts(base64.b64encode(good).decode()), 0, "premise: the sound stream is no cut")

    def test_a_run_of_text_the_text_budget_refuses_is_a_cut_in_a_text_with_gzip(self):
        """Gate B of #264: in a text with a gzip run, a run of text past the budget of text (64 KB or 64 runs) is a
        cut, as next withheld it; it reached the model unread. A text without gzip keeps the gap of KNOWN-GAPS (no new
        withholding), and runs of no text (random tokens of an .env file) are no cut."""
        secret = b64(self._prose(9000, 99) + "\nGITHUB_TOKEN=" + TOKEN + "\n")
        prose = "\n".join("P%d=%s" % (i, b64(self._prose(10000, i))) for i in range(6))
        zipped = "Z=" + self._blob(20000)
        self.assertEqual(self._cuts(zipped + "\n" + prose + "\nS=" + secret + "\n"), 1)
        self.assertEqual(self._cuts(prose + "\nS=" + secret + "\n" + zipped + "\n"), 1, "gzip after the run")
        self.assertEqual(self._cuts(prose + "\nS=" + secret + "\n"), 0, "no gzip: no new withholding")
        many = "\n".join("K%d=%s" % (i, b64("line %d of a config file, no value in it" % i)) for i in range(70))
        self.assertEqual(self._cuts(zipped + "\n" + many + "\n"), 1, "past 64 runs")
        self.assertEqual(self._cuts(many + "\n"), 0)
        noise = "\n".join("T%d=%s" % (i, base64.b64encode(random.Random(i).randbytes(30)).decode()) for i in range(100))
        full = "\n".join("K%d=%s" % (i, b64("line %d of a config file, no value in it" % i)) for i in range(64))
        self.assertEqual(self._cuts(zipped + "\n" + full + "\n" + noise + "\n"), 0, "runs of no text are no cut")

    def test_a_key_body_in_a_run_after_gzip_is_masked(self):
        """The case of #263: a hinted string, a gzip run of 60,000 bytes, then a base64 run of text with a DER key body
        (no PEM header) in it. The run is read and masked whole; the string is not withheld."""
        from maisecrets import hooks
        from test_private_key_body import synthetic
        body = base64.b64encode(synthetic(random.Random(263))["rsa-pkcs8"]).decode()
        run = base64.b64encode((self._filler(4000) + "\n" + body + "\n").encode()).decode()
        r = random.Random(2631)
        hint = "M" + "I" + "".join(r.choice(string.ascii_letters) for _ in range(58))
        text = "note " + hint + " end\nA=" + self._blob() + "\nB=" + run + "\n"
        self.assertTrue(late_rules.hinted(text), "premise: the late rules scan the string again")
        self.assertGreater(len(base64.b64decode(run)) + 60000, normalise.MAX_DECODED, "premise: one budget refused B")
        items = [text]
        out = hooks.post_tool(ResultGzipPoolTests._payload(items))
        self.assertNotEqual(self._item(out, items), hooks.GZIP_HELD)
        self.assertNotIn(run[:40], json.dumps(out))

    def test_a_token_in_a_run_after_gzip_is_masked(self):
        run = b64(self._filler(6000) + "\nGITHUB_TOKEN=" + TOKEN + "\n")
        self.assertEqual(self._shown("A=" + self._blob() + "\nB=" + run + "\n", run), "masked")

    def test_a_run_after_a_larger_refused_run_is_not_passed_unread(self):
        """(A) of #264: a big run of text is refused with gzip and without, and a smaller key run after it still fits
        the budget of text. Without the gzip runs the key is masked (the refused run stays a gap there); with them the
        refused run is a cut (Gate B of #264, as next), so the string is withheld. It passed unread before."""
        run = b64(self._filler(3800, 1) + "\nGITHUB_TOKEN=" + TOKEN + "\n")
        plain = "".join("\nP%d=%s" % (i, b64(self._prose(10000, 10 + i))) for i in range(6))
        big = "\nQ=" + b64(self._prose(9000, 99))
        gzip_run = "A=" + base64.b64encode(gz(random.Random(3).randbytes(3000))).decode()
        tail = "\nB=" + run + "\n"
        self.assertEqual(self._shown(plain + big + tail, run), "masked", "premise: without gzip the key is masked")
        self.assertEqual(self._shown(gzip_run + plain + big + tail, run), "withheld")
        self.assertEqual(self._cuts(gzip_run + plain + big + tail), 1)

    def test_a_token_after_gzip_and_small_runs_up_to_64_is_masked(self):
        """(B) of #264: k gzip runs, then 64 - k small runs of text, then a token run. The gzip runs take no candidate
        of the runs of text, so the token run is the 64 - k + 1st candidate of text and is read."""
        run = b64("GITHUB_TOKEN=" + TOKEN)
        for k in (1, 2, 5, 10, 63):
            small = "".join("\nS%d=%s" % (i, b64("small plain line number %d" % i)) for i in range(64 - k))
            text = self._small_gzip_lines(k) + small + "\nT=" + run + "\n"
            with self.subTest(k=k):
                self.assertEqual(self._shown(small + "\nT=" + run + "\n", run), "masked", "premise: without gzip")
                self.assertEqual(self._shown(text, run), "masked")

    def test_the_runs_of_text_are_read_as_without_gzip(self):
        """The rule itself, on built texts: every run of text that the copy of the text without its gzip runs decodes,
        the copy with them decodes too, for gzip runs before, between and after the runs of text, of any size up to
        the bounds, broken or whole, inside a pool and outside. Each line of a run of text is the same in both copies:
        decoded in both, or left as base64 in both."""
        r = random.Random(2640)
        for case in range(40):
            runs = ["P%d=%s" % (i, b64(self._prose(r.choice((40, 3000, 9000, 12000)), 1000 * case + i)))
                    for i in range(r.randrange(1, 80))]
            gzips = []
            for i in range(r.randrange(1, 12)):
                kind = r.randrange(3)
                raw = (gz(r.randbytes(r.randrange(10, 6000))) if kind == 0 else gz(b"0" * r.randrange(10, 60000))
                       if kind == 1 else gz(b"x")[:10] + r.randbytes(r.randrange(10, 9000)))
                gzips.append("G%d=%s" % (i, base64.b64encode(raw).decode()))
            mixed = runs[:]
            for g in gzips:
                mixed.insert(r.randrange(len(mixed) + 1), g)
            for pooled in (True, False):
                with self.subTest(case=case, pool=pooled), \
                        (normalise.one_gzip_pool(1_048_576) if pooled else contextlib.nullcontext()):
                    alone = normalise.normalise("\n".join(runs) + "\n", ("decode",)).text
                    both = normalise.normalise("\n".join(mixed) + "\n", ("decode",)).text
                    self.assertEqual([x for x in both.split("\n") if x.startswith("P")],
                                     [x for x in alone.split("\n") if x.startswith("P")])

    def test_a_gzip_run_past_its_own_bounds_is_a_cut(self):
        """Fail closed: the gzip budget is as large as the budget of text was, so the 64th gzip run of a text is not
        inflated (a cut), and gzip output past 64 KB is a cut, whatever the runs of text did."""
        self.assertEqual(self._cuts(self._small_gzip_lines(63) + "\n"), 0, "premise: 63 gzip runs are read")
        self.assertEqual(self._cuts(self._small_gzip_lines(64) + "\n"), 1)
        self.assertEqual(self._cuts("A=" + self._blob(40000) + "\n"), 0, "premise: 40 KB of gzip output are read")
        self.assertEqual(self._cuts("A=" + self._blob(40000) + "\nB=" + self._blob(40001) + "\n"), 1)
        plain = "\n".join("P%d=%s" % (i, b64(self._prose(12000, i))) for i in range(5))
        self.assertEqual(self._cuts(plain + "\nA=" + self._blob(40000) + "\n"), 0, "text takes no gzip budget")

    def test_a_gzip_run_after_a_spent_budget_of_text_is_read(self):
        """The budget of text spent by 64 runs or by 64 KB: a later gzip run is still read on its own budget, and the
        token in it is decoded into the copy."""
        zipped = base64.b64encode(gz(("GITHUB_TOKEN=" + TOKEN + "\n").encode())).decode()
        many = "\n".join("K%d=%s" % (i, b64("line %d of a config file, no value in it" % i)) for i in range(100))
        # 64 KB exactly: five runs of 12,000 bytes and one of 5,536; the budget of text is then spent (codex, 6d76a654:
        # 72 KB left 5,536 bytes, the sixth run was refused and the budget was never spent)
        sizes = (12000,) * 5 + (normalise.MAX_DECODED - 60000,)
        runs = [b64(self._prose(n, i)) for i, n in enumerate(sizes)]
        spent = normalise.Budget()
        for run in runs:
            self.assertIsNotNone(normalise.decode_run(run, budget=spent))
        self.assertEqual((spent.decoded, spent.candidates), (0, normalise.MAX_CANDIDATES - 6), "premise: spent")
        big = "\n".join("F%d=%s" % (i, run) for i, run in enumerate(runs))
        # 100 runs: runs 65 to 100 are refused runs of text in a text with gzip, one cut (Gate B of #264)
        for name, text, cut in (("100 runs", many, 1), ("64 KB", big, 0)):
            with self.subTest(name), normalise.one_gzip_pool(1_048_576):
                copy = normalise.normalise(text + "\nK=" + zipped + "\n", ("decode",)).text
                self.assertEqual(normalise.pool_cuts(), cut)
                self.assertIn(TOKEN, copy)

    def test_gzip_inside_a_decoded_run_takes_the_budget_of_text(self):
        """Gzip inside a decoded run is not inflated: its bytes are ordinary bytes of the budget of text (keeps its
        charge, #113), with or without a gzip run at the top. No cut either way."""
        zipped = gz(random.Random(5).randbytes(9000))
        inner = base64.b64encode(zipped).decode()
        nested = b64(inner)
        budget = normalise.Budget()
        normalise.decode_run(nested, budget=budget)
        # the outer run takes its bytes (the inner base64), the inner gzip run its own bytes and keeps them: exact
        self.assertEqual((budget.candidates, budget.decoded, budget.gz_candidates, budget.gz_decoded),
                         (normalise.MAX_CANDIDATES - 2, normalise.MAX_DECODED - len(inner) - len(zipped),
                          normalise.MAX_CANDIDATES, normalise.MAX_DECODED))
        self.assertEqual(self._cuts("A=" + self._blob() + "\nB=" + nested + "\n"), 0)

    def test_broken_gzip_runs_are_withheld(self):
        """Gzip runs with a valid header and a broken body are cuts (Gate B of #264: gzip -dc prints what it read), and
        they keep their charge on the gzip budget only: the run of text after them is still read."""
        r = random.Random(9)
        broken = "\n".join("G%d=%s" % (i, base64.b64encode(gz(b"x")[:10] + r.randbytes(10500)).decode())
                           for i in range(6))
        run = b64(self._prose(4000) + "\nGITHUB_TOKEN=" + TOKEN + "\n")
        self.assertEqual(self._shown(broken + "\nB=" + run + "\n", run), "withheld")
        with normalise.one_gzip_pool(1_048_576):
            self.assertIn(TOKEN, normalise.normalise(broken + "\nB=" + run + "\n", ("decode",)).text)

    def test_a_list_of_helm_releases_is_not_withheld(self):
        """kubectl get secrets -o yaml with several Helm release revisions (base64 of base64 gzip) and tokens: the gzip
        inside a decoded run is not inflated and is no cut."""
        from maisecrets import hooks

        def release(rev: int) -> bytes:
            r = random.Random(rev)
            manifest = "".join("kind: Deployment\nmetadata:\n  name: web-%d-%x\n" % (i, r.getrandbits(32))
                               for i in range(400))
            return json.dumps({"name": "web", "version": rev, "manifest": manifest}).encode()
        for revs in (3, 5, 10):
            items = ["- data:\n    release: %s\n  metadata:\n    name: sh.helm.release.v1.web.v%d\n"
                     % (base64.b64encode(base64.b64encode(gz(release(v)))).decode(), v) for v in range(1, revs + 1)]
            items += ["- data:\n    namespace: %s\n    token: %s\n" % (b64("namespace-number-%d" % i), b64(
                "header.%s.signature" % b64(self._prose(300 + i)))) for i in range(2)]
            text = "apiVersion: v1\nitems:\n" + "".join(items) + "kind: List\n"
            with self.subTest(revs=revs):
                self.assertEqual(self._cuts(text), 0)
                out = hooks.post_tool(ResultGzipPoolTests._payload([text]))
                self.assertNotEqual(self._item(out, [text]), hooks.GZIP_HELD)

    def test_a_run_in_a_record_field_after_gzip_is_read(self):
        """findings_by_leaf inside a pool: a field budget reads the run after gzip in the same field too."""
        from maisecrets.detection import Active, Detector
        detector = Detector(regions=Active(regions=("generic",), languages=("en",), source="record test"))
        run = b64(self._filler(6000) + "\nGITHUB_TOKEN=" + TOKEN + "\n")
        record = {"log": "A=" + self._blob() + "\nB=" + run, "n": 1}
        with normalise.one_gzip_pool(1_048_576):
            got = leaves.findings_by_leaf(detector, [record], channel="tool")
            self.assertEqual(normalise.pool_cuts(), 0)
        self.assertTrue(got, "the token run is found")

    def test_small_gzip_runs_leave_a_later_run_its_candidate(self):
        report = "ordinary daily report for December, nothing secret in it"
        text = self._small_gzip_lines(32) + "\nB=" + b64(report) + "\n"
        with normalise.one_gzip_pool(1_048_576):
            copy = normalise.normalise(text, ("decode",)).text
            self.assertEqual(normalise.pool_cuts(), 0)
        self.assertIn(report, copy)
        self.assertIn("small gzip part 31 of a list", copy)

    def test_a_read_again_gives_no_output_for_a_gzip_run_past_the_last_candidate(self):
        """Read again from the pool (#245): a gzip run that takes the last gzip candidate gives no output there either,
        as in a first read, also when an earlier text inflated the same run."""
        blob = base64.b64encode(gz(b"inflated words of a small list\n")).decode()
        with normalise.one_gzip_pool(1_048_576):
            self.assertIn("inflated words", normalise.normalise("A=" + blob + "\n", ("decode",)).text)
            with normalise.read_again():
                copy = normalise.normalise(self._small_gzip_lines(63) + "\nA=" + blob + "\n", ("decode",)).text
        self.assertIn("small gzip part 62 of a list", copy, "premise: the other gzip runs are read")
        self.assertNotIn("inflated words", copy)

    def test_a_spent_budget_without_gzip_decodes_no_run_after_it(self):
        """Cost: once the budget of text is spent, no later run of text is decoded (a gzip run may still be)."""
        many = "\n".join("K%d=%s" % (i, b64("line %d of a config file, no value in it" % i)) for i in range(200))
        # with gzip: the first refused run is converted once more to see that it is text (a cut), then no other
        for tail, want in (("", normalise.MAX_CANDIDATES), ("\n" + self._small_gzip_lines(3), normalise.MAX_CANDIDATES
                                                            + 1 + 3)):
            calls = []
            real = normalise._bytes

            def spy(run):
                calls.append(run)
                return real(run)
            with self.subTest(gzip=bool(tail)), mock.patch.object(normalise, "_bytes", spy), \
                    normalise.one_gzip_pool(1_048_576):
                normalise.normalise(many + tail, ("decode",))
            self.assertEqual(len(calls), want, "each run up to the spent budget once, and each gzip run once")

    def test_runs_after_many_gzip_runs_are_each_decoded_once(self):
        """Cost: each encoded run is converted to bytes (_bytes) at most once, inside a pool and outside; no check reads
        a text again. The retries of _inflate on a broken stream have bounds of their own (GzipMembersTests)."""
        noise = [base64.b64encode(random.Random(i).randbytes(30)).decode() for i in range(200)]
        plain = [b64(self._prose(9000, 80 + i)) for i in range(20)]
        text = (self._small_gzip_lines(32) + "\nA=" + self._blob() + "\n"
                + "\n".join("N%d=%s" % (i, s) for i, s in enumerate(noise + plain)) + "\n")
        for pooled in (True, False):
            with self.subTest(pool=pooled):
                calls = []
                real = normalise._bytes

                def spy(run):
                    calls.append(run)
                    return real(run)
                with mock.patch.object(normalise, "_bytes", spy), \
                        (normalise.one_gzip_pool(1_048_576) if pooled else contextlib.nullcontext()):
                    normalise.normalise(text, ("decode",))
                self.assertEqual(max(collections.Counter(calls).values()), 1, "no run converted twice")
                self.assertLessEqual(len(calls), 33 + 200 + 20)

    def test_many_runs_scan_in_linear_time(self):
        """Cost: a text of gzip runs and runs of text takes linear time in its size, with both budgets spent."""
        from _timing import assert_linear
        unit = (base64.b64encode(gz(b"tiny gzip line\n")).decode() + "\n" + b64(self._prose(300)) + "\n"
                + base64.b64encode(random.Random(1).randbytes(60)).decode() + "\n")

        def run(text):
            with normalise.one_gzip_pool(1_048_576):
                normalise.normalise(text, ("decode",))
        assert_linear(self, run, lambda n: (unit * (n // len(unit) + 1))[:n], 400_000)

    def test_ordinary_results_with_base64_and_gzip_are_not_withheld(self):
        """Ordinary tool output: a data URI, JWTs, a Kubernetes secret, npm integrity hashes, a Helm release (base64 of
        base64 gzip), and a config map with 32 small gzip entries before plain ones. None is withheld."""
        from maisecrets import hooks
        r = random.Random(2632)

        def rnd(n):
            return bytes(r.getrandbits(8) for _ in range(n))

        def b64url(b):
            return base64.urlsafe_b64encode(b).decode().rstrip("=")
        png = base64.b64encode(b"\x89PNG\r\n\x1a\n" + rnd(4000)).decode()
        uri = '<img alt="logo" src="data:image/png;base64,' + png
        jwts = "\n".join("session %d: %s.%s.%s" % (i, b64url(b'{"alg":"HS256","typ":"JWT"}'),
                                                    b64url(b'{"sub":"user-%d","iat":1766500000}' % i), b64url(rnd(32)))
                         for i in range(100))
        secret = "apiVersion: v1\nkind: Secret\ndata:\n" + "".join(
            "  setting_%d: %s\n" % (i, b64("plain configuration value %d for the service" % i)) for i in range(40))
        npm = "\n".join('"integrity": "sha512-%s",' % base64.b64encode(rnd(64)).decode() for _ in range(300))
        release = b'{"name":"web","info":{"status":"deployed"},"chart":{"values":' + b'{"replicas":3},' * 2000 + b'{}}}'
        helm = "data:\n  release: " + b64(base64.b64encode(gz(release)).decode()) + "\n"
        parts = [base64.b64encode(gz(b"small config part %d\n" % i)).decode() for i in range(32)]
        cm = "binaryData:\n" + "".join("  part%d.gz: %s\n" % (i, p) for i, p in enumerate(parts)) + "data:\n" + "".join(
            "  plain%d: %s\n" % (i, b64("plain configuration line number %d" % i)) for i in range(20))
        for name, text in (("data uri", uri), ("jwts", jwts), ("k8s secret", secret), ("npm", npm), ("helm", helm),
                           ("config map", cm)):
            with self.subTest(name):
                items = [text]
                out = hooks.post_tool(ResultGzipPoolTests._payload(items))
                self.assertNotEqual(self._item(out, items), hooks.GZIP_HELD)


class NormaliseTests(unittest.TestCase):
    def test_a_run_starts_after_one_equals_that_follows_a_name(self):
        """#113: KEY=<run> and KEY:=<run> start a run. The padding at a run's end, a run after "==", a run after an
        "=" at the text start and a run after "+=" or "/=" stay as before. Two runs joined by one "=" now decode the
        second run: the first is a name to the pattern, as in KEY=<run>."""
        body = base64.b64encode(bytes(range(42))).decode()
        padded = base64.b64encode(bytes(range(40))).decode()
        self.assertTrue(padded.endswith("=="))

        def runs(text):
            return [m.group(0) for m in normalise.RUN_RE.finditer(text)]
        self.assertEqual(runs("KEY=" + body), [body])
        self.assertEqual(runs("KEY:=" + body), [body])
        self.assertEqual(runs("export KEY=" + body + "\nNEXT=1"), [body])
        self.assertEqual(runs(padded), [padded], "the padding stays part of the run")
        self.assertEqual(runs("KEY=" + padded + " x"), [padded])
        self.assertEqual(runs(body + "=" + body), [body])
        for text in ("X==" + body, "=" + body, "==" + body, "a+=" + body, "/=" + body, "-=" + body):
            with self.subTest(text=text[:4]):
                self.assertEqual(runs(text), [])

    def test_a_run_of_no_text_gives_back_its_budget_and_a_gzip_run_keeps_its_charge(self):
        """#113: base64 bytes that are no text give back the candidate and the bytes they took. A gzip run keeps both,
        also when its inflate is refused, so the gzip work stays bounded."""
        r = random.Random(17)
        noise = base64.b64encode(b"\x00\xff" + bytes(r.randrange(256) for _ in range(4000))).decode()
        budget = normalise.Budget()
        self.assertIsNone(normalise.decode_run(noise, budget=budget))
        self.assertEqual((budget.candidates, budget.decoded), (normalise.MAX_CANDIDATES, normalise.MAX_DECODED))
        # more bytes of noise than MAX_DECODED, then a text run: the text run is still decoded
        runs = [base64.b64encode(bytes(r.randrange(256) for _ in range(4000))).decode() for _ in range(20)]
        out = normalise.normalise(" ".join(runs + [b64(f"password={PASSWORD}")]), ("decode",)).text
        self.assertIn(f"password={PASSWORD}", out)
        bomb = base64.b64encode(gz(bytes(r.randrange(256) for _ in range(2000)))).decode()
        budget = normalise.Budget()
        self.assertIsNone(normalise.decode_run(bomb, budget=budget))
        self.assertLess(budget.gz_candidates, normalise.MAX_CANDIDATES, "a gzip run keeps its charge")
        budget.gz_candidates = 1   # the run takes the last gzip candidate, so the inflate is refused
        self.assertIsNone(normalise.decode_run(bomb, budget=budget))
        self.assertEqual(budget.gz_candidates, 0, "a refused inflate gives nothing back")
        # the gzip budget pays for a gzip run, the budget of text nothing (#264)
        self.assertEqual((budget.candidates, budget.decoded), (normalise.MAX_CANDIDATES, normalise.MAX_DECODED))

    def test_an_unchanged_text_is_the_same_object(self):
        text = "plain ascii text with no disguise"
        self.assertIs(normalise.normalise(text).text, text)

    def test_the_map_leads_back_to_the_original_range(self):
        text = "ab" + ESC + "[1mcd" + ZW + "ef &amp; g"
        n = normalise.normalise(text)
        self.assertEqual(n.text, "abcdef & g")
        a = n.text.index("cd")
        self.assertEqual(text[slice(*n.span(a, a + 4))], "cd" + ZW + "ef")
        amp = n.text.index("&")
        self.assertEqual(text[slice(*n.span(amp, amp + 1))], "&amp;")

    def test_the_decode_stage_is_bounded(self):
        big = "x " * (normalise.MAX_TEXT // 2 + 1) + b64(f"password={PASSWORD}")
        self.assertIs(normalise.normalise(big, ("decode",)).text, big)
        coloured = ESC + "[1m" + big   # every stage stops at MAX_TEXT: a second scan of 1 MB costs seconds
        self.assertIs(normalise.normalise(coloured).text, coloured)
        long_run = b64("a" * (normalise.MAX_RUN))
        self.assertIsNone(normalise.decode_run(long_run))
        self.assertIsNone(normalise.decode_run(b64("short")))
        mixed = "abcdefghij+/klmnopqrstuv-_wxyz0123"
        self.assertIsNone(normalise.decode_run(mixed), "two alphabets mixed is no encoding")

    def test_the_decode_budget_stops_at_its_candidates_and_bytes(self):
        runs = [b64(f"note number {i:03d} of the retry docs") for i in range(normalise.MAX_CANDIDATES + 5)]
        out = normalise.normalise("\n".join(runs), ("decode",)).text.split("\n")
        decoded = sum(1 for line in out if line.startswith("note number"))
        self.assertEqual(decoded, normalise.MAX_CANDIDATES)
        chunk = "w" * 3000
        big = [b64(chunk + str(i)) for i in range(normalise.MAX_DECODED // 3000 + 5)]
        out = normalise.normalise("\n".join(big), ("decode",)).text.split("\n")
        self.assertLessEqual(sum(len(line) for line in out if line.startswith("w")), normalise.MAX_DECODED)
        self.assertTrue(any(not line.startswith("w") for line in out), "the bytes budget ends the decoding")

    def test_a_busy_machine_decodes_the_same(self):
        """The copy must not depend on time. Under load, a time slice of 20 ms ran out before a run was decoded, and
        a base64 key in quoted lines kept only its first line masked (1 of 503,860 fingerprint lines, 2026-10-15).
        A clock that jumps one second per reading stands for a process that the machine sets aside."""
        r = random.Random(41)
        dashes, kind = "-" * 5, "RSA PRIVATE KEY"
        body = base64.b64encode(b"\x30\x82" + bytes(r.randrange(256) for _ in range(1190))).decode()
        pem = "".join([dashes, "BEGIN ", kind, dashes, "\n", "\n".join(body[i:i + 64] for i in range(0, len(body), 64)),
                       "\n", dashes, "END ", kind, dashes, "\n"])
        key = b64(pem)
        quoted = "KEY = (\n" + "".join(f'    "{key[i:i + 64]}"\n' for i in range(0, len(key), 64)) + ")\n"
        texts = {
            "base64 key in quoted lines": quoted,
            "base64 config": f"data:\n  config: {b64(f'password={PASSWORD}')}\n",
            "gzip in base64": "blob: " + base64.b64encode(gz(f"password={PASSWORD}\n".encode())).decode(),
            "hex token": f"token {TOKEN.encode().hex()} end",
        }
        calm = {name: spans(text) for name, text in texts.items()}
        clock = [0.0]

        def jumping():
            clock[0] += 1.0
            return clock[0]
        with mock.patch("time.perf_counter", jumping), mock.patch("time.monotonic", jumping), \
                mock.patch("time.time", jumping):
            busy = {name: spans(text) for name, text in texts.items()}
        for name in texts:
            with self.subTest(name=name):
                self.assertTrue(calm[name], "the calm scan finds the value")
                self.assertEqual(busy[name], calm[name])
        self.assertEqual([t for t, v in calm["base64 key in quoted lines"]], ["SECRET"])
        self.assertGreater(len(calm["base64 key in quoted lines"][0][1]), 2000, "the whole key, not its first line")

    def test_an_unknown_stage_is_refused(self):
        with self.assertRaises(ValueError):
            normalise.normalise("x", ("unwrap",))


if __name__ == "__main__":
    unittest.main()
