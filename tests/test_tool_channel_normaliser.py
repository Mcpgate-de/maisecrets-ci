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
import sys
import unittest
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
        """63 text runs take the candidates of a record; the gzip run then takes the last for its bytes. It must not be
        inflated (it is a cut), or each record inflates with no candidate left. The count is zlib's own output, not the
        charge the code reports. Each record has a run of its own: zlib's memo unpacks equal runs once (#250)."""
        texts = " ".join([b64("abcdefghijklmnopqr")] * (normalise.MAX_CANDIDATES - 1))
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
                    self.assertEqual(sum(made), 0, "a gzip run that takes the last candidate is not inflated")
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

    def test_a_gzip_run_past_the_texts_candidates_is_a_cut(self):
        # Gate B (Opus): after 63 other runs no candidate is left and the gzip run was skipped with no cut
        runs = " ".join(base64.b64encode(f"plain text number {i:02d} of the list".encode()).decode() for i in range(63))
        zipped = base64.b64encode(gz(f"GITHUB_TOKEN={self.TOKEN}\n".encode())).decode()
        with normalise.one_gzip_pool(1_048_576):
            normalise.normalise(runs + " K=" + zipped, ("decode",))
            self.assertEqual(normalise.pool_cuts(), 1)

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

    def test_a_hinted_string_inflates_each_gzip_run_once_and_scans_as_before(self):
        """#250: the late rules scan a hinted string again; that scan takes the gzip output of the first one from the
        pool's memo, not from zlib. It is charged and counted as before, so the findings, the pool and its cuts are
        those of next."""
        _blob, key, _token = self._hinted_runs(29)
        blob = base64.b64encode(gz(b"0" * 30000, 1797818816)).decode()   # the text keeps budget for the key
        text = "A=" + blob + "\nB=" + key
        self.assertTrue(late_rules.hinted(text), "premise: the hinted path")
        got = {}
        for name in ("next", "head"):
            inflated: list = []
            with normalise.one_gzip_pool(1_048_576), self._counted(inflated), \
                    (self._without_memo() if name == "next" else contextlib.nullcontext()):
                found = [(m.kind, m.type, m.start, m.end) for m in detect.scan(text, channel="tool")]
                got[name] = (found, normalise._POOL.get()[0], normalise.pool_cuts(), len(inflated))
        self.assertEqual(got["next"][3], 4, "premise: next inflates each run twice")
        self.assertEqual(got["head"][3], 2, "each run is inflated once")
        self.assertEqual(got["head"][:3], got["next"][:3], "the same findings, pool and cuts as next")
        key_at = text.index(key)
        self.assertIn(key_at, [a for _k, _t, a, b in got["head"][0] if b == key_at + len(key)],
                      "the key run is one hit, whole")

    def test_a_hinted_result_near_the_pool_inflates_once_and_answers_as_before(self):
        """#250: 15 hinted blobs and a hinted key: zlib runs once per distinct run, and the answer is the one of next
        (the late scan still charges the pool, so the key is withheld as on next)."""
        from maisecrets import hooks
        blob, key, token = self._hinted_runs(31)
        self.assertTrue(late_rules.hinted(blob) and late_rules.hinted(key), "premise: the hinted path")
        items = [blob] * 15 + [key]
        got = {}
        for name in ("next", "head"):
            inflated: list = []
            with self._counted(inflated), (self._without_memo() if name == "next" else contextlib.nullcontext()):
                got[name] = (self._plain_json(hooks.post_tool(self._payload(items))), len(inflated))
        self.assertEqual(got["next"][1], 32, "premise: next inflates each run twice")
        self.assertEqual(got["head"][1], 2, "each distinct run is inflated once: the 15 blobs are one")
        self.assertEqual(got["head"][0], got["next"][0], "the same answer as next")
        self.assertEqual(json.loads(got["head"][0])["hookSpecificOutput"]["updatedToolOutput"]["items"][-1],
                         hooks.GZIP_HELD)
        self.assertNotIn(token, got["head"][0])
        self.assertNotIn(key[:40], got["head"][0])

    def test_a_hex_key_after_a_hinted_gzip_run_keeps_its_whole_hit(self):
        """#250, Gate A of 4cc29bc3: a memo that gave the late scan more gzip output than next's second inflate used up
        the text's budget, and a later hex-encoded private key body was no hit. Its hit is the whole hex run, as on
        next, alone and with the same gzip run in an earlier string of the record."""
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

    def test_an_unhinted_gzip_key_after_hinted_blobs_is_withheld_as_before(self):
        """#250, Gate A of 4cc29bc3: a late scan that paid nothing left pool for an unhinted gzip run with a private key
        body inside, which the late rules never read; next withholds that string (its pool is spent), and so does
        head."""
        from maisecrets import hooks
        blob, _key, _token = self._hinted_runs(31)
        der = self._der_body()
        key = next(k for k in (base64.b64encode(gz(b"line\n" * (2000 + i) + der.encode() + b"\n", i)).decode()
                               for i in range(200)) if not late_rules.hinted(k))
        items = [blob] * 15 + [key]
        got = {}
        for name in ("next", "head"):
            with self._without_memo() if name == "next" else contextlib.nullcontext():
                got[name] = self._plain_json(hooks.post_tool(self._payload(items)))
        self.assertEqual(json.loads(got["next"])["hookSpecificOutput"]["updatedToolOutput"]["items"][-1],
                         hooks.GZIP_HELD, "premise: next withholds it")
        self.assertEqual(got["head"], got["next"])
        self.assertNotIn(key[:40], got["head"])

    def test_a_run_read_again_takes_its_text_budget(self):
        """#245, Gate B of #250: a run that the last step of a record scan reads again (read_again) gives its output cut
        to what its text may still decode, and that text's budget pays for it, as a new inflate would."""
        blob = base64.b64encode(gz(b"0" * 30000)).decode()
        raw = base64.b64decode(blob)
        with normalise.one_gzip_pool(1_048_576):
            self.assertEqual(normalise.decode_run(blob), "0" * 30000, "premise: the pool holds the whole output")
            with normalise.read_again():
                budget = normalise.Budget()
                budget.decoded = 10_000
                out = normalise.decode_run(blob, budget=budget)
        self.assertEqual(out, "0" * (10_000 - len(raw)), "the output is cut to the text's budget")
        # the run's bytes take a candidate, its output only bytes (#263)
        self.assertEqual((budget.decoded, budget.candidates), (0, normalise.MAX_CANDIDATES - 1), "the budget pays")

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

    def test_every_gzip_run_past_a_bound_is_a_cut(self):
        """Gate B round 2 of #214: a gzip run after 64 other runs (the budget stops looking), one after a spent
        decoded budget and one over the length bound are cuts, not passed unread, in base64 and in hex. Gzip inside a
        decoded run is no cut (round 3: a Helm release secret, base64 of base64 gzip, would be withheld whole)."""
        zipped = base64.b64encode(gz(f"GITHUB_TOKEN={GzipMembersTests.TOKEN}\n".encode())).decode()

        def cuts(text: str) -> int:
            with normalise.one_gzip_pool(1_048_576):
                normalise.normalise(text, ("decode",))
                return normalise.pool_cuts()
        for n in (63, 64, 100):
            with self.subTest(runs=n):
                runs = " ".join(base64.b64encode(f"plain text number {i:03d} of a list".encode()).decode()
                                for i in range(n))
                self.assertEqual(cuts(runs + " K=" + zipped), 1)
        # the decoded budget is left with less than the gzip run's own bytes: the run is refused before it inflates
        texts = " ".join(base64.b64encode(("x" * 11990 + f"{i:010d}").encode()).decode() for i in range(5))
        raw = base64.b64encode(gz(os.urandom(7000))).decode()
        self.assertEqual(cuts(texts + " K=" + raw), 1)
        big = base64.b64encode(gz(os.urandom(13000))).decode()
        self.assertGreater(len(big), normalise.MAX_RUN, "premise: over the length bound")
        self.assertEqual(cuts("K=" + big), 1)
        # hex, lower and upper case (Gate B round 3, M4)
        hexed = gz(f"GITHUB_TOKEN={GzipMembersTests.TOKEN}\n".encode()).hex()
        for h in (hexed, hexed.upper()):
            with self.subTest(hex=h[:4]):
                runs = " ".join(base64.b64encode(f"plain text number {i:03d} of a list".encode()).decode()
                                for i in range(70))
                self.assertEqual(cuts(runs + " K=" + h), 1)
        bighex = gz(os.urandom(9000)).hex()
        self.assertGreater(len(bighex), normalise.MAX_RUN, "premise: over the length bound")
        self.assertEqual(cuts("K=" + bighex), 1)
        self.assertEqual(cuts("K=" + bighex.upper()), 1)
        inner = base64.b64encode(("data=" + zipped).encode()).decode()
        self.assertEqual(cuts("K=" + inner), 0, "gzip inside a decoded run: no cut, as before (documented)")
        self.assertEqual(cuts("K=" + zipped), 0, "premise: a lone gzip run is read in full")

    def test_a_result_inside_the_pool_is_unchanged(self):
        from maisecrets import hooks
        small = base64.b64encode(gz(b"plain log line without a value\n" * 40)).decode()
        self.assertEqual(hooks.post_tool(self._payload([small, "x"])), {})


class GzipPushesOutARunTests(unittest.TestCase):
    """#263: gzip output takes a part of its text's decode budget. A plain base64 run of text after it that the rest of
    the budget refuses never reached the copy, and no cut said so: the result hook showed the string, and a key in the
    run reached the model unread. Inside a pool such a run is now a cut, so the hook withholds the string. A run that
    the budget refuses without gzip output in the text stays as before (no cut), and so does a run of bytes that are
    no text (it joins no copy either way)."""

    @staticmethod
    def _filler(n: int, seed: int = 7) -> str:
        r = random.Random(seed)
        return "".join(r.choice("0123456789abcdef") for _ in range(n))

    @staticmethod
    def _blob(n: int = 60000) -> str:
        return base64.b64encode(gz(b"0" * n)).decode()

    @staticmethod
    def _item(out: dict, items: list) -> str:
        """The string as the client shows it: no updated output shows the result as the tool gave it."""
        return out.get("hookSpecificOutput", {}).get("updatedToolOutput", {"items": items})["items"][0]

    def _cuts(self, text: str) -> int:
        with normalise.one_gzip_pool(1_048_576):
            normalise.normalise(text, ("decode",))
            return normalise.pool_cuts()

    def test_a_key_body_in_a_run_after_gzip_is_withheld(self):
        """The case of the issue: a hinted string, a gzip run of 60,000 bytes, then a base64 run of text with a DER key
        body (no PEM header) in it."""
        from maisecrets import hooks
        from test_private_key_body import synthetic
        body = base64.b64encode(synthetic(random.Random(263))["rsa-pkcs8"]).decode()
        run = base64.b64encode((self._filler(4000) + "\n" + body + "\n").encode()).decode()
        r = random.Random(2631)
        hint = "M" + "I" + "".join(r.choice(string.ascii_letters) for _ in range(58))
        text = "note " + hint + " end\nA=" + self._blob() + "\nB=" + run + "\n"
        self.assertTrue(late_rules.hinted(text), "premise: the late rules scan the string again")
        self.assertGreater(len(base64.b64decode(run)) + 60000, normalise.MAX_DECODED, "premise: the budget refuses B")
        items = [text]
        out = hooks.post_tool(ResultGzipPoolTests._payload(items))
        self.assertEqual(self._item(out, items), hooks.GZIP_HELD)
        self.assertNotIn(run[:40], json.dumps(out))

    def test_a_token_in_a_run_after_gzip_is_withheld(self):
        """No hint: the ordinary scan alone. The token reaches no rule in the run's base64."""
        from maisecrets import hooks
        run = base64.b64encode((self._filler(6000) + "\nGITHUB_TOKEN=" + TOKEN + "\n").encode()).decode()
        text = "A=" + self._blob() + "\nB=" + run + "\n"
        items = [text]
        out = hooks.post_tool(ResultGzipPoolTests._payload(items))
        self.assertEqual(self._item(out, items), hooks.GZIP_HELD)
        self.assertNotIn(TOKEN, json.dumps(out))
        self.assertNotIn(run[:40], json.dumps(out))

    def test_a_run_the_budget_takes_after_gzip_is_no_cut(self):
        run = b64(self._filler(2000) + "\nGITHUB_TOKEN=" + TOKEN + "\n")
        self.assertEqual(self._cuts("A=" + self._blob() + "\nB=" + run + "\n"), 0, "B fits into the rest")
        self.assertEqual(self._cuts("A=" + self._blob() + "\nB=" + b64(self._filler(6000)) + "\n"), 1)

    def test_bytes_that_are_no_text_after_gzip_are_no_cut(self):
        """A key in DER bytes alone is base64 in the text, where the key rule reads it: no copy needs it."""
        noise = base64.b64encode(random.Random(5).randbytes(6000)).decode()
        self.assertEqual(self._cuts("A=" + self._blob() + "\nB=" + noise + "\n"), 0)

    def test_runs_past_the_budget_without_gzip_are_no_cut(self):
        """Ordinary data: plain runs that spend the budget (bytes or candidates) without gzip withhold nothing."""
        many = "\n".join("K%d=%s" % (i, b64("line %d of a config file, no value in it" % i)) for i in range(80))
        self.assertGreater(80, normalise.MAX_CANDIDATES, "premise: more runs than candidates")
        self.assertEqual(self._cuts(many), 0)
        big = "\n".join("K%d=%s" % (i, b64(self._filler(9000, i))) for i in range(9))
        self.assertGreater(9 * 9000, normalise.MAX_DECODED, "premise: more bytes than the budget")
        with mock.patch.object(normalise, "_first_missed_without_gzip", side_effect=AssertionError("read again")):
            self.assertEqual(self._cuts(big), 0, "cost: no text without gzip is read a second time")

    @staticmethod
    def _small_gzip_lines(n: int) -> str:
        return "\n".join("G%d=%s" % (i, base64.b64encode(gz(b"small gzip part %d of a list\n" % i)).decode())
                         for i in range(n))

    def _rest_after(self, blob: str) -> int:
        """The decoded bytes a text's budget has left after the gzip run alone, inside a pool."""
        budget = normalise.Budget()
        with normalise.one_gzip_pool(1_048_576):
            self.assertIsNotNone(normalise.decode_run(blob, budget=budget))
            self.assertEqual(normalise.pool_cuts(), 0, "premise: the gzip run is read in full")
        return budget.decoded

    @staticmethod
    def _words(n: int) -> str:
        """Plain text of exactly n characters with no run in it."""
        return ("plain report words " * (n // 19 + 1))[:n]

    def test_small_gzip_runs_leave_a_later_run_its_candidate(self):
        """Ordinary data: the output of a gzip run takes bytes, no candidate (its run took one), so 32 small gzip runs
        leave a later run of text its candidate: it is decoded and read, not withheld. Until #263 each gzip run took
        two, and the run after them was neither decoded nor a cut."""
        report = "ordinary daily report for December, nothing secret in it"
        text = self._small_gzip_lines(32) + "\nB=" + b64(report) + "\n"
        self.assertGreaterEqual(len(b64(report)), normalise.MIN_B64, "premise: B is a candidate")
        with normalise.one_gzip_pool(1_048_576):
            copy = normalise.normalise(text, ("decode",)).text
            self.assertEqual(normalise.pool_cuts(), 0)
        self.assertIn(report, copy)
        self.assertIn("small gzip part 31 of a list", copy)

    def test_a_run_after_gzip_and_the_exact_rest_is_a_cut(self):
        """A plain run that takes the exact rest after the gzip output spends the bytes of the budget; the decode stage
        looks at no run after it, and such a run is a cut (it decodes nothing to decide)."""
        blob = self._blob()
        rest = self._rest_after(blob)
        self.assertGreater(rest, 100, "premise: room for B")
        report = self._words(rest)
        text = "A=" + blob + "\nB=" + b64(report) + "\n"
        with normalise.one_gzip_pool(1_048_576):
            copy = normalise.normalise(text, ("decode",)).text
            self.assertEqual(normalise.pool_cuts(), 0, "premise: B takes the exact rest, no run follows")
        self.assertIn(report, copy)
        self.assertEqual(self._cuts(text + "C=" + b64("GITHUB_TOKEN=" + TOKEN) + "\n"), 1)

    def test_a_run_inside_a_decoded_run_after_the_exact_rest_is_a_cut(self):
        """B's own bytes and its first inner run take the exact rest; a later inner run is a cut, plain words of the
        same length in its place are none."""
        blob = self._blob()
        rest = self._rest_after(blob)
        first = self._words(40)
        head = "x=" + b64(first) + " "
        tail = " y=" + b64("GITHUB_TOKEN=" + TOKEN)
        words = self._words(rest - len(first) - len(head) - len(tail))
        with_run, without = head + words + tail, head + words + self._words(len(tail))
        self.assertEqual(len(with_run) + len(first), rest)
        with normalise.one_gzip_pool(1_048_576):
            copy = normalise.normalise("A=" + blob + "\nB=" + b64(without) + "\n", ("decode",)).text
            self.assertEqual(normalise.pool_cuts(), 0, "premise: no run follows the exact rest")
        self.assertIn(first, copy, "premise: the inner run is decoded")
        self.assertEqual(self._cuts("A=" + blob + "\nB=" + b64(with_run) + "\n"), 1)

    def test_the_bytes_of_a_gzip_run_push_out_a_run_too(self):
        """Gate B of #263: the gzip run's own bytes take the budget too (they keep their charge, #113). Plain runs of
        54 KB, a gzip run of 4,000 random bytes (its bytes about equal its output), then a token run: a cut, and none
        without the gzip run. So are five small gzip members, each with 12 KB of zero padding."""
        r = random.Random(11)
        plain = "\n".join("P%d=%s" % (i, b64(self._filler(9000, 50 + i))) for i in range(6))
        token = "\nB=" + b64(self._filler(9000) + "\nGITHUB_TOKEN=" + TOKEN + "\n") + "\n"
        noisy = base64.b64encode(gz(r.randbytes(4000))).decode()
        self.assertEqual(self._cuts(plain + token), 0, "premise: without the gzip run the token run is read")
        self.assertEqual(self._cuts(plain + "\nA=" + noisy + token), 1)
        padded = "\n".join("G%d=%s" % (i, base64.b64encode(gz(b"tiny %d" % i) + b"\x00" * 12000).decode())
                           for i in range(5))
        self.assertEqual(self._cuts(padded + "\n"), 0, "premise: each padded member is read in full")
        self.assertEqual(self._cuts(padded + token), 1)

    def test_a_run_too_large_without_gzip_is_no_cut(self):
        """Only a run that the budget would take without the gzip is pushed out: one larger than that is no cut, at the
        exact bound it is one."""
        blob = base64.b64encode(gz(b"small gzip part of a list\n")).decode()
        plain = "\n".join("P%d=%s" % (i, b64(self._words(12000))) for i in range(5))
        room = normalise.MAX_DECODED - 5 * 12000
        for size, want in ((room, 1), (room + 1, 0), (room + 3000, 0)):
            with self.subTest(size=size):
                text = "A=" + blob + "\n" + plain + "\nB=" + b64(self._words(size)) + "\n"
                self.assertEqual(self._cuts(text), want)

    def test_a_run_over_max_run_after_the_exact_rest_is_no_cut(self):
        """A run over MAX_RUN is never decoded, with gzip or without: after the spent budget it is no cut either."""
        blob = self._blob()
        rest = self._rest_after(blob)
        long_run = b64(self._words(normalise.MAX_RUN))
        self.assertGreater(len(long_run), normalise.MAX_RUN)
        text = "A=" + blob + "\nB=" + b64(self._words(rest)) + "\nC=" + long_run + "\n"
        self.assertEqual(self._cuts(text), 0)

    def test_a_run_in_a_record_field_after_gzip_is_a_cut(self):
        """findings_by_leaf inside a pool: its field budgets count no #263 cut, but a scan of the field string alone
        does, so the pool counts one for the field with the gzip and the run; gzip in another field pushes out nothing.
        No caller withholds on these cuts: the result hook scans each string alone (docs/KNOWN-GAPS.md, #116)."""
        from maisecrets.detection import Active, Detector
        detector = Detector(regions=Active(regions=("generic",), languages=("en",), source="record test"))
        run = b64(self._filler(6000) + "\nGITHUB_TOKEN=" + TOKEN + "\n")
        for record, cut in (({"log": "A=" + self._blob() + "\nB=" + run, "n": 1}, True),
                            ({"blob": self._blob(), "log": "B=" + run, "n": 1}, False)):
            with self.subTest(fields=sorted(record)), normalise.one_gzip_pool(1_048_576):
                leaves.findings_by_leaf(detector, [record], channel="tool")
                self.assertEqual(normalise.pool_cuts() > 0, cut)

    def test_gzip_inside_a_decoded_run_counts_in_the_read_without_gzip(self):
        """Gzip inside a decoded run is never inflated, so its bytes are ordinary bytes in both reads: three such runs
        and a run of text pass 64 KB without the small gzip run too, so the text is no cut."""
        r = random.Random(2633)
        nested = ["H%d=%s" % (i, base64.b64encode(base64.b64encode(gz(r.randbytes(9000)))).decode())
                  for i in range(3)]
        self.assertTrue(all(len(h) - 3 <= normalise.MAX_RUN for h in nested), "premise: each run is decoded")
        blob = base64.b64encode(gz(b"small gzip part of a list\n")).decode()
        text = "A=" + blob + "\n" + "\n".join(nested) + "\nT=" + b64(self._words(3000)) + "\n"
        self.assertEqual(self._cuts(text), 0)
        self.assertEqual(self._cuts("A=" + blob + "\nT=" + b64(self._words(3000)) + "\n"), 0, "premise: T fits alone")

    def test_the_read_without_gzip_counts_no_cut_of_its_own(self):
        """The read without gzip only answers: a gzip run over MAX_RUN or one its budget refuses is no cut there (the
        first read counted it)."""
        long_gzip = base64.b64encode(gz(random.Random(1).randbytes(13000))).decode()
        self.assertGreater(len(long_gzip), normalise.MAX_RUN)
        texts = [b64(self._words(12000)) for _ in range(5)]
        nested = base64.b64encode(base64.b64encode(gz(random.Random(2).randbytes(4000)))).decode()
        with normalise.one_gzip_pool(1_048_576):
            self.assertIsNone(normalise._first_missed_without_gzip([long_gzip] + texts + [nested]))
            self.assertEqual(normalise.pool_cuts(), 0)

    @staticmethod
    def _prose(n: int, seed: int = 1) -> str:
        r = random.Random(seed)
        words = "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima mike".split()
        return " ".join(r.choice(words) for _ in range(n // 4 + 1))[:n]

    def test_a_key_before_a_tail_that_passes_a_bound_is_withheld(self):
        """Gate B round 3: the gzip pushes out the run with the key, and the text after it passes 64 KB or 64 runs also
        without gzip. The read without gzip then misses a run far after the key: still a cut."""
        from maisecrets import hooks
        key = "GITHUB_TOKEN=" + TOKEN
        gz60 = self._blob()
        k = b64(self._prose(6000, 777) + "\n" + key)
        prose = "\n".join("F%d=%s" % (i, b64(self._prose(9000, i))) for i in range(8))
        tiny = "\n".join("T%d=%s" % (i, b64(self._prose(40, i))) for i in range(70))
        big = "\n".join("F%d=%s" % (i, b64(self._prose(12000, 90 + i))) for i in range(6))
        raw = (self._prose(6000, 779) + "\n" + "???>>>" * 4 + "\n" + key).encode()
        url = base64.urlsafe_b64encode(raw + b" " * (len(raw) % 3 == 0)).decode()
        self.assertTrue("-" in url and "_" in url and url.endswith("="), "premise: the url-safe alphabet and padding")
        nested = b64("x=" + b64(self._prose(6000)) + " y=" + b64(key))
        cases = {"72 KB of prose": "A=" + gz60 + "\nB=" + k + "\n" + prose + "\n",
                 "prose before the key": "A=" + gz60 + "\nP=" + b64(self._prose(3000)) + "\nB=" + k + "\n" + prose,
                 "70 small runs": "A=" + gz60 + "\nB=" + k + "\n" + tiny + "\n",
                 "6 runs of 12 KB": "A=" + gz60 + "\nB=" + k + "\n" + big + "\n",
                 "url-safe": "A=" + gz60 + "\nB=" + url + "\n" + prose + "\n",
                 "nested": "A=" + gz60 + "\nB=" + nested + "\n" + prose + "\n"}
        for name, text in cases.items():
            with self.subTest(case=name):
                self.assertEqual(self._cuts(text), 1)
        text = cases["70 small runs"]
        out = hooks.post_tool(ResultGzipPoolTests._payload([text]))
        self.assertEqual(self._item(out, [text]), hooks.GZIP_HELD)
        self.assertNotIn(TOKEN, json.dumps(out))

    def test_a_run_next_to_the_edge_of_the_read_without_gzip_is_no_cut(self):
        """The gap that stays (docs/KNOWN-GAPS.md): the gzip pushes out the run right before the first run that the
        read without gzip misses. A small gzip moves that edge by one run on ordinary data, so that run is no cut. One
        run earlier it is a cut."""
        out = base64.b64encode(gz(self._prose(10000, 5).encode())).decode()
        runs = ["P%d=%s" % (i, b64(self._prose(12000, 20 + i))) for i in range(6)]
        self.assertEqual(self._cuts("A=" + out + "\n" + "\n".join(runs) + "\n"), 0, "missed at 5, edge at 6")
        self.assertEqual(self._cuts("A=" + self._blob() + "\n" + "\n".join(runs) + "\n"), 1, "missed at 1, edge at 6")
        mid = base64.b64encode(gz(self._prose(20000, 6).encode())).decode()
        self.assertEqual(self._cuts("A=" + mid + "\n" + "\n".join(runs) + "\n"), 1, "a refused run at 4, edge at 6")

    def test_the_read_without_gzip_stops_at_its_first_miss(self):
        """Cost: the read without gzip decodes no run after its first miss. The gzip run pushes out the run at 1; the
        read without gzip misses the run at 8 (the eighth run of 9 KB passes 64 KB) and decodes none of the 12 after
        it."""
        runs = [self._blob()] + [b64(self._prose(9000, 80 + i)) for i in range(20)]
        text = "\n".join("R%d=%s" % (i, r) for i, r in enumerate(runs)) + "\n"
        calls = []
        real = normalise.decode_run

        def spy(run, depth=normalise.MAX_DEPTH, budget=None):
            if budget is not None and budget.nogz and depth == normalise.MAX_DEPTH:
                calls.append(run)
            return real(run, depth, budget)
        with mock.patch.object(normalise, "decode_run", spy):
            self.assertEqual(self._cuts(text), 1)
        self.assertEqual(len(calls), 9, "the gzip run and the runs up to the first one past 64 KB")

    def test_a_run_of_bytes_that_are_no_text_counts_toward_the_distance_to_the_edge(self):
        """The distance to the edge counts runs, also runs of bytes that are no text (fail closed): 600 random bytes
        between the last two runs of text move the edge of the read without gzip from 6 to 7, so the run missed at 5
        is a cut."""
        out = base64.b64encode(gz(self._prose(10000, 5).encode())).decode()
        runs = ["P%d=%s" % (i, b64(self._prose(12000, 20 + i))) for i in range(6)]
        noise = "N=" + base64.b64encode(random.Random(3).randbytes(600)).decode()
        self.assertEqual(self._cuts("A=" + out + "\n" + "\n".join(runs) + "\n"), 0, "missed at 5, edge at 6")
        spaced = runs[:5] + [noise] + runs[5:]
        self.assertEqual(self._cuts("A=" + out + "\n" + "\n".join(spaced) + "\n"), 1, "missed at 5, edge at 7")

    def test_the_look_after_a_spent_budget_counts_the_runs_it_passes(self):
        """The first run of text after a spent budget is missed at its own place, not at the first run after the spend:
        a run of bytes that are no text between them counts. Here the missed run is the one right before the edge of
        the read without gzip (the gap), so it is no cut. Two places before the edge it is one."""
        small = base64.b64encode(gz(self._prose(10000, 5).encode())).decode()
        full = [b64(self._prose(12000, 60 + i)) for i in range(4)]
        budget = normalise.Budget()
        with normalise.one_gzip_pool(1_048_576):
            for run in [small] + full:
                self.assertIsNotNone(normalise.decode_run(run, budget=budget))
        rest = b64(self._words(budget.decoded))
        noise = base64.b64encode(random.Random(3).randbytes(600)).decode()
        runs = [small] + full + [rest, noise, b64(self._prose(8000, 70)), b64(self._prose(8000, 71))]
        text = "\n".join("R%d=%s" % (i, r) for i, r in enumerate(runs)) + "\n"
        self.assertEqual(self._cuts(text), 0, "missed at 7, edge at 8")
        runs.insert(6, b64(self._prose(4000, 72)))
        text = "\n".join("R%d=%s" % (i, r) for i, r in enumerate(runs)) + "\n"
        self.assertEqual(self._cuts(text), 1, "missed at 6, edge at 8: two places before it")

    def test_broken_gzip_runs_that_push_out_a_run_are_a_cut(self):
        """Gate B round 3: gzip runs with a valid header and a broken body give no output, but their bytes take the
        budget, so they push out a later run of text as an inflated run does."""
        r = random.Random(9)
        broken = "\n".join("G%d=%s" % (i, base64.b64encode(gz(b"x")[:10] + r.randbytes(10500)).decode())
                           for i in range(6))
        self.assertEqual(self._cuts(broken + "\nB=" + b64(self._prose(4000)) + "\n"), 1)

    def test_a_gzip_run_takes_no_candidate_in_the_read_without_gzip(self):
        """In the first read a gzip run takes one candidate and keeps it; in the read without gzip it takes none. Here
        the run of text after 62 others is pushed out only by the gzip bytes, and the read without gzip reads every
        run: a cut. If the gzip run took a candidate there, that read would miss the last run, right after the edge."""
        small = ["T%d=%s" % (i, b64("line %d of a config file, no value in it" % i)) for i in range(62)]
        last = "C=" + b64("the last line of the report, nothing in it")
        text = "\n".join(["A=" + self._blob()] + small + ["B=" + b64(self._prose(6000)), last])
        self.assertEqual(self._cuts(text + "\n"), 1)

    def test_a_gzip_run_after_the_spent_budget_is_one_cut(self):
        """A gzip run after the spent budget is a cut, and the text needs no second read for a run of text after it."""
        blob = self._blob()
        text = ("A=" + blob + "\nB=" + b64(self._words(self._rest_after(blob))) + "\nC=" +
                base64.b64encode(gz(b"small gzip part of a list\n")).decode() + "\nD=" + b64(self._prose(3000)) + "\n")
        with mock.patch.object(normalise, "_first_missed_without_gzip", side_effect=AssertionError("read again")):
            self.assertEqual(self._cuts(text), 1)

    def test_a_run_of_max_run_after_the_exact_rest_is_a_cut(self):
        """A run of exactly MAX_RUN characters is decoded: after the spent budget it is looked at, and pushed out."""
        blob = self._blob()
        rest = self._rest_after(blob)
        run = b64(self._words(normalise.MAX_RUN * 3 // 4))
        self.assertEqual(len(run), normalise.MAX_RUN, "premise: the run is MAX_RUN long")
        text = "A=" + blob + "\nB=" + b64(self._words(rest)) + "\nC=" + run + "\n"
        self.assertEqual(self._cuts(text), 1)

    def test_text_runs_past_the_budget_with_a_small_gzip_are_no_cut(self):
        """Gate B round 2: a small gzip run moves the 64 KB edge of a text whose runs of text pass 64 KB alone. Such a
        text is read in part without its gzip too (docs/KNOWN-GAPS.md), so it is no cut, whatever the gzip size."""
        for n, size in ((20, 4500), (16, 4500), (12, 6000), (40, 2000)):
            plain = "\n".join("CFG_%d=%s" % (i, b64(self._words(size))) for i in range(n))
            self.assertGreater(n * size, normalise.MAX_DECODED, "premise: the text runs alone pass 64 KB")
            for out in (30, 300, 2000):
                blob = base64.b64encode(gz(("dashboard panel line\n" * (out // 21 + 1))[:out].encode())).decode()
                with self.subTest(n=n, size=size, gzip=out):
                    self.assertEqual(self._cuts("BLOB=" + blob + "\n" + plain + "\n"), 0)

    def test_a_list_of_helm_releases_is_no_cut(self):
        """Gate B round 2: kubectl get secrets -o yaml with several Helm release revisions (base64 of base64 gzip) and
        tokens. The gzip inside a decoded run is not inflated, so it pushes out no run: nothing is withheld."""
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
                "header.%s.signature" % b64(self._words(300 + i)))) for i in range(2)]
            text = "apiVersion: v1\nitems:\n" + "".join(items) + "kind: List\n"
            with self.subTest(revs=revs):
                with mock.patch.object(normalise, "_first_missed_without_gzip",
                                       side_effect=AssertionError("read again")):
                    self.assertEqual(self._cuts(text), 0, "cost: gzip that is not inflated reads nothing again")
                out = hooks.post_tool(ResultGzipPoolTests._payload([text]))
                self.assertNotEqual(self._item(out, [text]), hooks.GZIP_HELD)

    def test_a_read_again_gives_no_output_for_a_gzip_run_past_the_last_candidate(self):
        """Read again from the pool (#245): a gzip run that takes the last candidate gives no output there either, as
        in a first read, also when an earlier text inflated the same run."""
        blob = base64.b64encode(gz(b"inflated words of a small list\n")).decode()
        texts = "\n".join("T%d=%s" % (i, b64("line %d of a config file, no value in it" % i))
                          for i in range(normalise.MAX_CANDIDATES - 1))
        with normalise.one_gzip_pool(1_048_576):
            self.assertIn("inflated words", normalise.normalise("A=" + blob + "\n", ("decode",)).text)
            with normalise.read_again():
                copy = normalise.normalise(texts + "\nA=" + blob + "\n", ("decode",)).text
        self.assertIn("line 62 of a config file", copy, "premise: the text runs are read")
        self.assertNotIn("inflated words", copy)

    def test_a_run_past_64_runs_after_gzip_is_no_cut(self):
        """The first read notes no missed run once its 64 candidates are taken, and a gzip run takes one: the run after
        the 64th run is no cut. Without the gzip run all 64 runs of text would be read, so this is a known gap
        (docs/KNOWN-GAPS.md); it costs no decode of the runs after the last candidate."""
        small = "\n".join("K%d=%s" % (i, b64("line %d of a config file, no value in it" % i)) for i in range(63))
        blob = base64.b64encode(gz(b"small gzip part of a list\n")).decode()
        text = "A=" + blob + "\n" + small + "\nB=" + b64("GITHUB_TOKEN=" + TOKEN) + "\n"
        self.assertEqual(self._cuts(text), 0)
        # a record scan gives a field's runs to decode_run with no spent check: the run after 64 is refused there
        budget = normalise.Budget()
        with normalise.one_gzip_pool(1_048_576):
            for m in normalise.RUN_RE.finditer(text):
                normalise.decode_run(m.group(0), budget=budget)
            self.assertEqual(budget.candidates, 0, "premise: B came after the last candidate")
            self.assertTrue(budget.gz, "premise: gzip took bytes")
            self.assertEqual(normalise.pool_cuts(), 0)

    def test_one_cut_per_text_however_many_runs_are_pushed_out(self):
        """One cut withholds the string: after the first run pushed out, later refused runs are not read for text."""
        runs = "\n".join("B%d=%s" % (i, b64(self._filler(6000, i))) for i in range(5))
        self.assertEqual(self._cuts("A=" + self._blob() + "\n" + runs + "\n"), 1)

    def test_a_read_again_counts_the_run_as_its_first_read(self):
        """The last step of a record scan reads a string again from the pool (#245): its gzip output takes the budget
        as in the first read, so the run it pushes out is a cut there too."""
        text = "A=" + self._blob() + "\nB=" + b64(self._filler(6000)) + "\n"
        with normalise.one_gzip_pool(1_048_576):
            normalise.normalise(text, ("decode",))
            self.assertEqual(normalise.pool_cuts(), 1)
            with normalise.read_again():
                normalise.normalise(text, ("decode",))
            self.assertEqual(normalise.pool_cuts(), 2)

    def test_a_spent_budget_without_gzip_decodes_no_run_after_it(self):
        """The check after a spent budget costs nothing where no gzip output took a part of it."""
        many = "\n".join("K%d=%s" % (i, b64("line %d of a config file, no value in it" % i)) for i in range(200))
        calls = []
        real = normalise._bytes

        def spy(run):
            calls.append(run)
            return real(run)
        with mock.patch.object(normalise, "_bytes", spy), normalise.one_gzip_pool(1_048_576):
            normalise.normalise(many, ("decode",))
        self.assertEqual(len(calls), normalise.MAX_CANDIDATES, "each run up to the spent budget, once")

    def test_runs_after_many_gzip_runs_are_each_decoded_once(self):
        """Cost: after small gzip runs each later run is decoded once, as in a text without gzip (runs of bytes that
        are no text give their candidate back, #113), inside a pool and outside; no check decodes a run again."""
        noise = [base64.b64encode(random.Random(i).randbytes(30)).decode()
                 for i in range(200)]
        text = self._small_gzip_lines(32) + "\n" + "\n".join("N%d=%s" % (i, s) for i, s in enumerate(noise)) + "\n"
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
                self.assertEqual(len(calls), 232, "each of the 232 runs once")
                self.assertEqual(len(set(calls)), 232)

    def test_runs_after_a_spent_budget_with_gzip_are_decoded_at_most_twice(self):
        """Cost: a gzip run and a plain run that take the exact rest spend the bytes. Inside a pool the look after them
        decodes each later run once and stops at the first run of text; outside a pool it decodes none. Only a run of
        text there reads the text again without gzip. The read and the look decode different runs, so with the read
        without gzip each run is decoded at most twice: A, B, the first tail and K twice, the second tail once (after
        K the look stops), and the token inside K once (607 in all)."""
        blob = self._blob()

        def tail(seed: int) -> list:
            return ["N%d=%s" % (seed + i, base64.b64encode(random.Random(seed + i).randbytes(30)).decode())
                    for i in range(200)]
        first, second = tail(0), tail(1000)
        a, b = "A=" + blob, "B=" + b64(self._words(self._rest_after(blob)))
        k = "K=" + b64("GITHUB_TOKEN=" + TOKEN)
        plain = "\n".join([a, b] + first) + "\n"
        keyed = "\n".join([a, b] + first + [k] + second) + "\n"
        for text, pooled, want, cut in ((plain, True, 202, 0), (plain, False, 2, 0), (keyed, True, 607, 1)):
            with self.subTest(pool=pooled, cut=cut):
                calls = []
                real = normalise._bytes

                def spy(run):
                    calls.append(run)
                    return real(run)
                with mock.patch.object(normalise, "_bytes", spy), \
                        (normalise.one_gzip_pool(1_048_576) if pooled else contextlib.nullcontext()):
                    normalise.normalise(text, ("decode",))
                    cuts = normalise.pool_cuts()
                self.assertEqual(len(calls), want)
                self.assertEqual(cuts, cut)
                got = collections.Counter(calls)
                if not cut:
                    self.assertEqual(max(got.values()), 1, "no run twice")
                    continue
                for line, times in ([(a, 2), (b, 2), (k, 2)] + [(n, 2) for n in first] + [(n, 1) for n in second]):
                    self.assertEqual(got[line.split("=", 1)[1]], times, line[:8])
                self.assertEqual(got[TOKEN], 1, "the token inside K: the read without gzip only")

    def test_runs_after_the_last_candidate_are_not_decoded(self):
        """Cost (codex round 2): a gzip run and 63 runs of text take the 64 candidates. No later run can be pushed out
        (no candidate is left), so the check decodes none of the 200 after them: 64 calls, no cut. Until the fix 264."""
        plain = ["K%d=%s" % (i, b64("line %d of a config file, no value in it" % i))
                 for i in range(normalise.MAX_CANDIDATES - 1 + 200)]
        text = self._small_gzip_lines(1) + "\n" + "\n".join(plain) + "\n"
        calls = []
        real = normalise._bytes

        def spy(run):
            calls.append(run)
            return real(run)
        with mock.patch.object(normalise, "_bytes", spy), normalise.one_gzip_pool(1_048_576):
            normalise.normalise(text, ("decode",))
            cuts = normalise.pool_cuts()
        self.assertEqual(len(calls), normalise.MAX_CANDIDATES)
        self.assertEqual(cuts, 0)

    def test_no_check_outside_a_pool(self):
        """Outside a pool a cut counts nowhere: the refused run is not read for text. Inside a pool it is read twice:
        once for the note, once in the read without gzip."""
        run = b64(self._filler(6000))
        text = "A=" + self._blob() + "\nB=" + run + "\n"
        refused = base64.b64decode(run)
        for pooled, want in ((True, 2), (False, 0)):
            with self.subTest(pool=pooled):
                seen = []
                real = normalise._text

                def spy(raw):
                    seen.append(raw == refused)
                    return real(raw)
                with mock.patch.object(normalise, "_text", spy), \
                        (normalise.one_gzip_pool(1_048_576) if pooled else contextlib.nullcontext()):
                    normalise.normalise(text, ("decode",))
                self.assertEqual(sum(seen), want)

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
        self.assertLess(budget.candidates, normalise.MAX_CANDIDATES, "a gzip run keeps its charge")
        budget.candidates = 1   # the run takes the last candidate, so the inflate is refused
        self.assertIsNone(normalise.decode_run(bomb, budget=budget))
        self.assertEqual(budget.candidates, 0, "a refused inflate gives nothing back")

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
