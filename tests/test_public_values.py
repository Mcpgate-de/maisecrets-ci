"""Values with the shape of personal data that name no person (detection/public_values.py, ideas from Cloakroom 1.4.0):
a bank number that is a run or one repeated digit, and a North American toll-free number in its NANP form. Invented
values."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import detect, regions  # noqa: E402
from maisecrets.detection import public_values  # noqa: E402


def types(text: str, regs: tuple = ("generic", "de", "us")) -> list:
    act = regions.Active(regions=regs, languages=("en", "de"), source="test")
    with detect.Detector(regions=act).activate():
        return [m.type for m in detect.scan(text, channel="tool")]


class PublicValueTests(unittest.TestCase):
    def test_a_run_or_a_repeated_digit_is_no_bank_number(self):
        for text in ("account number: 12345678", "account number: 98765432", "account number: 0000000000"):
            with self.subTest(text=text):
                self.assertNotIn("US_BANK_NUMBER", types(text))
        self.assertIn("US_BANK_NUMBER", types("account number: 48172930"))

    def test_a_toll_free_number_is_no_persons_phone(self):
        for text in ("phone: 1-800-555-7788", "Call us: (888) 412-7790", "phone: +1 866 412 7790"):
            with self.subTest(text=text):
                self.assertNotIn("PHONE", types(text))
        for text in ("phone: (415) 820-4471", "Tel.: 0800 123 4567", "phone: (812) 412-7790", "phone: (880) 412-7790"):
            with self.subTest(text=text):
                self.assertIn("PHONE", types(text), "a geographic number, and a German 0800 number by its region")

    def test_an_indian_mobile_that_starts_like_a_toll_free_number_stays_a_phone(self):
        # Gate A: Indian mobiles start with 8 too; their 5-5 form and any form under region in stay a hit
        self.assertIn("PHONE", types("Mobile: 88823 45671", ("generic", "in")))
        self.assertIn("PHONE", types("Mobile: 888 234 5671", ("generic", "us", "in")))
        self.assertIn("PHONE", types("customer phone 1 888 234 5671", ("generic", "us", "in")))

    def test_a_birthday_label_and_an_ordinal_day_give_a_birth_date(self):
        # Cloakroom 1.4.0 rules.py:131 finds these; maisecrets 0.9.10 did not
        for text in ("birthday: 1987-03-14", "Birthday: March 14, 1987", "b-day: 14.03.1987",
                     '{"birthday": "1987-03-14"}',
                     "born on 14th March 1987", "born on March 14th, 1987", "DOB: 14th Mar 1987"):
            with self.subTest(text=text):
                self.assertIn("BIRTH_DATE", types(text))
        for text in ("birthday: tomorrow", "birthday party on 2026-11-20", "the 4th quarter 2020 report",
                     "birthday_reminder_at: 2026-03-14", "birthdays: 3", '{"birthday": "0001-01-01T00:00:00Z"}',
                     "nobirthday: 1987-03-14"):
            with self.subTest(text=text):
                self.assertNotIn("BIRTH_DATE", types(text))

    def test_the_bounds_of_the_checks(self):
        nv = public_values.no_person_value
        self.assertFalse(nv("12345", "US_BANK_NUMBER"), "too short to be a placeholder run")
        self.assertFalse(nv("12345678", "PHONE"), "a run is no toll-free number")
        self.assertFalse(nv("+44 800 412 7790", "PHONE"), "toll-free is a North American rule")
        self.assertFalse(nv("8004127790", "PHONE"), "ten digits without the NANP grouping")


class PublicIdentifierTests(unittest.TestCase):
    """#322: a publishable key and a Twilio Account SID are public by their vendor's documentation; the secret keys
    and the Auth Token next to them stay hits."""
    PK = "pk" + "_live_" + "51HxQ2bKt9Zr4Lm8Np3Vw7Yc" + "Ds6Fg1Jk0Qa2Xe"
    PK_TEST = "pk" + "_test_" + "51HxQ2bKt9Zr4Lm8Np3Vw7Yc"
    SK = "sk" + "_live_" + "51HxQ2bKt9Zr4Lm8Np3Vw7Yc" + "Ds6Fg1Jk0Qa2Xe"
    RK = "rk" + "_live_" + "51HxQ2bKt9Zr4Lm8Np3Vw7Yc" + "Ds6Fg1Jk0Qa2Xe"
    SK_TEST = "sk" + "_test_" + "51HxQ2bKt9Zr4Lm8Np3Vw7Yc"
    SID = "AC" + "3f9a1c7e2b8d4f6a" + "0c5e9b1d7f3a8c2e"
    HEX32 = "9c2e7a1f4b8d3e6a" + "0f5c1b9d7e2a4c8f"

    def values(self, text: str, channel: str) -> list:
        with detect.Detector(regions=regions.Active(regions=("generic",), languages=("en",), source="test")).activate():
            return [(m.type, text[m.start:m.end]) for m in detect.scan(text, channel=channel)]

    def test_a_publishable_key_is_no_secret(self):
        # only where the key of its own field is made of allowed parts alone
        for text in ("STRIPE_PUBLISHABLE_KEY=" + self.PK,
                     'export NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY="' + self.PK_TEST + '"', "STRIPE_PK=" + self.PK,
                     '  - stripe-publishable-key: ' + self.PK, '{"clerkPublishableKey": "' + self.PK + '"}'):
            for channel in ("tool", "prompt"):
                with self.subTest(text=text[:16], channel=channel):
                    self.assertEqual(self.values(text, channel), [])

    def test_a_pk_key_without_its_provider_stays_a_secret(self):
        # betterleaks' condition: another service may use pk_test_ for a secret
        for text in ('api_key = "' + self.PK + '"', "key: " + self.PK_TEST, '{"publishableKey": "' + self.PK + '"}'):
            for channel in ("tool", "prompt"):
                with self.subTest(text=text[:10], channel=channel):
                    self.assertEqual([t for t, _ in self.values(text, channel)], ["SECRET"])

    def test_a_public_id_in_a_password_or_auth_field_stays_a_secret(self):
        for v in (self.PK, self.SID):
            for text in ("stripe twilio password: " + v, '{"stripe_password": "' + v + '"}',
                         "Authorization: Bearer " + v, "stripe twilio token=" + v,
                         "stripe twilio mysql -u bob -p" + v):
                for channel in ("tool", "prompt"):
                    with self.subTest(v=v[:4], text=text[:14], channel=channel):
                        self.assertIn(("SECRET", v), self.values(text, channel))
            # forms of the tool channel only
            for text in ("stripe twilio\nuser,password\nbob," + v + "\n", "stripe twilio login bob / " + v):
                with self.subTest(v=v[:4], text=text[:20]):
                    self.assertIn(("SECRET", v), self.values(text, "tool"))
        text = "stripe\n| user | password |\n|---|---|\n| bob | " + self.PK + " |"
        self.assertIn(("SECRET", self.PK), self.values(text, "tool"), "a password column")

    def test_an_unknown_part_in_a_public_key_keeps_the_hit(self):
        # no list of bad words decides: each of these parts is unknown, so the key is no public key
        for word in ("pass", "pwd", "secret", "token", "bearer", "basic", "auth", "credential", "private", "sign",
                     "kennwort", "contrasena", "privkey", "creds", "cookie", "session", "salt", "seed", "otp", "hmac",
                     "psk", "pw", "psw", "mdp", "clave", "geheim", "jwt", "nonce", "exampleco"):
            for text, v in (("STRIPE_" + word.upper() + "_PUBLISHABLE_KEY=" + self.PK, self.PK),
                            ('{"stripe' + word.capitalize() + 'PublishableKey": "' + self.PK + '"}', self.PK),
                            ("stripe_publishable_key_" + word + ": " + self.PK, self.PK),
                            ("TWILIO_ACCOUNT_SID_" + word.upper() + "=" + self.SID, self.SID),
                            ('{"' + word + 'AccountSid": "' + self.SID + '"}', self.SID)):
                for channel in ("tool", "prompt"):
                    with self.subTest(word=word, text=text[:12], channel=channel):
                        self.assertTrue(self.masked(text, v, channel))

    def test_a_value_that_holds_more_than_the_id_keeps_the_hit(self):
        for text, v in (('{"accountSid": "' + self.SID + '.prod01"}', self.SID),
                        ('{"accountSid": "' + self.SID + '/Calls"}', self.SID),
                        ('{"accountSid": "' + self.SID + ' 9f3a2b"}', self.SID),
                        ('STRIPE_PUBLISHABLE_KEY="' + self.PK + ' backup"', self.PK),
                        ("'TWILIO_ACCOUNT_SID\"=" + self.SID, self.SID),
                        ("'STRIPE_PUBLISHABLE_KEY\"=" + self.PK, self.PK)):
            for channel in ("tool", "prompt"):
                with self.subTest(text=text[:20], channel=channel):
                    self.assertTrue(self.masked(text, v, channel))
        for text in ('{"accountSid": "' + self.SID + '"}', "TWILIO_ACCOUNT_SID=" + self.SID + "  # main",
                     '"STRIPE_PUBLISHABLE_KEY": "' + self.PK + '",'):
            for channel in ("tool", "prompt"):
                with self.subTest(text=text[:20], channel=channel):
                    self.assertEqual(self.values(text, channel), [])

    def test_a_provider_word_outside_the_key_does_not_count(self):
        for text in ("EXAMPLECO_PUBLISHABLE_KEY=" + self.PK + " # migrated from Stripe",
                     '{"publishableKey": "' + self.PK + '", "legacyProvider": "stripe"}',
                     "publishable_key: " + self.PK + " # revert after testing",
                     '{"publishableKey": "' + self.PK + '"}  // stripe', "WOO_PUBLISHABLE_KEY=" + self.PK):
            for channel in ("tool", "prompt"):
                with self.subTest(text=text[:14], channel=channel):
                    self.assertTrue(self.masked(text, self.PK, channel))

    def masked(self, text: str, v: str, channel: str) -> bool:
        a = text.index(v)
        with detect.Detector(regions=regions.Active(regions=("generic",), languages=("en",), source="test")).activate():
            return any(m.start <= a and a + len(v) <= m.end for m in detect.scan(text, channel=channel))

    def test_every_unclear_label_keeps_the_hit(self):
        # a hit stays unless the line up to the value is one key that names the public field
        long = "MY_SERVICE_PASSWORD_FOR_THE_CHECKOUT_AND_THE_MOBILE_APP_IN_EU_REGIONS_KEYS="
        self.assertEqual(len(long), 75)
        for v in (self.PK, self.SID):
            for form in ("token:\t", "secret:\t", "private_key:\t", "credential=\t", "auth_token\t=\t", "token:\n    ",
                         '{"token,api_key": "', "\n" + long, "secret:\n    ", '{"secretKey": "x", "publishableKey": "',
                         "word " * 42 + "api_key: ", "\ntoken:\n  &ref ", "\ntoken: !tag ", "\nsigning_key: ",
                         "\nstripe: {publishableKey: ", "\nSTRIPE_PUBLISHABLE_SECRET=", "\nTWILIO_ACCOUNT_SID_TOKEN=",
                         "\nsid_auth: ", "\n" + "x" * 90 + " publishable_key="):
                text = "stripe twilio " + form + v
                for channel in ("tool", "prompt"):
                    with self.subTest(v=v[:4], form=form[:16], channel=channel):
                        self.assertTrue(self.masked(text, v, channel))

    def test_a_provider_word_counts_only_in_the_key(self):
        pk_stripe = "pk" + "_test_" + "51HxQ2bKt9Zr4Lm8Np3V" + "stripe"
        pk_camel = "pk" + "_test_" + "stripe" + "Kt9Zr4Lm8Np3Vw7Yc"   # the word inside the value, a camel edge after it
        for text, v in (("api_key=" + pk_stripe, pk_stripe), ("api_key=" + pk_camel, pk_camel),
                        ("stripey_vendor api_key=" + self.PK, self.PK),
                        ("wood api_key=" + self.PK, self.PK),
                        ('{"publishableKey": "' + self.PK + '"}  // stripey', self.PK),
                        ("stripe publishable key: " + self.PK, self.PK),   # prose: the key is "key"
                        ("api_key=" + self.PK + " # stripe", self.PK)):
            for channel in ("tool", "prompt"):
                with self.subTest(text=text[:14], channel=channel):
                    self.assertTrue(self.masked(text, v, channel))
        for text, v in (("STRIPE_PUBLISHABLE_KEY=" + self.PK, self.PK),
                        ("publishable_key=" + self.PK + " # stripe", self.PK),
                        ("TWILIO_ACCOUNT_SID=" + self.SID, self.SID), ("  sid: " + self.SID, self.SID),
                        ('{"accountSid": "' + self.SID + '"}', self.SID),
                        ("twilio_sid = '" + self.SID + "'", self.SID)):
            for channel in ("tool", "prompt"):
                with self.subTest(text=text[:14], channel=channel):
                    # the one form with a comment has no provider in its key: a provider in the comment is no proof
                    self.assertEqual(self.masked(text, v, channel), " # " in text)

    def test_a_rule_of_your_own_keeps_a_public_id(self):
        from maisecrets import detection

        class Mine(detection.Sources):
            def user_rules(self):
                return [detection.user_rule("shop-key", "SECRET", r"shop=(pk_live_\w+)", secret_group=1)]
        d = detection.Detector(regions=detection.Active(regions=("generic",), languages=("en",), source="t"),
                               sources=Mine(), references=detection.NO_REFERENCES,
                               host=detection.Host(user="t", year=2026))
        hits = [(m.kind, m.value) for m in d.findings("stripe shop=" + self.PK, channel="tool")]
        self.assertEqual(hits, [("user:shop-key", self.PK)])

    def test_a_key_glued_to_a_pk_key_stays_masked(self):
        for sep in ("_", "-"):
            text = "stripe key=" + self.PK + sep + self.SK
            hits = [m for m in self.scan_tool(text) if m.type == "SECRET"]
            for part in (self.PK, self.SK):
                a = text.index(part)
                with self.subTest(sep=sep, part=part[:3]):
                    self.assertTrue(any(m.start <= a and a + len(part) <= m.end for m in hits))

    def scan_tool(self, text: str) -> list:
        with detect.Detector(regions=regions.Active(regions=("generic",), languages=("en",), source="test")).activate():
            return detect.scan(text, channel="tool")

    def test_a_secret_or_restricted_key_beside_it_stays_a_secret(self):
        for key in (self.SK, self.RK, self.SK_TEST):
            text = '{\n  "stripePublishableKey": "' + self.PK + '",\n  "secretKey": "' + key + '"\n}'
            for channel in ("tool", "prompt"):
                with self.subTest(key=key[:8], channel=channel):
                    self.assertEqual(self.values(text, channel), [("SECRET", key)])
        self.assertEqual(self.values("stripe: " + self.RK, "tool"), [("SECRET", self.RK)])

    def test_a_secret_key_after_a_key_label_stays_a_secret(self):
        for key in (self.SK, self.SK_TEST, "rk" + self.SK[2:]):
            for channel in ("tool", "prompt"):
                with self.subTest(key=key[:8], channel=channel):
                    self.assertEqual(self.values("stripe api_key = " + key, channel), [("SECRET", key)])

    def test_a_twilio_account_sid_is_no_secret_and_its_auth_token_is(self):
        for text in ('client = Client("' + self.SID + '")', "sid: " + self.SID,
                     "NEXT_PUBLIC_TWILIO_ACCOUNT_SID=" + self.SID):
            with self.subTest(text=text[:12]):
                self.assertEqual(self.values(text, "tool"), [])
        # prose and any other key keep the hit of the SID rule, as before
        for text in ("twilio sid " + self.SID, "twilio_api_key: " + self.SID, "password:\n twilio " + self.SID,
                     "TWILIO_ACCOUNT_SID_PROD=" + self.SID):
            for channel in ("tool", "prompt"):
                with self.subTest(text=text[:12], channel=channel):
                    self.assertTrue(self.masked(text, self.SID, channel))
        for text in ("TWILIO_ACCOUNT_SID=" + self.SID + "\nTWILIO_AUTH_TOKEN=" + self.HEX32,
                     '{"account_sid": "' + self.SID + '", "auth_token": "' + self.HEX32 + '"}'):
            for channel in ("tool", "prompt"):
                with self.subTest(text=text[:12], channel=channel):
                    self.assertEqual(self.values(text, channel), [("SECRET", self.HEX32)])

    def test_an_auth_token_glued_to_its_sid_stays_a_secret(self):
        self.assertEqual(self.values("twilio key: " + self.HEX32, "tool"), [("SECRET", self.HEX32)], "a bare token")
        for token in (self.HEX32, self.HEX32.upper(), "12345678" + self.HEX32[8:], "0123456789abcdef" * 2, "ab" * 16):
            for sid, sep in ((self.SID, "_"), (self.SID, "-"), ("AC" + self.SID[2:].upper(), "-"), (self.SID, ":")):
                text = "twilio " + sid + sep + token
                for channel in ("tool", "prompt"):
                    with self.subTest(token=token[:4], sid=sid[2:4], sep=sep, channel=channel):
                        self.assertTrue(self.masked(text, token, channel))

    def test_any_tail_after_a_labelled_sid_stays_a_secret(self):
        # the SID rule masks the SID with any tail glued by _ or -, as before; its own key does not change that
        tails = (self.HEX32, self.HEX32[:31], self.HEX32 + "a", self.HEX32 * 2, "Zr4Lm8Np3Vw7YcDs6Fg1Jk0Qa2XeHx9T",
                 "12" * 16, self.HEX32.upper(), "a" * 32, "example")
        for label in ("twilio ", "account_sid=", "sid ", "TWILIO_ACCOUNT_SID=", "sid: "):
            for sep in ("_", "-", "__", "--", "_-", "-_"):
                for tail in tails:
                    text = label + self.SID + sep + tail
                    for channel in ("tool", "prompt"):
                        with self.subTest(label=label, sep=sep, tail=tail[:3] + str(len(tail)), channel=channel):
                            self.assertTrue(self.masked(text, self.SID + sep + tail, channel))
        for label in ("sid: ", "TWILIO_ACCOUNT_SID="):   # SID:token under its own key: the SID stays masked too
            for tail in (self.HEX32[:31], "Zr4Lm8Np3Vw7YcDs6Fg1Jk0Qa2XeHx9T"):
                with self.subTest(label=label, tail=tail[:3]):
                    self.assertTrue(self.masked(label + self.SID + ":" + tail, self.SID, "tool"))
        text = "twilio_api_key: " + self.SID + "_" + self.HEX32 + ".more1234"
        for channel in ("tool", "prompt"):
            with self.subTest(channel=channel):
                self.assertTrue(self.masked(text, self.SID + "_" + self.HEX32, channel))
                self.assertTrue(self.masked(text, "more1234", channel), "a dotted suffix")

    def test_the_bounds_of_the_public_ids(self):
        def pid(v, typ="SECRET", rule="generic-api-key", key="STRIPE_PUBLISHABLE_KEY="):
            text = key + v
            return public_values.public_identifier(v, typ, rule, text, len(key), len(text))
        self.assertTrue(pid(self.SID, key="sid: "))
        sid_rule = "twilio-account-sid-labelled"
        self.assertTrue(pid(self.SID, rule=sid_rule, key="TWILIO_ACCOUNT_SID="), "the SID rule's bare SID")
        self.assertFalse(pid(self.PK, rule=sid_rule), "the SID rule drops a SID only")
        for key in ("VITE_STRIPE_PUBLISHABLE_KEY=", "CLERK_PUBLISHABLE_KEY=", "paystack_pk_live: ", "MAGIC_PK_PROD="):
            self.assertTrue(pid(self.PK, key=key), key)
        for key in ("EXAMPLECO_PUBLISHABLE_KEY=", "PUBLISHABLE_KEY=", "STRIPE_KEY=", "WOO_PUBLISHABLE_KEY=",
                    "STRIPE_PUBLISHABLE_KEY_V2="):
            self.assertFalse(pid(self.PK, key=key), key)
        for key in ("TWILIO_ACCOUNT_SID_PROD=", "account_sid_test: ", "TWILIO_SID_ACCOUNT=", "SID_SID="):
            self.assertFalse(pid(self.SID, key=key), key)
        self.assertTrue(pid(self.SID, key="DEV_TWILIO_ACCOUNT_SID="), "a prefix")
        self.assertFalse(pid(self.PK, key="app, STRIPE_PK="), "other text before the key")
        self.assertFalse(pid(self.SID, key="password: sid="), "another field before the key")
        for tail in ("_x", "-x", ":x", "x", ".x", "/x"):
            text = "sid: " + self.SID + tail
            self.assertFalse(public_values.public_identifier(self.SID, "SECRET", sid_rule, text, 5, 39), tail)
        self.assertFalse(public_values.public_identifier(self.SID, "SECRET", sid_rule, "sid: " + self.SID + ": x",
                                                         5, 39), "a colon ends no value")
        for tail in ("", " # note", "\r\n", ",", "}", "]", ";", "\tx"):   # the end of a bare value
            self.assertTrue(public_values.public_identifier(self.SID, "SECRET", sid_rule, "sid: " + self.SID + tail,
                                                            5, 39), repr(tail))
        for key, tail in (('"sid": "', '"}'), ("sid: '", "' # x"), ("sid=`", "`")):   # a closing quote that matches
            text = key + self.SID + tail
            self.assertTrue(public_values.public_identifier(self.SID, "SECRET", sid_rule, text, len(key),
                                                            len(key) + 34), key)
        for key, tail in (('"sid": "', '.x"'), ('"sid": "', '/x"'), ('"sid": "', ' x"'), ('"sid": "', "'"),
                          ('"sid": "', ""), ("sid: '", '"')):   # more than the id inside the quotes
            text = key + self.SID + tail
            self.assertFalse(public_values.public_identifier(self.SID, "SECRET", sid_rule, text, len(key),
                                                             len(key) + 34), key + tail)
        for key in ("'TWILIO_ACCOUNT_SID\"=", "'TWILIO_ACCOUNT_SID=", "TWILIO_ACCOUNT_SID'=", '"sid\': ',
                    "'STRIPE_PUBLISHABLE_KEY\"="):   # key quotes must match
            v = self.PK if "STRIPE" in key else self.SID
            self.assertFalse(pid(v, key=key), key)
        self.assertTrue(pid(self.SID, key="'TWILIO_ACCOUNT_SID'="), "matching quotes")
        self.assertTrue(pid(self.PK, key="x\n" + " " * 90 + "STRIPE_PK="), "the line starts 100 characters back")
        self.assertFalse(pid(self.PK, key="x\n" + " " * 91 + "STRIPE_PK="), "the line starts 101 back")
        self.assertFalse(pid(self.SID, key="sid: x "), "a key right before the value")
        self.assertFalse(pid(self.SID), "a SID under a pk key")
        self.assertFalse(pid(self.PK, key="TWILIO_ACCOUNT_SID="), "a pk key under a SID key")
        self.assertFalse(pid(self.PK, key="x" * 101 + " STRIPE_PK="), "the line starts more than 100 characters back")
        self.assertFalse(pid(self.PK, key=" " * 120 + "STRIPE_PK="), "the same for an indent")
        self.assertFalse(pid(self.PK, key="stripe_publishable_key: !tag "), "a YAML tag")
        self.assertFalse(pid(self.SID, key="sid: &ref "), "a YAML anchor")
        for key in ("session_sid: ", "sid_key=", "twilio_sid_list: "):
            self.assertFalse(pid(self.SID, key=key), "sid is the whole key, not a part")
        text = "pk=" + self.PK + " # stripe"
        end = 3 + len(self.PK)
        self.assertFalse(public_values.public_identifier(self.PK, "SECRET", "generic-api-key", text, 3, end),
                         "pk alone names no provider")
        pk_camel = "pk" + "_test_" + "stripe" + "Kt9Zr4Lm8Np3Vw7Yc"
        self.assertFalse(pid(pk_camel, "SECRET", "generic-api-key", "publishable_key="),
                         "the provider word inside the value")
        self.assertTrue(pid(self.PK, key="x" * 60 + "\nSTRIPE_PK="))
        self.assertTrue(pid('"' + self.PK + '"'), "quotes around the value")
        self.assertFalse(pid(self.PK, "PHONE"), "a SECRET check only")
        self.assertFalse(pid(self.PK, rule="user:mine"), "a rule of your own")
        self.assertFalse(pid("pk" + "_live_" + "abc123def"), "nine characters are too short")
        self.assertFalse(pid(self.SK))
        for sep in ("/", "_", "-"):
            self.assertFalse(pid(self.PK + sep + self.SK), "the whole value, not a part")
        self.assertFalse(pid("AC" + self.SID[2:].upper(), key="sid: "), "a SID has lower-case hex")
        self.assertFalse(pid(self.SID + "0", key="sid: "))


if __name__ == "__main__":
    unittest.main()
