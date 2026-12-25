"""The redaction of a tool result finds every value on the text as it came and replaces each place once (#260).

The hook replaced the rule hits first, then found the stored values again on the changed text, each as a global
replace in the order of its candidates. A rule hit inside a stored `AUTH <user> <password>` cut the value, and the
user stayed in clear; a shorter stored value replaced first cut a longer one that held it, and the rest of the longer
one stayed in clear (codex review of #253, round 5).
"""
from __future__ import annotations

import os
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one
CONFIG = '{"backend": "jsonfile", "allow_plaintext_store": true}'
Path(_isolate.HOME).mkdir(parents=True, exist_ok=True)
Path(_isolate.HOME, "config.json").write_text(CONFIG)

from maisecrets import detect, hooks, redaction  # noqa: E402
from maisecrets.vault import Vault  # noqa: E402
import _hygiene  # noqa: E402
from _timing import assert_linear  # noqa: E402
from _hygiene import CLAUDE  # noqa: E402

USER = "alice" + "9xy"
PASSWORD = "Qw7" + "Lm2Kx9Pz4"
PIECE = "other" + "piece"


class _Base(unittest.TestCase):
    @classmethod
    def tearDownClass(cls):  # noqa: N802 - unittest hook
        _hygiene.assert_children_ended()

    def setUp(self):
        _hygiene.watch_children(self)
        self.clean()
        _hygiene.patch(self, hooks, "_clipboard", lambda text: True)
        _hygiene.patch(self, hooks, "_scrub_transcript_later", lambda *a, **kw: None)

    def clean(self) -> None:
        # the files of the store only: another module of the same run keeps a directory in the shared home (the fake
        # clipboard of test_hooks_paths), and a test there then reached the tripwire of the real tool
        for p in Path(_isolate.HOME).iterdir():
            if p.name != "config.json" and p.is_file():
                p.unlink()
        hooks._live_cache.clear()

    def bash(self, stdout: str) -> str:
        hooks._live_cache.clear()
        out = hooks.post_tool({"hook_event_name": "PostToolUse", "tool_name": "Bash", "session_id": "S1", **CLAUDE,
                               "tool_input": {"command": "cat notes.txt"},
                               "tool_response": {"stdout": stdout, "stderr": ""}})
        return out.get("hookSpecificOutput", {}).get("updatedToolOutput", {}).get("stdout", stdout)

    def prompt(self, text: str) -> str:
        hooks._live_cache.clear()
        cfg = hooks.load_config()
        return hooks._take_values_out(text, hooks._prompt_hits(text), cfg, hooks.Vault(cfg), "S1")[0]

    def failed(self, error: str, report: list | None = None) -> list:
        """The values a failed call gives to the transcript clean; its answer goes into `report`."""
        import tempfile
        seen: list = []
        _hygiene.patch(self, hooks, "_scrub_transcript", lambda path, values, refs: seen.extend(values) or True)
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as f:
            f.write("{}\n")
        self.addCleanup(os.unlink, f.name)
        hooks._live_cache.clear()
        r = hooks.post_tool_failure({"hook_event_name": "PostToolUseFailure", "tool_name": "Bash", "session_id": "S1",
                                     "transcript_path": f.name, **CLAUDE, "tool_input": {"command": "x"},
                                     "error": error})
        if report is not None:
            report.append(r)
        return seen

    def recorded(self):
        """A patch of Vault.put_many that keeps each call's values and what the store gave back."""
        calls = []
        real = Vault.put_many

        def put_many(vault, items, *a, **k):
            got = real(vault, items, *a, **k)
            calls.append(([i[0] for i in items], list(got)))
            return got
        return calls, mock.patch.object(Vault, "put_many", put_many)


class OneDiscoveryTests(_Base):
    def test_a_rule_hit_inside_a_stored_value_leaves_no_part_of_it_in_clear(self):
        v = Vault()
        v.put(USER, "SECRET", "manual", session="S1")
        v.put(f"AUTH {USER} {PASSWORD}", "SECRET", "manual", session="S1")
        for line_end in ("\n", "\r\n", "\r"):
            with self.subTest(line_end=repr(line_end)):
                text = f"AUTH {USER} {PASSWORD}{line_end}zz{USER}xx{line_end}"
                for out in (self.bash(text), self.prompt(text)):
                    self.assertNotIn(USER, out)
                    self.assertNotIn(PASSWORD, out)

    def test_a_shorter_stored_value_never_cuts_a_longer_one(self):
        short = "Zr4" + "Tq8Wm2Yk"
        v = Vault()
        v.put(short, "SECRET", "manual", session="S1")
        v.put(f"{short}/{PIECE}", "SECRET", "manual", session="S1")
        for line_end in ("\n", "\r\n", "\r"):
            with self.subTest(line_end=repr(line_end)):
                text = f"{short}{line_end}{short}/{PIECE}{line_end}"
                for out in (self.bash(text), self.prompt(text)):
                    self.assertNotIn(PIECE, out)
                    self.assertNotIn(short, out)

    def test_a_stored_value_inside_a_longer_one_never_cuts_its_end(self):
        # the component ends where its longest place ends, not where its last place by start ends
        short = "Qw5" + "Jd2Lx9Ff"
        tail = "ending" + "part"
        v = Vault()
        v.put(short, "SECRET", "manual", session="S1")
        v.put(f"{PIECE}/{short}/{tail}", "SECRET", "manual", session="S1")
        text = f"{short}\n{PIECE}/{short}/{tail}\n"
        for out in (self.bash(text), self.prompt(text)):
            self.assertNotIn(tail, out)
            self.assertNotIn(short, out)

    def test_the_order_the_values_were_stored_in_changes_nothing(self):
        short = "Hv6" + "Nc3Bx7Rp"
        outs = []
        for order in ((short, f"{short}/{PIECE}"), (f"{short}/{PIECE}", short)):
            self.clean()
            v = Vault()
            for value in order:
                v.put(value, "SECRET", "manual", session="S1")
            out = self.bash(f"{short}/{PIECE} and {short}\n")
            self.assertNotIn(PIECE, out)
            # the whole output with each reference as one mark: the same text in both orders
            outs.append(re.sub("\u27e6[A-Z]+_c\\d+(?::[^\u27e7]*)?\u27e7", "<REF>", out))
        self.assertEqual(outs[0], outs[1])
        self.assertEqual(outs[0], "<REF> and <REF>\n")

    def test_a_value_a_rule_finds_once_is_masked_at_its_other_places_too(self):
        # the release before stored the rule hit first and found it again by its fingerprint in the rest of the text
        value = "Kx7Qp2" + "Zr9Lm4Wn"
        out = self.bash(f"password: {value}\nlater {value} here\n")
        self.assertNotIn(value, out)
        self.assertEqual(out.count("\u27e6"), 2)

    def test_a_value_that_crosses_either_end_of_a_hit_is_masked_whole(self):
        # Gate B N8: a hit grown only to the left left the right side in clear
        token = "ghp_" + "Ab12Qx7Lm2" + "Zr9Lm4Wn6Tq8Yk3Pd5Hs1" + "Ux2Fe"
        left, right = "Pq3" + "Vn8Hd ", " Zz9" + "Kk2Vb"
        v = Vault()
        for value in (left + token[:6], token[-6:] + right):
            e = v.put(value, "SECRET", "manual", session="S1")
            v.record_resolve(e.key, "S1", "Bash", "test")
        for out in (self.bash(f"x {left}{token}{right} y\n"), self.prompt(f"x {left}{token}{right} y")):
            for piece in (left.strip(), token[4:], right.strip()):
                self.assertNotIn(piece, out)

    def test_a_failed_call_stores_the_value_a_hit_and_a_stored_value_make(self):
        # Gate B N17: the failure output takes the same one pass; a later output that repeats it is masked whole
        token = "ghp_" + "Ab12Qx7Lm2" + "Zr9Lm4Wn6Tq8Yk3Pd5Hs1" + "Ux2Fe"
        tail = " Zz9" + "Kk2Vb"
        v = Vault()
        e = v.put(token[-6:] + tail, "SECRET", "manual", session="S1")
        v.record_resolve(e.key, "S1", "Bash", "test")
        _hygiene.patch(self, hooks, "_scrub_transcript", lambda *a, **kw: False)
        hooks._live_cache.clear()
        hooks.post_tool_failure({"hook_event_name": "PostToolUseFailure", "tool_name": "Bash", "session_id": "S1",
                                 **CLAUDE, "tool_input": {"command": "x"}, "error": f"bad {token}{tail}\n"})
        live = Vault().live_fingerprints()
        self.assertIn(Vault().fingerprint(token + tail), live)
        self.assertIn(Vault().fingerprint(token), live)
        # a later output that repeats it shows placeholders only, no character of the value
        out = self.bash(f"again {token}{tail}\n")
        self.assertRegex(out, "\\Aagain (\u27e6SECRET_c\\d+\u27e7)+\n\\Z")

    def test_an_encoded_copy_of_a_value_a_rule_finds_is_masked_too(self):
        # Gate B of #260: the release before found the new value again through the candidates of each token, so a
        # base64, hex, URL-encoded or JSON-escaped copy in the same output was masked, and a failed call cleaned it
        import base64
        import tempfile
        from urllib.parse import quote
        value = "Pq8Vb" + "3Nx6@Lk2"
        forms = {"base64": base64.b64encode(value.encode()).decode(), "hex": value.encode().hex(),
                 "url": quote(value, safe=""), "json": value.replace("@", "\\u0040")}
        lines = {"base64": f"encoded {forms['base64']}\n", "hex": f"hex {forms['hex']}\n",
                 "url": f"https://h.example/?t={forms['url']}&z=1\n", "json": f'{{"v": "{forms["json"]}"}}\n'}
        for name, line in lines.items():
            with self.subTest(form=name):
                self.clean()
                out = self.bash(f"password: {value}\n{line}")
                self.assertNotIn(forms[name], out)
                self.assertNotIn(value, out)
                # the encoded piece only, not the whole token (Gate B A1)
                for keep in {"url": ("https://h.example/?t=", "&z=1"), "json": ('{"v": "', '"}')}.get(name, ()):
                    self.assertIn(keep, out)
                self.clean()
                seen: list = []
                _hygiene.patch(self, hooks, "_scrub_transcript", lambda path, values, refs: seen.extend(values) or True)
                with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as f:
                    f.write("{}\n")
                self.addCleanup(os.unlink, f.name)
                hooks._live_cache.clear()
                hooks.post_tool_failure({"hook_event_name": "PostToolUseFailure", "tool_name": "Bash",
                                         "session_id": "S1", "transcript_path": f.name, **CLAUDE,
                                         "tool_input": {"command": "x"}, "error": f"password: {value}\n{line}"})
                self.assertIn(value, seen)
                self.assertTrue(any(forms[name] in v for v in seen), seen)

    def test_an_encoded_copy_of_a_stored_value_a_rule_hit_cuts_is_masked(self):
        # Gate B of #260, round 2: the plain value stood in the text too, so the search took it as the raw form of
        # the decoded candidate and left the encoded copy in clear; the release before replaced the value first
        import base64
        value = "Kd4wM/Rp7" + '"' + "Zq2xT"
        forms = {"base64": base64.b64encode(value.encode()).decode(), "hex": value.encode().hex(),
                 "url": "%2F".join(x.replace('"', "%22") for x in value.split("/")),
                 "json": "".join("\\u%04x" % ord(c) for c in value)}
        for name, form in forms.items():
            for order in ("after", "before"):
                body = f"password: {value}"
                text = f"{body}\nenc {form}\n" if order == "after" else f"enc {form}\n{body}\n"
                with self.subTest(form=name, order=order):
                    self.clean()
                    Vault().put(value, "SECRET", "manual", session="S1")
                    out = self.bash(text)
                    self.assertNotIn(form, out)
                    self.assertNotIn(value, out)
                    self.clean()
                    Vault().put(value, "SECRET", "manual", session="S1")
                    seen = self.failed(text)
                    self.assertTrue(any(form in v for v in seen), (name, order))

    def test_a_trusted_reference_that_holds_a_value_a_rule_finds_stays_whole(self):
        # Gate B M22 of #260: the second search masks no part of the kind or the id of a reference a gateway gave
        from maisecrets import placeholder
        rid = "Rf7Kw2" + "Np9Qz4Lm" + "Tx3Vb8Hd5Gs1"
        ref = "\u27e6sref:secret:" + rid + "\u27e7"
        self.addCleanup(placeholder.TRUSTED.clear)
        placeholder.TRUSTED.add(ref)
        # with its display part: the fine split of the token gives the id as a candidate of its own
        shown = ref[:-1] + ":ke\u2022\u2022\u2022\u27e7"
        text = f"password: {rid}\nkept {shown} here\n"
        out = self.bash(text)
        self.assertIn(f"\nkept {shown} here\n", out)
        self.assertFalse(out.startswith(f"password: {rid}"), out)
        # the engine alone, with the rule hit only: no place covers the reference, the guard keeps it
        from maisecrets.detection.core import Match
        self.clean()
        a = text.index(rid)
        out, _shown = redaction.redact(text, [Match("password", "SECRET", rid, a, a + len(rid))], Vault(), "S1", [],
                                       tool=True)
        self.assertIn(f"\nkept {shown} here\n", out)
        self.assertNotIn(f"password: {rid}", out)

    def test_a_name_found_once_is_masked_in_another_case_and_a_secret_is_not(self):
        # Gate B A3, A4: a stored name of two words is found in any case (Vault.fold_of), another value only as it is
        from maisecrets.detection.core import Match
        name = "Ilka" + " " + "Brennwaldxq"
        for label, copy in (("lower", name.lower()), ("upper", name.upper())):
            with self.subTest(case=label):
                self.clean()
                text = f"Inhaber: {name}\nname={copy}\n"
                a = text.index(name)
                out, _ = redaction.redact(text, [Match("ner-person", "NAME", name, a, a + len(name))], Vault(), "S1",
                                          [], tool=True)
                self.assertNotIn(copy, out)
        secret = "Qv7" + " " + "Lm2Wp9RkTd"
        self.clean()
        text = f"key: {secret}\nname={secret.lower()}\n"
        a = text.index(secret)
        out, _ = redaction.redact(text, [Match("password", "SECRET", secret, a, a + len(secret))], Vault(), "S1", [],
                                  tool=True)
        self.assertNotIn(secret, out)
        self.assertIn(f"name={secret.lower()}\n", out)

    def test_a_weak_value_is_not_hunted_at_its_other_places(self):
        # Gate B A7: a word a label rule took is masked where the rule found it, and the word stays elsewhere
        line = "DB_PASS" + "WORD=" + "postgres"
        out = self.bash(f"{line}\nrun postgres now\n")
        self.assertNotIn(line, out)
        self.assertIn("\nrun postgres now\n", out)

    def test_a_value_found_inside_another_found_value_leaves_no_part_of_it(self):
        # Gate B A10: the places of two new values that overlap are joined; a later place inside an earlier one left
        # the rest of the earlier one in clear
        inner = "Lw5P" + "Hj7Nc2Xd"
        outer = "Qm4Tz8" + inner + "Ef7Gh9Ub"
        out = self.bash(f"password: {outer}\npasswd: {inner}\nsee {outer} and {inner}\n")
        for piece in ("Qm4Tz8", "Lw5P", "Ef7Gh9"):
            self.assertNotIn(piece, out)

    def test_a_failed_call_names_the_entry_of_a_hit_inside_a_shown_value(self):
        # Gate B A11: the hit inside a shown value is its own entry; where it stands alone, the report names it
        # (a label rule: alone, with no label, no rule finds the value again)
        value = "Kt3Wq8" + "Zm1Hs5"
        tail = " Yp4" + "Nb7Rc"
        v = Vault()
        e = v.put(value[-5:] + tail, "SECRET", "manual", session="S1")
        v.record_resolve(e.key, "S1", "Bash", "test")
        report: list = []
        self.failed(f"password: {value}{tail}\nsee {value}\n", report)
        key = Vault().live_fingerprints().get(Vault().fingerprint(value))
        self.assertIsNotNone(key)
        self.assertIn(key, report[0]["systemMessage"])

    def test_a_display_shows_no_value_of_the_text_and_keeps_its_hint_otherwise(self):
        # Gate B P1 to P3: a display that holds a value this session resolved, at a place in this text, is taken out;
        # a short value (below 4 characters) of the text takes no display away
        iban = "DE89" + "3704" + "0044" + "0532" + "0130" + "00"
        for value, kept in (("DE89", False), ("89", True)):
            with self.subTest(value=value):
                self.clean()
                v = Vault()
                e = v.put(value, "SECRET", "manual", session="S1")
                v.record_resolve(e.key, "S1", "Bash", "test")
                out = self.bash(f"iban {iban} and {value} here\n")
                self.assertNotIn(iban, out)
                if kept:
                    self.assertRegex(out, "\u27e6IBAN_c\\d+:DE89")
                else:
                    self.assertNotIn("DE89", out)

    def test_an_import_that_starts_inside_a_stored_value_keeps_the_value_resolvable(self):
        # Gate B O1: the places that start before an import hit and reach into it clip the hit; without them the
        # import took the stored value into a mask-only placeholder
        from maisecrets.detection.core import Match
        value = "Rb6Kq1" + "Wz8Lp3"
        v = Vault()
        e = v.put(value, "SECRET", "manual", session="S1")
        v.record_resolve(e.key, "S1", "Bash", "test")
        text = f"x {value}Yt5Gm2Hc y\n"
        a = text.index(value) + 6
        imp = Match("import:v1a2b3c4d:v5e6f7a8b", "SECRET", text[a:a + 14], a, a + 14)
        out, _ = redaction.redact(text, [imp], Vault(), "S1", hooks._resolved_values(Vault(), "S1"), tool=True)
        self.assertIn(e.ref, out)
        self.assertNotIn("Yt5Gm2Hc", out)

    def test_a_value_a_rule_finds_is_not_hunted_inside_a_longer_word_alone(self):
        # codex review of #260: the second search found the value as a substring; the release before found it only as
        # a candidate of a token, and then at every place (a stored `bluebird` alone left `bluebirdhouse` as it was)
        value = "Kx7Qp2" + "Zr9Lm4Wn"
        out = self.bash(f"password: {value}\n{value}house and x{value}\n")
        self.assertIn(f"\n{value}house and x{value}\n", out)
        out = self.bash(f"password: {value}\n{value}house and {value} alone\n")
        self.assertNotIn(value, out)

    def test_an_encoded_copy_in_the_token_of_the_plain_value_is_masked(self):
        # Gate B of #260, round 3: the encoded copy was searched only when the plain value was not in the same token
        from urllib.parse import quote
        value = "Hx7Kp" + "@" + "Wq3Zm9Rt"
        line = f"GET https://h.example/cb?user={value}&echo={quote(value, safe='')}\n"
        for how in ("stored", "found", "prompt"):
            with self.subTest(how=how):
                self.clean()
                if how != "found":
                    Vault().put(value, "SECRET", "manual", session="S2")    # found by its fingerprint
                text = line if how != "found" else f"password: {value}\n{line}"
                out = self.prompt(text) if how == "prompt" else self.bash(text)
                self.assertNotIn(quote(value, safe=""), out)
                self.assertNotIn(value, out)
                self.assertIn("&echo=", out)

    def test_a_fully_percent_encoded_copy_in_a_url_is_masked_and_the_line_kept(self):
        # Gate B of #260, round 4: `next=%2Fp%2F<v with every character encoded>` is no piece that decodes to the value
        # alone. With the plain value in the token the copy stayed in clear; without it the whole line was masked
        # Gate B of #260, round 5: a value outside ASCII (UTF-8 bytes, also a character left as it is between encoded
        # ones), and an invalid escape (`%ZZ`, `%4G`) in the same token
        for value in ("Hq7" + "Kp" + "!" + "Wz3Lm9", "Hq7" + "Kp\u00e9" + "Wz3Lm9", "Hq7" + "Kp\U0001f511" + "Wz3Lm9"):
            raw = value.encode()
            forms = {"upper": "".join("%%%02X" % b for b in raw), "lower": "".join("%%%02x" % b for b in raw),
                     "mixed": "".join(("%%%02X" if i % 2 else "%%%02x") % b for i, b in enumerate(raw))}
            if not value.isascii():
                forms["ascii only"] = "".join(c if ord(c) > 127 else "%%%02X" % ord(c) for c in value)
            for (case, enc), plain in ((f, p) for f in forms.items() for p in (True, False)):
                with self.subTest(value=value, case=case, plain=plain):
                    self.clean()
                    Vault().put(value, "SECRET", "manual", session="S2")
                    url = f"https://h.example/a?z=%ZZ&y=%4G&{'u=' + value + '&' if plain else ''}next=%2Fp%2F{enc}"
                    out = self.bash(f"get {url} now\n")
                    self.assertNotIn(enc, out)
                    self.assertNotIn(value, out)
                    self.assertTrue(out.startswith("get https://h.example/a?z=%ZZ&y=%4G&"), out)
                    self.assertIn("next=%2Fp%2F\u27e6SECRET_c", out)
                    self.assertTrue(out.endswith(" now\n"), out)

    def test_a_resolved_value_a_longer_value_hides_takes_the_display_away(self):
        # Gate B M1 of #260, round 3: the display check took only the places found, and the longer IBAN at the same
        # start hid the resolved `DE89`; the release before took every resolved form in the text
        iban = "DE89" + "3704" + "0044" + "0532" + "0130" + "00"
        v = Vault()
        for value, typ in ((iban, "IBAN"), ("DE89", "SECRET")):
            e = v.put(value, typ, "manual", session="S1")
            v.record_resolve(e.key, "S1", "Bash", "test")
        out = self.bash(f"iban {iban} here\n")
        self.assertNotIn("DE89", out)
        self.assertRegex(out, "^iban \u27e6IBAN_c\\d+\u27e7 here\n$")
        # only its base64 copy is in the text: no resolved value stands there, and the display stays
        import base64
        out = self.bash(f"enc {base64.b64encode(iban.encode()).decode()}.\n")
        self.assertRegex(out, "^enc \u27e6IBAN_c\\d+:DE89[^\u27e7]*\u27e7\\.\n$")

    def test_a_value_inside_a_component_and_again_after_a_hit_is_masked(self):
        # Gate B A2 of #260, round 3: the second search takes the plain value from the text outside the components;
        # from the whole text it took the place inside a component, and `see <v1><tail>` kept <v1> in clear
        import base64
        v1, tail = "Qm4T" + "z8Lw5P", "Ef7G" + "h9Ub3K"
        v2 = v1 + tail
        text = (f"password: {v1}\ntoken: {v2}\nenc {base64.b64encode(v2.encode()).decode()}\nsee {v1}{tail}\n"
                f"again {v1}\n")
        s1, s2, s4 = text.index(v1), text.index(v2), text.index("see ") + 4 + len(v1)
        hits = [detect.Match("password", "SECRET", v1, s1, s1 + len(v1)),
                detect.Match("password", "SECRET", v2, s2, s2 + len(v2)),
                detect.Match("password", "SECRET", tail, s4, s4 + len(tail))]
        out, _ = redaction.redact(text, hits, Vault(), "S1", [], tool=True)
        self.assertNotIn(v1, out)
        self.assertNotIn(tail, out)

    def test_a_copy_at_the_start_of_the_text_is_masked(self):
        # Gate B of #260, round 6: a place at 0 of rest_text is read back in the first part of the text
        value = "Zt6" + "Wq2Lp" + "9Vx4"
        text = f"{value} x\npassword: {value}\n"
        at = text.rindex(value)
        hits = [detect.Match("password", "SECRET", value, at, at + len(value))]
        with mock.patch.object(Vault, "live_fingerprints", lambda self, prompt=False: {}):
            out, _ = redaction.redact(text, hits, Vault(), "S1", [], tool=True)
        self.assertNotIn(value[1:], out)
        self.assertTrue(out.startswith("\u27e6SECRET_c"), out)

    def test_the_second_search_reads_no_part_of_a_component_again(self):
        # Gate B of #260, round 6: a piece inside the piece before ends earlier; the text after it is still inside
        # the piece before and is not searched again
        import types
        value = "Zt6" + "Wq2Lp" + "9Vx4"
        e = types.SimpleNamespace(weak=False, quiet=False, type="SECRET", ref="<V>", key="SECRET_c1")
        text = f"[x {value} y] and {value}\n"
        end = text.index("]") + 1
        places = redaction._again(text, [(0, end, None), (1, 2, None)], [(value, e)], False)
        self.assertEqual([(a, b) for a, b, _w in places], [(text.rindex(value), text.rindex(value) + len(value))])
        # a value that holds the character a component is in rest_text is no place across that component
        odd = value + "\0" + value
        self.assertEqual(redaction._again(f"{value}[x]{value}\n", [(len(value), len(value) + 3, None)],
                                          [(odd, e)], False), [])
        # Gate B of #260, round 8: a value that ends in a real "\0" does not end on the mark of the next component
        last = value + "\0"
        text = f"{last} and {value}[x]\n"
        at = text.index("[x]")
        self.assertEqual([(a, b) for a, b, _w in redaction._again(text, [(at, at + 3, None)], [(last, e)], False)],
                         [(0, len(last))])

    def test_a_value_with_a_real_nul_is_masked_after_a_component(self):
        # codex review of #260, round 8: the second search left out every value with "\0", the mark of a component in
        # rest_text; a stored value with a real "\0" stayed in clear at its second place
        value = "Zt6Wq2Lp" + "\0" + "9Vx4Kd7M"
        text = f"{value} {value}\n"
        hits = [detect.Match("password", "SECRET", value, 0, len(value))]
        with mock.patch.object(Vault, "live_fingerprints", lambda self, prompt=False: {}):
            out, _ = redaction.redact(text, hits, Vault(), "S1", [], tool=True)
        self.assertNotIn("9Vx4Kd7M", out)
        self.assertEqual(out.count("\u27e6SECRET_c"), 2, out)

    def test_a_stored_value_after_a_resolved_value_with_the_first_separator_is_masked(self):
        # Gate B of #260, round 10: a resolved `user:pw-…` held the first `:` of the line, so the line rule gave
        # `pw-…: <value>` and a value of another session with a space stayed in clear; the release before found it
        value = "testpass-" + "ab cd12x"
        quoted = "testpass-" + "Jk" + '"' + "q 9r"
        Vault().put(value, "SECRET", "manual", session="S2")
        Vault().put(quoted, "SECRET", "manual", session="S2")
        v = Vault()
        for resolved, text in (("user" + ":" + "pw-" + "Qz7Lm2Kx", "{r}: {s}\n"),
                               ("user:" + "pw-" + "Qz7Lm2Kx", "{r} : {s}"),
                               ("key=" + "pw-" + "Hn4Wt8Ra", "{r} = {s}"),
                               ("https://h/" + "pw-" + "Vb3Np6Ty", "{r}: {s}")):
            e = v.put(resolved, "SECRET", "manual", session="S1")
            v.record_resolve(e.key, "S1", "Bash", "test")
            for stored in (value, quoted):
                with self.subTest(resolved=resolved[:5], stored=stored[-4:]):
                    out = self.bash(text.format(r=resolved, s=stored))
                    self.assertNotIn(stored[9:], out)
                    self.assertNotIn("Qz7Lm2Kx", out)

    def test_a_labelled_value_with_a_real_nul_is_masked_at_its_second_place(self):
        # Gate B of #260, round 7: "password: <v> end\nagain <v> ok" with a "\0" in <v> left the second place in clear
        value = "Qm7" + "xV2pL" + "\0" + "Rt8" + "kW4nZ"
        for label in ("password: ", "api_key=", "secret: ", "token="):
            with self.subTest(label=label):
                self.clean()
                out = self.bash(f"{label}{value} end\nagain {value} ok\n")
                self.assertNotIn("kW4nZ", out)
                self.assertNotIn("xV2pL", out)
                self.assertIn(" end\nagain ", out)
                self.assertIn(" ok\n", out)

    def test_a_shorter_value_is_masked_where_a_longer_one_would_touch_a_trusted_reference(self):
        # codex review of #260, round 8: the longest form at a place was chosen first and then dropped at a trusted
        # reference, so the shorter value at the same place stayed in clear; the release before took each form alone
        short = "Zt6Wq2Lp" + "9Vx4"
        text = f"{short}[ref] x\n"
        resolved = [(short, "<S>"), (short + "[", "<L>")] + [(f"Unused{i}" + "Kq7Wz", f"<U{i}>") for i in range(8)]
        at = len(short)
        with mock.patch.object(redaction, "_trusted_reference_spans", lambda t: [(at, at + 5)] if t == text else []):
            for some in (resolved, resolved[:2]):           # the walk, and the finds of a few values
                with self.subTest(values=len(some)), mock.patch.object(redaction, "_ONE_WAY", "walk"):
                    found = redaction.places(text, None, some)
                    self.assertEqual([(p.start, p.end, p.ref) for p in found], [(0, at, "<S>")])

    def test_a_name_in_another_case_is_masked_when_its_fold_is_long_enough(self):
        # Gate B L2 of #260, round 3: `Al Groß` has 7 characters and folds to the 8 of a stored `Al Gross`; the length
        # check before the fold passed it over
        name, alt = "Al" + " " + "Gross", "Al" + " " + "Gro\u00df"
        Vault().put(name, "NAME", "manual", session="S2")
        self.assertNotIn(alt, self.bash(f"x\n{alt}\n"))
        # the fold passes a short candidate only to the fold lookup: a short stored secret is not hunted
        Vault().put("Zq9 " + "x7\u00df", "SECRET", "manual", session="S2")
        self.assertIn("Zq9 x7\u00df", self.bash("x\nZq9 x7\u00df\n"))

    SHAPES = ("lines", "token", "query", "encoded query", "pairs", "path list")

    @staticmethod
    def size(shape: str) -> int:
        # one line of 1024 copies: a quadratic search takes seconds per call there, and the run ends in time
        return 4096 if shape == "lines" else 1024

    def copies(self, shape: str):
        """A value stored before, and a maker of an output with n copies of it: one URL-encoded copy on each wide line
        (`lines`), or plain and URL-encoded copies in turn in one token (`token`)."""
        from urllib.parse import quote
        value = "Lp4Zx" + "!" + "Vm8Qn2Kt"
        enc = quote(value, safe="")
        Vault().put(value, "SECRET", "manual", session="S2")
        line = f"GET https://h.example/?t={enc}&z=1\n"

        def make(n):
            # one long line of many copies (Gate B of #260, round 4: 99 KB of a PATH-like list took 23.8 s)
            one = {"token": lambda: "/".join(value if i % 2 else enc for i in range(n)),
                   "query": lambda: "x?" + "&".join(f"a{i}={value}" for i in range(n)),
                   "encoded query": lambda: "x?" + "&".join(f"a{i}={enc}" for i in range(n)),
                   "pairs": lambda: ",".join(f"k{i}:{value}" for i in range(n)),
                   "path list": lambda: ":".join(f"/opt/{value}/b{i}" for i in range(n))}
            if shape in one:
                return one[shape]() + "\n"
            # wide lines: a scan of the whole text per line is far above the work of the line itself
            return "".join(f"{i:06d}{' ' * 240}{line}" for i in range(n))
        return value, enc, make

    def test_many_encoded_copies_are_found_in_linear_time(self):
        # Gate B H1 of #260, round 3: each token with the value scanned the whole text for the plain value again;
        # codex round 5: in one token each copy worked out the encoded forms of the whole token again
        for shape in self.SHAPES:
            with self.subTest(shape=shape):
                self.clean()
                value, enc, make = self.copies(shape)
                vault = Vault()
                text = make(64)
                found = redaction.places(text, vault, [], hits=[])
                self.assertEqual(sorted(text[p.start:p.end] for p in found),
                                 sorted([enc] * text.count(enc) + [value] * text.replace(enc, "").count(value)))
                self.assertEqual(len(found), 64)
                assert_linear(self, lambda text: redaction.places(text, vault, [], hits=[]), make, self.size(shape))

    def test_the_second_search_finds_many_encoded_copies_in_linear_time(self):
        # the same in the second search: the rule hit stores the value, and only the second search finds its copies
        for shape in self.SHAPES:
            with self.subTest(shape=shape):
                self.clean()
                value, enc, make = self.copies(shape)
                vault = Vault()
                head = f"password: {value}\n"
                hits = [detect.Match("password", "SECRET", value, 10, 10 + len(value))]

                def run(text):
                    return redaction.redact(head + text, hits, vault, "S1", [], tool=True)[0]
                with mock.patch.object(Vault, "live_fingerprints", lambda self, prompt=False: {}):
                    out = run(make(64))
                    self.assertNotIn(enc, out)
                    self.assertNotIn(value, out)
                    self.assertEqual(out.count("\u27e6SECRET_c"), 65)    # the hit and each copy
                    assert_linear(self, run, make, self.size(shape))

    def test_many_distinct_values_are_found_in_linear_time_in_each_search(self):
        # codex review of #260, round 6: a scan of the whole text per distinct value, and a pattern of all resolved
        # forms, grew with the number of values times the text. Each value once in plain and once URL-encoded
        import random
        from urllib.parse import quote
        from maisecrets import detect as rules
        r = random.Random(7)
        abc = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        n = 1024    # the GitHub Windows runner (MR !980) took 3.6 s for 2,048 rows, over the cap of 3 s
        values = ["".join(r.choice(abc) for _ in range(6)) + "!" + "".join(r.choice(abc) for _ in range(7))
                  + f"{i:04d}" for i in range(n)]

        def text_of(k):
            # wide lines: a scan of the whole text per value is far above the work of the value itself
            return "".join(f"row {v}{' ' * 1024}url https://h.example/?t={quote(v, safe='')}\n" for v in values[:k])

        def store():
            vault = Vault()
            vault.cfg = {**vault.cfg, "max_new_entries_per_result": 10 * n}     # every value, not the first 100
            return vault
        with self.subTest(search="stored values"):
            self.clean()
            vault = store()
            self.assertNotIn(None, vault.put_many([(v, "SECRET", "manual") for v in values], session="S2"))
            found = redaction.places(text_of(64), vault, [], hits=[])
            self.assertEqual(len(found), 128)

            class Counted(str):
                """The text, with a count of the tests `value in text`: a read of the whole text per value (MR !980:
                the time ratio of 1,024 rows did not show one)."""
                reads = 0

                def __contains__(self, other):
                    Counted.reads += 1
                    return str.__contains__(self, other)
            for k in (64, n):
                Counted.reads = 0
                self.assertEqual(len(redaction.places(Counted(text_of(k)), vault, [], hits=[])), 2 * k)
                self.assertLessEqual(Counted.reads, 4, f"{k} rows: the text was read {Counted.reads} times")
            assert_linear(self, lambda t: redaction.places(t, vault, [], hits=[]), text_of, n)
        with self.subTest(search="values the result stores"):
            self.clean()

            def made(k):
                head = "".join(f"password: {v}\n" for v in values[:k])
                hits, at = [], 0
                for v in values[:k]:
                    at += len("password: ")
                    hits.append(rules.Match("password", "SECRET", v, at, at + len(v)))
                    at += len(v) + 1
                return head + text_of(k), hits

            vault = store()

            def run(made_k):
                return redaction.redact(made_k[0], made_k[1], vault, "S1", [], tool=True)[0]
            with mock.patch.object(Vault, "live_fingerprints", lambda self, prompt=False: {}):
                out = run(made(64))
                self.assertFalse([v for v in values[:64] if v in out or quote(v, safe="") in out])
                assert_linear(self, run, made, n)
        with self.subTest(search="the unions of a long chain"):
            self.clean()
            # a hit per token, and a value this session resolved across each two neighbours: one component of the
            # whole line, cut into the unions of the release before
            toks = ["ghp_" + "".join(r.choice(abc) for _ in range(36)) for _ in range(n + 1)]
            vault = store()
            for e in vault.put_many([(toks[i][-6:] + " " + toks[i + 1][4:12], "SECRET", "manual") for i in range(n)],
                                    session="S1"):
                vault._record(e.key, "S1", "Bash", "test")
            vault._save_index()
            resolved = hooks._resolved_values(vault, "S1")

            def chained(k):
                line = " ".join(toks[:k + 1])
                return line, [m for m in rules.scan(line) if m.value.startswith("ghp_")]

            def unions(made_k):
                return redaction.redact(made_k[0], made_k[1], vault, "S1", resolved, tool=True)[0]
            out = unions(chained(64))
            self.assertFalse([t for t in toks[:65] if t in out])
            assert_linear(self, unions, chained, n)


def redaction_filler(text: str, vault) -> list:
    from maisecrets import tool_output
    return tool_output.known_value_spans(text, vault)


class JoinedValueTests(_Base):
    """A stored value with a character that the tokenizer splits at (#265, #266)."""

    def test_a_stored_value_with_a_quote_in_a_json_string_is_masked(self):
        # #265: json.dumps writes the quote as \", and the tokenizer split the token at the quote, so the escaped
        # copy was no candidate and stayed in clear
        import json
        value = "Hk4Tz" + '"' + "Wq3Zm9"
        esc = json.dumps(value)[1:-1]
        texts = {"alone": '{"v": "' + esc + '"}\n',
                 "in a sentence": '{"msg": "the key ' + esc + ' is set"}\n',
                 "after a line break": '{"log": "line one\\n' + esc + '\\tend"}\n',
                 "in a list": '[{"a": 1, "v": "' + esc + '"}, "x"]\n',
                 "unicode escape": '{"v": "' + esc.replace('\\"', "\\u0022") + '"}\n',
                 "beside the plain value": '{"v": "' + esc + '"} ' + value + "\n"}
        # no rule finds a value with a quote, so each is stored before and found by its fingerprint; `cut`: the
        # Gate B shape with a password line before (a rule hit there must not cut the value)
        for (name, text), how in ((t, h) for t in texts.items() for h in ("stored", "cut", "prompt")):
            with self.subTest(text=name, how=how):
                self.clean()
                Vault().put(value, "SECRET", "manual", session="S2")
                if how == "cut":
                    text = f"password: {value}\n{text}"
                out = self.prompt(text) if how == "prompt" else self.bash(text)
                self.assertNotIn(esc, out)
                self.assertNotIn(esc.replace('\\"', "\\u0022"), out)
                self.assertNotIn(value, out)
                self.assertNotIn("Wq3Zm9", out)
                self.assertIn("\u27e6SECRET_c", out)

    def test_the_filler_for_a_name_service_covers_these_values_too(self):
        # the remote detector sends the places of known_value_spans as filler: it must take the same tokens
        import json
        quoted, joined = "Hk4Tz" + '"' + "Wq3Zm9", "Hx7Kp" + "@" + "Wq3Zm9Rt"
        esc = json.dumps(quoted)[1:-1]
        vault = Vault()
        for value in (quoted, joined):
            vault.put(value, "SECRET", "manual", session="S2")
        text = '{"v": "' + esc + '"}\nls /srv/' + joined + "/logs\n"
        spans = sorted(set(redaction_filler(text, vault)))
        self.assertEqual([text[a:b] for a, b in spans], [esc, joined])

    def test_a_json_string_with_an_escaped_quote_is_read_in_linear_time(self):
        # #265: the first try read a string body from each quote to its end; an unclosed body made that quadratic
        value = "Hk4Tz" + '"' + "Wq3Zm9"
        vault = Vault()
        vault.put(value, "SECRET", "manual", session="S2")

        def make(n):
            return '"' + 'ab\\"' * n + "\n"
        assert_linear(self, lambda text: redaction.places(text, vault, [], hits=[]), make, 8192)

    def test_many_distinct_joined_parts_are_found_each_and_in_linear_time(self):
        # #266: each part of a path is one more candidate, never a join of several parts; codex review of 2addde57:
        # each part a value of its own (one value found once was a needle for all), and a percent escape in the token
        # made each found value search the whole decoded token again
        values = [f"Hq{i:05d}" + "@" + "Wz3Lm" for i in range(1024)]
        vault = Vault()
        vault.cfg = {**vault.cfg, "max_new_entries_per_result": 2048}     # every value, not the first 100
        self.assertNotIn(None, vault.put_many([(v, "SECRET", "manual") for v in values], session="S2"))

        def make(n):
            return "ls /x%41/" + "/".join(f"p{i}:{values[i]}" for i in range(n)) + "/end\n"
        text = make(64)
        found = redaction.places(text, vault, [], hits=[])
        self.assertEqual([(p.start, p.end) for p in found],
                         [(text.index(v), text.index(v) + len(v)) for v in values[:64]])
        assert_linear(self, lambda text: redaction.places(text, vault, [], hits=[]), make, 1024)

        class Counted(bytes):
            """The decoded token, with a count of its reads: a find per value is too fast for the time ratio."""
            reads = 0

            def find(self, *a):
                Counted.reads += 1
                return bytes.find(self, *a)

            def decode(self, *a):
                Counted.reads += 1
                return bytes.decode(self, *a)
        real = redaction._percent_decoded
        with mock.patch.object(redaction, "_percent_decoded", lambda t: (Counted(real(t)[0]), real(t)[1])):
            for k in (64, 1024):
                Counted.reads = 0
                self.assertEqual(len(redaction.places(make(k), vault, [], hits=[])), k)
                self.assertLessEqual(Counted.reads, 4, f"{k} parts: the decoded token was read {Counted.reads} times")
        self.assertEqual(sorted(set(redaction_filler(text, vault))), [(p.start, p.end) for p in found])
        assert_linear(self, lambda text: redaction_filler(text, vault), make, 1024)
        # the second search: a rule hit of this result stores each value, and the path holds them all
        self.clean()
        fresh = Vault()
        fresh.cfg = {**fresh.cfg, "max_new_entries_per_result": 2048}

        def made(k):
            head, hits = "", []
            for v in values[:k]:
                hits.append(detect.Match("password", "SECRET", v, len(head) + 10, len(head) + 10 + len(v)))
                head += f"password: {v}\n"
            return head + make(k), hits
        with mock.patch.object(Vault, "live_fingerprints", lambda self, prompt=False: {}), \
                mock.patch.object(redaction, "_percent_decoded", lambda t: (Counted(real(t)[0]), real(t)[1])):
            for k in (64, 1024):
                Counted.reads = 0
                out = redaction.redact(*made(k), fresh, "S1", [], tool=True)[0]
                self.assertFalse([v for v in values[:k] if v in out])
                self.assertLessEqual(Counted.reads, 4, f"{k} parts: the decoded token was read {Counted.reads} times")

    def test_a_joined_value_before_sentence_punctuation_is_masked(self):
        # codex review of 2addde57: the parts were cut from the token before its trailing punctuation was stripped
        value = "Tq4Wz" + "+" + "Lm8Rp"
        Vault().put(value, "SECRET", "manual", session="S2")
        for text in (f"See /srv/{value}.\n", f"GET /a?u={value}.\n", f"open /a/{value}),\n"):
            with self.subTest(text=text):
                out = self.bash(text)
                self.assertNotIn("Lm8Rp", out)
                self.assertTrue(out.endswith("\u27e7" + text[text.index(value) + len(value):]), out)

    def test_the_filler_covers_both_escapes_of_a_quote_in_either_order(self):
        # codex review of 2addde57: the filler took one spelling per decoded value, and the second stayed readable
        import json
        value = "Tq4Wz" + '"' + "Lm8Rp"
        e1, e2 = json.dumps(value)[1:-1], value.replace('"', "\\" + "u0022")
        vault = Vault()
        vault.put(value, "SECRET", "manual", session="S2")
        for first, second in ((e1, e2), (e2, e1)):
            with self.subTest(first=first):
                text = '["' + first + '", "' + second + '"]\n'
                spans = sorted(set(redaction_filler(text, vault)))
                self.assertEqual([text[a:b] for a, b in spans], [first, second])
                out = self.bash(text)
                self.assertNotIn("Lm8Rp", out)

    def test_a_value_that_ends_in_a_quote_never_takes_a_quote_of_the_json(self):
        # codex review of 2addde57: the decoded `<v>"` was a needle everywhere and took the closing quote of the next
        # string, so the JSON broke
        import json
        value = "Tq4Wz9Lm" + '"'
        vault = Vault()
        vault.put(value, "SECRET", "manual", session="S2")
        text = json.dumps([value, value[:-1]]) + "\n"
        out = self.bash(text)
        try:
            got = json.loads(out)
        except ValueError:
            self.fail(repr(out))
        self.assertEqual(len(got), 2)
        self.assertTrue(got[0].startswith("\u27e6SECRET_c"), got)
        self.assertEqual(got[1], value[:-1])

    def test_a_value_with_a_quote_at_an_edge_keeps_the_json_whole(self):
        # Gate B of #265: `"<v>` passed as a raw copy because it is a substring of the escaped `\\"<v>`, and took the
        # opening quote of a later string `"<v>"`
        import json
        a, b = "Tq4" + "Wz9", "Lm8" + "Rp2"
        shapes = (('"' + a + b, [a + b]), ('":' + a + b, [":" + a + b]), (a + b + '"', ["x" + a + b]),
                  ('"' + a + b, ["x", a + b]), (a + b + '"', [a + b]), ('"' + a + b, []))
        for value, others in shapes:
            for doc in ([value] + others, {"a": value, "b": others[-1] if others else "z"}):
                with self.subTest(value=value, doc=type(doc).__name__, others=others):
                    self.clean()
                    Vault().put(value, "SECRET", "manual", session="S2")
                    out = self.bash(json.dumps(doc) + "\n")
                    try:
                        got = json.loads(out)
                    except ValueError:
                        self.fail(repr(out))
                    first, rest = (got[0], got[1:]) if isinstance(doc, list) else (got["a"], [got["b"]])
                    self.assertTrue(first.startswith("\u27e6SECRET_c"), got)
                    self.assertEqual(rest, others if isinstance(doc, list) else [doc["b"]])

    def test_the_filler_covers_a_percent_encoded_joined_value_exactly(self):
        # codex review of 2addde57: no piece decoded to the value, and the filler took the whole token
        value = "Tq4Wz" + "+" + "Lm8" + "+" + "Rp2"
        vault = Vault()
        vault.put(value, "SECRET", "manual", session="S2")
        enc = "Tq4Wz+Lm8%2BRp2"
        text = f"ls /srv/{enc}/logs\n"
        self.assertEqual([text[a:b] for a, b in sorted(set(redaction_filler(text, vault)))], [enc])
        out = self.bash(text)
        self.assertTrue(out.startswith("ls /srv/\u27e6SECRET_c") and out.endswith("\u27e7/logs\n"), out)

    def test_a_stored_value_with_a_separator_in_a_slash_path_is_masked(self):
        # #266: the fine split cut the value at its own `@`, `:` or `+`, so a value joined into a path was no candidate
        for value in ("Hx7Kp" + "@" + "Wq3Zm9Rt", "Hx7Kp" + ":" + "Wq3Zm9Rt", "Hx7Kp" + "+" + "Wq3Zm9Rt"):
            texts = (f"ls /srv/{value}/logs\n", f"GET https://h.example/u/{value}/x?z=1\n", f"cd {value}/sub\n",
                     f"open /data/{value}\n", f"GET /cb?u={value}&z=1\n", f"GET /cb#{value}\n")
            for text, how in ((t, h) for t in texts for h in ("stored", "found", "prompt")):
                with self.subTest(value=value, text=text, how=how):
                    tail = text[text.index(value) + len(value):]
                    self.clean()
                    if how != "found":
                        Vault().put(value, "SECRET", "manual", session="S2")
                    else:
                        text = f"password: {value}\n{text}"
                    out = self.prompt(text) if how == "prompt" else self.bash(text)
                    self.assertNotIn("Wq3Zm9Rt", out)
                    self.assertNotIn("Hx7Kp", out)
                    self.assertTrue(out.endswith("\u27e7" + tail), out)


class PlacesTests(unittest.TestCase):
    def setUp(self):
        # occurrences() walks from 9 needles; the tests of the choice set _ONE_WAY back
        patch = mock.patch.object(redaction, "_ONE_WAY", "walk")
        patch.start()
        self.addCleanup(patch.stop)

    def test_a_short_value_next_to_a_rule_hit_is_found(self):
        # the release before replaced the hit first; its placeholder ended in a bracket, which bounds the short value
        rest = "K9m2" + "Lx8Qw4"
        text = "Zq7" + rest
        hit = detect.Match("x", "SECRET", rest, 3, len(text))
        found = redaction.places(text, None, [("Zq7", "<Z>")], hits=[hit])
        self.assertEqual([(p.start, p.end, p.ref) for p in found], [(0, 3, "<Z>")])
        self.assertEqual(redaction.places("aZq7b", None, [("Zq7", "<Z>")]), [])

    @staticmethod
    def longest_at_each_place(text: str, needles: list, limit=None) -> list:
        """The reference: at each place, the longest needle that starts there and ends before the limit."""
        out = []
        for at in range(len(text)):
            stop = len(text) if limit is None else limit(at)
            here = [n for n in needles if n and text.startswith(n, at) and at + len(n) <= stop]
            if here:
                out.append((at, max(here, key=len)))
        return out

    def test_eight_and_nine_values_give_the_longest_value_at_each_place(self):
        # codex review of #260: a find per value gave every value at a place; 8 values take the finds, 9 the walk
        for count in (8, 9):
            needles = ["alpha" + "bet"] + ["alpha"] + [f"w{i}" + "Kx9Lm" for i in range(count - 2)]
            text = "alphabet alpha " + " ".join(needles[2:])
            with self.subTest(count=count):
                self.assertEqual(redaction.occurrences(text, needles), self.longest_at_each_place(text, needles))

    def test_many_values_are_found_in_one_pass_as_a_find_per_value_finds_them(self):
        needles = [f"v{i:03d}" + "Kx9Lm" for i in range(40)] + ["v001Kx9LmLONGER", "v00", "v001Kx9LmLONG"]
        text = " ".join(needles[::-1]) + " v001Kx9Lm v001Kx9LmLONGER v001Kx9LmLON v00"     # the last place too
        self.assertEqual(redaction.occurrences(text, needles), self.longest_at_each_place(text, needles))

    def test_the_walk_finds_what_the_reference_finds(self):
        # codex review of #260, round 7: overlaps, needles inside needles, a needle left halfway, characters outside
        # the BMP, characters of a regular expression, a needle twice and an empty one, in many orders
        import random
        r = random.Random(11)
        for trial in range(400):
            abc = r.choice(["ab", "abc", "a\U0001f511.", "x*(?[|"])
            needles = ["".join(r.choice(abc) for _ in range(r.randint(0, 7))) for _ in range(r.randint(1, 24))]
            needles += needles[:2] + [f"#{i}" for i in range(9)]       # more than 8: the walk, never the finds
            text = "".join(r.choice(abc) for _ in range(r.randint(0, 60)))
            cuts = sorted(r.sample(range(len(text) + 1), min(3, len(text) + 1)))
            limit = (lambda p, cuts=cuts: next((c for c in cuts if c > p), len(text))) if trial % 2 else None
            want = self.longest_at_each_place(text, needles, limit)
            ns = sorted({n for n in needles if n}, key=lambda n: (-len(n), n))
            # the places where a needle starts: by a pattern for a few starts, by a lookup at each place for more
            for way, few in (("pattern", 10 ** 9), ("lookup", 0)):
                with self.subTest(trial=trial, way=way), mock.patch.object(redaction, "_FEW_STARTS", few):
                    got = redaction._walk(text, ns, limit)
                    self.assertEqual(got, want)
                    # each place keeps the needle itself, no copy out of the text (round 8)
                    self.assertTrue(all(any(v is n for n in ns) for _at, v in got if len(v) > 1))
            # each other way alone, and the choice of occurrences(): a walk that gives way at once, finds that give
            # way to the automaton at their first place, and the costs as they are
            alone = {"_ONE_WAY": "walk"}
            ways = (("finds", lambda: redaction._by_finds(text, ns, limit), alone),
                    ("automaton", lambda: redaction._by_automaton(text, ns, limit), alone),
                    ("walk", lambda: redaction.occurrences(text, ns, limit), alone),
                    ("automaton through occurrences()", lambda: redaction.occurrences(text, ns, limit),
                     {"_ONE_WAY": "automaton"}),
                    ("in turns", lambda: redaction.occurrences(text, ns, limit), {"_ONE_WAY": None}))
            for way, run, costs in ways:
                with self.subTest(trial=trial, way=way), mock.patch.multiple(redaction, **costs):
                    got = run()
                    self.assertEqual(got, want)
                    self.assertTrue(all(any(v is n for n in ns) for _at, v in got if len(v) > 1))

    def test_a_few_starts_are_found_by_a_pattern_and_more_by_a_lookup(self):
        # Gate B of #260, round 7: a lookup at each place for 9 to 48 starts was slower on every long output
        class Counted(set):
            asked = 0

            def __contains__(self, x):
                Counted.asked += 1
                return set.__contains__(self, x)
        text = "Zq" * 500 + "ab x"
        for n, lookups in ((redaction._FEW_STARTS, 0), (redaction._FEW_STARTS + 1, len(text) - 1)):
            with self.subTest(starts=n):
                firsts = Counted(["ab"] + [f"{chr(0x100 + i)}y" for i in range(n - 1)])
                Counted.asked = 0
                self.assertEqual(list(redaction._starts(text, firsts, 2)), [len(text) - 4])
                self.assertEqual(Counted.asked, lookups)
        self.assertGreaterEqual(redaction._FEW_STARTS, 9)

    def test_many_values_with_a_shared_start_are_found_in_linear_time(self):
        # codex review of #260: numbered labels shared their first characters, and an index of the first characters
        # walked each of them at each place (250 values 0.9 ms, 2000 values 83.5 ms)
        def make(n):
            needles = [f"item-label-{i:06d}-Kx" for i in range(n)]
            return needles, " ".join(needles)
        assert_linear(self, lambda x: redaction.occurrences(x[1], x[0]), make, 4096)

    def test_many_distinct_values_of_many_lengths_are_found_in_linear_time(self):
        # codex review of #260, round 6: the pattern of 4,000 resolved values took 1.8 s to build in each hook
        rows = [f"Kv{i:05d}" + "Qx7Lm2Wp"[: 1 + i % 8] + "Zr9" * (i % 5) for i in range(8000)]
        self.assertEqual(len(redaction.occurrences(" ".join(rows), rows)), len(rows))
        assert_linear(self, lambda x: redaction.occurrences(x[1], x[0]),
                      lambda n: (rows[:n], " ".join(rows[:n])), 8000)

    def test_values_of_one_start_and_many_lengths_are_found_in_linear_time(self):
        # codex review of #260, round 7: a table of starts tried each length at each place (294 values of one start
        # 1.46 s); and values inside each other (`a`, `aa`, `aaa` ...) on a long run of their character
        import random
        r = random.Random(13)
        abc = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        rows = ["Kx9Lm2Qw" + "".join(r.choice(abc) for _ in range(8 + i)) for i in range(512)]
        found = redaction.occurrences("\n".join(rows[:64]), rows[:64])
        self.assertEqual([v for _at, v in found], rows[:64])

        def make(n):
            # k values of k lengths hold about k * k / 2 characters, as many as the text: the values, and their start
            # many times with no value after it
            k = int(n ** 0.5)
            text = "\n".join(rows[:k]) + "\n"
            return rows[:k], text + "Kx9Lm2Qw!" * ((n - len(text)) // 9 + 1)
        assert_linear(self, lambda x: redaction.occurrences(x[1], x[0]), make, 131072)
        # the number of values grows: each of one start, of one of 200 lengths, and the text with them
        def more(n):
            vals = ["https://" + "".join(r.choice(abc) for _ in range(1 + i % 200)) for i in range(n // 64)]
            return vals, "\n".join(vals) + ("https://" + "q" * 20 + " ") * (n // 64)
        assert_linear(self, lambda x: redaction.occurrences(x[1], x[0]), more, 131072)
        runs = ["q" * i for i in range(1, 513)] + [f"z{i:03d}" for i in range(9)]
        self.assertEqual(redaction.occurrences("q" * 600, runs)[:2], [(0, "q" * 512), (1, "q" * 512)])

        def runs_of(n):
            # codex review of #260, round 8: the longest value grows with the text too
            k = int(n ** 0.5)
            return ["q" * i for i in range(1, k + 1)] + [f"z{i:03d}" for i in range(9)], "q" * n
        assert_linear(self, lambda x: redaction.occurrences(x[1], x[0]), runs_of, 262144)

    def test_a_run_of_one_character_is_read_in_linear_time(self):
        # Gate B of #260, round 7: `q` ... on a run of `q` gives each needle a place at each character; the
        # automaton reads the text once and ends first
        needles = ["q" * i for i in range(64, 0, -1)]
        self.assertEqual(redaction._by_finds("q" * 40, needles[-2:]), [(i, "qq") for i in range(39)] + [(39, "q")])
        with mock.patch.object(redaction, "_ONE_WAY", None):
            assert_linear(self, lambda x: redaction.occurrences(x, needles), lambda n: "q" * n, 131072)

    def cpu(self, run):
        # the CPU time of one call: the best of 3 batches of at least 0.1 s each, so a clock that moves in steps of
        # 15.6 ms (Windows, MR !980: a find per value read 0.0 s) still gives the time to a few percent
        import time
        best = 1e9
        for _ in range(3):
            t, calls = time.process_time(), 0
            while True:
                run()
                calls += 1
                spent = time.process_time() - t
                if spent >= 0.1:
                    break
            best = min(best, spent / calls)
        return best

    def test_no_way_costs_much_more_than_a_find_per_value(self):
        # codex review of #260, round 9: fixed numbers of needles chose the walk or the automaton where a find per
        # needle (the release before) cost far less: ff5d00f3 took 15 times the finds at 512 values and 65 times at 513
        # (periodic). A loaded CI runner made a tight bound flaky (MR !980, Python 3.9: 0.125 s against 3 * 0.029 s),
        # so this time check guards only such a cliff; the bound of the turns is checked by count in
        # test_the_turns_cost_at_most_twice_the_estimates_and_12_times_the_fastest_way
        import random
        r = random.Random(9)
        abc = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

        def rnd(n):
            return "".join(r.choice(abc) for _ in range(n))
        w, head = rnd(8), rnd(600)
        with mock.patch.object(redaction, "_ONE_WAY", None):
            for count in (128, 129, 512, 513):
                shapes = {"one long start": ([head + rnd(30) for _ in range(count)], rnd(80000) + (head + " ") * 3),
                          "periodic": ([(w * 200)[:i] + "!" for i in range(9, 9 + count)], rnd(70000) + w * 1500),
                          "a branch at each character": ([head[:300 + i] + "!" for i in range(count)],
                                                         rnd(70000) + head * 20)}
                for shape, (needles, text) in shapes.items():
                    ns = sorted(set(needles), key=lambda n: (-len(n), n))
                    with self.subTest(count=count, shape=shape):
                        finds = self.cpu(lambda: redaction._by_finds(text, ns))
                        chosen = self.cpu(lambda: redaction.occurrences(text, ns))
                        self.assertLess(chosen, 6 * finds + 0.02 * redaction._slowness(), (chosen, finds))

    def test_the_turns_cost_at_most_twice_the_estimates_and_12_times_the_fastest_way(self):
        # MR !980: the bound by a count, not a time: each step of a run moves a clock by its cost, so a loaded machine
        # changes nothing. Ways with the weights of occurrences(), estimates off by up to 100 times either way, runs
        # that end with None. In the turns the weights sum to 4 and the doubling adds up to 3 times the share
        import random
        r = random.Random(5)
        clock = [0.0]
        step = 1e-5

        def run(cost, value):
            spent = 0.0
            while spent < cost:
                clock[0] += step
                spent += step
                yield
            return value
        with mock.patch.object(redaction, "_clock", lambda: clock[0]), mock.patch.object(redaction, "_SLOW", 1.0):
            for _ in range(3000):
                ways = r.sample([2, 1, 1], r.randint(1, 3))
                costs = [10 ** r.uniform(-4, 0) for _ in ways]
                ests = [c * 1e9 * 10 ** r.uniform(-2, 2) for c in costs]
                nones = [r.random() < 0.2 for _ in ways]
                runs = [(run(c, None if z else i), w, e)
                        for i, (w, c, e, z) in enumerate(zip(ways, costs, ests, nones))]
                clock[0] = 0.0
                got = redaction._first_to_end(runs)
                if all(nones):
                    self.assertIsNone(got)
                    continue
                self.assertIsNotNone(got)
                self.assertFalse(nones[got])
                alone = sum(min(max(1e-3, 2e-9 * e), c) + step for c, e in zip(costs, ests))
                fastest = min(c for c, z in zip(costs, nones) if not z)
                self.assertLessEqual(clock[0], alone + 12 * fastest + 4 * 0.0015 + 40 * step,
                                     (ways, costs, ests, nones))

    def test_eight_values_take_the_finds_alone_and_nine_take_turns(self):
        # Gate B of #260, round 8: a count, not a time, tells the switch points apart
        made = []
        real = {name: getattr(redaction, name) for name in ("_walk_steps", "_automaton_steps")}

        def counted(name):
            return lambda *a: made.append(name) or real[name](*a)
        text = "Zq7Wm2 " * 50
        with mock.patch.object(redaction, "_ONE_WAY", None), mock.patch.object(redaction, "_FINDS_ALONE", 0), \
                mock.patch.object(redaction, "_walk_steps", counted("_walk_steps")), \
                mock.patch.object(redaction, "_automaton_steps", counted("_automaton_steps")):
            for count, ways in ((8, []), (9, ["_walk_steps", "_automaton_steps"])):
                with self.subTest(count=count):
                    made.clear()
                    needles = ["Zq7Wm2"] + [f"v{i}" + "Kx9" for i in range(count - 1)]
                    self.assertEqual(redaction.occurrences(text, needles), [(7 * i, "Zq7Wm2") for i in range(50)])
                    self.assertEqual(made, ways)

    def test_a_search_cheaper_than_1_ms_by_the_finds_takes_the_finds_alone(self):
        # Gate B of #260, round 9: 100 values on 200 characters took 188 us in turns and 12 us by the finds
        needles = [f"v{i:03d}" + "Kx9" for i in range(100)]
        text = "v042Kx9 " * 25
        with mock.patch.object(redaction, "_ONE_WAY", None), \
                mock.patch.object(redaction, "_first_to_end", lambda runs: self.fail("the turns")):
            self.assertEqual(redaction.occurrences(text, needles), [(8 * i, "v042Kx9") for i in range(25)])

    def test_the_finds_alone_give_way_after_1_ms(self):
        # MR !980 (Windows): the estimate of the finds is a lower bound; 64 needles on a run of one character were
        # below 1 ms by it and took 1.7 s by the finds, 17 ms in turns. A clock that moves 0.1 ms at each reading
        needles = ["q" * i for i in range(64, 0, -1)]
        text = "q" * 4096
        clock, turns = [0.0], []
        real = redaction._first_to_end

        def tick():
            clock[0] += 0.0001
            return clock[0]
        with mock.patch.object(redaction, "_ONE_WAY", None), mock.patch.object(redaction, "_SLOW", 1.0), \
                mock.patch.object(redaction, "_clock", tick), \
                mock.patch.object(redaction, "_first_to_end", lambda runs: turns.append(clock[0]) or real(runs)):
            self.assertEqual(redaction.occurrences(text, needles), redaction._by_finds(text, needles))
        self.assertEqual(len(turns), 1)
        # the finds had 1 ms alone, and the readings at its start and its end (codex confirm of #260: a test without
        # this bound passed with 100 ms alone)
        self.assertLessEqual(turns[0], 0.001 + 3 * 0.0001)

    def test_the_turns_take_the_wall_clock_where_the_cpu_clock_moves_in_coarse_steps(self):
        # MR !980: Windows moves process_time in steps of 15.6 ms; the turns and the speed measure then read nothing
        import time
        for step, chosen in ((1e-6, time.process_time), (0.015625, time.perf_counter)):
            with self.subTest(step=step):
                now, calls = [0.0], []

                def cpu():
                    calls.append(1)
                    now[0] += step
                    return now[0]
                with mock.patch.object(redaction, "_TIMER", None), mock.patch.object(time, "process_time", cpu):
                    first = redaction._timer()
                    made = len(calls)
                    self.assertIs(redaction._timer(), first)
                    self.assertEqual(len(calls), made)      # chosen once and kept
                self.assertIs(first, cpu if chosen is time.process_time else time.perf_counter)

    def test_no_automaton_for_more_needle_characters_than_the_text(self):
        # codex review of #260, round 9: long needles gave an automaton far larger than the text
        text = "q" * 2000
        long = ["q" * 40 + f"{i:05d}" + "z" * 30000 for i in range(4)] + ["q" * i for i in range(1, 9)]
        short = ["q" * i for i in range(1, 13)]

        def refuse(*a):
            raise AssertionError("the automaton")
        with mock.patch.object(redaction, "_ONE_WAY", None), mock.patch.object(redaction, "_FINDS_ALONE", 0):
            with mock.patch.object(redaction, "_automaton_steps", refuse):
                self.assertEqual(redaction.occurrences(text, long), [(p, "q" * 8) for p in range(1993)] +
                                 [(1993 + i, "q" * (7 - i)) for i in range(7)])
            calls = []
            with mock.patch.object(redaction, "_automaton_steps", lambda *a: calls.append(1) or iter(())):
                redaction.occurrences(text, short)
            self.assertEqual(calls, [1])

    def test_a_long_chain_cut_by_a_limit_costs_no_more_than_the_finds(self):
        # codex review of #260, round 9: a limit at each place made the automaton follow the links of a chain of
        # needles one by one; it hands back to the finds
        def chain(depth):
            return ["a" * i for i in range(depth, 0, -1)] + [f"z{i:03d}" + "Kq" for i in range(513 - depth)]
        text = "a" * 1000
        self.assertIsNone(redaction._by_automaton(text, chain(512), lambda p: p + 1))
        self.assertEqual(redaction._by_automaton("a" * 40, chain(512), lambda p: p + 1)[:2], [(0, "a"), (1, "a")])
        for way in ("automaton", None):                  # the automaton alone, then hands back; all in turns
            for depth in (128, 256, 512):
                ns = chain(depth)
                with self.subTest(way=way, depth=depth), mock.patch.object(redaction, "_ONE_WAY", way):
                    self.assertEqual(redaction.occurrences(text, ns, lambda p: p + 1), [(p, "a") for p in range(1000)])
                    finds = self.cpu(lambda: redaction._by_finds(text, ns, lambda p: p + 1))
                    chosen = self.cpu(lambda: redaction.occurrences(text, ns, lambda p: p + 1))
                    self.assertLess(chosen, 3 * finds + 0.01 * redaction._slowness(), (chosen, finds))

    def test_a_deep_tree_of_branches_is_read_in_linear_time(self):
        # codex review of #260, round 8: `ab`, `aab`, `aaab` ... on a long run of `a`: each place walked every branch
        # (d = 256: 1.40 s); the walk gives way to the finds, or the finds to the automaton
        def make(n):
            d = int(n ** 0.5)
            return ["a" * i + "b" for i in range(1, d + 1)], "a" * n + "b"
        for way, costs in (("in turns", {"_ONE_WAY": None}), ("automaton", {"_ONE_WAY": "automaton"})):
            with self.subTest(way=way), mock.patch.multiple(redaction, **costs):
                needles, text = make(4096)
                self.assertEqual(redaction.occurrences(text, needles)[-64:],
                                 [(len(text) - 1 - i, "a" * i + "b") for i in range(64, 0, -1)])
                assert_linear(self, lambda x: redaction.occurrences(x[1], x[0]), make, 262144)

    def test_a_place_keeps_the_value_not_a_copy_of_it(self):
        # codex review of #260, round 8: a copy out of the text for each place, 17.2 MB for one value of 4,096
        # characters on a run of 8,192; the memory now grows with the text and the values, not with their product
        import tracemalloc

        def peak(way, d):
            needles, text = ["q" * d] + [f"z{i}" for i in range(8)], "q" * (2 * d)
            tracemalloc.start()
            try:
                found = way(text, needles, None)
                return tracemalloc.get_traced_memory()[1], found, needles[0]
            finally:
                tracemalloc.stop()
        # codex review of #260, round 9: each way called alone, so that no way gives way to another
        for name, way in (("walk", redaction._walk), ("finds", redaction._by_finds),
                          ("automaton", redaction._by_automaton)):
            with self.subTest(way=name):
                large, found, value = peak(way, 4096)
                self.assertIsNotNone(found)
                self.assertEqual(len(found), 4097)
                self.assertTrue(all(v is value for _at, v in found))
                # 1.3 MB at most on 3.15 (the automaton), a copy for each place is 16.8 MB
                self.assertLess(large, 256 * (3 * 4096))


class OneStoreWriteTests(_Base):
    def test_a_result_stores_its_values_in_one_write_and_the_shown_ones_first(self):
        token = "ghp_" + "Ab12Qx7Lm2" + "Zr9Lm4Wn6Tq8Yk3Pd5Hs1" + "Ux2Fe"
        calls = []
        real = Vault.put_many

        def put_many(self, items, *a, **k):
            calls.append([i[0] for i in items])
            return real(self, items, *a, **k)
        # a value this session resolved that reaches past the end of the token: the place and the hit become one value
        tail = " Zz9" + "Kk2Vb"
        v = Vault()
        e = v.put(token[-6:] + tail, "SECRET", "manual", session="S1")
        v.record_resolve(e.key, "S1", "Bash", "test")
        with mock.patch.object(Vault, "put_many", put_many):
            out = self.bash(f"token {token}{tail}\n")
        self.assertNotIn(token[4:], out)
        self.assertNotIn(tail, out)
        self.assertEqual(len(calls), 1)
        # the shown value first, under the budget; the rule hit inside it after, as its own entry
        self.assertEqual(calls[0][0], token + tail)
        self.assertIn(token, calls[0], [(len(x), x.startswith("ghp"), x.endswith("Vb")) for x in calls[0]])

    def test_the_shown_value_takes_the_budget_before_the_union_of_the_release_before(self):
        # Gate B M7 of #260: the hit reaches one stored value, which reaches a second one; the shown value holds all
        # three, the union of the release before only the hit and the first value. With room for one new entry the
        # shown value gets it
        from maisecrets.vault import load_config
        token = "ghp_" + "Cd34Rx8Mn3" + "Ys0Kn5Xo7Ur9Zl4Qe6It2" + "Vy3Gf"
        first, second = token[-6:] + " Zz9" + "Kk2Vb", "Kk2Vb" + " Yy7" + "Hh3Jc"
        v = Vault()
        for value in (first, second):
            e = v.put(value, "SECRET", "manual", session="S1")
            v.record_resolve(e.key, "S1", "Bash", "test")
        calls, patch = self.recorded()
        whole = token + " Zz9" + "Kk2Vb" + " Yy7" + "Hh3Jc"
        cfg = {**load_config(), "max_new_entries_per_result": 1}
        with patch, mock.patch.object(hooks, "load_config", return_value=cfg):
            out = self.bash(f"token {whole}\n")
        self.assertEqual(len(calls), 1)
        values, got = calls[0]
        self.assertEqual(values[0], whole)
        # the store admitted the first value only (codex review of #260): the shown one has the key
        self.assertIsNotNone(got[0])
        self.assertEqual(got[1:], [None] * (len(got) - 1))
        self.assertEqual(out, f"token {got[0].ref}\n")
        # Gate B M17: the union of the release before is in the same write, after the shown value
        self.assertIn(token + " Zz9" + "Kk2Vb", values[1:])

    def test_the_report_counts_each_value_the_budget_left_without_a_key_once(self):
        # Gate B L1 of #260, round 3: the count took each place, and a value shown twice was two values. A shown value
        # with a key, a hit inside a shown value and a name that is never stored are no value above the budget
        from maisecrets.vault import load_config
        first, second = "Mn4" + "Zx7Lq2Wp", "Rt8" + "Ks3Vb6Hy"
        cfg = {**load_config(), "max_new_entries_per_result": 1}
        report: list = []
        with mock.patch.object(hooks, "load_config", return_value=cfg):
            self.failed(f"password: {first}\npassword: {second}\npassword: {second}\n", report)
        self.assertIn(" 1 more were not stored (too many in one result)", report[0]["systemMessage"])
        self.clean()
        report = []
        self.failed(f"password: {first}\npassword: {second}\n", report)
        self.assertNotIn("not stored", report[0]["systemMessage"])
        # a name a service gave that is never stored, alone above the budget
        self.clean()
        hit: dict = {"n": 0}
        word = "Codex"
        text = f"by {word} now\n"
        with mock.patch.object(Vault, "put_many", lambda vault, items, *a, **k: [None] * len(items)):
            redaction.redact(text, [detect.Match("remote:ner", "NAME", word, 3, 3 + len(word))], Vault(), "S1", [],
                             tool=True, hit=hit)
        self.assertEqual(hit.get("unkeyed", 0), 0)
        # one value that two rules find is one value, as the store counts it (codex review of #260, round 5)
        hit = {"n": 0}
        text = f"password: {first}\napi_key: {first}\n"
        a, b = text.index(first), text.rindex(first)
        two = [detect.Match("password", "SECRET", first, a, a + len(first)),
               detect.Match("iban-label", "IBAN", first, b, b + len(first))]      # two kinds and two types
        with mock.patch.object(Vault, "put_many", lambda vault, items, *a, **k: [None] * len(items)):
            redaction.redact(text, two, Vault(), "S1", [], tool=True, hit=hit)
        self.assertEqual(hit.get("unkeyed", 0), 1)
        # a term and an imported value above the budget are found again by their list: not counted (Gate B round 4)
        for kind, typ in (("term:e1", "NAME"), ("import:i1:v1", "SECRET")):
            with self.subTest(kind=kind):
                hit = {"n": 0}
                text = f"by {first} now\n"
                with mock.patch.object(Vault, "put_many", lambda vault, items, *a, **k: [None] * len(items)):
                    redaction.redact(text, [detect.Match(kind, typ, first, 3, 3 + len(first))], Vault(), "S1", [],
                                     tool=True, hit=hit)
                self.assertEqual(hit.get("unkeyed", 0), 0)
        # without a store nothing is stored, and nothing is above a budget
        hit = {"n": 0}
        redaction.redact(text, [detect.Match("password", "SECRET", first, 3, 3 + len(first))], None, "S1", [],
                         tool=True, hit=hit)
        self.assertEqual(hit.get("unkeyed", 0), 0)

    def test_a_hit_inside_a_shown_value_is_not_counted_above_the_budget(self):
        # Gate B M6 of #260, round 3: the hits inside a shown value get their own entries after it; the count is of
        # the shown values only
        token = "ghp_" + "Ab12Qx7Lm2" + "Zr9Lm4Wn6Tq8Yk3Pd5Hs1" + "Ux2Fe"
        tail = " Zz9" + "Kk2Vb"
        v = Vault()
        e = v.put(token[-6:] + tail, "SECRET", "manual", session="S1")
        v.record_resolve(e.key, "S1", "Bash", "test")
        hit: dict = {"n": 0}
        text = f"token {token}{tail}\n"
        hits = [m for m in detect.scan(text) if m.value == token]
        self.assertTrue(hits)
        with mock.patch.object(Vault, "put_many", lambda vault, items, *a, **k: [None] * len(items)):
            redaction.redact(text, hits, Vault(), "S1", hooks._resolved_values(Vault(), "S1"), tool=True, hit=hit)
        self.assertEqual(hit.get("unkeyed", 0), 1)

    def chain(self):
        """A hit, a chain of 44 stored values that each overlap the next, and one long value at its end."""
        token = "ghp_" + "Ef56Tz9Po4" + "Wu1Lp6Zq8Vs0An5Rg7Ju3" + "Xa4Hk"
        segs = [f"Sg{i:02d}" + "Qx7Lm2Wp" for i in range(44)]
        # the long one: twice its length is below the length of the chain, eight times above it (Gate B S5)
        tail = "Tl" + "Rk8Vn3Bq6Hd9Jw2Ys5" * 7
        values = ([token[-6:] + " " + segs[0]] + [f"{segs[i - 1]} {segs[i]}" for i in range(1, len(segs))]
                  + [f"{segs[-1]} {tail[:6]}"])
        v = Vault()
        refs = []
        for value in values:
            e = v.put(value, "SECRET", "manual", session="S1")
            v.record_resolve(e.key, "S1", "Bash", "test")
            refs.append(e.ref)
        # the long value was stored in another session: found by its fingerprint, its key joins this session
        e = v.put(tail, "SECRET", "manual", session="S2")
        values.append(tail)
        refs.append(e.ref)
        text = "token " + token + " " + " ".join(segs) + " " + tail + "\n"
        return token, segs, tail, values, refs, text

    def test_a_long_chain_of_stored_values_is_not_one_long_entry(self):
        # Gate B of #260: a hit and a chain of stored values that each overlap the next made one entry of 1,827
        # characters; the release before stored the hit grown over the value it reaches. Now a long chain keeps that
        # union, and the rest of each value between shows its reference
        token, segs, tail, values, refs, text = self.chain()
        longest = max(len(x) for x in values)
        self.assertGreater(len(text), max(512, 2 * longest))
        self.assertLess(len(text), 8 * longest)
        calls, patch = self.recorded()
        with patch:
            out = self.bash(text)
        self.assertEqual(len(calls), 1, "one write")
        stored = calls[0][0]
        self.assertTrue(all(len(x) <= 512 for x in stored), [len(x) for x in stored])
        self.assertEqual(stored[0], token + " " + segs[0])
        self.assertIn(token, stored[1:], "the hit inside the union is its own entry (Gate B S4)")
        # the union, then the reference of each later value once, in order (Gate B S1, S7); the first value is in
        # the union and shows no reference of its own
        self.assertEqual(out, "token " + calls[0][1][0].ref + "".join(refs[1:]) + "\n")

    def test_a_long_chain_in_a_failed_call_names_and_cleans_every_value(self):
        # Gate B S2, S3: the values between the unions go to the transcript clean, and their keys to the report
        token, segs, tail, values, refs, text = self.chain()
        report: list = []
        joined = "\n".join(self.failed(text, report))
        for piece in segs + [tail, token]:
            self.assertIn(piece, joined)
        # the value of the other session joins this one and is named; the values this session resolved are its own
        self.assertIn(refs[-1].split(":")[0].rstrip("\u27e7"), report[0]["systemMessage"])
        self.assertIn("S1", Vault()._index["entries"][refs[-1].split(":")[0].strip("\u27e6\u27e7")]["sessions"])


if __name__ == "__main__":
    unittest.main()
