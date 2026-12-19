"""#234: one gateway twice, as an MCP server of the client's own configuration (`gw`) and as a claude.ai connector of
the same MCP URL. The connector is proposed and bound with gw's login and its own pairing proof; its typed login runs
no browser login (that would replace gw's login, the one login of the origin); the notes of both name one origin; a
logout of the connector keeps gw's login, and a logout of gw ends the connector's binding. Against the fake gateway
(harness/sref_server.py); synthetic values only."""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import cli, events, hooks, hub, mcp_servers, show_values, sref_hooks, sref_notes  # noqa: E402
from maisecrets import sref_client as S  # noqa: E402
from _hygiene import CLAUDE, CODEX  # noqa: E402
import test_sref_client as T  # noqa: E402
import test_sref_hooks as H  # noqa: E402

KEY = "Team_GW"
NONCE = "n" * 21 + "_" + "A1-b" * 5 + "z"          # 43 characters of the base64url alphabet, as the mod makes


@unittest.skipUnless(T.HAS_OPENSSL and H.BASH and os.name != "nt", "openssl and bash on POSIX")
class SharedGatewayTests(unittest.TestCase):
    setUp = H.SrefBashTests.setUp
    login = H.SrefBashTests.login
    result = H.SrefBashTests.result
    bash = H.SrefBashTests.bash

    @classmethod
    def tearDownClass(cls) -> None:
        H._hygiene.assert_children_ended()

    @property
    def url(self) -> str:
        return self.srv.url + "/mcp"

    def answer(self, url: str = "") -> str:
        return json.dumps({"resource": url or self.url})

    def connector_result(self, session: str = "s1") -> None:
        """A result of the gateway through the claude.ai connector; gw stays in the config."""
        hooks._post_tool_guarded({"tool_name": f"mcp__claude_ai_{KEY}__gitlab_read_actions", "session_id": session,
                                  **CLAUDE, "mcp_server": {"name": "claude.ai Team GW", "source": "claudeai"},
                                  "tool_input": {"iid": 7},
                                  "tool_response": {"content": [{"type": "text", "text": "author: " + self.shown}]}})

    def record(self) -> dict:
        """gw's login record: what a second login of the origin would replace."""
        return dict(S._load(self.backend, self.found["origin"]))

    def cli(self, *args: str, typed: bool = True, route: str = "slash command") -> tuple:
        """cli sref as the person's typed command runs it, with the browser login replaced by a spy: (code, out,
        spy)."""
        if typed and args[:1] == ("login",) and len(args) > 1:
            events.note_typed_login(f"/maisecrets:sref login {args[1]}", {"session_id": "s1"}, True)
        spy = mock.Mock(return_value=None)
        with mock.patch.object(S, "login", spy), mock.patch.dict(os.environ, {"CLAUDE_CODE_SESSION_ID": "s1"}), \
                mock.patch.object(cli, "_ROUTE", {"v": route}), \
                mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            code = cli.cmd_sref(list(args))
        return code, out.getvalue(), spy

    def bind(self) -> None:
        """The connector proposed and bound by a pairing proof (the seal of deposit.seal stands in)."""
        self.assertIsNone(mcp_servers.propose_connector("claude_ai_" + KEY, self.answer())[2])
        self.assertTrue(mcp_servers.bind_connector(KEY, self.url, "seal"))

    # ---- propose and bind
    def test_a_connector_of_a_configured_server_s_gateway_is_proposed_only_for_the_same_url(self):
        self.login()
        self.assertEqual(mcp_servers.propose_connector("claude_ai_" + KEY, self.answer()), (KEY, self.url, None))
        self.assertEqual(mcp_servers.connectors(pending=True), {KEY: self.url})
        for url in (self.srv.url + "/other", self.srv.url + "/mcp/x", self.srv.url):
            with self.subTest(url=url):
                self.assertIn("its address is not the one of gw, the server of your configuration",
                              mcp_servers.propose_connector("claude_ai_Other", self.answer(url))[2])
        self.assertEqual(set(mcp_servers.connectors(pending=True)), {KEY})
        # the bind checks again: only a pairing proof (its seal) binds it, a typed login alone never
        self.assertFalse(mcp_servers.bind_connector(KEY, self.url))
        self.assertTrue(mcp_servers.bind_connector(KEY, self.url, "seal"))
        # held by another connector: refused, at the proposal and at the bind
        self.assertEqual(mcp_servers.propose_connector("claude_ai_Second", self.answer())[2],
                         "another connector holds that gateway")
        mcp_servers._write_connectors(lambda mine: mine["pending"].update(Second={"url": self.url,
                                                                                  "t": __import__("time").time()}))
        self.assertFalse(mcp_servers.bind_connector("Second", self.url, "seal"))
        self.assertEqual(mcp_servers.connectors(), {KEY: self.url})

    def test_a_proposal_of_another_address_on_the_server_s_host_is_refused_before_any_login(self):
        # proposed while gw was not configured, then gw is added with another path of the same host
        cfg = json.loads((self.profile / ".claude.json").read_text())
        cfg["mcpServers"] = {}
        (self.profile / ".claude.json").write_text(json.dumps(cfg))
        self.assertIsNone(mcp_servers.propose_connector("claude_ai_" + KEY, self.answer())[2])
        cfg["mcpServers"] = {"gw": {"type": "http", "url": self.srv.url + "/other"}}
        (self.profile / ".claude.json").write_text(json.dumps(cfg))
        code, out, spy = self.cli("login", KEY)
        self.assertEqual(code, 1, out)
        self.assertIn("its address is not the one of gw, the server of your configuration at that gateway, and "
                      "maisecrets keeps one login for each gateway. Nothing logged in.", out)
        spy.assert_not_called()
        self.assertFalse(S.logged_in(self.backend, self.found["origin"]))
        self.assertFalse(mcp_servers.login_mark_due(KEY))

    # ---- the typed login
    def test_the_typed_login_runs_no_login_keeps_the_server_s_login_and_lets_the_proof_bind(self):
        self.login()
        before = self.record()
        self.connector_result()
        offer = sref_hooks.connector_answer("s1", "claude_ai_" + KEY, self.answer())     # the mod's proposal
        self.assertEqual(offer["fill"], f"/maisecrets:sref login {KEY}")
        self.assertIn("the gateway of your server gw", offer["note"])
        self.assertIn("it uses your login of gw (no browser opens)", offer["note"])
        code, out, spy = self.cli("login", KEY)
        self.assertEqual(code, 0, out)
        spy.assert_not_called()
        self.assertIn(f"the claude.ai connector {KEY} uses your login of gw at 127.0.0.1; no new login", out)
        self.assertNotIn("your browser", out)
        self.assertEqual(self.record(), before)
        self.assertEqual(mcp_servers.connectors(), {})              # the mark alone binds nothing
        self.assertTrue(mcp_servers.login_mark_due(KEY))
        with mock.patch("secrets.token_urlsafe", lambda n: NONCE):
            sref_hooks.pair_due(KEY)
        got = hub.mod_answer({"action": "pair", "key": KEY, "nonce": NONCE,
                              "answer": json.dumps({"resource": self.url, "proof": self.srv.proof(NONCE)})})
        self.assertTrue(got["bound"], got)
        self.assertEqual(mcp_servers.connectors(), {KEY: self.url})
        self.assertEqual(self.record(), before)

    def test_the_typed_login_without_the_server_s_login_or_not_typed_marks_nothing(self):
        self.assertIsNone(mcp_servers.propose_connector("claude_ai_" + KEY, self.answer())[2])
        code, out, spy = self.cli("login", KEY)
        self.assertEqual(code, 1, out)
        spy.assert_not_called()
        self.assertIn("First log in with /maisecrets sref login gw, then send /maisecrets sref login Team_GW again",
                      out)
        self.assertFalse(S.logged_in(self.backend, self.found["origin"]))
        self.assertFalse(mcp_servers.login_mark_due(KEY))
        self.login()
        events.take_typed_login(KEY, ["s1"])                       # the note of the typed command above is gone
        code, out, spy = self.cli("login", KEY, typed=False)
        self.assertEqual(code, 1, out)
        spy.assert_not_called()
        self.assertIn("because you did not type this login", out)
        self.assertFalse(mcp_servers.login_mark_due(KEY))

    def test_without_a_pairing_endpoint_the_connector_is_refused_before_any_login(self):
        self.srv.pairing = False
        self.assertIsNone(mcp_servers.propose_connector("claude_ai_" + KEY, self.answer())[2])
        for logged_in in (False, True):
            if logged_in:
                self.login()
            before = self.record()
            with self.subTest(logged_in=logged_in):
                code, out, spy = self.cli("login", KEY)
                self.assertEqual(code, 1, out)
                spy.assert_not_called()
                self.assertIn("127.0.0.1 gives no pairing proof", out)
                self.assertIn("Nothing logged in.", out)
                self.assertEqual(mcp_servers.connectors(), {})
                self.assertFalse(mcp_servers.login_mark_due(KEY))
                self.assertEqual(self.record(), before)

    # ---- the notes
    def test_notes_of_the_connector_and_of_the_server_name_one_origin_and_resolve_through_either(self):
        self.login()
        self.bind()
        self.result("s1")                                          # gw
        self.connector_result("s2")                                # the connector
        self.result("s3")
        self.connector_result("s3")                                # both in one session
        notes = json.loads(sref_notes.NOTES.read_text())[sref_notes.profile()]
        self.assertEqual(list(notes), [self.found["origin"]])
        for n, session in enumerate(("s1", "s2", "s3"), 1):
            with self.subTest(session=session):
                self.assertEqual(sref_notes.noted([self.ref], session), {self.ref: (self.found["origin"], self.url)})
                command = self.bash(f"printf 'got:%s' {self.shown}", session=session)["hookSpecificOutput"][
                    "updatedInput"]["command"]
                self.assertNotIn(H.VALUE, command)
                run = subprocess.run([shutil.which("bash"), "-c", command], capture_output=True, text=True,
                                     timeout=60)
                self.assertEqual(run.stdout, "got:" + H.VALUE)
                self.assertEqual([(r["sink_type"], r["destination"], r["count"]) for r in self.srv.resolved],
                                 [("process", "printf", 1)] * n)

    # ---- the logout
    def test_the_connector_s_logout_keeps_the_login_and_the_server_s_logout_ends_the_binding(self):
        self.login()
        self.bind()
        before = self.record()
        code, out, _spy = self.cli("logout", KEY)
        self.assertEqual(code, 0, out)
        self.assertIn(f"the claude.ai connector {KEY} is no longer bound", out)
        self.assertIn("the login of gw at 127.0.0.1 stays", out)
        self.assertNotIn("logged out of", out)
        self.assertEqual(mcp_servers.connectors(), {})
        self.assertEqual(self.record(), before)
        self.bind()
        code, out, _spy = self.cli("logout", "gw")
        self.assertEqual(code, 0, out)
        self.assertIn("logged out of 127.0.0.1", out)
        self.assertIn(f"the claude.ai connector {KEY} is no longer bound", out)
        self.assertFalse(S.logged_in(self.backend, self.found["origin"]))
        self.assertEqual(mcp_servers.connectors(), {})
        self.assertEqual(mcp_servers.connectors(pending=True), {})

    # ---- status and a login without a name
    def test_status_and_a_login_without_a_name_offer_no_second_login_of_the_origin(self):
        self.login()
        self.assertIsNone(mcp_servers.propose_connector("claude_ai_" + KEY, self.answer())[2])
        code, out, _spy = self.cli("status")
        self.assertEqual(code, 0, out)
        self.assertIn(f"{KEY} (127.0.0.1): a claude.ai connector that names the gateway of gw; not bound", out)
        self.assertIn("no browser opens", out)
        self.assertTrue(mcp_servers.bind_connector(KEY, self.url, "seal"))
        code, out, _spy = self.cli("status")
        self.assertEqual(code, 0, out)
        self.assertIn(f"{KEY} (127.0.0.1): a claude.ai connector bound to the gateway of gw; it uses the login of gw",
                      out)
        self.assertIn("gw (127.0.0.1): logged in", out)
        self.assertNotIn("replaces it", out)
        code, out, spy = self.cli("login")
        self.assertEqual(code, 0, out)
        self.assertNotIn("Pick one", out)
        self.assertNotIn("uses the login of gw", out)               # not the connector: its login is refused (M1)
        self.assertEqual(spy.call_count, 1)
        self.assertEqual(spy.call_args[0][2]["path"], "/mcp")        # gw's own login, never the connector's

    # ---- the reason for a reference without a note
    def test_the_reason_for_a_reference_without_a_note_is_true_and_names_each_client_s_command(self):
        claude, codex, cowork = (sref_hooks.not_noted(c) for c in ("claude", "codex", "cowork"))
        for text in (claude, codex, cowork):
            self.assertIn("maisecrets has no note that a gateway of yours sent this reference in this session", text)
        self.assertIn("/maisecrets sref status says whether that connector waits for its login", claude)
        self.assertIn("run.sh sref status", codex)
        self.assertIn("a claude.ai connector cannot be bound to your gateway in Codex", codex)
        self.assertIn("maisecrets: sref", cowork)
        self.assertNotIn("claude_ai_", cowork)
        self.assertNotIn("propos", cowork)
        # the screen: the connector showed it, nothing noted it
        self.login()
        self.connector_result()
        cfg = {**hooks.load_config(), "show_values": "always"}
        got = show_values.reveal({"ref": self.ref[1:-1], "session_id": "s1"}, cfg)
        self.assertEqual(got, {"reason": claude})
        self.assertNotIn("did not come from", got["reason"])
        with mock.patch.dict(os.environ, {"CLAUDE_CODE_ENTRYPOINT": "remote_cowork"}):
            self.assertEqual(show_values.reveal({"ref": self.ref[1:-1], "session_id": "s1"}, cfg), {"reason": cowork})
        # the AI: in Codex the refusal names Codex's command and never the reference
        hooks._live_cache.clear()
        out = hooks.pre_tool({"tool_name": "Bash", "session_id": "s1", **CODEX,
                              "tool_input": {"command": f"printf %s {self.shown}"}})
        reason = json.dumps(out)
        self.assertIn("run.sh sref status", reason)
        self.assertNotIn(self.ref[1:-1].split(":")[-1], reason)
        self.assertEqual(self.srv.resolved, [])

    # ---- review round 1 (#234)
    def test_a_bound_connector_s_own_login_runs_no_login_and_names_the_server(self):
        self.login()
        self.bind()
        before = self.record()
        code, out, spy = self.cli("login", KEY)
        self.assertEqual(code, 1, out)
        spy.assert_not_called()
        self.assertIn(f"the claude.ai connector {KEY} uses the login of gw", out)
        self.assertIn("/maisecrets sref login gw. Nothing logged in.", out)
        self.assertEqual(self.record(), before)
        self.assertEqual(mcp_servers.login_name(KEY), "gw")

    def test_a_lone_bound_connector_still_logs_in_and_logs_out_itself(self):
        cfg = json.loads((self.profile / ".claude.json").read_text())
        cfg["mcpServers"] = {"gw": {"type": "http", "url": "https://other.example/mcp"}}
        (self.profile / ".claude.json").write_text(json.dumps(cfg))
        self.login()
        self.bind()
        self.assertEqual(mcp_servers.login_name(KEY), KEY)
        code, out, spy = self.cli("login", KEY)
        self.assertEqual(spy.call_count, 1, out)
        with mock.patch.object(S, "discover_typed", lambda cfg, url, **k: (S.discover(cfg, url), "")
                               if url == self.url else (None, "")):
            code, out, _spy = self.cli("status")
            self.assertIn(f"{KEY} (127.0.0.1): logged in", out)
            self.assertNotIn("a claude.ai connector bound", out)
            code, out, _spy = self.cli("logout", KEY)
        self.assertEqual(code, 0, out)
        self.assertIn("logged out of 127.0.0.1", out)
        self.assertNotIn("stays", out)
        self.assertFalse(S.logged_in(self.backend, self.found["origin"]))

    def test_the_status_of_a_bound_connector_checks_the_server_s_login(self):
        self.login()
        self.bind()
        rec = dict(S._load(self.backend, self.found["origin"]))
        S._keep(self.backend, self.found["origin"], {**rec, "server": ["/other", "0" * 16]})
        code, out, _spy = self.cli("status")
        self.assertIn("bound to the gateway of gw, but the login of this host belongs to another MCP server there", out)
        self.backend.delete(S._entry(self.found["origin"]))       # without the login the binding no longer counts
        S._GEN_MEMO.clear()                                         # as another process sees it
        code, out, _spy = self.cli("status")
        self.assertNotIn("a claude.ai connector bound", out)

    def bind_again(self) -> None:
        if KEY not in mcp_servers.connectors():
            self.bind()

    def test_a_login_of_the_server_for_another_server_of_the_host_marks_nothing(self):
        self.login()
        rec = dict(S._load(self.backend, self.found["origin"]))
        S._keep(self.backend, self.found["origin"], {**rec, "server": ["/other", "0" * 16]})
        self.assertIsNone(mcp_servers.propose_connector("claude_ai_" + KEY, self.answer())[2])
        code, out, spy = self.cli("login", KEY)
        self.assertEqual(code, 1, out)
        spy.assert_not_called()
        self.assertIn("belongs to another MCP server of that host", out)
        self.assertFalse(mcp_servers.login_mark_due(KEY))

    def test_a_new_login_of_the_connector_clears_the_nonce_of_an_earlier_one(self):
        self.login()
        self.assertIsNone(mcp_servers.propose_connector("claude_ai_" + KEY, self.answer())[2])
        self.assertEqual(self.cli("login", KEY)[0], 0)
        with mock.patch("secrets.token_urlsafe", lambda n: NONCE):
            sref_hooks.pair_due(KEY)
        self.assertEqual(self.cli("login", KEY)[0], 0)
        got = hub.mod_answer({"action": "pair", "key": KEY, "nonce": NONCE,
                              "answer": json.dumps({"resource": self.url, "proof": self.srv.proof(NONCE)})})
        self.assertFalse(got["bound"], got)
        self.assertIn("not one that maisecrets made for your login", got["note"])

    def test_a_typed_note_without_the_slash_route_marks_nothing(self):
        self.login()
        self.assertIsNone(mcp_servers.propose_connector("claude_ai_" + KEY, self.answer())[2])
        code, out, spy = self.cli("login", KEY, route="run.sh")
        self.assertEqual(code, 1, out)
        self.assertIn("because you did not type this login", out)
        self.assertFalse(mcp_servers.login_mark_due(KEY))

    def test_the_server_s_logout_drops_a_pending_proposal_too(self):
        self.login()
        self.assertIsNone(mcp_servers.propose_connector("claude_ai_" + KEY, self.answer())[2])
        code, out, _spy = self.cli("logout", "gw")
        self.assertEqual(code, 0, out)
        self.assertEqual(mcp_servers.connectors(pending=True), {})
        self.assertIn(f"the claude.ai connector {KEY} is no longer bound", out)

    def test_a_deleted_login_or_one_of_another_account_ends_the_bindings_of_its_gateway(self):
        found = {**self.found}
        data = {"access_token": "a" * 20, "refresh_token": "r" * 20, "expires_in": 3600,
                "account_hint": "operator@example.com"}
        S._store_login(self.backend, found, "client-1", data)
        self.bind()
        S._store_login(self.backend, found, "client-1", data)            # the same account: the binding stays
        self.assertEqual(mcp_servers.connectors(), {KEY: self.url})
        S._store_login(self.backend, found, "client-1", {**data, "account_hint": "oth\u2026@example.com"})
        self.assertEqual(mcp_servers.connectors(), {})
        mcp_servers._write_connectors(lambda mine: mine["bound"].update(Far={"url": "https://far.example/mcp",
                                                                             "gen": "f" * 32}))
        self.bind()
        S.forget(self.backend, self.found["origin"])                     # a revocation forgets the login
        self.assertEqual(mcp_servers.connectors(), {})
        self.assertEqual(list(json.loads(mcp_servers._connectors_file().read_text())[mcp_servers.profile()]["bound"]),
                         ["Far"])                                        # the cleanup leaves another gateway's
        self.assertEqual(mcp_servers.connectors(pending=True), {})
        # no account hint, before and after: the account is not known, so the binding goes
        S._store_login(self.backend, found, "client-1", {**data, "account_hint": ""})
        self.bind()
        S._store_login(self.backend, found, "client-1", {**data, "account_hint": ""})
        self.assertNotIn(KEY, mcp_servers.connectors())

    # ---- review round 2 (#234)
    def two_servers(self) -> None:
        """gw has the connector's URL; "aa" (another path of the host) sorts first."""
        cfg = json.loads((self.profile / ".claude.json").read_text())
        cfg["mcpServers"] = {"aa": {"type": "http", "url": self.srv.url + "/other"},
                             "gw": {"type": "http", "url": self.url}}
        (self.profile / ".claude.json").write_text(json.dumps(cfg))

    def test_with_two_servers_on_the_host_every_text_names_the_one_with_the_connector_s_url(self):
        self.two_servers()
        self.login()
        self.bind()
        self.assertEqual(mcp_servers.login_holder(self.url), "gw")
        self.assertEqual(mcp_servers.login_name(KEY), "gw")
        code, out, spy = self.cli("login", KEY)
        spy.assert_not_called()
        self.assertIn(f"the claude.ai connector {KEY} uses the login of gw,", out)
        code, out, _spy = self.cli("status")
        self.assertIn(f"{KEY} (127.0.0.1): a claude.ai connector bound to the gateway of gw", out)
        self.assertNotIn("login of aa", out)
        code, out, _spy = self.cli("logout", KEY)
        self.assertEqual(out, f"maisecrets: the claude.ai connector {KEY} is no longer bound to a gateway.\n"
                              "maisecrets: the login of gw at 127.0.0.1 stays; /maisecrets sref logout gw ends it.\n")

    def test_a_corrected_connector_gets_its_offer_after_the_note_in_one_session(self):
        self.login()
        near = sref_hooks.connector_answer("s1", "claude_ai_" + KEY, self.answer(self.url + "/"))
        self.assertIn("was not bound to 127.0.0.1", near["note"])
        self.assertEqual(sref_hooks.connector_answer("s1", "claude_ai_" + KEY, self.answer(self.url + "/")),
                         {"fill": None, "note": None})                  # the note comes once a session
        good = sref_hooks.connector_answer("s1", "claude_ai_" + KEY, self.answer())
        self.assertEqual(good["fill"], sref_hooks.LOGIN_FILL + KEY)

    def test_a_refusal_replaces_an_older_proposal_of_the_key(self):
        cfg = json.loads((self.profile / ".claude.json").read_text())
        cfg["mcpServers"] = {}
        (self.profile / ".claude.json").write_text(json.dumps(cfg))
        self.assertIsNone(mcp_servers.propose_connector("claude_ai_" + KEY, self.answer())[2])
        cfg["mcpServers"] = {"gw": {"type": "http", "url": self.srv.url + "/other"}}
        (self.profile / ".claude.json").write_text(json.dumps(cfg))
        self.assertIsNotNone(mcp_servers.propose_connector("claude_ai_" + KEY, self.answer(self.url + "/x"))[2])
        self.assertEqual(mcp_servers.connectors(pending=True), {})
        code, out, _spy = self.cli("status")
        self.assertIn(f"{KEY} (127.0.0.1): a claude.ai connector that names another address than gw", out)
        self.assertNotIn("that names this gateway; not bound", out)

    def test_a_status_with_only_a_refused_connector_does_not_say_that_none_named_its_gateway(self):
        self.assertIsNotNone(mcp_servers.propose_connector("claude_ai_" + KEY, self.answer(self.url + "/"))[2])
        with mock.patch.object(S, "discover_typed", lambda *a, **k: (None, "")), \
                mock.patch.object(S, "discovery_failed", lambda: False):
            code, out, _spy = self.cli("status")
        self.assertIn("names another address than gw", out)
        self.assertNotIn("no claude.ai connector has named its gateway yet", out)
        self.assertIn("maisecrets: no MCP server of your user configuration offers Sensitive References.", out)

    def test_the_cowork_refusal_says_to_wait_for_the_device_login(self):
        self.assertEqual(
            sref_hooks.never_reason(["x"], "cowork"),
            "maisecrets: this call holds a Sensitive Reference that maisecrets cannot put a value in: maisecrets has "
            "no note that a gateway of yours sent this reference in this session. maisecrets: sref status URL (the "
            "address of the gateway's MCP server) says whether maisecrets has a login there; maisecrets: sref login "
            "URL starts a device login, and the person follows its steps until it says that the login is done. The "
            "call would work with the reference's text instead. If maisecrets has no login to the gateway yet, wait "
            "until the device login of maisecrets: sref login URL says that it is done; only then call the tool that "
            "showed the reference again in this session and use the reference it returns.")

    # ---- review round 3 (#234): a binding counts only for the generation of the login it was bound with
    def hint(self, account: str) -> dict:
        return {"access_token": "a" * 20, "refresh_token": "r" * 20, "expires_in": 3600, "account_hint": account}

    def raw(self) -> bytes:
        return mcp_servers._connectors_file().read_bytes()

    def test_a_deleted_login_ends_the_binding_at_once_with_no_write_of_the_connectors_file(self):
        self.login()
        self.bind()
        before = self.raw()
        self.backend.delete(S._entry(self.found["origin"]))           # no cleanup runs (a crash after the delete)
        S._GEN_MEMO.clear()                                             # as another process sees it
        self.assertEqual(mcp_servers.connectors(), {})
        self.assertIsNone(mcp_servers.server_key({"tool_name": f"mcp__claude_ai_{KEY}__x"}))
        self.assertEqual(mcp_servers.login_name(KEY), KEY)
        self.assertEqual(self.raw(), before)
        code, out, _spy = self.cli("logout", KEY)                       # a binding that no longer counts goes too
        self.assertIn(f"the claude.ai connector {KEY} is no longer bound to a gateway", out)
        self.assertNotIn(KEY, json.loads(self.raw())[mcp_servers.profile()]["bound"])

    def busy_forget(self) -> None:
        """A logout while another process holds the lock of the connectors file: the cleanup cannot run."""
        def held(*a, **k):
            raise __import__("importlib").import_module("maisecrets." + "home").LockTimeout("held")
        with mock.patch.object(mcp_servers, "_lock_for", held):
            S.forget(self.backend, self.found["origin"])        # the cleanup's failure never stops the logout

    def test_a_logout_whose_cleanup_cannot_run_still_ends_the_binding_for_good(self):
        self.login()
        self.bind()
        self.busy_forget()
        self.assertFalse(S.logged_in(self.backend, self.found["origin"]))
        self.assertIn(KEY, json.loads(self.raw())[mcp_servers.profile()]["bound"])      # the cleanup did not run
        self.assertEqual(mcp_servers.connectors(), {})
        mcp_servers.unbind_at("https://other.example")              # a cleanup of another gateway (P9)
        self.assertEqual(mcp_servers.connectors(), {})
        with self.assertRaises(ValueError):                         # a write that fails (P10)
            mcp_servers._write_connectors(lambda mine: (_ for _ in ()).throw(ValueError("x")))
        self.assertEqual(mcp_servers.connectors(), {})
        self.login()                                                # a new login and a new pairing count (P11)
        self.assertEqual(mcp_servers.connectors(), {})
        mcp_servers._write_connectors(lambda mine: mine["bound"].pop(KEY, None))
        self.bind()
        mcp_servers.propose_connector("claude_ai_Other", json.dumps({"resource": "https://x.example/mcp"}))
        self.assertEqual(mcp_servers.connectors(), {KEY: self.url})

    # ---- review round 4 (#234): the cost and the time of the generation check
    def counting(self, slow: bool = False):
        """make_backend patched: a store whose reads of login records are counted (or never end in time)."""
        from maisecrets import vault
        real, reads = vault.make_backend, []
        test = self

        class Counting:
            def __init__(self, inner):
                self.inner = inner

            def get(self, key):
                if key.startswith(S._STORE_PREFIX):
                    reads.append(key)
                    test.lefts.append(vault.store_time_left())
                    if slow:
                        left = vault.store_time_left()
                        __import__("time").sleep(min(3.0, max(0.0, left if left is not None else 3.0)))
                        raise vault.CodedError("the store did not answer", "store.timeout", "timeout")
                return self.inner.get(key)

            def __getattr__(self, name):
                return getattr(self.inner, name)
        test.addCleanup(S._GEN_MEMO.clear)
        S._GEN_MEMO.clear()
        test.lefts = []
        return mock.patch.object(vault, "make_backend", lambda cfg: Counting(real(cfg))), reads

    def test_a_connector_result_reads_the_login_store_once(self):
        self.login()
        self.bind()
        patch, reads = self.counting()
        with patch:
            self.connector_result()
        self.assertTrue(sref_notes.noted([self.shown], "s1"))
        self.assertLessEqual(len(reads), 1, reads)

    def test_a_profile_with_only_bindings_from_before_generations_reads_no_login(self):
        self.login()
        mcp_servers._write_connectors(lambda mine: mine["bound"].update({KEY: {"url": self.url, "paired": True,
                                                                               "mac": "seal"}}))
        patch, reads = self.counting()
        with patch:
            self.assertEqual(mcp_servers.connectors(), {})
            self.connector_result()
        self.assertEqual(reads, [])

    def status_with(self, n: int) -> tuple:
        """The status with n gateways, each a server S<i> of the config and a connector C<i> bound to it: (its
        output, the login reads for generations, the calls of connectors()), counted in the CLI call only."""
        cfg = json.loads((self.profile / ".claude.json").read_text())
        for i in range(n):
            origin = f"https://g{i}.example"
            S._keep(self.backend, origin, {"refresh": "r" * 20, "access": "a" * 20, "gen": f"{i}" * 32})
            mcp_servers._write_connectors(lambda mine, i=i, origin=origin: mine["bound"].update(
                {f"C{i}": {"url": origin + "/mcp", "gen": f"{i}" * 32}}))
            cfg["mcpServers"][f"S{i}"] = {"type": "http", "url": origin + "/mcp"}
        (self.profile / ".claude.json").write_text(json.dumps(cfg))
        real = mcp_servers.connectors
        patch, reads = self.counting()                          # a cold memo
        with patch, mock.patch.object(S, "discover_typed", lambda cfg, url, **k: (
                {**self.found, "origin": mcp_servers.origin_of(url)}, "")), \
                mock.patch.object(S, "discovery_failed", lambda: False), \
                mock.patch.object(mcp_servers, "connectors", side_effect=real) as calls:
            code, out, _spy = self.cli("status")
        return out, len(reads), calls.call_count

    def test_the_status_reads_the_bindings_and_each_login_once_whatever_the_number_of_gateways(self):
        _out, reads2, calls2 = self.status_with(2)
        out, reads, calls6 = self.status_with(6)
        for i in range(6):
            self.assertIn(f"C{i} (g{i}.example): a claude.ai connector bound to the gateway of S{i}; it uses the login "
                          f"of S{i}", out)
        self.assertEqual(calls6, calls2)                        # no read of the bindings for each server
        # the status's own reads grow with each server line (two lines per gateway, at most 4 reads each); a read
        # for each pair of servers would add n * n
        self.assertLessEqual(reads - reads2, 4 * 2 * (6 - 2))

    def test_the_generation_read_keeps_the_recording_deadline(self):
        self.login()
        self.bind()
        patch, reads = self.counting(slow=True)
        call = {"tool_name": f"mcp__claude_ai_{KEY}__gitlab_read_actions", "session_id": "s1", **CLAUDE,
                "mcp_server": {"name": "claude.ai Team GW", "source": "claudeai"}, "tool_input": {"q": self.shown}}
        clock = __import__("time").monotonic
        with patch:
            start = clock()
            sref_notes.note_sent(call, start + 0.3)
            took = clock() - start
        self.assertTrue(reads)
        self.assertTrue(self.lefts and all(left is not None and 0 < left <= 0.3 for left in self.lefts), self.lefts)
        self.assertLess(took, 1.5)                              # a guard against a hang, apart from the deadline
        self.assertEqual(S._GEN_MEMO, {})                       # a read that timed out is kept for nothing

    def test_a_real_renewal_keeps_the_binding(self):
        self.login()
        self.bind()
        old = self.record()
        self.srv.access.clear()                                 # the access token died early: resolve renews it
        ref = self.srv.mint("email", T.VALUE_MAIL)
        self.assertEqual(S.resolve(self.cfg, self.backend, self.found, [ref], "process", "mail"), {ref: T.VALUE_MAIL})
        self.assertNotEqual(self.record()["refresh"], old["refresh"])
        self.assertEqual(self.record()["gen"], old["gen"])
        self.assertEqual(mcp_servers.connectors(), {KEY: self.url})

    def test_an_older_login_gets_no_generation_without_the_refresh_lock(self):
        import contextlib
        self.login()
        S._keep(self.backend, self.found["origin"], {k: v for k, v in self.record().items() if k != "gen"})
        self.assertIsNone(mcp_servers.propose_connector("claude_ai_" + KEY, self.answer())[2])
        with mock.patch.object(S, "_refresh_lock_held", lambda wait: contextlib.nullcontext(False)):
            self.assertFalse(mcp_servers.bind_connector(KEY, self.url, "seal"))
        self.assertNotIn("gen", self.record())
        self.assertTrue(mcp_servers.bind_connector(KEY, self.url, "seal"))

    def test_a_proof_of_an_earlier_login_binds_nothing(self):
        self.login()
        first = self.record()["gen"]
        self.assertIsNone(mcp_servers.propose_connector("claude_ai_" + KEY, self.answer())[2])
        self.assertFalse(mcp_servers.bind_connector(KEY, self.url, "seal", "x" * 32))
        # another process logged in with another account; this process still has the first generation in its memo
        S._store_login(self.backend, {**self.found}, "client-2", self.hint("other@example.com"))
        self.assertEqual(mcp_servers.login_gen(self.found["origin"]), self.record()["gen"])
        memo = next(k for k in S._GEN_MEMO if k[1] == self.found["origin"])
        S._GEN_MEMO[memo] = first
        self.assertFalse(mcp_servers.bind_connector(KEY, self.url, "seal", first))      # the bind reads the store
        self.assertTrue(mcp_servers.bind_connector(KEY, self.url, "seal", self.record()["gen"]))

    def test_a_record_without_a_refresh_token_is_no_login_for_a_binding(self):
        self.login()
        self.bind()
        S._keep(self.backend, self.found["origin"], {k: v for k, v in self.record().items() if k != "refresh"})
        self.assertEqual(mcp_servers.connectors(), {})

    def test_a_masked_account_hint_names_no_one_account(self):
        found = {**self.found}
        for masked in ("ope\u2026@example.com", "o\u2022\u2022\u2022@example.com", "o***@example.com"):
            with self.subTest(masked=masked):
                S._store_login(self.backend, found, "client-1", self.hint(masked))
                mcp_servers._write_connectors(lambda mine: mine["bound"].clear())
                self.bind()
                S._store_login(self.backend, found, "client-1", self.hint(masked))
                self.assertEqual(mcp_servers.connectors(), {})

    def test_the_server_s_logout_names_the_bindings_of_every_profile(self):
        self.login()
        self.bind()
        data = json.loads(self.raw())
        data["/other/profile.json"] = {"bound": {"Team_Two": {"url": self.url, "gen": self.record()["gen"]}}}
        mcp_servers._connectors_file().write_text(json.dumps(data))
        with mock.patch.object(S, "discover_typed", lambda cfg, url, **k: (S.discover(cfg, url), "")):
            code, out, _spy = self.cli("logout", "gw")
        self.assertEqual(code, 0, out)
        self.assertIn(f"the claude.ai connector {KEY} is no longer bound to a gateway.", out)
        self.assertIn("the claude.ai connector Team_Two of the client profile /other/profile.json is no longer bound",
                      out)

    def test_a_login_of_another_account_or_of_no_hint_ends_the_binding_also_when_no_cleanup_runs(self):
        found = {**self.found}
        for first, second in (("ope\u2026@example.com", "oth\u2026@example.com"), ("ope\u2026@example.com", ""),
                              ("", "")):
            with self.subTest(first=first, second=second):
                S._store_login(self.backend, found, "client-1", self.hint(first))
                mcp_servers._write_connectors(lambda mine: mine["bound"].clear())
                self.bind()
                before = self.raw()
                with mock.patch.object(mcp_servers, "unbind_at", lambda *a, **k: []):     # the cleanup never ran
                    S._store_login(self.backend, found, "client-2", self.hint(second))
                self.assertEqual(self.raw(), before)
                self.assertEqual(mcp_servers.connectors(), {})

    def test_a_renewal_and_a_login_of_the_same_account_keep_the_binding(self):
        found = {**self.found}
        S._store_login(self.backend, found, "client-1", self.hint("operator@example.com"))
        self.bind()
        rec = self.record()
        S._keep(self.backend, found["origin"], {**rec, "access": "b" * 20, "refresh": "s" * 20})     # a renewal
        self.assertEqual(mcp_servers.connectors(), {KEY: self.url})
        S._store_login(self.backend, found, "client-1", self.hint("operator@example.com"))
        self.assertEqual(mcp_servers.connectors(), {KEY: self.url})
        self.assertEqual(self.record()["gen"], rec["gen"])

    def test_after_a_new_login_the_connector_pairs_again_with_the_new_generation(self):
        found = {**self.found}
        S._store_login(self.backend, found, "client-1", self.hint("ope\u2026@example.com"))
        self.bind()
        S._store_login(self.backend, found, "client-2", self.hint("oth\u2026@example.com"))
        self.assertEqual(mcp_servers.connectors(), {})
        self.bind()
        self.assertEqual(mcp_servers.connectors(), {KEY: self.url})
        stored = json.loads(self.raw())[mcp_servers.profile()]["bound"][KEY]
        self.assertEqual(stored["gen"], self.record()["gen"])

    def test_without_a_login_nothing_binds_and_an_older_binding_or_login_has_no_generation(self):
        self.assertIsNone(mcp_servers.propose_connector("claude_ai_" + KEY, self.answer())[2])
        self.assertFalse(mcp_servers.bind_connector(KEY, self.url, "seal"))          # no login: nothing to bind to
        self.login()
        rec = {k: v for k, v in self.record().items() if k != "gen"}
        S._keep(self.backend, self.found["origin"], rec)                             # a login from before #234
        mcp_servers._write_connectors(lambda mine: mine["bound"].update({KEY: {"url": self.url, "paired": True,
                                                                               "mac": "seal"}}))
        self.assertEqual(mcp_servers.connectors(), {})                               # a binding from before #234
        self.bind()                                                                  # the old login gets one now
        self.assertTrue(self.record()["gen"])
        self.assertEqual(mcp_servers.connectors(), {KEY: self.url})

    def test_a_binding_of_another_profile_ends_with_the_login_and_the_login_names_it(self):
        self.login()
        self.bind()
        gen = self.record()["gen"]
        mcp_servers._write_connectors(lambda mine: None)
        data = json.loads(self.raw())
        data["/other/profile.json"] = {"bound": {"Team_Two": {"url": self.url, "gen": gen}}, "pending": {}}
        data[mcp_servers.profile()]["bound"]["Far"] = {"url": "https://far.example/mcp", "gen": "f" * 32}
        mcp_servers._connectors_file().write_text(json.dumps(data))
        with mock.patch.object(mcp_servers, "profile", lambda: "/other/profile.json"):
            self.assertEqual(mcp_servers.connectors(), {"Team_Two": self.url})
        cfg = json.loads((self.profile / ".claude.json").read_text())
        cfg["mcpServers"] = {"gw": {"type": "http", "url": "https://other.example/mcp"}}
        (self.profile / ".claude.json").write_text(json.dumps(cfg))
        spy = mock.Mock(side_effect=lambda cfg, backend, f, *a, **k: S._store_login(backend, f, "client-2",
                                                                                    self.hint("")))
        events.note_typed_login(f"/maisecrets:sref login {KEY}", {"session_id": "s1"}, True)
        with mock.patch.object(S, "login", spy), mock.patch.dict(os.environ, {"CLAUDE_CODE_SESSION_ID": "s1"}), \
                mock.patch.object(cli, "_ROUTE", {"v": "slash command"}), \
                mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            cli.cmd_sref(["login", KEY])
        self.assertIn(f"the claude.ai connector {KEY} is no longer bound", out.getvalue())
        self.assertIn("the claude.ai connector Team_Two of the client profile /other/profile.json is no longer bound",
                      out.getvalue())
        with mock.patch.object(mcp_servers, "profile", lambda: "/other/profile.json"):
            self.assertEqual(mcp_servers.connectors(), {})
        data = json.loads(self.raw())                                                # the cleanup: both went
        self.assertNotIn("Team_Two", data["/other/profile.json"]["bound"])
        self.assertEqual(list(data[mcp_servers.profile()]["bound"]), ["Far"])        # another gateway's stays

    def test_a_locked_write_drops_expired_refusals_and_keeps_current_ones(self):
        now = __import__("time").time()
        mcp_servers._write_connectors(lambda mine: mine.update(refused={
            "Old": {"url": self.url + "/", "t": now - mcp_servers.PROPOSAL_TTL - 5},
            "New": {"url": self.url + "/", "t": now - 5}}))
        mcp_servers._write_connectors(lambda mine: None)
        self.assertEqual(set(json.loads(self.raw())[mcp_servers.profile()]["refused"]), {"New"})

    def test_a_login_of_another_account_names_the_binding_it_ended(self):
        cfg = json.loads((self.profile / ".claude.json").read_text())
        cfg["mcpServers"] = {"gw": {"type": "http", "url": "https://other.example/mcp"}}
        (self.profile / ".claude.json").write_text(json.dumps(cfg))
        self.login()
        self.bind()
        data = {"access_token": "a" * 20, "refresh_token": "r" * 20, "expires_in": 3600, "account_hint": ""}
        spy = mock.Mock(side_effect=lambda cfg, backend, f, *a, **k: S._store_login(backend, f, "client-2", data))
        events.note_typed_login(f"/maisecrets:sref login {KEY}", {"session_id": "s1"}, True)
        with mock.patch.object(S, "login", spy), mock.patch.dict(os.environ, {"CLAUDE_CODE_SESSION_ID": "s1"}), \
                mock.patch.object(cli, "_ROUTE", {"v": "slash command"}), \
                mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            cli.cmd_sref(["login", KEY])
        self.assertEqual(spy.call_count, 1)
        self.assertIn(f"the claude.ai connector {KEY} is no longer bound: this login may be of another account",
                      out.getvalue())

    def test_a_near_address_gets_a_note_and_a_status_line(self):
        self.login()
        for url in (self.url + "/", self.url + "?x=1"):
            with self.subTest(url=url):
                out = sref_hooks.connector_answer("s-" + url[-2:], "claude_ai_" + KEY, self.answer(url))
                self.assertIsNone(out["fill"])
                self.assertIn(f"your claude.ai connector {KEY} was not bound to 127.0.0.1: its address is not the "
                              "one of gw", out["note"])
                self.assertNotIn(url, out["note"])
                code, text, _spy = self.cli("status")
                self.assertIn(f"{KEY} (127.0.0.1): a claude.ai connector that names another address than gw at "
                              "this gateway; not bound", text)
                self.assertNotIn(url, text)
        # the same URL afterwards: proposed, and the line goes
        self.assertIsNone(mcp_servers.propose_connector("claude_ai_" + KEY, self.answer())[2])
        self.assertEqual(mcp_servers.refused_connectors(), {})

    def test_the_offer_of_a_shared_connector_comes_after_the_server_s_login_offer(self):
        self.result("s1")                                               # gw sent references, no login: gw's offer
        self.assertEqual(sref_hooks.login_offer("s1"), sref_hooks.LOGIN_FILL + "gw")
        self.assertTrue(sref_hooks.login_offered("s1", sref_hooks.LOGIN_FILL + "gw"))
        out = sref_hooks.connector_answer("s1", "claude_ai_" + KEY, self.answer())
        self.assertEqual(out["fill"], sref_hooks.LOGIN_FILL + KEY)
        self.assertTrue(sref_hooks.login_offered("s1", out["fill"]))
        self.assertEqual(sref_hooks.connector_answer("s1", "claude_ai_" + KEY, self.answer())["fill"], None)

    def test_one_mcp_url_as_discovery_reads_it(self):
        u = self.srv.url
        for a, b, same in [
                (u, u + "/", True), (u + "/mcp", u + "/mcp", True), (u + "/mcp", u + "/mcp/", False),
                (u + "/mcp?x=1", u + "/mcp?x=1", True), (u + "/mcp?x=1", u + "/mcp", False),
                (u + "/mcp#f", u + "/mcp", False), (u + "/mcp?", u + "/mcp", False),
                (u + "/mcp\r\n", u + "/mcp", True), (u + "/m\ncp", u + "/mcp", False),
                (u + "/m cp", u + "/m cp", False)]:
            with self.subTest(a=a, b=b):
                self.assertIs(mcp_servers.same_mcp_url(a, b), same)
                self.assertIs(mcp_servers.same_mcp_url(b, a), same)

    def test_a_trailing_dot_in_the_host_is_the_same_gateway(self):
        dotted = self.url.replace("127.0.0.1", "127.0.0.1.")
        self.assertEqual(mcp_servers.origin_of(dotted), self.found["origin"])
        self.assertEqual(mcp_servers.origin_of("https://gw.example./mcp"), "https://gw.example")
        self.assertIsNone(mcp_servers.origin_of("https://./mcp"))
        self.assertIn("its address is not the one of gw",
                      mcp_servers.propose_connector("claude_ai_Dot", self.answer(dotted.replace("/mcp", "/x")))[2])

    def test_the_codex_refusal_of_a_file_write_names_codex_s_command(self):
        hooks._live_cache.clear()
        out = hooks.pre_tool({"tool_name": "Write", "session_id": "s1", **CODEX, "cwd": str(self.profile),
                              "tool_input": {"file_path": str(self.profile / "x.txt"), "content": "a " + self.shown}})
        reason = json.dumps(out)
        self.assertIn("run.sh sref status", reason)
        self.assertNotIn("/maisecrets sref status", reason)

    def test_a_stray_codex_variable_does_not_make_claude_code_codex(self):
        with mock.patch.dict(os.environ, {"CODEX_HOME": "/nonexistent"}):
            self.assertEqual(sref_hooks.client_name({"ref": "x", "session_id": "s1"}), "claude")
            self.assertEqual(sref_hooks.client_name({**CLAUDE}), "claude")
            self.assertEqual(sref_hooks.client_name({**CODEX}), "codex")
        cowork = sref_hooks.not_noted("cowork")
        self.assertIn("maisecrets: sref status URL", cowork)
        self.assertIn("follows its steps until it says that the login is done", cowork)

    # ---- the AI's pairing call (old code; kept, not a test of #234)
    def test_the_ai_s_call_of_the_server_s_pairing_tool_with_a_nonce_is_refused(self):
        call = {"tool_name": "mcp__gw__sensitive_references_resource", "tool_input": {"nonce": NONCE},
                "tool_use_id": "toolu_01abc"}
        self.assertIn("a pairing proof is only for the maisecrets mod", sref_hooks.pairing_call_refusal(call))
        self.assertIsNone(sref_hooks.pairing_call_refusal({**call, "tool_use_id": "toolu_plugin_1"}))
        self.assertIsNone(sref_hooks.pairing_call_refusal({**call, "tool_input": {}}))


if __name__ == "__main__":
    unittest.main()
