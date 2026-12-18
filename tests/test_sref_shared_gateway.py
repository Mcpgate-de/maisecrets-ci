"""#234: one gateway twice, as an MCP server of the client's own configuration (`gw`) and as a claude.ai connector of
the same MCP URL. The connector is proposed and bound with gw's login and its own pairing proof; its typed login runs
no browser login (that would replace gw's login, the one login of the origin); the notes of both name one origin; a
logout of the connector keeps gw's login, and a logout of gw ends the connector's binding. Against the fake gateway
(harness/sref_server.py); synthetic values only."""
from __future__ import annotations

import io
import json
import os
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
        rec = S._load(self.backend, self.found["origin"])
        return {k: rec.get(k) for k in ("client_id", "server", "account", "refresh")}

    def cli(self, *args: str, typed: bool = True) -> tuple:
        """cli sref as the person's typed command runs it, with the browser login replaced by a spy: (code, out,
        spy)."""
        if typed and args[:1] == ("login",) and len(args) > 1:
            events.note_typed_login(f"/maisecrets:sref login {args[1]}", {"session_id": "s1"}, True)
        spy = mock.Mock(return_value=None)
        with mock.patch.object(S, "login", spy), mock.patch.dict(os.environ, {"CLAUDE_CODE_SESSION_ID": "s1"}), \
                mock.patch.object(cli, "_ROUTE", {"v": "slash command"}), \
                mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            code = cli.cmd_sref(list(args))
        return code, out.getvalue(), spy

    def bind(self) -> None:
        """The connector proposed and bound by a pairing proof (the seal of deposit.seal stands in)."""
        self.assertIsNone(mcp_servers.propose_connector("claude_ai_" + KEY, self.answer())[2])
        self.assertTrue(mcp_servers.bind_connector(KEY, self.url, "seal"))

    # ---- propose and bind
    def test_a_connector_of_a_configured_server_s_gateway_is_proposed_only_for_the_same_url(self):
        self.assertEqual(mcp_servers.propose_connector("claude_ai_" + KEY, self.answer()), (KEY, self.url, None))
        self.assertEqual(mcp_servers.connectors(pending=True), {KEY: self.url})
        for url in (self.srv.url + "/other", self.srv.url + "/mcp/x", self.srv.url):
            with self.subTest(url=url):
                self.assertEqual(mcp_servers.propose_connector("claude_ai_Other", self.answer(url))[2],
                                 "a server of your configuration holds that gateway under another address")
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
        self.assertIn("holds that gateway under another address. Nothing logged in.", out)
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
        for session in ("s1", "s2", "s3"):
            with self.subTest(session=session):
                self.assertEqual(sref_notes.noted([self.ref], session), {self.ref: (self.found["origin"], self.url)})
                res = self.bash(f"printf %s {self.shown}", session=session)
                self.assertNotEqual(res.get("hookSpecificOutput", {}).get("permissionDecision"), "deny", res)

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

    # ---- the AI's pairing call
    def test_the_ai_s_call_of_the_server_s_pairing_tool_with_a_nonce_is_refused(self):
        call = {"tool_name": "mcp__gw__sensitive_references_resource", "tool_input": {"nonce": NONCE},
                "tool_use_id": "toolu_01abc"}
        self.assertIn("a pairing proof is only for the maisecrets mod", sref_hooks.pairing_call_refusal(call))
        self.assertIsNone(sref_hooks.pairing_call_refusal({**call, "tool_use_id": "toolu_plugin_1"}))
        self.assertIsNone(sref_hooks.pairing_call_refusal({**call, "tool_input": {}}))


if __name__ == "__main__":
    unittest.main()
