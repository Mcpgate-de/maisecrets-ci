"""Gitea and Forgejo credentials in tool output and prompts (#258).

Run: python3 -m unittest tests.test_forgejo_tokens -v
An OAuth2 client secret is gto_ and 52 lower-case base32 characters: a prefix rule finds it bare. A personal access
token is 40 hex digits, the shape of a git commit id, so only its context finds it: an Authorization header, a key
name with gitea, forgejo or codeberg, a label that names a token, the line of the admin command and the API answer.
A commit id in git output, a lockfile, a URL or CI output stays text. Every value is built at run time.
"""
from __future__ import annotations

import os
import random
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import detect  # noqa: E402

B32 = "abcdefghijklmnopqrstuvwxyz234567"
HEX = "0123456789abcdef"
CHANNELS = ("tool", "prompt")


def client_secret(seed: int, last: str = "") -> str:
    """gto_ and 32 random bytes in base32 without padding: 51 characters and a last one of 1 data bit (a or q)."""
    r = random.Random(seed)
    return "gt" + "o_" + "".join(r.choice(B32) for _ in range(51)) + (last or r.choice("aq"))


def hex40(seed: int) -> str:
    r = random.Random(seed)
    return "".join(r.choice(HEX) for _ in range(40))


def found(text: str, channel: str) -> list[tuple[str, str]]:
    return [(m.kind, m.value) for m in detect.scan(text, channel=channel)]


class ClientSecretTests(unittest.TestCase):
    def test_a_client_secret_is_found_whole_bare_and_in_context(self):
        for seed in range(6):
            sec = client_secret(2580 + seed)
            for text in (sec, f"Client secret: {sec}\n", f"the secret is {sec}. thanks", f'{{"client_secret":"{sec}"}}',
                         f"FORGEJO_OAUTH_SECRET={sec}\n", f"see\\n{sec}\\n"):
                for channel in CHANNELS:
                    with self.subTest(seed=seed, channel=channel, text=text[:8]):
                        self.assertIn(("gitea-oauth2-client-secret", sec), found(text, channel))

    def test_a_non_canonical_end_or_another_length_is_no_hit_of_the_rule(self):
        # 32 bytes in base32 leave 4 zero bits in the last character: only a (0) or q (16) can end a real secret
        base = client_secret(2590)
        others = {"end-b": base[:-1] + "b", "end-7": base[:-1] + "7", "short": base[:-2] + "a",
                  "long": base + "a", "upper": base[:4] + base[4:].upper(), "word-before": "x" + base}
        for label, text in others.items():
            with self.subTest(case=label):
                self.assertNotIn("gitea-oauth2-client-secret", [k for k, _v in found(f"see {text} there", "tool")])


class AccessTokenTests(unittest.TestCase):
    def assert_masked(self, text: str, tok: str) -> None:
        for channel in CHANNELS:
            with self.subTest(channel=channel, text=text[:40]):
                self.assertIn(tok, [v for _k, v in found(text, channel)])

    def test_the_line_of_the_admin_command_is_masked(self):
        # forgejo (and gitea) admin user generate-access-token prints this line; with --raw only the bare value
        tok = hex40(2581)
        self.assert_masked(f"Access token was successfully created: {tok}\n", tok)
        self.assertIn(("gitea-access-token-created", tok),
                      found(f"$ forgejo admin user generate-access-token -u ci\nAccess token was successfully "
                            f"created: {tok}", "tool"))

    def test_the_api_answer_that_creates_a_token_is_masked(self):
        # POST /api/v1/users/{name}/tokens answers with the value as "sha1", right before "token_last_eight"
        tok = hex40(2582)
        last = tok[-8:]
        forms = {
            "compact": f'{{"id":7,"name":"ci","sha1":"{tok}","token_last_eight":"{last}","scopes":["all"]}}',
            "indented": f'{{\n  "id": 7,\n  "name": "ci",\n  "sha1": "{tok}",\n  "token_last_eight": "{last}"\n}}',
            "sorted": f'{{\n  "id": 7,\n  "name": "ci",\n  "scopes": [],\n  "sha1": "{tok}",\n'
                      f'  "token_last_eight": "{last}"\n}}',
            "crlf": f'{{\r\n  "sha1": "{tok}",\r\n  "token_last_eight": "{last}"\r\n}}',
            "in-a-string": f'{{"output": "{{\\n  \\"sha1\\": \\"{tok}\\",\\n  \\"token_last_eight\\": '
                           f'\\"{last}\\"}}"}}',
        }
        for label, text in forms.items():
            with self.subTest(form=label):
                self.assert_masked(text, tok)
                self.assertIn(("gitea-access-token-api", tok), found(text, "tool"))

    def test_a_key_name_with_gitea_forgejo_or_codeberg_is_masked(self):
        tok = hex40(2583)
        for key in ("GITEA_TOKEN", "FORGEJO_TOKEN", "FORGEJO_KEY", "forgejo_access", "forgejo.secret", "FORGEJO_PAT",
                    "GITEA_PAT", "forgejo-pat", "CODEBERG_PAT", "codeberg_key", "FORGEJO_PAT_CI", "forgejoToken"):
            for text in (f"{key}={tok}\n", f'{key}: "{tok}"\n', f'{{"{key}": "{tok}"}}'):
                self.assert_masked(text, tok)

    def test_the_new_key_names_are_hits_of_the_gitea_rule(self):
        # the names without "token" or "secret": no other rule took them before #258
        tok = hex40(2584)
        for key in ("FORGEJO_KEY", "forgejo_access", "FORGEJO_PAT", "GITEA_PAT", "CODEBERG_PAT"):
            with self.subTest(key=key):
                self.assertIn(("gitea-access-token", tok), found(f"{key}={tok}\n", "tool"))

    def test_an_authorization_header_and_a_token_label_are_masked(self):
        tok = hex40(2585)
        for text in (f"Authorization: token {tok}", f"> authorization: token {tok}\r\n",
                     f'curl -H "Authorization: token {tok}" https://git.example.com/api/v1/user',
                     f"token: {tok}\n", f"Token = {tok}", f"access_token={tok}",
                     f"https://git.example.com/api/v1/user?token={tok}", f"the forgejo token is {tok}"):
            self.assert_masked(text, tok)


class CommitIdTests(unittest.TestCase):
    def test_a_commit_id_stays_text(self):
        sha = hex40(2586)
        texts = (
            f"commit {sha}\nAuthor: A Dev <dev@example.com>\n\n    fix the token refresh\n",
            f"{sha} refs/heads/main\n", f"HEAD is now at {sha[:7]} fix\n{sha}\n",
            f'"resolved": "git+https://git.example.com/a/b.git#{sha}",\n',
            f'source = "git+https://codeberg.org/a/b?rev=main#{sha}"\n',
            f"https://codeberg.org/forgejo/forgejo/commit/{sha}",
            f"CI_COMMIT_SHA={sha}\nGITHUB_SHA={sha}\nFORGEJO_SHA={sha}\n",
            f'{{"sha": "{sha}", "url": "https://git.example.com/api/v1/repos/a/b/git/commits/{sha}"}}',
            f'{{"sha1": "{sha}", "size": 1204}}',
            f"gitea_path={sha}\nGITEA_COMMIT={sha}\nforgejo_version: {sha}\n",
            f"Merge branch 'token-refresh' into main\n{sha}\n",
        )
        for text in texts:
            for channel in CHANNELS:
                with self.subTest(channel=channel, text=text[:24]):
                    self.assertNotIn(sha, [v for _k, v in found(text, channel)])


if __name__ == "__main__":
    unittest.main()
