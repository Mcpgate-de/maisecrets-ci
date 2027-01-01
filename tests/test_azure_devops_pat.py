"""An Azure DevOps personal access token after its name (own rule azure-devops-pat-label).

The token has no prefix: 52 lower-case letters and digits, or 84 letters and digits with AZDO near the end (the form
since 2024). The rule needs the name and that shape, and adds only where no hit is (`late: last`).
Every value is generated at run time, so no literal sits in the tree.

Run: python3 -m unittest tests.test_azure_devops_pat -v
"""
from __future__ import annotations

import os
import random
import string
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import detect  # noqa: E402

_RND = random.Random(4471)
_ALNUM = string.ascii_letters + string.digits


def classic() -> str:
    # the digits 0, 1, 8 and 9 too: the form is documented nowhere as base32
    return "".join(_RND.choice(string.ascii_lowercase + string.digits) for _ in range(48)) + "0189"


def current(before: int = 76) -> str:
    """AZDO after the 76th character, or after the 75th: Microsoft Learn counts "positions 76 through 80"."""
    return ("".join(_RND.choice(_ALNUM) for _ in range(before)) + "AZDO"
            + "".join(_RND.choice(_ALNUM) for _ in range(80 - before)))


def hits(text: str) -> list[tuple[str, str]]:
    return [(m.kind, text[m.start:m.end]) for m in detect.findings(text, channel="tool")]


class AzureDevOpsPatTests(unittest.TestCase):
    def test_a_token_after_an_azure_devops_name_is_masked(self):
        for tok in (classic(), current(), current(75)):
            for text in (f"AZURE_DEVOPS_EXT_PAT={tok}", f"export AZURE_DEVOPS_PAT='{tok}'", f'{{"ado-pat": "{tok}"}}',
                         f"ADO_PAT: {tok}", f"azdo.build.pat = {tok}", f"MY_VSTS_PAT={tok}", f"azuredevops_pat={tok}",
                         f"ADO_BUILD_RELEASE_PAT={tok}", f"AzureDevOpsPat: {tok}", f"adoBuildPat={tok}",
                         f"ado.pat: {tok}", f"AZURE_DEVOPS_EXT_PAT:\n  {tok}\n", f"GITEA_ADO_PAT={tok}",
                         f'{{\\"ADO_PAT\\": \\"{tok}\\"}}', f"AzureDevOpsPAT={tok}",
                         f"export ADO_PAT={tok}|cat", f"export ADO_PAT={tok}>out.log", f"ADO_PAT={tok}<in.txt"):
                with self.subTest(text=text[:30], length=len(tok)):
                    self.assertIn(("azure-devops-pat-label", tok), hits(text))

    def test_a_name_without_the_azure_devops_word_or_pat_at_its_end_is_no_label(self):
        tok = classic()
        # pat alone or after another word, a word that ends in ado, three words in between, a name that goes on
        # after pat, and a word that starts with pat
        for text in (f"PAT={tok}", f"MY_PAT={tok}", f"GITHUB_PAT={tok}", f"TORNADO_PAT={tok}",
                     f"XAZURE_DEVOPS_PAT={tok}", f"ADO_A_B_C_PAT={tok}", f"ADO_PAT_FILE={tok}",
                     f"ADO_PATH={tok}", f"ADO_PATTERN={tok}",
                     f"ado pat: {tok}", f"ADOPAT={tok}"):
            with self.subTest(text=text[:20]):
                self.assertNotIn("azure-devops-pat-label", [k for k, _v in hits(text)])

    def test_a_value_of_another_shape_is_left_to_the_other_rules(self):
        # a Gitea token (40 hex) keeps its own rule; a value of 51 or 53 characters, an upper-case one, the next
        # assignment after an empty one, and an 84-character value without AZDO at its place get no hit of this rule
        hex40 = "".join(_RND.choice("0123456789abcdef") for _ in range(40))
        self.assertIn(("gitea-access-token-label", hex40), hits(f"GITEA_ADO_PAT={hex40}\n"))
        tok = classic()
        for text in (f"ADO_PAT={tok[:51]}", f"ADO_PAT={tok}a", f"ADO_PAT={tok.upper()}", f"ADO_PAT={current()}x",
                     "export ADO_PAT=\nBUILD_PROFILE=release-catalog-v2", "ADO_PAT = BUILD_PROFILE_2026",
                     f"ADO_PAT={tok}/more", f"ADO_PAT={current()[:83]}",
                     f"ADO_PAT={current().replace('AZDO', 'TEST')}", f"ADO_PAT={current().replace('AZDO', 'azdo')}",
                     f"ADO_PAT={current(70)}"):
            with self.subTest(text=text[:20]):
                self.assertNotIn("azure-devops-pat-label", [k for k, _v in hits(text)])

    def test_a_password_value_that_holds_such_a_name_keeps_its_whole_span(self):
        """Gate B of 6b98ab31 and ac25eed3: an ordinary rule took only the token, the hit over the whole value of a rule
        after it (a keyword rule, label-secret-literal, url-password-signs) then overlapped and was dropped, and the
        rest of the value was shown. As a `late: last` rule it adds only where no hit is."""
        tok, tail = classic(), "Zq" + "".join(_RND.choice(_ALNUM) for _ in range(10))
        for text in (f'password="vsts_pat={tok};{tail}"', f'api_key = "ado_pat={tok} {tail}"',
                     f"password=ado_pat:{tok};{tail}", f'password="ado_pat={tok} {tail}"',
                     f"access_key=AZURE_DEVOPS_EXT_PAT={tok}&{tail}", f"access_key: AzureDevOpsPat={tok};{tail}",
                     f"https://user:vsts_pat={tok};{tail}@dev.azure.com/org"):
            with self.subTest(text=text[:20]):
                spans = [(m.start, m.end) for m in detect.findings(text, channel="tool")]
                for part in (tok, tail):
                    a = text.index(part)
                    self.assertTrue(any(s <= a and a + len(part) <= e for s, e in spans), (part == tok, spans))

    def test_a_long_run_of_near_names_scans_in_linear_time(self):
        import re
        import time
        from maisecrets.detection.own_rules import OWN_RULES
        rx = re.compile(next(d["regex"] for d in OWN_RULES if d["id"] == "azure-devops-pat-label"))

        def cost(size: int) -> float:
            text = ("ADO_BUILD_" * (size // 10))[:size] + "PA"
            best = 1e9
            for _ in range(3):
                t0 = time.perf_counter()
                list(rx.finditer(text))
                best = min(best, time.perf_counter() - t0)
            return best
        small, large = cost(250_000), cost(1_000_000)
        self.assertLess(large, small * 8)   # 4 times the text: linear gives 4, quadratic 16

if __name__ == "__main__":
    unittest.main()
