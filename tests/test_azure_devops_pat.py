"""An Azure DevOps personal access token after its name (own rule azure-devops-pat-label).

The token has no prefix: 52 characters of lower-case base32, or 84 letters and digits (the form since 2024). The rule
needs the name and that shape. Every value is generated at run time, so no literal sits in the tree.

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
    return "".join(_RND.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(52))


def current() -> str:
    return "".join(_RND.choice(_ALNUM) for _ in range(76)) + "AZDO" + "".join(_RND.choice(_ALNUM) for _ in range(4))


def hits(text: str) -> list[tuple[str, str]]:
    return [(m.kind, text[m.start:m.end]) for m in detect.findings(text, channel="tool")]


class AzureDevOpsPatTests(unittest.TestCase):
    def test_a_token_after_an_azure_devops_name_is_masked(self):
        for tok in (classic(), current()):
            for text in (f"AZURE_DEVOPS_EXT_PAT={tok}", f"export AZURE_DEVOPS_PAT='{tok}'", f'{{"ado-pat": "{tok}"}}',
                         f"ADO_PAT: {tok}", f"azdo.build.pat = {tok}", f"MY_VSTS_PAT={tok}", f"azuredevops_pat={tok}",
                         f"ADO_BUILD_RELEASE_PAT={tok}", f"AzureDevOpsPat: {tok}", f"adoBuildPat={tok}",
                         f"ado.pat: {tok}", f"AZURE_DEVOPS_EXT_PAT:\n  {tok}\n", f"GITEA_ADO_PAT={tok}",
                         f'{{\\"ADO_PAT\\": \\"{tok}\\"}}'):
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
        # a Gitea token (40 hex) keeps its own rule; a value of 51 or 53 base32 characters, an upper-case one and the
        # next assignment after an empty one get no hit of this rule
        hex40 = "".join(_RND.choice("0123456789abcdef") for _ in range(40))
        self.assertIn(("gitea-access-token-label", hex40), hits(f"GITEA_ADO_PAT={hex40}\n"))
        tok = classic()
        for text in (f"ADO_PAT={tok[:51]}", f"ADO_PAT={tok}a", f"ADO_PAT={tok.upper()}", f"ADO_PAT={current()}x",
                     "export ADO_PAT=\nBUILD_PROFILE=release-catalog-v2", "ADO_PAT = BUILD_PROFILE_2026",
                     f"ADO_PAT={tok}/more"):
            with self.subTest(text=text[:20]):
                self.assertNotIn("azure-devops-pat-label", [k for k, _v in hits(text)])

    def test_a_long_run_of_near_names_scans_in_linear_time(self):
        import time
        def cost(n: int) -> float:
            text = "ADO_BUILD_" * n + "PA"
            t0 = time.perf_counter()
            detect.findings(text, channel="tool")
            return time.perf_counter() - t0
        cost(100)
        small, large = min(cost(2000) for _ in range(3)), min(cost(8000) for _ in range(3))
        self.assertLess(large, small * 4 * 3 + 0.05)   # 4 times the text: linear with room for noise


if __name__ == "__main__":
    unittest.main()
