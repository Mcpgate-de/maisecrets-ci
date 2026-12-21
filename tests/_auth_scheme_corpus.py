"""The corpus of the base comparison of #243: each value that a review named (rounds 1 to 5) after Bearer, Basic,
`Bearer token` and `Basic token` in exact case, in the frames FRAMES, in both channels, and the spans of auth-scheme
that the base gives there. The base is origin/next at 2fccc846, before the rule auth-scheme-any-case.

tests/data/auth_scheme_any_case_base.json holds those spans with the commit, the SHA-256 of its `git archive` and the
SHA-256 of the corpus inputs. test_detect_rules.AuthSchemeAnyCaseTests compares the tree with it: after the scheme word
in another case, auth-scheme-any-case gives the base's span of the exact word and nothing else. So a change that moves
the exact word and the other case together cannot hide. The snapshot holds offsets only, no value.

tests/data/auth_scheme_field_base.json holds, for each text of FIELD_TEXTS with the exact words, the spans of
auth-scheme that the base gives at each entry point of four(), with the text as the value of an Authorization field
(Gate A round 9). The tree must give the same full span list for the exact words and for the words in another case.

Write the snapshots: the script makes the `git archive` of 2fccc846 itself (in a temp dir), checks the commit, and
refuses a tree whose rules hold auth-scheme-any-case:
    python3 tests/_auth_scheme_corpus.py <repository> tests/data/auth_scheme_any_case_base.json
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = "2fccc846"
SNAPSHOT = os.path.join(HERE, "data", "auth_scheme_any_case_base.json")
FIELD_SNAPSHOT = os.path.join(HERE, "data", "auth_scheme_field_base.json")
RULE = "auth-scheme-any-case"
TOK = "T243" + "9f3a7c1e5b" * 4
# names, paths, versions, numbers and words after an Authorization label (a few names are built from parts: the scan
# of the tree reads them as keys)
VALUES = (
    'authentication-is-enabled', 'authentication-is-required', 'RESPONSIBILITIES-OF-THE-TEAM',
    'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'test_access_token', 'AuthenticationProvider', 'users/2025/data.json',
    'Oauth2ClientFactory', 'src/v1/handlers/auth_handler.py', '2025-12-21T10:00:00Z/report',
    'main.8f14e45fceea167a5a36.js', 'BASE64ENCODEDSTRING', 'ExpiredTokenException', 'ColumnHeaderNameValue',
    'ubuntu-22.04-amd64-image', 'x86_64-unknown-linux-gnu', 'aarch64-apple-darwin23', 'Mozilla/5.0-compatible',
    '1.2.3-alpha.4+build.567', '2026.12.21-release-build', 'Interpreter-Version-2.0.1',
    'e2e-tests-for-the-login-page', 'NotTheValueHereAtAll', 'BearerTokenAuthenticationFilter',
    'AuthenticationEntryPoint', 'OAuth2ResourceServerConfigurer', 'ABCDEFGHIJKLMNOPQRST',
    'tests/test_v2_rules.py', '/usr/local/lib/python3.12/site-packages', 'README-Authentication.md',
    'realm=eu01-production', 'AWS_S3V4_ACCESS_TOKEN', 'utf8mb4_unicode_ci', 'MY_S3V4ACCESS_KEY_ID',
    'utf8mb4unicode_ci_v2', 'a11y-checks-for-components', 'l10n-workflow-description',
    'IPv6-support-in-the-router', 'x509-certificate-chain-check', 'utf8mb4-collation-settings',
    'Win10-installation-guide-steps', 'utf8mb4ci-collation-settings', 'l10n_strings_v3_final',
    'IPv6AddressParser2', 'Win32ApiWrapperV2', 'log4j2-core-2.17.1', 'realm=eu01-production,charset=UTF-8',
    'OAuth2SignInProvider', 'Base64ToStringConverter', 'docs/release20261221/index', 'report20261221.parquet',
    'report20261221.csv.', 'AWS_S3V4ACCESS_KEY_ID.', 'snapshot202612211030.tar', 'utf8mb4_unicode_ci.',
    'export-9f3a7c1e5b2d.parquet', '12345678901234567890', 'abcdefghijklmnopqrstuv', 'AbCdEfGhIjKlMnOpQrSt',
    'a11yCheckerRule', 'e2eTestRunner', 's3BucketPolicy01', 'myOAuth2Token', "isV2" + "Enabled2024",
    'ioK8sApiCoreV1', 'ISO27001Audit', 'toBase64String', 'md5HashFunction', 'release20241201',
    'build1234567890', '20241201T123456Z-build42', '1.2.3-rc1+build.2024a01xyz', 'v10.4.2-beta7x9k2m4q8',
    'a11yCheckerRuleSet', 'e2eTestRunnerSuite', 'ioK8sApiCoreV1Pod', 'nightlybuild1734567890',
    'snapshot1734567890123', 'i18nextBrowserLanguageDetector', 'i18nextHttpBackend', 'k8sClusterManager',
    'myS3BucketName', 'v2betaApiClient', 'x86_64Toolchain', 'getUTF8String2Bytes', 'SHA256withRSA',
    'parseISO8601Date', 'fromHex2Bin', 'convertMP4toH264', 'HTTP2ServerPush', 'OAuth2ClientFactory',
    'AWSSDKv3Client', 'aws4RequestSigner', 'sha1sumChecker', 'UTF8EncodingHelper', 'H264VideoDecoder',
    'Vector3DTransform', 'Matrix4x4Inverse', 'AES256GcmCipher', 'CRC32Checksum', 'Base64UrlEncoder',
    'ticket12345678', 'PROJ-12345678', 'ABC123DEF456', 'AppConfigV12345', 'net5.0-windows10.0.19041',
    'netcoreapp3.1', 'es2015PromiseShim', 'ES2022Target', 'ecmaVersion2022', 'RFC7519JwtSpec', 'TLSv1_3Cipher',
    'Python3Interpreter', 'Ubuntu2204Image', 'x509CertificateLoader', 'utf8mb4Collation',
    'log4j2Configuration', 'REPORT20261221-final', 'SNAPSHOT1734567890123', 'ISO27001COMPLIANCE',
    "GoToApi" + "V2ByIdForUI", "GetApi" + "V2ByIdForUI", 'getApiV2ByIdForUI', 'build20241201T123456Z',
    TOK,
)
FRAMES = ("Authorization: {s} {t}", '{{"authorization": "{s} {t}"}}', "curl -H 'authorization: {s} {t}' x",
          "Proxy-Authorization: {s} {t}")
EXACT = ("Bearer", "Basic", "Bearer token", "Basic token")
# the scheme word in another case, and the exact word whose reading it must give
CASES = (("bearer", "Bearer"), ("BEARER", "Bearer"), ("bEaReR", "Bearer"), ("basic", "Basic"), ("BASIC", "Basic"),
         ("bearer token", "Bearer token"), ("BASIC TOKEN", "Basic token"))


# field values with the scheme words {Be} (Bearer) and {Ba} (Basic): a scheme word in a line, after other text, and
# a scheme word inside the value of an earlier one, which next's finditer does not read again (Gate A round 9)
_X = "X243" + "0a1b2c3d4e" * 2
_STAND_IN = "\u27e6" + "SECRET_c1" + "\u27e7"
# the token with a zero-width character, and with an HTML entity for its ninth character (Gate A round 10)
_ZW = TOK[:8] + "\u200b" + TOK[8:]
_ENT = TOK[:8] + "&#" + str(ord(TOK[8])) + ";" + TOK[9:]
FIELD_TEXTS = tuple(h + "{Be} {T}" for h in (
    "", "\n", "\r\n", "\u00a0", "prefix text\n", "x=", "a ", "xx", "-", "_", "\u200b", "{Ba} ", "{Ba} /", "{Be} /",
    "x {Ba} ", "{Be} ", "{Be} x,")) + (
    "{Ba} {T}/{Be} {S}", "{Ba} {T}/{Be} {X}", "{Be} {T}/{Be} {X}", "{Be} {T}/{Ba} {S}", "{Ba} {T}/{Be} {T}",
    "{Be} {T},{Be} {X}", "{Be} {T} {Be} {X}", "{Be} {T}\n{Be} {X}", "{Be} authentication-is-enabled/{Be} {T}",
    "{Be} authentication-is-enabled {Be} {T}", "{Be} short/{Be} {T}", "{Be} token {T}", "{Ba} {T}/{Be}",
    "{Be} {T}/{Be} {S}/{Be} {X}", "{Be} {X}x{Be} {T}", "x {Ba} {T}/{Be} {X}", "x {Ba} {T}-{Be} {X}",
    "x {Ba}  {Be}\t{T}", "x {Be} {Z}", "x {Be} {E}", "{Be} {Z}", "x {Ba} {Z}/{Be} {X}", "x {Ba} {T}\u200b/{Be} {X}",
    "x {Ba} {E}/{Be} {S}", "x {Be} {Z}\n{Ba} {E}")
FIELD_EXACT = ("Bearer", "Basic")
FIELD_CASES = (("bearer", "basic"), ("BEARER", "BASIC"), ("bEaReR", "bAsIc"))
ENTRY_POINTS = ("scan", "findings", "findings_with", "lines", "json", "scan:prompt", "findings:prompt")


def field_text(i: int, words: tuple) -> str:
    return FIELD_TEXTS[i].format(Be=words[0], Ba=words[1], T=TOK, X=_X, S=_STAND_IN, Z=_ZW, E=_ENT)


def four(detect, leaves, text: str) -> dict:
    """entry point -> sorted [[start, end], ...] of auth-scheme and auth-scheme-any-case, with text as the value of
    one Authorization field: core.scan, core.findings, findings_with, findings_by_leaf in both layouts."""
    ids, f = ("auth-scheme", RULE), [(0, len(text), ("authorization",))]
    out = {"scan": detect.scan(text, channel="tool", fields=f),
           "findings": detect.findings(text, channel="tool", fields=f),
           "findings_with": detect.Detector().findings_with(text, "tool", fields=f).findings,
           "scan:prompt": detect.scan(text, channel="prompt", fields=f),
           "findings:prompt": detect.findings(text, channel="prompt", fields=f)}
    out = {k: [m for m in v if m.kind in ids] for k, v in out.items()}
    for layout in ("lines", "json"):
        out[layout] = [m for _leaf, m in leaves.findings_by_leaf(detect.Detector(), {"authorization": text}, "tool",
                                                                   layout=layout) if m.kind in ids]
    return {k: sorted([m.start, m.end] for m in out[k]) for k in ENTRY_POINTS}


def field_digest() -> str:
    return hashlib.sha256(json.dumps([field_text(i, FIELD_EXACT) for i in range(len(FIELD_TEXTS))],
                                     ensure_ascii=True).encode()).hexdigest()


def inputs() -> list:
    """(key, text, channel) for each exact-case text of the corpus."""
    return [(f"{fi}|{s}|{vi}|{ch}", f.format(s=s, t=v), ch)
            for fi, f in enumerate(FRAMES) for s in EXACT for vi, v in enumerate(VALUES) for ch in ("tool", "prompt")]


def corpus_digest() -> str:
    return hashlib.sha256(json.dumps(inputs(), ensure_ascii=True).encode()).hexdigest()


def spans(findings) -> dict:
    """key -> [[start, end], ...] of the auth-scheme hits that findings(text, channel=...) gives."""
    return {k: [[m.start, m.end] for m in findings(t, channel=ch) if m.kind == "auth-scheme"] for k, t, ch in inputs()}


def archive(repo: str, rev: str) -> tuple:
    """(commit, SHA-256 of `git archive <commit>`, the archive bytes)."""
    commit = subprocess.run(["git", "-C", repo, "rev-parse", "--verify", rev + "^{commit}"], capture_output=True,
                            text=True, check=True).stdout.strip()
    data = subprocess.run(["git", "-C", repo, "archive", commit], capture_output=True, check=True).stdout
    return commit, hashlib.sha256(data).hexdigest(), data


if __name__ == "__main__":
    repo, dest = os.path.abspath(sys.argv[1]), sys.argv[2]
    commit, digest, data = archive(repo, BASE)
    assert commit.startswith(BASE), commit
    sys.path.insert(0, HERE)
    import _isolate  # noqa: F401  first: a temp vault home, never the real one
    tree = tempfile.mkdtemp(prefix="auth-scheme-base-")
    try:
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            tar.extractall(tree)
        sys.path.insert(0, tree)
        import maisecrets
        assert os.path.dirname(os.path.abspath(maisecrets.__file__)) == os.path.join(tree, "maisecrets"), maisecrets
        from maisecrets.detection import own_rules
        assert not [d for d in own_rules.OWN_RULES if d["id"] == RULE], "the tree has the new rule: no base"
        from maisecrets import detect
        from maisecrets.detection import leaves
        cases = spans(detect.findings)
        fields = {str(i): four(detect, leaves, field_text(i, FIELD_EXACT)) for i in range(len(FIELD_TEXTS))}
    finally:
        shutil.rmtree(tree, ignore_errors=True)
    with open(dest, "w") as f:
        json.dump({"base": BASE, "commit": commit, "archive_sha256": digest, "corpus_sha256": corpus_digest(),
                   "cases": cases}, f, sort_keys=True, separators=(",", ":"))
        f.write("\n")
    print(dest, commit, digest, sum(bool(v) for v in cases.values()), "of", len(cases), "with a hit")
    with open(FIELD_SNAPSHOT, "w") as f:
        json.dump({"base": BASE, "commit": commit, "archive_sha256": digest, "corpus_sha256": field_digest(),
                   "cases": fields}, f, sort_keys=True, separators=(",", ":"))
        f.write("\n")
    print(FIELD_SNAPSHOT, sum(bool(v["scan"]) for v in fields.values()), "of", len(fields), "with a hit")
