"""Values that have the shape of personal data but name no person (learned from Cloakroom 1.4.0's safe.py, Apache-2.0):
a bank number that is a run or one repeated digit, and a North American toll-free number. core.py drops a hit of
these types on such a value. A birth-date check for years more than 110 years ago was measured and left out: it
removed no false alarm on the full splits and cost five real birth dates. Kept out of personal.py, which is at the
size limit of a release file."""
from __future__ import annotations

import re

from .lazy_regex import LazyRx

# NANP toll-free area codes in the NANP form (3-3-4, (8xx), a leading 1): business lines. Indian mobile numbers start
# with 8 too (88823 45671): a number in another grouping, or with region in active, stays a hit (Gate A)
_AREA = r"8(?:00|33|44|55|66|77|88)"
_TOLL_FREE_RE = LazyRx(r"(?:\+?1[ .-]?)?(?:\(" + _AREA + r"\) ?|" + _AREA + r"[ .-])\d{3}[ .-]\d{4}")
_NUMBER_TYPES = ("US_BANK_NUMBER",)


def _run(digits: str) -> bool:
    """One digit repeated, or a run up or down (12345678, 98765432)."""
    if len(set(digits)) == 1:
        return True
    return digits in "0123456789012345678901234567890" or digits in "9876543210987654321098765432109"


def no_person_value(value: str, typ: str) -> bool:
    digits = re.sub(r"\D", "", value)
    if typ in _NUMBER_TYPES and len(digits) >= 6 and _run(digits):
        return True
    if typ == "PHONE" and _TOLL_FREE_RE.fullmatch(value.strip()):
        from .core import _pii_regions_cached
        return "in" not in _pii_regions_cached()
    return False


# Ids that their vendor documents as public (#322): a publishable key (pk_live_/pk_test_: Stripe, Clerk, Paystack) goes
# into browser code, and a Twilio Account SID names the account; its Auth Token is the secret. sk_ and rk_ stay hits
_PK_RE = LazyRx(r"pk_(?:live|test)_[A-Za-z0-9]{10,247}")
_SID_RE = LazyRx(r"AC[0-9a-f]{32}")
# pk_ is public only near its provider's name, outside the value and as a whole word (camel case counts:
# publishableKey), as in betterleaks' generic-api-key filter: other services use pk_test_ for a secret
_PK_PROVIDER_RE = LazyRx(r"(?i)stripe|woo|wcm|paystack|clerk|magic|revert|publishable")
# only the generic key rules: a person's own rule and a password, auth or login rule (label-mysql-p, ds-basic-auth, a
# password column) assign a credential, and the value stays a hit there
_KEY_RULE_RE = LazyRx(r"generic-api-key|ds-keyword-|label-secret-literal|label-weak-key|label-prose-key")
# a credential word anywhere on the line before the value keeps the hit
_CREDENTIAL_LABEL_RE = LazyRx(r"(?i)pass|pwd|secret|token|bearer|basic|auth|credential|private|kennwort")
_LINE_BACK = 200


def _whole_word(text: str, a: int, b: int) -> bool:
    """A provider word in text[a:b] that is no part of a longer word (stripey, wood)."""
    for m in _PK_PROVIDER_RE.finditer(text, a, b):
        s, e, w = m.start(), m.end(), m.group()
        prev, nxt = text[s - 1:s], text[e:e + 1]
        if (not prev.isalnum() or prev.islower() and w[0].isupper()) and \
                (not nxt.isalnum() or nxt.isupper() and w[-1].islower()):
            return True
    return False


def public_identifier(value: str, typ: str, rule_id: str = "", text: str = "", start: int = 0, end: int = 0) -> bool:
    """A SECRET hit whose whole value is a public id, after a key or id label on its own line that names no credential
    (and for pk_ a provider word beside it): core.py drops it. Every unclear case keeps the hit."""
    if typ != "SECRET" or not _KEY_RULE_RE.match(rule_id):
        return False
    v = value.strip("\"'` ")
    pk = _PK_RE.fullmatch(v) is not None
    if not pk and _SID_RE.fullmatch(v) is None:
        return False
    nl = text.rfind("\n", max(0, start - _LINE_BACK), start)
    if nl < 0 and start > _LINE_BACK:
        return False   # a line start too far back
    line = nl + 1
    label = text[line:start]
    if not any(c.isalpha() for c in label) or _CREDENTIAL_LABEL_RE.search(label):
        return False   # no label on the value's line, or a credential word on it
    if not pk:
        return True
    line_end = text.find("\n", end, end + 50)
    return _whole_word(text, max(line, start - 150), start) or \
        _whole_word(text, end, line_end if line_end >= 0 else min(len(text), end + 50))


def hex_token_ok(v: str) -> bool:
    """32 hex digits that are no fixture: one or two digits repeated, or the whole token a run up or down."""
    low = v.lower()
    return len(low) == 32 and all(c in "0123456789abcdef" for c in low) and len(set(low)) > 2 \
        and low not in "0123456789abcdef" * 3 and low not in "fedcba9876543210" * 3
