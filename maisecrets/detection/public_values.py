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


# Ids that their vendor documents as public (#322): a publishable key (pk_live_/pk_test_ of Stripe, Clerk, Paystack,
# Magic) goes into browser code, and a Twilio Account SID names the account; its Auth Token is the secret. A hit is
# dropped only when its own key is made of allowed parts alone (STRIPE_PUBLISHABLE_KEY, accountSid); an unknown part
# keeps it, so no list of bad words decides
_PK_RE = LazyRx(r"pk_(?:live|test)_[A-Za-z0-9]{10,247}")
_SID_RE = LazyRx(r"AC[0-9a-f]{32}")
# the generic key rules, and the SID rule (for a SID only): a person's own rule and a password or login rule keep it
_KEY_RULE_RE = LazyRx(r"generic-api-key|ds-keyword-|label-secret-literal|label-weak-key|label-prose-key")
_SID_RULE = "twilio-account-sid-labelled"
# the line up to the value is one field: key=, key: or "key": (after an indent, export, a { or [ or a YAML -), then at
# most the value's opening quote. Another field, a tag or anchor, a value on the next line: no match
_KEY = r"([A-Za-z][A-Za-z0-9_.-]{0,60})"
_KEY_BEFORE_RE = LazyRx(r"[ \t]*(?:export[ \t]+)?(?:[{\[-][ \t]*)?(?:\"" + _KEY + r"\"|'" + _KEY + r"'|" + _KEY +
                        r")[ \t]*[:=][ \t]*([\"'`]?)$")
# after the id (and its closing quote): the end of the value. SID_token, SID:token, <id>.x, "<id> x" keep the hit
_VALUE_END_RE = LazyRx(r"[\r\n \t,}\];#]|\Z")
_PK_PROVIDERS = frozenset({"stripe", "clerk", "paystack", "magic"})
_PK_EXTRA = frozenset({"next", "public", "vite", "react", "app", "expo", "nuxt", "gatsby", "key", "live", "test",
                       "prod", "production", "dev", "staging"})
_SID_PREFIX = frozenset({"next", "public", "vite", "react", "app", "prod", "dev", "test", "live"})
_SID_KEYS = frozenset({("sid",), ("account", "sid"), ("twilio", "sid"), ("twilio", "account", "sid")})


def _key_parts(key: str) -> list:
    """STRIPE_PUBLISHABLE_KEY, publishableKey, stripe-pk: the lower-case parts of a key name."""
    return [p for p in re.split(r"[_.-]+", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key).lower()) if p]


def _public_key(parts: list, pk: bool) -> bool:
    if pk:
        return bool({"publishable", "pk"}.intersection(parts)) and bool(_PK_PROVIDERS.intersection(parts)) and \
            all(p in _PK_PROVIDERS or p in _PK_EXTRA or p in ("publishable", "pk") for p in parts)
    i = 0
    while i < len(parts) and parts[i] in _SID_PREFIX:
        i += 1
    return tuple(parts[i:]) in _SID_KEYS


def public_identifier(value: str, typ: str, rule_id: str = "", text: str = "", start: int = 0, end: int = 0) -> bool:
    """A SECRET hit whose value is a public id and nothing more, under a key made of allowed parts alone: core.py
    drops it. Every other case keeps the hit."""
    if typ != "SECRET" or not (_KEY_RULE_RE.match(rule_id) or rule_id == _SID_RULE):
        return False
    v = value.strip("\"'` ")
    pk = _PK_RE.fullmatch(v) is not None
    if (not pk and _SID_RE.fullmatch(v) is None) or (pk and rule_id == _SID_RULE):
        return False
    if v != value:
        start += value.index(v)
    a = max(0, start - 101)
    nl = text.rfind("\n", a, start)
    if nl < 0 and a > 0:
        return False   # the line starts more than 100 characters back
    m = _KEY_BEFORE_RE.match(text, nl + 1, start)
    if m is None:
        return False
    after = start + len(v)
    if m.group(4):
        if not text.startswith(m.group(4), after):
            return False   # the quoted value holds more than the id
        after += 1
    if not _VALUE_END_RE.match(text, after):
        return False   # a tail glued to it: the hit stays as before (core.py extends it over a token tail)
    return _public_key(_key_parts(m.group(1) or m.group(2) or m.group(3)), pk)
