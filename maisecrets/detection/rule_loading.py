"""The rule loaders and the tables only they read (moved from core.py, no change of behaviour).

Each loader reads the rules of one source (betterleaks, the own JSON rules, Presidio, the regional rules,
detect-secrets, the prefixes, the literal and the own rules, the rules of your own); `_rule_sources` and `_ranked` put
them in the order of the registry, and `rule_specs` and `pass_specs` describe them. The names of core.py stay
importable from there; core.py imports this module, and each function here reads core.py at call time, so a patch of a
core name (core.RULES_DIR, core._load_betterleaks, core.PRESIDIO_SKIP, core.json, ...) still acts. A patch of a name
of this module does not: patch core. A reload of core reloads this module (core.py).
"""
from __future__ import annotations

from .wordlists import word_tuple as _word_tuple


def _load_own_secret_rules() -> list[Rule]:
    """maisecrets' own secret rules (rules/own_secret_rules.json; patterns derived from gitleaks v8.30.1, MIT), with
    their entropy and allowlists: generic-api-key, to which the keyword window (_WINDOWED) and the label filters of
    scan() are tuned, and the token forms the betterleaks rules miss (etsy, jfrog, a bare Fly.io token, a labelled
    Atlassian token, a legacy Vault token, …). They run after betterleaks, so they only fill its gaps."""
    from . import core
    cfg = core.json.loads((core.RULES_DIR / "own_secret_rules.json").read_text(encoding="utf-8"))
    rules: list[Rule] = []
    for r in cfg["rules"]:
        allow: list[tuple[core.re.Pattern[str], str]] = []
        stop: list[str] = []
        for al in r.get("allowlists", []) or []:
            # as in gitleaks: no regexTarget means the secret, "match" the whole match, "line" the line
            target = al.get("regexTarget", "secret")
            for arx in al.get("regexes", []) or []:
                allow.append((core._Lazy(core._re2_to_python(arx)), target))
            stop += [s.lower() for s in al.get("stopwords", []) or []]
        rules.append(core.Rule(
            id=r["id"], type="SECRET", regex=core._Lazy(core._re2_to_python(r["regex"])),
            keywords=tuple(k.lower() for k in r.get("keywords", []) or ()),
            entropy=float(r.get("entropy", 0) or 0), secret_group=int(r.get("secretGroup", 0) or 0),
            allow_regexes=tuple(allow), stopwords=tuple(stop),
        ))
    return rules


def betterleaks_config() -> dict:
    """rules/betterleaks.json: the same rules as betterleaks.toml, for a Python without tomllib; a test keeps the two
    equal. The directory version ships it as betterleaks.part1.json, part2, … instead, each under the size the
    directory reads, with the literal keys of a filter as their sha256 (scripts/build_release_tree.py)."""
    from . import core
    whole = core.RULES_DIR / "betterleaks.json"
    if whole.is_file():
        return core.json.loads(whole.read_text(encoding="utf-8"))
    cfg: dict = {}
    n = 1
    while (core.RULES_DIR / f"betterleaks.part{n}.json").is_file():
        part = core.json.loads((core.RULES_DIR / f"betterleaks.part{n}.json").read_text(encoding="utf-8"))
        rules = cfg.get("rules", []) + part.pop("rules", [])
        cfg = {**part, **cfg, "rules": rules}
        n += 1
    if n == 1:
        raise FileNotFoundError(whole)
    return cfg


def _load_betterleaks() -> list[Rule]:
    """The vendored betterleaks rules (rules/betterleaks.json, synced by scripts/sync_betterleaks.py). A rule with
    skipReport is a component that betterleaks never reports alone (a client id beside its secret); a rule without a
    regex matches by file path only. Each filter, and the global one, is read by rule_filter; a filter that module
    cannot read leaves its rule out."""
    from . import core
    from . import rule_filter
    with core.warnings.catch_warnings():
        core.warnings.simplefilter("ignore")   # "possible nested set" in some regexes
        cfg = core.betterleaks_config()
        global_drop = (rule_filter.compile_filter(core._patched_global_filter(cfg["filter"])) if cfg.get("filter")
                       else None)
        rules: list[Rule] = []
        # 379 filters are 45 different texts: each text is read once. A filter is a pure function of its text, so the
        # rules with the same text share it (the parse of every filter was two thirds of rules(), 2026-10-16)
        read: dict = {}
        for r in core._with_kept(cfg.get("rules", [])):
            if "regex" not in r or r.get("skipReport"):
                continue
            r = core._patched(r)
            if r is None:
                continue
            own = None
            if r.get("filter"):
                if r["filter"] not in read:
                    try:
                        read[r["filter"]] = rule_filter.compile_filter(r["filter"])
                    except rule_filter.Unsupported:
                        read[r["filter"]] = None
                own = read[r["filter"]]
                if own is None and core.BETTERLEAKS_SKIP_UNSUPPORTED:
                    continue
            drop = core._combine_drops(own, global_drop)
            rules.append(core.Rule(
                id=r["id"], type="SECRET", regex=core._Lazy(core._re2_to_python(r["regex"])),
                keywords=tuple(k.lower() for k in r.get("keywords", []) or ()),
                secret_group=int(r.get("secretGroup", 0) or 0), drop=drop,
            ))
    return rules


def _combine_drops(*drops):
    live = [d for d in drops if d is not None]
    if not live:
        return None
    return lambda env: any(d(env) for d in live)


# entity -> placeholder type (short, stable); anything else keeps its entity name
ENTITY_TYPE = {"EMAIL_ADDRESS": "EMAIL", "IBAN_CODE": "IBAN", "CREDIT_CARD": "CARD",
               "IP_ADDRESS": "IP", "PHONE_NUMBER": "PHONE"}
# covered by OWN_RULES with bounded regexes and validators, or not PII worth a placeholder. The German ID card and
# passport are REGIONAL_RULES: Presidio reads the 9th character as an ICAO check digit over the first 8, but the card
# prints the 9-character number without its check digit (it stands in the machine-readable zone only), so 37 of 40
# real-shaped numbers and the number of the official specimen card were missed (survey of other detectors, 0.6.19).
# de-handelsregister: a company's register number, public in the Handelsregister and no personal data
# uk-postcode: a postcode alone identifies no one (a fork's bench, 2026-10-12: every hit was a false alarm); a street
# address with its postcode is personal.py's
PRESIDIO_SKIP = {"email", "url", "date", "mac-address", "uuid", "phone", "de-id-card", "de-passport",
                 "crypto", "de-handelsregister", "uk-postcode"}
# 2.2.365 (rulespec.presidio_patches has the reasons): own label rules cover the member and the tax id; the claim
# and prior authorization ids took any number after the word (474 false alarms on Mendeley val, #17)
PRESIDIO_SKIP |= {"us-health-insurance-member-id", "us-provider-tax-id", "us-claim-number",
                  "us-prior-authorization-number"}
# validator id per presidio recognizer id; a recognizer with a validator we did not port
# keeps its pattern score and is treated as weak (context required)
PRESIDIO_VALIDATOR = {"iban": "iban", "credit-card": "luhn", "ip": "public_ip",
                      "de-tax-id": "de_tax_id", "de-social-security": "de_social_security",
                      "de-health-insurance": "de_health_insurance", "de-lanr": "de_lanr",
                      "de-bsnr": "de_bsnr", "de-vat-id": "de_vat_id", "us-ssn": "us_ssn",
                      # 0.6.19: with the context word alone a value with a wrong check digit was a hit
                      "pl-pesel": "pl_pesel", "es-nif": "es_nif", "es-nie": "es_nie", "nhs": "uk_nhs",
                      "aba-routing": "us_aba", "it-fiscal-code": "it_fiscal_code",
                      # 0.6.24, from a fork (danszymkowiak/maisecrets d72ea2b, Apache-2.0): Presidio's own checks
                      "us-npi": "us_npi", "se-organisationsnummer": "se_organisationsnummer",
                      "uk-vehicle-registration": "uk_vehicle_registration"}
# shapes that are plain digit runs: even with a valid checksum, ask for a context word. The validators ported in
# 0.6.19 keep the context word they needed before: a check digit alone passes one value in 10 to 26
PRESIDIO_ALWAYS_CONTEXT = {"de-tax-id", "de-tax-number", "de-bsnr", "de-lanr", "de-plz", "de-kfz",
                           "de-fuehrerschein", "nhs", "aba-routing", "medical-license", "pl-pesel", "es-nif",
                           "es-nie", "it-fiscal-code", "us-npi", "se-organisationsnummer",
                           "uk-vehicle-registration"}
# a Presidio pattern with no boundary: PESEL's eleven digits matched inside a longer digit run
PRESIDIO_DIGIT_BOUNDED = {"pl-pesel"}
# Presidio runs the `regex` package; these patterns start with a look-behind of variable width over their label
# ("claim number: "), which Python's `re` refuses (their other patterns have none). The label becomes a consumed
# group before the value, and the hit is the value group (2.2.365: the scan raised on every text and the whole suite
# went red)
PRESIDIO_LABEL_CONSUMED = frozenset({"us-prescription-number", "us-referral-number"})
# 2.2.365 patterns that fired on developer text next to a common context word: a code in the shape of an ID number
# (PA123456 near "auth", A1B2C3 near "zip"). The labelled forms of the same recognizers stay
PRESIDIO_SKIP_PATTERNS = frozenset({"ca-postal-code#1", "us-claim-number#1", "us-prescription-number#2",
                                    "us-prior-authorization-number#1", "us-referral-number#1"})
# context words that are ordinary words of a developer: `dfa` (a state machine), `registration` (a sign-up)
PRESIDIO_CONTEXT_DROP = {"ph-passport": ("dfa",), "za-license-plate": ("registration",)}
# single patterns that need a context word although their recognizer does not: DE and nine digits that pass the
# checksum are also FIX tags and XML identifiers; a real VAT ID stands next to USt-IdNr or VAT. The spaced form
# (de-vat-id#1) has a low score and needs its word already
PRESIDIO_PATTERN_CONTEXT = {"de-vat-id#0"}
# card words the vendored recognizer lacks: its words are English, so a card number after "Karte" in a German bank
# statement reached the model. The number must still pass Luhn. A short word that means something else in a
# neighbour language (kort: short in Danish and Dutch) stays out
PRESIDIO_EXTRA_CONTEXT = {
    # the context words of Presidio's US recognizers joined as a key spells them (driverLicense, passport_no lowered:
    # driverlicense, passportnumber), and the names of the document in the EU label languages of id-number-after-label
    "us-license": ("driverlicense", "driverslicense", "driverlicence", "driverslicence",
                   "licensenumber", "licenseno", "licencenumber", "dlnumber", "dlno",
                   "führerschein", "fuehrerschein", "fahrerlaubnis", "fahrerlaubnisnummer",
                   "permis de conduire", "rijbewijs", "körkort", "korkort", "patente di guida", "conducir", "condução"),
    "us-passport": ("passportnumber", "passportno", "passportnum", "passportid", "reisepass", "passnummer",
                    "reisepassnummer", "passeport", "pasaporte", "passaporte", "passaporto", "paspoort", "paszport"),
    "us-itin": ("itinnumber", "taxpayerid", "taxid", "taxidnumber"),
    # 2026-10-19, Benchmark V1: a CSV or JSON key `steuer_id` over a valid tax id; the checksum still decides
    # and the display name of a column, with a space (Metabase: "Steuer ID", ai-gateway #1795, 2026-11-08)
    "de-tax-id": ("steuer_id", "steuer_identifikationsnummer", "steuer-identifikationsnummer", "steuer_idnr",
                  "steuer id", "steuer idnr"),
    "credit-card": ("karte", "kreditkarte", "kartennummer", "kartennr", "debitkarte", "bankkarte", "ec-karte",
                    "girocard", "carte", "cartes", "carta", "tarjeta", "creditcard", "kaart", "cart\u00e3o", "karta",
                    # 0.6.24, review: the PAN of a payment log, a camelCase key, and the Nordic and Polish words
                    "pan", "cardnumber", "ccnum", "ccnumber", "karty", "kortnummer", "kaartnummer", "korttinumero",
                    "kreditkort", "kortnr"),
}
# Presidio tags every US/UK/IN/AU/… recognizer as language "en", so language is the wrong
# switch: an Indian PAN rule produced 290 false positives in one German transcript. The
# switch is the REGION, derived from the recognizer id; "generic" is always on.
REGION_OF_ID = {"nhs": "uk", "aba-routing": "us", "medical-license": "us"}
DEFAULT_PII_REGIONS = ("generic",)   # without a config: the rules of no country

# country rules of our own (0.6.19): forms Presidio has no pattern for, and Switzerland and Austria, which it has no
# rules for. The design follows a fork of this project (Apache-2.0, see NOTICE). Each rule names its region; a rule
# with require_context needs one of its context words within 80 characters before or 40 after the value.
_DE_TAX_ID_CONTEXT = _word_tuple("id-numbers/de-tax-id-context")
_DE_ID_CARD_CONTEXT = _word_tuple("id-numbers/de-id-card-context")
_DE_PASSPORT_CONTEXT = _word_tuple("id-numbers/de-passport-context")
_CH_AHV_CONTEXT = _word_tuple("id-numbers/ch-ahv-context")
_AT_SV_CONTEXT = _word_tuple("id-numbers/at-social-security-context")
_VAT_CONTEXT = _word_tuple("id-numbers/vat-id-context")
_DOC = "CFGHJKLMNPRTVWXYZ"
REGIONAL_RULES: list = [
    # the German ID card and passport: 9 characters as printed on the card, or 10 with the ICAO check digit as in the
    # machine-readable zone. BSI TR-03123-2 v1.8.2, 3.2.1, and the BMI sheet "Die Dokumentennummer in deutschen
    # Ausweisen und Pässen" (2023-11-01): the consonants C F G H J K L M N P R T V W X Y Z and the digits (0 only before
    # 2021-11), the first a letter since 2023-11 (the specimens of 2010, 2019 and 2021 start with one too)
    {"id": "de-id-card", "region": "de", "type": "DE_ID_CARD", "validator": "de_document",
     "context": _DE_ID_CARD_CONTEXT, "require_context": True,
     "regex": rf"(?<![A-Za-z0-9])[{_DOC}][{_DOC}0-9]{{8}}[0-9]?(?![A-Za-z0-9])"},
    {"id": "de-passport", "region": "de", "type": "DE_PASSPORT", "validator": "de_document",
     "context": _DE_PASSPORT_CONTEXT, "require_context": True,
     "regex": rf"(?<![A-Za-z0-9])[{_DOC}][{_DOC}0-9]{{8}}[0-9]?(?![A-Za-z0-9])"},
    # the Steuer-ID as the tax office prints it, 2-3-3-3 digits; the 11 digits in one run are Presidio's de-tax-id
    {"id": "de-tax-id-spaced", "region": "de", "type": "DE_TAX_ID", "validator": "de_tax_id_spaced",
     "context": _DE_TAX_ID_CONTEXT, "require_context": True,
     "regex": r"(?<![\d.,/-])(?<!\d[ \u00a0])[1-9][0-9][ \u00a0][0-9]{3}[ \u00a0][0-9]{3}[ \u00a0][0-9]{3}"
              r"(?![0-9]|[ \u00a0][0-9])"},
    # the Rentenversicherungsnummer as the SV-Ausweis prints it: 2, 6 (birth date), 1 letter, 3, with spaces; the run
    # without spaces is Presidio's de-social-security, which needs no context word in the same date-checked form
    {"id": "de-social-security-spaced", "region": "de", "type": "DE_SOCIAL_SECURITY",
     "validator": "de_social_security_spaced",
     "regex": r"(?<![\w.,/-])[0-9]{2}[ \u00a0](?:0[1-9]|[12][0-9]|3[01]|5[1-9]|[67][0-9]|8[01])(?:0[1-9]|1[0-2])"
              r"[0-9]{2}[ \u00a0][A-Z][ \u00a0][0-9]{3}(?![\w])"},
    # Switzerland: the AHV/AVS number with its dots stands alone; the 13 digits without them need a context word
    {"id": "ch-ahv", "region": "ch", "type": "CH_AHV", "validator": "ch_ahv", "context": _CH_AHV_CONTEXT,
     "regex": r"(?<![\d.])756\.[0-9]{4}\.[0-9]{4}\.[0-9]{2}(?![0-9]|\.[0-9])"},
    {"id": "ch-ahv-digits", "region": "ch", "type": "CH_AHV", "validator": "ch_ahv", "context": _CH_AHV_CONTEXT,
     "require_context": True, "regex": r"(?<![\d.])756[0-9]{10}(?![0-9]|\.[0-9])"},
    # a company number is public in its register: like the German VAT ID, only next to a word that names it
    {"id": "ch-uid", "region": "ch", "type": "CH_UID", "validator": "ch_uid", "context": _VAT_CONTEXT,
     "require_context": True,
     "regex": r"(?<![\w-])CHE[- ]?[0-9]{3}\.?[0-9]{3}\.?[0-9]{3}(?:[ ]?(?:MWST|TVA|IVA))?(?![\w]|[.,][0-9])"},
    # Austria
    {"id": "at-uid", "region": "at", "type": "AT_UID", "validator": "at_uid", "context": _VAT_CONTEXT,
     "require_context": True, "regex": r"(?<![\w-])ATU[ ]?[0-9]{8}(?![\w])"},
    {"id": "at-social-security", "region": "at", "type": "AT_SOCIAL_SECURITY", "validator": "at_social_security",
     "context": _AT_SV_CONTEXT, "require_context": True,
     "regex": r"(?<![\d.,/-])[1-9][0-9]{3}[ \u00a0]?(?:0[1-9]|[12][0-9]|3[01])(?:0[1-9]|1[0-2])[0-9]{2}(?![0-9])"},
]


def _load_regional(regions: tuple[str, ...] = DEFAULT_PII_REGIONS) -> list[Rule]:
    from . import core
    return [core.Rule(id=d["id"], type=d["type"], regex=core._Lazy(d["regex"]), validator=d["validator"],
                      context=tuple(d.get("context", ())), require_context=d.get("require_context", False),
                      whole_match=True, region=d["region"])
            for d in core.REGIONAL_RULES if d["region"] in regions]


def presidio_region(rec_id: str) -> str:
    from . import core
    if rec_id in core.REGION_OF_ID:
        return core.REGION_OF_ID[rec_id]
    head = rec_id.split("-", 1)[0]
    return head if len(head) == 2 and rec_id.count("-") >= 1 else "generic"


def _load_presidio(regions: tuple[str, ...] = DEFAULT_PII_REGIONS) -> list[Rule]:
    from . import core
    data = core.json.loads((core.RULES_DIR / "presidio.json").read_text(encoding="utf-8"))
    out: list[Rule] = []
    for rec in data["recognizers"]:
        region = core.presidio_region(rec["id"])     # once, here: the rule carries it from now on
        if rec["id"] in core.PRESIDIO_SKIP or region not in regions:
            continue
        validator = core.PRESIDIO_VALIDATOR.get(rec["id"])
        weak = rec["id"] in core.PRESIDIO_ALWAYS_CONTEXT or (rec["validator"] and validator is None)
        for i, pat in enumerate(rec["patterns"]):
            rule_id = rec["id"] if len(rec["patterns"]) == 1 else f"{rec['id']}#{i}"
            if rule_id in core.PRESIDIO_SKIP_PATTERNS:
                continue
            regex, group = core._re2_to_python(pat["regex"]), 0
            if rec["id"] in core.PRESIDIO_LABEL_CONSUMED and regex.startswith("(?<="):
                regex, group = core._label_consumed(regex)
            out.append(core.Rule(
                id=rule_id,
                type=core.ENTITY_TYPE.get(rec["entity"], rec["entity"]),
                regex=core._Lazy(rf"(?<!\d)(?:{regex})(?!\d)" if rec["id"] in core.PRESIDIO_DIGIT_BOUNDED
                                 else core._presidio_regex(rec["id"], regex)),
                validator=validator, score=float(pat["score"]), secret_group=group,
                context=tuple(c.lower() for c in rec.get("context", [])
                              if c.lower() not in core.PRESIDIO_CONTEXT_DROP.get(rec["id"], ()))
                + core.PRESIDIO_EXTRA_CONTEXT.get(rec["id"], ()),
                require_context=weak or rule_id in core.PRESIDIO_PATTERN_CONTEXT,
                whole_match=not group, region=region,
            ))
    return out


# detect-secrets' denylist is English (plus Spanish contraseña). The labels it lacks, English
# ones such as `pass:` and `token:` and those of other languages such as `passwort:`, come from
# rules/labels/<language>.txt for each active label language (maisecrets/detection/regions.py).
# The two keyword rules whose quote is optional, and the group of that quote. Their value class
# runs to the end of the line, spaces included, and the whole span was then judged: a password
# followed by "and" and an address was rejected as prose, so the password reached the model
# (field report, 2026-09-27). An unquoted value ends at the first whitespace; only a quoted one
# holds spaces. A cut value that is one capitalised word ("secret: Developers, Webhooks, …",
# "a secret: PostToolUse must …", both in this repository) is the start of a sentence.
_DS_QUOTE_GROUP = {"ds-keyword-colon": 3, "ds-keyword-equal-signs": 4}
# the end of the label in the vendored colon rules, and the same with up to three spaces, tabs,
# no-break or narrow no-break spaces before the colon
_COLON_AFTER_LABEL = "([]\\'\"]{0,2})?:"
_COLON_AFTER_LABEL_SPACED = "([]\\'\"]{0,2})?[ \\t\u00a0\u202f]{0,3}:"
# and with a backslash before each quote: a JSON object inside a string, as a log line, an HTTP body in a test or a
# tool output shows it (`{\"password\":\"<value>\"}`). The label's quotes were no closer, so no value was read
# (Samsung CredData, line by line: 62 such credentials missed, 2026-10-12). The backslash before the value's opening
# quote is skipped only before a quote; the one before its closing quote is cut in scan()
_COLON_AFTER_LABEL_ESCAPED = "((?:\\\\?[]'\"]){0,2})?[ \\t\u00a0\u202f]{0,3}:"
_ESCAPABLE_COLON_RULES = ("ds-keyword-colon", "ds-keyword-colon-quotes-required")   # group 2: the label's quote
_COLON_THEN_QUOTE = (":\\s*([\\'\"`]?)", ":(\\s*)([\\'\"`])")
_ESCAPED_QUOTE_SKIP = "(?:\\\\(?=[\"']))?"


def _load_detect_secrets(languages: tuple[str, ...] = ("en",)) -> list[Rule]:
    from . import core
    data = core.json.loads((core.RULES_DIR / "detect_secrets.json").read_text(encoding="utf-8"))
    from .regions import load_labels
    labels = [lab for lang in languages for lab in load_labels(lang)]
    # Chinese and Japanese write the fullwidth colon (密码：<value>, パスワード：<value>; Linux-PAM's zh_CN prompt is
    # 密码：). Only with one of them on: the rules of every other language stay as they were
    cjk = any(lang in core._NO_SPACE_LANGUAGES for lang in languages)
    # every denylist word contains one of these; each label adds its own literal
    kws = tuple(sorted({"key", "pass", "pwd", "secret", "contrase"} | {lab.prefilter for lab in labels}))
    denylist = "|".join(data["denylist"])
    out: list[Rule] = []
    for r in data["rules"]:
        flags = core.re.IGNORECASE if r.get("ignorecase") else 0
        rx = core._keyword_regex(r["regex"], denylist, labels, flags, cjk)
        if labels:
            rx = core._LabelSubset(rx, labels, lambda labs, r=r, flags=flags: core._keyword_regex(
                r["regex"], denylist, labs, flags, cjk))
        out.append(core.Rule(id=r["id"], type="SECRET", regex=rx,
                             keywords=() if r["id"] == "ds-basic-auth" else kws,
                             secret_group=int(r["group"]), validator="ds_value",
                             quote_group=core._DS_QUOTE_GROUP.get(r["id"], 0)))
    return out


def _keyword_regex(vendored: str, denylist: str, labels: list, flags: int, cjk: bool):
    """The regex of a vendored keyword rule with the label words of `labels` beside its denylist."""
    from . import core
    # the product's own name carries "secret": `/maisecrets:shortcut` was stored as a secret
    # named "shortcut" (field report, 2026-09-27); "mai" + keyword is never a label
    keywords = "(?<!mai)(" + "|".join([denylist] + [lab.regex for lab in labels]) + ")"
    regex = vendored.replace("(" + denylist + ")", keywords, 1)
    # the vendored value group must start with a word character, so `$+4jJzBixvQD9#`,
    # `@f6a-VtyEOYr!` and `-NA#C-X-gb4T%` were never values (2026-09-27); any first character
    # a character a password starts with may start one (not {, [, (, \\, /, <: code and paths), and
    # _ds_value_ok refuses a shell variable ($VAR, ${VAR}) as before
    regex = regex.replace("(?=\\w+)", "(?=[\\w!#$%&*+\\-@^~?.])")
    # an always-true lookahead that read the rest of the text at each blank (#246)
    regex = regex.replace("(?=[^\\v\\'\\\"]*)", "", 1)
    # French typography puts a space (often a no-break space) before the colon, and people type
    # `password : x` in every language; the vendored colon rules allowed none, so
    # `mot de passe : <value>` and `password : <value>` were no hit (2026-09-28)
    regex = regex.replace(core._COLON_AFTER_LABEL, core._COLON_AFTER_LABEL_SPACED, 1)

    if core._COLON_AFTER_LABEL_SPACED in regex:
        regex = regex.replace(core._COLON_AFTER_LABEL_SPACED, core._COLON_AFTER_LABEL_ESCAPED, 1)
        for q in core._COLON_THEN_QUOTE:   # the skip goes right before the group of the opening quote
            at = q.rindex("([")
            regex = regex.replace(q, q[:at] + core._ESCAPED_QUOTE_SKIP + q[at:], 1)
        if cjk:
            regex = regex.replace(core._COLON_AFTER_LABEL_ESCAPED, core._COLON_AFTER_LABEL_ESCAPED[:-1] + "[:\uff1a]",
                                  1)
    if regex.startswith(keywords + "\\w*") and len(regex) > len(keywords) + 3:
        alts = denylist.split("|") + [lab.regex for lab in labels]
        if regex.endswith("(\\2);"):   # quotes-and-semicolon: idle backticks read as commas (#246)
            return core._IdleBackticks(regex, keywords, alts, flags)
        return core._KeywordTail(regex, keywords, alts, flags)
    return core._QuoteFirst(regex, flags) if regex.startswith(core._QuoteFirst.PREFIX) else core._Lazy(regex, flags)


def _load_prefixes() -> list[Rule]:
    """Bare token prefixes newer than the vendored rulesets: maisecrets/detection/rules/prefixes.txt, one
    per line `id  PREFIX  REST` or `id  regex` (prefix_line), extended by pull request. The whole match is the
    secret. The release tree for the directory ships the same rules as prefixes.json (scripts/build_release_tree.py),
    which is read when it is there."""
    from . import core
    shipped = core.RULES_DIR / "prefixes.json"
    if shipped.is_file():
        return [core.Rule(id=d["id"], type="SECRET", regex=core._Lazy(d["regex"]))
                for d in core.json.loads(shipped.read_text(encoding="utf-8"))]
    out: list[Rule] = []
    for line in (core.RULES_DIR / "prefixes.txt").read_text(encoding="utf-8").splitlines():
        rule = core.prefix_line(line)
        if rule:
            out.append(core.Rule(id=rule[0], type="SECRET", regex=core._Lazy(rule[1])))
    return out


def _load_literal(languages: tuple[str, ...] = ("en",)) -> list[Rule]:
    # the label words of the languages belong to the detector's snapshot: rules() sets them, not each list built
    # here (rule_specs and explain_allowed build one too)
    from . import core
    return [core.Rule(id=d["id"], type="SECRET", regex=core._Lazy(r"(?!)()"), secret_group=1, keywords=d["keywords"])
            for d in core.LITERAL_RULES]


def _own_regex(d: dict, languages: tuple) -> str:
    """The regex of an own rule. A rule with `languages` takes the words of the label languages that are on; with
    none of its languages on it never matches."""
    from . import core
    want = d.get("languages")
    if not want:
        return d["regex"]
    if want is not True:
        return d["regex"] if any(lang in languages for lang in want) else r"(?!)()"
    langs = ("en",) + tuple(lang for lang in languages if lang != "en")
    words = [w for lang in langs if lang not in core._NO_SPACE_LANGUAGES for w in core._PW_WORDS_OF.get(lang, ())]
    # Chinese and Japanese write no space between words, so a word before the password word (我的密码, 新しいパスワード)
    # is a word character: their words take an alternative of their own with no word start. With neither language on
    # it never matches, and the rule is the one of the other languages
    cjk_words = [w for lang in langs if lang in core._NO_SPACE_LANGUAGES for w in core._PW_WORDS_OF.get(lang, ())]
    # a copula joins only the words of its own language (Finnish "on" after salasana, never "password on GitLab16");
    # a language whose people write the English word (Italian: "password è") joins it to the English words
    pairs, cjk_pairs = [], []
    for lang in langs:
        copulas = sorted(core._PW_COPULAS_OF.get(lang, ()), key=lambda c: (-len(c), c))
        if copulas:
            own = core._PW_WORDS_OF.get(lang) or core._PW_WORDS_OF["en"]
            # 密码是<value>, パスワードは <value>: a space after the copula or none
            if lang in core._NO_SPACE_LANGUAGES:
                cjk_pairs.append("(?:" + "|".join(own) + r")[ \t]*(?:" + "|".join(copulas)
                                 + r")(?:[ \t]*[:\uff1a][ \t]*|[ \t]*)")
                continue
            gap = r"[ \t]*" if lang == "th" else r"(?![\w-])[ \t]+"   # Thai writes no space between words
            pairs.append("(?:" + "|".join(own) + ")" + gap + "(?:" + "|".join(copulas) + ")")
    return (d["regex"].replace("{words}", "|".join(words)).replace("{pairs}", "|".join(pairs))
            .replace("{cjk_words}", "|".join(cjk_words) or "(?!)")
            .replace("{cjk_pairs}", "|".join(cjk_pairs) or "(?!)"))


def _load_own(languages: tuple = ("en",)) -> list[Rule]:
    from . import core
    return [core.Rule(id=d["id"], type=d["type"], regex=core._Lazy(core._own_regex(d, languages)),
                      secret_group=d.get("secret_group", 0), validator=d.get("validator"),
                      context=tuple(d.get("context", ())), require_context=d.get("require_context", False))
            for d in core.OWN_RULES] + core._load_prefixes()


def _user_rules() -> list[Rule]:
    """The rules of the person's folders (maisecrets/user_rules.py). A rule that fails a check is quarantined there;
    anything else that fails leaves them out, never the built-in rules."""
    from . import core
    try:
        return list(core._sources().user_rules())
    except Exception:  # noqa: BLE001 - rules of your own are an addition; they never stop a hook
        return []


def _rule_sources(active) -> list:
    """(source, rules) of every rule list source, in the order of registry.BANDS."""
    from . import core
    own = core._load_own(active.languages)
    n_own = len(core.OWN_RULES)
    return [
        ("own-secret", [r for r, d in zip(own, core.OWN_RULES) if r.type == "SECRET" and not d.get("late")]),
        ("prefixes", own[n_own:]),
        ("detect-secrets", core._load_detect_secrets(active.languages)),
        ("betterleaks", core._load_betterleaks()),
        ("own-json", core._load_own_secret_rules()),
        ("fallback", [core.Rule(id=d["id"], type=d["type"], regex=core._Lazy(d["regex"]),
                                secret_group=d.get("secret_group", 0), validator=d.get("validator"))
                      for d in core.FALLBACK_RULES]),
        ("own-late", [r for r, d in zip(own, core.OWN_RULES) if r.type == "SECRET" and d.get("late")]),
        ("regional", core._load_regional(active.regions)),
        ("presidio", core._load_presidio(active.regions)),
        ("own-pii", [r for r in own[:n_own] if r.type != "SECRET"]),
        ("literal", core._load_literal(active.languages)),
        ("user", core._user_rules()),
    ]


def _ranked(active) -> list:
    """(priority, rule) of every rule, sorted by priority = (phase, band, seq) (maisecrets/detection/registry.py)."""
    from . import core
    from .registry import BANDS, PHASES, filters_of, form_of, key_of, matcher_of
    from .prefilter import leading_literal, required_literals, short_literals
    rules_phase, user_phase = PHASES["rules"], PHASES["user"]
    out = []
    for source, rs in core._rule_sources(active):
        phase, band = (user_phase if source == "user" else rules_phase), BANDS[source]
        for seq, r in enumerate(rs):
            object.__setattr__(r, "key", key_of(source, r.id))   # fields of the frozen rule, set once at load
            object.__setattr__(r, "form", form_of(r.id))
            object.__setattr__(r, "matcher", matcher_of(r.id, source))
            object.__setattr__(r, "filters", filters_of(r.id))
            object.__setattr__(r, "phase", phase)
            object.__setattr__(r, "prefix", leading_literal(r.regex, r.matcher, r.keywords, source))
            object.__setattr__(r, "need", required_literals(r, source))
            object.__setattr__(r, "short_need", short_literals(r, source))
            out.append(((phase, band, seq), r))
    out.sort(key=lambda x: x[0])
    return out


def rule_specs(active=None) -> list:
    """(spec, rule) for each rule of every source, sorted by priority (maisecrets/detection/registry.py). The allow
    list is not
    applied here: `maisecrets rules list` shows a switched-off rule too."""
    from . import core
    from . import registry
    active = active or core.active_regions()
    languages = ",".join(active.languages)
    source_of = {band: source for source, band in registry.BANDS.items()}
    upstream = core._upstream_rules()
    patches = {"detect-secrets": registry.DETECT_SECRETS_PATCHES,
               "betterleaks": registry.betterleaks_patches(core.BETTERLEAKS_PATCHES,
                                                           registry.patched_upstream(core.RULES_DIR)),
               "presidio": registry.presidio_patches(core._this_module())}
    out = []
    for (_, band, seq), r in core._ranked(active):    # the same rules, marked the same way, as rules() takes them
        source = source_of[band]
        out.append((registry.make(source, r.id, r.type, seq, region=r.region, channel=registry.CHANNEL[source],
                                  language=languages if source in ("detect-secrets", "literal") else "",
                                  upstream=upstream.get((source, r.id.split("#", 1)[0])),
                                  patches=core._patches_of(source, r.id, patches)), r))
    return out


def pass_specs() -> list:
    """The specs of the passes outside the rule list (registry.pass_specs): the password export and the personal-data
    rules of maisecrets/detection/personal.py, when this copy of the detector has it."""
    from . import core
    try:
        from . import personal
    except ImportError:
        personal = None
    if personal is None:
        return core._registry.pass_specs(core.EXPORT_RULE, "SECRET", (), frozenset(), {})
    p = personal
    return core._registry.pass_specs(core.EXPORT_RULE, "SECRET", tuple(p.RULE_IDS), p.PROMPT_RULES, p.TYPES,
                                     regions=p.REGIONS, needs=p.NEEDS)


def _patches_of(source: str, rule_id: str, patches: dict) -> tuple:
    if source == "detect-secrets":
        return tuple(p for p in patches["detect-secrets"] if p.rule_key in ("detect-secrets:*", "detect-secrets:"
                                                                              + rule_id))
    if source == "betterleaks":
        return patches["betterleaks"].get(rule_id, ())
    if source == "presidio":
        return patches["presidio"].get(rule_id.split("#", 1)[0], ()) + (
            patches["presidio"].get(rule_id, ()) if "#" in rule_id else ())
    return ()


def _upstream_rules() -> dict:
    """{(source, upstream id): registry.Upstream} of the vendored rule files, for rule_specs() only: no hook reads
    them."""
    from . import core
    from .registry import Upstream, canonical_sha256

    def version(name: str) -> str:
        try:
            return (core.RULES_DIR / name).read_text(encoding="utf-8").strip()
        except OSError:
            return ""
    out = {}
    for source, file, key, ver, lic in (("betterleaks", "betterleaks.json", "rules", "BETTERLEAKS_VERSION",
                                         "LICENSE-betterleaks"),
                                        ("detect-secrets", "detect_secrets.json", "rules", "DETECT_SECRETS_VERSION",
                                         "LICENSE-detect-secrets"),
                                        ("presidio", "presidio.json", "recognizers", "PRESIDIO_VERSION",
                                         "LICENSE-presidio")):
        v = version(ver)
        cfg = core.betterleaks_config() if file == "betterleaks.json" else core.json.loads(
            (core.RULES_DIR / file).read_text(encoding="utf-8"))
        for r in cfg[key]:
            if "id" in r:
                out[(source, r["id"])] = Upstream(source, v, r["id"], canonical_sha256(r), lic)
        for r in (core._with_kept(cfg[key])[len(cfg[key]):] if source == "betterleaks" else ()):   # removed upstream
            out[(source, r["id"])] = Upstream(source, core.KEPT_FROM, r["id"], canonical_sha256(r), lic)
    return out


# last, so core.py finds every name above when this import starts it: typing.get_type_hints reads Rule here
from .core import Rule  # noqa: E402,F401
