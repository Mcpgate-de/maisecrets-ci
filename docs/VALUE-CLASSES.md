# Value classes

For the reader who must know which kinds of values maisecrets masks, which kinds it leaves as text on purpose, and
where the repository decides that. This page describes the behaviour of today and changes none. The controls are in
[THREAT-MODEL.md](THREAT-MODEL.md), the limits in [KNOWN-GAPS.md](KNOWN-GAPS.md), and the rules in
[HOW-IT-WORKS.md](HOW-IT-WORKS.md).

A rule, a setting or a doc line that this page names is the source. When this page and the source differ, the source
is right and this page needs a change.

## The sorting test

The test asks the same questions for each kind of value. The first question with the answer "yes" gives the group.
The test is the reading rule of this page. The code does not run it: each rule decides for its own form, and the
sections below say where.

| Step | Question | If yes |
|---|---|---|
| A, access | Does the value give access or allow an action, alone or with other values in the same text? | A secret. It is masked. |
| B, person | Can the receiver, or a later reader, name a natural person from the value, with means that are reasonably likely to be used? | Personal data. It is masked. |
| C, neither | Does the vendor or the standard that defines the value document it as public? | A public identifier. It stays text. |
| D, echo | Does the same text hold the exact value at a place that A or B classed? | Planned (#333), not built. Today each place is judged alone. |

- Step B uses the measure of recital 26 of the GDPR: the means reasonably likely to be used to identify a person.
  This is a technical reading of that measure. It is no legal advice.
- A value belongs to step C only with a source that says it is public, and with a test that pins the decision. The
  section "Public identifiers and their sources" says which entries have a source in the repository today.
- **A value that you stored, or added as a term, is always masked.** The group does not matter. The promise is in
  `mission/M1-a-value-never-reaches-the-model.toml`: a value the person stored, or one a rule finds, never reaches
  the AI in clear text.

## The groups

| # | Group | What it is | Test | Today | Setting |
|---|---|---|---|---|---|
| 1 | Secret | A value that gives access: a password after its label, a token, a private key, the signature in the query of a presigned URL | A | Masked | None. It is always on. |
| 2 | Personal data of a person | A value that names a natural person: a name after a name label, a person's mailbox, a phone number, a bank account, a national ID, a birth date | B | Masked. A name without a label needs a term list or the name service. | `regions` selects the country rules. `remote_detector` adds a name service. Neither acts on the group as a whole. |
| 3 | Contact data of an organisation | The address, a number or a mailbox of a company, an office or a public place | B: no, except for a sole trader | An address stays text only next to a business cue. Without a cue it is masked as any address. Company numbers: see "Where today's behaviour differs". | `business_addresses`: `keep` (the default) or `mask` |
| 4 | Public identifier | A value that its vendor documents as public | C | Text, in the forms that the section below lists | None |
| 5 | Example or test fixture | A value that a document or a test publishes, or that names itself | C | Text | None for the group. `allow.txt` and "not a secret" act on one value. |
| 6 | Identifiers of the own user | The login name, the mailbox, the phone number and the public IP address of the person who runs the session | B: yes | The own login name in a home path stays text. The own mailbox, phone number and public IP address are masked. | None. `allow.txt` takes one value. |
| 7 | Network identifiers | An IP address, a host name | B: it depends on whose device holds the address | A public IP address is masked. A private, loopback, documentation or public resolver address stays text. A host name has no type. | None |
| 8 | Special categories | Health, religion, union membership and the other data of Art. 9 of the GDPR | B | No rule reads the content. A patient's name after its label and the ID numbers of health systems are found as group 2. | None |

## Every type and its group

`maisecrets/detection/types.json` lists each type that a finding can carry, with a family (`secret` or `pii`) and a
class of the benchmark ([DETECTION.md](DETECTION.md), "The type vocabulary"). The class does not say the group:
postcodes, vehicle plates, tax numbers and company numbers share the class `pii.national_id`. The table below adds
the group.

"Depends on the owner" means that the value has the same form for a person and for an organisation. "Depends on the
place" means that the value has the same form for a person's device and for a server. A rule reads the text around
such a value; the value alone does not say the group.

| Type | Family | Class | Group | Reason |
|---|---|---|---|---|
| `ABA_ROUTING_NUMBER` | pii | `pii.bank_account` | 3 organisation | It names a bank. The bank publishes it. |
| `ADDRESS` | pii | `pii.address` | depends on the owner (2 or 3) | A home address is group 2. The address of a company or a public place is group 3. |
| `AT_SOCIAL_SECURITY` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `AT_UID` | pii | `pii.tax_id` | 3 organisation | It names a company or an organisation. The number of a sole trader names a person. |
| `AU_ABN` | pii | `pii.national_id` | 3 organisation | It names a company or an organisation. The number of a sole trader names a person. |
| `AU_ACN` | pii | `pii.national_id` | 3 organisation | It names a company or an organisation. The number of a sole trader names a person. |
| `AU_MEDICARE` | pii | `pii.national_id` | 2 person | It names one natural person in a health system. The number alone is no Art. 9 data; the text around it can be. |
| `AU_TFN` | pii | `pii.national_id` | depends on the owner (2 or 3) | A tax number of a person or of a company. |
| `BIRTH_DATE` | pii | `pii.birth_date` | 2 person | A date after a birth label belongs to one person. |
| `CARD` | pii | `pii.card` | 2 person | A payment card number. It also allows an action (step A). |
| `CA_POSTAL_CODE` | pii | `pii.address` | depends on the owner (2 or 3) | As `DE_PLZ`. A Canadian code can be as small as one building. |
| `CA_SIN` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `CH_AHV` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `CH_UID` | pii | `pii.tax_id` | 3 organisation | It names a company or an organisation. The number of a sole trader names a person. |
| `DE_BSNR` | pii | `pii.national_id` | 3 organisation | It names a company or an organisation. The number of a sole trader names a person. |
| `DE_FUEHRERSCHEIN` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `DE_HEALTH_INSURANCE` | pii | `pii.national_id` | 2 person | It names one natural person in a health system. The number alone is no Art. 9 data; the text around it can be. |
| `DE_ID_CARD` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `DE_KFZ` | pii | `pii.national_id` | depends on the owner (2 or 3) | It names a vehicle. The holder is a person or a company. |
| `DE_LANR` | pii | `pii.national_id` | 2 person | It names one clinician in the professional role. |
| `DE_PASSPORT` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `DE_PLZ` | pii | `pii.national_id` | depends on the owner (2 or 3) | A postcode alone names no person. It follows the address that it is part of. |
| `DE_SOCIAL_SECURITY` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `DE_TAX_ID` | pii | `pii.tax_id` | 2 person | It names one natural person. |
| `DE_TAX_NUMBER` | pii | `pii.national_id` | depends on the owner (2 or 3) | A tax number of a person or of a company. |
| `DE_VAT_ID` | pii | `pii.national_id` | 3 organisation | It names a company or an organisation. The number of a sole trader names a person. |
| `EMAIL` | pii | `pii.email` | depends on the owner (2 or 3) | A person's mailbox is group 2. A role or system mailbox is group 3. |
| `ES_NIE` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `ES_NIF` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `ES_PASSPORT` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `FI_PERSONAL_IDENTITY_CODE` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `IBAN` | pii | `pii.iban` | depends on the owner (2 or 3) | The account of a person, a sole trader or a company. The value does not say which. |
| `ID_NUMBER` | pii | `pii.national_id` | 2 person | An ID number after an ID label of a person. |
| `IN_AADHAAR` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `IN_GSTIN` | pii | `pii.national_id` | 3 organisation | It names a company or an organisation. The number of a sole trader names a person. |
| `IN_PAN` | pii | `pii.national_id` | depends on the owner (2 or 3) | A tax number of a person or of a company. |
| `IN_PASSPORT` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `IN_VEHICLE_REGISTRATION` | pii | `pii.national_id` | depends on the owner (2 or 3) | It names a vehicle. The holder is a person or a company. |
| `IN_VOTER` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `IP` | pii | `pii.ip` | depends on the place (2 or 7) | The address of a person's device is group 2. The address of a server is group 7. |
| `IT_DRIVER_LICENSE` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `IT_FISCAL_CODE` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `IT_IDENTITY_CARD` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `IT_PASSPORT` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `IT_VAT_CODE` | pii | `pii.national_id` | 3 organisation | It names a company or an organisation. The number of a sole trader names a person. |
| `KR_BRN` | pii | `pii.national_id` | 3 organisation | It names a company or an organisation. The number of a sole trader names a person. |
| `KR_DRIVER_LICENSE` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `KR_FRN` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `KR_PASSPORT` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `KR_RRN` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `MEDICAL_LICENSE` | pii | `pii.national_id` | 2 person | It names one clinician in the professional role. |
| `NAME` | pii | `pii.name` | 2 person | It names one natural person. |
| `NG_NIN` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `NG_VEHICLE_REGISTRATION` | pii | `pii.national_id` | depends on the owner (2 or 3) | It names a vehicle. The holder is a person or a company. |
| `PHONE` | pii | `pii.phone` | depends on the owner (2 or 3) | A person's number is group 2. A switchboard or a toll-free line is group 3. |
| `PH_PASSPORT` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `PH_TIN` | pii | `pii.national_id` | depends on the owner (2 or 3) | A tax number of a person or of a company. |
| `PH_UMID` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `PL_PESEL` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `SECRET` | secret | `secret` | 1 secret | The value gives access (step A). |
| `SE_ORGANISATIONSNUMMER` | pii | `pii.national_id` | 3 organisation | It names a company or an organisation. The number of a sole trader names a person. |
| `SE_PERSONNUMMER` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `SG_NRIC_FIN` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `SG_UEN` | pii | `pii.national_id` | 3 organisation | It names a company or an organisation. The number of a sole trader names a person. |
| `TH_TNIN` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `TR_LICENSE_PLATE` | pii | `pii.national_id` | depends on the owner (2 or 3) | It names a vehicle. The holder is a person or a company. |
| `TR_NATIONAL_ID` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `UK_DRIVING_LICENCE` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `UK_NHS` | pii | `pii.national_id` | 2 person | It names one natural person in a health system. The number alone is no Art. 9 data; the text around it can be. |
| `UK_NINO` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `UK_PASSPORT` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `UK_VEHICLE_REGISTRATION` | pii | `pii.national_id` | depends on the owner (2 or 3) | It names a vehicle. The holder is a person or a company. |
| `USERNAME` | pii | `pii.username` | depends on the owner (2 or 6) | The login of another person is group 2. The own login is group 6. A service account is no person. |
| `US_BANK_NUMBER` | pii | `pii.bank_account` | depends on the owner (2 or 3) | The account of a person or of a company. |
| `US_DRIVER_LICENSE` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `US_ITIN` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `US_MBI` | pii | `pii.national_id` | 2 person | It names one natural person in a health system. The number alone is no Art. 9 data; the text around it can be. |
| `US_NPI` | pii | `pii.national_id` | depends on the owner (2 or 3) | A provider number of one clinician or of an organisation. |
| `US_PASSPORT` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `US_PRESCRIPTION_NUMBER` | pii | `pii.national_id` | 2 person | It names one natural person in a health system. The number alone is no Art. 9 data; the text around it can be. |
| `US_REFERRAL_NUMBER` | pii | `pii.national_id` | 2 person | It names one natural person in a health system. The number alone is no Art. 9 data; the text around it can be. |
| `US_SSN` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `ZA_COMPANY_REGISTRATION` | pii | `pii.national_id` | 3 organisation | It names a company or an organisation. The number of a sole trader names a person. |
| `ZA_DRIVER_LICENSE` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `ZA_ID_NUMBER` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `ZA_INCOME_TAX_NUMBER` | pii | `pii.tax_id` | depends on the owner (2 or 3) | A tax number of a person or of a company. |
| `ZA_LICENSE_PLATE` | pii | `pii.national_id` | depends on the owner (2 or 3) | It names a vehicle. The holder is a person or a company. |
| `ZA_PASSPORT` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `ZA_TRAFFIC_REGISTER_NUMBER` | pii | `pii.national_id` | 2 person | It names one natural person. |
| `ZA_VAT_NUMBER` | pii | `pii.national_id` | 3 organisation | It names a company or an organisation. The number of a sole trader names a person. |

## Public identifiers and their sources

Each entry is a value that the code leaves as text because of what it is. "Source" is an outside statement that the
value is public. Where the column says "no source in the repository yet", the reason stands only in a code comment or
in a doc line of this repository.

| Kind | It stays text when | Code | Words in the docs | Test | Source |
|---|---|---|---|---|---|
| The access key id of an AWS SigV4 credential scope | a full scope (date, region, service, `aws4_request`) follows it after `X-Amz-Credential=` or `Credential=`. A bare key id stays a hit. | `maisecrets/detection/core.py`, the filter `sigv4-scope`; `maisecrets/detection/registry.py` gives it to the rule `aws-access-token` | [HOW-IT-WORKS.md](HOW-IT-WORKS.md): "The key id in `X-Amz-Credential` and the date stay text."; [USING.md](USING.md), "Test data that maisecrets leaves alone": the id names the key and is not the secret half | `beliefs/c1-an-aws-key-id-is-dropped-only-in-a-full-sigv4-scope.toml` | no source in the repository yet |
| A publishable key (`pk_live_`, `pk_test_`) | its own field name is made of allowed parts alone: a provider of the list and `publishable` or `pk`. A password, a token or an unknown part in the name keeps the hit. | `maisecrets/detection/public_values.py`, `public_identifier` | none in the user docs | `beliefs/c1-a-public-id-in-a-password-or-auth-field-stays-a-secret.toml`, `beliefs/c1-a-secret-key-beside-a-public-id-stays-a-secret.toml` | no source in the repository yet |
| A Twilio Account SID | it stands alone under its own field name (`sid`, `account_sid` and the forms with `twilio`). Anything glued to it keeps the hit. | `maisecrets/detection/public_values.py`, `public_identifier` | [HOW-IT-WORKS.md](HOW-IT-WORKS.md) still says that the SID next to its name is found (see "Where today's behaviour differs") | `beliefs/c1-a-twilio-auth-token-beside-its-sid-stays-a-secret.toml` | no source in the repository yet |
| A test value that vendor documentation publishes | a rule finds it under its own type, and no label assigns it as a credential | `maisecrets/detection/rules/public_test_values.txt` (a digest, the type and the source in each line); `is_public_test_value` in `maisecrets/detection/core.py` | [USING.md](USING.md), "Test data that maisecrets leaves alone" | the digest file itself | in the repository: the comment of each line names the vendor documentation. It gives no link. |
| A German company register number | always | no rule reports it | [HOW-IT-WORKS.md](HOW-IT-WORKS.md): it names a company, is public and is no personal data | `beliefs/c1-a-company-register-number-is-no-hit.toml` | no source in the repository yet |
| A public resolver address, and the documentation, private and loopback ranges | always | `maisecrets/detection/value_checks.py`, `_RESOLVER_IPS` and `_public_ip` | [USING.md](USING.md), "Test data that maisecrets leaves alone" | none by name | in the repository for one case: the code comment names RFC 6052 for the NAT64 prefix. No source for the other ranges. |

These values stay text as well, and no vendor statement is needed for them, because they are no credential form: a
hex value after a name that is no credential name (a nonce, a checksum, an etag, a commit id), and a public key, a
certificate and a signing request, which the private-key rule does not read ([HOW-IT-WORKS.md](HOW-IT-WORKS.md)).

## Where the repository decides today

### Group 1, secret

- `mission/M1-a-value-never-reaches-the-model.toml` holds the promise. It defines a value as one that the person
  stored or that a rule finds. It does not say which values are worth protection; this page adds that.
- [HOW-IT-WORKS.md](HOW-IT-WORKS.md) lists the rules. One line there matters for the groups: the signature in the
  query of a presigned URL is masked, and the signature of one signed request in an `Authorization` header stays
  text.

### Group 2, personal data of a person

- [HOW-IT-WORKS.md](HOW-IT-WORKS.md), the item "Personal data after a label or in a fixed form": the forms that the
  rules read in a tool result or a file. A typed prompt takes none of them.
- [KNOWN-GAPS.md](KNOWN-GAPS.md): a name without a label is not detected, unless it is on a term list.
- [KNOWN-GAPS.md](KNOWN-GAPS.md): every e-mail address, phone number with a country code and public IP address
  counts, also your own and your colleagues'.

### Group 3, contact data of an organisation

- The setting `business_addresses` (`maisecrets/settings.py`; the library default is in
  `maisecrets/detection/regions.py`, field `business_addresses`). With `keep`, an address next to a company, office
  or landmark word stays text. With `mask`, it is masked as any address.
- [HOW-IT-WORKS.md](HOW-IT-WORKS.md), in the same item as the personal data forms: after a legal form at the end of
  a company's name, its German postcode and a German VAT ID stay text too. A person's name nearby, an employer
  label, a second address or a blank line keeps the mask. A sole trader has no legal form and stays masked.
- `maisecrets/detection/personal.py` holds the cue lists: legal forms, words for a company or a supplier in several
  languages, words for a provider, an insurer or a bank, and words for an employer or a public place.
- `maisecrets/detection/public_values.py`, `no_person_value`: a toll-free number in the North American form is a
  business line and no person, unless the region `in` is active.
- [USING.md](USING.md), "Test data that maisecrets leaves alone": a system mailbox such as `alerts@` or `noreply@`
  at `.local` or `.internal` stays text; a person's mailbox there is found.
- [KNOWN-GAPS.md](KNOWN-GAPS.md) gives the limits of the company cue: it reads 120 characters of the line, and a
  company name with more than two words is a limit in some forms.

### Group 4, public identifier

See the table above.

### Group 5, example or test fixture

- [USING.md](USING.md), "Test data that maisecrets leaves alone": a password fixture in test code, a value that
  names itself, a placeholder, a default equal to its label or user, mail at the documentation domains, IP addresses
  in the documentation ranges, and a test value that vendor documentation publishes.
- The group holds two kinds. A published value has a source (the digest file). A fixture is a guess from the place:
  a password that a rule finds only by its label, in test code. A token shape and personal data are still found in
  test code.

### Group 6, identifiers of the own user

- [THREAT-MODEL.md](THREAT-MODEL.md), "The person's own login name": the login name of this computer's user stays
  readable in a home path, by design. The client sends the working directory in its own context, outside any hook,
  and a mask would cost a placeholder in most tool calls.
- `maisecrets/detection/personal.py`, the rule `user-in-home-path`: the own user and a service account are left out.
  `maisecrets/detection/core.py`, class `Host`: the scan reads the own user name of the computer; a library caller
  can give the name.
- [KNOWN-GAPS.md](KNOWN-GAPS.md): the own e-mail address, phone number and public IP address are masked as those of
  any person. `allow.txt` takes the own values.

### Group 7, network identifiers

- `maisecrets/detection/value_checks.py`, `_public_ip`: an IP address is a hit only when it is global unicast and no
  public resolver.
- `maisecrets/detection/types.json` has no type for a host name.

### Group 8, special categories

- No type and no rule read the content of such data. `maisecrets/detection/types.json` holds the ID numbers of
  health systems, and `patient:` is a name label ([HOW-IT-WORKS.md](HOW-IT-WORKS.md)). These are findings of group 2.

## Where today's behaviour differs

Each item states two facts of today that a reader can take for one rule. None of them is a promise of a change.

1. **The own user.** The own login name in a home path stays text ([THREAT-MODEL.md](THREAT-MODEL.md), "The person's
   own login name"). The own e-mail address, phone number and public IP address are masked
   ([KNOWN-GAPS.md](KNOWN-GAPS.md), "Every e-mail address, phone number with a country code and public IP counts").
   The docs give the reason for the login name. They give no reason for the difference.
2. **Numbers of an organisation.** A German company register number is not reported, because it names a company
   ([HOW-IT-WORKS.md](HOW-IT-WORKS.md)). The types of group 3 in the table above name a company or an organisation
   too, and each is a type that a finding can carry. A German postcode and a German VAT ID stay text after a legal
   form at the end of a company's name; the docs name no such step for the other types.
3. **A business line.** A toll-free number in the North American form is no person without a cue in the text
   (`maisecrets/detection/public_values.py`). A switchboard number in another form is masked as any phone number.
4. **A role mailbox.** A system mailbox at `.local` or `.internal` stays text ([USING.md](USING.md)). A role mailbox
   on a real domain is masked as any mailbox.
5. **An address without a cue.** With `business_addresses` `keep`, an address stays text only next to a word of the
   cue lists. The address block of an organisation that holds no such word, for example a form with a label for
   the postcode and the city, is masked as the address of a person.
6. **`USERNAME` holds three groups.** The login of another person, the own login and a service account have the
   same form. The rule decides which it is; the type of a finding does not say it.
7. **IP addresses.** The address of a person's device and the address of a server are both global unicast, and both
   are masked. No rule tells them apart.
8. **Special categories.** No rule reads them, and [KNOWN-GAPS.md](KNOWN-GAPS.md) does not name them.
9. **The Twilio Account SID in two places.** [HOW-IT-WORKS.md](HOW-IT-WORKS.md) lists the SID next to its name as a
   form that is found. `maisecrets/detection/public_values.py` drops a SID that stands alone under its own field
   name (#322).
10. **A login in a profile URL.** A login after a `username` key is masked. The same login as the only path part of
    a URL in the same text stays text. Step D of the test above is the planned answer (#333).

## Open points

- A source for each entry of "Public identifiers and their sources" that has none. (#334)
- A test that pins the type table of this page to `maisecrets/detection/types.json`, as
  `tests/test_type_vocabulary.py` pins the type list to the rules. (#335)
- One line in [KNOWN-GAPS.md](KNOWN-GAPS.md) for the special categories, and one for the key id of a SigV4 scope.
  (#336)
- The sentence about the Twilio Account SID in [HOW-IT-WORKS.md](HOW-IT-WORKS.md). (#337)
- The reason for the difference between the own login name and the own mailbox, phone number and IP address, in one
  place. (#338)
- The group of each company number type: which of them a business cue frees, and which it does not. (#339)
