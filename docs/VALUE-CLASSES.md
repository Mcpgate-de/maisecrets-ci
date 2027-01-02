# Value classes

For the reader who must know how this project sorts the kinds of values: which it reads as a secret, which as
personal data, and which as a public identifier. The groups on this page are an editorial reading of the types. They
are no guarantee of the detector: the detector runs rules, and each rule decides by the form of a value and by the
text around it. So a value of a "public" group is masked in some places, and a value of a "personal" group stays
text in others. The sections below give the conditions that were checked, each with its rule.

This page changes no behaviour. A rule, a setting or a doc line that this page names is the source. When this page
and the source differ, the source is right and this page needs a change. The controls are in
[THREAT-MODEL.md](THREAT-MODEL.md), the limits in [KNOWN-GAPS.md](KNOWN-GAPS.md), and the rules in
[HOW-IT-WORKS.md](HOW-IT-WORKS.md).

## The questions of this page

The project asks these questions when it decides how a kind of value must be treated. The code does not run them.

| Question | What the page calls the value |
|---|---|
| A, access: does the value give access or allow an action, alone or with other values in the same text? | a secret (group 1) |
| B, person: can the receiver, or a later reader, name a natural person from the value, with means that are reasonably likely to be used? | personal data (groups 2, 6 and 8) |
| C, public: does the vendor or a statute state that the value is public, or does the vendor state that it authenticates only together with a secret? | a public identifier (group 4a or 4b) |

- The wording of question B follows recital 26 of the GDPR. The page uses it as a measure for its own reading. It
  draws no legal conclusion, and it is no legal advice.
- The questions do not predict a finding. Three examples from the checks below: a bare AWS access key id is a hit
  (rule `aws-access-token`), although the page reads it as group 4b. A name alone in a sentence is no hit, although
  the page reads it as group 2. A publishable key after a `password` label is a hit, although the page reads it as
  group 4a.
- **A label rule reads the place, not the kind.** A value after a credential label (`password=`) is a `SECRET` hit
  of a label rule, whatever the value is: a company register number, a published test card number and a publishable
  key were each a hit there.
- Each place in a text is judged alone today. A rule for an exact repeat of a found value is tracked in #333; it
  does not exist.

## Values you stored, and terms

`mission/M1-a-value-never-reaches-the-model.toml` holds the promise: "A value the person stored, or one a rule finds,
never reaches the AI in clear text." The same file says where the promise ends: "A value with no known shape that is
not stored and on no list; a name without a label; a value a command encodes before it prints it; the output of a
failed command in Claude Code without the mod; a client without hooks (chat, web and mobile apps); an agent that
evades."

A stored value and a term are found by their exact text, not by a group of this page. Three limits apply:

- An exact value on your allow list stays allowed, also when a term list names it ([USING.md](USING.md), "Terms:
  names, case numbers, customer names").
- The allow list takes two kinds of lines: one exact value, and `rule: <id>`, which switches a rule off
  ([ADMIN.md](ADMIN.md), "The allow list"). "not a secret" adds one exact value to it.
- Some copies of a stored value pass, for example some URL-encoded copies ([KNOWN-GAPS.md](KNOWN-GAPS.md)).

## The groups

| # | Group | What the page puts in it | Where the conditions stand |
|---|---|---|---|
| 1 | Secret | a password after its label, a token, a private key, the signature in the query of a presigned URL | [HOW-IT-WORKS.md](HOW-IT-WORKS.md); "What the checks show", group 1 |
| 2 | Personal data of a person | a name after a name label, a mailbox, a phone number, a bank account, an ID number, a birth date | [HOW-IT-WORKS.md](HOW-IT-WORKS.md), "Personal data after a label or in a fixed form"; group 2 below |
| 3 | Contact data of an organisation | the address, a number or a mailbox of a company, an office or a public place | group 3 below |
| 4a | Public identifier | a value that its vendor or a statute states to be public | "Group 4 in two parts" |
| 4b | Identifier that authenticates only with a secret | a value that its vendor does not call public, and that gives no access alone | "Group 4 in two parts" |
| 5 | Example or test fixture | a test value that a vendor publishes; a password fixture in test code | [USING.md](USING.md), "Test data that maisecrets leaves alone"; group 5 below |
| 6 | Identifiers of the own user | the login name of the person who runs the session | [THREAT-MODEL.md](THREAT-MODEL.md), "The person's own login name"; group 6 below |
| 7 | Network identifiers | an IP address | group 7 below |
| 8 | Special categories | health data and the like | group 8 below |

One setting acts on one group: `business_addresses` (`keep`, the default, or `mask`) on the addresses of group 3.
The other settings act across the groups: `regions` selects the country rules, `remote_detector` adds a name service,
and the allow list switches off one exact value or one rule ([ADMIN.md](ADMIN.md)).

## Every type and its reading

`maisecrets/detection/types.json` lists each type that a finding can carry, with a family (`secret` or `pii`) and a
class of the benchmark ([DETECTION.md](DETECTION.md), "The type vocabulary"). The first three columns come from that
file. The last column is the reading of this page; the file does not hold it, and no rule reads it.

- "By the owner" marks a type whose value has the same form for a person and for an organisation.
- `CARD` has the family `pii` in the file, and the page follows the file. A card number also allows a payment.
- `USERNAME` and `IP` have one type for several readings: the login of another person, of the own user or of a
  service account; the address of a person's device or of a server.

| Type | Family | Class | Reading |
|---|---|---|---|
| `ABA_ROUTING_NUMBER` | pii | `pii.bank_account` | 3 organisation |
| `ADDRESS` | pii | `pii.address` | 2 or 3, by the owner |
| `AT_SOCIAL_SECURITY` | pii | `pii.national_id` | 2 person |
| `AT_UID` | pii | `pii.tax_id` | 3 organisation |
| `AU_ABN` | pii | `pii.national_id` | 3 organisation |
| `AU_ACN` | pii | `pii.national_id` | 3 organisation |
| `AU_MEDICARE` | pii | `pii.national_id` | 2 person |
| `AU_TFN` | pii | `pii.national_id` | 2 or 3, by the owner |
| `BIRTH_DATE` | pii | `pii.birth_date` | 2 person |
| `CARD` | pii | `pii.card` | 2 person |
| `CA_POSTAL_CODE` | pii | `pii.address` | 2 or 3, by the owner |
| `CA_SIN` | pii | `pii.national_id` | 2 person |
| `CH_AHV` | pii | `pii.national_id` | 2 person |
| `CH_UID` | pii | `pii.tax_id` | 3 organisation |
| `DE_BSNR` | pii | `pii.national_id` | 3 organisation |
| `DE_FUEHRERSCHEIN` | pii | `pii.national_id` | 2 person |
| `DE_HEALTH_INSURANCE` | pii | `pii.national_id` | 2 person |
| `DE_ID_CARD` | pii | `pii.national_id` | 2 person |
| `DE_KFZ` | pii | `pii.national_id` | 2 or 3, by the owner |
| `DE_LANR` | pii | `pii.national_id` | 2 person |
| `DE_PASSPORT` | pii | `pii.national_id` | 2 person |
| `DE_PLZ` | pii | `pii.national_id` | 2 or 3, by the owner |
| `DE_SOCIAL_SECURITY` | pii | `pii.national_id` | 2 person |
| `DE_TAX_ID` | pii | `pii.tax_id` | 2 person |
| `DE_TAX_NUMBER` | pii | `pii.national_id` | 2 or 3, by the owner |
| `DE_VAT_ID` | pii | `pii.national_id` | 3 organisation |
| `EMAIL` | pii | `pii.email` | 2 or 3, by the owner |
| `ES_NIE` | pii | `pii.national_id` | 2 person |
| `ES_NIF` | pii | `pii.national_id` | 2 person |
| `ES_PASSPORT` | pii | `pii.national_id` | 2 person |
| `FI_PERSONAL_IDENTITY_CODE` | pii | `pii.national_id` | 2 person |
| `IBAN` | pii | `pii.iban` | 2 or 3, by the owner |
| `ID_NUMBER` | pii | `pii.national_id` | 2 person |
| `IN_AADHAAR` | pii | `pii.national_id` | 2 person |
| `IN_GSTIN` | pii | `pii.national_id` | 3 organisation |
| `IN_PAN` | pii | `pii.national_id` | 2 or 3, by the owner |
| `IN_PASSPORT` | pii | `pii.national_id` | 2 person |
| `IN_VEHICLE_REGISTRATION` | pii | `pii.national_id` | 2 or 3, by the owner |
| `IN_VOTER` | pii | `pii.national_id` | 2 person |
| `IP` | pii | `pii.ip` | 2 or 7 |
| `IT_DRIVER_LICENSE` | pii | `pii.national_id` | 2 person |
| `IT_FISCAL_CODE` | pii | `pii.national_id` | 2 person |
| `IT_IDENTITY_CARD` | pii | `pii.national_id` | 2 person |
| `IT_PASSPORT` | pii | `pii.national_id` | 2 person |
| `IT_VAT_CODE` | pii | `pii.national_id` | 3 organisation |
| `KR_BRN` | pii | `pii.national_id` | 3 organisation |
| `KR_DRIVER_LICENSE` | pii | `pii.national_id` | 2 person |
| `KR_FRN` | pii | `pii.national_id` | 2 person |
| `KR_PASSPORT` | pii | `pii.national_id` | 2 person |
| `KR_RRN` | pii | `pii.national_id` | 2 person |
| `MEDICAL_LICENSE` | pii | `pii.national_id` | 2 person |
| `NAME` | pii | `pii.name` | 2 person |
| `NG_NIN` | pii | `pii.national_id` | 2 person |
| `NG_VEHICLE_REGISTRATION` | pii | `pii.national_id` | 2 or 3, by the owner |
| `PHONE` | pii | `pii.phone` | 2 or 3, by the owner |
| `PH_PASSPORT` | pii | `pii.national_id` | 2 person |
| `PH_TIN` | pii | `pii.national_id` | 2 or 3, by the owner |
| `PH_UMID` | pii | `pii.national_id` | 2 person |
| `PL_PESEL` | pii | `pii.national_id` | 2 person |
| `SECRET` | secret | `secret` | 1 secret |
| `SE_ORGANISATIONSNUMMER` | pii | `pii.national_id` | 3 organisation |
| `SE_PERSONNUMMER` | pii | `pii.national_id` | 2 person |
| `SG_NRIC_FIN` | pii | `pii.national_id` | 2 person |
| `SG_UEN` | pii | `pii.national_id` | 3 organisation |
| `TH_TNIN` | pii | `pii.national_id` | 2 person |
| `TR_LICENSE_PLATE` | pii | `pii.national_id` | 2 or 3, by the owner |
| `TR_NATIONAL_ID` | pii | `pii.national_id` | 2 person |
| `UK_DRIVING_LICENCE` | pii | `pii.national_id` | 2 person |
| `UK_NHS` | pii | `pii.national_id` | 2 person |
| `UK_NINO` | pii | `pii.national_id` | 2 person |
| `UK_PASSPORT` | pii | `pii.national_id` | 2 person |
| `UK_VEHICLE_REGISTRATION` | pii | `pii.national_id` | 2 or 3, by the owner |
| `USERNAME` | pii | `pii.username` | 2 or 6 |
| `US_BANK_NUMBER` | pii | `pii.bank_account` | 2 or 3, by the owner |
| `US_DRIVER_LICENSE` | pii | `pii.national_id` | 2 person |
| `US_ITIN` | pii | `pii.national_id` | 2 person |
| `US_MBI` | pii | `pii.national_id` | 2 person |
| `US_NPI` | pii | `pii.national_id` | 2 or 3, by the owner |
| `US_PASSPORT` | pii | `pii.national_id` | 2 person |
| `US_PRESCRIPTION_NUMBER` | pii | `pii.national_id` | 2 person |
| `US_REFERRAL_NUMBER` | pii | `pii.national_id` | 2 person |
| `US_SSN` | pii | `pii.national_id` | 2 person |
| `ZA_COMPANY_REGISTRATION` | pii | `pii.national_id` | 3 organisation |
| `ZA_DRIVER_LICENSE` | pii | `pii.national_id` | 2 person |
| `ZA_ID_NUMBER` | pii | `pii.national_id` | 2 person |
| `ZA_INCOME_TAX_NUMBER` | pii | `pii.tax_id` | 2 or 3, by the owner |
| `ZA_LICENSE_PLATE` | pii | `pii.national_id` | 2 or 3, by the owner |
| `ZA_PASSPORT` | pii | `pii.national_id` | 2 person |
| `ZA_TRAFFIC_REGISTER_NUMBER` | pii | `pii.national_id` | 2 person |
| `ZA_VAT_NUMBER` | pii | `pii.national_id` | 3 organisation |

## Group 4 in two parts

A value is in group 4 for one of two reasons. An entry with neither reason is not in group 4.

- **4a, public identifier.** The vendor or a statute states that the value is public. The source is that statement.
- **4b, identifier that authenticates only with a secret.** The vendor does not call the value public. The project
  reads it as no secret by its own questions: the value gives no access alone (A), and it names no person (B). The
  entry quotes the caution of the vendor and says what the value still reveals.

Group 4 is the reason why a rule leaves some forms as text. It is no promise that the value stays text: each entry
below gives the forms that were checked.

| Kind | Part | Where the code decides | Checked forms |
|---|---|---|---|
| A publishable key (`pk_live_`, `pk_test_`) | 4a | `maisecrets/detection/public_values.py`, `public_identifier`. It drops a `SECRET` hit of the generic key rules only. The name of the value's own field must be made of listed parts alone. | No hit under `STRIPE_PUBLISHABLE_KEY` and `NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY`. A hit under `PUBLISHABLE_KEY` (no provider in the name), `API_KEY` and `password`. A key with no label was no hit: no rule read it. |
| A German company register number | 4a | No rule reports it as its own type (`beliefs/c1-a-company-register-number-is-no-hit.toml`). | No hit in a register field and in a sentence. A `SECRET` hit as the value of `password`. |
| The access key id of an AWS SigV4 credential scope | 4b | `maisecrets/detection/core.py`, the filter `sigv4-scope`, which `maisecrets/detection/registry.py` gives to the rule `aws-access-token` alone. The label `X-Amz-Credential` or `Credential`, then `=` or `%3D`, stands right before the id. The scope follows: date, region, service and `aws4_request`, with `/` or `%2F`, and then the end of the text, white space or one of `& , ; " ' #`. | No hit after `X-Amz-Credential=` in a query, plain and percent-encoded, and after `Credential=` in a header. A hit for the id alone, with a cut scope, with a character right after `aws4_request`, and with a full scope and no label. |
| A Twilio Account SID | 4b | `maisecrets/detection/public_values.py`, `public_identifier`. It drops a hit of the generic key rules and of the rule `twilio-account-sid-labelled`. The SID must be the whole value of a field with a listed name. | No hit under `accountSid` and `TWILIO_ACCOUNT_SID`. A hit next to its name in a sentence (`twilio-account-sid-labelled`), under `api_key` and `password`, and with a colon and more text after it. A SID with no label was no hit. |

The code treats the `pk_` prefix of three more providers as it treats the prefix of Stripe (`_PK_PROVIDERS`). This
page has a source for Stripe only.

### Sources

All pages were read on 2027-01-02. A quote is the text of the page on that day.

- **Publishable key (4a).** Stripe, "API keys", https://docs.stripe.com/keys : "You can use it on the client side and
  expose it publicly, but it supports only limited API operations." The same page says that the key identifies the
  account, and that a publishable key cannot expire.
- **German company register number (4a).** § 9 (1) HGB, https://www.gesetze-im-internet.de/hgb/__9.html : everyone
  may inspect the register for information, by single retrievals. § 37a HGB, § 35a GmbHG and § 80 AktG require the
  register court and the number on business letters; § 5 (1) no. 4 DDG requires the register and the number in the
  provider information of a commercial digital service. The limit: § 40 no. 3 b HRV,
  https://www.gesetze-im-internet.de/hdlregvfg/__40.html , enters a sole trader and the personally liable partners
  of a partnership with family name, first name, date of birth and place of residence. For them the number leads
  to a natural person.
- **AWS access key id (4b).** AWS does not call the access key id public. IAM User Guide, "Manage access keys for
  IAM users", https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html : "You must use both
  the access key ID and secret access key together to authenticate your requests." What the id still reveals: the
  STS operation GetAccessKeyInfo, https://docs.aws.amazon.com/STS/latest/APIReference/API_GetAccessKeyInfo.html ,
  "Returns the account identifier for the specified access key ID." AWS says of account ids,
  https://docs.aws.amazon.com/accounts/latest/reference/manage-acct-identifiers.html , that they "should be used
  and shared carefully" and "are not considered secret, sensitive, or confidential information". The caution for
  the whole URL: the S3 User Guide, https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-presigned-url.html ,
  calls a presigned URL a bearer token. The signature in its query is group 1.
- **Twilio Account SID (4b).** Twilio does not call the Account SID public. "Twilio API requests",
  https://www.twilio.com/docs/usage/requests-to-twilio : "use the Account SID as the HTTP Basic authentication
  username and the Auth Token as the password." The caution: "Secure your Twilio Credentials",
  https://www.twilio.com/docs/usage/secure-credentials , "To secure your Twilio Account SID and Authentication
  token, store them in environment variables." Twilio puts the SID in the group of credentials there.

## What the checks show

Each line is one check with a synthetic value through `Detector.findings`, with the regions `generic`, `de` and
`us`, the label languages `en` and `de`, and the tool channel, unless the line says otherwise. A check is one text.
Another form of the same value can get another result; the rule named in the line is the place to read.

### Group 1, secret

- The signature in the query of a presigned URL is a hit (`presigned-url-signature`). The signature of one signed
  request in an `Authorization` header is no hit ([HOW-IT-WORKS.md](HOW-IT-WORKS.md)).

### Group 2, personal data of a person

- A mailbox is a hit in the tool channel and in a typed prompt (`email`).
- A name after the label `Patient:` is a hit in the tool channel (`name-after-label`) and no hit in a typed prompt.
  A login after a `username` key is a hit in the tool channel (`username-after-label`) and no hit in a typed prompt.
  [HOW-IT-WORKS.md](HOW-IT-WORKS.md), "Personal data after a label or in a fixed form", names the forms that a typed
  prompt does not take.
- A name before a mailbox in angle brackets is a hit (`name-before-email`). A name alone in a sentence is no hit
  (the end of M1 above: "a name without a label").

### Group 3, contact data of an organisation

- An address after an address label is a hit (`address-street-postcode-city`). With a company name that ends in a
  legal form between the label and the address, the street and the postcode stay text with `business_addresses`
  `keep`, and the address is a hit with `mask`. `maisecrets/detection/business.py` applies the setting to the
  company and place words of `maisecrets/detection/personal.py`; the plugin default is in `maisecrets/home.py`, the
  library default in `maisecrets/detection/regions.py`.
- `maisecrets/detection/company_numbers.py`, `COMPANY_NUMBER_TYPES`: two types follow that company decision,
  `DE_PLZ` and `DE_VAT_ID`. The postcode must lie inside the company's address. The VAT ID must follow the address
  with only separators, the country and a VAT label between. A person's name near the legal form keeps both
  masked. A German VAT ID right after such an address stayed
  text; after a VAT word alone it was a hit.
- A field with a postcode and a city, with no street, is a `DE_PLZ` hit (`de-plz`), also when the line before it
  names a company with a legal form.
- A street line alone, and a company name with its address and no address label, were no hit: no address rule read
  these forms.
- After a phone word, a toll-free number in the North American form is no hit; with the region `in` active it is a
  hit (`phone-us-national`). A number with another area code in the same form is a hit
  (`maisecrets/detection/public_values.py`, `no_person_value`).
- At an ordinary domain, `sales@`, `info@` and `support@` are hits (`email`); `noreply@` and `root@` are no hits.
  At a `.local` domain, `alerts@` is no hit and a mailbox with a person's name is a hit.

### Group 5, example or test fixture

- A test card number that a vendor documents is no hit after a card label. The same digits as the value of
  `password` are a `SECRET` hit. `maisecrets/detection/rules/public_test_values.txt` holds a digest, the type and a
  source description per line; the file is run-time data. `tests/test_public_benchmark_gaps.py`,
  `PublicTestValueTests`, tests the format, the type scope and the use as a credential.
- [USING.md](USING.md), "Test data that maisecrets leaves alone", lists the other forms, with their conditions. This
  page did not check them.

### Group 6, identifiers of the own user

- The rule `user-in-home-path` gives no finding for the own login name (the `Host` of the detector,
  `maisecrets/detection/core.py`) and none for `runner`. It gives a `USERNAME` finding for another login in the
  same path form.
- [THREAT-MODEL.md](THREAT-MODEL.md), "The person's own login name", gives the reason: a mask in tool results would
  not hide the name when the working directory is under the home folder, because the client sends the working
  directory in its own context, and it would cost a placeholder in most tool calls when most paths hold the name.
- The rules read the own user name in this one place. The own mailbox, phone number and public IP address are hits
  by their form, as those of any person ([KNOWN-GAPS.md](KNOWN-GAPS.md), "Every e-mail address, phone number with
  a country code and public IP counts").

### Group 7, network identifiers

- `maisecrets/detection/value_checks.py`, `_public_ip`: an IP address is a hit when it is global unicast and not in
  `_RESOLVER_IPS`, a fixed list of resolver addresses. For a 6to4, a Teredo and a NAT64 address, the IPv4 address
  inside decides. Tests: `tests/test_detect_rules.py`, `test_public_ip` and
  `test_an_ipv4_inside_a_teredo_or_nat64_address_decides`.
- A resolver address of the list, a private, a documentation and a loopback address were no hit. A public resolver
  address that is not in the list, and another public address, were hits (`ip#2`).
- The address of a person's device and the address of a server have the same form. `_public_ip` does not tell
  them apart.
- `maisecrets/detection/types.json` has no type for a host name.

### Group 8, special categories

- `maisecrets/detection/types.json` has no type for the content of health data and the like. It has types for ID
  numbers of health systems, and `Patient:` is a name label (group 2 above). [KNOWN-GAPS.md](KNOWN-GAPS.md) does not
  name this limit.

## Facts that look like one rule

Each item states facts of today that a reader can take for one rule. None of them is a promise of a change.

1. **The own user.** The own login name in a home path is no finding. The own mailbox, phone number and public IP
   address are hits by their form. [THREAT-MODEL.md](THREAT-MODEL.md) gives the reason for the login name; no page
   puts the two facts side by side.
2. **Numbers of an organisation.** A German company register number has no type. Other numbers of a company or an
   organisation have one (the rows "3 organisation" of the type table). `DE_PLZ` and `DE_VAT_ID` are the two types
   that follow the company decision of the address rules.
3. **A business line.** A toll-free number in the North American form is no hit without a word for a company in the
   text. No other phone form has such a check in `no_person_value`.
4. **A role mailbox.** `noreply@` and `root@` at an ordinary domain are no hits; `sales@`, `info@` and `support@`
   are.
5. **A company's postcode.** Inside a company's address after an address label, the postcode stays text with
   `keep`. In a field of its own, it is a hit.
6. **The Twilio Account SID.** Next to its name in a sentence it is a hit, as [HOW-IT-WORKS.md](HOW-IT-WORKS.md)
   says. As the whole value of a field named `accountSid` it is no hit (#322). HOW-IT-WORKS.md does not name the
   second form.
7. **A login in a URL.** A login after a `username` key is a hit in the tool channel. The same login as the only
   path part of an `https` URL in the same text is no hit.

## Open points

- A source for the `pk_` prefix of the providers other than Stripe, and a read of the two Twilio help-centre
  articles on the Account SID, which this page could not read. (#334)
- A test that pins the type table of this page to `maisecrets/detection/types.json`, as
  `tests/test_type_vocabulary.py` pins the type list to the rules. (#335)
- One line in [KNOWN-GAPS.md](KNOWN-GAPS.md) for the special categories, and one for the key id of a SigV4 scope.
  (#336)
- The second form of the Twilio Account SID in [HOW-IT-WORKS.md](HOW-IT-WORKS.md). (#337)
- The own login name and the own mailbox, phone number and IP address, with the reason, in one place. (#338)
- The group of each company number type: which of them a company's address frees, and which it does not. (#339)
- The repeat of a found value in the same text. (#333)
