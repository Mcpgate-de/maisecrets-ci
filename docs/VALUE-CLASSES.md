# Value classes

For the reader who wants the words that this project uses for the kinds of values, and the places in the code
that decide about them. This page names groups and points to the code. It states no behaviour: it does not say
what maisecrets masks. [HOW-IT-WORKS.md](HOW-IT-WORKS.md) is the source for behaviour,
[THREAT-MODEL.md](THREAT-MODEL.md) for the controls, and [KNOWN-GAPS.md](KNOWN-GAPS.md) for the limits.

The groups are an editorial reading of this page. The detector does not know them, and a group does not predict a
mask: the detector runs rules, and the rules are the place to read.

## The questions of this page

The page sorts a kind of value with these questions. They are a choice of this page. The detector does not run
them.

| Question | What the page calls the value |
|---|---|
| A, access: does the value give access or allow an action, alone or with other values in the same text? | a secret (group 1) |
| B, person: can the receiver, or a later reader, name a natural person from the value, with means that are reasonably likely to be used? | personal data (groups 2, 6 and 8) |
| C, public: does the vendor or a statute state that the value is public, or does the page read the vendor's authentication method as one where the value acts only together with a secret? | a public identifier (group 4a or 4b) |
| D, repeat: one reading for a value and for its copies in one text | an idea for later work; the page does not describe the handling of copies |

- The wording of question B follows recital 26 of the GDPR. The page borrows the wording. It draws no legal
  conclusion, and it is no legal advice.
- One value can get a yes to more than one question. The page gives no order for that case.

## The groups

| # | Group | What the word means on this page | Kinds the page puts in it |
|---|---|---|---|
| 1 | Secret | a value with a yes to question A | a password, a token, a private key, the signature of a signed URL |
| 2 | Personal data of a person | a value with a yes to question B | a name, a mailbox, a phone number, a bank account, an ID number, a birth date |
| 3 | Contact data of an organisation | a value of the forms of group 2 that belongs to a company, an office or a public place | an address, a company number, a switchboard number, a role mailbox |
| 4a | Public identifier | a value that its vendor or a statute states to be public | see "Group 4 in two parts" |
| 4b | Identifier that acts only with a secret | a value that its vendor does not call public; the page reads the vendor's authentication method as one where the value acts only together with a secret | see "Group 4 in two parts" |
| 5 | Example or test fixture | a value that a vendor publishes for tests, or a value of test code | a documented test card number, a password of a test |
| 6 | Identifiers of the own user | a value of the forms of group 2 that belongs to the person who runs the session | the login name, the mailbox |
| 7 | Network identifiers | a value that names a machine on a network | an IP address, a host name |
| 8 | Special categories | content about health and the like | a diagnosis |

## Every type and its reading

`maisecrets/detection/types.json` lists each type that a finding can carry, with a family (`secret` or `pii`) and a
class of the benchmark ([DETECTION.md](DETECTION.md), "The type vocabulary"). The first three columns come from that
file. The last column is the reading of this page; the file does not hold it, and no rule reads it.

- "By the owner" marks a type that a person and an organisation can both hold, and a type for which the page is
  not sure that only a natural person holds it. A sole trader, a freelancer and a practice of one doctor hold
  business numbers too.
- `CARD` has the family `pii` in the file, and the page follows the file.
- `USERNAME` and `IP` have one type for several readings.
- The file has no type for a host name and none for the content of group 8.

| Type | Family | Class | Reading |
|---|---|---|---|
| `ABA_ROUTING_NUMBER` | pii | `pii.bank_account` | 3 organisation (it names the bank, not the account holder) |
| `ADDRESS` | pii | `pii.address` | 2 or 3, by the owner |
| `AT_SOCIAL_SECURITY` | pii | `pii.national_id` | 2 person |
| `AT_UID` | pii | `pii.tax_id` | 2 or 3, by the owner |
| `AU_ABN` | pii | `pii.national_id` | 2 or 3, by the owner |
| `AU_ACN` | pii | `pii.national_id` | 3 organisation |
| `AU_MEDICARE` | pii | `pii.national_id` | 2 person |
| `AU_TFN` | pii | `pii.national_id` | 2 or 3, by the owner |
| `BIRTH_DATE` | pii | `pii.birth_date` | 2 person |
| `CARD` | pii | `pii.card` | 2 or 3, by the owner |
| `CA_POSTAL_CODE` | pii | `pii.address` | 2 or 3, by the owner |
| `CA_SIN` | pii | `pii.national_id` | 2 person |
| `CH_AHV` | pii | `pii.national_id` | 2 person |
| `CH_UID` | pii | `pii.tax_id` | 2 or 3, by the owner |
| `DE_BSNR` | pii | `pii.national_id` | 2 or 3, by the owner |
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
| `DE_VAT_ID` | pii | `pii.national_id` | 2 or 3, by the owner |
| `EMAIL` | pii | `pii.email` | 2 or 3, by the owner |
| `ES_NIE` | pii | `pii.national_id` | 2 person |
| `ES_NIF` | pii | `pii.national_id` | 2 or 3, by the owner |
| `ES_PASSPORT` | pii | `pii.national_id` | 2 person |
| `FI_PERSONAL_IDENTITY_CODE` | pii | `pii.national_id` | 2 person |
| `IBAN` | pii | `pii.iban` | 2 or 3, by the owner |
| `ID_NUMBER` | pii | `pii.national_id` | 2 or 3, by the owner |
| `IN_AADHAAR` | pii | `pii.national_id` | 2 person |
| `IN_GSTIN` | pii | `pii.national_id` | 2 or 3, by the owner |
| `IN_PAN` | pii | `pii.national_id` | 2 or 3, by the owner |
| `IN_PASSPORT` | pii | `pii.national_id` | 2 person |
| `IN_VEHICLE_REGISTRATION` | pii | `pii.national_id` | 2 or 3, by the owner |
| `IN_VOTER` | pii | `pii.national_id` | 2 person |
| `IP` | pii | `pii.ip` | 7, and 2 where the address links to a natural person |
| `IT_DRIVER_LICENSE` | pii | `pii.national_id` | 2 person |
| `IT_FISCAL_CODE` | pii | `pii.national_id` | 2 or 3, by the owner |
| `IT_IDENTITY_CARD` | pii | `pii.national_id` | 2 person |
| `IT_PASSPORT` | pii | `pii.national_id` | 2 person |
| `IT_VAT_CODE` | pii | `pii.national_id` | 2 or 3, by the owner |
| `KR_BRN` | pii | `pii.national_id` | 2 or 3, by the owner |
| `KR_DRIVER_LICENSE` | pii | `pii.national_id` | 2 person |
| `KR_FRN` | pii | `pii.national_id` | 2 person |
| `KR_PASSPORT` | pii | `pii.national_id` | 2 person |
| `KR_RRN` | pii | `pii.national_id` | 2 person |
| `MEDICAL_LICENSE` | pii | `pii.national_id` | 2 or 3, by the owner |
| `NAME` | pii | `pii.name` | 2 person |
| `NG_NIN` | pii | `pii.national_id` | 2 person |
| `NG_VEHICLE_REGISTRATION` | pii | `pii.national_id` | 2 or 3, by the owner |
| `PHONE` | pii | `pii.phone` | 2 or 3, by the owner |
| `PH_PASSPORT` | pii | `pii.national_id` | 2 person |
| `PH_TIN` | pii | `pii.national_id` | 2 or 3, by the owner |
| `PH_UMID` | pii | `pii.national_id` | 2 person |
| `PL_PESEL` | pii | `pii.national_id` | 2 person |
| `SECRET` | secret | `secret` | 1 secret |
| `SE_ORGANISATIONSNUMMER` | pii | `pii.national_id` | 2 or 3, by the owner |
| `SE_PERSONNUMMER` | pii | `pii.national_id` | 2 person |
| `SG_NRIC_FIN` | pii | `pii.national_id` | 2 person |
| `SG_UEN` | pii | `pii.national_id` | 2 or 3, by the owner |
| `TH_TNIN` | pii | `pii.national_id` | 2 person |
| `TR_LICENSE_PLATE` | pii | `pii.national_id` | 2 or 3, by the owner |
| `TR_NATIONAL_ID` | pii | `pii.national_id` | 2 person |
| `UK_DRIVING_LICENCE` | pii | `pii.national_id` | 2 person |
| `UK_NHS` | pii | `pii.national_id` | 2 person |
| `UK_NINO` | pii | `pii.national_id` | 2 person |
| `UK_PASSPORT` | pii | `pii.national_id` | 2 person |
| `UK_VEHICLE_REGISTRATION` | pii | `pii.national_id` | 2 or 3, by the owner |
| `USERNAME` | pii | `pii.username` | 2, 3 or 6, by the owner |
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
| `ZA_VAT_NUMBER` | pii | `pii.national_id` | 2 or 3, by the owner |

## Group 4 in two parts

The page puts a kind of value in group 4 for one of two reasons. An entry with neither reason is not in group 4.

- **4a, public identifier.** The vendor or a statute states that the value is public. The source is that statement.
- **4b, identifier that acts only with a secret.** The vendor does not call the value public. The page reads the
  authentication method that the vendor describes as one where the value acts only together with a secret. That
  is the reading of this page for that method, not a statement of the vendor, and it is the page's answer to
  question A. The entry quotes the method, the caution of the vendor and the vendor's text on what the value
  reveals. For question B the page has no source.

Group 4 is a reading of this page, with its sources. It says nothing about a rule.

| Kind | Part |
|---|---|
| A Stripe publishable key (`pk_live_`, `pk_test_`) | 4a |
| A German company register number | 4a |
| The access key id of an AWS credential | 4b |
| A Twilio Account SID | 4b |

The code accepts a `pk_live_` or `pk_test_` key under the key name of more than one provider (`_PK_PROVIDERS`).
This page has a source for Stripe only.

### Sources

Each entry gives the page, its address and the day of the read. A quote is the text of the page on that day. The
repository cannot check a quote; the day of the read is the reference.

- **Publishable key (4a).** Stripe, "API keys", https://docs.stripe.com/keys , read on 2027-01-02: "You can use it
  on the client side and expose it publicly, but it supports only limited API operations." The same page, same
  read: "Publishable keys aren’t sensitive, so we show them by default."
- **German company register number (4a).** The page reads the statutes below as the statement that the number is
  public. That is the reading of this page, with the quotes it rests on; it is no legal advice. Read on 2027-01-02
  at https://www.gesetze-im-internet.de :
  - § 9 (1) HGB, https://www.gesetze-im-internet.de/hgb/__9.html : "Die Einsichtnahme in das Handelsregister sowie
    in die zum Handelsregister eingereichten Dokumente ist jedem zu Informationszwecken durch einzelne Abrufe
    gestattet."
  - § 37a (1) HGB, https://www.gesetze-im-internet.de/hgb/__37a.html , on business letters: "das Registergericht
    und die Nummer, unter der die Firma in das Handelsregister eingetragen ist, angegeben werden."
  - § 40 no. 3 b HRV, https://www.gesetze-im-internet.de/hdlregvfg/__40.html , on the entry of a sole trader and
    of personally liable partners: "jeweils mit Familiennamen, Vornamen, Geburtsdatum und Wohnort". This is the
    caution for the entry.
  - Not verified by fetch: the text of the act of 2021 on the digitalisation of company law (DiRUG).
- **AWS access key id (4b).** The pages read do not call the access key id public. Read on 2027-01-02:
  - IAM User Guide, "Manage access keys for IAM users",
    https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html : "You must use both the access
    key ID and secret access key together to authenticate your requests."
  - What the id reveals: STS API Reference, GetAccessKeyInfo,
    https://docs.aws.amazon.com/STS/latest/APIReference/API_GetAccessKeyInfo.html : "Returns the account identifier
    for the specified access key ID."
  - On account ids: "View AWS account identifiers",
    https://docs.aws.amazon.com/accounts/latest/reference/manage-acct-identifiers.html : "While account IDs, like
    any identifying information, should be used and shared carefully, they are not considered secret, sensitive, or
    confidential information."
  - The caution for the key pair: the IAM page above: "save the access key ID and secret access key in a secure
    location."
  - Context on the whole signed URL, not on the key id: Amazon S3 User Guide, "Download and upload objects with
    presigned URLs", https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-presigned-url.html : "In essence,
    presigned URLs are bearer tokens that grant access to those who possess them."
  - Not verified by fetch: the page of the Amazon S3 API Reference on a signature in a query string.
- **Twilio Account SID (4b).** The pages read do not call the Account SID public. Read on 2027-01-02:
  - "Twilio API requests", https://www.twilio.com/docs/usage/requests-to-twilio : "use the Account SID as the HTTP
    Basic authentication username and the Auth Token as the password."
  - What the SID reveals: "REST API: Accounts", https://www.twilio.com/docs/iam/api/account , property `sid`:
    "A 34 character string that uniquely identifies this resource."
  - The caution: "Secure your Twilio Credentials", https://www.twilio.com/docs/usage/secure-credentials : "To secure
    your Twilio Account SID and Authentication token, store them in environment variables."
  - Not verified by fetch: the two articles of the Twilio Help Center on the Account SID and on the Auth Token.

## Where the code decides

Files and symbols, with the topic of each. For what each one does, read the code and
[HOW-IT-WORKS.md](HOW-IT-WORKS.md).

- `maisecrets/detection/types.json`: the types, with family and class. `tests/test_type_vocabulary.py`: its test.
- `mission/M1-a-value-never-reaches-the-model.toml`: the promise on values, and its end.
- [THREAT-MODEL.md](THREAT-MODEL.md), control C2, and [KNOWN-GAPS.md](KNOWN-GAPS.md): stored values and terms.
- `maisecrets/detection/public_values.py`, `public_identifier` and `_PK_PROVIDERS`: publishable keys and the Twilio
  Account SID.
- `maisecrets/detection/public_values.py`, `no_person_value`: toll-free North American phone numbers, and bank numbers
  that are a run of digits.
- `maisecrets/detection/core.py`, `_SIGV4_SCOPE_RE`, and the filter `sigv4-scope` in
  `maisecrets/detection/registry.py`: the key id of an AWS credential scope.
- `maisecrets/detection/own_rules.py`, the rule `presigned-url-signature`: AWS and Google signatures in the query of a
  signed URL.
- `maisecrets/detection/core.py`, `is_public_test_value`, and `maisecrets/detection/rules/public_test_values.txt`:
  published test values.
- `maisecrets/detection/core.py`, `is_fixture`: values of test code.
- `maisecrets/detection/business.py`, and `_BUSINESS_RE` in `maisecrets/detection/personal.py`: company and place
  words near an address.
- The setting `business_addresses`: `maisecrets/settings.py`, `maisecrets/home.py` and
  `maisecrets/detection/regions.py`. [ADMIN.md](ADMIN.md) describes the settings and the allow list.
- `maisecrets/detection/company_numbers.py`, `COMPANY_NUMBER_TYPES`: the German postcode (`DE_PLZ`) and VAT ID
  (`DE_VAT_ID`) of a company next to its address.
- `maisecrets/detection/personal.py`, the rule `user-in-home-path` and `_service_user`: login names in a home path.
  [THREAT-MODEL.md](THREAT-MODEL.md), the item "The person's own login name": the own login name.
- `maisecrets/detection/value_checks.py`, `_public_ip` and `_RESOLVER_IPS`: IP addresses.
- `maisecrets/redaction.py`, `redact`: the redaction of a text in the plugin.

Questions on these groups go to the issue tracker of the project.
