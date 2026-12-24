# Identifiers

Detect emails, phone numbers, IBANs, national personal IDs, and labelled ID numbers in plain text with unified UTF-16 spans.

Import from `@laros/celo/identifiers`. All detectors return `IdentifierHit` objects carrying normalized canonical keys suitable for session-consistent masking.

```ts
import { findIdentifiers, openPersonalIdValidators, phoneKey } from '@laros/celo/identifiers'

await openPersonalIdValidators('ES')
const hits = findIdentifiers('Call +34 612 345 678 or write ops@example.com', 'ES')
console.log(hits)
console.log(phoneKey('612 345 678', 'ES')) // '34612345678'
```

## Detectors

| Detector | `kind` | `ruleId` | Backing standard / library | Canonical `key` |
| --- | --- | --- | --- | --- |
| IBAN | `'IBAN'` | `'iban'` | `ibantools` (`countrySpecs`, `isValidIBAN`) | Compact upper-case IBAN (no whitespace) |
| Phone | `'Phone'` | `'phone'` | `libphonenumber-js/min` (`findPhoneNumbersInText`) | E.164 digits only (no `+`, punctuation, or whitespace) |
| Personal ID | `'ID'` | `'personal-id'` | `stdnum/<country>` validators (after `openPersonalIdValidators`) | Compact upper-case ID (whitespace and `-` removed) |
| Email | `'Email'` | `'email'` | Built-in RFC-style parser (Unicode local/domain chars) | Lower-case email address |
| Labelled ID | `'ID'` | `'labelled-id'` | Built-in labels (`passport`, `pasaporte`, `passaport`, `passeport`, `DNI`, `NIE`, `NIF`, `ID no.`, `ID number`, `ID card`, `national ID`) | Compact upper-case value (5–20 chars, at least 2 digits) |

## Phone false-positive guards

Before calling `libphonenumber-js/min`, `findIdentifiers` blanks out IPv4 addresses and decimal numbers (such as `192.168.1.10` or `1234.5678`) with equal-length whitespace so offsets stay intact. Candidate matches must also pass `isValid()` and must not sit immediately adjacent to letters or digits.

## Email guard around URL credentials

Emails are skipped when the `@` belongs to a `scheme://user:password@host` URL, preventing conflict with URL-password detection in `@laros/celo/secrets`.

## Lazy personal ID loading

Personal ID validators are too large to bundle eagerly. Call `await openPersonalIdValidators(phoneRegion)` once per ISO country code before calling synchronous `findIdentifiers(text, phoneRegion)`.

- `PERSON_VALIDATOR_NAMES` maps over 90 ISO 3166-1 alpha-2 country codes to their `stdnum` validator export names (for example `ES: ['dni', 'nie']`, `US: ['ssn']`, `GB: ['nino', 'utr']`, `FR: ['nif', 'nir']`, `DE: ['idnr', 'svnr']`).
- Calling `openPersonalIdValidators` multiple times for the same country reuses the in-flight promise or cached validator array.
- If a country code is absent from `PERSON_VALIDATOR_NAMES`, it caches an empty list and produces no personal-ID hits (labelled IDs still run).

## Exports

| Export | Description |
| --- | --- |
| `findIdentifiers(text, phoneRegion)` | Runs IBAN, phone, cached personal-ID, email, and labelled-ID detectors synchronously and returns `IdentifierHit[]`. |
| `openPersonalIdValidators(phoneRegion)` | Lazily imports and caches `stdnum/<country>` validators for the given country code. |
| `PERSON_VALIDATOR_NAMES` | Readonly map of ISO country codes to `stdnum` validator names. |
| `phoneKey(text, phoneRegion)` | Returns canonical E.164 digits for `text` parsed in `phoneRegion`, falling back to raw digits. |
| `IdentifierHit` | `{ start: number; end: number; kind: 'IBAN' \| 'Phone' \| 'ID' \| 'Email'; key: string; ruleId: string }`. |
