# Standards & Limits

Standards followed by `@laros/celo`, runtime-free dependency guarantees, third-party attribution, and known limits.

## Standards

| Area | Standard / Library | Notes |
| --- | --- | --- |
| Grapheme clusters | Unicode UAX #29 (`unicode-segmenter/grapheme`) | Non-ASCII strings are segmented before normalization and masking so surrogate pairs and combining marks are never split. |
| Normalization | Unicode NFKC + `Default_Ignorable_Code_Point` | Applied per grapheme cluster in `toMatchingView`. Ordinal indicators `º` and `ª` stay unchanged so `1º` is not folded to `1o`. |
| IBAN | ISO 13616 (`ibantools` 4.5.4) | Uses `countrySpecs` length lookup and `isValidIBAN` checksum verification. |
| Phone numbers | E.164 (`libphonenumber-js/min` 1.13.17) | Validates candidate numbers in `phoneRegion` after blanking IPv4 and decimal spans. Canonical key contains E.164 digits only. |
| Personal IDs | Country checksums (`stdnum` 1.17.5) | Lazy per-country import via `openPersonalIdValidators(country)`. |
| Card checksum | ISO/IEC 7812 Luhn | Applied to 13–19 digit runs starting with `2`–`6` or grouped in fours. |
| HTTP auth & JWT | RFC 9110 § 11.6.2, RFC 7519 § 3, RFC 3986 § 3.2.1 | Covers `Authorization` headers, three-part `eyJ` JWTs, and `scheme://user:password@host` URL passwords. |
| Hashing | FIPS 180-4 SHA-256 | Pure-JS synchronous `sha256Hex` with zero `node:crypto` or Web Crypto calls. |

## Vendor rules & attribution

`@laros/celo` bundles 221 secret-detection rules converted from `src/secrets/gitleaks.toml` into `src/secrets/rules.ts`.

- **gitleaks** — MIT License, Copyright (c) 2019 Zachary Rice. Full license text is shipped at `src/secrets/LICENSE`.
- **Rule split:** `findVendorCredentials` and `findVendorCredentialRules` execute all 221 rules. `findRepoVendorSecrets` and `@laros/celo/ci` skip the two generic heuristics (`generic-api-key` and `curl-auth-user`) and run the 219 concrete vendor rules plus fast prefix patterns.

## Runtime-free guarantees

All library subpaths (`.`, `./secrets`, `./identifiers`, `./mask`, `./ci`) declare `"sideEffects": false` and import zero `node:*`, `bun:*`, or DOM APIs. Their only runtime dependencies are four MIT-licensed packages:

- `ibantools`
- `libphonenumber-js`
- `stdnum`
- `unicode-segmenter`

Only `@laros/celo/cli` imports Node built-ins (`node:child_process`, `node:fs`, `node:path`, `node:url`), and its `package.json` export omits `"default"`.

## Known limits

- **Same-span tie-break on `generic-api-key`:** when `mask()` runs both built-in format detectors and all 221 vendor rules on the same span, `resolveOverlaps` breaks equal-rank, equal-length, equal-start ties by lexicographically smaller `ruleId`. As a result, a rule such as `generic-api-key` can outrank a longer-alphabet rule ID (for example `named-secret`) on the exact same span.
- **Lazy personal IDs:** `findIdentifiers(text, country)` returns no `stdnum` personal-ID matches until `await openPersonalIdValidators(country)` has completed for that country.
- **Fast-pattern allowlist:** in `@laros/celo/ci`, inline `gitleaks:allow` suppresses fast prefix matches on that line and vendor rules in `findRepoVendorSecrets`, but does not bypass `forbidden-filename`.
- **Binary detection:** `scanFiles` checks for a NUL byte within the first 8,000 UTF-16 code units; the CLI checks the first 8,000 raw bytes.
- **Unified diff scope:** `scanUnifiedDiff` inspects added lines (`+`) only. Existing secrets in unchanged context lines or deleted lines (`-`) are not reported.
- **Preview length:** `CeloCiFinding.preview` is truncated to 160 characters after masking.
