# Secrets & Views

Detect vendor credentials using the vendored 221-rule gitleaks table, run built-in format detectors, and normalize text safely with `toMatchingView`.

Import from `@laros/celo/secrets`. Every offset returned by this module is a UTF-16 code-unit span (`start` inclusive, `end` exclusive) into the original input string.

## Vendored 221-rule gitleaks table

The table converts `src/secrets/gitleaks.toml` (221 MIT-licensed rules) into `src/secrets/rules.ts`. `openCredentialTable()` compiles every rule and allowlist lazily once and caches the result.

If any pattern fails to compile, `openCredentialTable()` throws `CredentialRulesInvalid` listing every failing rule ID. Rules are never silently skipped.

### Vendor-table scanners

| Function | Rules run | Inline `gitleaks:allow` | Path allowlists | Return type |
| --- | --- | --- | --- | --- |
| `findVendorCredentialRules(text)` | All 221 rules | Ignored | Ignored | `RepoVendorSecret[]` (`{ start, end, ruleId }`) |
| `findVendorCredentials(text)` | All 221 rules | Ignored | Ignored | `CredentialHit[]` (`{ start, end, kind: 'credential' }`) |
| `findRepoVendorSecrets(text, filePath?)` | 219 rules (skips `generic-api-key`, `curl-auth-user`) | Honored | Honored (and skips `rules.ts` / `gitleaks.toml`) | `RepoVendorSecret[]` |

All three scanners run in a single pass over `toMatchingView(text)` and map spans back to the original string.

### Entropy and allowlists

Each rule may define:

- `keywords`: case-insensitive substring prefilter checked against `text.toLowerCase()`.
- `secretGroup`: capture group containing the secret value (defaults to the first non-empty group, or the whole match).
- `entropy`: minimum Shannon entropy threshold computed using gitleaks' formula (each character's count divided by UTF-8 byte length; a candidate passes only when `entropy > rule.entropy`).
- `allowlists`: rule-level and global allowlists matching `paths`, `regexes` (targeted at `secret`, `match`, or `line`), and case-insensitive `stopwords`. When `and` is `false`, any match suppresses the finding; when `and` is `true`, every non-empty condition in that allowlist must match.

## Built-in format detectors

`findCredentials(text)` detects secret shapes independent of the gitleaks table:

- Prefix tokens (`sk-...`, `pk-...`, `rk-...`, 32-hex `key-...`)
- PEM private key blocks and headers (`-----BEGIN ... PRIVATE KEY-----`)
- `Bearer` tokens and `Authorization:` header values (RFC 9110 § 11.6.2)
- Three-part JWTs starting with `eyJ` (RFC 7519 § 3)
- URL passwords in `scheme://user:password@host` (RFC 3986 § 3.2.1; sets `named: true`)
- Named secret assignments (`password`, `passwd`, `pwd`, `passphrase`, `contraseña`, `contrasenya`, `secret`, `token`, `api_key`, `private_key`, including glued forms like `pgpassword` or `awssecretaccesskey`; sets `named: true`)
- Luhn-valid payment card numbers of 13–19 digits (grouped or ungrouped, starting with `2`–`6` or in groups of four)

## Matching views

`toMatchingView(text)` prepares text for regex scanning without losing exact original positions:

- Splits non-ASCII input into grapheme clusters via `unicode-segmenter/grapheme`.
- Strips `Default_Ignorable_Code_Point` characters so zero-width joiners or invisible fillers cannot break tokens.
- Applies `NFKC` normalization to each cluster individually, except ordinal indicators `º` and `ª`, which stay as written (NFKC would turn `1º` into `1o`).
- Returns `{ text, toOriginal(stretch), onClusterEdge(stretch) }` so callers map folded spans back to whole original grapheme clusters.
- Pure ASCII input takes a fast identity path with no allocations.

## Exports

| Export | Signature / Shape |
| --- | --- |
| `openCredentialTable()` | Compiles and caches the vendored rule table; throws `CredentialRulesInvalid` on invalid regexes. |
| `CredentialRulesInvalid` | `Error` subclass naming every rule ID that failed to compile. |
| `findVendorCredentialRules(text)` | `RepoVendorSecret[]` across all 221 rules. |
| `findVendorCredentials(text)` | `CredentialHit[]` across all 221 rules. |
| `findRepoVendorSecrets(text, filePath?)` | `RepoVendorSecret[]` across the 219 concrete vendor rules with allowlist support. |
| `findCredentials(text)` | `CredentialHit[]` for built-in credential formats and Luhn cards. |
| `toMatchingView(text)` | `MatchingView` (`{ text, toOriginal, onClusterEdge }`). |
| `luhn(digits)` | Returns `true` when a digit string passes the Luhn check. |
| `allMatches(pattern, text)` | Returns `[...text.matchAll(pattern)]`. |
| `compact(text)` | Strips whitespace and hyphens and upper-cases the result. |
| `contains(a, b)` | Returns `true` when stretch `a` fully contains stretch `b`. |
| `ALNUM_BEFORE` / `ALNUM_AFTER` | Lookbehind/lookahead boundary strings `(?<![\p{L}\p{N}])` and `(?![\p{L}\p{N}])`. |
| `CredentialHit` | `{ start: number; end: number; kind: 'credential'; named?: true }`. |
| `RepoVendorSecret` | `{ start: number; end: number; ruleId: string }`. |
| `MatchingView` / `Stretch` | Matching view contract and `{ start: number; end: number }`. |
