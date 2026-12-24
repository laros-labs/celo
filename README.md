# @laros/celo

[laros.systems/celo](https://laros.systems/celo/) · [GitHub](https://github.com/laros-labs/celo) · [npm](https://www.npmjs.com/package/@laros/celo)

Celo detects secrets, structured identifiers, and forbidden filenames in plain text and git diffs, and masks matched spans without splitting grapheme clusters. Use it when your app sends text to logs or external APIs, or when your CI pipeline needs deterministic secret hygiene with masked-only findings.

Suppose a user pastes a zero-width-split API token alongside an emoji and an email address into a support note. A naive regex misses the invisible separator, cuts a surrogate pair in half, or leaks the raw secret into its own warning log. Celo folds each grapheme cluster independently before matching, resolves overlaps with a strict total order, and emits masked previews and SHA-256 fingerprints.

```bash
npm install @laros/celo
```

```ts
import { mask } from '@laros/celo/mask'

const token = 'sk-ant-' + 'demo'.repeat(6)
const result = mask(`Contact ops@example.com with ${token}`)

console.log(result.maskedText)
// Contact [REDACTED:email] with [REDACTED:anthropic-api-key]
```

## Why use Celo?

If you only need to scan a local git repository on your laptop, `gitleaks` already does that well as a standalone Go binary. Celo builds on the MIT-licensed gitleaks rule table and standard format validators for TypeScript apps and CI runners that need **in-memory scanning, grapheme-safe masking, structured identifier detection, and zero runtime globals**.

| If you need to… | A focused option | What Celo gives your application |
| --- | --- | --- |
| Scan a repo for leaked tokens | gitleaks runs a Go CLI against git history and directories. | Run 219 concrete vendor rules plus fast prefix patterns purely in memory (`scanFiles`, `scanUnifiedDiff`), or call the bundled Node/Bun CLI with masked-only output. |
| Redact secrets before logging or sending to an API | Hand-rolled regexes often split emoji or disagree when two rules overlap. | Fold default-ignorable characters and NFKC per grapheme cluster, keep ordinals (`º`, `ª`) intact, and resolve overlaps deterministically (`secret > identifier > caller_term`). |
| Mask emails, phones, IBANs, and national IDs | Separate libraries return different offset conventions and raw matches. | Combine `ibantools`, `libphonenumber-js`, `stdnum`, email parsing, and labelled-ID checks behind one UTF-16 `IdentifierHit` shape and session-consistent placeholders. |
| Suppress known false positives safely | Inline ignores can hide future secrets if placed carelessly. | Fingerprint every CI finding with pure-JS FIPS 180-4 SHA-256 (`ruleId + '\0' + secret`) so allowlists suppress exact values without storing raw literals. |

## Working examples

### Keep placeholders consistent across a conversation

```ts
import { createMaskSession, mask } from '@laros/celo/mask'

const session = createMaskSession()
const first = mask('Mail alice@example.com or bob@example.com', { session })
const second = mask('Reply to alice@example.com', { session })

console.log(first.maskedText)  // Mail [EMAIL_1] or [EMAIL_2]
console.log(second.maskedText) // Reply to [EMAIL_1]
```

Passing a `session` switches the default mode from `[REDACTED:<ruleId>]` to indexed placeholders such as `[EMAIL_1]` so repeated entities map to the same token within the session.

### Scan a unified git diff in memory

```ts
import { scanUnifiedDiff } from '@laros/celo/ci'

const token = 'ghp_' + 'a1B2'.repeat(9)
const diff = [
  'diff --git a/app.ts b/app.ts',
  '+++ b/app.ts',
  '@@ -1,0 +1,1 @@',
  `+export const apiKey = "${token}"`,
].join('\n')

const report = scanUnifiedDiff(diff)
console.log(report.findings[0]?.ruleId)  // github-token
console.log(report.findings[0]?.preview) // export const apiKey = "[REDACTED:github-token]"
```

`scanUnifiedDiff` inspects added lines only, tracks hunk line numbers, decodes C-quoted UTF-8 git paths, and never puts the raw literal into `preview`.

### Check personal IDs for a specific country

```ts
import { findIdentifiers, openPersonalIdValidators } from '@laros/celo/identifiers'

await openPersonalIdValidators('ES')
const hits = findIdentifiers('IBAN ES91 2100 0418 4502 0005 1332 and ops@example.com', 'ES')
console.log(hits.map((h) => [h.kind, h.ruleId]))
// [['IBAN', 'iban'], ['Email', 'email']]
```

Personal ID validators load lazily per ISO country code via `stdnum/<country>` and are cached for synchronous calls to `findIdentifiers`.

## API guide

Import the subpath you need. The core subpaths ship ES modules and TypeScript declarations with zero `node:` or `bun:` imports. The CLI subpath is restricted to Node and Bun runtimes.

| Task | Import |
| --- | --- |
| [Scan with the 221-rule gitleaks table and matching views](./docs/reference/secrets.md) | `@laros/celo/secrets` |
| [Detect emails, phones, IBANs, and personal IDs](./docs/reference/identifiers.md) | `@laros/celo/identifiers` |
| [Mask spans with grapheme safety and sessions](./docs/reference/mask.md) | `@laros/celo/mask` |
| [Scan virtual files and unified git diffs in CI](./docs/reference/ci.md) | `@laros/celo/ci` |
| [Run the git-aware secret scanner from the shell](./docs/reference/cli.md) | `@laros/celo/cli` |
| [Review standards, runtime guarantees, and limits](./docs/reference/standards-and-limits.md) | Documentation |

For an architectural overview and subpath matrix, start at [Celo Overview](./docs/INDEX.md) or [Getting Started](./docs/GETTING_STARTED.md).

## Licence and credits

MIT. See `LICENSE` and `NOTICE`.

This package includes a vendored copy of the gitleaks default secret-detection ruleset (221 rules) converted from `src/secrets/gitleaks.toml` into `src/secrets/rules.ts`. gitleaks is copyright (c) 2019 Zachary Rice under the MIT License (full text in `src/secrets/LICENSE`).

The package declares four MIT-licensed runtime-free dependencies on npm: `ibantools`, `libphonenumber-js`, `stdnum`, and `unicode-segmenter`.
