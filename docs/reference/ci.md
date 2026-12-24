# CI & Diff Scanning

Scan virtual file lists and unified git diffs purely in memory, returning masked-only previews and SHA-256 fingerprints with zero filesystem or process I/O.

Import from `@laros/celo/ci` (also re-exported from `@laros/celo`, where `scanSecrets` is additionally aliased as `scan`).

## Scanning engines

`scanFiles` and `scanUnifiedDiff` combine:

1. **Fast prefix patterns** (`FAST_PATTERNS`): `private-key`, `age-secret-key`, `anthropic-api-key`, `openai-api-key`, `github-token`, `aws-access-key`, and `slack-token` (respecting inline `gitleaks:allow`).
2. **219 concrete vendor rules** via `findRepoVendorSecrets(text, filePath)` (skipping `generic-api-key` and `curl-auth-user`).
3. **Forbidden filename checks** via `forbiddenName(file)`:
   - `.env` and `.env.*` (except `.env.example` and `.env.test`)
   - Keys and certificates (`.pem`, `.p8`, `.p12`, `.key`, `.jks`, `.keystore`, `.mobileprovision`)
   - Encrypted backups (`.age`)
   - Database dumps (`.dump`)

When two findings overlap, longer span wins, then fast prefix patterns win ties, then earlier `start`, then lexicographically smaller `ruleId`.

## Masked-only previews

Every `CeloCiFinding` guarantees that `preview` never contains the raw secret literal. Overlapping findings on the same line are merged into `[REDACTED:<ruleId>]` intervals before trimming to at most 160 characters. Forbidden filename findings use `line: 0` and `preview: '[REDACTED:forbidden-filename]'`.

## Fingerprints and allowlists

Each finding computes a pure-JS FIPS 180-4 SHA-256 digest:

```ts
import { sha256Hex } from '@laros/celo/ci'

const fingerprint = sha256Hex(`${ruleId}\u0000${secret}`)
```

Add matching hex digests (case-insensitive) to `config.allowlistFingerprints` to suppress known false positives without checking raw literals into configuration.

## Configuration (`CeloCiConfig`)

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `ignorePaths` | `readonly string[]` | `undefined` | Glob patterns (`*`, `**`, `?`) matched against normalized `/` paths. Ignored files increment `skippedFiles`. |
| `enabledRules` | `readonly string[]` | `undefined` | If non-empty, only findings whose `ruleId` is listed are emitted. |
| `disabledRules` | `readonly string[]` | `undefined` | Findings whose `ruleId` is listed are suppressed (including `'forbidden-filename'`). |
| `allowlistFingerprints` | `readonly string[]` | `undefined` | SHA-256 fingerprints (`ruleId + '\0' + secret`) to suppress. |
| `maxBytes` | `number` | `2_000_000` | Maximum UTF-8 byte length for `scanFiles`; larger or binary (NUL byte in first 8000 UTF-16 code units) files increment `skippedFiles`. |

## Unified diff parsing

`scanUnifiedDiff(diffText, config?)` is hunk-aware:

- Only `+` lines inside `@@ -old +new @@` hunks are scanned; deletions and context lines only advance line numbers.
- Decodes C-quoted UTF-8 git paths (including octal escapes like `\303\251` and C escapes like `\"`, `\\`, `\t`, `\n`).
- Handles renames (`rename to ...`), binary diff headers (`Binary files ... differ`), and skips deleted files with no added lines.
- Reports the target file's actual new-file line number on every finding.

## Exports

| Export | Description |
| --- | --- |
| `scanFiles(files, config?)` | Scans `readonly CeloCiFileInput[]` in memory and returns `CeloCiResult`. |
| `scanUnifiedDiff(diffText, config?)` | Scans added lines from a unified git diff and returns `CeloCiResult`. |
| `scanSecrets(text, filePath?)` | Convenience helper returning `Array<{ line: number; kind: string }>` (aliased as `scan` on root). |
| `forbiddenName(file)` | Returns the plain-English reason string if `file` matches a forbidden filename rule, else `undefined`. |
| `sha256Hex(input)` | Synchronous pure-JS SHA-256 hex digest (FIPS 180-4). |
| `CeloCiConfig` | Optional scanner configuration interface. |
| `CeloCiFileInput` | `{ path: string; content: string }`. |
| `CeloCiFinding` | `{ file: string; line: number; ruleId: string; kind: string; preview: string; fingerprint: string }`. |
| `CeloCiResult` | `{ findings: CeloCiFinding[]; scannedFiles: number; skippedFiles: number }`. |
