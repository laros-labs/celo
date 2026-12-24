# Getting Started

Install `@laros/celo`, run your first grapheme-safe `mask()` call, scan virtual files and git diffs in memory, and invoke the CLI.

## Install

```bash
npm install @laros/celo
```

`@laros/celo` publishes ES modules with TypeScript declarations. All library subpaths work in Node, Bun, Deno, and browsers. The CLI subpath requires Node or Bun.

## First `mask()` call

Import `mask` from `@laros/celo/mask` (or the root `@laros/celo`). By default, every match is replaced with `[REDACTED:<ruleId>]`.

```ts
import { mask } from '@laros/celo/mask'

const token = 'sk-ant-' + 'demo'.repeat(6)
const result = mask(`Key: ${token}\nEmail: support@example.com`)

console.log(result.maskedText)
// Key: [REDACTED:anthropic-api-key]
// Email: [REDACTED:email]
console.log(result.replacements.length) // 2
```

Pass a `session` from `createMaskSession()` when you want repeated values to keep consistent indexed placeholders such as `[EMAIL_1]` instead of `[REDACTED:email]`. See [Masking & Sessions](./reference/mask.md).

## First `scanFiles()` and `scanUnifiedDiff()` call

Use `@laros/celo/ci` when you want CI-style findings with masked previews and SHA-256 fingerprints. Neither function touches the filesystem or spawns a process.

```ts
import { scanFiles, scanUnifiedDiff } from '@laros/celo/ci'

const fakeKey = 'AKIA' + 'DEMO00001234'
const fileReport = scanFiles([
  { path: 'config.ts', content: `export const id = "${fakeKey}"` },
  { path: '.env.local', content: 'DEBUG=1' },
])

console.log(fileReport.findings.map((f) => [f.file, f.ruleId, f.preview]))
// [
//   ['config.ts', 'aws-access-key', 'export const id = "[REDACTED:aws-access-key]"'],
//   ['.env.local', 'forbidden-filename', '[REDACTED:forbidden-filename]'],
// ]

const diff = [
  'diff --git a/config.ts b/config.ts',
  '+++ b/config.ts',
  '@@ -1,0 +1,1 @@',
  `+export const id = "${fakeKey}"`,
].join('\n')

const diffReport = scanUnifiedDiff(diff)
console.log(diffReport.findings[0]?.line) // 1
```

## Run the CLI

Use the CLI subpath from Node or Bun to inspect tracked files, staged diffs, branch changes, or explicit paths.

```bash
# Scan all tracked and untracked (non-ignored) files
bun packages/celo/src/cli/index.ts

# Scan staged git additions only
bun packages/celo/src/cli/index.ts --staged

# Scan added lines relative to a git ref
bun packages/celo/src/cli/index.ts --git-diff origin/main

# Scan files changed against origin/main plus working tree
bun packages/celo/src/cli/index.ts --changed

# Scan specific paths with JSON output and a config file
bun packages/celo/src/cli/index.ts --config celo.json --json --files src/index.ts src/auth.ts
```

Exit codes are `0` when clean, `1` when findings are reported, and `2` for invalid flags, invalid config JSON, or git execution errors. See [CLI Reference](./reference/cli.md) for the full option list and symlink rules.

## Next steps

- [Secrets & Views](./reference/secrets.md) for rule compilation, entropy, and normalization.
- [Identifiers](./reference/identifiers.md) for country-specific personal ID validators.
- [CI & Diff Scanning](./reference/ci.md) for ignore globs, rule toggles, and fingerprint allowlists.
