# Celo Overview

Zero-LLM secret scanning, structured identifier detection, grapheme-safe deterministic masking, and CI secret hygiene for TypeScript and JavaScript.

Celo ships five runtime-free library entry points plus a Node/Bun CLI. Every core module operates purely on strings in memory, uses UTF-16 span offsets, and never leaks raw secret literals inside CI finding previews.

## Subpath matrix

| Subpath | Runtime | Purpose |
| --- | --- | --- |
| `@laros/celo` | Universal | Re-exports `ci` functions, `mask` / `resolveOverlaps` / `createMaskSession`, `scan` alias, and core types. |
| `@laros/celo/secrets` | Universal | 221-rule vendored gitleaks table, built-in format rules, `toMatchingView`, and `luhn`. |
| `@laros/celo/identifiers` | Universal | Email, phone (`libphonenumber-js`), IBAN (`ibantools`), national ID (`stdnum`), and labelled-ID detectors. |
| `@laros/celo/mask` | Universal | Deterministic overlap resolution, grapheme-safe masking, stateless redaction, and indexed sessions. |
| `@laros/celo/ci` | Universal | Pure in-memory `scanFiles`, `scanUnifiedDiff`, `forbiddenName`, `scanSecrets`, and FIPS 180-4 `sha256Hex`. |
| `@laros/celo/cli` | Node / Bun | Git-aware CLI with `--staged`, `--git-diff`, `--changed`, `--files`, `--config`, and `--json`. |

## Architecture

```mermaid
flowchart TD
  secrets["@laros/celo/secrets (221 rules, format rules, matching view)"]
  identifiers["@laros/celo/identifiers (email, phone, IBAN, personal IDs)"]
  mask["@laros/celo/mask (overlap order, grapheme safety, sessions)"]
  ci["@laros/celo/ci (scanFiles, scanUnifiedDiff, sha256Hex)"]
  root["@laros/celo (root re-exports)"]
  cli["@laros/celo/cli (Node/Bun git wrapper)"]

  secrets --> mask
  identifiers --> mask
  secrets --> ci
  ci --> root
  mask --> root
  identifiers -. "types" .-> root
  secrets -. "types" .-> root
  ci --> cli
```

Core modules declare zero `node:` or `bun:` imports and zero side effects. Only `@laros/celo/cli` touches `node:child_process`, `node:fs`, `node:path`, or `node:url`.

## Quick links

- [Getting Started](./GETTING_STARTED.md) — install `@laros/celo`, mask text, scan files and diffs, and run the CLI.
- [Secrets & Views](./reference/secrets.md) — vendored gitleaks table, entropy checks, allowlists, and `toMatchingView`.
- [Identifiers](./reference/identifiers.md) — structured identifier detection and lazy `stdnum` loading.
- [Masking & Sessions](./reference/mask.md) — overlap precedence, stateless redaction, and session placeholders.
- [CI & Diff Scanning](./reference/ci.md) — virtual file scans, unified diff parsing, globs, and SHA-256 allowlists.
- [CLI Reference](./reference/cli.md) — shell flags, exit codes, and git safety guards.
- [Standards & Limits](./reference/standards-and-limits.md) — Unicode, ISO 13616, E.164, Luhn, SHA-256, and known limits.
