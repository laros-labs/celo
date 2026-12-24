# CLI Reference

Run Celo from Node or Bun to scan tracked files, staged diffs, branch changes, or explicit paths with masked-only output and CI exit codes.

`@laros/celo/cli` exposes only `"bun"` and `"node"` export conditions (no `"default"` browser export). It wraps `@laros/celo/ci` with git and filesystem loading.

## Usage

```bash
bun packages/celo/src/cli/index.ts [options]
# or after build:
node node_modules/@laros/celo/dist/cli/index.js [options]
```

With no mode flag, the CLI scans all tracked and non-ignored untracked files returned by `git ls-files -z --cached --others --exclude-standard`.

## Flags

| Flag | Description |
| --- | --- |
| `--staged` | Scans added lines from `git -c core.quotePath=false diff --cached --no-ext-diff -U0 --no-color` via `scanUnifiedDiff`. |
| `--git-diff <ref>` | Scans added lines relative to `<ref>` via `git -c core.quotePath=false diff --no-ext-diff -U0 --no-color <ref> --`. Rejects empty or `-`-prefixed refs. |
| `--changed` | Scans files changed across `origin/main...HEAD`, staged changes, unstaged changes, and untracked non-ignored files. |
| `--files <path...>` | Scans one or more explicit file paths (stops collecting at the next `--` flag). Requires at least one path. |
| `--config <path>` | Loads a JSON object matching `CeloCiConfig` (`ignorePaths`, `enabledRules`, `disabledRules`, `allowlistFingerprints`, `maxBytes`). |
| `--json` | Prints the full `CeloCiResult` JSON object (`{ findings, scannedFiles, skippedFiles }`) to stdout. |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Clean: zero findings reported. |
| `1` | One or more findings reported (human-readable lines go to stderr; `--json` writes to stdout). |
| `2` | Usage error, invalid config JSON, or git/filesystem error. |

## Security guards

- **Ref injection guard:** `--git-diff` rejects any ref starting with `-`, and passes `--` after `<ref>` so git never interprets the value as an option.
- **No external diff drivers:** all git diff invocations pass `--no-ext-diff` and `--no-color`.
- **Buffer cap:** git command output is capped at 64 MiB (`GIT_MAX_BUFFER`).
- **Symlink handling:** file loading uses `lstatSync`. Symlinks are not followed; if a symlink path matches a forbidden filename (such as `.env`), it is still passed with empty content so the filename finding is raised. Otherwise it increments `skippedFiles`.
- **Oversized and binary files:** files exceeding `maxBytes` (default 2,000,000 bytes) or containing a NUL byte in the first 8,000 bytes are skipped unless their filename is forbidden, in which case they are checked for `forbidden-filename` with empty content.
