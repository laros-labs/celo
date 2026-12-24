# Masking & Sessions

Mask secrets, structured identifiers, and caller-provided terms in plain text without splitting grapheme clusters, using a strict total overlap order.

Import from `@laros/celo/mask` (also re-exported from `@laros/celo`).

## Overlap precedence

`resolveOverlaps(hits)` chooses a non-overlapping subset using a strict total order that does not depend on input array order:

1. **Kind rank:** `secret` (3) beats `identifier` (2) beats `caller_term` (1).
2. **Span length:** longer span wins.
3. **Start offset:** earlier `start` wins.
4. **Tie-breaker:** lexicographically smaller `ruleId` wins.

Empty or inverted spans (`end <= start`) are discarded. The kept hits are returned sorted by `start` then `end`.

## Stateless redaction vs session placeholders

- **Stateless mode (`mode: 'redact'`, default when no `session` is passed):** replaces each kept hit with `[REDACTED:<ruleId>]`.
- **Session mode (`mode: 'placeholder'`, or default when a `session` is passed):** replaces each kept hit with `[<CATEGORY>_<N>]`, where `<CATEGORY>` is upper-cased with non-alphanumeric runs collapsed to `_`, and `<N>` increments per distinct key within that category.

```ts
import { createMaskSession, mask } from '@laros/celo/mask'

const session = createMaskSession()
const first = mask('Alice at alice@example.com; bob@example.com', {
  session,
  terms: ['Alice'],
})
const second = mask('Again: ALICE and alice@example.com', {
  session,
  terms: ['Alice'],
})

console.log(first.maskedText)  // [TERM_1] at [EMAIL_1]; [EMAIL_2]
console.log(second.maskedText) // Again: [TERM_1] and [EMAIL_1]
console.log(session.size)      // 3
```

Caller terms are matched case-insensitively (`giu`) on both the raw text and the `toMatchingView` text, so invisible zero-width characters inside a caller term still match while mapping back to complete grapheme clusters.

## Grapheme safety

`graphemeBoundaries(text)` returns a `ReadonlySet<number>` of valid UTF-16 grapheme cluster boundary offsets for non-ASCII strings (and `undefined` for pure ASCII as a fast path). `mask()` discards any candidate span whose `start` or `end` does not lie on a grapheme boundary, preventing broken surrogate pairs or detached combining marks.

## Laws and guarantees

- **Law 1 (Total overlap order):** `resolveOverlaps` produces the exact same output regardless of input ordering.
- **Law 2 (Grapheme safety):** `mask()` never slices inside a Unicode grapheme cluster.
- **Law 3 (Secret rescan idempotence):** placeholders produced by `mask()` do not re-trigger secret detectors, so masking already-masked output leaves secret placeholders untouched.

## Options (`MaskOptions`)

| Option | Default | Effect |
| --- | --- | --- |
| `session` | New ephemeral session | Reuses an existing `MaskSession`. Implies `mode: 'placeholder'` when `mode` is omitted. |
| `mode` | `'redact'` (or `'placeholder'` with `session`) | Explicitly choose `[REDACTED:<ruleId>]` or `[<CATEGORY>_<N>]`. |
| `terms` | `undefined` | Caller-provided literal strings to mask as `kind: 'caller_term'`, `category: 'TERM'`. |
| `phoneRegion` | `'US'` | ISO country code passed to `findIdentifiers`. |
| `includeIdentifiers` | `true` | Set `false` to skip email, phone, IBAN, personal-ID, and labelled-ID detection. |
| `includeSecrets` | `true` | Set `false` to skip built-in credential and 221-rule vendor detection. |

## Exports

| Export | Description |
| --- | --- |
| `mask(text, options?)` | Returns `MaskResult`: `{ maskedText, replacements, findings, session }`. |
| `resolveOverlaps(hits)` | Pure total-order non-overlapping span selector. |
| `createMaskSession()` | Returns a `MaskSession` with `placeholderFor(category, key)` and `readonly size`. |
| `graphemeBoundaries(text)` | Returns UTF-16 grapheme boundary set for non-ASCII strings, or `undefined` for ASCII. |
| `MaskHit` / `MaskHitKind` | `{ start, end, kind, ruleId, category?, key? }` and `'secret' \| 'identifier' \| 'caller_term'`. |
| `MaskOptions` / `MaskReplacement` / `MaskResult` / `MaskSession` | Public option and result interfaces. |
