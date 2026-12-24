import { graphemeSegments } from 'unicode-segmenter/grapheme'
import { findIdentifiers, type IdentifierHit } from '../identifiers/index.ts'
import { findCredentials, findVendorCredentialRules, toMatchingView } from '../secrets/index.ts'

const NON_ASCII = /[^\x00-\x7f]/

/** UTF-16 grapheme cluster boundary offsets for non-ASCII strings; undefined for pure ASCII. */
export function graphemeBoundaries(text: string): ReadonlySet<number> | undefined {
  if (!NON_ASCII.test(text)) return undefined
  const edges = new Set<number>([0])
  let unit = 0
  for (const { segment } of graphemeSegments(text)) {
    unit += segment.length
    edges.add(unit)
  }
  return edges
}

const KIND_RANK = {
  secret: 3,
  identifier: 2,
  caller_term: 1,
} as const

/** Precedence category for overlapping span resolution: secret > identifier > caller_term. */
export type MaskHitKind = keyof typeof KIND_RANK

/** A candidate span for deterministic overlap resolution and masking. */
export interface MaskHit {
  start: number
  end: number
  kind: MaskHitKind
  ruleId: string
  category?: string
  key?: string
}

const hitRank = (kind: MaskHitKind): number => KIND_RANK[kind]

function compareHits(a: MaskHit, b: MaskHit): number {
  const rankDiff = hitRank(b.kind) - hitRank(a.kind)
  if (rankDiff !== 0) return rankDiff
  const lenDiff = b.end - b.start - (a.end - a.start)
  if (lenDiff !== 0) return lenDiff
  const startDiff = a.start - b.start
  if (startDiff !== 0) return startDiff
  if (a.ruleId !== b.ruleId) return a.ruleId < b.ruleId ? -1 : 1
  return 0
}

const overlaps = (a: MaskHit, b: MaskHit): boolean => a.start < b.end && b.start < a.end

/**
 * Resolves overlapping spans with a strict total order independent of input order:
 * secrets > identifiers > caller terms; longer span wins; earlier start wins; ruleId breaks ties.
 */
export function resolveOverlaps<T extends MaskHit>(hits: readonly T[]): T[] {
  const ordered = [...hits].sort(compareHits)
  const kept: T[] = []
  for (const hit of ordered) {
    if (hit.end <= hit.start) continue
    if (!kept.some((existing) => overlaps(existing, hit))) kept.push(hit)
  }
  return kept.sort((a, b) => a.start - b.start || a.end - b.end)
}

/** Ephemeral session mapping repeated values to consistent indexed placeholders. */
export interface MaskSession {
  placeholderFor(category: string, key: string): string
  readonly size: number
}

/** Creates an isolated session that assigns deterministic indexed placeholders such as `[EMAIL_1]`. */
export function createMaskSession(): MaskSession {
  const byKey = new Map<string, string>()
  const counts = new Map<string, number>()
  return {
    placeholderFor(category: string, key: string): string {
      const normalized = category.toUpperCase().replace(/[^A-Z0-9]+/g, '_') || 'VALUE'
      const lookup = `${normalized}\u0000${key}`
      const existing = byKey.get(lookup)
      if (existing !== undefined) return existing
      const next = (counts.get(normalized) ?? 0) + 1
      counts.set(normalized, next)
      const placeholder = `[${normalized}_${next}]`
      byKey.set(lookup, placeholder)
      return placeholder
    },
    get size(): number {
      return byKey.size
    },
  }
}

/** Options controlling detection categories, placeholder mode, and caller-provided terms. */
export interface MaskOptions {
  session?: MaskSession
  mode?: 'redact' | 'placeholder'
  terms?: readonly string[]
  phoneRegion?: string
  includeIdentifiers?: boolean
  includeSecrets?: boolean
}

/** A single replacement applied to the input text. */
export interface MaskReplacement {
  start: number
  end: number
  placeholder: string
  kind: MaskHitKind
  ruleId: string
}

/** Result of deterministic grapheme-safe masking. */
export interface MaskResult {
  maskedText: string
  replacements: MaskReplacement[]
  findings: MaskHit[]
  session: MaskSession
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function findCallerTerms(text: string, terms: readonly string[]): MaskHit[] {
  const hits: MaskHit[] = []
  for (const raw of terms) {
    const term = raw.trim()
    if (!term) continue
    const pattern = new RegExp(escapeRegExp(term), 'giu')
    for (const m of text.matchAll(pattern)) {
      hits.push({
        start: m.index,
        end: m.index + m[0].length,
        kind: 'caller_term',
        ruleId: 'caller-term',
        category: 'TERM',
        key: term.toLowerCase(),
      })
    }
  }
  return hits
}

function identifierToMaskHit(hit: IdentifierHit): MaskHit {
  return {
    start: hit.start,
    end: hit.end,
    kind: 'identifier',
    ruleId: hit.ruleId,
    category: hit.kind.toUpperCase(),
    key: hit.key,
  }
}

function collectSecretHits(rawText: string, view: ReturnType<typeof toMatchingView>): MaskHit[] {
  const out: MaskHit[] = []
  for (const h of findCredentials(view.text)) {
    const mapped = view.toOriginal(h)
    out.push({
      start: mapped.start,
      end: mapped.end,
      kind: 'secret',
      ruleId: h.named ? 'named-secret' : 'credential',
      category: 'SECRET',
    })
  }
  for (const h of findVendorCredentialRules(rawText)) {
    out.push({
      start: h.start,
      end: h.end,
      kind: 'secret',
      ruleId: h.ruleId,
      category: 'SECRET',
    })
  }
  return out
}

function collectTermHits(
  text: string,
  view: ReturnType<typeof toMatchingView>,
  terms: readonly string[],
  onEdge: (hit: MaskHit) => boolean,
): MaskHit[] {
  const raw = findCallerTerms(text, terms).filter(onEdge)
  const folded = findCallerTerms(view.text, terms)
    .filter((hit) => view.onClusterEdge(hit))
    .map((hit) => ({ ...hit, ...view.toOriginal(hit) }))
    .filter(onEdge)
  return [...raw, ...folded]
}

function collectIdentifierHits(
  view: ReturnType<typeof toMatchingView>,
  phoneRegion: string,
  onEdge: (hit: MaskHit) => boolean,
): MaskHit[] {
  return findIdentifiers(view.text, phoneRegion)
    .filter((hit) => view.onClusterEdge(hit))
    .map((hit) => identifierToMaskHit({ ...hit, ...view.toOriginal(hit) }))
    .filter(onEdge)
}

/**
 * Masks secrets, structured identifiers, and caller-provided terms in `text` without splitting
 * grapheme clusters, guaranteeing deterministic overlap precedence and idempotence on secret rescans.
 */
export function mask(text: string, options: MaskOptions = {}): MaskResult {
  const session = options.session ?? createMaskSession()
  const usePlaceholders =
    options.mode === 'placeholder' || (options.mode === undefined && options.session !== undefined)
  const view = toMatchingView(text)
  const edges = graphemeBoundaries(text)
  const onEdge = (hit: MaskHit): boolean => !edges || (edges.has(hit.start) && edges.has(hit.end))

  const candidates: MaskHit[] = [
    ...(options.includeSecrets !== false ? collectSecretHits(text, view).filter(onEdge) : []),
    ...(options.includeIdentifiers !== false
      ? collectIdentifierHits(view, options.phoneRegion ?? 'US', onEdge)
      : []),
    ...(options.terms?.length ? collectTermHits(text, view, options.terms, onEdge) : []),
  ]

  const findings = resolveOverlaps(candidates)
  const replacements: MaskReplacement[] = []
  let maskedText = ''
  let cursor = 0

  for (const hit of findings) {
    const rawValue = text.slice(hit.start, hit.end)
    const placeholder = usePlaceholders
      ? session.placeholderFor(hit.category ?? hit.kind, hit.key ?? rawValue)
      : `[REDACTED:${hit.ruleId}]`
    maskedText += text.slice(cursor, hit.start) + placeholder
    replacements.push({
      start: hit.start,
      end: hit.end,
      placeholder,
      kind: hit.kind,
      ruleId: hit.ruleId,
    })
    cursor = hit.end
  }
  maskedText += text.slice(cursor)

  return { maskedText, replacements, findings, session }
}
