import type { CredentialHit } from './credentials.ts'
import { toMatchingView, type Stretch } from './view.ts'
import {
  GLOBAL_ALLOWLIST,
  RULES,
  type VendoredAllowlist,
  type VendoredPattern,
  type VendoredRule,
} from './rules.ts'

interface Allowlist {
  target: VendoredAllowlist['target']
  and: boolean
  regexes: RegExp[]
  stopwords: string[]
  paths: RegExp[]
}

interface Rule {
  id: string
  find: RegExp
  again: RegExp
  secretGroup?: number
  entropy?: number
  keywords: string[]
  allowlists: Allowlist[]
}

interface Table {
  rules: Rule[]
  global: Allowlist
}

interface ScanMode {
  filePath?: string
  respectInlineAllow: boolean
}

/** A repository vendor-rule match with its UTF-16 span and rule identifier. */
export interface RepoVendorSecret {
  start: number
  end: number
  ruleId: string
}

/** A converted pattern that does not compile when opening the rule table: never a rule skipped. */
export class CredentialRulesInvalid extends Error {
  constructor(ids: readonly string[]) {
    super(`credential rules that do not compile: ${ids.join(', ')}`)
    this.name = 'CredentialRulesInvalid'
  }
}

const NON_VENDOR_HEURISTIC_RULES = new Set(['generic-api-key', 'curl-auth-user'])
const REPO_TABLE_PATH = /(?:^|\/)packages\/celo\/src\/secrets\/rules\.ts$|(?:^|\/)gitleaks\.toml$/

let table: Table | undefined

function compilePath(id: string, raw: string, bad: Set<string>): RegExp {
  const lead = /^\(\?([is]+)\)(.*)$/s.exec(raw)
  const pattern = lead ? (lead[2] ?? '') : raw
  const flags = lead?.[1]?.includes('i') ? 'iu' : 'u'
  try {
    return new RegExp(pattern, flags)
  } catch {
    bad.add(id)
    return /$^/
  }
}

/** Compiles the vendored table once; throws `CredentialRulesInvalid` naming each rule that does not compile. */
export function openCredentialTable(): Table {
  if (table) return table
  const bad = new Set<string>()
  const compile = (id: string, p: VendoredPattern, flags: string): RegExp => {
    try {
      return new RegExp(p.pattern, p.flags + flags)
    } catch {
      bad.add(id)
      return /$^/
    }
  }
  const allowlist = (id: string, list: VendoredAllowlist): Allowlist => ({
    target: list.target,
    and: list.and,
    regexes: list.regexes.map((p) => compile(id, p, 'u')),
    stopwords: list.stopwords.map((word) => word.toLowerCase()),
    paths: list.paths.map((raw) => compilePath(id, raw, bad)),
  })
  const rules = RULES.map((rule: VendoredRule): Rule => ({
    id: rule.id,
    find: compile(rule.id, rule, 'gud'),
    again: compile(rule.id, rule, 'ud'),
    ...(rule.secretGroup === undefined ? {} : { secretGroup: rule.secretGroup }),
    ...(rule.entropy === undefined ? {} : { entropy: rule.entropy }),
    keywords: rule.keywords.map((word) => word.toLowerCase()),
    allowlists: rule.allowlists.map((list) => allowlist(rule.id, list)),
  }))
  const global = allowlist('the global allowlist', GLOBAL_ALLOWLIST)
  if (bad.size > 0) throw new CredentialRulesInvalid([...bad])
  table = { rules, global }
  return table
}

const encoder = new TextEncoder()

/** Shannon entropy as gitleaks' `shannonEntropy` counts it: each character's count over the length in UTF-8 bytes. */
function entropyOf(secret: string): number {
  if (secret === '') return 0
  const counts = new Map<string, number>()
  for (const char of secret) counts.set(char, (counts.get(char) ?? 0) + 1)
  const inverse = 1 / encoder.encode(secret).length
  let entropy = 0
  for (const count of counts.values()) {
    const frequency = count * inverse
    entropy -= frequency * Math.log2(frequency)
  }
  return entropy
}

/** The line or lines a stretch stands on. */
function lineAround(text: string, start: number, end: number): string {
  const from = start === 0 ? 0 : text.lastIndexOf('\n', start - 1) + 1
  const to = text.indexOf('\n', end)
  return text.slice(from, to < 0 ? text.length : to)
}

/** gitleaks' `checkFindingAllowed` for one allowlist; `paths` hold only when a file path is given. */
function isAllowed(
  list: Allowlist,
  secret: string,
  match: string,
  line: string,
  filePath?: string,
): boolean {
  const pathMatch = filePath !== undefined && list.paths.some((r) => r.test(filePath))
  const target = list.target === 'match' ? match : list.target === 'line' ? line : secret
  const regex = target !== '' && list.regexes.some((r) => r.test(target))
  const lower = secret.toLowerCase()
  const stop = secret !== '' && list.stopwords.some((word) => lower.includes(word))
  if (!list.and) return pathMatch || regex || stop
  return [
    ...(list.paths.length > 0 ? [pathMatch] : []),
    ...(list.regexes.length > 0 ? [regex] : []),
    ...(list.stopwords.length > 0 ? [stop] : []),
  ].every(Boolean)
}

/** Where the secret stands in a match: group `secretGroup`, else the first group that matched something, else the whole match. */
function secretIn(rule: Rule, match: string): Stretch | undefined {
  const whole = { start: 0, end: match.length }
  const groups = rule.again.exec(match)
  if (!groups || groups.length < 2) return whole
  const at = groups.indices ?? []
  if (rule.secretGroup !== undefined) {
    if (rule.secretGroup >= groups.length) return undefined
    const place = at[rule.secretGroup]
    return place ? { start: place[0], end: place[1] } : { start: 0, end: 0 }
  }
  const first = at.findIndex((place, i) => i > 0 && place !== undefined && place[1] > place[0])
  const place = at[first]
  return first > 0 && place ? { start: place[0], end: place[1] } : whole
}

/** One rule over plain text as gitleaks' `detectRule`: the stretch of each secret it keeps. */
function runRule(rule: Rule, global: Allowlist, text: string, mode: ScanMode): Stretch[] {
  const out: Stretch[] = []
  for (const m of text.matchAll(rule.find)) {
    const match = m[0].replace(/^\n+|\n+$/g, '')
    const at = m.index + m[0].length - m[0].replace(/^\n+/, '').length
    const place = secretIn(rule, match)
    if (!place) continue
    const secret = match.slice(place.start, place.end)
    if (rule.entropy !== undefined && entropyOf(secret) <= rule.entropy) continue
    const line = lineAround(text, at, at + match.length)
    if (mode.respectInlineAllow && line.includes('gitleaks:allow')) continue
    if (
      [global, ...rule.allowlists].some((list) =>
        isAllowed(list, secret, match, line, mode.filePath),
      )
    )
      continue
    if (secret !== '') out.push({ start: at + place.start, end: at + place.end })
  }
  return out
}

function runTable(
  { rules, global }: Table,
  text: string,
  mode: ScanMode,
  skipIds?: ReadonlySet<string>,
): Array<{ ruleId: string; stretch: Stretch }> {
  const lower = text.toLowerCase()
  return rules
    .filter(
      (rule) =>
        !skipIds?.has(rule.id) &&
        (rule.keywords.length === 0 || rule.keywords.some((k) => lower.includes(k))),
    )
    .flatMap((rule) =>
      runRule(rule, global, text, mode).map((stretch) => ({ ruleId: rule.id, stretch })),
    )
}

/**
 * Strict vendor credentials with rule identifiers across all 221 gitleaks rules (ignoring path
 * allowlists and inline `gitleaks:allow` comments), run on the matching view in a single pass.
 */
export function findVendorCredentialRules(text: string): RepoVendorSecret[] {
  const compiled = openCredentialTable()
  const view = toMatchingView(text)
  return runTable(compiled, view.text, { respectInlineAllow: false }).map(
    ({ ruleId, stretch }) => ({
      ...view.toOriginal(stretch),
      ruleId,
    }),
  )
}

/**
 * Strict vendor credentials by gitleaks' plain-text rule table (all 221 rules, ignoring path allowlists
 * and inline `gitleaks:allow` comments), run on the matching view in a single pass.
 */
export function findVendorCredentials(text: string): CredentialHit[] {
  return findVendorCredentialRules(text).map(({ start, end }) => ({
    start,
    end,
    kind: 'credential',
  }))
}

/**
 * Repository vendor secrets across the 219 concrete vendor rules (skipping `generic-api-key` and
 * `curl-auth-user`), honoring global/rule path allowlists, gitleaks table files, and inline `gitleaks:allow` comments.
 */
export function findRepoVendorSecrets(text: string, filePath?: string): RepoVendorSecret[] {
  const compiled = openCredentialTable()
  const normalizedPath = filePath?.replaceAll('\\', '/')
  if (normalizedPath !== undefined && REPO_TABLE_PATH.test(normalizedPath)) return []
  if (
    normalizedPath !== undefined &&
    !compiled.global.and &&
    compiled.global.paths.some((pattern) => pattern.test(normalizedPath))
  ) {
    return []
  }
  const view = toMatchingView(text)
  return runTable(
    compiled,
    view.text,
    { filePath: normalizedPath, respectInlineAllow: true },
    NON_VENDOR_HEURISTIC_RULES,
  ).map(({ ruleId, stretch }) => ({
    ...view.toOriginal(stretch),
    ruleId,
  }))
}
