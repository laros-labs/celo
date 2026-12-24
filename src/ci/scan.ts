import { allMatches, findRepoVendorSecrets } from '../secrets/index.ts'
import { matchesAnyGlob } from './glob.ts'
import { sha256Hex } from './sha256.ts'

/** Configuration for pure repository and unified-diff secret scanning. */
export interface CeloCiConfig {
  ignorePaths?: readonly string[]
  enabledRules?: readonly string[]
  disabledRules?: readonly string[]
  allowlistFingerprints?: readonly string[]
  maxBytes?: number
}

/** A single CI finding whose `preview` is always masked and never contains the raw secret literal. */
export interface CeloCiFinding {
  file: string
  line: number
  ruleId: string
  kind: string
  preview: string
  fingerprint: string
}

/** A virtual file input supplied to `scanFiles`. */
export interface CeloCiFileInput {
  path: string
  content: string
}

/** Result returned by `scanFiles` and `scanUnifiedDiff`. */
export interface CeloCiResult {
  findings: CeloCiFinding[]
  scannedFiles: number
  skippedFiles: number
}

interface PositionedFinding {
  start: number
  end: number
  line: number
  ruleId: string
  kind: string
  isFast?: true
}

const DEFAULT_MAX_BYTES = 2_000_000
const MAX_PREVIEW_CHARS = 160

const FAST_PATTERNS: ReadonlyArray<readonly [string, string, RegExp]> = [
  ['private-key', 'a private key', /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY(?:-----(?:[^\r\n"'`]*))?/g],
  ['age-secret-key', 'an age secret key', /AGE-SECRET-KEY-1[0-9A-Z]{20,}/g],
  ['anthropic-api-key', 'an Anthropic API key', /sk-ant-[A-Za-z0-9_-]{20,}/g],
  ['openai-api-key', 'an OpenAI API key', /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}/g],
  [
    'github-token',
    'a GitHub token',
    /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})/g,
  ],
  ['aws-access-key', 'an AWS access key', /\bAKIA[0-9A-Z]{16}\b/g],
  ['slack-token', 'a Slack token', /\bxox[baprs]-[A-Za-z0-9-]{10,}/g],
]

/** Files that must never be tracked, whatever they contain. */
const FORBIDDEN_NAMES: ReadonlyArray<readonly [string, RegExp]> = [
  ['an environment file', /(?:^|\/)\.env(?:\.(?!example$|test$)[^/]*)?$/],
  ['a key or certificate file', /\.(?:pem|p8|p12|key|jks|keystore|mobileprovision)$/],
  ['an encrypted backup', /\.age$/],
  ['a database dump', /\.dump$/],
]

/** Why a file name is not allowed in a repository, if it is not. */
export function forbiddenName(file: string): string | undefined {
  const normalized = file.replaceAll('\\', '/')
  return FORBIDDEN_NAMES.find(([, pattern]) => pattern.test(normalized))?.[0]
}

const overlaps = (a: { start: number; end: number }, b: { start: number; end: number }): boolean =>
  a.start < b.end && b.start < a.end

function isBinaryContent(content: string): boolean {
  const limit = Math.min(content.length, 8000)
  for (let i = 0; i < limit; i++) {
    if (content.charCodeAt(i) === 0) return true
  }
  return false
}

function lineHitsOf(content: string, offset: number, line: number): PositionedFinding[] {
  const found: PositionedFinding[] = []
  for (const [ruleId, kind, pattern] of FAST_PATTERNS) {
    for (const m of allMatches(pattern, content)) {
      const hit: PositionedFinding = {
        start: offset + m.index,
        end: offset + m.index + m[0].length,
        line,
        ruleId,
        kind,
        isFast: true,
      }
      if (!found.some((kept) => overlaps(kept, hit))) found.push(hit)
    }
  }
  return found
}

function fastHits(text: string): PositionedFinding[] {
  const out: PositionedFinding[] = []
  let offset = 0
  const lines = text.split('\n')
  for (let index = 0; index < lines.length; index++) {
    const content = lines[index] ?? ''
    if (!content.includes('gitleaks:allow')) out.push(...lineHitsOf(content, offset, index + 1))
    offset += content.length + 1
  }
  return out
}

function lineStartsOf(text: string): number[] {
  const starts = [0]
  for (let at = text.indexOf('\n'); at >= 0; at = text.indexOf('\n', at + 1)) {
    starts.push(at + 1)
  }
  return starts
}

function lineOf(starts: readonly number[], offset: number): number {
  let low = 0
  let high = starts.length - 1
  while (low < high) {
    const mid = Math.ceil((low + high) / 2)
    if ((starts[mid] ?? 0) <= offset) low = mid
    else high = mid - 1
  }
  return low + 1
}

function compareFindings(a: PositionedFinding, b: PositionedFinding): number {
  const lenDiff = b.end - b.start - (a.end - a.start)
  if (lenDiff !== 0) return lenDiff
  const fastDiff = (b.isFast ? 1 : 0) - (a.isFast ? 1 : 0)
  if (fastDiff !== 0) return fastDiff
  const startDiff = a.start - b.start
  if (startDiff !== 0) return startDiff
  if (a.ruleId !== b.ruleId) return a.ruleId < b.ruleId ? -1 : 1
  return 0
}

function selectNonOverlapping(hits: readonly PositionedFinding[]): PositionedFinding[] {
  return hits
    .filter((hit) => hit.end > hit.start)
    .toSorted(compareFindings)
    .reduce<PositionedFinding[]>((chosen, candidate) => {
      if (chosen.some((item) => overlaps(item, candidate))) return chosen
      chosen.push(candidate)
      return chosen
    }, [])
    .sort((a, b) => a.line - b.line || a.start - b.start || a.end - b.end)
}

function positionedFindings(
  text: string,
  filePath?: string,
  config?: CeloCiConfig,
): { all: PositionedFinding[]; active: PositionedFinding[] } {
  const fast = fastHits(text)
  const vendor = findRepoVendorSecrets(text, filePath)
  const starts = vendor.length > 0 ? lineStartsOf(text) : []
  const vendorPositioned: PositionedFinding[] = vendor.map((hit) => ({
    start: hit.start,
    end: hit.end,
    line: lineOf(starts, hit.start),
    ruleId: hit.ruleId,
    kind: hit.ruleId,
  }))
  const combined = [...fast, ...vendorPositioned]
  const active = selectNonOverlapping(combined.filter((hit) => isRuleEnabled(hit.ruleId, config)))

  return { all: combined, active }
}

/** Secret-shaped strings in a text, combining fast prefix patterns with the 219 vendor rules. */
export function scanSecrets(
  text: string,
  filePath?: string,
): Array<{ line: number; kind: string }> {
  return positionedFindings(text, filePath).active.map(({ line, kind }) => ({ line, kind }))
}

function isRuleEnabled(ruleId: string, config?: CeloCiConfig): boolean {
  if (config?.enabledRules && config.enabledRules.length > 0) {
    if (!config.enabledRules.includes(ruleId)) return false
  }
  if (config?.disabledRules && config.disabledRules.includes(ruleId)) return false
  return true
}

function mergeIntervals(
  hits: readonly PositionedFinding[],
  sliceStart: number,
  sliceEnd: number,
): Array<{ start: number; end: number; ruleId: string }> {
  const sorted = hits
    .filter((h) => h.start < sliceEnd && h.end > sliceStart)
    .sort((a, b) => a.start - b.start || b.end - a.end)
  const merged: Array<{ start: number; end: number; ruleId: string }> = []
  for (const hit of sorted) {
    const start = Math.max(hit.start, sliceStart)
    const end = Math.min(hit.end, sliceEnd)
    const prev = merged.at(-1)
    if (!prev || start >= prev.end) {
      merged.push({ start, end, ruleId: hit.ruleId })
      continue
    }
    if (end - start > prev.end - prev.start) prev.ruleId = hit.ruleId
    prev.end = Math.max(prev.end, end)
  }
  return merged
}

function buildMaskedPreview(
  text: string,
  target: PositionedFinding,
  allHits: readonly PositionedFinding[],
): string {
  const overlapping = allHits.filter((h) => overlaps(h, target))
  const spanStart = Math.min(target.start, ...overlapping.map((h) => h.start))
  const spanEnd = Math.max(target.end, ...overlapping.map((h) => h.end))
  const sliceStart = spanStart === 0 ? 0 : text.lastIndexOf('\n', spanStart - 1) + 1
  const rawEnd = text.indexOf('\n', spanEnd)
  const sliceEnd = rawEnd < 0 ? text.length : rawEnd
  const merged = mergeIntervals([...allHits, target], sliceStart, sliceEnd)
  let redacted = ''
  let cursor = sliceStart
  for (const interval of merged) {
    redacted += text.slice(cursor, interval.start) + `[REDACTED:${interval.ruleId}]`
    cursor = interval.end
  }
  redacted += text.slice(cursor, sliceEnd)
  const trimmed = redacted.trim()
  return trimmed.length > MAX_PREVIEW_CHARS
    ? `${trimmed.slice(0, MAX_PREVIEW_CHARS - 3)}...`
    : trimmed
}

function fingerprintOf(ruleId: string, secret: string): string {
  return sha256Hex(`${ruleId}\u0000${secret}`)
}

function normalizeAllowlist(config?: CeloCiConfig): Set<string> {
  const out = new Set<string>()
  for (const fp of config?.allowlistFingerprints ?? []) {
    out.add(fp.trim().toLowerCase())
  }
  return out
}

function scanTextForFindings(
  filePath: string,
  content: string,
  config: CeloCiConfig | undefined,
  allowlist: ReadonlySet<string>,
  lineNumbers?: readonly number[],
): CeloCiFinding[] {
  const { all, active } = positionedFindings(content, filePath, config)
  const out: CeloCiFinding[] = []
  for (const hit of active) {
    const secret = content.slice(hit.start, hit.end)
    const fingerprint = fingerprintOf(hit.ruleId, secret)
    if (allowlist.has(fingerprint)) continue
    const line = lineNumbers ? (lineNumbers[hit.line - 1] ?? hit.line) : hit.line
    const preview = buildMaskedPreview(content, hit, all)
    out.push({ file: filePath, line, ruleId: hit.ruleId, kind: hit.kind, preview, fingerprint })
  }
  return out
}

const encoder = new TextEncoder()

/** Scans virtual file inputs purely in memory with zero filesystem or process I/O. */
export function scanFiles(files: readonly CeloCiFileInput[], config?: CeloCiConfig): CeloCiResult {
  const maxBytes = config?.maxBytes ?? DEFAULT_MAX_BYTES
  const allowlist = normalizeAllowlist(config)
  const findings: CeloCiFinding[] = []
  let scannedFiles = 0
  let skippedFiles = 0

  for (const file of files) {
    if (matchesAnyGlob(file.path, config?.ignorePaths)) {
      skippedFiles++
      continue
    }
    const nameReason = forbiddenName(file.path)
    if (nameReason && isRuleEnabled('forbidden-filename', config)) {
      const fingerprint = fingerprintOf('forbidden-filename', file.path)
      if (!allowlist.has(fingerprint)) {
        findings.push({
          file: file.path,
          line: 0,
          ruleId: 'forbidden-filename',
          kind: nameReason,
          preview: `[REDACTED:forbidden-filename]`,
          fingerprint,
        })
      }
    }
    if (encoder.encode(file.content).length > maxBytes || isBinaryContent(file.content)) {
      skippedFiles++
      continue
    }
    scannedFiles++
    findings.push(...scanTextForFindings(file.path, file.content, config, allowlist))
  }

  return { findings, scannedFiles, skippedFiles }
}

const decoder = new TextDecoder()

interface DiffBucket {
  lines: string[]
  lineNumbers: number[]
}

const C_ESCAPES: Readonly<Record<string, number>> = {
  '\\': 0x5c,
  '"': 0x22,
  n: 0x0a,
  r: 0x0d,
  t: 0x09,
  a: 0x07,
  b: 0x08,
  f: 0x0c,
  v: 0x0b,
}

function unquoteGitPath(raw: string): string {
  if (raw.length < 2 || !raw.startsWith('"') || !raw.endsWith('"')) return raw
  const bytes: number[] = []
  for (let i = 1; i < raw.length - 1; i++) {
    const ch = raw[i] ?? ''
    if (ch !== '\\' || i + 1 >= raw.length - 1) {
      bytes.push(...encoder.encode(ch))
      continue
    }
    const next = raw[i + 1] ?? ''
    const octal = raw.slice(i + 1, i + 4)
    if (/^[0-7]{3}$/.test(octal)) {
      bytes.push(Number.parseInt(octal, 8))
      i += 3
      continue
    }
    const mapped = C_ESCAPES[next]
    if (mapped !== undefined) {
      bytes.push(mapped)
      i++
      continue
    }
    bytes.push(...encoder.encode(next))
    i++
  }
  return decoder.decode(new Uint8Array(bytes))
}

function stripDiffPrefix(pathPart: string): string | undefined {
  const unquoted = unquoteGitPath(pathPart.trim())
  if (unquoted === '/dev/null' || unquoted.length === 0) return undefined
  return unquoted.startsWith('b/') ? unquoted.slice(2) : unquoted
}

function endOfGitToken(text: string, start: number): number {
  if (text[start] !== '"') {
    const gap = text.indexOf(' ', start)
    return gap < 0 ? text.length : gap
  }
  let escaped = false
  for (let i = start + 1; i < text.length; i++) {
    const ch = text[i]
    if (escaped) {
      escaped = false
    } else if (ch === '\\') {
      escaped = true
    } else if (ch === '"') {
      return i + 1
    }
  }
  return text.length
}

function diffGitTarget(rawLine: string): string | undefined {
  const rest = rawLine.slice('diff --git '.length).trim()
  if (!rest.includes('"')) {
    const split = rest.lastIndexOf(' b/')
    return split >= 0 ? stripDiffPrefix(rest.slice(split + 1)) : undefined
  }
  const firstEnd = endOfGitToken(rest, 0)
  const candidate = rest.slice(firstEnd).trim()
  return candidate.length > 0 ? stripDiffPrefix(candidate) : undefined
}

function ensureDiffFile(byFile: Map<string, DiffBucket>, file: string): void {
  if (!byFile.has(file)) byFile.set(file, { lines: [], lineNumbers: [] })
}

function appendDiffLine(
  byFile: Map<string, DiffBucket>,
  file: string,
  line: string,
  lineNo: number,
): void {
  const bucket = byFile.get(file)
  if (bucket) {
    bucket.lines.push(line)
    bucket.lineNumbers.push(lineNo)
  } else {
    byFile.set(file, { lines: [line], lineNumbers: [lineNo] })
  }
}

const HUNK_HEADER = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/
const BINARY_DIFF = /^Binary files (.+) and (.+) differ$/

interface DiffParserState {
  byFile: Map<string, DiffBucket>
  currentFile?: string
  headerFile?: string
  isDeleted: boolean
  oldLeft: number
  newLeft: number
  newLine: number
}

function commitDiffHeader(state: DiffParserState): void {
  if (state.headerFile && !state.isDeleted) ensureDiffFile(state.byFile, state.headerFile)
  state.headerFile = undefined
  state.isDeleted = false
}

function handleHunkLine(state: DiffParserState, rawLine: string): void {
  if (rawLine.startsWith('\\')) return
  if (rawLine.startsWith('+')) {
    state.newLeft = Math.max(0, state.newLeft - 1)
    if (state.currentFile) {
      appendDiffLine(state.byFile, state.currentFile, rawLine.slice(1), state.newLine++)
    }
    return
  }
  if (rawLine.startsWith('-')) {
    state.oldLeft = Math.max(0, state.oldLeft - 1)
    return
  }
  if (rawLine.startsWith(' ')) {
    state.oldLeft = Math.max(0, state.oldLeft - 1)
    state.newLeft = Math.max(0, state.newLeft - 1)
    state.newLine++
  }
}

function setRegisteredTarget(state: DiffParserState, target: string | undefined): void {
  state.currentFile = target
  if (target) ensureDiffFile(state.byFile, target)
  state.headerFile = undefined
  state.isDeleted = false
}

function handleHeaderLine(state: DiffParserState, rawLine: string): void {
  if (rawLine.startsWith('diff --git ')) {
    commitDiffHeader(state)
    state.headerFile = diffGitTarget(rawLine)
    state.currentFile = state.headerFile
    return
  }
  if (rawLine.startsWith('deleted file mode ')) {
    state.isDeleted = true
    return
  }
  if (rawLine.startsWith('rename to ')) {
    setRegisteredTarget(state, stripDiffPrefix(rawLine.slice('rename to '.length)))
    return
  }
  const binaryMatch = BINARY_DIFF.exec(rawLine)
  if (binaryMatch) {
    setRegisteredTarget(state, stripDiffPrefix(binaryMatch[2] ?? ''))
    return
  }
  if (rawLine.startsWith('+++ ')) {
    setRegisteredTarget(state, stripDiffPrefix(rawLine.slice(4)))
    return
  }
  const hunkMatch = HUNK_HEADER.exec(rawLine)
  if (hunkMatch) {
    state.oldLeft = hunkMatch[2] === undefined ? 1 : Number(hunkMatch[2])
    state.newLeft = hunkMatch[4] === undefined ? 1 : Number(hunkMatch[4])
    state.newLine = Number(hunkMatch[3])
  }
}

function parseUnifiedDiff(diffText: string): Map<string, DiffBucket> {
  const state: DiffParserState = {
    byFile: new Map<string, DiffBucket>(),
    isDeleted: false,
    oldLeft: 0,
    newLeft: 0,
    newLine: 0,
  }
  for (const rawLine of diffText.split('\n')) {
    if (state.oldLeft > 0 || state.newLeft > 0) handleHunkLine(state, rawLine)
    else handleHeaderLine(state, rawLine)
  }
  commitDiffHeader(state)
  return state.byFile
}

function forbiddenNameFinding(
  filePath: string,
  config: CeloCiConfig | undefined,
  allowlist: ReadonlySet<string>,
): CeloCiFinding | undefined {
  const nameReason = forbiddenName(filePath)
  if (!nameReason || !isRuleEnabled('forbidden-filename', config)) return undefined
  const fingerprint = fingerprintOf('forbidden-filename', filePath)
  if (allowlist.has(fingerprint)) return undefined
  return {
    file: filePath,
    line: 0,
    ruleId: 'forbidden-filename',
    kind: nameReason,
    preview: '[REDACTED:forbidden-filename]',
    fingerprint,
  }
}

/** Scans added lines from a unified git diff purely in memory with masked-only finding previews. */
export function scanUnifiedDiff(diffText: string, config?: CeloCiConfig): CeloCiResult {
  const allowlist = normalizeAllowlist(config)
  const byFile = parseUnifiedDiff(diffText)
  const findings: CeloCiFinding[] = []
  let scannedFiles = 0
  let skippedFiles = 0

  for (const [filePath, bucket] of byFile) {
    if (matchesAnyGlob(filePath, config?.ignorePaths)) {
      skippedFiles++
      continue
    }
    const nameFinding = forbiddenNameFinding(filePath, config, allowlist)
    if (nameFinding) findings.push(nameFinding)
    scannedFiles++
    findings.push(
      ...scanTextForFindings(
        filePath,
        bucket.lines.join('\n'),
        config,
        allowlist,
        bucket.lineNumbers,
      ),
    )
  }

  return { findings, scannedFiles, skippedFiles }
}
