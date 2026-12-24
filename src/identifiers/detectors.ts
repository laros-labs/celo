import type { Validator } from 'stdnum'
import { countrySpecs, isValidIBAN } from 'ibantools'
import {
  findPhoneNumbersInText,
  parsePhoneNumberFromString,
  type CountryCode,
} from 'libphonenumber-js/min'

const ALNUM_BEFORE = '(?<![\\p{L}\\p{N}])'
const ALNUM_AFTER = '(?![\\p{L}\\p{N}])'
const allMatches = (pattern: RegExp, text: string): RegExpExecArray[] => [...text.matchAll(pattern)]
const compact = (text: string): string => text.replace(/[\s-]+/g, '').toUpperCase()

interface Span {
  start: number
  end: number
}

/** A structured identifier detected in plain text, in UTF-16 indexes. */
export interface IdentifierHit {
  start: number
  end: number
  kind: 'IBAN' | 'Phone' | 'ID' | 'Email'
  key: string
  ruleId: string
}

/** Country-code to `stdnum` personal-ID validator names. */
export const PERSON_VALIDATOR_NAMES: Readonly<Record<string, readonly string[]>> = {
  AD: ['nrt'],
  AF: ['tin'],
  AI: ['tin'],
  AL: ['nipt'],
  AM: ['tin'],
  AO: ['nif', 'bi'],
  AR: ['cuit', 'dni'],
  AT: ['vnr'],
  AU: ['tfn'],
  AW: ['tin'],
  AZ: ['pin', 'tin'],
  BA: ['jmbg'],
  BB: ['tin'],
  BD: ['nid'],
  BE: ['bis', 'insz', 'nn'],
  BG: ['egn', 'pnf', 'vat'],
  BR: ['cpf'],
  BY: ['unp'],
  BZ: ['tin'],
  CA: ['sin'],
  CH: ['ssn'],
  CK: ['tin'],
  CL: ['run'],
  CN: ['ric'],
  CO: ['nit'],
  CR: ['cpf', 'cr'],
  CU: ['ni'],
  CW: ['tin'],
  CZ: ['rc'],
  DE: ['idnr', 'svnr'],
  DK: ['cpr'],
  DO: ['cedula'],
  EC: ['ci'],
  EE: ['ik'],
  ES: ['dni', 'nie'],
  ET: ['nid'],
  FI: ['hetu'],
  FJ: ['tin'],
  FR: ['nif', 'nir'],
  GB: ['nino', 'utr'],
  GD: ['tin'],
  GE: ['nid', 'tin'],
  GH: ['tin'],
  GR: ['amka'],
  GT: ['cui'],
  HK: ['hkid'],
  HR: ['oib'],
  HU: ['anum'],
  ID: ['nik', 'npwp'],
  IE: ['pps'],
  IL: ['idnr'],
  IN: ['aadhaar'],
  IS: ['kennitala'],
  IT: ['codicefiscale'],
  JM: ['tin'],
  KR: ['rrn'],
  LI: ['peid'],
  LT: ['asmens'],
  LV: ['pvn'],
  ME: ['jmbg'],
  MK: ['jmbg'],
  MU: ['nid'],
  MX: ['curp', 'rfc'],
  MY: ['nric'],
  MZ: ['bi', 'nuit'],
  NG: ['nid'],
  NL: ['onderwijsnummer', 'bsn'],
  NO: ['fodselsnummer'],
  NP: ['nid'],
  NZ: ['ird'],
  PE: ['cui', 'ce'],
  PK: ['cnic'],
  PL: ['pesel'],
  PT: ['nif'],
  PY: ['ruc', 'cedula'],
  RO: ['cnp'],
  RS: ['jmbg'],
  RU: ['inn'],
  SC: ['tin'],
  SE: ['personnummer'],
  SI: ['jmbg'],
  SK: ['rc'],
  SV: ['nit'],
  TH: ['idnr'],
  TR: ['tckimlik'],
  TT: ['nid'],
  TW: ['ubn'],
  TZ: ['nid'],
  UA: ['rntrc'],
  US: ['ssn'],
  UY: ['nie', 'cedula'],
  VN: ['mst'],
  ZA: ['tin', 'idnr'],
}

const validatorsByCountry = new Map<string, readonly Validator[]>()
const loadingByCountry = new Map<string, Promise<readonly Validator[]>>()

/** Loads the country's `stdnum/<country>` module once and caches its personal-ID validators. */
export async function openPersonalIdValidators(phoneRegion: string): Promise<void> {
  const code = phoneRegion.toUpperCase()
  if (validatorsByCountry.has(code)) return
  const pending = loadingByCountry.get(code)
  if (pending) {
    await pending
    return
  }
  const names = PERSON_VALIDATOR_NAMES[code]
  if (!names || names.length === 0) {
    validatorsByCountry.set(code, [])
    return
  }
  const load = import(`stdnum/${code.toLowerCase()}`).then(
    (mod: Record<string, Validator | undefined>) => {
      const loaded = names.flatMap((name) => {
        const validator = mod[name]
        return validator && typeof validator.validate === 'function' ? [validator] : []
      })
      validatorsByCountry.set(code, loaded)
      loadingByCountry.delete(code)
      return loaded
    },
  )
  loadingByCountry.set(code, load)
  await load
}

/** Letters and digits in groups of up to four, spaces optional: as much as any country's IBAN can run to. */
const IBAN = new RegExp(`${ALNUM_BEFORE}[A-Z]{2}\\d{2}(?: ?[A-Z0-9]{1,4}){2,8}`, 'giu')

function ibanIn(text: string, m: RegExpExecArray): IdentifierHit | undefined {
  const spec = countrySpecs[m[0].slice(0, 2).toUpperCase()]
  const chars: string[] = []
  let end = 0
  for (let i = 0; i < m[0].length && chars.length < (spec?.chars ?? 0); i++) {
    if (m[0][i] === ' ') continue
    chars.push(m[0][i]?.toUpperCase() ?? '')
    end = m.index + i + 1
  }
  if (chars.length !== spec?.chars || /[\p{L}\p{N}]/u.test(text[end] ?? '')) return undefined
  const key = chars.join('')
  return isValidIBAN(key) ? { start: m.index, end, kind: 'IBAN', key, ruleId: 'iban' } : undefined
}

function ibans(text: string): IdentifierHit[] {
  const pattern = new RegExp(IBAN)
  const out: IdentifierHit[] = []
  for (let m = pattern.exec(text); m; m = pattern.exec(text)) {
    const hit = ibanIn(text, m)
    out.push(...(hit ? [hit] : []))
    pattern.lastIndex = hit ? hit.end : m.index + 1
  }
  return out
}

/** Canonical E.164 digit key for a phone number parsed in `phoneRegion`, falling back to raw digits. */
export function phoneKey(text: string, phoneRegion: string): string {
  const parsed = parsePhoneNumberFromString(text, phoneRegion as CountryCode)
  return (parsed?.number ?? text).replace(/\D/g, '')
}

const OCTET = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)'
const IPV4 = new RegExp(`(?<![+\\d.])${OCTET}(?:\\.${OCTET}){3}(?!\\.\\d|\\d)`, 'gu')
const DECIMAL = /(?<![+\d.])\d+\.\d+(?!\.\d|\d)/gu

function excludedPhoneSpans(text: string): Span[] {
  return [...allMatches(IPV4, text), ...allMatches(DECIMAL, text)].map((m) => ({
    start: m.index,
    end: m.index + m[0].length,
  }))
}

function blankPhoneSpans(text: string, spans: readonly Span[]): string {
  if (spans.length === 0) return text
  const sorted = [...spans].sort((a, b) => a.start - b.start)
  let out = ''
  let at = 0
  for (const s of sorted) {
    if (s.end <= at) continue
    const from = Math.max(at, s.start)
    out += text.slice(at, from) + ' '.repeat(s.end - from)
    at = s.end
  }
  return out + text.slice(at)
}

function phones(text: string, region: string): IdentifierHit[] {
  const excluded = excludedPhoneSpans(text)
  const input = blankPhoneSpans(text, excluded)
  return findPhoneNumbersInText(input, region as CountryCode).flatMap((found) => {
    const { startsAt: start, endsAt: end } = found
    const edge = /[\p{L}\p{N}]/u
    if (
      !found.number.isValid() ||
      edge.test(text[start - 1] ?? '') ||
      edge.test(text[end] ?? '') ||
      excluded.some((s) => start < s.end && s.start < end)
    )
      return []
    return [
      {
        start,
        end,
        kind: 'Phone' as const,
        key: found.number.number.replace(/\D/g, ''),
        ruleId: 'phone',
      },
    ]
  })
}

const PERSONAL_ID = new RegExp(
  `${ALNUM_BEFORE}(?=[A-Za-z0-9-]*\\d)[A-Za-z0-9]+(?:-[A-Za-z])?${ALNUM_AFTER}`,
  'gu',
)

function personalIds(text: string, phoneRegion: string): IdentifierHit[] {
  const validators = validatorsByCountry.get(phoneRegion.toUpperCase()) ?? []
  if (validators.length === 0) return []
  return allMatches(PERSONAL_ID, text).flatMap((m) =>
    validators.some((v) => v.validate(m[0]).isValid)
      ? [
          {
            start: m.index,
            end: m.index + m[0].length,
            kind: 'ID' as const,
            key: compact(m[0]),
            ruleId: 'personal-id',
          },
        ]
      : [],
  )
}

const LOCAL_CHAR = /^[\p{L}\p{N}\p{M}.!#$%&'*+/=?^_`{|}~-]$/u
const DOMAIN_LABEL = '[\\p{L}\\p{N}](?:[\\p{L}\\p{N}\\p{M}-]{0,61}[\\p{L}\\p{N}\\p{M}])?'
const EMAIL_DOMAIN = new RegExp(
  `${DOMAIN_LABEL}(?:\\.${DOMAIN_LABEL})+(?![\\p{L}\\p{N}\\p{M}-])`,
  'uy',
)
const LEADING_MARK = /^\p{M}/u
const URL_PASSWORD_AT = /(?<![a-z0-9+.-])[a-z][a-z0-9+.-]*:\/\/[^\s/?#:]*:[^\s/?#]+@/gi

function codePointWidthBefore(text: string, index: number): 1 | 2 {
  if (index < 2) return 1
  const hi = text.charCodeAt(index - 2)
  const lo = text.charCodeAt(index - 1)
  return lo >= 0xdc00 && lo <= 0xdfff && hi >= 0xd800 && hi <= 0xdbff ? 2 : 1
}

function emailLocalStart(text: string, at: number, minStart: number): number | undefined {
  let start = at
  while (start > minStart) {
    const step = codePointWidthBefore(text, start)
    const ch = text.slice(start - step, start)
    if (!LOCAL_CHAR.test(ch) || (ch === '/' && text[start - 2] === '/')) break
    start -= step
  }
  while (start < at) {
    const ch = String.fromCodePoint(text.codePointAt(start) ?? 0)
    if (ch !== '.' && ch !== '/' && !LEADING_MARK.test(ch)) break
    start += ch.length
  }
  return start === at || text[at - 1] === '.' ? undefined : start
}

function findEmails(text: string): IdentifierHit[] {
  if (!text.includes('@')) return []
  const skipAt = text.includes('://')
    ? [...text.matchAll(URL_PASSWORD_AT)].map((m) => [m.index, m.index + m[0].length] as const)
    : []
  const out: IdentifierHit[] = []
  let minStart = 0
  for (let at = text.indexOf('@'); at >= 0; at = text.indexOf('@', minStart)) {
    const start = skipAt.some(([from, to]) => at >= from && at < to)
      ? undefined
      : emailLocalStart(text, at, minStart)
    EMAIL_DOMAIN.lastIndex = at + 1
    const domain = start === undefined ? null : EMAIL_DOMAIN.exec(text)
    if (start === undefined || !domain) {
      minStart = at + 1
      continue
    }
    const end = at + 1 + domain[0].length
    out.push({
      start,
      end,
      kind: 'Email',
      key: text.slice(start, end).toLowerCase(),
      ruleId: 'email',
    })
    minStart = end
  }
  return out
}

const LABELLED = new RegExp(
  `${ALNUM_BEFORE}(?:passport|pasaporte|passaport|passeport|DNI|NIE|NIF|ID no\\.|ID number|ID card|national ID)` +
    `(?:[ \\t]*(?::|#|no\\.|nº))?[ \\t]*([A-Za-z0-9-]{5,20})(?![A-Za-z0-9-])`,
  'giud',
)

function labelled(text: string): IdentifierHit[] {
  return allMatches(LABELLED, text).flatMap((m) => {
    const at = m.indices?.[1]
    const run = m[1] ?? ''
    if (!at || (run.match(/\d/g)?.length ?? 0) < 2) return []
    return [
      {
        start: at[0],
        end: at[1],
        kind: 'ID' as const,
        key: compact(run),
        ruleId: 'labelled-id',
      },
    ]
  })
}

/** Structured identifiers detected by format and checksum (IBAN, phone, national ID, email, labelled ID). */
export function findIdentifiers(text: string, phoneRegion: string): IdentifierHit[] {
  return [
    ...ibans(text),
    ...phones(text, phoneRegion),
    ...personalIds(text, phoneRegion),
    ...findEmails(text),
    ...labelled(text),
  ]
}
