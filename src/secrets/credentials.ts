import { luhn } from './checks.ts'
import type { Stretch } from './view.ts'

/** A credential stretch found by built-in format rules, in UTF-16 indexes. */
export interface CredentialHit {
  start: number
  end: number
  kind: 'credential'
  named?: true
}

/** Whether the first stretch holds the second whole. */
export const contains = (a: Stretch, b: Stretch): boolean => a.start <= b.start && b.end <= a.end

export const ALNUM_BEFORE = '(?<![\\p{L}\\p{N}])'
export const ALNUM_AFTER = '(?![\\p{L}\\p{N}])'

/** Every match of a regex, as it would be found by `matchAll`. */
export const allMatches = (pattern: RegExp, text: string): RegExpExecArray[] => [
  ...text.matchAll(pattern),
]

/** Spaces and dashes out, upper-case: the key of an id or an IBAN. */
export const compact = (text: string): string => text.replace(/[\s-]+/g, '').toUpperCase()

const credential = (start: number, end: number, named = false): CredentialHit => ({
  start,
  end,
  kind: 'credential',
  ...(named ? { named: true as const } : {}),
})

const SIMPLE: RegExp[] = [
  new RegExp(`${ALNUM_BEFORE}(?:sk|pk|rk)-[A-Za-z0-9_-]{8,}`, 'gu'),
  new RegExp(`${ALNUM_BEFORE}key-[0-9a-fA-F]{32}${ALNUM_AFTER}`, 'gu'),
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?:-----)?/g,
  new RegExp(`${ALNUM_BEFORE}Bearer[ \\t]+[A-Za-z0-9._~+/-]+=*`, 'gu'),
  // The value of an Authorization header after its name, whatever the scheme, to the end of the line (RFC 9110 § 11.6.2).
  /(?<=authorization[ \t]*:[ \t]*)\S(?:[^\r\n]*\S)?/giu,
  // Three base64url parts, the first a JSON header (RFC 7519 § 3).
  new RegExp(`${ALNUM_BEFORE}eyJ[A-Za-z0-9_-]*\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+`, 'gu'),
]

/** The password of `scheme://user:password@host`, which runs to the last `@` before the host, as the user may hold one; the rest of the URL stays (RFC 3986 § 3.2.1). */
const URL_PASSWORD = /(?<![a-z0-9+.-])[a-z][a-z0-9+.-]*:\/\/[^\s/?#:]*:([^\s/?#]+)@/dgi

const SECRET_WORD =
  'password|passwd|pwd|passphrase|contraseña|contrasenya|secret|token|api[_-]?key|private[_-]?key'
/**
 * A name that holds a secret word somewhere, then `:` or `=`, then the value up to its closing quote, or up to a space,
 * `,` or `;`. Which words and which values count is `isNamedSecret`'s.
 */
const NAMED = new RegExp(
  `${ALNUM_BEFORE}((?=[\\p{L}\\p{N}_-]*?(?:${SECRET_WORD}))[\\p{L}\\p{N}_-]+)["']?[ \\t]*[:=][ \\t]*` +
    `(?:"([^"\\r\\n]+)"|'([^'\\r\\n]+)'|["']?([^\\s,;"']+))`,
  'giud',
)
/** A line start, or a delimiter before the name: where a key stands, not a word in a sentence ("the secret: we won"). */
const KEY_POSITION = /(?:^[\s*>#-]*|[,;:&?{(["'|=]\s*|\bexport\s+)$/

const PASSWORD_WORDS = new Set([
  'password',
  'passwd',
  'pwd',
  'passphrase',
  'contraseña',
  'contrasenya',
])
const SECRET_WORDS = new Set(['token', 'secret', 'apikey', 'privatekey'])
const AFTER_SECRET = new Set(['key', 'access'])

const GLUED = new RegExp(`(${[...PASSWORD_WORDS, ...SECRET_WORDS].join('|')})(access)?(key)?$`)

/** A segment that ends in a secret word, then `access` and `key` if it has them, as those words. */
function splitGlued(part: string): string[] {
  const found = GLUED.exec(part)
  return found
    ? [found[1] ?? '', ...(found[2] ? ['access'] : []), ...(found[3] ? ['key'] : [])]
    : [part]
}

/** A name's lower-case segments, split at `_`, `-` and camelCase edges; `api` and `private` join a following `key`; a segment that ends in a secret word, with `access` and `key` after it, counts as those words (`pgpassword`, `accesstoken`, `awssecretaccesskey`). */
function segmentsOf(name: string): string[] {
  const parts = name
    .split(/[_-]+|(?<=[\p{Ll}\d])(?=\p{Lu})|(?<=\p{Lu})(?=\p{Lu}\p{Ll})/u)
    .filter(Boolean)
    .map((part) => part.toLowerCase())
  return parts
    .reduce<string[]>((out, part) => {
      const last = out.at(-1)
      if (part === 'key' && (last === 'api' || last === 'private'))
        out[out.length - 1] = last + part
      else out.push(part)
      return out
    }, [])
    .flatMap(splitGlued)
}

/** One run of 8 or more characters mixing letters and digits, or of 16 or more hex or base64 characters. */
const looksLikeCredential = (value: string): boolean =>
  (value.length >= 8 && /^\S+$/.test(value) && /\p{L}/u.test(value) && /\d/.test(value)) ||
  /^[A-Za-z0-9+/_-]{16,}=*$/.test(value)

/**
 * Whether a name's value is a secret: a password word anywhere masks any value; a token or secret
 * word that ends the name, or is followed only by `key` or `access`, masks any value; one followed by other words,
 * and the bare nouns `secret` and `token` away from a key position, mask only a value that looks like a credential.
 */
function isNamedSecret(text: string, m: RegExpExecArray, value: string): boolean {
  const segments = segmentsOf(m[1] ?? '')
  if (segments.some((s) => PASSWORD_WORDS.has(s))) return true
  const at = segments.findLastIndex((s) => SECRET_WORDS.has(s))
  if (at < 0) return false
  const rest = segments.slice(at + 1)
  const bare = /^(?:secret|token)$/i.test(m[1] ?? '')
  if (rest.every((s) => AFTER_SECRET.has(s)) && !bare) return true
  return (
    looksLikeCredential(value) ||
    (bare && KEY_POSITION.test(text.slice(text.lastIndexOf('\n', m.index - 1) + 1, m.index)))
  )
}

/** Digit groups joined by one space, dash or line break each. */
const DIGIT_RUN = /\d+(?:(?: |-|\r?\n)\d+)*/g

/** Groups of four with a last group of one to four. */
const inFours = (groups: readonly string[]): boolean =>
  groups.length > 1 &&
  groups.slice(0, -1).every((g) => g.length === 4) &&
  (groups.at(-1)?.length ?? 5) <= 4

/** A window of digit groups that is a card: 13 to 19 digits, Luhn, a network's first digit or groups of four. */
function isCard(groups: readonly string[]): boolean {
  const digits = groups.join('')
  return luhn(digits) && (/^[2-6]/.test(digits) || inFours(groups))
}

/** Every window of digit groups that holds 13 to 19 digits, longest first, then leftmost. */
function windowsOf(
  groups: readonly { text: string }[],
): { from: number; to: number; digits: number }[] {
  const windows: { from: number; to: number; digits: number }[] = []
  for (let from = 0; from < groups.length; from++) {
    let digits = 0
    for (let to = from; to < groups.length && digits <= 19; to++) {
      digits += groups[to]?.text.length ?? 0
      if (digits >= 13 && digits <= 19) windows.push({ from, to, digits })
    }
  }
  return windows.sort((a, b) => b.digits - a.digits || a.from - b.from)
}

/**
 * The card inside each run of digit groups: the first window, longest first, that passes the rule;
 * the groups around it stay.
 */
function cards(text: string): CredentialHit[] {
  const out: CredentialHit[] = []
  for (const run of allMatches(DIGIT_RUN, text)) {
    const groups = allMatches(/\d+/g, run[0]).map((g) => ({ at: g.index, text: g[0] }))
    const taken: { from: number; to: number }[] = []
    for (const w of windowsOf(groups)) {
      const group = groups.slice(w.from, w.to + 1)
      if (taken.some((t) => w.from <= t.to && t.from <= w.to) || !isCard(group.map((g) => g.text)))
        continue
      taken.push(w)
      const [first, last] = [group[0], group.at(-1)] as [(typeof group)[0], (typeof group)[0]]
      out.push(credential(run.index + first.at, run.index + last.at + last.text.length))
    }
  }
  return out
}

/** Credentials in built-in formats (provider prefixes, private keys, JWTs, bearer/authorization headers, URL passwords, named secret values, and Luhn payment cards). */
export function findCredentials(text: string): CredentialHit[] {
  const simple = SIMPLE.flatMap((pattern) =>
    allMatches(pattern, text).map((m) => credential(m.index, m.index + m[0].length)),
  )
  const named = allMatches(NAMED, text).flatMap((m) => {
    const at = m.indices?.[2] ?? m.indices?.[3] ?? m.indices?.[4]
    return at && isNamedSecret(text, m, text.slice(at[0], at[1]))
      ? [credential(at[0], at[1], true)]
      : []
  })
  const passwords =
    text.includes('://') && text.includes('@')
      ? allMatches(URL_PASSWORD, text).flatMap((m) => {
          const at = m.indices?.[1]
          return at ? [credential(at[0], at[1], true)] : []
        })
      : []
  return [...simple, ...named, ...passwords, ...cards(text)]
}
