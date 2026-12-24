const LOWER = 'abcdefghijklmnopqrstuvwxyz'
const UPPER = LOWER.toUpperCase()
const DIGITS = '0123456789'
export const ALNUM = LOWER + UPPER + DIGITS

/** Deterministic high-entropy body generator so tests never commit static secret-like literals. */
export function syntheticBody(length: number, alphabet: string, seed: number): string {
  const chars = [...alphabet]
  let s = seed >>> 0 || 1
  for (let i = chars.length - 1; i > 0; i--) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0
    const j = s % (i + 1)
    ;[chars[i], chars[j]] = [chars[j]!, chars[i]!]
  }
  return Array.from({ length }, (_, i) => chars[i % chars.length]).join('')
}

export const syntheticGhpToken = (seed = 1) => 'gh' + 'p_' + syntheticBody(36, ALNUM, seed)
export const syntheticAnthropicKey = (seed = 2) =>
  'sk-' + 'ant-' + 'api03-' + syntheticBody(40, ALNUM + '-_', seed)
export const syntheticPemHeader = () => ['-----BEGIN', 'PRIVATE KEY-----'].join(' ')
export const syntheticAgeKey = (seed = 3) =>
  'AGE-SECRET-' + 'KEY-1' + syntheticBody(58, '023456789ACDEFGHJKLMNPQRSTUVWXYZ', seed)
export const syntheticLinearToken = (seed = 4) =>
  'lin' + '_api_' + syntheticBody(40, LOWER + DIGITS, seed)
export const syntheticDopplerToken = (seed = 5) => 'dp' + '.pt.' + syntheticBody(43, ALNUM, seed)
export const syntheticStripeToken = (seed = 6) => 'sk_' + 'live_' + syntheticBody(24, ALNUM, seed)
export const syntheticAwsKey = (seed = 7) => 'AK' + 'IA' + syntheticBody(16, UPPER + DIGITS, seed)
export const syntheticSlackToken = (seed = 8) =>
  'xo' + 'xb-' + syntheticBody(12, DIGITS, seed) + '-' + syntheticBody(24, ALNUM, seed + 100)
export const syntheticJwt = (seed = 13) =>
  [
    'ey' + 'JhbGciOiJIUzI1NiJ9',
    'ey' + 'JzdWIiOiJ1MSJ9',
    syntheticBody(43, ALNUM + '-_', seed),
  ].join('.')
