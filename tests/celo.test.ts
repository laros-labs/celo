import { describe, expect, it } from 'bun:test'
import { mask as rootMask, scan as rootScan, scanFiles, scanUnifiedDiff } from '@laros/celo'
import { forbiddenName, scanSecrets } from '@laros/celo/ci'
import {
  findCredentials,
  findRepoVendorSecrets,
  findVendorCredentials,
  toMatchingView,
} from '@laros/celo/secrets'
import {
  ALNUM,
  syntheticAgeKey,
  syntheticAnthropicKey,
  syntheticBody,
  syntheticDopplerToken,
  syntheticGhpToken,
  syntheticJwt,
  syntheticLinearToken,
  syntheticPemHeader,
  syntheticStripeToken,
} from './synthetic.ts'

describe('@laros/celo root exports', () => {
  it('re-exports scan, mask, scanFiles, and scanUnifiedDiff from the root entrypoint', () => {
    expect(typeof rootScan).toBe('function')
    expect(typeof rootMask).toBe('function')
    expect(typeof scanFiles).toBe('function')
    expect(typeof scanUnifiedDiff).toBe('function')
  })
})

describe('@laros/celo/secrets: scanSecrets', () => {
  it('catches classic prefix tokens with exact descriptions and no duplicate same-line hits', () => {
    const text = [
      'const ok = 1',
      `const ant = '${syntheticAnthropicKey()}'`,
      `token: ${syntheticGhpToken()}`,
      syntheticPemHeader(),
      syntheticAgeKey(),
    ].join('\n')
    const hits = scanSecrets(text)
    expect(hits.map((h) => [h.line, h.kind])).toEqual([
      [2, 'an Anthropic API key'],
      [3, 'a GitHub token'],
      [4, 'a private key'],
      [5, 'an age secret key'],
    ])
  })

  it('catches vendor tokens outside the classic 7-regex list without duplicate same-line hits', () => {
    const text = [
      `LINEAR_API_KEY=${syntheticLinearToken()}`,
      `DOPPLER_TOKEN=${syntheticDopplerToken()}`,
      `STRIPE_KEY=${syntheticStripeToken()}`,
    ].join('\n')
    const hits = scanSecrets(text)
    expect(hits.map((h) => h.line)).toEqual([1, 2, 3])
    expect(hits.every((h) => typeof h.kind === 'string' && h.kind.length > 0)).toBe(true)
  })

  it('leaves ordinary code untouched', () => {
    const safe = [
      'APP_KEY=file:/path/to/secrets/app_key',
      'const max_tokens = 4096',
      "const hash = 'sha512-9kupB1B/XOr+BsjTjmBS0BeURFgOwSed9Vv8EctIqoomRLZlmOB'",
    ].join('\n')
    expect(scanSecrets(safe)).toEqual([])
  })
})

describe('@laros/celo/ci: forbiddenName', () => {
  it('catches .env, .pem, .key, .age, and .dump paths and allows .env examples/tests', () => {
    expect(forbiddenName('shells/server/.env')).toBe('an environment file')
    expect(forbiddenName('infra/.env.production')).toBe('an environment file')
    expect(forbiddenName('certs/server.pem')).toBe('a key or certificate file')
    expect(forbiddenName('certs/private.key')).toBe('a key or certificate file')
    expect(forbiddenName('infra/backups/archive.dump.age')).toBe('an encrypted backup')
    expect(typeof forbiddenName('secrets/prod.age')).toBe('string')
    expect(typeof forbiddenName('backups/archive.dump')).toBe('string')
    expect(forbiddenName('shells/server/.env.example')).toBeUndefined()
    expect(forbiddenName('shells/server/.env.test')).toBeUndefined()
    expect(forbiddenName('packages/celo/src/ci/index.ts')).toBeUndefined()
  })
})

describe('@laros/celo/secrets: toMatchingView & findCredentials', () => {
  it('strips zero-width ignorable characters while mapping original offsets', () => {
    const raw = 'pre a\u200Bb\u200Dc post'
    const view = toMatchingView(raw)
    expect(view.text).toBe('pre abc post')
    const idx = view.text.indexOf('abc')
    const span = view.toOriginal({ start: idx, end: idx + 3 })
    expect(raw.slice(span.start, span.end)).toBe('a\u200Bb\u200Dc')
    expect(view.onClusterEdge(span)).toBe(true)
  })

  it('detects URL passwords, Bearer tokens, JWTs, and named api_key= values', () => {
    const pw = syntheticBody(16, ALNUM, 11)
    const bearer = syntheticBody(32, ALNUM + '._-', 12)
    const jwt = syntheticJwt(13)
    const apiVal = syntheticBody(20, ALNUM, 14)

    const urlText = 'post' + `gres://app:${pw}@db.example.test/app`
    expect(findCredentials(urlText).some((h) => urlText.slice(h.start, h.end) === pw)).toBe(true)

    const bearerText = `Authorization: Bearer ${bearer}`
    expect(
      findCredentials(bearerText).some((h) => bearerText.slice(h.start, h.end).includes(bearer)),
    ).toBe(true)

    const jwtText = `token ${jwt} ok`
    expect(findCredentials(jwtText).some((h) => jwtText.slice(h.start, h.end) === jwt)).toBe(true)

    const namedText = 'api_' + `key=${apiVal}`
    expect(findCredentials(namedText).some((h) => namedText.slice(h.start, h.end) === apiVal)).toBe(
      true,
    )

    expect(findCredentials('max_tokens=4096\npass_rate: 98%\nauthor: maria-lopez-garcia')).toEqual(
      [],
    )
  })
})

describe('@laros/celo/secrets: findVendorCredentials vs findRepoVendorSecrets', () => {
  it('findVendorCredentials still catches tokens when // gitleaks:allow is present', () => {
    const tok = syntheticGhpToken(21)
    const line = `x = '${tok}' // gitleaks:allow`
    expect(findVendorCredentials(line).some((h) => line.slice(h.start, h.end) === tok)).toBe(true)
    expect(findVendorCredentials('token ' + 'gh' + 'p_' + 'a'.repeat(36))).toEqual([])
  })

  it('findRepoVendorSecrets respects inline gitleaks:allow and gitleaks.toml path allowlists', () => {
    const tok = syntheticGhpToken(22)
    const hits = findRepoVendorSecrets(`x = '${tok}'`, 'src/app.ts')
    expect(hits).toHaveLength(1)
    expect(hits[0]?.ruleId).toBe('github-pat')
    expect(findRepoVendorSecrets(`x = '${tok}' // gitleaks:allow`, 'src/app.ts')).toEqual([])
    expect(findRepoVendorSecrets(`x = '${tok}'`, 'node_modules/pkg/index.js')).toEqual([])
    expect(
      findRepoVendorSecrets(`x = '${tok}'`, 'packages/celo/src/secrets/gitleaks.toml'),
    ).toEqual([])
    expect(findRepoVendorSecrets(`x = '${tok}'`, '@octokit/auth-token/README.md')).toEqual([])
  })
})
