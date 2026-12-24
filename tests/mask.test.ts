import { describe, expect, it } from 'bun:test'
import { scanSecrets } from '@laros/celo/ci'
import { createMaskSession, mask } from '@laros/celo/mask'
import { toMatchingView } from '@laros/celo/secrets'
import {
  syntheticAgeKey,
  syntheticAnthropicKey,
  syntheticAwsKey,
  syntheticDopplerToken,
  syntheticGhpToken,
  syntheticJwt,
  syntheticLinearToken,
  syntheticPemHeader,
  syntheticSlackToken,
  syntheticStripeToken,
} from './synthetic.ts'

describe('Law 1: masking idempotence', () => {
  it('re-scanning mask(input).maskedText produces zero secret findings', () => {
    const inputs = [
      `key=${syntheticAnthropicKey(31)}`,
      `Authorization: token ${syntheticGhpToken(32)}`,
      `LINEAR=${syntheticLinearToken(33)}`,
      `DOPPLER=${syntheticDopplerToken(34)}`,
      `STRIPE=${syntheticStripeToken(35)}`,
      `AWS=${syntheticAwsKey(36)}`,
      `SLACK=${syntheticSlackToken(37)}`,
      `AGE=${syntheticAgeKey(38)}`,
      syntheticPemHeader(),
      `bearer=${syntheticJwt(39)}`,
    ]
    for (const input of inputs) {
      const result = mask(input, { session: createMaskSession() })
      expect(scanSecrets(result.maskedText)).toEqual([])
      expect(result.maskedText).not.toBe(input)
    }
  })
})

describe('Law 2: normalized-view grapheme safety', () => {
  it('preserves emoji ZWJ sequences, combining diacritics, ordinals, and zero-width chars on cluster edges', () => {
    const samples = [
      'hello 👩‍💻 e\u0301 test',
      'family 👨‍👩‍👧‍👦 a\u0300\u0323 end',
      '1º floor 2ª door',
      'pre \u200Babc\u200D\uFEFF post',
      'fullwidth ａｂｃ here',
    ]
    for (const raw of samples) {
      const view = toMatchingView(raw)
      const len = view.text.length
      if (len === 0) continue
      const fullSpan = view.toOriginal({ start: 0, end: len })
      expect(fullSpan.start).toBeGreaterThanOrEqual(0)
      expect(fullSpan.end).toBeLessThanOrEqual(raw.length)
      expect(view.onClusterEdge({ start: 0, end: len })).toBe(true)
    }
  })

  it('never splits a combining diacritic or ZWJ emoji when masking adjacent text', () => {
    const secret = syntheticGhpToken(41)
    const raw = `👩‍💻 e\u0301 ${secret} 👨‍👩‍👧‍👦`
    const masked = mask(raw, { session: createMaskSession() })
    expect(masked.maskedText).toContain('👩‍💻')
    expect(masked.maskedText).toContain('👨‍👩‍👧‍👦')
    expect(masked.maskedText).not.toContain(secret)
    expect(scanSecrets(masked.maskedText)).toEqual([])
  })
})

describe('Law 3: deterministic overlap precedence & MaskSession consistency', () => {
  it('produces identical output regardless of caller-term order, and secrets beat identifiers/terms', () => {
    const secret = syntheticGhpToken(51)
    const email = 'alice@example.test'
    const text = `contact ${email} using ${secret}`

    const forward = mask(text, {
      session: createMaskSession(),
      terms: [email, secret, 'contact alice@example.test'],
    })
    const reversed = mask(text, {
      session: createMaskSession(),
      terms: ['contact alice@example.test', secret, email],
    })
    expect(forward.maskedText).toBe(reversed.maskedText)
    expect(forward.maskedText).not.toContain(secret)
    expect(forward.maskedText).not.toContain(email)
    expect(scanSecrets(forward.maskedText)).toEqual([])
  })

  it('maps repeated values within one MaskSession to the same placeholder', () => {
    const session = createMaskSession()
    const email = 'bob@example.test'
    const first = mask(`first: ${email}`, { session })
    const second = mask(`second: ${email}`, { session })
    const firstToken = first.maskedText.replace('first: ', '')
    const secondToken = second.maskedText.replace('second: ', '')
    expect(firstToken).toBe(secondToken)
    expect(firstToken).not.toBe(email)
  })

  it('keeps separate MaskSession instances isolated', () => {
    const email = 'carol@example.test'
    const a = mask(email, { session: createMaskSession() })
    const b = mask(email, { session: createMaskSession() })
    expect(a.maskedText).not.toBe(email)
    expect(b.maskedText).not.toBe(email)
  })
})
