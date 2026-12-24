import { describe, expect, it } from 'bun:test'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { scanFiles, scanUnifiedDiff } from '@laros/celo/ci'
import { syntheticAnthropicKey, syntheticGhpToken, syntheticStripeToken } from './synthetic.ts'

const SHA256_HEX_RE = /^[0-9a-f]{64}$/

describe('Law 4: CI masked-only previews & SHA-256 fingerprint allowlist', () => {
  it('never leaks raw secret literals inside CeloCiFinding previews', () => {
    const raw = syntheticGhpToken(61)
    const result = scanFiles([{ path: 'src/config.ts', content: `export const tok = '${raw}'\n` }])
    expect(result.findings.length).toBeGreaterThan(0)
    for (const finding of result.findings) {
      expect(JSON.stringify(finding)).not.toContain(raw)
      if (finding.fingerprint !== undefined) {
        expect(finding.fingerprint).toMatch(SHA256_HEX_RE)
      }
    }
  })

  it('suppresses exact matching finding deterministically with SHA-256 fingerprint allowlist', () => {
    const raw = syntheticAnthropicKey(62)
    const other = syntheticStripeToken(63)
    const files = [
      { path: 'src/a.ts', content: `export const a = '${raw}'\n` },
      { path: 'src/b.ts', content: `export const b = '${other}'\n` },
    ]
    const baseline = scanFiles(files)
    expect(baseline.findings.length).toBe(2)

    const targetFp = baseline.findings.find((f) => f.file === 'src/a.ts')?.fingerprint
    expect(targetFp).toMatch(SHA256_HEX_RE)

    const filtered = scanFiles(files, { allowlistFingerprints: [targetFp!] })
    expect(filtered.findings.length).toBe(1)
    expect(filtered.findings[0]?.file).toBe('src/b.ts')
    expect(JSON.stringify(filtered.findings)).not.toContain(other)
  })

  it('scanUnifiedDiff detects added secrets and skips removed lines', () => {
    const added = syntheticGhpToken(64)
    const removed = syntheticAnthropicKey(65)
    const diff = [
      'diff --git a/src/example.ts b/src/example.ts',
      '--- a/src/example.ts',
      '+++ b/src/example.ts',
      '@@ -1,2 +1,2 @@',
      `-export const oldTok = '${removed}'`,
      `+export const newTok = '${added}'`,
    ].join('\n')

    const result = scanUnifiedDiff(diff)
    expect(result.findings.length).toBe(1)
    expect(result.findings[0]?.file).toBe('src/example.ts')
    expect(JSON.stringify(result.findings)).not.toContain(added)
    expect(JSON.stringify(result.findings)).not.toContain(removed)
  })

  it('respects path globs and rule toggles in scanFiles', () => {
    const raw = syntheticGhpToken(66)
    const files = [
      { path: 'src/live.ts', content: `export const tok = '${raw}'\n` },
      { path: 'fixtures/sample.ts', content: `export const tok = '${raw}'\n` },
    ]
    const excluded = scanFiles(files, { ignorePaths: ['fixtures/**'] })
    expect(excluded.findings.map((f) => f.file)).toEqual(['src/live.ts'])

    const toggled = scanFiles(files, { disabledRules: ['github-pat'] })
    expect(toggled.findings.every((f) => f.ruleId !== 'github-pat')).toBe(true)
  })
})

describe('@laros/celo/cli flags', () => {
  it('supports --files and --json without leaking raw secrets', () => {
    const dir = mkdtempSync(join(tmpdir(), 'celo-cli-test-'))
    try {
      const raw = syntheticGhpToken(67)
      const file = join(dir, 'sample.ts')
      writeFileSync(file, `export const tok = '${raw}'\n`)
      const cliPath = join(import.meta.dirname, '..', 'src', 'cli', 'index.ts')
      const res = spawnSync('bun', [cliPath, '--files', file, '--json'], {
        encoding: 'utf8',
      })
      expect(res.status).not.toBe(0)
      expect(res.stdout).not.toContain(raw)
      expect(res.stderr).not.toContain(raw)
      expect(() => JSON.parse(res.stdout)).not.toThrow()
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('supports --config, --staged, and --git-diff flags without crashing on clean temp repo', () => {
    const dir = mkdtempSync(join(tmpdir(), 'celo-cli-repo-'))
    try {
      spawnSync('git', ['init', '-q'], { cwd: dir })
      spawnSync('git', ['config', 'user.email', 'test@example.test'], { cwd: dir })
      spawnSync('git', ['config', 'user.name', 'Test'], { cwd: dir })
      spawnSync('git', ['commit', '--allow-empty', '-q', '-m', 'init'], { cwd: dir })
      const cfg = join(dir, 'celo.config.json')
      writeFileSync(cfg, JSON.stringify({ allowlistFingerprints: [], ignorePaths: [] }))
      const cliPath = join(import.meta.dirname, '..', 'src', 'cli', 'index.ts')
      for (const args of [
        ['--staged', '--json', '--config', cfg],
        ['--git-diff', 'HEAD', '--json'],
      ]) {
        const res = spawnSync('bun', [cliPath, ...args], { cwd: dir, encoding: 'utf8' })
        expect(res.status).toBe(0)
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
