import { execFileSync } from 'node:child_process'
import { lstatSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  forbiddenName,
  scanFiles,
  scanUnifiedDiff,
  type CeloCiConfig,
  type CeloCiFileInput,
  type CeloCiResult,
} from '../ci/index.ts'

const MAX_BYTES = 2_000_000
const GIT_MAX_BUFFER = 64 * 1024 * 1024

function isBinaryBuffer(buffer: Buffer): boolean {
  return buffer.subarray(0, 8000).includes(0)
}

function readConfig(configPath?: string): CeloCiConfig | undefined {
  if (!configPath) return undefined
  const raw = readFileSync(configPath, 'utf8')
  const parsed: unknown = JSON.parse(raw)
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error(`config file must contain a JSON object: ${configPath}`)
  }
  return parsed as CeloCiConfig
}

function gitLines(cwd: string, args: readonly string[]): string[] {
  const out = execFileSync('git', [...args], { cwd, encoding: 'utf8', maxBuffer: GIT_MAX_BUFFER })
  return out.split('\0').filter((entry) => entry.length > 0)
}

function trackedFiles(cwd: string): string[] {
  return gitLines(cwd, ['ls-files', '-z', '--cached', '--others', '--exclude-standard'])
}

function changedFiles(cwd: string): string[] {
  const files = new Set<string>()
  try {
    for (const file of gitLines(cwd, ['diff', '--name-only', '-z', 'origin/main...HEAD'])) {
      files.add(file)
    }
  } catch {
    // Fallback when origin/main is unavailable.
  }
  for (const args of [
    ['diff', '--name-only', '-z', '--cached'],
    ['diff', '--name-only', '-z'],
    ['ls-files', '-z', '--others', '--exclude-standard'],
  ]) {
    try {
      for (const file of gitLines(cwd, args)) files.add(file)
    } catch {
      // Ignore missing git state.
    }
  }
  return [...files]
}

function readSingleFileInput(
  cwd: string,
  relPath: string,
  maxBytes: number,
): CeloCiFileInput | undefined {
  const absPath = resolve(cwd, relPath)
  let stat
  try {
    stat = lstatSync(absPath)
  } catch {
    return undefined
  }
  if (stat.isSymbolicLink()) {
    return forbiddenName(relPath) ? { path: relPath, content: '' } : undefined
  }
  if (!stat.isFile()) return undefined
  if (stat.size > maxBytes) {
    return forbiddenName(relPath) ? { path: relPath, content: '' } : undefined
  }
  const buffer = readFileSync(absPath)
  if (isBinaryBuffer(buffer)) {
    return forbiddenName(relPath) ? { path: relPath, content: '' } : undefined
  }
  return { path: relPath, content: buffer.toString('utf8') }
}

function loadFileInputs(
  cwd: string,
  paths: readonly string[],
  maxBytes: number,
): { inputs: CeloCiFileInput[]; skippedFiles: number } {
  const inputs: CeloCiFileInput[] = []
  let skippedFiles = 0
  for (const relPath of paths) {
    const input = readSingleFileInput(cwd, relPath, maxBytes)
    if (input) inputs.push(input)
    else skippedFiles++
  }
  return { inputs, skippedFiles }
}

interface ParsedArgs {
  mode: 'all' | 'staged' | 'changed' | 'git-diff' | 'files'
  gitRef?: string
  files: string[]
  configPath?: string
  json: boolean
}

function requireFlagValue(argv: readonly string[], index: number, flag: string): string {
  const value = argv[index]
  if (!value) throw new Error(`${flag} requires a value`)
  return value
}

function collectFileArgs(
  argv: readonly string[],
  start: number,
): { files: string[]; next: number } {
  const files: string[] = []
  let index = start
  while (index < argv.length) {
    const entry = argv[index] ?? ''
    if (entry.startsWith('--')) break
    files.push(entry)
    index++
  }
  if (files.length === 0) throw new Error('--files requires at least one path')
  return { files, next: index - 1 }
}

function parseArgs(argv: readonly string[]): ParsedArgs {
  const parsed: ParsedArgs = { mode: 'all', files: [], json: false }
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] ?? ''
    switch (arg) {
      case '--json':
        parsed.json = true
        break
      case '--staged':
        parsed.mode = 'staged'
        break
      case '--changed':
        parsed.mode = 'changed'
        break
      case '--git-diff': {
        const ref = requireFlagValue(argv, ++i, '--git-diff')
        if (ref.length === 0 || ref.startsWith('-')) {
          throw new Error('--git-diff requires a git ref that does not start with "-"')
        }
        parsed.mode = 'git-diff'
        parsed.gitRef = ref
        break
      }
      case '--config':
        parsed.configPath = requireFlagValue(argv, ++i, '--config')
        break
      case '--files': {
        const collected = collectFileArgs(argv, i + 1)
        parsed.mode = 'files'
        parsed.files.push(...collected.files)
        i = collected.next
        break
      }
      default:
        throw new Error(`unknown option: ${arg}`)
    }
  }
  return parsed
}

function executeScan(
  cwd: string,
  args: ParsedArgs,
  config: CeloCiConfig | undefined,
): CeloCiResult {
  const maxBytes = config?.maxBytes ?? MAX_BYTES
  if (args.mode === 'staged') {
    const diff = execFileSync(
      'git',
      ['-c', 'core.quotePath=false', 'diff', '--cached', '--no-ext-diff', '-U0', '--no-color'],
      { cwd, encoding: 'utf8', maxBuffer: GIT_MAX_BUFFER },
    )
    return scanUnifiedDiff(diff, config)
  }
  if (args.mode === 'git-diff') {
    const diff = execFileSync(
      'git',
      [
        '-c',
        'core.quotePath=false',
        'diff',
        '--no-ext-diff',
        '-U0',
        '--no-color',
        args.gitRef ?? '',
        '--',
      ],
      { cwd, encoding: 'utf8', maxBuffer: GIT_MAX_BUFFER },
    )
    return scanUnifiedDiff(diff, config)
  }
  const paths =
    args.mode === 'changed'
      ? changedFiles(cwd)
      : args.mode === 'files'
        ? args.files
        : trackedFiles(cwd)
  const loaded = loadFileInputs(cwd, paths, maxBytes)
  const result = scanFiles(loaded.inputs, config)
  return { ...result, skippedFiles: result.skippedFiles + loaded.skippedFiles }
}

function printResult(result: CeloCiResult, json: boolean): number {
  if (json) {
    console.log(JSON.stringify(result, null, 2))
    return result.findings.length > 0 ? 1 : 0
  }
  if (result.findings.length === 0) {
    console.log('secrets: nothing that looks like a secret is tracked')
    return 0
  }
  for (const finding of result.findings) {
    const where = finding.line > 0 ? `${finding.file}:${finding.line}` : finding.file
    console.error(`${where}  looks like ${finding.kind}  ${finding.preview}`)
  }
  console.error(
    `\nsecrets: ${result.findings.length} problem(s). Secrets live in files outside the repository.`,
  )
  return 1
}

function runCli(argv: readonly string[]): number {
  let args: ParsedArgs
  let config: CeloCiConfig | undefined
  try {
    args = parseArgs(argv)
    config = readConfig(args.configPath)
  } catch (error) {
    console.error(`celo: ${(error as Error).message}`)
    return 2
  }
  try {
    return printResult(executeScan(process.cwd(), args, config), args.json)
  } catch (error) {
    console.error(`celo: ${(error as Error).message}`)
    return 2
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  process.exit(runCli(process.argv.slice(2)))
}
