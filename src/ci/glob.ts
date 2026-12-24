function globToRegExp(pattern: string): RegExp {
  const normalized = pattern.replaceAll('\\', '/')
  let out = '^'
  for (let i = 0; i < normalized.length; i++) {
    const ch = normalized[i] ?? ''
    if (ch === '*') {
      if (normalized[i + 1] === '*') {
        if (normalized[i + 2] === '/') {
          out += '(?:.*/)?'
          i += 2
        } else {
          out += '.*'
          i += 1
        }
      } else {
        out += '[^/]*'
      }
    } else if (ch === '?') {
      out += '[^/]'
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      out += `\\${ch}`
    } else {
      out += ch
    }
  }
  out += '$'
  return new RegExp(out)
}

/** Matches a normalized repository-relative path against a glob pattern supporting `*`, `**`, and `?`. */
export function matchesAnyGlob(filePath: string, patterns?: readonly string[]): boolean {
  if (!patterns || patterns.length === 0) return false
  const normalized = filePath.replaceAll('\\', '/')
  return patterns.some((pattern) => globToRegExp(pattern).test(normalized))
}
