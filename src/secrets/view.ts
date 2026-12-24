import { graphemeSegments } from 'unicode-segmenter/grapheme'

/** A stretch of a text, end exclusive, in UTF-16 indexes. */
export interface Stretch {
  start: number
  end: number
}

/** Characters Unicode marks as ignorable when not shown: the zero-width ones a token can be split with. */
const IGNORABLE = /\p{Default_Ignorable_Code_Point}/gu
/** The ordinal indicators stay as written: NFKC would read `1º` as `1o`. */
const ORDINALS = new Set(['º', 'ª'])
const ASCII = /^[\x00-\x7f]*$/

/** The text the rules read, and the way from a stretch of it back to the characters of the original it covers. */
export interface MatchingView {
  text: string
  toOriginal(stretch: Stretch): Stretch
  onClusterEdge(stretch: Stretch): boolean
}

/**
 * Normalized matching view: each grapheme cluster folded by NFKC on its own, `º` and `ª` kept, and
 * default-ignorable characters dropped so combining marks compose while positions stay mapped to full clusters.
 */
export function toMatchingView(text: string): MatchingView {
  // ASCII is its own NFKC form and holds no ignorable character.
  if (ASCII.test(text)) {
    return { text, toOriginal: (stretch) => stretch, onClusterEdge: () => true }
  }
  let view = ''
  const from: number[] = []
  const to: number[] = []
  for (const { segment, index } of graphemeSegments(text)) {
    const cleaned = segment.replace(IGNORABLE, '')
    if (!cleaned) continue
    const part = ORDINALS.has(cleaned) ? cleaned : cleaned.normalize('NFKC')
    for (let i = 0; i < part.length; i++) {
      from.push(index)
      to.push(index + segment.length)
    }
    view += part
  }
  return {
    text: view,
    toOriginal: ({ start, end }) => ({
      start: from[start] ?? text.length,
      end: end > start ? (to[end - 1] ?? text.length) : (from[start] ?? text.length),
    }),
    onClusterEdge: ({ start, end }) =>
      (start === 0 || from[start] !== from[start - 1]) &&
      (end === view.length || end === 0 || from[end] !== from[end - 1]),
  }
}
