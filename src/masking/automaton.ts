/**
 * A byte-level Aho-Corasick automaton that reports, for each input position,
 * the longest pattern ending there. Matching is linear in the input (amortised
 * over failure transitions) whatever the patterns or input look like, so long
 * runs of a secret's first byte cannot blow it up.
 *
 * Tries of secret patterns are mostly long chains, so a state stores its first
 * child inline and only branching states get a `Map`. The root has a dense
 * table.
 */

export interface AutomatonPattern {
  readonly bytes: Uint8Array
  /** Indices of the labels this pattern belongs to (several secrets may share a value). */
  readonly labels: ReadonlyArray<number>
}

export interface Automaton {
  readonly maxLength: number
  readonly step: (state: number, byte: number) => number
  /** Length of the longest pattern that ends in `state`, 0 if none. */
  readonly matchLength: (state: number) => number
  /** Labels of that pattern. */
  readonly matchLabels: (state: number) => ReadonlyArray<number>
}

const NONE = -1

export const buildAutomaton = (patterns: ReadonlyArray<AutomatonPattern>): Automaton => {
  const firstByte: Array<number> = [NONE]
  const firstChild: Array<number> = [NONE]
  const depth: Array<number> = [0]
  const terminal: Array<number> = [NONE] // index into labelSets
  const more = new Map<number, Map<number, number>>()
  const labelSets: Array<ReadonlyArray<number>> = []
  const root = new Int32Array(256).fill(NONE)

  const child = (s: number, b: number): number => {
    if (s === 0) return root[b] as number
    if (firstByte[s] === b) return firstChild[s] as number
    const m = more.get(s)
    return m === undefined ? NONE : (m.get(b) ?? NONE)
  }

  const addChild = (s: number, b: number): number => {
    const t = firstByte.length
    firstByte.push(NONE)
    firstChild.push(NONE)
    depth.push((depth[s] as number) + 1)
    terminal.push(NONE)
    if (s === 0) root[b] = t
    else if (firstByte[s] === NONE) {
      firstByte[s] = b
      firstChild[s] = t
    } else {
      let m = more.get(s)
      if (m === undefined) {
        m = new Map()
        more.set(s, m)
      }
      m.set(b, t)
    }
    return t
  }

  let maxLength = 0
  for (const p of patterns) {
    if (p.bytes.length === 0) continue
    maxLength = Math.max(maxLength, p.bytes.length)
    let s = 0
    for (const b of p.bytes) {
      const c = child(s, b)
      s = c === NONE ? addChild(s, b) : c
    }
    const existing = terminal[s] as number
    if (existing === NONE) {
      terminal[s] = labelSets.length
      labelSets.push([...new Set(p.labels)])
    } else {
      labelSets[existing] = [...new Set([...(labelSets[existing] ?? []), ...p.labels])]
    }
  }

  const n = firstByte.length
  const fail = new Int32Array(n)
  const outLength = new Int32Array(n)
  const outLabels = new Int32Array(n).fill(NONE)

  const children = (s: number): Array<readonly [number, number]> => {
    const out: Array<readonly [number, number]> = []
    if (s === 0) {
      for (let b = 0; b < 256; b++) if (root[b] !== NONE) out.push([b, root[b] as number])
      return out
    }
    if (firstByte[s] !== NONE) out.push([firstByte[s] as number, firstChild[s] as number])
    const m = more.get(s)
    if (m !== undefined) for (const e of m) out.push(e)
    return out
  }

  const queue = new Int32Array(n)
  let qh = 0
  let qt = 0
  queue[qt++] = 0
  while (qh < qt) {
    const s = queue[qh++] as number
    for (const [b, t] of children(s)) {
      if (s === 0) fail[t] = 0
      else {
        let f = fail[s] as number
        for (;;) {
          const c = child(f, b)
          if (c !== NONE) {
            fail[t] = c
            break
          }
          if (f === 0) {
            fail[t] = 0
            break
          }
          f = fail[f] as number
        }
      }
      if (terminal[t] !== NONE) {
        outLength[t] = depth[t] as number
        outLabels[t] = terminal[t] as number
      } else {
        outLength[t] = outLength[fail[t] as number] as number
        outLabels[t] = outLabels[fail[t] as number] as number
      }
      queue[qt++] = t
    }
  }

  // Root transitions become total: a missing edge loops back to the root.
  for (let b = 0; b < 256; b++) if (root[b] === NONE) root[b] = 0

  const firstByteArr = Int32Array.from(firstByte)
  const firstChildArr = Int32Array.from(firstChild)

  const step = (state: number, byte: number): number => {
    let s = state
    for (;;) {
      if (s === 0) return root[byte] as number
      if (firstByteArr[s] === byte) return firstChildArr[s] as number
      const m = more.get(s)
      if (m !== undefined) {
        const c = m.get(byte)
        if (c !== undefined) return c
      }
      s = fail[s] as number
    }
  }

  const empty: ReadonlyArray<number> = []
  return {
    maxLength,
    step,
    matchLength: (state) => outLength[state] as number,
    matchLabels: (state) => {
      const i = outLabels[state] as number
      return i === NONE ? empty : (labelSets[i] ?? empty)
    },
  }
}
