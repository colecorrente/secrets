/**
 * S4: an output cap applied to masked output.
 *
 * The cap only ever sees `MaskedSegment`s, i.e. output the masker has already
 * finalised, so a secret can never be cut into a partial, unmasked prefix by
 * the cap. A token that does not fit is dropped whole, and text is cut at a
 * UTF-8 character boundary, so the cut never leaves half a token or half a
 * character that would garble the output around it.
 */
import type { MaskedSegment } from "./Masker.ts"

/**
 * The largest `n' <= n` such that `bytes.subarray(0, n')` does not end inside
 * a UTF-8 multi-byte sequence. Invalid UTF-8 is cut at `n`.
 */
export const utf8SafeCut = (bytes: Uint8Array, n: number): number => {
  if (n >= bytes.length) return bytes.length
  if (n <= 0) return 0
  // bytes[n] is the first byte left out. If it is a continuation byte, step
  // back to the lead byte of its character (at most 3 steps, index 0
  // included) and cut before it.
  for (let i = n; i >= 0 && i > n - 4; i--) {
    if (((bytes[i] as number) & 0xc0) !== 0x80) return i
  }
  return n
}

export class OutputCap {
  readonly #max: number
  readonly #parts: Array<Uint8Array> = []
  #size = 0
  #truncated = false

  constructor(maxBytes: number) {
    this.#max = Math.max(0, Math.floor(maxBytes))
  }

  /** True once something did not fit; later input is ignored. */
  get truncated(): boolean {
    return this.#truncated
  }

  get size(): number {
    return this.#size
  }

  /** Append masked output. Returns false once the cap has been hit. */
  add(segments: ReadonlyArray<MaskedSegment>): boolean {
    for (const segment of segments) {
      if (this.#truncated) return false
      const room = this.#max - this.#size
      const bytes = segment.bytes
      if (bytes.length <= room) {
        if (bytes.length > 0) this.#parts.push(bytes)
        this.#size += bytes.length
        continue
      }
      if (segment._tag === "Text") {
        const cut = utf8SafeCut(bytes, room)
        if (cut > 0) {
          this.#parts.push(bytes.subarray(0, cut))
          this.#size += cut
        }
      }
      this.#truncated = true
    }
    return !this.#truncated
  }

  bytes(): Uint8Array {
    const out = new Uint8Array(this.#size)
    let o = 0
    for (const p of this.#parts) {
      out.set(p, o)
      o += p.length
    }
    return out
  }
}
