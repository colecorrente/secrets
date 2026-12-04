/**
 * One output stream of a child: mask, then cap (S4), then turn into text.
 *
 * Output is bytes; a JSON tool result needs a string. Valid UTF-8 is returned
 * as is. Invalid UTF-8 is decoded lossily (each invalid sequence becomes
 * U+FFFD) and the text is then masked and capped again: the replacement
 * character could otherwise complete a value that contains U+FFFD. A masked
 * region that would cut a character is widened to whole characters (see
 * `Masker.ts`), so masking valid UTF-8 keeps it valid.
 */
import { OutputCap } from "../masking/cap.ts"
import type { Masker, MaskStream } from "../masking/Masker.ts"

export interface CollectedOutput {
  readonly text: string
  readonly truncated: boolean
  readonly invalidUtf8: boolean
}

const strict = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true })
const lossy = new TextDecoder("utf-8", { fatal: false, ignoreBOM: true })
const encoder = new TextEncoder()

export class OutputCollector {
  readonly #masker: Masker
  readonly #max: number
  readonly #stream: MaskStream
  readonly #cap: OutputCap
  #ended = false

  constructor(masker: Masker, maxBytes: number) {
    this.#masker = masker
    this.#max = maxBytes
    this.#stream = masker.stream()
    this.#cap = new OutputCap(maxBytes)
  }

  /** Once the cap is hit, further output is drained and dropped without masking. */
  push(chunk: Uint8Array): void {
    if (this.#ended || this.#cap.truncated) return
    this.#cap.add(this.#stream.push(chunk))
  }

  end(): CollectedOutput {
    if (!this.#ended) {
      this.#ended = true
      if (!this.#cap.truncated) this.#cap.add(this.#stream.end())
    }
    const bytes = this.#cap.bytes()
    try {
      return { text: strict.decode(bytes), truncated: this.#cap.truncated, invalidUtf8: false }
    } catch {
      const again = new OutputCap(this.#max)
      again.add(this.#masker.maskSegments(encoder.encode(lossy.decode(bytes))))
      return {
        text: lossy.decode(again.bytes()),
        truncated: this.#cap.truncated || again.truncated,
        invalidUtf8: true,
      }
    }
  }
}
