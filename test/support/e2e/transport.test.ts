import { describe, expect, it } from "vitest"
import { Transcript } from "./transport.ts"

const problems = (sent: ReadonlyArray<object>, wrote: ReadonlyArray<object>) => {
  const transcript = new Transcript()
  const lines = (frames: ReadonlyArray<object>) =>
    Buffer.from(frames.map((frame) => `${JSON.stringify(frame)}\n`).join(""))
  transcript.record("stdin", lines(sent))
  transcript.record("stdout", lines(wrote))
  return transcript.frameProblems()
}

const id = { marker: "x" }
const error = { code: -32601, message: "Method not found: nope" }
const NOT_A_FRAME = ["stdout line 1 is not a JSON-RPC message"]

describe("Transcript.frameProblems", () => {
  it("S1: an id that is an object is taken in an error that echoes one the client sent, and nowhere else", () => {
    const request = { jsonrpc: "2.0", id, method: "nope" }
    const echo = { jsonrpc: "2.0", id, error }
    expect(problems([request], [echo])).toEqual([])
    expect(problems([], [echo])).toEqual(NOT_A_FRAME)
    expect(problems([request], [{ ...echo, id: { marker: "y" } }])).toEqual(NOT_A_FRAME)
    expect(problems([request], [{ jsonrpc: "2.0", id, result: {} }])).toEqual(NOT_A_FRAME)
    expect(problems([request], [{ ...echo, extra: 1 }])).toEqual(NOT_A_FRAME)
  })
})
