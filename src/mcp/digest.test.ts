import { describe, expect, it } from "vitest"
import { callDigest } from "./digest.ts"

const digest = (tool: string, input: unknown) => {
  const bytes = callDigest(tool, input)
  return bytes === undefined ? undefined : Buffer.from(bytes).toString("hex")
}

describe("callDigest", () => {
  it("C7: the same call has one digest, whatever the order of its keys", () => {
    const one = { command: ["a", "b"], env: { A: "X", B: "Y" }, timeoutSeconds: 5 }
    const other = JSON.parse('{"timeoutSeconds":5,"env":{"B":"Y","A":"X"},"command":["a","b"]}')
    expect(digest("run", one)).toMatch(/^[0-9a-f]{64}$/)
    expect(digest("run", other)).toBe(digest("run", one))
  })

  it("C7: every other difference makes another digest", () => {
    const calls: ReadonlyArray<readonly [string, unknown]> = [
      ["run", { command: ["a", "b"] }],
      ["ran", { command: ["a", "b"] }],
      ["run", { command: ["b", "a"] }],
      ["run", { command: ["a,b"] }],
      ["run", { command: ['a","b'] }],
      ["run", { command: ["a", "b", ""] }],
      ["run", { command: ["a", ["b"]] }],
      ["run", { command: { 0: "a", 1: "b" } }],
      ["run", { command: ["a", "b"], env: {} }],
      ["run", { command: ["a", "b"], env: null }],
      ["run", { command: ["a", "b"], timeoutSeconds: 1 }],
      ["run", { command: ["a", "b"], timeoutSeconds: "1" }],
      ["run", { command: ["a", "b"], timeoutSeconds: true }],
      ["run", { command: ["a", "b"], Env: {} }],
      ["run", JSON.parse('{"command":["a","b"],"__proto__":{"env":1}}')],
      ["run", { command: ["a", "B"] }],
      // Two ways to write one letter, and two surrogates JSON can carry alone.
      ["run", { command: ["\u00e9"] }],
      ["run", { command: ["e\u0301"] }],
      ["run", { command: ["\ud800"] }],
      ["run", { command: ["\ud801"] }],
      ["run", undefined],
      ["run", {}],
      ["run", []],
      ["run", "{}"],
    ]
    const digests = calls.map(([tool, input]) => digest(tool, input))
    expect(new Set(digests).size).toBe(calls.length)
  })

  it("C7: arguments nested too deeply to write have none, which equals no other call's", () => {
    let deep: unknown = 1
    for (let i = 0; i < 200_000; i++) deep = [deep]
    expect(callDigest("run", deep)).toBeUndefined()
  })
})
