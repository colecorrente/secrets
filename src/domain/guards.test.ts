import { describe, expect, it } from "@effect/vitest"
import { hasExactKeys, isPlainObject } from "./guards.ts"

describe("isPlainObject", () => {
  it("accepts non-null, non-array objects", () => {
    expect(isPlainObject({})).toBe(true)
    expect(isPlainObject({ a: 1 })).toBe(true)
    expect(isPlainObject(Object.create(null))).toBe(true)
    expect(isPlainObject(JSON.parse('{"__proto__":{"x":1}}'))).toBe(true)
  })

  it("refuses null, arrays and primitives", () => {
    for (const u of [null, undefined, [], [1], "x", 1, true, 1n, Symbol("s"), () => 1]) {
      expect(isPlainObject(u), String(typeof u)).toBe(false)
    }
  })
})

describe("hasExactKeys", () => {
  it("is true only when the own keys are exactly the given ones, in any order", () => {
    expect(hasExactKeys({ a: 1, b: 2 }, ["a", "b"])).toBe(true)
    expect(hasExactKeys({ b: 2, a: 1 }, ["a", "b"])).toBe(true)
    expect(hasExactKeys({}, [])).toBe(true)
    expect(hasExactKeys({ a: 1 }, ["a", "b"])).toBe(false)
    expect(hasExactKeys({ a: 1, b: 2, c: 3 }, ["a", "b"])).toBe(false)
    expect(hasExactKeys({ a: 1, c: 3 }, ["a", "b"])).toBe(false)
  })

  it("ignores inherited keys, counts a JSON `__proto__` key as an own key", () => {
    const inherited = Object.create({ b: 2 }) as Record<string, unknown>
    inherited.a = 1
    expect(hasExactKeys(inherited, ["a", "b"])).toBe(false)
    expect(hasExactKeys(inherited, ["a"])).toBe(true)
    const parsed = JSON.parse('{"a":1,"__proto__":{"b":2}}') as Record<string, unknown>
    expect(hasExactKeys(parsed, ["a"])).toBe(false)
    expect(hasExactKeys(parsed, ["a", "__proto__"])).toBe(true)
  })
})
