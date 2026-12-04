import { Option } from "effect"
import { describe, expect, it } from "vitest"
import { INTAKE_META_KEY, sessionFromToolResult } from "./mcp/contract.ts"
import { decodeSession, outcomeFromBody, outcomeFromHttp } from "./session.ts"

const session = {
  name: "GITHUB_TOKEN",
  fields: [{ name: "value", sensitive: true }],
  reason: "r",
  expiresAt: 1,
  overwrite: false,
}

describe("session decoding", () => {
  it("P2: names and field names must match their patterns; fields are unique and bounded", () => {
    expect(Option.isSome(decodeSession(session))).toBe(true)
    for (const bad of [
      { ...session, name: "1abc" },
      { ...session, name: "a b" },
      { ...session, fields: [{ name: "Value", sensitive: true }] },
      { ...session, fields: [] },
      {
        ...session,
        fields: Array.from({ length: 17 }, (_, i) => ({ name: `f${i}`, sensitive: true })),
      },
      { ...session, fields: [session.fields[0], session.fields[0]] },
      { ...session, expiresAt: Number.NaN },
      { ...session, overwrite: "yes" },
      null,
      "string",
    ]) {
      expect(Option.isNone(decodeSession(bad))).toBe(true)
    }
  })

  it("I5: the App reads its session and token only from the tool result's _meta", () => {
    const appSession = { ...session, token: "t".repeat(32) }
    expect(
      sessionFromToolResult({ content: [], _meta: { [INTAKE_META_KEY]: appSession } }),
    ).toEqual(Option.some(appSession))
    expect(Option.isNone(sessionFromToolResult({ structuredContent: appSession }))).toBe(true)
    expect(
      Option.isNone(
        sessionFromToolResult({ _meta: { [INTAKE_META_KEY]: { ...session, token: "x" } } }),
      ),
    ).toBe(true)
    expect(Option.isNone(sessionFromToolResult({ _meta: { [INTAKE_META_KEY]: session } }))).toBe(
      true,
    )
    expect(Option.isNone(sessionFromToolResult(undefined))).toBe(true)
  })
})

describe("submit outcomes", () => {
  it("maps every documented localhost response", () => {
    expect(outcomeFromHttp(200, { status: "stored" })._tag).toBe("Stored")
    expect(outcomeFromHttp(400, { error: "invalid", fields: { value: "too_short" } })).toEqual({
      _tag: "Rejected",
      fields: { value: "too_short" },
    })
    expect(outcomeFromHttp(404, { error: "gone" })._tag).toBe("Gone")
    expect(outcomeFromHttp(409, { error: "exists" })._tag).toBe("Exists")
    expect(outcomeFromHttp(503, { error: "unavailable" })._tag).toBe("Unavailable")
  })

  it("anything else is Failed: mismatched status, unknown shapes, unknown problems", () => {
    expect(outcomeFromHttp(200, { error: "gone" })._tag).toBe("Failed")
    expect(outcomeFromHttp(500, { status: "stored" })._tag).toBe("Failed")
    expect(outcomeFromHttp(200, "stored")._tag).toBe("Failed")
    expect(outcomeFromHttp(400, { error: "invalid", fields: { value: "weird" } })._tag).toBe(
      "Failed",
    )
    expect(outcomeFromBody(undefined)._tag).toBe("Failed")
    expect(outcomeFromBody({ status: "stored" })._tag).toBe("Stored")
  })
})
