import { Option } from "effect"
import { describe, expect, it } from "vitest"
import { INTAKE_META_KEY, sessionFromToolResult } from "./mcp/contract.ts"
import { decodeSession, outcomeFromBody } from "./session.ts"

const session = {
  name: "GITHUB_TOKEN",
  fields: ["value"],
  reason: "r",
  expiresAt: 1,
  overwrite: false,
}

describe("session decoding", () => {
  it("P2: names and field names must match their patterns; fields are unique and bounded", () => {
    expect(Option.isSome(decodeSession(session))).toBe(true)
    expect(
      Option.isSome(decodeSession({ ...session, removedFields: ["username", "recovery_codes"] })),
    ).toBe(true)
    for (const bad of [
      { ...session, name: "1abc" },
      { ...session, name: "a b" },
      { ...session, fields: ["Value"] },
      // S5: the agent cannot say whether a field is sensitive.
      { ...session, fields: [{ name: "value", sensitive: false }] },
      { ...session, fields: [] },
      { ...session, fields: Array.from({ length: 17 }, (_, i) => `f${i}`) },
      { ...session, fields: [session.fields[0], session.fields[0]] },
      { ...session, expiresAt: Number.NaN },
      { ...session, overwrite: "yes" },
      // I6: removed fields are field names, unique and bounded.
      { ...session, removedFields: ["Username"] },
      { ...session, removedFields: ["a", "a"] },
      { ...session, removedFields: Array.from({ length: 65 }, (_, i) => `f${i}`) },
      { ...session, removedFields: "username" },
      null,
      "string",
    ]) {
      expect(Option.isNone(decodeSession(bad))).toBe(true)
    }
  })

  it("L2: a link offer is optional; its prefix is a lowercase scheme and its texts are bounded", () => {
    const link = { label: "1Password secret reference", prefix: "op://", example: "op://a/b/c" }
    expect(decodeSession({ ...session, link })).toEqual(Option.some({ ...session, link }))
    expect(Option.isSome(decodeSession({ ...session, link: { ...link, prefix: "mem://" } }))).toBe(
      true,
    )
    for (const bad of [
      { ...link, prefix: "OP://" },
      { ...link, prefix: "op:" },
      { ...link, prefix: "op://x" },
      { ...link, prefix: "" },
      { ...link, prefix: "1p://" },
      { ...link, prefix: `${"a".repeat(17)}://` },
      { ...link, label: "x".repeat(65) },
      { ...link, example: "x".repeat(129) },
      { label: link.label, prefix: link.prefix },
      "op://",
      null,
    ]) {
      expect(Option.isNone(decodeSession({ ...session, link: bad }))).toBe(true)
    }
    const appSession = { ...session, link, token: "t".repeat(32) }
    expect(sessionFromToolResult({ _meta: { [INTAKE_META_KEY]: appSession } })).toEqual(
      Option.some(appSession),
    )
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

describe("submit outcomes (MCP App structuredContent)", () => {
  it("maps every documented secret_submit result", () => {
    expect(outcomeFromBody({ status: "stored" })._tag).toBe("Stored")
    expect(outcomeFromBody({ error: "invalid", fields: { value: "too_short" } })).toEqual({
      _tag: "Rejected",
      fields: { value: "too_short" },
    })
    expect(
      outcomeFromBody({ error: "invalid", fields: { value: "invalid_characters" } })._tag,
    ).toBe("Rejected")
    expect(outcomeFromBody({ error: "gone" })._tag).toBe("Gone")
    expect(outcomeFromBody({ error: "exists" })._tag).toBe("Exists")
    expect(outcomeFromBody({ error: "unavailable" })._tag).toBe("Unavailable")
    expect(outcomeFromBody({ status: "confirming" })._tag).toBe("Confirming")
    expect(outcomeFromBody({ status: "declined" })._tag).toBe("Declined")
    expect(outcomeFromBody({ status: "failed" })._tag).toBe("Failed")
    for (const problem of ["invalid_reference", "link_not_allowed"]) {
      expect(outcomeFromBody({ error: "invalid", fields: { value: problem } })).toEqual({
        _tag: "Rejected",
        fields: { value: problem },
      })
    }
  })

  it("anything else is Unconfirmed: the values reached the host and may be stored", () => {
    expect(outcomeFromBody("stored")._tag).toBe("Unconfirmed")
    expect(outcomeFromBody({ error: "invalid", fields: { value: "weird" } })._tag).toBe(
      "Unconfirmed",
    )
    expect(outcomeFromBody(undefined)._tag).toBe("Unconfirmed")
    expect(outcomeFromBody({ status: "ok" })._tag).toBe("Unconfirmed")
    expect(outcomeFromBody({ status: "Confirming" })._tag).toBe("Unconfirmed")
  })
})
