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

describe("storage offer decoding", () => {
  const LOCAL = {
    id: "local",
    label: "local store",
    expiry: { defaultSeconds: 86_400, minSeconds: 60, maxSeconds: 604_800 },
    links: false,
  }
  const ONEPASSWORD = { id: "onepassword", label: "1Password", location: "Agents", links: true }
  const storage = { providers: [LOCAL, ONEPASSWORD], defaultProvider: "local" }

  it("I11: an offer is optional; one or two distinct stores, the default among them", () => {
    expect(decodeSession({ ...session, storage })).toEqual(Option.some({ ...session, storage }))
    expect(
      Option.isSome(
        decodeSession({
          ...session,
          storage: { providers: [ONEPASSWORD], defaultProvider: "onepassword" },
        }),
      ),
    ).toBe(true)
    for (const bad of [
      { providers: [], defaultProvider: "local" },
      { providers: [LOCAL, LOCAL], defaultProvider: "local" },
      { providers: [LOCAL, ONEPASSWORD, LOCAL], defaultProvider: "local" },
      // The default must be offered (an overwrite offers only the existing store).
      { providers: [LOCAL], defaultProvider: "onepassword" },
      { providers: [{ ...LOCAL, id: "memory" }], defaultProvider: "local" },
      { providers: [LOCAL], defaultProvider: "memory" },
      { providers: [{ ...LOCAL, label: "x".repeat(33) }], defaultProvider: "local" },
      {
        providers: [{ ...ONEPASSWORD, location: "x".repeat(101) }],
        defaultProvider: "onepassword",
      },
      { providers: [{ ...LOCAL, links: "yes" }], defaultProvider: "local" },
      { providers: [LOCAL] },
      "local",
      null,
    ]) {
      expect(Option.isNone(decodeSession({ ...session, storage: bad }))).toBe(true)
    }
  })

  it("I11: an expiry policy outside T4's bounds or out of order refuses the session", () => {
    for (const expiry of [
      { defaultSeconds: 86_400, minSeconds: 30, maxSeconds: 604_800 },
      { defaultSeconds: 86_400, minSeconds: 60, maxSeconds: 604_801 },
      { defaultSeconds: 30, minSeconds: 60, maxSeconds: 604_800 },
      { defaultSeconds: 700_000, minSeconds: 60, maxSeconds: 604_800 },
      { defaultSeconds: 86_400.5, minSeconds: 60, maxSeconds: 604_800 },
      { defaultSeconds: 86_400, minSeconds: 60 },
    ]) {
      expect(
        Option.isNone(
          decodeSession({
            ...session,
            storage: { providers: [{ ...LOCAL, expiry }], defaultProvider: "local" },
          }),
        ),
      ).toBe(true)
    }
    const appSession = { ...session, storage, token: "t".repeat(32) }
    expect(sessionFromToolResult({ _meta: { [INTAKE_META_KEY]: appSession } })).toEqual(
      Option.some(appSession),
    )
  })
})

describe("submit outcomes (MCP App structuredContent)", () => {
  it("I2: a stored result may say where and until when; a malformed time is dropped", () => {
    const until = "2026-12-08T14:05:00.000Z"
    expect(outcomeFromBody({ status: "stored", provider: "local", storedUntil: until })).toEqual({
      _tag: "Stored",
      provider: "local",
      storedUntil: Date.parse(until),
    })
    expect(outcomeFromBody({ status: "stored", provider: "onepassword" })).toEqual({
      _tag: "Stored",
      provider: "onepassword",
    })
    for (const bad of [
      "tomorrow",
      "2026-12-08",
      "2026-12-08T14:05:00+01:00",
      "2026-13-40T99:99:99Z",
    ]) {
      expect(outcomeFromBody({ status: "stored", storedUntil: bad })).toEqual({ _tag: "Stored" })
    }
    // A store the form does not know is not a trustworthy answer.
    expect(outcomeFromBody({ status: "stored", provider: "memory" })._tag).toBe("Unconfirmed")
  })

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
