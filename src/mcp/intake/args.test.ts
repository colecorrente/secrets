/**
 * `secret_submit` argument parsing (I5) and the agreement between
 * `parseRequestArgs` and the session port's own request check (P2).
 */
import { describe, expect, it } from "@effect/vitest"
import { Result } from "effect"
import { sealFor, strangersKey } from "../../../test/support/intake/seal.ts"
import { MAX_FIELDS, MAX_REASON_LENGTH, MAX_REMOVED_FIELDS } from "../../domain/limits.ts"
import type { FieldName, SecretName } from "../../domain/names.ts"
import { checkRequest } from "../../intake/sessionRequest.ts"
import { parseRequestArgs, parseSubmitArgs } from "./args.ts"

describe("parseSubmitArgs", () => {
  const sealed = sealFor(strangersKey(), "t", { fields: {} })

  it("I5, I12: exactly { token, cancel: true } or { token, sealed: { enc, ct } }", () => {
    expect(parseSubmitArgs({ token: "t", cancel: true })).toEqual({ _tag: "cancel", token: "t" })
    const parsed = parseSubmitArgs({ token: "t", sealed })
    if (parsed?._tag !== "submit") throw new Error("expected a submit")
    expect(parsed.token).toBe("t")
    expect(Buffer.from(parsed.sealed.enc).toString("base64url")).toBe(sealed.enc)
    expect(Buffer.from(parsed.sealed.ct).toString("base64url")).toBe(sealed.ct)
    for (const input of [
      null,
      "t",
      [],
      {},
      { token: 1, cancel: true },
      { token: 1, sealed },
      { sealed },
      { token: "t" },
      { token: "t", cancel: false },
      { token: "t", cancel: "true" },
      { token: "t", cancel: true, sealed },
      { token: "t", cancel: true, storage: { provider: "local" } },
      { token: "t", sealed, x: 1 },
      { token: "t", sealed, storage: { provider: "local" } },
      { token: "t", sealed: JSON.stringify(sealed) },
      { token: "t", sealed: { ...sealed, storage: { provider: "local" } } },
      { token: "t", sealed: { enc: sealed.enc } },
    ]) {
      expect(parseSubmitArgs(input), JSON.stringify(input)?.slice(0, 120)).toBeUndefined()
    }
  })

  it("I12: a submit with its fields in the clear is malformed, alone or beside a sealed one", () => {
    const fields = { value: { value: "v".repeat(20), sensitive: true } }
    const storage = { provider: "local", ttlSeconds: 3600 }
    for (const input of [
      { token: "t", fields },
      { token: "t", fields, storage },
      { token: "t", fields: {}, sealed },
      { token: "t", fields, sealed, storage },
      { token: "t", sealed: { fields, storage } },
      { token: "t", sealed: fields },
    ]) {
      expect(parseSubmitArgs(input), JSON.stringify(input).slice(0, 120)).toBeUndefined()
    }
  })
})

describe("parseRequestArgs (I11)", () => {
  it("I11: no argument chooses or suggests the store or the lifetime", () => {
    for (const extra of [
      { provider: "local" },
      { provider: "onepassword" },
      { storage: { provider: "local", ttlSeconds: 604_800 } },
      { ttl: "7d" },
      { ttlSeconds: 604_800 },
      { store: "local" },
      { vault: "Agents" },
      { expiresAt: "2030-01-01T00:00:00Z" },
    ]) {
      const parsed = parseRequestArgs({ name: "A", reason: "r", ...extra })
      expect(Result.isFailure(parsed), JSON.stringify(extra)).toBe(true)
      if (Result.isFailure(parsed)) {
        expect(parsed.failure).toContain("where the secret is kept and for how long")
        expect(parsed.failure).not.toMatch(/local|onepassword|604800|7d|Agents/)
      }
    }
  })
})

describe("parseRequestArgs and checkRequest", () => {
  const name = "API_KEY"
  const fieldsOf = (n: number) => Array.from({ length: n }, (_, i) => `f${i}`)
  const port = (
    fields: ReadonlyArray<string>,
    reason: string,
    removed: ReadonlyArray<string> = [],
  ) =>
    checkRequest({
      name: name as SecretName,
      fields: fields as ReadonlyArray<FieldName>,
      reason,
      removedFields: removed as ReadonlyArray<FieldName>,
    })

  it("P2: both accept up to the shared field and reason limits and refuse one more", () => {
    const atLimit = { name, fields: fieldsOf(MAX_FIELDS), reason: "r".repeat(MAX_REASON_LENGTH) }
    expect(Result.isSuccess(parseRequestArgs(atLimit))).toBe(true)
    expect(port(atLimit.fields, atLimit.reason)).toBeUndefined()

    const tooMany = { ...atLimit, fields: fieldsOf(MAX_FIELDS + 1) }
    expect(Result.isFailure(parseRequestArgs(tooMany))).toBe(true)
    expect(port(tooMany.fields, tooMany.reason)?.reason).toBe("too-many-fields")

    const tooLong = { ...atLimit, reason: "r".repeat(MAX_REASON_LENGTH + 1) }
    expect(Result.isFailure(parseRequestArgs(tooLong))).toBe(true)
    expect(port(tooLong.fields, tooLong.reason)?.reason).toBe("reason-too-long")
  })

  it("I6: the port takes up to the removed-fields limit", () => {
    expect(port(["value"], "r", fieldsOf(MAX_REMOVED_FIELDS))).toBeUndefined()
    expect(port(["value"], "r", fieldsOf(MAX_REMOVED_FIELDS + 1))?.reason).toBe(
      "invalid-field-name",
    )
  })
})
