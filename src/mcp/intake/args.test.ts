/**
 * `secret_submit` argument parsing (I5) and the agreement between
 * `parseRequestArgs` and the session port's own request check (P2).
 */
import { describe, expect, it } from "@effect/vitest"
import { Redacted, Result } from "effect"
import { MAX_FIELDS, MAX_REASON_LENGTH, MAX_REMOVED_FIELDS } from "../../domain/limits.ts"
import type { FieldName, SecretName } from "../../domain/names.ts"
import { checkRequest } from "../../intake/sessionRequest.ts"
import { parseRequestArgs, parseSubmitArgs } from "./args.ts"

describe("parseSubmitArgs", () => {
  it("I5: exactly { token, cancel: true } or { token, fields }; anything else is malformed", () => {
    expect(parseSubmitArgs({ token: "t", cancel: true })).toEqual({ _tag: "cancel", token: "t" })
    const parsed = parseSubmitArgs({
      token: "t",
      fields: { value: { value: "v", sensitive: false } },
    })
    expect(parsed?._tag).toBe("submit")
    if (parsed?._tag === "submit") {
      const entry = parsed.submitted.get("value")
      if (entry === undefined || "reference" in entry) throw new Error("expected a value entry")
      expect(entry.sensitive).toBe(false)
      expect(Redacted.value(entry.value)).toBe("v")
    }
    for (const input of [
      null,
      "t",
      [],
      {},
      { token: 1, cancel: true },
      { token: "t" },
      { token: "t", cancel: false },
      { token: "t", cancel: "true" },
      { token: "t", cancel: true, fields: {} },
      { token: "t", fields: {}, x: 1 },
      { token: "t", fields: [] },
      { token: "t", fields: "value" },
      { token: "t", fields: {}, storage: { provider: "local" }, ttlSeconds: 60 },
      { token: "t", fields: {}, provider: "local" },
      { token: "t", cancel: true, storage: { provider: "local" } },
    ]) {
      expect(parseSubmitArgs(input), JSON.stringify(input)).toBeUndefined()
    }
  })

  it("I11: { token, fields, storage } passes storage on exactly as sent, never decoded", () => {
    for (const storage of [
      { provider: "local", ttlSeconds: 3600 },
      { provider: "onepassword" },
      { provider: "elsewhere", ttlSeconds: "forever", extra: [1] },
      "local",
      null,
    ]) {
      const parsed = parseSubmitArgs({ token: "t", fields: {}, storage })
      expect(parsed?._tag).toBe("submit")
      if (parsed?._tag === "submit") expect(parsed.storage).toBe(storage)
    }
    const without = parseSubmitArgs({ token: "t", fields: {} })
    expect(without?._tag === "submit" && without.storage).toBeUndefined()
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
