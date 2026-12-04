import { describe, expect, it } from "@effect/vitest"
import { Result, Runtime } from "effect"
import { makeCanary } from "../../test/support/canary.ts"
import { OP_CREDENTIAL_ENV, OP_RESERVED_ENV } from "../provider/onepassword/env.ts"
import { parsePassEnv } from "./passEnv.ts"

describe("parsePassEnv (X7)", () => {
  it("X7: parsePassEnv takes comma-separated exact names and refuses anything else without quoting it", () => {
    const deny = ["OP_SERVICE_ACCOUNT_TOKEN", "OP_SESSION_*"]
    expect(Result.getOrThrow(parsePassEnv("", deny))).toEqual([])
    expect(
      Result.getOrThrow(parsePassEnv(" AWS_PROFILE , SSH_AUTH_SOCK,,PATH,AWS_PROFILE,", deny)),
    ).toEqual(["AWS_PROFILE", "SSH_AUTH_SOCK"])
    const canary = makeCanary()
    for (const raw of [`AWS_KEY=${canary}`, "A B", "1ABC", "A-B", "A*", "__proto__", "AÉ"]) {
      const r = parsePassEnv(`OK,${raw}`, deny)
      expect(Result.isFailure(r) && r.failure.reason).toBe("invalid-name")
      expect(Result.isFailure(r) && r.failure.message).toMatch(/entry 2 is not/)
      expect(Result.isFailure(r) && r.failure.message).not.toContain(canary)
    }
    for (const name of ["OP_SERVICE_ACCOUNT_TOKEN", "OP_SESSION_abc"]) {
      const r = parsePassEnv(name, deny)
      expect(Result.isFailure(r) && r.failure.reason).toBe("provider-credential")
    }
    const many = Array.from({ length: 33 }, (_, i) => `V${i}`).join(",")
    expect(Result.isFailure(parsePassEnv(many, deny))).toBe(true)
    expect(Result.isSuccess(parsePassEnv(many.split(",").slice(0, 32).join(","), deny))).toBe(true)
  })

  it("X7 X3: with 1Password's lists, every OP_ name is refused: credentials as credentials, the rest as password-manager variables", () => {
    const parse = (raw: string) => parsePassEnv(raw, OP_RESERVED_ENV, OP_CREDENTIAL_ENV)
    for (const name of [
      "OP_SERVICE_ACCOUNT_TOKEN",
      "OP_SESSION",
      "OP_SESSION_abc",
      "OP_CONNECT_HOST",
    ]) {
      const r = parse(`AWS_PROFILE,${name}`)
      expect(Result.isFailure(r) && r.failure.reason, name).toBe("provider-credential")
      expect(Result.isFailure(r) && r.failure.message).toBe(
        `SECRETS_PASS_ENV: ${name} is a password-manager credential and is never passed to commands`,
      )
    }
    for (const name of ["OP_FORMAT", "OP_RANDOM_TOKEN", "OP_ACCOUNT", "OP_CACHE", "OP_"]) {
      const r = parse(`AWS_PROFILE,${name}`)
      expect(Result.isFailure(r) && r.failure.reason, name).toBe("provider-variable")
      expect(Result.isFailure(r) && r.failure.message).toBe(
        `SECRETS_PASS_ENV: ${name} is a password-manager variable and is never passed to commands`,
      )
      expect(Result.isFailure(r) && r.failure[Runtime.errorExitCode]).toBe(78)
    }
    // Only the exact prefix is reserved; case matters (env names are case-sensitive).
    expect(Result.getOrThrow(parse("XOP_FORMAT,op_format,OPX"))).toEqual([
      "XOP_FORMAT",
      "op_format",
      "OPX",
    ])
  })
})
