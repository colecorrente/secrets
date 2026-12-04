import { describe, expect, it } from "vitest"
import { matchesEnvNamePattern } from "../../domain/env.ts"
import {
  isOnePasswordCredential,
  isOnePasswordVariable,
  OP_CREDENTIAL_ENV,
  OP_RESERVED_ENV,
} from "./env.ts"

describe("1Password's variables (X3, X6, X7)", () => {
  it("X3 X7: the whole OP_ prefix is reserved, not only the variables op is known to read", () => {
    for (const name of [
      "OP_SERVICE_ACCOUNT_TOKEN",
      "OP_SESSION",
      "OP_SESSION_abc",
      "OP_CONNECT_HOST",
      "OP_ACCOUNT",
      "OP_CACHE",
      "OP_FORMAT",
      "OP_RANDOM_TOKEN",
      "OP_",
    ]) {
      expect(isOnePasswordVariable(name), name).toBe(true)
      expect(matchesEnvNamePattern(OP_RESERVED_ENV, name), name).toBe(true)
    }
    for (const name of ["XOP_SESSION", "op_session", "OP", "OPX", "PATH"]) {
      expect(isOnePasswordVariable(name), name).toBe(false)
    }
  })

  it("X6: credentials are the token, session and Connect variables, and every credential is reserved", () => {
    for (const name of [
      "OP_SERVICE_ACCOUNT_TOKEN",
      "OP_SESSION",
      "OP_SESSION_x",
      "OP_CONNECT_TOKEN",
    ]) {
      expect(isOnePasswordCredential(name), name).toBe(true)
    }
    for (const name of ["OP_ACCOUNT", "OP_FORMAT", "OP_SESSIONX"]) {
      expect(isOnePasswordCredential(name), name).toBe(false)
    }
    for (const pattern of OP_CREDENTIAL_ENV) {
      expect(isOnePasswordVariable(pattern.replace(/\*$/, "X")), pattern).toBe(true)
    }
  })
})
