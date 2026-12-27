import { Result } from "effect"
import { describe, expect, it } from "vitest"
import { parseProviderSettings, type ProviderSettingsInput } from "./providerSettings.ts"

const none: ProviderSettingsInput = {
  providers: undefined,
  defaultProvider: undefined,
  vaultSet: false,
  linkVaultsSet: false,
  onePasswordVariableSet: false,
  connectVariableSet: false,
}

const reasonOf = (input: ProviderSettingsInput) => {
  const r = parseProviderSettings(input)
  return Result.isFailure(r) ? r.failure.reason : "ok"
}

describe("parseProviderSettings", () => {
  it("P6: defaults to the local store, which is then the default store", () => {
    expect(parseProviderSettings(none)).toEqual(
      Result.succeed({ providers: ["local"], defaultProvider: "local" }),
    )
  })

  it("P6: the migration refusal applies only while SECRETS_PROVIDERS is unset, and comes first", () => {
    for (const set of [
      { vaultSet: true },
      { linkVaultsSet: true },
      { onePasswordVariableSet: true },
      { vaultSet: true, defaultProvider: "nope" },
    ]) {
      expect(reasonOf({ ...none, ...set })).toBe("migration")
    }
    expect(reasonOf({ ...none, providers: "onepassword", vaultSet: true })).toBe("ok")
    expect(reasonOf({ ...none, providers: "local", onePasswordVariableSet: true })).toBe("ok")
  })

  it("P6: a Connect server's variables are refused exactly while 1Password is enabled", () => {
    const set = { ...none, onePasswordVariableSet: true, connectVariableSet: true }
    expect(reasonOf({ ...set, providers: "onepassword" })).toBe("connect")
    expect(reasonOf({ ...set, providers: "local,onepassword" })).toBe("connect")
    expect(reasonOf({ ...set, providers: "local" })).toBe("ok")
    expect(reasonOf(set)).toBe("migration")
  })

  it("P4: only the shipped ids, exactly, each once, and none empty", () => {
    expect(reasonOf({ ...none, providers: "local,memory" })).toBe("unknown")
    expect(reasonOf({ ...none, providers: "LOCAL" })).toBe("unknown")
    expect(reasonOf({ ...none, providers: `local${String.fromCodePoint(0xa0)}` })).toBe("unknown")
    expect(reasonOf({ ...none, providers: "local,,onepassword" })).toBe("empty")
    expect(reasonOf({ ...none, providers: "local,local" })).toBe("duplicate")
    expect(reasonOf({ ...none, providers: "\tlocal ,onepassword\n" })).toBe("ok")
  })

  it("P6: the default store must be enabled; unset, local wins over 1Password", () => {
    expect(parseProviderSettings({ ...none, providers: "onepassword,local" })).toEqual(
      Result.succeed({ providers: ["onepassword", "local"], defaultProvider: "local" }),
    )
    expect(reasonOf({ ...none, providers: "local", defaultProvider: "onepassword" })).toBe(
      "default-not-enabled",
    )
  })
})
