import { describe, expect, it } from "@effect/vitest"
import { Result, Runtime } from "effect"
import { MAX_LINK_VAULTS } from "../../domain/limits.ts"
import { type InvalidLinkVaults, parseLinkVaults } from "./linkVaults.ts"

const refused = (raw: string, vault = "Agents"): InvalidLinkVaults => {
  const r = parseLinkVaults(raw, vault)
  if (Result.isSuccess(r)) throw new Error(`accepted: ${JSON.stringify(raw)}`)
  return r.failure
}

describe("parseLinkVaults (L4)", () => {
  it("L4: comma-separated vault names, spaces around them ignored, empty entries skipped; empty means linking off", () => {
    expect(Result.getOrThrow(parseLinkVaults("", "Agents"))).toEqual([])
    expect(Result.getOrThrow(parseLinkVaults(" , ,", "Agents"))).toEqual([])
    expect(
      Result.getOrThrow(parseLinkVaults(" Personal ,Shared Team,,ops.prod", "Agents")),
    ).toEqual(["Personal", "Shared Team", "ops.prod"])
  })

  it("L4: an entry a reference cannot name refuses with its position, never quoting it (exit 78)", () => {
    for (const bad of [
      "-flag",
      "--vault=Private",
      "a/b",
      "a\\b",
      "...",
      "x".repeat(101),
      "Priv?ate",
      "Priv#ate",
      "Pri%2Fvate",
      "a=b",
      "\u00C9quipe",
      "a\u202Eb",
      "a\u0000b",
      "Tab\tInside",
      "Two  Spaces",
    ]) {
      const error = refused(`Personal,${bad}`)
      expect(error.reason, JSON.stringify(bad)).toBe("invalid-name")
      expect(error.message).toBe(
        "SECRETS_LINK_VAULTS: entry 2 is not a vault name a link can use (1 to 100 letters, " +
          'digits, spaces, "_", "." or "-", not starting with "-" or a space, without two ' +
          "spaces in a row; use comma-separated vault names)",
      )
      if (bad.length > 3) expect(error.message).not.toContain(bad)
      expect(error[Runtime.errorExitCode]).toBe(78)
    }
  })

  it("L4: the configured vault, in any letter case, refuses to start", () => {
    for (const raw of ["Agents", "Personal,agents", "AGENTS"]) {
      const error = refused(raw, "Agents")
      expect(error.reason).toBe("configured-vault")
      expect(error.message).toMatch(
        /^SECRETS_LINK_VAULTS: entry [12] is the configured vault \(SECRETS_VAULT\), which links may never point into$/,
      )
      expect(error[Runtime.errorExitCode]).toBe(78)
    }
  })

  it("L4: a repeated entry, also differing only by case, refuses to start", () => {
    for (const raw of ["Personal,Personal", "Personal, personal"]) {
      const error = refused(raw)
      expect(error.reason).toBe("duplicate")
      expect(error.message).toBe("SECRETS_LINK_VAULTS: entry 2 repeats an earlier entry")
    }
  })

  it(`L4: more than ${MAX_LINK_VAULTS} vaults refuse to start; exactly ${MAX_LINK_VAULTS} are allowed`, () => {
    const names = Array.from({ length: MAX_LINK_VAULTS + 1 }, (_, i) => `V${i}`)
    expect(refused(names.join(",")).message).toBe(
      `SECRETS_LINK_VAULTS may list at most ${MAX_LINK_VAULTS} vaults`,
    )
    expect(
      Result.getOrThrow(parseLinkVaults(names.slice(0, MAX_LINK_VAULTS).join(","), "Agents")),
    ).toHaveLength(MAX_LINK_VAULTS)
  })
})
