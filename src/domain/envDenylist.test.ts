import { describe, expect, it } from "@effect/vitest"
import {
  ENV_CREDENTIAL_NAMES,
  ENV_CREDENTIAL_SUFFIXES,
  ENV_DENYLIST,
  ENV_DENYLIST_PREFIXES,
  ENV_DENYLIST_SUFFIXES,
  ENV_TOOL_PREFIXES,
  envVarNameRefusal,
} from "./envDenylist.ts"

const refused = (name: string) => envVarNameRefusal(name) !== undefined

// The must-allow and must-refuse tables run through `parseEnvVarName` in
// `names.test.ts`; these cover the predicate itself.
describe("envVarNameRefusal (X4)", () => {
  it("X4: every table entry is upper case (names are compared upper-cased)", () => {
    for (const entry of [
      ...ENV_DENYLIST,
      ...ENV_CREDENTIAL_NAMES,
      ...ENV_DENYLIST_PREFIXES,
      ...ENV_DENYLIST_SUFFIXES,
      ...ENV_TOOL_PREFIXES,
      ...ENV_CREDENTIAL_SUFFIXES,
    ]) {
      expect(entry, entry).toBe(entry.toUpperCase())
    }
  })

  it("X4: refuses exact names, prefixes and suffixes in any letter case", () => {
    for (const n of ["PATH", "path", "__proto__", "KUBECONFIG", "LD_PRELOAD", "ld_preload"]) {
      expect(refused(n), n).toBe(true)
    }
    for (const n of ["MY_CACHE_DIR", "app_config", "SOME_PROXY", "X_SHELL"]) {
      expect(refused(n), n).toBe(true)
    }
  })

  it("X4: tool namespaces are refused unless the name ends with a credential suffix", () => {
    for (const n of ["DOCKER_HOST", "PIP_INDEX", "SSH_AUTH_SOCK", "npm_config_cache"]) {
      expect(refused(n), n).toBe(true)
    }
    for (const n of [
      "DOCKER_PASSWORD",
      "CARGO_REGISTRY_TOKEN",
      "YARN_NPM_AUTH_TOKEN",
      "npm_config_token",
    ]) {
      expect(refused(n), n).toBe(false)
    }
  })

  it("X4: a credential on the list of exact names is allowed, and only that name of its family", () => {
    for (const n of ENV_CREDENTIAL_NAMES) {
      expect(refused(n), n).toBe(false)
      // Not a dead entry, and no name beside it passes.
      expect(ENV_DENYLIST.has(n), n).toBe(false)
      for (const other of [`${n}_FILE`, `MY_${n}_PATH`]) expect(refused(other), other).toBe(true)
    }
    for (const n of ["GIT_PASSWORDS", "GIT_TOKEN_", "RUBYGEMS_HOST", "RUBYGEMS_API_KEYS"]) {
      expect(refused(n), n).toBe(true)
    }
    for (const n of ["GIT_HOOK", "WEBHOOK", "MY_SLACK_WEBHOOK", "MAVEN_GPG_PASSPHRASES"]) {
      expect(refused(n), n).toBe(true)
    }
  })

  it("X4 S7: a refusal says which rule it is, and a name chosen as it says is allowed", () => {
    // Harmless names, each caught by its family.
    for (const [name, rule, instead] of [
      ["GIT_PAT", "starts with GIT_", "APP_GIT_PAT"],
      ["RUSTDESK_KEY", "starts with RUST", "APP_RUSTDESK_KEY"],
      ["LESSON_API_KEY", "starts with LESS", "APP_LESSON_API_KEY"],
      ["PYTHONANYWHERE_API_TOKEN", "starts with PYTHON", "APP_PYTHONANYWHERE_API_TOKEN"],
      ["TEAMS_WEBHOOK", "ends with HOOK", "TEAMS_WEBHOOK_URL"],
      ["FIREBASE_CONFIG", "ends with CONFIG", "FIREBASE_CONFIG_VALUE"],
      ["DOCKER_PASS", "starts with DOCKER_", "DOCKER_PASSWORD"],
      ["SSH_PASSPHRASE", "starts with SSH_", "APP_SSH_PASSPHRASE"],
    ] as const) {
      const why = envVarNameRefusal(name)
      expect(why, name).toContain(rule)
      expect(why, name).toContain("harmless ones too")
      expect(why, name).not.toContain(name)
      expect(refused(instead), instead).toBe(false)
    }
    const exact = envVarNameRefusal("KUBECONFIG")
    expect(exact).toContain("use another name")
    expect(exact).not.toContain("harmless")
    expect(exact).not.toContain("KUBECONFIG")
  })

  it("X4: ordinary credential and URL names stay allowed", () => {
    for (const n of ["GITHUB_TOKEN", "DATABASE_URL", "DB_HOST", "STRIPE_KEY", "GOOGLE_API_KEY"]) {
      expect(refused(n), n).toBe(false)
    }
  })
})
