import { describe, expect, it } from "@effect/vitest"
import {
  ENV_CREDENTIAL_SUFFIXES,
  ENV_DENYLIST,
  ENV_DENYLIST_PREFIXES,
  ENV_DENYLIST_SUFFIXES,
  ENV_TOOL_PREFIXES,
  isDeniedEnvVarName,
} from "./envDenylist.ts"

// The must-allow and must-refuse tables run through `parseEnvVarName` in
// `names.test.ts`; these cover the predicate itself.
describe("isDeniedEnvVarName (X4)", () => {
  it("X4: every table entry is upper case (names are compared upper-cased)", () => {
    for (const entry of [
      ...ENV_DENYLIST,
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
      expect(isDeniedEnvVarName(n), n).toBe(true)
    }
    for (const n of ["MY_CACHE_DIR", "app_config", "SOME_PROXY", "X_SHELL"]) {
      expect(isDeniedEnvVarName(n), n).toBe(true)
    }
  })

  it("X4: tool namespaces are refused unless the name ends with a credential suffix", () => {
    for (const n of ["DOCKER_HOST", "PIP_INDEX", "SSH_AUTH_SOCK", "npm_config_cache"]) {
      expect(isDeniedEnvVarName(n), n).toBe(true)
    }
    for (const n of [
      "DOCKER_PASSWORD",
      "CARGO_REGISTRY_TOKEN",
      "YARN_NPM_AUTH_TOKEN",
      "npm_config_token",
    ]) {
      expect(isDeniedEnvVarName(n), n).toBe(false)
    }
  })

  it("X4: ordinary credential and URL names stay allowed", () => {
    for (const n of ["GITHUB_TOKEN", "DATABASE_URL", "DB_HOST", "STRIPE_KEY", "GOOGLE_API_KEY"]) {
      expect(isDeniedEnvVarName(n), n).toBe(false)
    }
  })
})
