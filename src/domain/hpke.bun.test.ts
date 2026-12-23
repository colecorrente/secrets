/**
 * The HPKE checks again on Bun, whose WebCrypto the server opens with. Vitest
 * runs on Node, so this launches `test/support/hpke/bun-checks.ts`.
 */
import { execFileSync } from "node:child_process"
import { resolve } from "node:path"
import { expect, it } from "vitest"
import { bunExecutable } from "../../test/support/bun.ts"
import { hpkeChecks } from "../../test/support/hpke/checks.ts"

it("I12: every HPKE check, the RFC 9180 vectors among them, holds on Bun too", async () => {
  const launcher = resolve(import.meta.dirname, "../../test/support/hpke/bun-checks.ts")
  const out = JSON.parse(execFileSync(bunExecutable(), [launcher], { encoding: "utf8" })) as {
    version: string
    results: Record<string, boolean>
  }
  expect(out.version).toMatch(/^\d+\.\d+\.\d+/)
  const names = Object.keys(await hpkeChecks())
  expect(names.length).toBeGreaterThan(10)
  expect(out.results).toEqual(Object.fromEntries(names.map((name) => [name, true])))
})
