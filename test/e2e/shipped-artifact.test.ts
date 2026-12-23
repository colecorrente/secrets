/**
 * P4: the in-memory provider is not part of what ships.
 *
 * Source mode bundles the CLI entrypoint with `bun build` and inspects the
 * bundle; binary mode inspects `SECRETS_BIN` itself. Each check has a positive
 * control (a string that must be present) so an unreadable or empty artifact
 * cannot pass by accident.
 */
import { spawnSync } from "node:child_process"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { afterAll, describe, expect, it } from "vitest"
import { IN_MEMORY_PROVIDER_MARKER } from "../../src/provider/InMemory.ts"
import { bunExecutable, REPO_ROOT, serverMode } from "../support/e2e/harness.ts"

const dir = mkdtempSync(join(tmpdir(), "secrets-artifact-"))
afterAll(() => rmSync(dir, { recursive: true, force: true }))

const bundle = (entry: string): Buffer => {
  const out = join(dir, `${entry.replace(/[^a-z]/gi, "_")}.js`)
  const r = spawnSync(bunExecutable(), ["build", entry, "--target", "bun", "--outfile", out], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  })
  if (r.status !== 0) throw new Error(`bun build failed: ${r.stderr}`)
  return readFileSync(out)
}

const contains = (haystack: Buffer, needle: string) => haystack.indexOf(Buffer.from(needle)) !== -1

describe(`shipped artifact (${serverMode()})`, () => {
  it("P4: control: a bundle that uses InMemory contains its marker", () => {
    // Uses it as the CLI would. With the module itself as the entry, a string
    // that nothing uses would be there too.
    const entry = join(dir, "uses.ts")
    const provider = JSON.stringify(join(REPO_ROOT, "src/provider/InMemory.ts"))
    writeFileSync(entry, `import { layer } from ${provider}\nconsole.log(layer())\n`)
    expect(contains(bundle(entry), IN_MEMORY_PROVIDER_MARKER)).toBe(true)
  })

  it("P4: the CLI bundle does not contain the in-memory provider", () => {
    const artifact =
      serverMode() === "binary"
        ? readFileSync(resolve(process.env.SECRETS_BIN as string))
        : bundle("src/bin.ts")
    expect(contains(artifact, "OP_SERVICE_ACCOUNT_TOKEN")).toBe(true) // control: strings survive
    expect(contains(artifact, IN_MEMORY_PROVIDER_MARKER)).toBe(false)
  })
})
