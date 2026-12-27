/**
 * The local store under Bun, the shipped runtime. Vitest runs on Node, so
 * this spawns `bun -e` with a small script that drives the real store
 * (`LocalStore.make` over `node:fs`, Bun's own implementation) against
 * planted files and a hostile directory, and prints what it observed as
 * JSON: states and error tags only, never a value.
 */
import { spawnSync } from "node:child_process"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { bunExecutable } from "../../../test/support/bun.ts"
import { makeCanary } from "../../../test/support/canary.ts"
import { assertNoLeaks } from "../../../test/support/leak-scanner.ts"

const REPO = resolve(import.meta.dirname, "../../..")
const isUnix = process.platform === "linux" || process.platform === "darwin"

const SCRIPT = String.raw`
import { chmodSync, linkSync, mkdirSync, readdirSync, renameSync, statSync, symlinkSync, writeFileSync, existsSync } from "node:fs"
import { execFileSync } from "node:child_process"
import { join } from "node:path"
import { Effect, Redacted } from "effect"
import * as LocalStore from "${REPO}/src/provider/local/LocalStore.ts"
import { encodeEntry, fileNameFor } from "${REPO}/src/provider/local/format.ts"
import { LOCAL_EXPIRY_POLICY } from "${REPO}/src/domain/storage.ts"
import { resolveOne } from "../../../test/support/resolve.ts"

const { root, canary } = JSON.parse(await Bun.stdin.text())
const uid = process.getuid()
const out = { runtime: typeof Bun === "undefined" ? "node" : "bun" }
const run = (e) => Effect.runPromise(Effect.result(e))
const tag = (r) => r._tag === "Success" ? "ok" : r.failure._tag + (r.failure.reason ? ":" + r.failure.reason : "")
const states = (r) => r._tag === "Success" ? r.success.map((m) => [m.name, m.unusable ? "unusable" : "live"]) : tag(r)
const store = (dir) => LocalStore.make({ dir, uid, ttl: LOCAL_EXPIRY_POLICY })
const field = (v) => [{ name: "value", sensitive: true, value: Redacted.make(v) }]
const plant = (dir, name, createdAt = Date.now(), life = 3600_000) => {
  const h = { v: 1, name, rev: "0123456789abcdef0123456789abcdef", createdAt, expiresAt: createdAt + life,
    fields: [{ name: "value", sensitive: true }] }
  const path = join(dir, fileNameFor(name))
  writeFileSync(path, Redacted.value(encodeEntry(h, new Map([["value", Redacted.make("planted-value")]]))))
  chmodSync(path, 0o600)
  return path
}

// A round trip, and what landed on disk.
const dir = join(root, "a", "store")
mkdirSync(join(root, "a"), { mode: 0o700 })
const made = await run(store(dir))
const p = made.success
out.make = tag(made)
out.put = tag(await run(p.put("NPM", field(canary), { overwrite: false, ttlSeconds: 3600 })))
const listed = await run(p.list)
out.list = states(listed)
const rev = listed.success[0].revision
const resolved = await run(resolveOne(p, { name: "NPM", field: "value" }, { link: null, revision: rev }))
out.roundTrip = resolved._tag === "Success" && Redacted.value(resolved.success.value) === canary
out.label = resolved._tag === "Success" ? String(resolved.success.value) : tag(resolved)
out.stale = tag(await run(resolveOne(p, { name: "NPM", field: "value" }, { link: null, revision: null })))
const st = statSync(join(dir, fileNameFor("NPM")))
out.entryFile = { mode: (st.mode & 0o7777).toString(8), nlink: st.nlink, files: readdirSync(dir) }
out.dirMode = (statSync(dir).mode & 0o7777).toString(8)
out.caseTwin = tag(await run(p.put("npm", field("other-value"), { overwrite: false, ttlSeconds: 3600 })))

// Planted entries: a FIFO (must not hang), a hard link, a symlink, loose mode.
execFileSync("mkfifo", ["-m", "600", join(dir, fileNameFor("FIFO"))])
linkSync(plant(dir, "HARD"), join(root, "hard-elsewhere"))
const target = plant(join(root, "a"), "LINKED")
symlinkSync(target, join(dir, fileNameFor("LINKED")))
chmodSync(plant(dir, "LOOSE"), 0o644)
plant(dir, "EXPIRED", Date.now() - 2 * 3600_000)
plant(dir, "FUTURE", Date.now() + 10 * 60_000)
out.planted = states(await run(p.list))
out.expiredGone = !existsSync(join(dir, fileNameFor("EXPIRED")))
out.fifoResolve = tag(await run(resolveOne(p, { name: "FIFO", field: "value" }, { link: null, revision: rev })))
out.removeLoose = tag(await run(p.remove("LOOSE")))

// A hostile directory: a symbolic link, then loose permissions.
const real = join(root, "real")
mkdirSync(real, { mode: 0o700 })
symlinkSync(real, join(root, "b"))
out.symlinkDir = tag(await run(store(join(root, "b"))))
chmodSync(dir, 0o750)
out.looseDir = tag(await run(p.list))
out.looseDirMake = tag(await run(store(dir)))
out.looseDirMode = (statSync(dir).mode & 0o7777).toString(8)
console.log(JSON.stringify(out))
`

let root = ""
let result = { stdout: "", stderr: "", status: -1 as number | null }
const canary = makeCanary("bun-store")

beforeAll(() => {
  if (!isUnix) return
  root = mkdtempSync(join(tmpdir(), "secrets-local-bun-"))
  // `-e` from the repository, so `effect` resolves to its node_modules (one instance).
  const r = spawnSync(bunExecutable(), ["-e", SCRIPT], {
    cwd: REPO,
    input: JSON.stringify({ root, canary }),
    encoding: "utf8",
    timeout: 30_000,
    env: { PATH: process.env.PATH ?? "" },
  })
  result = { stdout: r.stdout, stderr: r.stderr, status: r.status }
}, 60_000)

afterAll(() => {
  if (root !== "") rmSync(root, { recursive: true, force: true })
})

const observed = () => JSON.parse(result.stdout) as Record<string, unknown>

describe.runIf(isUnix)("local store under Bun", () => {
  it("S6 T5: the Bun run finished, on Bun, and printed no value", () => {
    expect(result.status, result.stderr).toBe(0)
    expect(observed().runtime).toBe("bun")
    assertNoLeaks("Bun store run", `${result.stdout}\n${result.stderr}`)
  })

  it("T3 T5 C4: a put is one 0600 file named by hex, resolves with its revision only", () => {
    const o = observed()
    expect([o.make, o.put, o.list]).toEqual(["ok", "ok", [["NPM", "live"]]])
    expect(o.roundTrip).toBe(true)
    expect(o.label).toBe("<redacted:NPM.value>")
    expect(o.stale).toBe("SecretChanged")
    expect(o.entryFile).toEqual({ mode: "600", nlink: 1, files: ["4e504d.secret"] })
    expect(o.dirMode).toBe("700")
  })

  it("P5: a name differing only by case is refused", () => {
    expect(observed().caseTwin).toBe("SecretAlreadyExists")
  })

  it("T2 T4: a FIFO, a hard link, a symlink, loose mode and a future entry are unusable; an expired one is deleted", () => {
    const o = observed()
    expect(o.planted).toEqual([
      ["FIFO", "unusable"],
      ["FUTURE", "unusable"],
      ["HARD", "unusable"],
      ["LINKED", "unusable"],
      ["LOOSE", "unusable"],
      ["NPM", "live"],
    ])
    expect(o.expiredGone).toBe(true)
    expect(o.fifoResolve).toBe("SecretUnusable")
    expect(o.removeLoose).toBe("ok")
  })

  it("T1: a symlinked or loose store directory is unavailable and never chmodded", () => {
    const o = observed()
    expect(o.symlinkDir).toBe("ProviderUnavailable:store-unavailable")
    expect(o.looseDir).toBe("ProviderUnavailable:store-unavailable")
    expect(o.looseDirMake).toBe("ProviderUnavailable:store-unavailable")
    expect(o.looseDirMode).toBe("750")
  })
})
