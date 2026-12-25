/**
 * `scripts/heavy.sh`: one heavy command at a time, the command's own exit
 * code and arguments, and no lock left with a process it leaves behind.
 */
import { spawn, spawnSync } from "node:child_process"
import { mkdtempSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterAll, beforeAll, describe, expect, it } from "vitest"

const SCRIPT = join(import.meta.dirname, "..", "..", "scripts", "heavy.sh")
const HAS_FLOCK = spawnSync("flock", ["--version"]).status === 0

let dir = ""
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "heavy-"))
})
afterAll(() => rmSync(dir, { recursive: true, force: true }))

const env = () => {
  const { HEAVY_LOCK_HELD: _, ...rest } = process.env
  return { ...rest, HEAVY_LOCK: join(dir, "lock"), HEAVY_MIN_MB: "0" }
}
const heavy = (...args: ReadonlyArray<string>) =>
  spawnSync("sh", [SCRIPT, ...args], { env: env(), encoding: "utf8" })

describe("scripts/heavy.sh", () => {
  it("gives the command its arguments unchanged and ends with its exit code", () => {
    expect(heavy("printf", "%s|", "a b", 'c"d').stdout).toBe('a b|c"d|')
    expect(heavy("sh", "-c", "exit 7").status).toBe(7)
    expect(heavy().status).toBe(64)
  })

  it("runs a heavy command inside another one, instead of waiting for itself", () => {
    expect(heavy("sh", SCRIPT, "echo", "inside").stdout).toBe("inside\n")
  })

  // macOS has no flock: the script only runs the command there.
  it.runIf(HAS_FLOCK)("runs two commands one after the other", async () => {
    const log = join(dir, "log")
    const run = (name: string) =>
      new Promise<void>((resolve) => {
        const command = `echo start-${name} >>"$0"; sleep 0.3; echo end-${name} >>"$0"`
        spawn("sh", [SCRIPT, "sh", "-c", command, log], { env: env(), stdio: "ignore" }).on(
          "close",
          () => resolve(),
        )
      })
    await Promise.all([run("a"), run("b")])
    const lines = readFileSync(log, "utf8").trim().split("\n")
    const [first, second] = lines[0] === "start-a" ? ["a", "b"] : ["b", "a"]
    expect(lines).toEqual([`start-${first}`, `end-${first}`, `start-${second}`, `end-${second}`])
  })
})
