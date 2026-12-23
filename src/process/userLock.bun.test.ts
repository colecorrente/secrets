import { spawn, spawnSync } from "node:child_process"
import { chmodSync, mkdtempSync, rmSync, statSync, symlinkSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import { bunExecutable } from "../../test/support/bun.ts"
import { fallbackDir, isPrivateDir, runtimeDirCandidates } from "./userLock.ts"

const REPO = join(import.meta.dirname, "..", "..")
const isUnix = process.platform === "linux" || process.platform === "darwin"
const dir = (over: Partial<Parameters<typeof isPrivateDir>[0] & object>) => ({
  isDirectory: true,
  isSymbolicLink: false,
  uid: 1000,
  mode: 0o40700,
  ...over,
})

describe("per-user provider lock (X6)", () => {
  it("X6: only a real directory owned by the user with mode 0700 anchors the lock", () => {
    expect(isPrivateDir(dir({}), 1000)).toBe(true)
    expect(isPrivateDir(dir({ mode: 0o40750 }), 1000)).toBe(false)
    expect(isPrivateDir(dir({ mode: 0o40701 }), 1000)).toBe(false)
    expect(isPrivateDir(dir({ uid: 0 }), 1000)).toBe(false)
    expect(isPrivateDir(dir({ isSymbolicLink: true }), 1000)).toBe(false)
    expect(isPrivateDir(dir({ isDirectory: false }), 1000)).toBe(false)
    expect(isPrivateDir(undefined, 1000)).toBe(false)
  })

  it("X6: candidates are $XDG_RUNTIME_DIR (absolute only), then /run/user/<uid> on Linux", () => {
    expect(runtimeDirCandidates({ XDG_RUNTIME_DIR: "/x" }, "linux", 5)).toEqual([
      "/x",
      "/run/user/5",
    ])
    expect(runtimeDirCandidates({ XDG_RUNTIME_DIR: "rel" }, "linux", 5)).toEqual(["/run/user/5"])
    expect(runtimeDirCandidates({}, "darwin", 5)).toEqual([])
    expect(fallbackDir("/home/u", "linux")).toBe("/home/u/.local/state/secrets")
    expect(fallbackDir("/Users/u", "darwin")).toBe("/Users/u/Library/Application Support/secrets")
  })

  // Real flock(2) under Bun, in separate processes.
  const work: Array<string> = []
  afterEach(() => {
    for (const d of work.splice(0)) rmSync(d, { recursive: true, force: true })
  })
  const privateDir = () => {
    const d = mkdtempSync(join(tmpdir(), "secrets-lock-test-"))
    chmodSync(d, 0o700)
    work.push(d)
    return d
  }
  /**
   * Opens the lock in a Bun of its own, only ever in the test's directories:
   * the real candidates would lead to the developer's own when one is refused.
   */
  const OPEN = (places: { runtimeDirs: Array<string>; home?: string }) =>
    `const { openUserLock } = await import("./src/process/userLock.ts"); const o = openUserLock(${JSON.stringify(places)});`
  const probe = (places: { runtimeDirs: Array<string>; home?: string }, code: string) =>
    spawnSync(bunExecutable(), ["-e", `${OPEN(places)} ${code}`], {
      cwd: REPO,
      encoding: "utf8",
      timeout: 20_000,
      env: { PATH: process.env.PATH ?? "" },
    })

  it.runIf(isUnix)(
    "X6 (Bun): two processes exclude each other; the lock is released when the holder dies (SIGKILL)",
    async () => {
      const d = privateDir()
      const holder = spawn(
        bunExecutable(),
        [
          "-e",
          `${OPEN({ runtimeDirs: [d] })} console.log(o.lock.tryLock()); setInterval(() => {}, 1000)`,
        ],
        {
          cwd: REPO,
          env: { PATH: process.env.PATH ?? "" },
          stdio: ["ignore", "pipe", "inherit"],
        },
      )
      try {
        const first = await new Promise<string>((r, fail) => {
          holder.stdout.once("data", (b: Buffer) => r(b.toString().trim()))
          holder.once("error", fail)
          holder.once("exit", (code, signal) =>
            fail(new Error(`the lock holder exited early (${code ?? signal})`)),
          )
        })
        expect(first).toBe("acquired")
        const busy = probe({ runtimeDirs: [d] }, "console.log(o.lock.path, o.lock.tryLock())")
        expect(busy.stdout.trim()).toBe(`${d} busy`)
      } finally {
        holder.kill("SIGKILL")
        if (holder.exitCode === null && holder.signalCode === null)
          await new Promise((r) => holder.once("exit", r))
      }
      const after = probe(
        { runtimeDirs: [d] },
        "console.log(o.lock.tryLock()); o.lock.unlock(); console.log(o.lock.tryLock())",
      )
      expect(after.stdout.trim().split("\n")).toEqual(["acquired", "acquired"])
    },
    // Three Bun start-ups that each load userLock.ts: seconds on a slow CI runner.
    30_000,
  )

  it.runIf(isUnix)(
    "X6 (Bun): a runtime directory that others can use, a symbolic link or another user's is passed over: for the next one, else for a private directory under the home, else for none",
    () => {
      const loose = privateDir()
      chmodSync(loose, 0o755)
      const real = privateDir()
      const link = join(privateDir(), "link")
      symlinkSync(real, link)
      // Owned by root, mode 1777.
      const foreign = "/tmp"
      const next = privateDir()
      const home = privateDir()
      const fallback = fallbackDir(home, process.platform)
      const chosen = (places: { runtimeDirs: Array<string>; home?: string }) => {
        const r = probe(places, "console.log(JSON.stringify(o.lock?.path ?? null))")
        expect(r.status, r.stderr).toBe(0)
        return JSON.parse(r.stdout) as unknown
      }
      const bad = [loose, link, foreign]
      expect(chosen({ runtimeDirs: bad })).toBeNull()
      expect(chosen({ runtimeDirs: [...bad, next], home })).toBe(next)
      for (const one of bad) expect(chosen({ runtimeDirs: [one], home }), one).toBe(fallback)
      expect(statSync(fallback).mode & 0o777).toBe(0o700)
      expect(statSync(loose).mode & 0o777).toBe(0o755)
    },
    60_000,
  )

  it.runIf(process.platform === "linux")(
    "X6 (Bun): the lock's descriptor is close-on-exec",
    () => {
      const d = privateDir()
      const r = probe(
        { runtimeDirs: [d] },
        `const fs = require("fs"); const fds = fs.readdirSync("/proc/self/fd").filter((f) => { try { return fs.readlinkSync("/proc/self/fd/" + f) === ${JSON.stringify(d)} } catch { return false } }); console.log(JSON.stringify(fds.map((f) => fs.readFileSync("/proc/self/fdinfo/" + f, "utf8").match(/flags:\\s*(\\d+)/)[1])))`,
      )
      const flags = JSON.parse(r.stdout) as Array<string>
      expect(flags).toHaveLength(1)
      // O_CLOEXEC is 02000000 (octal) in fdinfo.
      expect(Number.parseInt(flags[0] as string, 8) & 0o2000000).not.toBe(0)
    },
    30_000,
  )
})
