import { spawn, spawnSync } from "node:child_process"
import { chmodSync, mkdtempSync, readdirSync, rmSync, statSync, symlinkSync } from "node:fs"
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
    // Few descriptors, for the test that uses them all up.
    spawnSync(
      "/bin/sh",
      ["-c", 'ulimit -n 256; exec "$@"', "sh", bunExecutable(), "-e", `${OPEN(places)} ${code}`],
      {
        cwd: REPO,
        encoding: "utf8",
        timeout: 20_000,
        env: { PATH: process.env.PATH ?? "" },
      },
    )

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

  /**
   * `code` in one Bun, with `open()`: a process that starts now (two locks of
   * one process exclude each other as two processes' do), `replace(d)`: what
   * the system does with a runtime directory between two logins, and `say`.
   */
  const script = (places: { runtimeDirs: Array<string>; home?: string }, code: string) => {
    const r = probe(
      places,
      `const fs = require("fs"); const said = {}
       const open = () => openUserLock(${JSON.stringify(places)}).lock
       const remove = (d) => fs.rmSync(d, { recursive: true })
       const create = (d) => { fs.mkdirSync(d); fs.chmodSync(d, 0o700) }
       const replace = (d) => { remove(d); create(d) }
       const say = (what, answer) => { said[what] = answer }
       ${code}
       console.log(JSON.stringify(said))`,
    )
    expect(r.status, r.stderr).toBe(0)
    return JSON.parse(r.stdout) as unknown
  }

  it.runIf(isUnix)(
    "X6 (Bun): when the directory is replaced, a process that runs already takes the lock where one that starts now does",
    () => {
      const d = JSON.stringify(join(privateDir(), "run"))
      expect(
        script(
          { runtimeDirs: [JSON.parse(d) as string] },
          `create(${d}); const old = open(); replace(${d}); const late = open()
           say("late", late.tryLock()); say("old meanwhile", old.tryLock())
           late.unlock(); say("old after it", old.tryLock()); say("late meanwhile", late.tryLock())
           old.unlock(); say("late after it", late.tryLock())`,
        ),
      ).toEqual({
        late: "acquired",
        "old meanwhile": "busy",
        "old after it": "acquired",
        "late meanwhile": "busy",
        "late after it": "acquired",
      })
    },
    30_000,
  )

  it.runIf(isUnix)(
    "X6 (Bun): with the lock held, tryLock says whether it still counts: it follows to a new directory, unless another process has that one",
    () => {
      const d = JSON.stringify(join(privateDir(), "run"))
      expect(
        script(
          { runtimeDirs: [JSON.parse(d) as string] },
          `create(${d}); const a = open(); const waits = open(); say("a", a.tryLock())
           replace(${d}); const late = open()
           say("a follows", a.tryLock()); say("late then", late.tryLock()); say("waits then", waits.tryLock())
           replace(${d}); const later = open()
           say("later first", later.tryLock()); say("a has lost it", a.tryLock())
           a.unlock(); say("a again", a.tryLock()); later.unlock(); say("a in its turn", a.tryLock())`,
        ),
      ).toEqual({
        a: "acquired",
        "a follows": "acquired",
        "late then": "busy",
        "waits then": "busy",
        "later first": "acquired",
        "a has lost it": "busy",
        "a again": "busy",
        "a in its turn": "acquired",
      })
    },
    30_000,
  )

  it.runIf(isUnix)(
    "X6 (Bun): while the runtime directory is gone, or made to look unsuitable, all go to the same other one and back, and nobody passes a holder",
    () => {
      const d = JSON.stringify(join(privateDir(), "run"))
      const home = privateDir()
      const fallback = fallbackDir(home, process.platform)
      expect(
        script(
          { runtimeDirs: [JSON.parse(d) as string], home },
          `create(${d}); const a = open(); remove(${d})
           say("a, gone", a.tryLock()); const b = open(); say("b is at", b.path); say("b, gone", b.tryLock())
           create(${d}); say("a, back", a.tryLock()); const c = open(); say("c is at", c.path); say("c, back", c.tryLock())
           a.unlock(); say("c in its turn", c.tryLock()); c.unlock()
           say("b holds", b.tryLock()); fs.chmodSync(${d}, 0o755)
           const e = open(); say("e is at", e.path); say("a, loose", a.tryLock()); say("b, loose", b.tryLock()); say("e, loose", e.tryLock())`,
        ),
      ).toEqual({
        "a, gone": "acquired",
        "b is at": fallback,
        "b, gone": "busy",
        "a, back": "acquired",
        "c is at": JSON.parse(d),
        "c, back": "busy",
        "c in its turn": "acquired",
        "b holds": "acquired",
        "e is at": fallback,
        "a, loose": "busy",
        "b, loose": "acquired",
        "e, loose": "busy",
      })
    },
    30_000,
  )

  it.runIf(isUnix)(
    "X6 (Bun): a directory that is replaced between opening it and locking it does not count",
    () => {
      const d = JSON.stringify(join(privateDir(), "run"))
      expect(
        script(
          { runtimeDirs: [JSON.parse(d) as string] },
          `create(${d}); let swap = false
           // Read once for each choice, and left as soon as a place is open: that is the moment.
           const places = { home: undefined, runtimeDirs: { *[Symbol.iterator]() {
             try { yield ${d} } finally { if (swap) { swap = false; replace(${d}) } } } } }
           const racing = openUserLock(places).lock
           swap = true; say("racing", racing.tryLock()); say("swapped", !swap)
           say("one that starts now", open().tryLock())`,
        ),
      ).toEqual({ racing: "acquired", swapped: true, "one that starts now": "busy" })
    },
    30_000,
  )

  it.runIf(isUnix)(
    "X6 (Bun): with no directory left the lock is refused, and one that is held stays held",
    () => {
      const d = JSON.stringify(join(privateDir(), "run"))
      expect(
        script(
          { runtimeDirs: [JSON.parse(d) as string] },
          `create(${d}); const a = open(); const b = open(); say("a", a.tryLock()); remove(${d})
           say("a, gone", a.tryLock()); say("b, gone", b.tryLock())
           a.unlock(); say("a anew", a.tryLock()); create(${d}); say("a, back", a.tryLock())`,
        ),
      ).toEqual({
        a: "acquired",
        "a, gone": "acquired",
        "b, gone": "error",
        "a anew": "error",
        "a, back": "acquired",
      })
    },
    30_000,
  )

  it.runIf(process.platform === "linux")(
    "X6 (Bun): with no descriptor free the lock is refused, never taken in another directory; and looking again leaves none open",
    () => {
      const d = JSON.stringify(privateDir())
      const home = privateDir()
      const said = script(
        { runtimeDirs: [JSON.parse(d) as string], home },
        `const a = open(); const count = () => fs.readdirSync("/proc/self/fd").length
         const before = count()
         for (let i = 0; i < 200; i++) { a.tryLock(); a.tryLock(); a.unlock() }
         say("left open", count() - before)
         for (let i = 0; i < 100; i++) { replace(${d}); a.tryLock(); a.unlock() }
         say("left open by 100 logins", count() - before <= 32)
         const taken = []; try { for (;;) taken.push(fs.openSync("/dev/null", "r")) } catch {}
         say("full", a.tryLock()); fs.closeSync(taken.pop()); fs.closeSync(taken.pop()); say("free", a.tryLock())`,
      )
      expect(said).toEqual({
        "left open": 0,
        "left open by 100 logins": true,
        full: "error",
        free: "acquired",
      })
      expect(readdirSync(home)).toEqual([])
    },
    30_000,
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
