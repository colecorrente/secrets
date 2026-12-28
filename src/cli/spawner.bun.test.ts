import { spawnSync } from "node:child_process"
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import { bunExecutable } from "../../test/support/bun.ts"
import { isProcessAlive, waitFor } from "../../test/support/e2e/harness.ts"

const REPO = join(import.meta.dirname, "..", "..")

/**
 * `body` in a Bun hardened as the server is, with `run(script, timeout)`: the
 * runner over the server's spawner. The grace before SIGKILL is a minute: a
 * run that waits it out takes longer than a test does.
 */
const inBun = (body: string) => {
  const r = spawnSync(
    bunExecutable(),
    [
      "-e",
      `
      const { BunServices } = await import("@effect/platform-bun")
      const { Effect, Layer } = await import("effect")
      const { hardenProcess } = await import("./src/process/harden.ts")
      const { directChildren } = await import("./src/process/reaper.ts")
      const { reapingSpawner } = await import("./src/cli/spawner.ts")
      const Runner = await import("./src/runner/Runner.ts")
      if (!hardenProcess({ isVariable: () => false, isCredential: () => false }).childSubreaper) throw new Error("not a child subreaper")
      const layer = Runner.layer({ killGrace: "1 minute" }).pipe(
        Layer.provide(reapingSpawner), Layer.provide(BunServices.layer))
      const run = (script, timeout) => Effect.gen(function* () {
        const runner = yield* Runner.Runner
        return yield* runner.run({ command: ["/bin/sh", "-c", script], timeoutSeconds: timeout, maxOutputBytes: 1000 }, [], { childEnvDenylist: [] })
      }).pipe(Effect.provide(layer))
      ${body}
    `,
    ],
    { cwd: REPO, encoding: "utf8", timeout: 45_000 },
  )
  expect(r.status, `ended by ${r.signal}: ${r.stderr}`).toBe(0)
  return JSON.parse(r.stdout) as unknown
}

/** Each script run to its end, one after another. */
const runAll = (scripts: ReadonlyArray<{ readonly script: string; readonly timeout: number }>) =>
  inBun(`
    const out = []
    for (const { script, timeout } of ${JSON.stringify(scripts)}) {
      const r = await Effect.runPromise(run(script, timeout))
      out.push({ exitCode: r.exitCode, signal: r.signal, timedOut: r.timedOut, left: directChildren(process.pid).length })
    }
    console.log(JSON.stringify(out))
    process.exit(0)
  `)

const dirs: Array<string> = []
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true })
})
const freshDir = () => {
  const dir = mkdtempSync(join(tmpdir(), "secrets-spawner-test-"))
  dirs.push(dir)
  return dir
}

describe.runIf(process.platform === "linux")(
  "the spawner in Bun, as a child subreaper",
  { timeout: 60_000 },
  () => {
    it("X5: a run that leaves processes behind ends when they are dead, not after the grace period, and keeps its status", () => {
      const quiet = "sleep 100 >/dev/null 2>&1 &"
      expect(
        runAll([
          { script: `${quiet} exit 0`, timeout: 40 },
          { script: `${quiet} ${quiet} ${quiet} exit 3`, timeout: 40 },
          { script: `${quiet} sleep 101`, timeout: 1 },
        ]),
      ).toEqual([
        { exitCode: 0, signal: null, timedOut: false, left: 0 },
        { exitCode: 3, signal: null, timedOut: false, left: 0 },
        { exitCode: null, signal: "SIGTERM", timedOut: true, left: 0 },
      ])
    })

    it("X5: a command's status is never lost to the reaping of what it left behind", () => {
      const runs = Array.from({ length: 60 }, (_, i) => i)
      expect(
        runAll(runs.map((i) => ({ script: `true & true & (true &) ; exit ${i}`, timeout: 40 }))),
      ).toEqual(runs.map((i) => ({ exitCode: i, signal: null, timedOut: false, left: 0 })))
    })

    it("X5: a run cancelled in the moment it starts does not wait out the grace period either", () => {
      const started = JSON.stringify(join(freshDir(), "started"))
      const script = JSON.stringify(`: > ${started}; sleep 100 & sleep 100`)
      // The command is there before the runtime says so: that is the moment.
      expect(
        inBun(`
          const { existsSync, rmSync } = await import("node:fs")
          const { Fiber } = await import("effect")
          for (let i = 0; i < 10; i++) {
            const fiber = Effect.runFork(run(${script}, 40))
            while (!existsSync(${started})) await Bun.sleep(1)
            await Effect.runPromise(Fiber.interrupt(fiber))
            rmSync(${started})
          }
          console.log(directChildren(process.pid).length)
          process.exit(0)
        `),
      ).toBe(0)
    })

    it("X5: when the server ends, a command gets one SIGTERM and SIGKILL 200 ms later, and nothing new starts", () => {
      const dir = freshDir()
      const file = (name: string) => JSON.stringify(join(dir, name))
      // Notes every SIGTERM and goes on.
      const stubborn = `trap 'echo term >> ${file("terms")}' TERM; echo $$ > ${file("started")}; while :; do sleep 0.02; done`
      const result = inBun(`
        const { existsSync } = await import("node:fs")
        const { Fiber } = await import("effect")
        const { beginShutdown } = await import("./src/process/shutdown.ts")
        const running = Effect.runFork(run(${JSON.stringify(stubborn)}, 40))
        while (!existsSync(${file("started")})) await Bun.sleep(5)
        const began = performance.now()
        beginShutdown()
        // What the end of the server's scope does, and a second signal.
        const ended = Effect.runPromise(Fiber.interrupt(running))
        beginShutdown()
        await ended
        const took = performance.now() - began
        const next = await Effect.runPromiseExit(run(${JSON.stringify(`: > ${file("next")}`)}, 40))
        console.log(JSON.stringify({ took, next: next._tag, left: directChildren(process.pid).length }))
        process.exit(0)
      `) as { readonly took: number }
      expect(result).toEqual({ took: expect.any(Number), next: "Failure", left: 0 })
      expect(result.took).toBeGreaterThanOrEqual(195)
      // Far under what a quitting client leaves on an idle machine; the rest is
      // for a busy one.
      expect(result.took).toBeLessThan(900)
      expect(readFileSync(join(dir, "terms"), "utf8")).toBe("term\n")
      expect(existsSync(join(dir, "next"))).toBe(false)
    })

    it("X5: when the server ends, what left the command's group dies too, although the command itself ended at once", () => {
      const pid = JSON.stringify(join(freshDir(), "pid"))
      const stays = `trap "" TERM; echo $$ > ${pid}; while :; do sleep 1; done`
      const script = `setsid sh -c '${stays}' & trap 'exit 0' TERM; while :; do sleep 0.02; done`
      const left = inBun(`
        const { existsSync, readFileSync } = await import("node:fs")
        const { beginShutdown } = await import("./src/process/shutdown.ts")
        // Its finalizers, and with them the sweep, never get their turn here.
        Effect.runFork(run(${JSON.stringify(script)}, 40))
        while (!existsSync(${pid}) || readFileSync(${pid}, "utf8") === "") await Bun.sleep(5)
        const orphan = Number(readFileSync(${pid}, "utf8"))
        beginShutdown()
        const isThere = () => directChildren(process.pid).some((c) => c.pid === orphan && c.state !== "Z")
        await Bun.sleep(100)
        for (let i = 0; i < 100 && isThere(); i++) await Bun.sleep(20)
        console.log(JSON.stringify(isThere()))
        process.exit(0)
      `)
      expect(left).toBe(false)
    })

    it.each([
      ["is being started", 0],
      ["runs", 300],
    ])(
      "X6: a command that %s is stopped as fast when the lock is lost; the server lives on, and the next command is left alone",
      (_, afterMs) => {
        const started = JSON.stringify(join(freshDir(), "started"))
        const stubborn = JSON.stringify(
          `trap "" TERM; : > ${started}; while :; do sleep 0.02; done`,
        )
        const result = inBun(`
        const { existsSync } = await import("node:fs")
        const { Fiber } = await import("effect")
        const { stopRunning } = await import("./src/process/shutdown.ts")
        const running = Effect.runFork(run(${stubborn}, 40))
        // The command is there before the runtime says so.
        while (!existsSync(${started})) await Bun.sleep(1)
        if (${afterMs} > 0) await Bun.sleep(${afterMs})
        const began = performance.now()
        stopRunning()
        await Effect.runPromise(Fiber.interrupt(running))
        const took = performance.now() - began
        const next = await Effect.runPromise(run("(sleep 0.4; echo child) & wait; echo done", 40))
        console.log(JSON.stringify({ took, next: next.stdout, exitCode: next.exitCode }))
        process.exit(0)
      `) as { readonly took: number }
        expect(result).toEqual({ took: expect.any(Number), next: "child\ndone\n", exitCode: 0 })
        expect(result.took).toBeGreaterThanOrEqual(195)
        expect(result.took).toBeLessThan(900)
      },
    )

    it("X5: a server that exits without its finalizers takes the running command with it", async () => {
      const started = JSON.stringify(join(freshDir(), "started"))
      const pid = inBun(`
        const { existsSync } = await import("node:fs")
        const { ChildProcess, ChildProcessSpawner } = await import("effect/process")
        const script = ${JSON.stringify(`trap "" TERM; : > ${started}; while :; do sleep 1; done`)}
        await Effect.runPromise(Effect.scoped(Effect.gen(function* () {
          const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
          const handle = yield* spawner.spawn(ChildProcess.make("/bin/sh", ["-c", script], { detached: true }))
          while (!existsSync(${started})) yield* Effect.sleep(5)
          console.log(handle.pid)
          process.exit(0)
        })).pipe(Effect.provide(reapingSpawner.pipe(Layer.provide(BunServices.layer)))))
      `) as number
      expect(pid).toBeGreaterThan(1)
      expect(await waitFor(() => !isProcessAlive(pid), 2000)).toBe(true)
    })
  },
)
