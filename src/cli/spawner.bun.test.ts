import { spawnSync } from "node:child_process"
import { join } from "node:path"
import { describe, expect, it } from "vitest"
import { bunExecutable } from "../../test/support/bun.ts"

const REPO = join(import.meta.dirname, "..", "..")

/**
 * The runner over the server's spawner, in a Bun hardened as the server is.
 * The grace before SIGKILL is a minute: a run that waits it out for a group
 * of dead processes takes longer than this test does.
 */
const runAll = (scripts: ReadonlyArray<{ readonly script: string; readonly timeout: number }>) => {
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
      const out = []
      for (const { script, timeout } of ${JSON.stringify(scripts)}) {
        const r = await Effect.runPromise(Effect.gen(function* () {
          const runner = yield* Runner.Runner
          return yield* runner.run({ command: ["/bin/sh", "-c", script], timeoutSeconds: timeout, maxOutputBytes: 1000 }, [], { childEnvDenylist: [] })
        }).pipe(Effect.provide(layer)))
        out.push({ exitCode: r.exitCode, signal: r.signal, timedOut: r.timedOut, left: directChildren(process.pid).length })
      }
      console.log(JSON.stringify(out))
      process.exit(0)
    `,
    ],
    { cwd: REPO, encoding: "utf8", timeout: 45_000 },
  )
  expect(r.status, `ended by ${r.signal}: ${r.stderr}`).toBe(0)
  return JSON.parse(r.stdout) as unknown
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
  },
)
