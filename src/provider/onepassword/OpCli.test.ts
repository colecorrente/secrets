/**
 * OpCli output caps: enforced while `op` streams, and `op` is killed when it
 * goes over them (S6, X5).
 */
import { chmodSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { NodeServices } from "@effect/platform-node"
import { afterAll, describe, expect, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import { makeOpCli } from "./OpCli.ts"

const tmp = realpathSync(mkdtempSync(join(tmpdir(), "secrets-opcli-")))
afterAll(() => rmSync(tmp, { recursive: true, force: true }))

let n = 0
const script = (body: string) => {
  const path = join(tmp, `op${n++}`)
  writeFileSync(path, `#!/bin/sh\n${body}\n`)
  chmodSync(path, 0o755)
  return path
}

const isAlive = (pid: number) => {
  try {
    process.kill(pid, 0)
  } catch {
    return false
  }
  // A zombie still answers signal 0; check its state.
  try {
    return !/^\S+ \(.*\) Z/.test(readFileSync(`/proc/${pid}/stat`, "utf8"))
  } catch {
    return false
  }
}

const runOp = (command: string, timeout = 20_000) =>
  Effect.gen(function* () {
    const op = yield* makeOpCli({ command, timeout })
    return yield* Effect.result(op.run(["item", "list"]))
  }).pipe(Effect.provide(NodeServices.layer))

describe("OpCli output caps", () => {
  for (const stream of ["stdout", "stderr"] as const) {
    it.live(
      `S6 X5: endless ${stream} fails with output-too-large while streaming and kills op`,
      () =>
        Effect.gen(function* () {
          const pidFile = join(tmp, `${stream}.pid`)
          const redirect = stream === "stderr" ? " >&2" : ""
          const op = script(`echo $$ > ${pidFile}\nexec yes 0123456789abcdef${redirect}`)
          const started = Date.now()
          const r = yield* runOp(op)
          expect(Result.isFailure(r) && r.failure).toMatchObject({
            _tag: "OpFailure",
            kind: "output-too-large",
          })
          // Well before the 20 s timeout: the cap, not the timeout, ended it.
          expect(Date.now() - started).toBeLessThan(10_000)
          const pid = Number(readFileSync(pidFile, "utf8"))
          const deadline = Date.now() + 3000
          while (isAlive(pid) && Date.now() < deadline) yield* Effect.sleep("50 millis")
          expect(isAlive(pid)).toBe(false)
        }),
      30_000,
    )
  }

  it.live("output under the caps is returned as before", () =>
    Effect.gen(function* () {
      const r = yield* runOp(script("printf '[]'; printf 'warn' >&2"))
      expect(Result.isSuccess(r) && r.success).toBe("[]")
    }),
  )
})
