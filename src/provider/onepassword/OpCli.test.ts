/**
 * How `op` is run: its input through a real pipe, its output capped while it
 * streams, and `op` killed when it goes over a cap or the time is up (S6, X5).
 */
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { NodeServices } from "@effect/platform-node"
import { afterAll, describe, expect, it } from "@effect/vitest"
import { Effect, Redacted, Result } from "effect"
import { makeCanary } from "../../../test/support/canary.ts"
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

const runOp = (
  command: string,
  {
    timeout = 20_000,
    args = ["item", "list"],
    stdin,
  }: {
    readonly timeout?: number
    readonly args?: ReadonlyArray<string>
    readonly stdin?: string | undefined
  } = {},
) =>
  Effect.gen(function* () {
    const op = yield* makeOpCli({ command, timeout })
    return yield* Effect.result(
      op.run(args, stdin === undefined ? {} : { stdin: Redacted.make(stdin) }),
    )
  }).pipe(Effect.provide(NodeServices.layer))

const died = (pid: number) =>
  Effect.gen(function* () {
    const deadline = Date.now() + 3000
    while (isAlive(pid) && Date.now() < deadline) yield* Effect.sleep("50 millis")
    return !isAlive(pid)
  })

describe("OpCli input", () => {
  it.live("S6: input reaches op whole, through a pipe, and is in neither argv nor env", () =>
    Effect.gen(function* () {
      const canary = makeCanary()
      const stdin = `${"x".repeat(300_000)}${canary}`
      const seen = join(tmp, "seen")
      const op = script(
        `[ -p /dev/stdin ] || exit 9\n{ printf '%s\\n' "$0" "$@"; env; } > ${seen}\ncat`,
      )
      // Arguments a shell would act on, were they ever part of its script.
      const args = ["item", "$(exit 3)", "; exit 4", "a'b\"c", ""]
      const r = yield* runOp(op, { args, stdin })
      expect(Result.isSuccess(r) && r.success === stdin).toBe(true)
      const shown = readFileSync(seen, "utf8")
      expect(shown.startsWith([op, ...args, ""].join("\n"))).toBe(true)
      expect(shown.includes(canary)).toBe(false)
    }),
  )

  it.live("S6: op never takes input that was cut short for all of it", () =>
    Effect.gen(function* () {
      const bin = join(tmp, "bin")
      mkdirSync(bin)
      writeFileSync(join(bin, "cat"), "#!/bin/sh\nhead -c 10\nexit 1\n", { mode: 0o755 })
      const accepted = join(tmp, "accepted")
      const op = script(`/bin/cat > /dev/null\n: > ${accepted}`)
      const path = process.env.PATH
      yield* Effect.acquireUseRelease(
        Effect.sync(() => {
          process.env.PATH = `${bin}:${path}`
        }),
        () =>
          Effect.gen(function* () {
            const r = yield* runOp(op, { stdin: makeCanary() })
            expect(Result.isFailure(r) && r.failure).toMatchObject({ kind: "failed" })
          }),
        () =>
          Effect.sync(() => {
            process.env.PATH = path
          }),
      )
      expect(existsSync(accepted)).toBe(false)
    }),
  )

  it.live("an op that ends without reading its input is still classified", () =>
    Effect.gen(function* () {
      const op = script("echo 'account is not signed in' >&2; exit 1")
      const r = yield* runOp(op, { stdin: "x".repeat(300_000) })
      expect(Result.isFailure(r) && r.failure).toMatchObject({ kind: "not-signed-in", exitCode: 1 })
    }),
  )

  for (const stdin of [undefined, "input"]) {
    const how = stdin === undefined ? "without input" : "with input"
    it.live(`a missing op is reported as not installed, ${how}`, () =>
      Effect.gen(function* () {
        const r = yield* runOp("op-that-does-not-exist", { stdin })
        expect(Result.isFailure(r) && r.failure).toMatchObject({ kind: "not-installed" })
      }),
    )

    it.live(`X5: an op that hangs is killed when the time is up, ${how}`, () =>
      Effect.gen(function* () {
        const pidFile = join(tmp, `hang-${n}.pid`)
        const op = script(`echo $$ > ${pidFile}\nexec sleep 1000`)
        const r = yield* runOp(op, { stdin, timeout: 500 })
        expect(Result.isFailure(r) && r.failure).toMatchObject({ kind: "timed-out" })
        expect(yield* died(Number(readFileSync(pidFile, "utf8")))).toBe(true)
      }),
    )
  }

  it.live("without input, this process is op's direct parent", () =>
    Effect.gen(function* () {
      const r = yield* runOp(script("echo $PPID"))
      expect(Result.isSuccess(r) && r.success).toBe(`${process.pid}\n`)
    }),
  )
})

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
          expect(yield* died(Number(readFileSync(pidFile, "utf8")))).toBe(true)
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
