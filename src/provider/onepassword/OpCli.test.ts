/**
 * How `op` is run: its input through a real pipe, its output capped while it
 * streams, and `op` killed when it goes over a cap or nobody waits (S6, X5).
 */
import {
  chmodSync,
  existsSync,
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
import { Effect, Option, Redacted, Result } from "effect"
import { makeCanary } from "../../../test/support/canary.ts"
import { classifyStderr, makeOpCli } from "./OpCli.ts"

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
    args = ["item", "list"],
    stdin,
  }: {
    readonly args?: ReadonlyArray<string>
    readonly stdin?: string | undefined
  } = {},
) =>
  Effect.gen(function* () {
    const op = yield* makeOpCli(command)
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

  // In a race: the input ends before or after the shell has started `op`.
  for (const [how, cat] of [
    ["is not there", undefined],
    ["fails at once", "exit 1"],
    ["stops half way", "/usr/bin/head -c 10\nexit 1"],
  ] as const) {
    it.live(
      `S6 I6: op never takes input that was cut short for all of it: cat ${how}`,
      () =>
        Effect.gen(function* () {
          const bin = mkdtempSync(join(tmp, "bin"))
          if (cat !== undefined) {
            writeFileSync(join(bin, "cat"), `#!/bin/sh\n${cat}\n`, { mode: 0o755 })
          }
          const accepted = join(bin, "accepted")
          // As `op item edit` does: exits 0 on an empty input too.
          const op = script(`/bin/cat > /dev/null\n: > ${accepted}`)
          const path = process.env.PATH
          for (let i = 0; i < 40; i++) {
            process.env.PATH = bin
            const r = yield* Effect.ensuring(
              runOp(op, { stdin: makeCanary() }),
              Effect.sync(() => {
                process.env.PATH = path
              }),
            )
            expect(Result.isFailure(r) && r.failure.kind).toBe("unconfirmed")
          }
          expect(existsSync(accepted)).toBe(false)
        }),
      30_000,
    )
  }

  it.live("an op that ends without reading its input is still classified", () =>
    Effect.gen(function* () {
      const op = script("echo 'account is not signed in' >&2; exit 1")
      const r = yield* runOp(op, { stdin: "x".repeat(300_000) })
      expect(Result.isFailure(r) && r.failure).toMatchObject({ kind: "not-signed-in", exitCode: 1 })
    }),
  )

  it.live("S6 I6: only op's own exit status says that it stored nothing", () =>
    Effect.gen(function* () {
      const kindOf = (body: string, stdin?: string) =>
        Effect.map(runOp(script(body), { stdin }), (r) =>
          Result.isFailure(r) ? r.failure.kind : "stored",
        )
      const read = "cat > /dev/null\n"
      expect(yield* kindOf(`${read}exit 0`, "x")).toBe("stored")
      expect(yield* kindOf(`${read}exit 9`, "x")).toBe("failed")
      for (const end of ["kill -9 $$", "kill $$", "kill -9 0", "exec yes >&2"]) {
        expect(yield* kindOf(`${read}${end}`, "x"), end).toBe("unconfirmed")
      }
      // Without input nothing is stored.
      expect(yield* kindOf("kill -9 $$")).toBe("failed")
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

    it.live(`X5: an op that hangs is killed when nobody waits for it any more, ${how}`, () =>
      Effect.gen(function* () {
        const pidFile = join(tmp, `hang-${n}.pid`)
        const op = script(`echo $$ > ${pidFile}\nexec sleep 1000`)
        const r = yield* Effect.timeoutOption(runOp(op, { stdin }), 500)
        expect(Option.isNone(r)).toBe(true)
        expect(yield* died(Number(readFileSync(pidFile, "utf8")))).toBe(true)
      }),
    )
  }

  it.live("P6: op does not see an OP_ variable that is set to nothing", () =>
    Effect.gen(function* () {
      const set = { OP_CONNECT_HOST: "", OP_CONNECT_TOKEN: "", OP_ACCOUNT: "mine" }
      Object.assign(process.env, set)
      const r = yield* Effect.ensuring(
        runOp(script("env | sort | grep ^OP_")),
        Effect.sync(() => {
          for (const name of Object.keys(set)) delete process.env[name]
        }),
      )
      expect(Result.isSuccess(r) && r.success).toBe(
        "OP_ACCOUNT=mine\nOP_CACHE=false\nOP_DEBUG=false\nOP_INCLUDE_ARCHIVE=false\n",
      )
    }),
  )

  it.live("without input, this process is op's direct parent", () =>
    Effect.gen(function* () {
      const r = yield* runOp(script("echo $PPID"))
      expect(Result.isSuccess(r) && r.success).toBe(`${process.pid}\n`)
    }),
  )
})

describe("OpCli failures", () => {
  // As real `op`s print them; docs/design.md 7.4 says which were seen.
  const at = "[ERROR] 2026/01/02 03:04:05 "
  const signIn = `No accounts configured for use with 1Password CLI.

 - Turn on the 1Password desktop app integration to sign in with the accounts you've added to the app: https://example.invalid/ for details.
 - Authenticate using a 1Password service account by setting the 'OP_SERVICE_ACCOUNT_TOKEN' environment variable to your service account token.`
  it.each([
    [signIn, "not-signed-in"],
    [`${at}You are not currently signed in. Please run \`op signin --help\``, "not-signed-in"],
    [`${at}account is not signed in`, "not-signed-in"],
    [
      `${at}connecting to desktop app: cannot connect to 1Password app, make sure it is running`,
      "app-unreachable",
    ],
    [
      `${at}connecting to desktop app timed out, make sure it is installed, running and CLI integration is enabled`,
      "app-unreachable",
    ],
    [`${at}authorization prompt dismissed, please try again`, "not-approved"],
    [`${at}connecting to desktop app: authorization timeout`, "not-approved"],
    [
      `${at}failed to DecodeSACredentials: failed to parseToken, format is invalid`,
      "invalid-token",
    ],
    [
      `${at}failed to session.DecodeSACredentials: failed to DecodeSACredentials: invalid credentials provided`,
      "invalid-token",
    ],
    [`${at}"Agents" isn't a vault in this account. Specify the vault with its`, "vault-not-found"],
    [`${at}More than one vault matches "Agents".`, "vault-not-found"],
    [`${at}"abc" isn't an item in the "Agents" vault.`, "item-not-found"],
    [
      `${at}failed to request.DoUnencrypted: Post "/api/v3/auth/start": dial tcp: lookup my.1password.com`,
      "failed",
    ],
    ["", "failed"],
  ])("S6: what op says is only sorted into kinds: %j", (stderr, kind) => {
    expect(classifyStderr(stderr)).toBe(kind)
    expect(classifyStderr(`Using configuration at non-standard location "/x"\n${stderr}`)).toBe(
      kind,
    )
  })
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
          // The cap ended it, while `yes` would go on for ever.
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
