/**
 * Runner behaviour scenarios that run unchanged under Node (Vitest, with
 * `NodeServices.layer`) and under Bun (`bun-checks.ts`, with
 * `BunServices.layer`), because the shipped binary spawns through Bun.
 *
 * A scenario only observes: it returns a JSON-safe observation. Assertions
 * live in `checks.ts` so this file does not import Vitest and can run in a
 * plain Bun process. Observations hold masked output only; the callers scan
 * them (and, for Bun, every byte the launcher printed) for canaries.
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { Effect, Fiber, type FileSystem, Redacted, Result } from "effect"
import type { ChildProcessSpawner } from "effect/process"
import { type EnvVarName, parseEnvVarName } from "../../../src/domain/names.ts"
import {
  type Injection,
  make as makeRunner,
  type RunnerConfig,
  type RunRequest,
} from "../../../src/runner/Runner.ts"

export interface ScenarioContext {
  /** Absolute path of a `node` executable for the children. */
  readonly node: string
  /** A private temp directory for this run. */
  readonly tmp: string
  /** At least four canaries. Values only ever reach children through env. */
  readonly canaries: ReadonlyArray<string>
}

export type Observation = { readonly [key: string]: unknown }

type Env = ChildProcessSpawner.ChildProcessSpawner | FileSystem.FileSystem
export type Scenario = (ctx: ScenarioContext) => Effect.Effect<Observation, never, Env>

/** Short grace periods keep the kill tests fast. */
export const TEST_CONFIG: RunnerConfig = { killGrace: "300 millis", drainGrace: "200 millis" }

export const envName = (name: string): EnvVarName => {
  const r = parseEnvVarName(name)
  if (Result.isFailure(r)) throw new Error(`bad env name in test: ${name}`)
  return r.success
}

export const inject = (env: string, value: string, sensitive = true, label = env): Injection => ({
  env: envName(env),
  label,
  value: Redacted.make(value),
  sensitive,
})

const req = (command: ReadonlyArray<string>, extra: Partial<RunRequest> = {}): RunRequest => ({
  command,
  timeoutSeconds: 10,
  maxOutputBytes: 1 << 20,
  ...extra,
})

/** Run and turn the outcome into an observation (errors are observed, not thrown). */
export const observeRun = (
  request: RunRequest,
  injections: ReadonlyArray<Injection>,
  options: {
    childEnvDenylist?: ReadonlyArray<string>
    passEnv?: ReadonlyArray<string>
    config?: RunnerConfig
  } = {},
): Effect.Effect<Observation, never, Env> =>
  Effect.gen(function* () {
    const runner = yield* makeRunner({ ...TEST_CONFIG, ...options.config })
    const started = Date.now()
    const outcome = yield* Effect.result(
      runner.run(request, injections, {
        childEnvDenylist: options.childEnvDenylist ?? [],
        passEnv: options.passEnv,
      }),
    )
    const elapsedMs = Date.now() - started
    if (Result.isSuccess(outcome)) return { result: outcome.success, elapsedMs }
    const e = outcome.failure
    return { error: { _tag: e._tag, message: e.message }, elapsedMs }
  })

// --- process helpers ------------------------------------------------------------

/** "alive", "zombie" or "gone", polling up to `waitMs` for it to be gone. */
export const processState = (pid: number, waitMs = 3000) =>
  Effect.gen(function* () {
    const deadline = Date.now() + waitMs
    for (;;) {
      let state: "alive" | "zombie" | "gone" = "gone"
      try {
        process.kill(pid, 0)
        state = "alive"
        const stat = readFileSync(`/proc/${pid}/stat`, "utf8")
        if (/^\d+ \(.*\) Z/.test(stat)) state = "zombie"
      } catch {
        // ESRCH (gone) or /proc unreadable: keep what we found.
      }
      if (state === "gone" || Date.now() >= deadline) return state
      yield* Effect.sleep("50 millis")
    }
  })

const waitForFile = (path: string, waitMs = 5000) =>
  Effect.gen(function* () {
    const deadline = Date.now() + waitMs
    while (!existsSync(path) && Date.now() < deadline) yield* Effect.sleep("20 millis")
    return existsSync(path)
  })

/**
 * Node source for a child that starts a grandchild in its own process group,
 * writes both pids to `argv[1]`, and (optionally) ignores SIGTERM itself.
 * The grandchild always ignores SIGTERM, so only SIGKILL stops it.
 */
const spawnGrandchild = (opts: { ignoreTerm: boolean; exitAfter?: number }) =>
  [
    "const { spawn } = require('node:child_process');",
    "const fs = require('node:fs');",
    opts.ignoreTerm ? "process.on('SIGTERM', () => {});" : "",
    "const g = spawn(process.execPath, ['-e', \"process.on('SIGTERM', () => {}); setInterval(() => {}, 1000)\"], { stdio: 'ignore' });",
    "fs.writeFileSync(process.argv[1] + '.tmp', JSON.stringify({ child: process.pid, grandchild: g.pid }));",
    "fs.renameSync(process.argv[1] + '.tmp', process.argv[1]);",
    "console.log('started');",
    opts.exitAfter === undefined
      ? "setInterval(() => {}, 1000);"
      : `setTimeout(() => process.exit(0), ${opts.exitAfter});`,
  ].join("\n")

const pidsOf = (path: string): { child: number; grandchild: number } =>
  JSON.parse(readFileSync(path, "utf8"))

// --- scenarios ------------------------------------------------------------------

export const scenarios: Record<string, Scenario> = {
  /** X1: shell metacharacters arrive literally; no shell interprets them. */
  "X1-metacharacters": (ctx) => {
    const marker = join(ctx.tmp, "x1-should-not-exist")
    const args = [
      "$(id)",
      "`id`",
      `; touch ${marker}`,
      `$(touch ${marker})`,
      "| cat",
      "a b  c",
      "'\"",
      "*",
      "$HOME",
      "\\n",
      "line\nbreak",
      "&& echo pwned",
      // oxlint-disable-next-line eslint/no-template-curly-in-string -- must reach the child literally
      "${PATH}",
      "\u{FC}n\u{EF}code \u{1F511}",
    ]
    return observeRun(
      req([ctx.node, "-e", "process.stdout.write(JSON.stringify(process.argv.slice(1)))", ...args]),
      [],
    ).pipe(Effect.map((o) => ({ ...o, args, markerExists: existsSync(marker) })))
  },

  /** X2/S2: a child prints its injected value raw, encoded, split across delayed writes, on both streams. */
  "S2-child-prints-secret": (ctx) => {
    const script = [
      "const v = process.env.API_TOKEN;",
      "const b = Buffer.from(v);",
      "const out = [",
      "  v, '\\n',",
      "  b.toString('base64'), '\\n',",
      "  Buffer.from('xx' + v + '\\n').toString('base64url'), '\\n',",
      "  b.toString('hex'), '\\n',",
      "  b.toString('hex').toUpperCase(), '\\n',",
      "  encodeURIComponent(v), '\\n',",
      "];",
      "const pieces = [];",
      "for (const s of out) for (let i = 0; i < s.length; i += 3) pieces.push(s.slice(i, i + 3));",
      "let i = 0;",
      "const tick = () => {",
      "  if (i >= pieces.length) { process.stderr.write('err:' + v + '\\n'); return; }",
      "  process.stdout.write(pieces[i++]);",
      "  if (i % 7 === 0) setTimeout(tick, 5); else tick();",
      "};",
      "tick();",
    ].join("\n")
    return observeRun(req([ctx.node, "-e", script]), [
      inject("API_TOKEN", ctx.canaries[0] as string),
    ])
  },

  /**
   * X3 X7: the child gets only the default allowlist and the passed-through
   * names that are set, never provider credentials (even when passed through)
   * and nothing else of the parent's environment; injections win.
   */
  "X3-env": (ctx) =>
    observeRun(
      req([
        ctx.node,
        "-e",
        "process.stdout.write(JSON.stringify(Object.keys(process.env).sort()))",
      ]),
      [inject("INJECTED_ONE", ctx.canaries[1] as string)],
      {
        childEnvDenylist: ["OP_SERVICE_ACCOUNT_TOKEN", "OP_SESSION_*", "OP_CONNECT_*"],
        passEnv: ["KEEP_ME", "OP_SESSION_abc", "NOT_SET", "INJECTED_ONE"],
        config: {
          ...TEST_CONFIG,
          parentEnv: () => ({
            PATH: process.env.PATH,
            HOME: "/home/fake",
            LANG: "C",
            LC_ALL: "C",
            LC_SECRET_TOKEN: "dropped: not an LC_ category",
            KEEP_ME: "1",
            INJECTED_ONE: "replaced by the injection",
            AWS_SECRET_ACCESS_KEY: ctx.canaries[3] as string,
            GITHUB_TOKEN: "dropped",
            SSH_AUTH_SOCK: "/tmp/agent.sock",
            XDG_RUNTIME_DIR: "/run/user/1000",
            DISPLAY: ":0",
            OP_SERVICE_ACCOUNT_TOKEN: "ops_fake",
            OP_SESSION_abc: "fake",
            OP_CONNECT_HOST: "http://localhost",
            OP_SERVICE_ACCOUNT_TOKEN_SUFFIX: "dropped: not allowlisted",
          }),
        },
      },
    ),

  /**
   * X3/S2: an `env` dump shows injected names but only masked values. The
   * parent env is synthetic so a failing assertion never prints the
   * developer's real environment.
   */
  "X3-env-dump": (ctx) =>
    observeRun(req(["env"]), [inject("DUMPED_SECRET", ctx.canaries[2] as string)], {
      childEnvDenylist: ["OP_*"],
      config: {
        ...TEST_CONFIG,
        parentEnv: () => ({ PATH: process.env.PATH, OP_SESSION_x: "fake", LANG: "C" }),
      },
    }),

  /** X5: stdin is closed (EOF at once), so a child reading it does not hang. */
  "X5-stdin-closed": (ctx) =>
    observeRun(
      req(
        [
          ctx.node,
          "-e",
          "let n = 0; process.stdin.on('data', (d) => { n += d.length }); process.stdin.on('end', () => console.log('EOF ' + n))",
        ],
        { timeoutSeconds: 5 },
      ),
      [],
    ),

  /** X5: a timeout kills the command and is reported, with output so far. */
  "X5-timeout": (ctx) =>
    observeRun(
      req([ctx.node, "-e", "console.log('before'); setInterval(() => {}, 1000)"], {
        timeoutSeconds: 0.5,
      }),
      [],
    ),

  /**
   * X5: on timeout the whole process group dies, including a grandchild that
   * ignores SIGTERM and a child that ignores it too (SIGKILL escalation).
   */
  "X5-timeout-kills-group": (ctx) =>
    Effect.gen(function* () {
      const pidFile = join(ctx.tmp, "timeout-pids.json")
      const run = yield* observeRun(
        req([ctx.node, "-e", spawnGrandchild({ ignoreTerm: true }), pidFile], {
          timeoutSeconds: 1,
        }),
        [],
      )
      if (!existsSync(pidFile)) return { ...run, pids: null }
      const pids = pidsOf(pidFile)
      return {
        ...run,
        child: yield* processState(pids.child),
        grandchild: yield* processState(pids.grandchild),
      }
    }),

  /** X5: interrupting the run (the MCP call was cancelled) kills the whole group. */
  "X5-interrupt-kills-group": (ctx) =>
    Effect.gen(function* () {
      const pidFile = join(ctx.tmp, "interrupt-pids.json")
      const runner = yield* makeRunner(TEST_CONFIG)
      const fiber = yield* Effect.forkChild(
        runner.run(
          req([ctx.node, "-e", spawnGrandchild({ ignoreTerm: true }), pidFile], {
            timeoutSeconds: 60,
          }),
          [inject("SOME_SECRET", ctx.canaries[3] as string)],
          { childEnvDenylist: [] },
        ),
      )
      const started = yield* waitForFile(pidFile)
      if (!started) {
        yield* Fiber.interrupt(fiber)
        return { started }
      }
      const t0 = Date.now()
      yield* Fiber.interrupt(fiber)
      const interruptMs = Date.now() - t0
      const pids = pidsOf(pidFile)
      return {
        started,
        interruptMs,
        child: yield* processState(pids.child),
        grandchild: yield* processState(pids.grandchild),
      }
    }),

  /** X5: a background process left behind by a command that exited is killed too. */
  "X5-exit-kills-leftovers": (ctx) =>
    Effect.gen(function* () {
      const pidFile = join(ctx.tmp, "exit-pids.json")
      const run = yield* observeRun(
        req([ctx.node, "-e", spawnGrandchild({ ignoreTerm: false, exitAfter: 50 }), pidFile], {
          timeoutSeconds: 10,
        }),
        [],
      )
      if (!existsSync(pidFile)) return { ...run, pids: null }
      const pids = pidsOf(pidFile)
      return { ...run, grandchild: yield* processState(pids.grandchild) }
    }),

  /** Non-zero exits and signals are results, not errors. */
  "exit-and-signal": (ctx) =>
    Effect.gen(function* () {
      const exit3 = yield* observeRun(req([ctx.node, "-e", "process.exit(3)"]), [])
      const killed = yield* observeRun(
        req([ctx.node, "-e", "process.kill(process.pid, 'SIGKILL')"]),
        [],
      )
      return { exit3, killed }
    }),

  /** Typed, value-free errors. */
  errors: (ctx) =>
    Effect.gen(function* () {
      const file = join(ctx.tmp, "not-executable.sh")
      writeFileSync(file, "#!/bin/sh\necho hi\n", { mode: 0o644 })
      const secrets = [inject("ERR_SECRET", ctx.canaries[0] as string)]
      return {
        notFound: yield* observeRun(req(["definitely-not-a-command-4b1d"]), secrets),
        cwdMissing: yield* observeRun(
          req([ctx.node, "-e", "1"], { cwd: join(ctx.tmp, "missing", "dir") }),
          secrets,
        ),
        cwdIsFile: yield* observeRun(req([ctx.node, "-e", "1"], { cwd: file }), secrets),
        permissionDenied: yield* observeRun(req([file]), secrets),
        relativeCwd: yield* observeRun(
          req([ctx.node, "-e", "1"], { cwd: "relative/dir" }),
          secrets,
        ),
        cwdOk: yield* observeRun(
          req([ctx.node, "-e", "process.stdout.write(process.cwd())"], { cwd: ctx.tmp }),
          secrets,
        ),
      }
    }),

  /** S4/X5: huge output is masked, then capped; nothing of the secret survives the cut. */
  "S4-huge-output": (ctx) => {
    const script = [
      "const v = process.env.BIG_SECRET;",
      "const line = 'x'.repeat(1023) + '\\n';",
      "let s = '';",
      "for (let i = 0; i < 4096; i++) s += (i % 512 === 511 ? v + '\\n' : line);",
      "process.stdout.write(s);",
    ].join("\n")
    const value = ctx.canaries[1] as string
    // Put the cap in the middle of the first secret occurrence.
    const cap = 511 * 1024 + 10
    return observeRun(req([ctx.node, "-e", script], { maxOutputBytes: cap }), [
      inject("BIG_SECRET", value),
    ]).pipe(Effect.map((o) => ({ ...o, cap })))
  },

  /** S5: a sensitive short value refuses the run before anything is spawned. */
  "S5-policy": (ctx) =>
    Effect.gen(function* () {
      const sentinel = join(ctx.tmp, "s5-sentinel")
      const touch = [
        ctx.node,
        "-e",
        `require('node:fs').writeFileSync(${JSON.stringify(sentinel)}, 'ran')`,
      ]
      const refused = yield* observeRun(req(touch), [inject("PIN", "1234", true)])
      const refusedRan = existsSync(sentinel)
      const allowed = yield* observeRun(
        req([
          ctx.node,
          "-e",
          "process.stdout.write(process.env.USER_NAME + ' ' + process.env.TOKEN_X)",
        ]),
        [inject("USER_NAME", "bob", false), inject("TOKEN_X", ctx.canaries[2] as string, true)],
      )
      return { refused, refusedRan, allowed }
    }),

  /** Output with invalid UTF-8 comes back as text with U+FFFD, still masked. */
  "invalid-utf8": (ctx) =>
    observeRun(
      req([
        ctx.node,
        "-e",
        "process.stdout.write(Buffer.concat([Buffer.from('a'), Buffer.from([0xff, 0xfe]), Buffer.from(process.env.UTF_SECRET), Buffer.from([0xc3])]))",
      ]),
      [inject("UTF_SECRET", ctx.canaries[3] as string)],
    ),
}
