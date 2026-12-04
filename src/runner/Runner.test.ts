/**
 * Runner behaviour with real child processes under Node (`NodeServices`).
 * The same scenarios run under Bun in `Runner.bun.test.ts`.
 */
import { mkdtempSync, realpathSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { NodeServices } from "@effect/platform-node"
import { afterAll, describe, expect, it } from "@effect/vitest"
import { Effect, Redacted, Result } from "effect"
import { makeCanary } from "../../test/support/canary.ts"
import { checks } from "../../test/support/runner/checks.ts"
import {
  envName,
  inject,
  observeRun,
  type ScenarioContext,
  scenarios,
} from "../../test/support/runner/scenarios.ts"
import { DEFAULT_PASS_ENV, matchesEnvNamePattern } from "../domain/env.ts"
import type { EnvVarName } from "../domain/names.ts"
import { buildChildEnv, parsePassEnv, presentPassEnv } from "./env.ts"
import { planMasking } from "./policy.ts"
import type { Injection } from "./Runner.ts"

const tmp = realpathSync(mkdtempSync(join(tmpdir(), "secrets-runner-")))
afterAll(() => rmSync(tmp, { recursive: true, force: true }))

const ctx: ScenarioContext = {
  node: process.execPath,
  tmp,
  canaries: [makeCanary(), makeCanary(), makeCanary(), makeCanary()],
}

const TITLES: Record<string, string> = {
  "X1-metacharacters": "X1: argv is spawned without a shell; metacharacters arrive literally",
  "S2-child-prints-secret":
    "S2 X2: a child printing its injected value raw, base64, hex, url-encoded, split across delayed writes, on stdout and stderr, is masked",
  "X3-env":
    "X3 X7: the child gets only allowlisted and passed-through names that are set, plus the injections; no provider credential, nothing else of the parent's env",
  "X3-env-dump":
    "X3 S2: an `env` dump shows injected names with masked values and no provider vars",
  "X5-stdin-closed": "X5: the child's stdin is closed",
  "X5-timeout": "X5: a timeout kills the command and reports timedOut with the output so far",
  "X5-timeout-kills-group":
    "X5: on timeout the whole process group dies, SIGTERM-ignoring grandchild included (SIGKILL escalation), no zombie",
  "X5-interrupt-kills-group":
    "X5: interrupting the run (cancelled MCP call) kills the whole process group, no zombie",
  "X5-exit-kills-leftovers": "X5: background processes left by a command that exited are killed",
  "exit-and-signal": "X5: a non-zero exit and death by signal are results, not errors",
  errors:
    "X2 S6: command not found, bad cwd and permission denied are typed errors without secrets",
  "S4-huge-output":
    "S4: huge output is masked and then capped; a cap inside a secret emits none of it",
  "S5-policy":
    "S5: a sensitive short value refuses the run before spawning; a non-sensitive one is injected unmasked",
  "invalid-utf8": "S2: invalid UTF-8 is returned as U+FFFD and the result is still masked",
}

describe("Runner (Node)", () => {
  for (const [name, scenario] of Object.entries(scenarios)) {
    it.live(
      TITLES[name] ?? name,
      () =>
        Effect.gen(function* () {
          const observation = yield* scenario(ctx)
          const check = checks[name]
          if (check === undefined) throw new Error(`no check for scenario ${name}`)
          check(observation, ctx)
        }).pipe(Effect.provide(NodeServices.layer)),
      30_000,
    )
  }

  it("every scenario has a check and a title", () => {
    expect(Object.keys(checks).sort()).toEqual(Object.keys(scenarios).sort())
    expect(Object.keys(TITLES).sort()).toEqual(Object.keys(scenarios).sort())
  })
})

describe("Runner: request validation", () => {
  const run = (
    command: ReadonlyArray<string>,
    injections: ReadonlyArray<Injection> = [],
    extra = {},
  ) =>
    observeRun({ command, timeoutSeconds: 5, maxOutputBytes: 1024, ...extra }, injections, {
      childEnvDenylist: ["OP_SESSION_*"],
    }).pipe(Effect.provide(NodeServices.layer))

  it.live("X4: the runner cannot be handed a raw string as an env name", () =>
    Effect.gen(function* () {
      const raw: Injection = {
        // @ts-expect-error X4: a plain string is not an EnvVarName
        env: "LD_PRELOAD",
        label: "K",
        value: Redacted.make(makeCanary()),
        sensitive: true,
      }
      // Even when the type is bypassed, the runtime check refuses it.
      const o = yield* run([process.execPath, "-e", "1"], [raw])
      expect(o.error).toMatchObject({ _tag: "InvalidRunRequest" })
      const bogus = { ...raw, env: "1BAD" as EnvVarName }
      expect((yield* run([process.execPath, "-e", "1"], [bogus])).error).toMatchObject({
        _tag: "InvalidRunRequest",
      })
    }),
  )

  it.live("X3: an injection may not use a provider-denylisted name", () =>
    Effect.gen(function* () {
      const o = yield* run([process.execPath, "-e", "1"], [inject("OP_SESSION_x", makeCanary())])
      expect(o.error).toMatchObject({ _tag: "InvalidRunRequest" })
    }),
  )

  it.live("X1: empty argv, non-string or NUL arguments, bad timeout and cap are refused", () =>
    Effect.gen(function* () {
      for (const [command, extra] of [
        [[], {}],
        [[""], {}],
        [["echo", "a\u0000b"], {}],
        [["echo", "a\uD800b"], {}],
        [["echo", "a\uDC00"], {}],
        [["echo"], { cwd: "/tmp/\uDFFF" }],
        [["echo", 5 as unknown as string], {}],
        [["echo"], { timeoutSeconds: 0 }],
        [["echo"], { timeoutSeconds: Number.NaN }],
        [["echo"], { timeoutSeconds: 1e9 }],
        [["echo"], { maxOutputBytes: 0 }],
        [["echo"], { maxOutputBytes: 1.5 }],
        [["echo"], { cwd: "relative" }],
      ] as const) {
        const o = yield* run(command, [], extra)
        expect(o.error, JSON.stringify(command)).toMatchObject({ _tag: "InvalidRunRequest" })
      }
    }),
  )

  it.live("X2: duplicate env names and NUL in a value are refused without echoing the value", () =>
    Effect.gen(function* () {
      const v = makeCanary()
      const dup = yield* run(["echo"], [inject("A_X", v), inject("A_X", makeCanary())])
      expect(dup.error).toMatchObject({ _tag: "InvalidRunRequest" })
      const nul = yield* run(["echo"], [inject("A_Y", `${v}\u0000`)])
      expect(nul.error).toMatchObject({ _tag: "InvalidRunRequest" })
      expect(JSON.stringify(nul)).not.toContain(v)
    }),
  )

  it.live("S9: a value with an unpaired surrogate is refused at run, without echoing it", () =>
    Effect.gen(function* () {
      const v = makeCanary()
      for (const bad of [`${v}\uD800`, `\uDC00${v}`, `${v}\uDBFFx`]) {
        const o = yield* run(["echo"], [inject("A_S", bad)])
        expect(o.error).toMatchObject({ _tag: "InvalidRunRequest" })
        expect(String((o.error as { message: string }).message)).toContain("surrogate")
        expect(JSON.stringify(o)).not.toContain(v)
      }
      // A proper pair is fine.
      const ok = yield* run(["echo"], [inject("A_S", `${v}\u{1F511}`)])
      expect(ok.error).toBeUndefined()
    }),
  )

  it.live("X4: `__proto__` is refused at run even with a forged brand", () =>
    Effect.gen(function* () {
      const forged: Injection = {
        env: "__proto__" as EnvVarName,
        label: "P",
        value: Redacted.make(makeCanary()),
        sensitive: true,
      }
      const o = yield* run(["echo"], [forged])
      expect(o.error).toMatchObject({ _tag: "InvalidRunRequest" })
      expect(String((o.error as { message: string }).message)).toContain("(X4)")
    }),
  )

  it.live("S5: an invalid label is refused", () =>
    Effect.gen(function* () {
      const o = yield* run(["echo"], [inject("A_Z", makeCanary(), true, "bad label]")])
      expect(o.error).toMatchObject({ _tag: "InvalidRunRequest" })
    }),
  )
})

describe("Runner: env and policy units", () => {
  it("X3 X7: buildChildEnv keeps only allowlisted and passed-through names, never denylisted ones, and adds injections as Redacted", () => {
    const value = Redacted.make(makeCanary())
    const env = buildChildEnv(
      {
        PATH: "/bin",
        OP_SESSION_x: "s",
        OP_SERVICE_ACCOUNT_TOKEN: "t",
        OTHER: "o",
        PASSED: "p",
        AWS_SECRET_ACCESS_KEY: makeCanary(),
        SSH_AUTH_SOCK: "/tmp/sock",
        GONE: undefined,
      },
      ["OP_SESSION_*", "OP_SERVICE_ACCOUNT_TOKEN"],
      [{ env: envName("MY_KEY"), value }],
      ["PASSED", "GONE", "OP_SESSION_x", "toString"],
    )
    expect(Object.keys(env).sort()).toEqual(["MY_KEY", "PASSED", "PATH"])
    expect(env.MY_KEY).toBe(value)
    expect(Object.getPrototypeOf(env)).toBeNull()
    expect(matchesEnvNamePattern(["OP_*"], "OP_X")).toBe(true)
    expect(matchesEnvNamePattern(["OP_X"], "OP_XY")).toBe(false)
  })

  it("X7: the default allowlist is exact names, none of them a credential or a handle to one", () => {
    expect(DEFAULT_PASS_ENV).toContain("PATH")
    expect(DEFAULT_PASS_ENV).toContain("HOME")
    for (const name of [
      "SSH_AUTH_SOCK",
      "XDG_RUNTIME_DIR",
      "DBUS_SESSION_BUS_ADDRESS",
      "DISPLAY",
      "WAYLAND_DISPLAY",
      "GPG_AGENT_INFO",
      "AWS_SECRET_ACCESS_KEY",
      "GITHUB_TOKEN",
      "NODE_OPTIONS",
    ]) {
      expect(DEFAULT_PASS_ENV).not.toContain(name)
    }
    for (const name of DEFAULT_PASS_ENV) expect(name).toMatch(/^[A-Z][A-Z_]*$/)
  })

  it("X7: parsePassEnv takes comma-separated exact names and refuses anything else without quoting it", () => {
    const deny = ["OP_SERVICE_ACCOUNT_TOKEN", "OP_SESSION_*"]
    expect(Result.getOrThrow(parsePassEnv("", deny))).toEqual([])
    expect(
      Result.getOrThrow(parsePassEnv(" AWS_PROFILE , SSH_AUTH_SOCK,,PATH,AWS_PROFILE,", deny)),
    ).toEqual(["AWS_PROFILE", "SSH_AUTH_SOCK"])
    const canary = makeCanary()
    for (const raw of [`AWS_KEY=${canary}`, "A B", "1ABC", "A-B", "A*", "__proto__", "A\u00C9"]) {
      const r = parsePassEnv(`OK,${raw}`, deny)
      expect(Result.isFailure(r) && r.failure.reason).toBe("invalid-name")
      expect(Result.isFailure(r) && r.failure.message).toMatch(/entry 2 is not/)
      expect(Result.isFailure(r) && r.failure.message).not.toContain(canary)
    }
    for (const name of ["OP_SERVICE_ACCOUNT_TOKEN", "OP_SESSION_abc"]) {
      const r = parsePassEnv(name, deny)
      expect(Result.isFailure(r) && r.failure.reason).toBe("provider-credential")
    }
    const many = Array.from({ length: 33 }, (_, i) => `V${i}`).join(",")
    expect(Result.isFailure(parsePassEnv(many, deny))).toBe(true)
    expect(Result.isSuccess(parsePassEnv(many.split(",").slice(0, 32).join(","), deny))).toBe(true)
  })

  it("X7: presentPassEnv lists the set, non-default, non-credential, unbound names, sorted", () => {
    expect(
      presentPassEnv(
        { B: "1", A: "", PATH: "/bin", OP_SESSION_x: "s", BOUND: "x" },
        ["B", "A", "PATH", "MISSING", "OP_SESSION_x", "BOUND", "B"],
        ["OP_SESSION_*"],
        ["BOUND"],
      ),
    ).toEqual(["A", "B"])
  })

  it("X2: buildChildEnv keeps names special to JavaScript objects as own entries", () => {
    const value = Redacted.make(makeCanary())
    const env = buildChildEnv(
      { PATH: "/bin" },
      [],
      ["__proto__", "constructor", "toString"].map((n) => ({ env: n as EnvVarName, value })),
    )
    expect(Object.keys(env).sort()).toEqual(["PATH", "__proto__", "constructor", "toString"])
    expect(Object.getOwnPropertyDescriptor(env, "__proto__")?.value).toBe(value)
  })

  it("S5: planMasking refuses sensitive short values and lists non-sensitive short ones", () => {
    const sensitiveShort = planMasking([
      { label: "PIN", value: Redacted.make("123"), sensitive: true },
    ])
    expect(Result.isFailure(sensitiveShort) && sensitiveShort.failure).toMatchObject({
      _tag: "UnmaskableSecret",
      reason: "too-short",
      label: "PIN",
    })
    const ok = planMasking([
      { label: "USER", value: Redacted.make("bob"), sensitive: false },
      { label: "USER", value: Redacted.make("bob"), sensitive: false },
      { label: "LONG_USER", value: Redacted.make("alice.long.name"), sensitive: false },
      { label: "KEY", value: Redacted.make(makeCanary()), sensitive: true },
    ])
    if (Result.isFailure(ok)) throw new Error("expected success")
    expect(ok.success.unmasked).toEqual(["USER"])
    // Non-sensitive values of 8+ characters are still masked.
    expect(
      new TextDecoder().decode(ok.success.masker.mask(new TextEncoder().encode("alice.long.name"))),
    ).toBe("[secret:LONG_USER]")
    const collides = planMasking([
      { label: "K", value: Redacted.make("[secret:K]"), sensitive: false },
    ])
    expect(Result.isFailure(collides) && collides.failure).toMatchObject({
      _tag: "UnmaskableSecret",
      reason: "collides-with-mask-token",
    })
  })
})
