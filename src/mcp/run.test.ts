/**
 * The `run` handler in-process, with fakes for approval and the runner:
 * the order of operations (C2) and that what is shown is what runs (C4).
 * The real thing over MCP stdio is covered in test/e2e/run-approval.test.ts,
 * run-prompt.test.ts and run-execution.test.ts.
 */
import { NodeServices } from "@effect/platform-node"
import { describe, expect, it } from "@effect/vitest"
import { Effect, Layer, Redacted } from "effect"
import { McpSchema } from "effect/ai"
import { makeCanary } from "../../test/support/canary.ts"
import { Approval, type ApprovalDecision } from "../approval/Approval.ts"
import { DEFAULT_PASS_ENV } from "../domain/env.ts"
import type { SecretName } from "../domain/names.ts"
import * as InMemory from "../provider/InMemory.ts"
import { OP_RESERVED_ENV } from "../provider/onepassword/env.ts"
import * as Registry from "../provider/Registry.ts"
import { type ResolveExpectation, SecretProvider } from "../provider/SecretProvider.ts"
import {
  type Injection,
  Runner,
  type RunOptions,
  type RunRequest,
  type RunResult,
} from "../runner/Runner.ts"
import { makeRunHandler, Run } from "./run.ts"

interface Recorded {
  readonly events: Array<string>
  /** What each `resolve` was told the prompt showed (C4). */
  readonly expectations: Array<ResolveExpectation>
  prompt?: string
  request?: RunRequest
  injections?: ReadonlyArray<Injection>
  options?: RunOptions
}

interface SetupOptions {
  readonly childEnvDenylist?: ReadonlyArray<string>
  readonly passEnv?: ReadonlyArray<string>
  readonly parentEnv?: Readonly<Record<string, string | undefined>>
  /** The provider's secrets (default: ALPHA with a canary `value`). */
  readonly seed?: (value: string) => ReadonlyArray<InMemory.SeedSecret>
  /**
   * The provider's state from the moment the user is asked: `list` reads
   * `seed`, `resolve` reads this (what changed while the prompt was open).
   */
  readonly seedAtResolve?: (value: string) => ReadonlyArray<InMemory.SeedSecret>
  readonly linkTargets?: InMemory.InMemoryOptions["linkTargets"]
}

const setup = (
  decide: (prompt: string) => ApprovalDecision,
  onAsk?: () => void,
  config: SetupOptions = {},
) => {
  const rec: Recorded = { events: [], expectations: [] }
  const value = makeCanary("run")
  const seed = config.seed ?? (() => [{ name: "ALPHA" as SecretName, fields: { value } }])
  const providerOptions =
    config.linkTargets === undefined ? {} : { linkTargets: config.linkTargets }
  const provider = Layer.effect(
    SecretProvider,
    Effect.gen(function* () {
      const inner = yield* InMemory.make(seed(value), providerOptions)
      const atResolve =
        config.seedAtResolve === undefined
          ? inner
          : yield* InMemory.make(config.seedAtResolve(value), providerOptions)
      return SecretProvider.of({
        ...inner,
        childEnvDenylist: config.childEnvDenylist ?? ["OP_SESSION_*"],
        list: Effect.suspend(() => {
          rec.events.push("list")
          return inner.list
        }),
        resolve: (ref, expectation) =>
          Effect.suspend(() => {
            rec.events.push(`resolve ${ref.name}.${ref.field}`)
            rec.expectations.push(expectation)
            return atResolve.resolve(ref, expectation)
          }),
      })
    }),
  )
  const approval = Layer.succeed(
    Approval,
    Approval.of({
      ask: (prompt) =>
        Effect.sync(() => {
          rec.events.push("ask")
          rec.prompt = prompt
          onAsk?.()
          return decide(prompt)
        }),
    }),
  )
  const runner = Layer.succeed(
    Runner,
    Runner.of({
      run: (request, injections, options) =>
        Effect.sync((): RunResult => {
          rec.events.push("run")
          rec.request = request
          rec.injections = injections
          rec.options = options
          return {
            exitCode: 0,
            signal: null,
            stdout: "",
            stderr: "",
            timedOut: false,
            truncated: false,
            invalidUtf8: false,
            unmasked: [],
          }
        }),
    }),
  )
  const registry = Registry.layerFromProvider.pipe(Layer.provide(provider))
  const layer = Layer.mergeAll(registry, approval, runner, NodeServices.layer)
  const session = {} as McpSchema.McpServerClient["Service"]
  const run = (input: Parameters<Effect.Success<ReturnType<typeof makeRunHandler>>>[0]) =>
    makeRunHandler({
      defaultCwd: () => process.cwd(),
      passEnv: config.passEnv ?? [],
      parentEnv: () => config.parentEnv ?? {},
    }).pipe(
      Effect.flatMap((handler) => handler(input)),
      Effect.provideService(McpSchema.McpServerClient, session),
      Effect.provide(layer),
    )
  return { rec, run, value }
}

describe("run handler", () => {
  it.effect("C2: list, then ask, then resolve, then run; nothing is resolved before approval", () =>
    Effect.gen(function* () {
      const { rec, run, value } = setup(() => ({ approved: true }))
      yield* run({ command: ["true"], env: { A: "ALPHA", B: "ALPHA.value" } })
      expect(rec.events).toEqual(["list", "ask", "resolve ALPHA.value", "run"])
      expect(rec.injections?.map((i) => [i.env, i.label, Redacted.value(i.value)])).toEqual([
        ["A", "ALPHA", value],
        ["B", "ALPHA", value],
      ])
      expect(rec.prompt).not.toContain(value)
    }),
  )

  it.effect("C1 C2: not approved means no resolve and no run", () =>
    Effect.gen(function* () {
      const { rec, run } = setup(() => ({ approved: false, reason: "declined" }))
      const error = yield* Effect.flip(run({ command: ["true"], env: { A: "ALPHA" } }))
      expect(error.message).toBe("The user declined. Nothing was run.")
      expect(rec.events).toEqual(["list", "ask"])
    }),
  )

  it.effect(
    "C4: the executed request is the frozen one that was shown, whatever happens to the input",
    () =>
      Effect.gen(function* () {
        const command = ["echo", "shown"]
        const env: Record<string, string> = { A: "ALPHA" }
        const { rec, run } = setup(
          () => ({ approved: true }),
          () => {
            // The caller's objects change while the user is looking at the prompt.
            command[1] = "swapped"
            command.push("extra")
            env.A = "OTHER"
            env.B = "ALPHA"
          },
        )
        yield* run({ command, env, timeoutSeconds: 7 })
        expect(rec.prompt).toContain(' [1] "shown"')
        expect(rec.request?.command).toEqual(["echo", "shown"])
        expect(Object.isFrozen(rec.request?.command)).toBe(true)
        expect(rec.request?.timeoutSeconds).toBe(7)
        expect(rec.request?.cwd).toBe(process.cwd())
        expect(rec.injections?.map((i) => i.env)).toEqual(["A"])
        expect(rec.events).toEqual(["list", "ask", "resolve ALPHA.value", "run"])
      }),
  )

  it.effect("C3: invalid input is refused before any provider call or prompt", () =>
    Effect.gen(function* () {
      const { rec, run } = setup(() => ({ approved: true }))
      const error = yield* Effect.flip(run({ command: ["true"], env: { PATH: "ALPHA" } }))
      expect(error.message).toMatch(/^Invalid run request: .*denylist.*Nothing was run\.$/)
      expect(rec.events).toEqual([])
    }),
  )

  it.effect(
    "X7 C4: the pass-through names the prompt shows are exactly the ones the runner is told to pass",
    () =>
      Effect.gen(function* () {
        const { rec, run } = setup(() => ({ approved: true }), undefined, {
          passEnv: ["SSH_AUTH_SOCK", "AWS_PROFILE", "UNSET", "A"],
          parentEnv: { SSH_AUTH_SOCK: "/tmp/s", AWS_PROFILE: "dev", A: "x", OTHER: "y" },
        })
        yield* run({ command: ["git", "push"], env: { A: "ALPHA" } })
        expect(rec.prompt).toContain(
          "because your SECRETS_PASS_ENV setting passes them through: AWS_PROFILE, SSH_AUTH_SOCK.",
        )
        expect(rec.options?.passEnv).toEqual(["AWS_PROFILE", "SSH_AUTH_SOCK"])
        expect(rec.options?.childEnvDenylist).toEqual(["OP_SESSION_*"])
      }),
  )

  it.effect(
    "X7: without SECRETS_PASS_ENV the prompt says minimal environment and nothing extra passes",
    () =>
      Effect.gen(function* () {
        const { rec, run } = setup(() => ({ approved: true }), undefined, {
          parentEnv: { AWS_SECRET_ACCESS_KEY: makeCanary("aws") },
        })
        yield* run({ command: ["true"] })
        expect(rec.prompt).toContain("in a minimal environment: it gets no secrets")
        expect(rec.prompt).not.toContain("AWS_SECRET_ACCESS_KEY")
        expect(rec.options?.passEnv).toEqual([])
      }),
  )

  it.effect(
    "X3: an injection into any OP_ variable is refused before any provider call or prompt",
    () =>
      Effect.gen(function* () {
        for (const target of ["OP_FORMAT", "OP_RANDOM_TOKEN", "OP_SERVICE_ACCOUNT_TOKEN"]) {
          const { rec, run } = setup(() => ({ approved: true }), undefined, {
            childEnvDenylist: OP_RESERVED_ENV,
          })
          const error = yield* Effect.flip(run({ command: ["true"], env: { [target]: "ALPHA" } }))
          expect(error.message).toBe(
            "Invalid run request: an environment variable name is reserved for the password manager. Nothing was run.",
          )
          expect(rec.events).toEqual([])
        }
      }),
  )

  it("X7: the tool description names every default variable, by name or as a locale variable", () => {
    const description = Run.description ?? ""
    const named = new Set(description.match(/\b[A-Z][A-Z_]+\b/g) ?? [])
    expect(description).toContain("TZ and locale variables")
    for (const name of DEFAULT_PASS_ENV) {
      if (/^(LANG|LANGUAGE|LC_[A-Z]+)$/.test(name)) continue
      expect(named.has(name), `${name} is passed but not named in the run description`).toBe(true)
    }
  })

  // -------------------------------------------------------------------------
  // Links (C3, C4, L3)
  // -------------------------------------------------------------------------

  const NPM = "NPM" as SecretName
  const linkedSeed =
    (reference: string) =>
    (value: string): ReadonlyArray<InMemory.SeedSecret> => [
      { name: "ALPHA" as SecretName, fields: { value } },
      { name: NPM, fields: {}, links: { value: reference } },
    ]
  const plainNpm = (value: string): ReadonlyArray<InMemory.SeedSecret> => [
    { name: "ALPHA" as SecretName, fields: { value } },
    { name: NPM, fields: { value } },
  ]

  it.effect(
    "C3 C4: the prompt is rendered after the listing, shows each link, and resolve is told exactly what it showed",
    () =>
      Effect.gen(function* () {
        const target = makeCanary("target")
        const { rec, run } = setup(() => ({ approved: true }), undefined, {
          seed: linkedSeed("mem://npm"),
          linkTargets: { npm: target },
        })
        yield* run({ command: ["true"], env: { NPM_TOKEN: "NPM", A: "ALPHA" } })
        expect(rec.events).toEqual([
          "list",
          "ask",
          "resolve NPM.value",
          "resolve ALPHA.value",
          "run",
        ])
        expect(rec.prompt).toContain(' \u25B8 NPM_TOKEN <- NPM linked to "mem://npm"\n')
        expect(rec.prompt).toContain(" \u25B8 A <- ALPHA\n")
        expect(rec.prompt).toContain("are read from other items in your password manager")
        expect(rec.expectations).toEqual([{ link: "mem://npm" }, { link: null }])
        // S5: a linked field is always sensitive.
        const injected = rec.injections?.find((i) => i.env === "NPM_TOKEN")
        expect(injected?.sensitive).toBe(true)
        expect(injected === undefined ? undefined : Redacted.value(injected.value)).toBe(target)
        expect(rec.prompt).not.toContain(target)
      }),
  )

  it.effect(
    "C4: a link added, removed or retargeted between the prompt and resolve fails closed with fixed text; nothing runs",
    () =>
      Effect.gen(function* () {
        const cases = [
          ["added", plainNpm, linkedSeed("mem://npm")],
          ["removed", linkedSeed("mem://npm"), plainNpm],
          ["retargeted", linkedSeed("mem://npm"), linkedSeed("mem://other")],
        ] as const
        for (const [what, before, after] of cases) {
          const { rec, run } = setup(() => ({ approved: true }), undefined, {
            seed: before,
            seedAtResolve: after,
            linkTargets: { npm: makeCanary("npm"), other: makeCanary("other") },
          })
          const error = yield* Effect.flip(run({ command: ["true"], env: { T: "NPM" } }))
          expect(error.message, what).toBe(
            "Secret NPM changed after you approved. Nothing was run.",
          )
          expect(rec.events, what).toEqual(["list", "ask", "resolve NPM.value"])
          expect(error.message).not.toContain("mem://")
        }
      }),
  )

  it.effect(
    "L3 C1: a bound field listed as an invalid link refuses before any prompt or resolve, naming only the secret and field",
    () =>
      Effect.gen(function* () {
        for (const reference of ["mem://blocked-npm", "mem://Bad Key", "op://Private/x/y"]) {
          const { rec, run } = setup(() => ({ approved: true }), undefined, {
            seed: linkedSeed(reference),
            linkTargets: { npm: makeCanary("npm") },
          })
          const error = yield* Effect.flip(run({ command: ["true"], env: { T: "NPM" } }))
          expect(error.message).toBe(
            "Secret NPM field value is a link that cannot be used: its stored reference is not valid or its vault is not allowed. Nothing was run.",
          )
          expect(rec.events).toEqual(["list"])
        }
      }),
  )

  it.effect("L3: an invalid link on a field the run does not bind does not refuse it", () =>
    Effect.gen(function* () {
      const { rec, run } = setup(() => ({ approved: true }), undefined, {
        seed: (value) => [
          { name: "ALPHA" as SecretName, fields: { value }, links: { other: "mem://Bad Key" } },
        ],
      })
      yield* run({ command: ["true"], env: { A: "ALPHA" } })
      expect(rec.events).toEqual(["list", "ask", "resolve ALPHA.value", "run"])
    }),
  )

  it.effect(
    "L4: a link whose target is missing fails after approval with fixed text; nothing runs",
    () =>
      Effect.gen(function* () {
        const { rec, run } = setup(() => ({ approved: true }), undefined, {
          seed: linkedSeed("mem://gone"),
          linkTargets: { npm: makeCanary("npm") },
        })
        const error = yield* Effect.flip(run({ command: ["true"], env: { T: "NPM" } }))
        expect(error.message).toBe(
          "Secret NPM field value is a link to an item that was not found. Nothing was run.",
        )
        expect(rec.events).toEqual(["list", "ask", "resolve NPM.value"])
      }),
  )
})
