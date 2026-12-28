/**
 * The `run` handler in-process, with fakes for approval and the runner:
 * the order of operations (C2) and that what is shown is what runs (C4).
 * The real thing over MCP stdio is covered in test/e2e/run-approval.test.ts,
 * run-prompt.test.ts and run-execution.test.ts.
 */
import { NodeServices } from "@effect/platform-node"
import { describe, expect, it } from "@effect/vitest"
import { Effect, Layer, Redacted } from "effect"
import { Tool } from "effect/ai"
import { TestClock } from "effect/testing"
import { makeCanary } from "../../test/support/canary.ts"
import { ENVIRONMENT_NOTICE, parsePrompt } from "../../test/support/e2e/prompt.ts"
import {
  Approval,
  ApprovalBusy,
  type ApprovalDecision,
  type ApprovalService,
  type Ask,
} from "../approval/Approval.ts"
import type { ApprovalPrompt } from "../approval/layout.ts"
import { RUN_ARGUMENTS } from "../approval/request.ts"
import { DEFAULT_PASS_ENV } from "../domain/env.ts"
import { ProviderUnavailable } from "../domain/errors.ts"
import type { FieldName, SecretName } from "../domain/names.ts"
import { LOCAL_EXPIRY_POLICY, type ProviderId } from "../domain/storage.ts"
import * as InMemory from "../provider/InMemory.ts"
import { OP_RESERVED_ENV } from "../provider/onepassword/env.ts"
import * as Registry from "../provider/Registry.ts"
import {
  type ResolveExpectation,
  type ResolveRequest,
  SecretProvider,
  type SecretProviderService,
} from "../provider/SecretProvider.ts"
import {
  type Injection,
  Runner,
  type RunOptions,
  type RunRequest,
  type RunResult,
} from "../runner/Runner.ts"
import { makeRunHandler, Run } from "./run.ts"

const REVISION = "0123456789abcdef0123456789abcdef"

/** What one `resolve` asks for: everything a run reads from one store. */
const refs = (requests: ReadonlyArray<ResolveRequest>) =>
  requests.map(({ ref }) => `${ref.name}.${ref.field}`).join(" ")

interface Recorded {
  readonly events: Array<string>
  /** What each `resolve` was told the prompt showed (C4). */
  readonly expectations: Array<ResolveExpectation>
  prompt?: ApprovalPrompt
  request?: RunRequest
  injections?: ReadonlyArray<Injection>
  options?: RunOptions
}

interface SetupOptions {
  /** C6: how the approval service runs what is done under the gate (default: at once). */
  readonly around?: ApprovalService["exclusively"]

  readonly childEnvDenylist?: ReadonlyArray<string>
  readonly defaultCwd?: () => string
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

/** An approval service whose gate is always free (the gate itself: Approval.test.ts). */
const fakeApproval = (
  ask: (prompt: ApprovalPrompt) => Effect.Effect<ApprovalDecision>,
  around: ApprovalService["exclusively"] = (body) => body(ask),
): ApprovalService => Approval.of({ ask: ask as Ask, exclusively: around })

/** The prompt the user was shown, parsed back. */
const shown = (rec: Recorded) => {
  if (rec.prompt === undefined) throw new Error("nobody was asked")
  return parsePrompt(rec.prompt)
}

const setup = (
  decide: (prompt: ApprovalPrompt) => ApprovalDecision,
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
        resolve: (requests) =>
          Effect.suspend(() => {
            rec.events.push(`resolve ${refs(requests)}`)
            rec.expectations.push(...requests.map(({ link, revision }) => ({ link, revision })))
            return atResolve.resolve(requests)
          }),
      })
    }),
  )
  const approval = Layer.succeed(
    Approval,
    fakeApproval(
      (prompt) =>
        Effect.sync(() => {
          rec.events.push("ask")
          rec.prompt = prompt
          onAsk?.()
          return decide(prompt)
        }),
      config.around,
    ),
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
            backgroundStopped: false,
            unmasked: [],
          }
        }),
    }),
  )
  const registry = Registry.layerFromProvider.pipe(Layer.provide(provider))
  const layer = Layer.mergeAll(registry, approval, runner, NodeServices.layer)
  const run = (input: Parameters<Effect.Success<ReturnType<typeof makeRunHandler>>>[0]) =>
    makeRunHandler({
      defaultCwd: config.defaultCwd ?? (() => process.cwd()),
      passEnv: config.passEnv ?? [],
      parentEnv: () => config.parentEnv ?? {},
    }).pipe(
      Effect.flatMap((handler) => handler(input)),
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
      expect(JSON.stringify(rec.prompt)).not.toContain(value)
    }),
  )

  it.effect("C1 C2: not approved means no resolve and no run", () =>
    Effect.gen(function* () {
      const { rec, run } = setup(() => ({ approved: false, reason: "declined" }))
      const error = yield* Effect.flip(run({ command: ["true"], env: { A: "ALPHA" } }))
      expect(error.message).toBe(
        "Declined, by the user or by the client without asking them. Nothing was run. Tell the user, and do not try again unless they ask: if they saw no prompt, their client answered for them.",
      )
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
        expect(shown(rec).argv).toEqual(["echo", "shown"])
        expect(rec.request?.command).toEqual(["echo", "shown"])
        expect(Object.isFrozen(rec.request?.command)).toBe(true)
        expect(rec.request?.timeoutSeconds).toBe(7)
        expect(rec.request?.cwd).toBe(process.cwd())
        expect(rec.injections?.map((i) => i.env)).toEqual(["A"])
        expect(rec.events).toEqual(["list", "ask", "resolve ALPHA.value", "run"])
      }),
  )

  it.effect(
    "C6 C2: everything from reading the metadata to the end of the command runs under the approval gate; the cheap checks do not",
    () =>
      Effect.gen(function* () {
        const events: Array<string> = []
        const around = (body: (ask: never) => Effect.Effect<unknown>) =>
          Effect.sync(() => events.push("gate")).pipe(
            Effect.andThen(Effect.suspend(() => body(gated.ask as never))),
            Effect.ensuring(Effect.sync(() => events.push("released"))),
          )
        const gated = {
          ask: (prompt: ApprovalPrompt) =>
            Effect.sync(() => {
              rec.events.push("ask")
              rec.prompt = prompt
              return { approved: true } as ApprovalDecision
            }),
        }
        const { rec, run } = setup(() => ({ approved: true }), undefined, {
          around: around as unknown as ApprovalService["exclusively"],
        })
        // One record for both, so the order between them shows.
        Object.assign(rec.events, { push: (...e: Array<string>) => events.push(...e) })
        yield* run({ command: ["true"], env: { A: "ALPHA" } })
        expect(events).toEqual(["gate", "list", "ask", "resolve ALPHA.value", "run", "released"])
        events.length = 0
        yield* Effect.flip(run({ command: [] }))
        yield* Effect.flip(run({ command: ["true"], cwd: "/nonexistent/secrets-unit" }))
        expect(events).toEqual([])
      }),
  )

  it.effect(
    "a run without cwd is refused with fixed text when the server's working directory is gone; one with cwd is not",
    () =>
      Effect.gen(function* () {
        const { rec, run } = setup(() => ({ approved: true }), undefined, {
          defaultCwd: () => {
            throw new Error("ENOENT: /home/somebody/worktree")
          },
        })
        for (const input of [{ command: ["true"] }, { command: ["true"], cwd: null }]) {
          const error = yield* Effect.flip(run(input))
          expect(error.message).toBe(
            "The server's working directory, which is the default, does not exist any more or cannot be accessed. Pass cwd, or ask the user to restart the client. Nothing was run.",
          )
        }
        expect(rec.events).toEqual([])
        yield* run({ command: ["true"], cwd: "/" })
        expect(rec.request?.cwd).toBe("/")
      }),
  )

  it.effect(
    "C6: when the gate stays taken, nothing is read, asked or run, and the text says why",
    () =>
      Effect.gen(function* () {
        const { rec, run } = setup(() => ({ approved: true }), undefined, {
          around: () => Effect.fail(new ApprovalBusy()),
        })
        const error = yield* Effect.flip(run({ command: ["true"], env: { A: "ALPHA" } }))
        expect(error.message).toBe(
          "Another approval is waiting for the user's answer, or a command is still running in this server. This request waited for it (40 seconds at most), and the user was not asked. Try again when it has finished. Nothing was run.",
        )
        expect(rec.events).toEqual([])
      }),
  )

  it.effect("C3: invalid input is refused before any provider call or prompt", () =>
    Effect.gen(function* () {
      const { rec, run } = setup(() => ({ approved: true }))
      const error = yield* Effect.flip(run({ command: ["true"], env: { PATH: "ALPHA" } }))
      expect(error.message).toBe(
        "Invalid run request: an environment variable name is refused because programs read it " +
          "as a path, an address, an option or code (like PATH or HTTP_PROXY); use another " +
          "name. Nothing was run.",
      )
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
        expect(shown(rec).passedThrough).toEqual(["AWS_PROFILE", "SSH_AUTH_SOCK"])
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
        // The parser is strict about the sentences on secrets and the environment.
        expect(shown(rec)).toMatchObject({ bindings: [], passedThrough: [] })
        expect(JSON.stringify(rec.prompt)).toContain(ENVIRONMENT_NOTICE.short)
        expect(JSON.stringify(rec.prompt)).not.toContain("AWS_SECRET_ACCESS_KEY")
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

  it.effect(
    "C3: an unknown argument reaches the handler as it was sent and is refused before any provider call or prompt",
    () =>
      Effect.gen(function* () {
        const { rec, run } = setup(() => ({ approved: true }))
        const error = yield* Effect.flip(run({ command: ["true"], Command: ["ls"] }))
        expect(error.message).toBe(
          "Invalid run request: run takes only command, env, cwd and timeoutSeconds. Nothing was run.",
        )
        expect(rec.events).toEqual([])
      }),
  )

  it("C3: the advertised schema has exactly the arguments the server knows, and is closed", () => {
    expect(Tool.getJsonSchema(Run)).toMatchObject({
      type: "object",
      required: ["command"],
      additionalProperties: false,
    })
    const { properties } = Tool.getJsonSchema(Run) as { properties: Record<string, unknown> }
    expect(Object.keys(properties)).toEqual([...RUN_ARGUMENTS])
  })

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
      { name: "ALPHA" as SecretName, fields: { value }, revision: REVISION },
      { name: NPM, fields: {}, links: { value: reference }, revision: REVISION },
    ]
  const plainNpm = (value: string): ReadonlyArray<InMemory.SeedSecret> => [
    { name: "ALPHA" as SecretName, fields: { value }, revision: REVISION },
    { name: NPM, fields: { value }, revision: REVISION },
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
        expect(rec.events).toEqual(["list", "ask", "resolve NPM.value ALPHA.value", "run"])
        // Only 1Password is enabled: no local-store sentence. The parser
        // expects the one on linked secrets.
        expect(shown(rec)).toMatchObject({
          env: [
            'NPM_TOKEN <- NPM from 1Password linked to "mem://npm"',
            "A <- ALPHA from 1Password",
          ],
          localStoreNotice: false,
        })
        expect(rec.expectations).toEqual([
          { link: "mem://npm", revision: REVISION },
          { link: null, revision: REVISION },
        ])
        // S5: a linked field is always sensitive.
        const injected = rec.injections?.find((i) => i.env === "NPM_TOKEN")
        expect(injected?.sensitive).toBe(true)
        expect(injected === undefined ? undefined : Redacted.value(injected.value)).toBe(target)
        expect(JSON.stringify(rec.prompt)).not.toContain(target)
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

  // -------------------------------------------------------------------------
  // Stores (C3, C4, P5, T2, T4)
  // -------------------------------------------------------------------------

  interface Stores {
    readonly local: SecretProviderService
    readonly onepassword: SecretProviderService
  }

  /**
   * Both stores enabled (local first, the default), each an in-memory
   * provider (the local one expiring like the local store), every call
   * recorded with the store's id. `during` runs while the prompt is open.
   * `listed` rewrites every listing (a store reporting a state); `unread` is
   * the store that cannot be listed.
   */
  const setupStores = (options: {
    readonly local?: (value: string) => ReadonlyArray<InMemory.SeedSecret>
    readonly onepassword?: (value: string) => ReadonlyArray<InMemory.SeedSecret>
    readonly during?: (stores: Stores) => Effect.Effect<void, unknown>
    readonly listed?: (
      all: Effect.Success<SecretProviderService["list"]>,
    ) => Effect.Success<SecretProviderService["list"]>
    readonly unread?: ProviderId
  }) => {
    const rec: Recorded = { events: [], expectations: [] }
    const value = makeCanary("store")
    const recorded = (p: SecretProviderService): SecretProviderService => ({
      ...p,
      list: Effect.suspend(() => {
        rec.events.push(`list ${p.info.id}`)
        if (p.info.id === options.unread) {
          return Effect.fail(new ProviderUnavailable({ reason: "failed", detail: "fixed" }))
        }
        return options.listed === undefined ? p.list : Effect.map(p.list, options.listed)
      }),
      resolve: (requests) =>
        Effect.suspend(() => {
          rec.events.push(`resolve ${p.info.id} ${refs(requests)}`)
          rec.expectations.push(...requests.map(({ link, revision }) => ({ link, revision })))
          return p.resolve(requests)
        }),
    })
    const run = (input: Parameters<Effect.Success<ReturnType<typeof makeRunHandler>>>[0]) =>
      Effect.gen(function* () {
        const stores: Stores = {
          local: yield* InMemory.make(options.local?.(value) ?? [], {
            expiry: LOCAL_EXPIRY_POLICY,
          }),
          onepassword: yield* InMemory.make(options.onepassword?.(value) ?? []),
        }
        const registry = yield* Registry.make(
          [recorded(stores.local), recorded(stores.onepassword)],
          { defaultProvider: "local", reservedEnv: [] },
        )
        const approval = fakeApproval((prompt) =>
          Effect.gen(function* () {
            rec.events.push("ask")
            rec.prompt = prompt
            if (options.during !== undefined) yield* Effect.orDie(options.during(stores))
            return { approved: true } as ApprovalDecision
          }),
        )
        const runner = Runner.of({
          run: (request, injections) =>
            Effect.sync((): RunResult => {
              rec.events.push("run")
              rec.request = request
              rec.injections = injections
              return {
                exitCode: 0,
                signal: null,
                stdout: "",
                stderr: "",
                timedOut: false,
                truncated: false,
                invalidUtf8: false,
                backgroundStopped: false,
                unmasked: [],
              }
            }),
        })
        const handler = yield* makeRunHandler({
          defaultCwd: () => process.cwd(),
          passEnv: [],
          parentEnv: () => ({}),
        }).pipe(
          Effect.provideService(Registry.SecretRegistry, registry),
          Effect.provideService(Approval, approval),
          Effect.provideService(Runner, runner),
        )
        return yield* handler(input)
      }).pipe(Effect.provide(NodeServices.layer))
    return { rec, run, value }
  }

  const ALPHA = "ALPHA" as SecretName
  const BETA = "BETA" as SecretName

  it.effect(
    "C3: each secret line names its store, the local one with its expiry, and the prompt says every local secret is readable",
    () =>
      Effect.gen(function* () {
        const { rec, run } = setupStores({
          local: (value) => [{ name: ALPHA, fields: { value } }],
          onepassword: (value) => [{ name: BETA, fields: { value } }],
        })
        // The TestClock starts at 0; the local entry lives the default 24 hours.
        const env = { A: "ALPHA", B: "BETA" }
        yield* run({ command: ["true"], env, cwd: "/" })
        expect(shown(rec)).toMatchObject({
          form: "short",
          env: ["A <- ALPHA from local store (1d 0h 0m left)", "B <- BETA from 1Password"],
          localStoreNotice: true,
        })
        rec.events.length = 0
        yield* run({ command: ["true", "x".repeat(300)], env, cwd: "/" })
        expect(shown(rec)).toMatchObject({
          form: "long",
          env: [
            "A <- ALPHA from local store, expires 1970-01-02 00:00 UTC (in 1 d 0 h 0 min)",
            "B <- BETA from 1Password",
          ],
          localStoreNotice: true,
        })
        expect(rec.events).toEqual([
          "list local",
          "list onepassword",
          "ask",
          "resolve local ALPHA.value",
          "resolve onepassword BETA.value",
          "run",
        ])
      }),
  )

  it.effect(
    "C3: with the local store enabled, a run binding no secret still carries the sentence",
    () =>
      Effect.gen(function* () {
        const { rec, run } = setupStores({})
        yield* run({ command: ["true"] })
        expect(shown(rec).localStoreNotice).toBe(true)
      }),
  )

  it.effect(
    "C4: resolve is told exactly the store, link and revision the prompt was built from",
    () =>
      Effect.gen(function* () {
        const itemAndVersion = "abcdefghijklmnopqrstuvwxyz.12"
        const { rec, run } = setupStores({
          local: (value) => [{ name: ALPHA, fields: { value }, revision: REVISION }],
          onepassword: (value) => [{ name: BETA, fields: { value }, revision: itemAndVersion }],
        })
        yield* run({ command: ["true"], env: { A: "ALPHA", B: "BETA" } })
        expect(rec.expectations).toEqual([
          { link: null, revision: REVISION },
          { link: null, revision: itemAndVersion },
        ])
        expect(rec.request?.command).toEqual(["true"])
      }),
  )

  it.effect(
    "C4: a local secret replaced while the prompt is open (new revision) fails with fixed text; nothing runs",
    () =>
      Effect.gen(function* () {
        const { rec, run } = setupStores({
          local: (value) => [{ name: ALPHA, fields: { value } }],
          during: (stores) =>
            stores.local.put(
              ALPHA,
              [
                {
                  name: "value" as FieldName,
                  sensitive: true,
                  value: Redacted.make(makeCanary("replaced")),
                },
              ],
              { overwrite: true, ttlSeconds: 3600 },
            ),
        })
        const error = yield* Effect.flip(run({ command: ["true"], env: { A: "ALPHA" } }))
        expect(error.message).toBe("Secret ALPHA changed after you approved. Nothing was run.")
        expect(rec.events).toEqual([
          "list local",
          "list onepassword",
          "ask",
          "resolve local ALPHA.value",
        ])
        expect(rec.injections).toBeUndefined()
      }),
  )

  it.effect(
    "C4 T4: a local secret that expires between approval and resolve fails with the expired error; nothing runs",
    () =>
      Effect.gen(function* () {
        const { rec, run } = setupStores({
          local: (value) => [{ name: ALPHA, fields: { value }, expiresAt: 120_000 }],
          during: () => TestClock.adjust("2 minutes"),
        })
        const command = ["true", "x".repeat(300)]
        const error = yield* Effect.flip(run({ command, env: { A: "ALPHA" } }))
        expect(error.message).toBe(
          "Secret ALPHA has expired; ask the user to store it again. Nothing was run.",
        )
        expect(rec.events).toEqual([
          "list local",
          "list onepassword",
          "ask",
          "resolve local ALPHA.value",
        ])
        expect(shown(rec).bindings).toMatchObject([{ expiresAt: 120_000, timeLeft: "2 min" }])
      }),
  )

  it.effect(
    "C4: a secret moved to the other store while the prompt is open is not read from there; nothing runs",
    () =>
      Effect.gen(function* () {
        const { rec, run } = setupStores({
          local: (value) => [{ name: ALPHA, fields: { value } }],
          during: (stores) =>
            Effect.gen(function* () {
              yield* (stores.local.remove as NonNullable<SecretProviderService["remove"]>)(ALPHA)
              yield* stores.onepassword.put(
                ALPHA,
                [
                  {
                    name: "value" as FieldName,
                    sensitive: true,
                    value: Redacted.make(makeCanary("moved")),
                  },
                ],
                { overwrite: false },
              )
            }),
        })
        const error = yield* Effect.flip(run({ command: ["true"], env: { A: "ALPHA" } }))
        expect(error.message).toBe("Secret ALPHA was not found. Nothing was run.")
        expect(rec.events.filter((e) => e.startsWith("resolve"))).toEqual([
          "resolve local ALPHA.value",
        ])
      }),
  )

  it.effect(
    "P5: a name held by both stores (ignoring ASCII case) is refused before any prompt, naming the secret and the stores only",
    () =>
      Effect.gen(function* () {
        for (const [local, op, bound] of [
          ["NPM", "NPM", "NPM"],
          ["npm", "NPM", "NPM"],
          ["npm", "NPM", "npm"],
        ] as const) {
          const { rec, run, value } = setupStores({
            local: (v) => [{ name: local as SecretName, fields: { value: v } }],
            onepassword: (v) => [{ name: op as SecretName, fields: { value: v } }],
          })
          const error = yield* Effect.flip(run({ command: ["true"], env: { T: bound } }))
          expect(error.message).toBe(
            `Secret ${bound} is ambiguous: local store and 1Password each hold a secret of that name (letter case ignored), so neither is used; ask the user to remove one of them. Nothing was run.`,
          )
          expect(rec.events).toEqual(["list local", "list onepassword"])
          expect(error.message).not.toContain(value)
        }
      }),
  )

  it.effect(
    "P5: while one store cannot be read, a run binding a secret of the other is refused before any prompt, naming the store and what to do; one that binds none still runs",
    () =>
      Effect.gen(function* () {
        for (const [unread, bound, store] of [
          ["onepassword", "ALPHA", "1Password"],
          ["local", "BETA", "The local store"],
        ] as const) {
          const { rec, run, value } = setupStores({
            local: (v) => [{ name: ALPHA, fields: { value: v } }],
            onepassword: (v) => [{ name: BETA, fields: { value: v } }],
            unread,
          })
          const error = yield* Effect.flip(run({ command: ["true"], env: { T: bound } }))
          expect(error.message).toBe(
            `${store} could not be read: fixed. Until it can be, no secret is used or stored, since ${store.replace("The", "the")} may hold one of the same name. Fix that, or leave ${unread} out of SECRETS_PROVIDERS and restart the server. Nothing was run.`,
          )
          expect(error.message).not.toContain(value)
          expect(rec.events.filter((e) => !e.startsWith("list"))).toEqual([])
          rec.events.length = 0
          yield* run({ command: ["true"] })
          expect(rec.events).toEqual(["ask", "run"])
        }
      }),
  )

  it.effect("T2 T7: an unusable local entry is refused before any prompt with fixed text", () =>
    Effect.gen(function* () {
      const { rec, run } = setupStores({
        local: (value) => [{ name: ALPHA, fields: { value } }],
        listed: (listed) =>
          listed.map((m) => ({ ...m, fields: [], unusable: true as const })) as typeof listed,
      })
      const error = yield* Effect.flip(run({ command: ["true"], env: { A: "ALPHA" } }))
      expect(error.message).toBe(
        "Secret ALPHA in the local store cannot be used: its file is damaged or has the wrong owner or permissions; remove it with `secrets remove ALPHA`. Nothing was run.",
      )
      expect(rec.events).toEqual(["list local", "list onepassword"])
    }),
  )

  it.effect(
    "T4 C4: a secret listed with an expiry already passed is refused before any prompt as expired",
    () =>
      Effect.gen(function* () {
        const { rec, run } = setupStores({
          local: (value) => [{ name: ALPHA, fields: { value } }],
          listed: (listed) =>
            listed.map((m) => ({ ...m, expiresAt: new Date(0).toISOString() })) as typeof listed,
        })
        const error = yield* Effect.flip(run({ command: ["true"], env: { A: "ALPHA" } }))
        expect(error.message).toBe(
          "Secret ALPHA has expired; ask the user to store it again. Nothing was run.",
        )
        expect(rec.events).toEqual(["list local", "list onepassword"])
      }),
  )

  it.effect("P5: a name one store holds twice is refused before any prompt", () =>
    Effect.gen(function* () {
      const { rec, run } = setupStores({
        onepassword: (value) => [{ name: ALPHA, fields: { value } }],
        listed: (all) => all.map((m) => ({ ...m, duplicate: true })),
      })
      const error = yield* Effect.flip(run({ command: ["true"], env: { A: "ALPHA" } }))
      expect(error.message).toBe(
        "Secret ALPHA is ambiguous: 1Password holds more than one secret of that name, so none is used; ask the user to remove or rename all but one. Nothing was run.",
      )
      expect(rec.events).toEqual(["list local", "list onepassword"])
    }),
  )

  it.effect(
    "C4: an entry listed without a revision, or a local one without an expiry, is refused before any prompt",
    () =>
      Effect.gen(function* () {
        for (const [store, strip] of [
          ["local", "revision"],
          ["local", "expiresAt"],
          ["onepassword", "revision"],
        ] as const) {
          const { rec, run } = setupStores({
            [store]: (value: string) => [{ name: ALPHA, fields: { value } }],
            listed: (all) =>
              all.map((m) => {
                const { [strip]: _dropped, ...rest } = m
                return rest
              }) as typeof all,
          })
          const error = yield* Effect.flip(run({ command: ["true"], env: { A: "ALPHA" } }))
          expect(error.message, `${store} ${strip}`).toBe(
            "Secret ALPHA cannot be used: which store holds it, or when it expires, could not be determined. Nothing was run.",
          )
          expect(rec.events).toEqual(["list local", "list onepassword"])
        }
      }),
  )
})
