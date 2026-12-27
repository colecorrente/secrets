import { describe, expect, it } from "@effect/vitest"
import { ConfigProvider, Duration, Effect, Runtime } from "effect"
import { makeCanary } from "../../test/support/canary.ts"
import { LOCAL_TTL_MAX_SECONDS, LOCAL_TTL_MIN_SECONDS } from "../domain/limits.ts"
import {
  type AppConfig,
  environmentFacts,
  InvalidProviders,
  MIGRATION_TEXT,
  readConfig,
  resolveSettings,
  WRONG_TYPE_TEXT,
} from "./config.ts"

/** 1Password enabled and configured, as every test before the local store assumed. */
const base: AppConfig = {
  providers: "onepassword",
  defaultProvider: undefined,
  localTtlSeconds: 86_400,
  vault: "Agents",
  approvalTimeoutSeconds: 600,
  intakeTtlSeconds: 600,
  intakeWaitSeconds: 45,
  passEnv: "",
  linkVaults: "",
}

describe("server settings", () => {
  it.effect("C1 I1: durations are clamped to the bounds in domain/limits.ts", () =>
    Effect.gen(function* () {
      const low = yield* resolveSettings({
        ...base,
        approvalTimeoutSeconds: -5,
        intakeTtlSeconds: 0,
        intakeWaitSeconds: -1,
      })
      expect(Duration.toSeconds(low.approvalTimeout)).toBe(1)
      expect(Duration.toSeconds(low.intakeTtl)).toBe(1)
      expect(Duration.toSeconds(low.intakeWait)).toBe(0)
      const high = yield* resolveSettings({
        ...base,
        approvalTimeoutSeconds: 99_999,
        intakeTtlSeconds: 99_999,
        intakeWaitSeconds: 99_999,
      })
      expect(Duration.toSeconds(high.approvalTimeout)).toBe(3600)
      expect(Duration.toSeconds(high.intakeTtl)).toBe(1800)
      expect(Duration.toSeconds(high.intakeWait)).toBe(50)
      const same = yield* resolveSettings(base)
      expect(Duration.toSeconds(same.approvalTimeout)).toBe(600)
      expect(Duration.toSeconds(same.intakeTtl)).toBe(600)
      expect(Duration.toSeconds(same.intakeWait)).toBe(45)
      expect(same.vault).toBe("Agents")
    }),
  )

  it.effect("X7: SECRETS_PASS_ENV arrives parsed", () =>
    Effect.gen(function* () {
      const settings = yield* resolveSettings({
        ...base,
        passEnv: " AWS_PROFILE,PATH,SSH_AUTH_SOCK",
      })
      expect(settings.passEnv).toEqual(["AWS_PROFILE", "SSH_AUTH_SOCK"])
    }),
  )

  it.effect(
    "X7: an invalid SECRETS_PASS_ENV or a provider credential in it stops the server from starting",
    () =>
      Effect.gen(function* () {
        const canary = makeCanary("passenv")
        for (const [passEnv, pattern] of [
          [`GOOD,BAD=${canary}`, /entry 2 is not an environment variable name/],
          ["OP_SESSION_abc", /OP_SESSION_abc is a password-manager credential/],
        ] as const) {
          const error = yield* Effect.flip(resolveSettings({ ...base, passEnv }))
          expect(error._tag).toBe("InvalidPassEnv")
          expect(error.message).toMatch(pattern)
          expect(error.message).not.toContain(canary)
        }
      }),
  )

  it.effect("X7 X3: any OP_ name in SECRETS_PASS_ENV stops the server from starting", () =>
    Effect.gen(function* () {
      for (const name of ["OP_FORMAT", "OP_RANDOM_TOKEN", "OP_ACCOUNT"]) {
        const error = yield* Effect.flip(
          resolveSettings({ ...base, passEnv: `AWS_PROFILE,${name}` }),
        )
        expect(error.message).toBe(
          `SECRETS_PASS_ENV: ${name} is a password-manager variable and is never passed to commands`,
        )
      }
    }),
  )

  it.effect("L4: SECRETS_LINK_VAULTS arrives parsed; unset means linking off", () =>
    Effect.gen(function* () {
      expect((yield* resolveSettings(base)).linkVaults).toEqual([])
      const settings = yield* resolveSettings({ ...base, linkVaults: " Personal, Shared Team" })
      expect(settings.linkVaults).toEqual(["Personal", "Shared Team"])
    }),
  )

  it.effect(
    "L4: an invalid, repeated or excess SECRETS_LINK_VAULTS entry, or the configured vault, stops the server from starting (exit 78)",
    () =>
      Effect.gen(function* () {
        const many = Array.from({ length: 17 }, (_, i) => `V${i}`).join(",")
        for (const [vault, linkVaults, text] of [
          [
            "Agents",
            "Personal,-x",
            "SECRETS_LINK_VAULTS: entry 2 is not a vault name a link can use",
          ],
          ["Agents", "a/b", "SECRETS_LINK_VAULTS: entry 1 is not a vault name a link can use"],
          ["Agents", "Personal,Personal", "SECRETS_LINK_VAULTS: entry 2 repeats an earlier entry"],
          [
            "Shared",
            "Personal,shared",
            "SECRETS_LINK_VAULTS: entry 2 is the configured vault (SECRETS_VAULT), which links may never point into",
          ],
          ["Agents", many, "SECRETS_LINK_VAULTS may list at most 16 vaults"],
        ] as const) {
          const error = yield* Effect.flip(resolveSettings({ ...base, vault, linkVaults }))
          expect(error._tag).toBe("InvalidLinkVaults")
          expect(error.message.startsWith(text), error.message).toBe(true)
          expect(error[Runtime.errorExitCode]).toBe(78)
        }
      }),
  )
})

/** Nothing set: what a new user starts with. */
const fresh: AppConfig = {
  ...base,
  providers: undefined,
  vault: undefined,
}
const noCredential = { onePasswordVariableSet: false, connectVariableSet: false }
const credential = { onePasswordVariableSet: true, connectVariableSet: false }

describe("store settings (P4, P6)", () => {
  it.effect(
    "P6: nothing set enables only the local store, the default, with a 24-hour default life",
    () =>
      Effect.gen(function* () {
        const settings = yield* resolveSettings(fresh, noCredential)
        expect(settings.providers).toEqual(["local"])
        expect(settings.defaultProvider).toBe("local")
        expect(settings.localTtl).toEqual({
          defaultSeconds: 86_400,
          minSeconds: LOCAL_TTL_MIN_SECONDS,
          maxSeconds: LOCAL_TTL_MAX_SECONDS,
        })
        expect(settings.vault).toBeUndefined()
        expect(settings.linkVaults).toEqual([])
      }),
  )

  it.effect("P6: the store list, its order and the default store", () =>
    Effect.gen(function* () {
      const cases: ReadonlyArray<
        readonly [string, string | undefined, ReadonlyArray<string>, string, string | undefined]
      > = [
        ["onepassword", undefined, ["onepassword"], "onepassword", "Agents"],
        ["local,onepassword", undefined, ["local", "onepassword"], "local", "Agents"],
        ["onepassword,local", undefined, ["onepassword", "local"], "local", "Agents"],
        [" onepassword , local ", "onepassword", ["onepassword", "local"], "onepassword", "Agents"],
        ["local", "local", ["local"], "local", undefined],
      ]
      for (const [providers, defaultProvider, enabled, chosen, vault] of cases) {
        const settings = yield* resolveSettings(
          { ...fresh, providers, defaultProvider },
          credential,
        )
        expect(settings.providers, providers).toEqual(enabled)
        expect(settings.defaultProvider, providers).toBe(chosen)
        expect(settings.vault, providers).toBe(vault)
      }
      const named = yield* resolveSettings({ ...base, vault: "Team" }, noCredential)
      expect(named.vault).toBe("Team")
    }),
  )

  it.effect(
    "T4: SECRETS_LOCAL_TTL_SECONDS is clamped to 60 seconds .. 7 days; the bounds stay fixed",
    () =>
      Effect.gen(function* () {
        for (const [seconds, expected] of [
          [-1, 60],
          [0, 60],
          [59, 60],
          [3600, 3600],
          [604_800, 604_800],
          [99_999_999, 604_800],
        ] as const) {
          const settings = yield* resolveSettings(
            { ...fresh, localTtlSeconds: seconds },
            noCredential,
          )
          expect(settings.localTtl, String(seconds)).toEqual({
            defaultSeconds: expected,
            minSeconds: 60,
            maxSeconds: 604_800,
          })
        }
      }),
  )

  it.effect(
    "P4: an unknown, empty or repeated SECRETS_PROVIDERS entry stops the server from starting (exit 78, fixed text, never quoted)",
    () =>
      Effect.gen(function* () {
        const canary = makeCanary("providers")
        const stores = "(use a comma-separated list of local and onepassword)"
        for (const [providers, text] of [
          ["memory", `SECRETS_PROVIDERS: entry 1 is not a store ${stores}`],
          ["inmemory", `SECRETS_PROVIDERS: entry 1 is not a store ${stores}`],
          [`local,${canary}`, `SECRETS_PROVIDERS: entry 2 is not a store ${stores}`],
          ["Local", `SECRETS_PROVIDERS: entry 1 is not a store ${stores}`],
          ["1password", `SECRETS_PROVIDERS: entry 1 is not a store ${stores}`],
          ["local,", `SECRETS_PROVIDERS: entry 2 is empty ${stores}`],
          [",local", `SECRETS_PROVIDERS: entry 1 is empty ${stores}`],
          [" ", `SECRETS_PROVIDERS: entry 1 is empty ${stores}`],
          ["local,local", "SECRETS_PROVIDERS: entry 2 repeats an earlier entry"],
          [
            "onepassword, local ,onepassword",
            "SECRETS_PROVIDERS: entry 3 repeats an earlier entry",
          ],
        ] as const) {
          const error = yield* Effect.flip(resolveSettings({ ...fresh, providers }, noCredential))
          expect(error).toBeInstanceOf(InvalidProviders)
          expect(error.message, providers).toBe(text)
          expect(error.message).not.toContain(canary)
          expect(error[Runtime.errorExitCode]).toBe(78)
        }
      }),
  )

  it.effect(
    "P6: a SECRETS_DEFAULT_PROVIDER that is not an enabled store stops the server from starting (exit 78)",
    () =>
      Effect.gen(function* () {
        for (const [providers, defaultProvider] of [
          ["local", "onepassword"],
          ["onepassword", "local"],
          ["local,onepassword", "memory"],
          ["local,onepassword", "Local"],
        ] as const) {
          const error = yield* Effect.flip(
            resolveSettings({ ...fresh, providers, defaultProvider }, noCredential),
          )
          expect(error.message).toBe(
            "SECRETS_DEFAULT_PROVIDER must name one of the stores enabled in SECRETS_PROVIDERS",
          )
          expect(error[Runtime.errorExitCode]).toBe(78)
        }
      }),
  )

  it.effect(
    "P6: SECRETS_VAULT or SECRETS_LINK_VAULTS set while 1Password is not enabled stops the server from starting (exit 78)",
    () =>
      Effect.gen(function* () {
        for (const [config, variable] of [
          [{ ...fresh, providers: "local", vault: "Agents" }, "SECRETS_VAULT"],
          [{ ...fresh, providers: "local", linkVaults: "Personal" }, "SECRETS_LINK_VAULTS"],
        ] as const) {
          const error = yield* Effect.flip(resolveSettings(config, credential))
          expect(error.message).toBe(
            `${variable} is set but 1Password is not enabled; add onepassword to SECRETS_PROVIDERS or unset ${variable}`,
          )
          expect(error[Runtime.errorExitCode]).toBe(78)
        }
        // A credential alone, with the stores chosen explicitly, is not refused
        // (X3 keeps it from every child either way).
        const ok = yield* resolveSettings({ ...fresh, providers: "local" }, credential)
        expect(ok.providers).toEqual(["local"])
      }),
  )

  it.effect(
    "P6: SECRETS_PROVIDERS unset with a 1Password setting or credential present refuses to start with the migration text (exit 78)",
    () =>
      Effect.gen(function* () {
        expect(MIGRATION_TEXT).toBe(
          "secrets keeps secrets in a local store by default, and this environment is set up for 1Password; set SECRETS_PROVIDERS to choose: onepassword, local, or local,onepassword",
        )
        for (const [config, env] of [
          [{ ...fresh, vault: "Agents" }, noCredential],
          [{ ...fresh, linkVaults: "Personal" }, noCredential],
          [fresh, credential],
          [{ ...fresh, defaultProvider: "local" }, credential],
        ] as const) {
          const error = yield* Effect.flip(resolveSettings(config, env))
          expect(error._tag).toBe("InvalidProviders")
          expect(error.message).toBe(MIGRATION_TEXT)
          expect(error[Runtime.errorExitCode]).toBe(78)
        }
      }),
  )

  it("P6 X3: any OP_ variable counts as 1Password use, but only when non-empty", () => {
    const token = makeCanary("sa")
    for (const name of [
      "OP_SERVICE_ACCOUNT_TOKEN",
      "OP_SESSION",
      "OP_SESSION_abc",
      "OP_CONNECT_TOKEN",
      "OP_ACCOUNT",
      "OP_FORMAT",
      "OP_BIOMETRIC_UNLOCK_ENABLED",
      "OP_",
    ]) {
      expect(environmentFacts({ [name]: token }).onePasswordVariableSet, name).toBe(true)
      expect(environmentFacts({ [name]: "" }).onePasswordVariableSet, name).toBe(false)
    }
    for (const name of ["op_account", "Op_ACCOUNT", "XOP_ACCOUNT", "OPACCOUNT", "SECRETS_OP"]) {
      expect(environmentFacts({ [name]: "x" }).onePasswordVariableSet, name).toBe(false)
    }
    expect(environmentFacts({}).onePasswordVariableSet).toBe(false)
  })

  it("P6: either variable of a Connect server counts, but only when non-empty", () => {
    for (const name of ["OP_CONNECT_HOST", "OP_CONNECT_TOKEN"]) {
      expect(environmentFacts({ [name]: "x" }).connectVariableSet, name).toBe(true)
      expect(environmentFacts({ [name]: "" }).connectVariableSet, name).toBe(false)
    }
    expect(environmentFacts({ OP_SERVICE_ACCOUNT_TOKEN: "x" }).connectVariableSet).toBe(false)
  })

  it.effect(
    "P6: OP_ACCOUNT alone, with SECRETS_PROVIDERS unset, refuses to start with the migration text",
    () =>
      Effect.gen(function* () {
        const error = yield* Effect.flip(
          resolveSettings(fresh, environmentFacts({ OP_ACCOUNT: "my.1password.com" })),
        )
        expect(error.message).toBe(MIGRATION_TEXT)
        expect(error[Runtime.errorExitCode]).toBe(78)
        const empty = yield* resolveSettings(fresh, environmentFacts({ OP_ACCOUNT: "" }))
        expect(empty.providers).toEqual(["local"])
      }),
  )
})

describe("reading the environment (P6)", () => {
  const read = (env: Record<string, string>) =>
    readConfig.pipe(
      Effect.provideService(ConfigProvider.ConfigProvider, ConfigProvider.fromEnv({ env })),
    )

  it.effect(
    "P6: a numeric setting that is not a whole number refuses to start with fixed text (exit 78) that never quotes it",
    () =>
      Effect.gen(function* () {
        const canary = makeCanary()
        for (const name of [
          "SECRETS_LOCAL_TTL_SECONDS",
          "SECRETS_APPROVAL_TIMEOUT_SECONDS",
          "SECRETS_INTAKE_TTL_SECONDS",
          "SECRETS_INTAKE_WAIT_SECONDS",
        ]) {
          for (const value of ["1.5", "abc", "1e3x", canary]) {
            const error = yield* Effect.flip(read({ [name]: value }))
            expect(error._tag, `${name}=${value}`).toBe("InvalidConfigValue")
            expect(error.message).toBe(WRONG_TYPE_TEXT)
            expect(error.message).not.toContain(canary)
            expect(error[Runtime.errorExitCode]).toBe(78)
          }
        }
        const ok = yield* read({ SECRETS_LOCAL_TTL_SECONDS: "-5" })
        expect(ok.localTtlSeconds).toBe(-5)
      }),
  )
})
