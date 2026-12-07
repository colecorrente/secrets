import { describe, expect, it } from "@effect/vitest"
import { Duration, Effect, Runtime } from "effect"
import { makeCanary } from "../../test/support/canary.ts"
import { type AppConfig, resolveSettings } from "./config.ts"

const base: AppConfig = {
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
