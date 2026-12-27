import { NodeServices } from "@effect/platform-node"
import { describe, expect, it } from "@effect/vitest"
import { Duration, Effect, Layer } from "effect"
import { TestClock } from "effect/testing"
import { vi } from "vitest"
import { Approval } from "../approval/Approval.ts"
import { UserChannel, type UserChannelService } from "../approval/UserChannel.ts"
import { LOCAL_SWEEP_INTERVAL_SECONDS } from "../domain/limits.ts"
import { LOCAL_EXPIRY_POLICY } from "../domain/storage.ts"
import { ProviderGuardRefused, STUCK_TEXT } from "../guard/Exclusive.ts"
import * as Registry from "../provider/Registry.ts"
import type { ServerSettings } from "./config.ts"
import { guarded, localStoreDir, sweepLayer } from "./layers.ts"

/** The descendant sweep's answer: whether everything earlier commands started is gone. */
const descendants = vi.hoisted(() => ({ gone: true }))
vi.mock("../process/reaper.ts", () => ({
  clearDescendants: () => Promise.resolve({ ok: descendants.gone }),
}))

/** 1Password only: the local store needs the per-user lock that `startup.ts` opens. */
const SETTINGS: ServerSettings = {
  providers: ["onepassword"],
  defaultProvider: "onepassword",
  localTtl: LOCAL_EXPIRY_POLICY,
  vault: "Agents",
  approvalTimeout: Duration.minutes(1),
  intakeTtl: Duration.minutes(10),
  intakeWait: Duration.seconds(0),
  passEnv: [],
  linkVaults: [],
}

describe("server wiring", () => {
  it.effect(
    "C6: the server's approval asks its own guard: with leftovers that cannot be stopped nobody is asked, until they are gone",
    () => {
      const shown: Array<string> = []
      const user: UserChannelService = {
        capabilities: Effect.succeed({ elicitation: { form: {} } }),
        elicit: (request) => {
          shown.push(request.message)
          const reply = { action: "accept", content: { approve: true } }
          return Effect.succeed({ _tag: "Replied", reply })
        },
        completed: () => Effect.void,
        withdraw: Effect.succeed(false),
      }
      return Effect.gen(function* () {
        const approval = yield* Approval
        const secrets = yield* Registry.SecretRegistry
        const ask = (message: string) =>
          approval.ask({ message, note: "note" }).pipe(Effect.provideService(UserChannel, user))
        expect(yield* ask("before")).toEqual({ approved: true })
        // The guard finds a leftover around another call, so `op` is not started.
        descendants.gone = false
        yield* Effect.ignore(secrets.list)
        expect(yield* ask("beside a leftover")).toEqual({ approved: false, reason: "leftovers" })
        descendants.gone = true
        expect(yield* ask("after")).toEqual({ approved: true })
        expect(shown).toEqual(["before", "after"])
      }).pipe(
        Effect.ensuring(Effect.sync(() => (descendants.gone = true))),
        Effect.provide(guarded(SETTINGS).pipe(Layer.provide(NodeServices.layer))),
      )
    },
  )

  it.effect(
    "P5 X6: a refusal of the guard ends every listing as it is: it is no store that could not be read",
    () =>
      Effect.gen(function* () {
        const secrets = yield* Registry.SecretRegistry
        descendants.gone = false
        for (const listing of [secrets.listAvailable, secrets.list]) {
          const error = yield* Effect.flip(listing as Effect.Effect<unknown, Error>)
          expect(error).toBeInstanceOf(ProviderGuardRefused)
          expect(error.message).toBe(STUCK_TEXT)
        }
      }).pipe(
        Effect.ensuring(Effect.sync(() => (descendants.gone = true))),
        Effect.provide(guarded(SETTINGS).pipe(Layer.provide(NodeServices.layer))),
      ),
  )

  it("T1 X6: the local store is `store` inside the per-user lock directory, one level deeper in a runtime directory", () => {
    expect(localStoreDir({ path: "/run/user/1000", runtimeDir: true })).toBe(
      "/run/user/1000/secrets/store",
    )
    expect(localStoreDir({ path: "/home/u/.local/state/secrets", runtimeDir: false })).toBe(
      "/home/u/.local/state/secrets/store",
    )
  })

  it.effect(
    "T4: the registry's sweep runs at start and every 10 minutes while the server lives, and stops with it",
    () =>
      Effect.gen(function* () {
        let sweeps = 0
        const registry = {
          sweep: Effect.sync(() => void sweeps++),
        } as Registry.SecretRegistryService
        const registryLayer = Layer.succeed(Registry.SecretRegistry, registry)
        yield* Effect.scoped(
          Effect.gen(function* () {
            yield* Layer.build(sweepLayer.pipe(Layer.provide(registryLayer)))
            yield* TestClock.adjust("1 second")
            expect(sweeps).toBe(1)
            yield* TestClock.adjust(`${LOCAL_SWEEP_INTERVAL_SECONDS - 2} seconds`)
            expect(sweeps).toBe(1)
            yield* TestClock.adjust("1 second")
            expect(sweeps).toBe(2)
            yield* TestClock.adjust(`${LOCAL_SWEEP_INTERVAL_SECONDS * 3} seconds`)
            expect(sweeps).toBe(5)
          }),
        )
        // The server's scope closed: no more sweeps.
        yield* TestClock.adjust(`${LOCAL_SWEEP_INTERVAL_SECONDS * 3} seconds`)
        expect(sweeps).toBe(5)
      }),
  )
})
