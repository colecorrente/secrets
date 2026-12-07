import { describe, expect, it } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { TestClock } from "effect/testing"
import { LOCAL_SWEEP_INTERVAL_SECONDS } from "../domain/limits.ts"
import * as Registry from "../provider/Registry.ts"
import { localStoreDir, sweepLayer } from "./layers.ts"

describe("server wiring", () => {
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
