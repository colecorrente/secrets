import { describe, expect, it } from "@effect/vitest"
import { Effect, Layer, Redacted } from "effect"
import { makeCanary } from "../../test/support/canary.ts"
import { secretName } from "../../test/support/provider-contract.ts"
import { ProviderUnavailable } from "../domain/errors.ts"
import type { SecretRef } from "../domain/names.ts"
import { LOCAL_EXPIRY_POLICY } from "../domain/storage.ts"
import * as InMemory from "./InMemory.ts"
import * as Registry from "./Registry.ts"
import { SecretProvider, type SecretProviderService } from "./SecretProvider.ts"

const tokenRef = { name: secretName("TOKEN"), field: "value" } as unknown as SecretRef

/** An in-memory provider that records whether `resolve` or `put` were called. */
const recorded = (options: InMemory.InMemoryOptions = {}) =>
  Effect.gen(function* () {
    const calls: Array<string> = []
    const inner = yield* InMemory.make(
      [{ name: secretName("TOKEN"), fields: { value: makeCanary() } }],
      options,
    )
    const provider: SecretProviderService = {
      ...inner,
      resolve: (ref, shown) =>
        Effect.suspend(() => (calls.push("resolve"), inner.resolve(ref, shown))),
      put: (name, fields, opts) =>
        Effect.suspend(() => (calls.push("put"), inner.put(name, fields, opts))),
    }
    return { provider, calls }
  })

describe("SecretRegistry over one provider", () => {
  it.effect(
    "layerFromProvider lists the provider's secrets marked with its id, never ambiguous",
    () =>
      Effect.gen(function* () {
        const registry = yield* Registry.SecretRegistry
        const provider = yield* SecretProvider
        expect(registry.providers).toEqual([provider.info])
        expect(registry.defaultProvider).toBe("onepassword")
        const list = yield* registry.list
        expect(list.map((m) => [m.name, m.provider, m.ambiguous])).toEqual([
          ["TOKEN", "onepassword", false],
        ])
        expect(list[0]?.fields.map((f) => f.name)).toEqual(["value"])
        expect(yield* registry.find(secretName("TOKEN"))).toMatchObject({
          _tag: "one",
          secret: { name: "TOKEN", provider: "onepassword", ambiguous: false },
        })
        expect(yield* registry.find(secretName("token"))).toEqual({ _tag: "none" })
        const hostile = yield* Effect.flip(registry.find("../TOKEN" as never))
        expect(hostile._tag).toBe("InvalidInput")
        // The provider's own list, nothing added (behaviour unchanged).
        expect(registry.childEnvDenylist).toEqual(provider.childEnvDenylist)
        expect(registry.referencesFor("onepassword")).toBe(provider.references)
        expect(registry.referencesFor("local")).toBeUndefined()
        yield* registry.sweep
      }).pipe(
        Effect.provide(
          Registry.layerFromProvider.pipe(
            Layer.provideMerge(
              InMemory.layer([{ name: secretName("TOKEN"), fields: { value: makeCanary() } }]),
            ),
          ),
        ),
      ),
  )

  it.effect(
    "C4: resolve and put go only to the frozen provider; another id is refused untried",
    () =>
      Effect.gen(function* () {
        const { provider, calls } = yield* recorded()
        const registry = yield* Registry.make([provider], {
          defaultProvider: "onepassword",
          reservedEnv: [],
        })
        const wrong = yield* Effect.flip(
          registry.resolve(tokenRef, { link: null, provider: "local" }),
        )
        expect(wrong._tag === "InvalidInput" && wrong.kind).toBe("storage")
        const wrongPut = yield* Effect.flip(
          registry.put(
            "local",
            secretName("NEW"),
            [{ name: "value" as never, sensitive: true, value: Redacted.make(makeCanary()) }],
            { overwrite: false },
          ),
        )
        expect(wrongPut._tag).toBe("InvalidInput")
        const noRemove = yield* Effect.flip(registry.remove("onepassword", secretName("TOKEN")))
        expect(noRemove._tag === "InvalidInput" && noRemove.kind).toBe("storage")
        expect(calls).toEqual([])
        const ok = yield* registry.resolve(tokenRef, { link: null, provider: "onepassword" })
        expect(Redacted.isRedacted(ok.value)).toBe(true)
        expect(calls).toEqual(["resolve"])
      }),
  )

  it.effect("C4: the frozen revision reaches the provider", () =>
    Effect.gen(function* () {
      const { provider } = yield* recorded({ expiry: LOCAL_EXPIRY_POLICY })
      const registry = yield* Registry.make([provider], {
        defaultProvider: "local",
        reservedEnv: [],
      })
      const [listed] = yield* registry.list
      expect(listed?.provider).toBe("local")
      const ok = yield* registry.resolve(tokenRef, {
        link: null,
        revision: listed?.revision ?? null,
        provider: "local",
      })
      expect(Redacted.isRedacted(ok.value)).toBe(true)
      const stale = yield* Effect.flip(
        registry.resolve(tokenRef, {
          link: null,
          revision: "0123456789abcdef0123456789abcdef",
          provider: "local",
        }),
      )
      expect(stale._tag).toBe("SecretChanged")
      yield* registry.remove("local", secretName("TOKEN"))
      expect(yield* registry.list).toEqual([])
    }),
  )

  it.effect("X3: make adds the reserved names to the provider's denylist, once each", () =>
    Effect.gen(function* () {
      const provider = yield* InMemory.make()
      const registry = yield* Registry.make(
        [{ ...provider, childEnvDenylist: ["OP_SESSION_*", "AWS_TOKEN"] }],
        { defaultProvider: "onepassword", reservedEnv: ["OP_*", "AWS_TOKEN"] },
      )
      expect(registry.childEnvDenylist).toEqual(["OP_SESSION_*", "AWS_TOKEN", "OP_*"])
    }),
  )

  it.effect("T4: a failing sweep is logged, never fails the caller", () =>
    Effect.gen(function* () {
      const provider = yield* InMemory.make([], { expiry: LOCAL_EXPIRY_POLICY })
      const registry = yield* Registry.make(
        [
          {
            ...provider,
            sweep: Effect.fail(
              new ProviderUnavailable({ reason: "store-failed", detail: "fixed" }),
            ),
          },
        ],
        { defaultProvider: "local", reservedEnv: [] },
      )
      yield* registry.sweep
    }),
  )
})

describe("SecretRegistry.make", () => {
  it.effect(
    "P4: refuses no store, a repeated or unknown id, and a default that is not enabled",
    () =>
      Effect.gen(function* () {
        const op = yield* InMemory.make()
        const local = yield* InMemory.make([], { expiry: LOCAL_EXPIRY_POLICY })
        const memory = { ...op, info: { ...op.info, id: "memory" as never } }
        const cases = [
          Registry.make([], { defaultProvider: "local", reservedEnv: [] }),
          Registry.make([op, op], { defaultProvider: "onepassword", reservedEnv: [] }),
          Registry.make([memory], { defaultProvider: "memory" as never, reservedEnv: [] }),
          Registry.make([op], { defaultProvider: "local", reservedEnv: [] }),
          Registry.make([local], { defaultProvider: "onepassword", reservedEnv: [] }),
        ]
        for (const c of cases) {
          const error = yield* Effect.flip(c)
          expect(error._tag === "InvalidInput" && error.kind).toBe("storage")
        }
      }),
  )

  it.effect("fails closed with two stores until the multi-store registry exists", () =>
    Effect.gen(function* () {
      const op = yield* InMemory.make()
      const local = yield* InMemory.make([], { expiry: LOCAL_EXPIRY_POLICY })
      const error = yield* Effect.flip(
        Registry.make([local, op], { defaultProvider: "local", reservedEnv: [] }),
      )
      expect(error._tag).toBe("InvalidInput")
    }),
  )
})
