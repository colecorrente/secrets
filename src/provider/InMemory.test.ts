import { describe, expect, it } from "@effect/vitest"
import { Effect, Redacted, Result } from "effect"
import { TestClock } from "effect/testing"
import { makeCanary } from "../../test/support/canary.ts"
import { providerContract, secretName } from "../../test/support/provider-contract.ts"
import { resolveOne, resolveShown } from "../../test/support/resolve.ts"
import type { LinkReference } from "../domain/reference.ts"
import { LOCAL_EXPIRY_POLICY } from "../domain/storage.ts"
import * as InMemory from "./InMemory.ts"
import { SecretProvider } from "./SecretProvider.ts"

const contractSetup =
  (extra: InMemory.InMemoryOptions) =>
  (
    seed: Parameters<Parameters<typeof providerContract>[0]["setup"]>[0],
    options?: Parameters<Parameters<typeof providerContract>[0]["setup"]>[1],
  ) => ({
    layer: InMemory.layer(
      seed.map((s) => ({
        name: s.name,
        fields: Object.fromEntries(
          s.fields.map((f) => [f.name, { value: f.value, sensitive: f.sensitive }]),
        ),
      })),
      {
        ...extra,
        ...(options?.linkTargets === undefined
          ? {}
          : {
              linkTargets: Object.fromEntries(
                options.linkTargets.map((t) => [t.key, { value: t.value, sensitive: t.sensitive }]),
              ),
            }),
      },
    ),
  })

providerContract({
  name: "InMemory",
  setup: contractSetup({}),
  links: { reference: (key) => `mem://${key}`, notAllowed: "mem://blocked-npm" },
})

providerContract({
  name: "InMemory (expiring, like the local store)",
  setup: contractSetup({ expiry: LOCAL_EXPIRY_POLICY }),
  links: { reference: (key) => `mem://${key}`, notAllowed: "mem://blocked-npm" },
})

describe("InMemory links", () => {
  it.effect(
    "L3 L4: a stored link that does not parse or is not allowed is listed invalid and refused",
    () =>
      Effect.gen(function* () {
        const provider = yield* SecretProvider
        const list = yield* provider.list
        expect(list[0]?.fields.map((f) => [f.name, f.sensitive, f.link])).toEqual([
          ["bad", true, { invalid: true }],
          ["blocked", true, { invalid: true }],
        ])
        const resolveBad = (field: string) =>
          Effect.flip(
            resolveShown(provider, { name: secretName("SEEDED"), field } as never, {
              link: "mem://whatever" as LinkReference,
            }),
          )
        const bad = yield* resolveBad("bad")
        expect(bad._tag === "LinkFailed" && bad.reason).toBe("invalid")
        const blocked = yield* resolveBad("blocked")
        expect(blocked._tag === "LinkFailed" && blocked.reason).toBe("not-allowed")
        expect(`${bad.message}\n${blocked.message}`).not.toContain("mem://")
      }).pipe(
        Effect.provide(
          InMemory.layer(
            [
              {
                name: secretName("SEEDED"),
                fields: {},
                links: { bad: "mem://Not A Key?x", blocked: "mem://blocked-npm" },
              },
            ],
            { linkTargets: { npm: makeCanary() } },
          ),
        ),
      ),
  )

  it("L3: the mem:// syntax trims ASCII whitespace only", () => {
    expect(InMemory.memReferenceSyntax.parse("\t mem://npm \n")).toEqual(
      Result.succeed("mem://npm"),
    )
    expect(InMemory.memReferenceSyntax.parse("\u00A0mem://npm")).toEqual(
      Result.fail("invalid_reference"),
    )
  })
})

describe("InMemory storage", () => {
  const HOUR = 3600
  const value = (v: string) => [
    { name: "value" as never, sensitive: true, value: Redacted.make(v) },
  ]
  const expiring = (seed: ReadonlyArray<InMemory.SeedSecret> = []) =>
    InMemory.layer(seed, { expiry: LOCAL_EXPIRY_POLICY })
  const tokenRef = { name: secretName("TOKEN"), field: "value" } as never

  it.effect(
    "P4: by default it reports 1Password's id and label, no expiry, no remove or sweep",
    () =>
      Effect.gen(function* () {
        const provider = yield* SecretProvider
        expect(provider.info).toEqual({
          id: "onepassword",
          label: "1Password",
          location: undefined,
          expiry: undefined,
          removable: false,
        })
        expect([provider.remove, provider.sweep]).toEqual([undefined, undefined])
      }).pipe(Effect.provide(InMemory.layer())),
  )

  it.effect("P4: with an expiry policy it reports the local store's id and label", () =>
    Effect.gen(function* () {
      const provider = yield* SecretProvider
      expect(provider.info).toEqual({
        id: "local",
        label: "local store",
        location: undefined,
        expiry: LOCAL_EXPIRY_POLICY,
        removable: true,
      })
    }).pipe(Effect.provide(expiring())),
  )

  it.effect(
    "T4: an expired secret is not listed, does not exist, and resolve fails with SecretExpired",
    () =>
      Effect.gen(function* () {
        const provider = yield* SecretProvider
        const canary = makeCanary("ttl")
        yield* provider.put(secretName("TOKEN"), value(canary), {
          overwrite: false,
          ttlSeconds: HOUR,
        })
        const [listed] = yield* provider.list
        expect(listed?.expiresAt).toBe(new Date(HOUR * 1000).toISOString())
        const revision = listed?.revision ?? null
        const ok = yield* resolveOne(provider, tokenRef, { link: null, revision })
        expect(Redacted.value(ok.value)).toBe(canary)

        yield* TestClock.adjust(`${HOUR - 1} seconds`)
        expect(yield* provider.exists(secretName("TOKEN"))).toBe(true)
        yield* TestClock.adjust("1 second")
        const expired = yield* Effect.flip(resolveOne(provider, tokenRef, { link: null, revision }))
        expect(expired._tag).toBe("SecretExpired")
        expect(expired.message).not.toContain(canary)
        expect(yield* provider.list).toEqual([])
        expect(yield* provider.exists(secretName("TOKEN"))).toBe(false)
        // Gone once seen: now simply not found.
        const gone = yield* Effect.flip(resolveOne(provider, tokenRef, { link: null, revision }))
        expect(gone._tag).toBe("SecretNotFound")
      }).pipe(Effect.provide(expiring())),
  )

  it.effect("C4 T4: an overwrite sets a new revision and a new lifetime", () =>
    Effect.gen(function* () {
      const provider = yield* SecretProvider
      const name = secretName("TOKEN")
      yield* provider.put(name, value(makeCanary()), { overwrite: false, ttlSeconds: HOUR })
      const before = (yield* provider.list)[0]
      yield* TestClock.adjust("10 seconds")
      const replacement = makeCanary("new")
      yield* provider.put(name, value(replacement), { overwrite: true, ttlSeconds: 2 * HOUR })
      const after = (yield* provider.list)[0]
      expect(after?.revision).not.toBe(before?.revision)
      expect(after?.expiresAt).toBe(new Date((10 + 2 * HOUR) * 1000).toISOString())
      const stale = yield* Effect.flip(
        resolveOne(provider, tokenRef, { link: null, revision: before?.revision ?? null }),
      )
      expect(stale._tag).toBe("SecretChanged")
      const fresh = yield* resolveOne(provider, tokenRef, {
        link: null,
        revision: after?.revision ?? null,
      })
      expect(Redacted.value(fresh.value)).toBe(replacement)
    }).pipe(Effect.provide(expiring())),
  )

  it.effect("T4: an expired secret's name can be stored again without overwrite", () =>
    Effect.gen(function* () {
      const provider = yield* SecretProvider
      const name = secretName("TOKEN")
      yield* provider.put(name, value(makeCanary()), { overwrite: false, ttlSeconds: 60 })
      yield* TestClock.adjust("60 seconds")
      yield* provider.put(name, value(makeCanary()), { overwrite: false, ttlSeconds: 60 })
      expect((yield* provider.list).map((m) => m.name)).toEqual([name])
    }).pipe(Effect.provide(expiring())),
  )

  it.effect(
    "T4 T8: sweep drops expired entries; remove deletes one and reports a missing one",
    () =>
      Effect.gen(function* () {
        const provider = yield* SecretProvider
        const sweep = provider.sweep
        const remove = provider.remove
        if (sweep === undefined || remove === undefined)
          throw new Error("expected remove and sweep")
        yield* TestClock.adjust("2 hours")
        yield* sweep
        expect((yield* provider.list).map((m) => m.name)).toEqual([secretName("LONG")])
        yield* remove(secretName("LONG"))
        expect(yield* provider.list).toEqual([])
        const missing = yield* Effect.flip(remove(secretName("LONG")))
        expect(missing._tag).toBe("SecretNotFound")
        const hostile = yield* Effect.flip(remove("../x" as never))
        expect(hostile._tag).toBe("InvalidInput")
      }).pipe(
        Effect.provide(
          expiring([
            { name: secretName("SHORT"), fields: { value: makeCanary() }, expiresAt: 3_600_000 },
            { name: secretName("LONG"), fields: { value: makeCanary() } },
          ]),
        ),
      ),
  )
})
