import { readFileSync } from "node:fs"
import { describe, expect, it } from "@effect/vitest"
import { Effect, Layer, Redacted } from "effect"
import { makeCanary } from "../../test/support/canary.ts"
import { secretName } from "../../test/support/provider-contract.ts"
import { resolveOne } from "../../test/support/resolve.ts"
import { ProviderUnavailable } from "../domain/errors.ts"
import { SecretRef } from "../domain/names.ts"
import { LOCAL_EXPIRY_POLICY } from "../domain/storage.ts"
import * as InMemory from "./InMemory.ts"
import { OP_RESERVED_ENV } from "./onepassword/env.ts"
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
      resolve: (requests) => Effect.suspend(() => (calls.push("resolve"), inner.resolve(requests))),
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
          resolveOne(registry, tokenRef, { link: null, provider: "local" }),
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
        const ok = yield* resolveOne(registry, tokenRef, {
          link: null,
          provider: "onepassword",
          revision: (yield* registry.list)[0]?.revision,
        })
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
      const ok = yield* resolveOne(registry, tokenRef, {
        link: null,
        revision: listed?.revision ?? null,
        provider: "local",
      })
      expect(Redacted.isRedacted(ok.value)).toBe(true)
      const stale = yield* Effect.flip(
        resolveOne(registry, tokenRef, {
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
})

// ---------------------------------------------------------------------------
// Two providers
// ---------------------------------------------------------------------------

const valueField = () => [
  { name: "value" as never, sensitive: true, value: Redacted.make(makeCanary()) },
]

/**
 * An in-memory provider whose every backend call is logged as `<id>.<call>`,
 * so a test can prove which provider was, and was not, consulted.
 */
const logged = (
  log: Array<string>,
  seed: ReadonlyArray<InMemory.SeedSecret>,
  options: InMemory.InMemoryOptions = {},
  overrides: Partial<SecretProviderService> = {},
) =>
  Effect.gen(function* () {
    const inner = yield* InMemory.make(seed, options)
    const id = inner.info.id
    const note =
      (op: string) =>
      <A, E>(effect: Effect.Effect<A, E>) =>
        Effect.suspend(() => (log.push(`${id}.${op}`), effect))
    const base: SecretProviderService = { ...inner, ...overrides }
    const remove = base.remove
    const sweep = base.sweep
    const provider: SecretProviderService = {
      ...base,
      list: note("list")(base.list),
      exists: (name) => note("exists")(base.exists(name)),
      resolve: (requests) => note("resolve")(base.resolve(requests)),
      put: (name, fields, opts) => note("put")(base.put(name, fields, opts)),
      remove: remove === undefined ? undefined : (name) => note("remove")(remove(name)),
      sweep: sweep === undefined ? undefined : note("sweep")(sweep),
    }
    return provider
  })

const seedOf = (...names: ReadonlyArray<string>): ReadonlyArray<InMemory.SeedSecret> =>
  names.map((n) => ({ name: secretName(n), fields: { value: makeCanary() } }))

/** The local store (expiring) and 1Password, both logging into `log`. */
const twoStores = (
  local: ReadonlyArray<string>,
  op: ReadonlyArray<string>,
  overrides: {
    readonly local?: Partial<SecretProviderService>
    readonly op?: Partial<SecretProviderService>
  } = {},
) =>
  Effect.gen(function* () {
    const log: Array<string> = []
    const localStore = yield* logged(
      log,
      seedOf(...local),
      { expiry: LOCAL_EXPIRY_POLICY },
      overrides.local,
    )
    const onePassword = yield* logged(log, seedOf(...op), {}, overrides.op)
    const registry = yield* Registry.make([localStore, onePassword], {
      defaultProvider: "local",
      reservedEnv: [],
    })
    return { registry, log }
  })

const unavailable = () => new ProviderUnavailable({ reason: "not-signed-in", detail: "fixed" })

describe("SecretRegistry over two providers", () => {
  it.effect("lists every provider's secrets, each with its provider, sorted by name", () =>
    Effect.gen(function* () {
      const { registry } = yield* twoStores(["B", "D"], ["A", "C"])
      expect(registry.providers.map((p) => p.id)).toEqual(["local", "onepassword"])
      expect(registry.defaultProvider).toBe("local")
      const list = yield* registry.list
      expect(list.map((m) => [m.name, m.provider, m.ambiguous])).toEqual([
        ["A", "onepassword", false],
        ["B", "local", false],
        ["C", "onepassword", false],
        ["D", "local", false],
      ])
      // The local store's entries keep their expiry and revision.
      expect(list[1]?.revision).toMatch(/^[0-9a-f]{32}$/)
      expect(list[1]?.expiresAt).toBeDefined()
      expect(yield* registry.find(secretName("B"))).toMatchObject({
        _tag: "one",
        secret: { name: "B", provider: "local" },
      })
      expect(yield* registry.find(secretName("C"))).toMatchObject({
        _tag: "one",
        secret: { name: "C", provider: "onepassword" },
      })
      expect(yield* registry.find(secretName("E"))).toEqual({ _tag: "none" })
    }),
  )

  it.effect(
    "P5: a name held by both stores, ignoring ASCII case, is listed from both as ambiguous, never hidden or merged",
    () =>
      Effect.gen(function* () {
        const { registry } = yield* twoStores(["npm", "ONLY_LOCAL"], ["NPM", "ONLY_OP"])
        const list = yield* registry.list
        expect(list.map((m) => [m.name, m.provider, m.ambiguous])).toEqual([
          ["NPM", "onepassword", true],
          ["ONLY_LOCAL", "local", false],
          ["ONLY_OP", "onepassword", false],
          ["npm", "local", true],
        ])
        for (const name of ["NPM", "npm", "Npm"]) {
          expect(yield* registry.find(secretName(name)), name).toEqual({
            _tag: "ambiguous",
            providers: ["onepassword", "local"],
          })
        }
      }),
  )

  it.effect(
    "P5: a name one store holds twice is ambiguous too, listed once, also when it is the only store",
    () =>
      Effect.gen(function* () {
        const inner = yield* InMemory.make(seedOf("ONCE", "TWICE"))
        const op: SecretProviderService = {
          ...inner,
          list: Effect.map(inner.list, (all) =>
            all.map((m) => (m.name === "TWICE" ? { ...m, duplicate: true as const } : m)),
          ),
        }
        const local = yield* InMemory.make([], { expiry: LOCAL_EXPIRY_POLICY })
        for (const stores of [[op], [local, op]]) {
          const registry = yield* Registry.make(stores, {
            defaultProvider: "onepassword",
            reservedEnv: [],
          })
          const list = yield* registry.list
          expect(list.map((m) => [m.name, m.ambiguous, "duplicate" in m])).toEqual([
            ["ONCE", false, false],
            ["TWICE", true, false],
          ])
          expect(yield* registry.find(secretName("TWICE"))).toEqual({
            _tag: "ambiguous",
            providers: ["onepassword"],
          })
          expect(yield* registry.find(secretName("ONCE"))).toMatchObject({ _tag: "one" })
          // Within 1Password names differ by case.
          expect(yield* registry.find(secretName("twice"))).toEqual({ _tag: "none" })
        }
      }),
  )

  it.effect("P5: only ASCII letters are folded (no Unicode case mapping)", () =>
    Effect.gen(function* () {
      // A forged non-ASCII name from a provider must not fold onto an ASCII
      // one (U+212A KELVIN SIGN lowercases to "k").
      const kelvin = String.fromCodePoint(0x212a)
      const forged = yield* InMemory.make()
      const op: SecretProviderService = {
        ...forged,
        list: Effect.succeed([{ name: kelvin, fields: [] } as never]),
      }
      const local = yield* InMemory.make(seedOf("k"), { expiry: LOCAL_EXPIRY_POLICY })
      const both = yield* Registry.make([local, op], { defaultProvider: "local", reservedEnv: [] })
      expect((yield* both.list).map((m) => m.ambiguous)).toEqual([false, false])
    }),
  )

  it.effect(
    "P5: put refuses a name the other store holds (any case, even as an overwrite) and never writes",
    () =>
      Effect.gen(function* () {
        const { registry, log } = yield* twoStores(["LOCAL_ONE"], ["NPM"])
        for (const [target, name] of [
          ["local", "NPM"],
          ["local", "npm"],
          ["onepassword", "local_one"],
        ] as const) {
          for (const overwrite of [false, true]) {
            log.length = 0
            const error = yield* Effect.flip(
              registry.put(target, secretName(name), valueField(), {
                overwrite,
                ...(target === "local" ? { ttlSeconds: 3600 } : {}),
              }),
            )
            expect(error._tag, `${target} ${name}`).toBe("SecretAlreadyExists")
            expect(log.filter((l) => l.endsWith(".put"))).toEqual([])
          }
        }
        // Nothing moved: each name is still where it was, and only there.
        expect((yield* registry.list).map((m) => [m.name, m.provider])).toEqual([
          ["LOCAL_ONE", "local"],
          ["NPM", "onepassword"],
        ])
      }),
  )

  it.effect("P5: put goes to the store the caller names, after checking only the other one", () =>
    Effect.gen(function* () {
      const { registry, log } = yield* twoStores([], ["NPM"])
      yield* registry.put("local", secretName("NEW"), valueField(), {
        overwrite: false,
        ttlSeconds: 3600,
      })
      expect(log).toEqual(["onepassword.list", "local.put"])
      log.length = 0
      yield* registry.put("onepassword", secretName("OTHER"), valueField(), { overwrite: false })
      expect(log).toEqual(["local.list", "onepassword.put"])
      expect((yield* registry.list).map((m) => [m.name, m.provider])).toEqual([
        ["NEW", "local"],
        ["NPM", "onepassword"],
        ["OTHER", "onepassword"],
      ])
    }),
  )

  const OP_UNREAD =
    "1Password could not be read: fixed. Until it can be, no secret is used or stored, since " +
    "1Password may hold one of the same name. Fix that, or leave onepassword out of " +
    "SECRETS_PROVIDERS and restart the server"
  const LOCAL_UNREAD =
    "The local store could not be read: fixed. Until it can be, no secret is used or stored, " +
    "since the local store may hold one of the same name. Fix that, or leave local out of " +
    "SECRETS_PROVIDERS and restart the server"

  it("both texts are in the troubleshooting page, word for word", () => {
    const url = new URL("../../docs/src/content/docs/reference/troubleshooting.md", import.meta.url)
    const page = readFileSync(url, "utf8").replace(/\s+/g, " ")
    for (const text of [OP_UNREAD, LOCAL_UNREAD]) {
      expect(page).toContain(text.replace(": fixed. ", ": ... "))
    }
  })

  it.effect(
    "P5: when a store cannot be read, list, find and a put into the other store fail closed with text that names it, why and what to do; nothing is written",
    () =>
      Effect.gen(function* () {
        for (const [broken, target, text] of [
          ["op", "local", OP_UNREAD],
          ["local", "onepassword", LOCAL_UNREAD],
        ] as const) {
          const { registry, log } = yield* twoStores(["A"], ["B"], {
            [broken]: { list: Effect.fail(unavailable()) },
          })
          const put = registry.put(target, secretName("NEW"), valueField(), {
            overwrite: false,
            ...(target === "local" ? { ttlSeconds: 3600 } : {}),
          })
          // Also for the name the readable store holds: the other may hold it too.
          const held = registry.find(secretName(broken === "op" ? "A" : "B"))
          for (const call of [put, registry.list, registry.find(secretName("NEW")), held]) {
            const error = yield* Effect.flip(call as Effect.Effect<unknown, Registry.RegistryError>)
            expect(error._tag, broken).toBe("StoreUnread")
            expect(error.message, broken).toBe(text)
          }
          expect(log.filter((l) => l.endsWith(".put"))).toEqual([])
        }
      }),
  )

  it.effect(
    "P5: listAvailable gives what the stores that answered hold and each other store's own error; complete only when all answered",
    () =>
      Effect.gen(function* () {
        const { registry: whole } = yield* twoStores(["b", "D"], ["B", "C"])
        const all = yield* whole.listAvailable
        expect(all).toEqual({ _tag: "complete", secrets: yield* whole.list })

        for (const [broken, answered, names] of [
          ["op", "local", ["A", "B"]],
          ["local", "onepassword", ["B", "C"]],
        ] as const) {
          const { registry, log } = yield* twoStores(["B", "A"], ["C", "B"], {
            [broken]: { list: Effect.fail(unavailable()) },
          })
          const listing = yield* registry.listAvailable
          // Both were asked, whichever failed.
          expect(log).toEqual(["local.list", "onepassword.list"])
          if (listing._tag !== "partial") throw new Error("taken for complete")
          expect(listing.answered.map((p) => p.id)).toEqual([answered])
          expect(listing.found.map((m) => [m.name, m.provider])).toEqual(
            names.map((name) => [name, answered]),
          )
          expect(listing.unlisted.map((u) => [u.provider, u.error.message])).toEqual([
            [
              broken === "op" ? "onepassword" : "local",
              "1Password unavailable (not-signed-in): fixed",
            ],
          ])
          // No name of its own for all there is: nothing can read it as complete.
          expect(listing).not.toHaveProperty("secrets")
        }

        const { registry: none } = yield* twoStores(["A"], ["B"], {
          local: { list: Effect.fail(unavailable()) },
          op: { list: Effect.fail(unavailable()) },
        })
        const nothing = yield* none.listAvailable
        expect(nothing).toMatchObject({
          _tag: "partial",
          answered: [],
          found: [],
          unlisted: [{ provider: "local" }, { provider: "onepassword" }],
        })
      }),
  )

  it.effect(
    "P5 X6: an error that stops every call ends any listing at once, as it is, and is no store's fault",
    () =>
      Effect.gen(function* () {
        const busy = new ProviderUnavailable({ reason: "failed", detail: "busy" })
        const log: Array<string> = []
        const local = yield* logged(
          log,
          seedOf("A"),
          { expiry: LOCAL_EXPIRY_POLICY },
          { list: Effect.fail(busy) },
        )
        const op = yield* logged(log, seedOf("B"))
        const registry = yield* Registry.make([local, op], {
          defaultProvider: "local",
          reservedEnv: [],
          stopsEveryCall: (error) => error === busy,
        })
        expect(yield* Effect.flip(registry.listAvailable)).toBe(busy)
        expect(yield* Effect.flip(registry.list)).toBe(busy)
        expect(log).toEqual(["local.list", "local.list"])
        const put = registry.put("onepassword", secretName("NEW"), valueField(), {
          overwrite: false,
        })
        expect(yield* Effect.flip(put)).toBe(busy)
      }),
  )

  it.effect("with one store enabled, its own error is all there is to say", () =>
    Effect.gen(function* () {
      const error = unavailable()
      const op = yield* InMemory.make()
      const registry = yield* Registry.make([{ ...op, list: Effect.fail(error) }], {
        defaultProvider: "onepassword",
        reservedEnv: [],
      })
      expect(yield* Effect.flip(registry.list)).toBe(error)
      expect(yield* registry.listAvailable).toEqual({
        _tag: "partial",
        answered: [],
        found: [],
        unlisted: [{ provider: "onepassword", error }],
      })
    }),
  )

  it.effect(
    "C4: resolve reads only the frozen store and never consults the other one, even when the other holds the name",
    () =>
      Effect.gen(function* () {
        const { registry, log } = yield* twoStores(["TOKEN"], ["TOKEN"])
        const all = yield* registry.list
        const listed = all.find((m) => m.provider === "local")
        log.length = 0
        const fromLocal = yield* resolveOne(registry, tokenRef, {
          link: null,
          revision: listed?.revision ?? null,
          provider: "local",
        })
        expect(Redacted.isRedacted(fromLocal.value)).toBe(true)
        expect(log).toEqual(["local.resolve"])
        log.length = 0
        yield* resolveOne(registry, tokenRef, {
          link: null,
          revision: all.find((m) => m.provider === "onepassword")?.revision,
          provider: "onepassword",
        })
        expect(log).toEqual(["onepassword.resolve"])
        // A failure of the frozen store is final: the other is not tried.
        log.length = 0
        const stale = yield* Effect.flip(
          resolveOne(registry, tokenRef, {
            link: null,
            revision: "0123456789abcdef0123456789abcdef",
            provider: "local",
          }),
        )
        expect(stale._tag).toBe("SecretChanged")
        expect(log).toEqual(["local.resolve"])
      }),
  )

  it.effect("C2 C4: one resolve reads each request from its own store, one call per store", () =>
    Effect.gen(function* () {
      const { registry, log } = yield* twoStores(["ONE", "TWO"], ["THREE"])
      const listed = yield* registry.list
      const requests = ["TWO", "THREE", "ONE"].map((name) => {
        const m = listed.find((l) => l.name === name)
        return {
          ref: new SecretRef({ name: secretName(name), field: tokenRef.field }),
          link: null,
          revision: m?.revision ?? null,
          provider: m?.provider ?? "local",
        }
      })
      log.length = 0
      const fields = yield* registry.resolve(requests)
      expect(log).toEqual(["local.resolve", "onepassword.resolve"])
      const alone = yield* Effect.forEach(requests, ({ ref, ...shown }) =>
        resolveOne(registry, ref, shown),
      )
      const values = (all: typeof fields) => all.map((f) => Redacted.value(f.value))
      expect(values(fields)).toEqual(values(alone))
      expect(new Set(values(fields)).size).toBe(3)
      // One store that is not enabled: nothing is read from the others.
      log.length = 0
      const refused = yield* Effect.flip(
        registry.resolve([...requests, { ...requests[0], provider: "memory" } as never]),
      )
      expect(refused._tag).toBe("InvalidInput")
      expect(log).toEqual([])
    }),
  )

  it.effect("C4: a store that is not enabled is invalid input, and no store is called", () =>
    Effect.gen(function* () {
      const log: Array<string> = []
      const local = yield* logged(log, seedOf("TOKEN"), { expiry: LOCAL_EXPIRY_POLICY })
      const registry = yield* Registry.make([local], { defaultProvider: "local", reservedEnv: [] })
      for (const attempt of [
        resolveOne(registry, tokenRef, { link: null, provider: "onepassword" }),
        registry.put("onepassword", secretName("NEW"), valueField(), { overwrite: false }),
        registry.remove("onepassword", secretName("TOKEN")),
        resolveOne(registry, tokenRef, { link: null, provider: "memory" as never }),
      ]) {
        const error = yield* Effect.flip(attempt)
        expect(error._tag === "InvalidInput" && error.kind).toBe("storage")
      }
      expect(log).toEqual([])
    }),
  )

  it.effect("remove goes to the named store only; a store without remove refuses", () =>
    Effect.gen(function* () {
      const { registry, log } = yield* twoStores(["GONE"], ["KEPT"])
      yield* registry.remove("local", secretName("GONE"))
      expect(log).toEqual(["local.remove"])
      const error = yield* Effect.flip(registry.remove("onepassword", secretName("KEPT")))
      expect(error._tag === "InvalidInput" && error.kind).toBe("storage")
      expect((yield* registry.list).map((m) => m.name)).toEqual(["KEPT"])
    }),
  )

  it.effect("T4: sweep runs every store that has one; one failing does not stop the next", () =>
    Effect.gen(function* () {
      const log: Array<string> = []
      const failing = yield* logged(
        log,
        [],
        { expiry: LOCAL_EXPIRY_POLICY },
        { sweep: Effect.fail(unavailable()) },
      )
      const op = yield* logged(log, [], {}, { sweep: Effect.sync(() => void log.push("op swept")) })
      const registry = yield* Registry.make([failing, op], {
        defaultProvider: "local",
        reservedEnv: [],
      })
      yield* registry.sweep
      expect(log).toEqual(["local.sweep", "onepassword.sweep", "op swept"])
      // 1Password itself has no sweep: nothing is called for it.
      const { registry: plain, log: plainLog } = yield* twoStores([], [])
      yield* plain.sweep
      expect(plainLog).toEqual(["local.sweep"])
    }),
  )

  it.effect("L3: each store's reference syntax, and none for a store that is not enabled", () =>
    Effect.gen(function* () {
      const local = yield* InMemory.make([], { expiry: LOCAL_EXPIRY_POLICY })
      const op = yield* InMemory.make([], { linkTargets: { a: "x" } })
      const both = yield* Registry.make([local, op], { defaultProvider: "local", reservedEnv: [] })
      expect(both.referencesFor("local")).toBeUndefined()
      expect(both.referencesFor("onepassword")).toBe(op.references)
      const onlyLocal = yield* Registry.make([local], {
        defaultProvider: "local",
        reservedEnv: [],
      })
      expect(onlyLocal.referencesFor("onepassword")).toBeUndefined()
    }),
  )

  it.effect(
    "X3: the denylist is the union of every store's, and OP_* stays reserved with only the local store enabled",
    () =>
      Effect.gen(function* () {
        const local = yield* InMemory.make([], { expiry: LOCAL_EXPIRY_POLICY })
        const op = yield* InMemory.make()
        const both = yield* Registry.make(
          [
            { ...local, childEnvDenylist: ["LOCAL_STORE_*"] },
            { ...op, childEnvDenylist: ["OP_SESSION_*", "LOCAL_STORE_*"] },
          ],
          { defaultProvider: "local", reservedEnv: OP_RESERVED_ENV },
        )
        expect(both.childEnvDenylist).toEqual(["LOCAL_STORE_*", "OP_SESSION_*", "OP_*"])
        const onlyLocal = yield* Registry.make([{ ...local, childEnvDenylist: [] }], {
          defaultProvider: "local",
          reservedEnv: OP_RESERVED_ENV,
        })
        expect(onlyLocal.childEnvDenylist).toEqual(["OP_*"])
      }),
  )
})
