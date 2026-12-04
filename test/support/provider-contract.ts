/**
 * The provider contract: one suite every `SecretProvider` must pass.
 *
 * Call `providerContract({ ... })` from a test file with a function that
 * builds the provider layer from a seed. Seeds use canary values, and every
 * test scans what the provider returned (metadata, errors, the string and JSON
 * forms of `Redacted`) for them.
 *
 * Operations a provider does not implement yet are listed in `implemented`;
 * for the others the suite asserts they fail closed with `NotImplemented`.
 */
import { describe, expect, it } from "@effect/vitest"
import { Effect, Exit, type Layer, Redacted, Result } from "effect"
import type { FieldName, SecretName } from "../../src/domain/names.ts"
import { parseFieldName, parseSecretName, parseSecretRef } from "../../src/domain/names.ts"
import { SecretProvider } from "../../src/provider/SecretProvider.ts"
import { makeCanary } from "./canary.ts"
import { assertNoLeaks } from "./leak-scanner.ts"

export type Operation = "list" | "exists" | "resolve" | "put"

export interface ContractSeedSecret {
  readonly name: SecretName
  readonly fields: Readonly<Record<string, string>>
}

export interface ContractTarget {
  readonly name: string
  readonly layer: (
    seed: ReadonlyArray<ContractSeedSecret>,
  ) => Layer.Layer<SecretProvider, unknown, never>
  readonly implemented?: ReadonlyArray<Operation>
}

const unwrap = <A, E>(r: Result.Result<A, E>): A => {
  if (Result.isFailure(r)) throw new Error("test setup: invalid identifier")
  return r.success
}
export const secretName = (s: string): SecretName => unwrap(parseSecretName(s))
export const fieldName = (s: string): FieldName => unwrap(parseFieldName(s))
const ref = (s: string) => unwrap(parseSecretRef(s))

const show = (u: unknown): string => {
  try {
    return `${String(u)}\n${JSON.stringify(u)}`
  } catch {
    return String(u)
  }
}

export const providerContract = (target: ContractTarget): void => {
  const implemented = new Set<Operation>(target.implemented ?? ["list", "exists", "resolve", "put"])
  const when = (op: Operation) => (implemented.has(op) ? it.effect : it.effect.skip)

  const seedFixture = () => {
    const token = makeCanary("token")
    const user = makeCanary("user")
    const pass = makeCanary("pass")
    const seed: ReadonlyArray<ContractSeedSecret> = [
      { name: secretName("GITHUB_TOKEN"), fields: { value: token } },
      { name: secretName("db-login"), fields: { username: user, password: pass } },
    ]
    return { seed, token, user, pass }
  }

  describe(`provider contract: ${target.name}`, () => {
    when("list")("S7: list on an empty store is empty", () =>
      Effect.gen(function* () {
        const provider = yield* SecretProvider
        expect(yield* provider.list).toEqual([])
      }).pipe(Effect.provide(target.layer([]))),
    )

    when("list")("S7: list returns names and field names only, sorted by name", () => {
      const { seed } = seedFixture()
      return Effect.gen(function* () {
        const provider = yield* SecretProvider
        const list = yield* provider.list
        expect(list.map((m) => m.name)).toEqual(["GITHUB_TOKEN", "db-login"])
        expect(list.map((m) => [...m.fields].sort())).toEqual([["value"], ["password", "username"]])
        for (const m of list) {
          expect(Object.keys(m).sort()).toEqual(
            m.updatedAt === undefined ? ["fields", "name"] : ["fields", "name", "updatedAt"],
          )
        }
        assertNoLeaks("list result", show(list))
      }).pipe(Effect.provide(target.layer(seed)))
    })

    when("exists")("S7: exists reports presence without a value", () => {
      const { seed } = seedFixture()
      return Effect.gen(function* () {
        const provider = yield* SecretProvider
        expect(yield* provider.exists(secretName("GITHUB_TOKEN"))).toBe(true)
        expect(yield* provider.exists(secretName("db-login"))).toBe(true)
        expect(yield* provider.exists(secretName("MISSING"))).toBe(false)
      }).pipe(Effect.provide(target.layer(seed)))
    })

    when("resolve")("S6: resolve returns the value as Redacted", () => {
      const { seed, token, pass } = seedFixture()
      return Effect.gen(function* () {
        const provider = yield* SecretProvider
        const t = yield* provider.resolve(ref("GITHUB_TOKEN"))
        expect(Redacted.isRedacted(t)).toBe(true)
        expect(Redacted.value(t)).toBe(token)
        assertNoLeaks("Redacted string/JSON form", show(t))
        const p = yield* provider.resolve(ref("db-login.password"))
        expect(Redacted.value(p)).toBe(pass)
        assertNoLeaks("Redacted string/JSON form", show(p))
      }).pipe(Effect.provide(target.layer(seed)))
    })

    when("resolve")("S6: resolve errors name the secret but carry no value", () => {
      const { seed } = seedFixture()
      return Effect.gen(function* () {
        const provider = yield* SecretProvider
        const missing = yield* Effect.flip(provider.resolve(ref("MISSING")))
        expect(missing._tag).toBe("SecretNotFound")
        const noField = yield* Effect.flip(provider.resolve(ref("db-login.token")))
        expect(noField._tag).toBe("FieldNotFound")
        const bare = yield* Effect.flip(provider.resolve(ref("db-login")))
        expect(bare._tag).toBe("FieldNotFound") // NAME means NAME.value
        assertNoLeaks("resolve errors", show([missing, noField, bare]))
        assertNoLeaks("resolve errors", [missing, noField, bare].map((e) => e.message).join("\n"))
      }).pipe(Effect.provide(target.layer(seed)))
    })

    when("put")("I2: put stores values that resolve back", () => {
      const v = makeCanary("new")
      return Effect.gen(function* () {
        const provider = yield* SecretProvider
        yield* provider.put(secretName("NEW_KEY"), {
          [fieldName("value")]: Redacted.make(v),
        } as Record<FieldName, Redacted.Redacted<string>>)
        expect(yield* provider.exists(secretName("NEW_KEY"))).toBe(true)
        expect(Redacted.value(yield* provider.resolve(ref("NEW_KEY")))).toBe(v)
        const list = yield* provider.list
        expect(list.find((m) => m.name === "NEW_KEY")?.fields).toEqual(["value"])
        assertNoLeaks("list after put", show(list))
      }).pipe(Effect.provide(target.layer([])))
    })

    when("put")("I6: put never overwrites an existing secret", () => {
      const { seed, token } = seedFixture()
      const other = makeCanary("other")
      return Effect.gen(function* () {
        const provider = yield* SecretProvider
        const exit = yield* Effect.exit(
          provider.put(secretName("GITHUB_TOKEN"), {
            [fieldName("value")]: Redacted.make(other),
          } as Record<FieldName, Redacted.Redacted<string>>),
        )
        expect(Exit.isFailure(exit)).toBe(true)
        const error = yield* Effect.flip(
          provider.put(secretName("GITHUB_TOKEN"), {
            [fieldName("value")]: Redacted.make(other),
          } as Record<FieldName, Redacted.Redacted<string>>),
        )
        expect(error._tag).toBe("SecretAlreadyExists")
        assertNoLeaks("put error", show(error))
        if (implemented.has("resolve")) {
          expect(Redacted.value(yield* provider.resolve(ref("GITHUB_TOKEN")))).toBe(token)
        }
      }).pipe(Effect.provide(target.layer(seed)))
    })

    it.effect("X3: childEnvDenylist is a list of names or prefix patterns", () =>
      Effect.gen(function* () {
        const provider = yield* SecretProvider
        for (const p of provider.childEnvDenylist) {
          expect(p).toMatch(/^[A-Za-z_][A-Za-z0-9_]*\*?$/)
        }
      }).pipe(Effect.provide(target.layer([]))),
    )

    for (const op of ["exists", "resolve", "put"] as const) {
      if (implemented.has(op)) continue
      it.effect(`fails closed: ${op} is NotImplemented`, () =>
        Effect.gen(function* () {
          const provider = yield* SecretProvider
          const effect =
            op === "exists"
              ? provider.exists(secretName("GITHUB_TOKEN"))
              : op === "resolve"
                ? provider.resolve(ref("GITHUB_TOKEN"))
                : provider.put(secretName("X"), {
                    [fieldName("value")]: Redacted.make(makeCanary()),
                  } as Record<FieldName, Redacted.Redacted<string>>)
          const error = yield* Effect.flip(effect as Effect.Effect<unknown, { _tag: string }>)
          expect(error._tag).toBe("NotImplemented")
        }).pipe(Effect.provide(target.layer(seedFixture().seed))),
      )
    }
  })
}
