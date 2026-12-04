/**
 * The provider contract: one suite every `SecretProvider` must pass.
 *
 * Call `providerContract({ ... })` from a test file with a `setup` that builds
 * the provider layer from a seed. Seeds use canary values, and every test
 * scans what the provider returned (metadata, errors, the string and JSON
 * forms of `Redacted`) for them.
 *
 * A target backed by a CLI also returns a `probe` that reports the CLI calls
 * made so far. With it the suite additionally proves:
 *  - S8: `list` and `exists` make only metadata-only calls;
 *  - S6: no canary ever appears in a call's argv;
 *  - P2/P3: hostile input is rejected before any call is made.
 *
 * `prefix` is prepended to every secret name the suite uses, and listings are
 * filtered to it, so a live run can share a vault with other items.
 */
import { describe, expect, it } from "@effect/vitest"
import { Effect, type Layer, Redacted, Result } from "effect"
import type { FieldName, SecretName } from "../../src/domain/names.ts"
import {
  parseFieldName,
  parseSecretName,
  parseSecretRef,
  type SecretRef,
} from "../../src/domain/names.ts"
import { type PutField, SecretProvider } from "../../src/provider/SecretProvider.ts"
import { makeCanary } from "./canary.ts"
import { assertNoLeaks } from "./leak-scanner.ts"

export interface ContractSeedField {
  readonly name: string
  readonly value: string
  readonly sensitive: boolean
}

export interface ContractSeedSecret {
  readonly name: SecretName
  readonly fields: ReadonlyArray<ContractSeedField>
}

export interface ProbeCall {
  readonly argv: ReadonlyArray<string>
}

export interface Probe {
  /** Every backend call so far, oldest first. */
  readonly calls: () => ReadonlyArray<ProbeCall>
  /** S8: whether a call is metadata-only (cannot return a secret value). */
  readonly isMetadataOnly: (call: ProbeCall) => boolean
}

export interface ContractInstance {
  readonly layer: Layer.Layer<SecretProvider, unknown, never>
  readonly probe?: Probe
}

export interface ContractTarget {
  readonly name: string
  readonly setup: (seed: ReadonlyArray<ContractSeedSecret>) => ContractInstance
  /** Prepended to every secret name (live runs). Must keep names valid. */
  readonly prefix?: string
  /** Skip the whole suite (live runs without credentials). */
  readonly skip?: boolean
  /** Per-test timeout in ms. */
  readonly timeout?: number
}

const unwrap = <A, E>(r: Result.Result<A, E>): A => {
  if (Result.isFailure(r)) throw new Error("test setup: invalid identifier")
  return r.success
}
export const secretName = (s: string): SecretName => unwrap(parseSecretName(s))
export const fieldName = (s: string): FieldName => unwrap(parseFieldName(s))

const show = (u: unknown): string => {
  try {
    return `${String(u)}\n${JSON.stringify(u)}`
  } catch {
    return String(u)
  }
}

const put = (name: string, sensitive: boolean, value: string): PutField => ({
  name: fieldName(name),
  sensitive,
  value: Redacted.make(value),
})

/** Names that must never reach a backend, smuggled past the brand with a cast. */
const HOSTILE_NAMES = ["--vault=Private", "-x", "a/b", "op://Private/x/value", "x y", "", "A\nB"]
const HOSTILE_FIELDS = ["--reveal", "Password", "a=b", "label=x,label=y", "", "a.b"]

export const providerContract = (target: ContractTarget): void => {
  const prefix = target.prefix ?? ""
  const n = (s: string) => secretName(`${prefix}${s}`)
  const ref = (s: string) => unwrap(parseSecretRef(`${prefix}${s}`))
  const test = (title: string, fn: () => Effect.Effect<void, unknown, never>) =>
    (target.skip === true ? it.effect.skip : it.effect)(title, fn, target.timeout)

  const seedFixture = () => {
    const token = makeCanary("token")
    const user = makeCanary("user")
    const pass = makeCanary("pass")
    const seed: ReadonlyArray<ContractSeedSecret> = [
      { name: n("GITHUB_TOKEN"), fields: [{ name: "value", value: token, sensitive: true }] },
      {
        name: n("db-login"),
        fields: [
          { name: "username", value: user, sensitive: false },
          { name: "password", value: pass, sensitive: true },
        ],
      },
    ]
    return { seed, token, user, pass, canaries: [token, user, pass] }
  }

  /** Run `body` with the provider; afterwards check the probe for argv leaks (S6). */
  const withProvider = <A>(
    seed: ReadonlyArray<ContractSeedSecret>,
    body: (
      provider: SecretProvider["Service"],
      probe: Probe | undefined,
    ) => Effect.Effect<A, unknown, never>,
  ) => {
    const instance = target.setup(seed)
    return Effect.gen(function* () {
      const provider = yield* SecretProvider
      yield* body(provider, instance.probe)
      if (instance.probe !== undefined) {
        for (const call of instance.probe.calls()) {
          assertNoLeaks("provider CLI argv (S6)", call.argv.join("\u0000"))
        }
      }
    }).pipe(Effect.provide(instance.layer))
  }

  /** S8: every call made while running `effect` is metadata-only. */
  const metadataOnly = <A, E>(probe: Probe | undefined, effect: Effect.Effect<A, E>) =>
    Effect.gen(function* () {
      const before = probe?.calls().length ?? 0
      const result = yield* effect
      if (probe !== undefined) {
        const made = probe.calls().slice(before)
        expect(made.length).toBeGreaterThan(0)
        for (const call of made) {
          expect(probe.isMetadataOnly(call), `S8: ${call.argv.join(" ")}`).toBe(true)
        }
      }
      return result
    })

  /** P2/P3: `effect` fails with InvalidInput and makes no backend call. */
  const rejectedBeforeBackend = (
    probe: Probe | undefined,
    effect: Effect.Effect<unknown, unknown>,
  ) =>
    Effect.gen(function* () {
      const before = probe?.calls().length ?? 0
      const error = (yield* Effect.flip(effect)) as { readonly _tag: string }
      expect(error._tag).toBe("InvalidInput")
      assertNoLeaks("validation error", show(error))
      if (probe !== undefined) expect(probe.calls().length).toBe(before)
    })

  const mine = <A extends { readonly name: string }>(list: ReadonlyArray<A>) =>
    list.filter((m) => m.name.startsWith(prefix))

  describe(`provider contract: ${target.name}`, () => {
    test("S7/S8: list on an empty store is empty", () =>
      withProvider([], (provider, probe) =>
        Effect.gen(function* () {
          expect(mine(yield* metadataOnly(probe, provider.list))).toEqual([])
        }),
      ))

    test("S7/S8: list returns names, field names and sensitivity only, sorted, via metadata-only calls", () => {
      const { seed } = seedFixture()
      return withProvider(seed, (provider, probe) =>
        Effect.gen(function* () {
          const list = mine(yield* metadataOnly(probe, provider.list))
          expect(list.map((m) => m.name)).toEqual([n("GITHUB_TOKEN"), n("db-login")])
          expect(list.map((m) => m.fields.map((f) => [f.name, f.sensitive]))).toEqual([
            [["value", true]],
            [
              ["password", true],
              ["username", false],
            ],
          ])
          for (const m of list) {
            expect(Object.keys(m).sort()).toEqual(
              m.updatedAt === undefined ? ["fields", "name"] : ["fields", "name", "updatedAt"],
            )
            for (const f of m.fields) expect(Object.keys(f).sort()).toEqual(["name", "sensitive"])
          }
          assertNoLeaks("list result", show(list))
        }),
      )
    })

    test("S7/S8: exists reports presence via metadata-only calls", () => {
      const { seed } = seedFixture()
      return withProvider(seed, (provider, probe) =>
        Effect.gen(function* () {
          expect(yield* metadataOnly(probe, provider.exists(n("GITHUB_TOKEN")))).toBe(true)
          expect(yield* metadataOnly(probe, provider.exists(n("db-login")))).toBe(true)
          expect(yield* metadataOnly(probe, provider.exists(n("MISSING")))).toBe(false)
        }),
      )
    })

    test("S6/S5: resolve returns the value as Redacted with its sensitivity", () => {
      const { seed, token, user, pass } = seedFixture()
      return withProvider(seed, (provider) =>
        Effect.gen(function* () {
          const t = yield* provider.resolve(ref("GITHUB_TOKEN"))
          expect(Redacted.isRedacted(t.value)).toBe(true)
          expect(Redacted.value(t.value)).toBe(token)
          expect(t.sensitive).toBe(true)
          const explicit = yield* provider.resolve(ref("GITHUB_TOKEN.value"))
          expect(Redacted.value(explicit.value)).toBe(token)
          const p = yield* provider.resolve(ref("db-login.password"))
          expect([Redacted.value(p.value), p.sensitive]).toEqual([pass, true])
          const u = yield* provider.resolve(ref("db-login.username"))
          expect([Redacted.value(u.value), u.sensitive]).toEqual([user, false])
          assertNoLeaks("Redacted string/JSON form", show([t, explicit, p, u]))
        }),
      )
    })

    test("S6: resolve errors are typed, name the secret and carry no value", () => {
      const { seed } = seedFixture()
      return withProvider(seed, (provider) =>
        Effect.gen(function* () {
          const missing = yield* Effect.flip(provider.resolve(ref("MISSING")))
          expect(missing._tag).toBe("SecretNotFound")
          const noField = yield* Effect.flip(provider.resolve(ref("db-login.token")))
          expect(noField._tag).toBe("FieldNotFound")
          const bare = yield* Effect.flip(provider.resolve(ref("db-login")))
          expect(bare._tag).toBe("FieldNotFound") // NAME means NAME.value
          const errors = [missing, noField, bare]
          assertNoLeaks("resolve errors", show(errors))
          assertNoLeaks("resolve errors", errors.map((e) => e.message).join("\n"))
        }),
      )
    })

    test("P2/P3: hostile names and fields are rejected before any backend call", () =>
      withProvider(seedFixture().seed, (provider, probe) =>
        Effect.gen(function* () {
          for (const bad of HOSTILE_NAMES) {
            yield* rejectedBeforeBackend(probe, provider.exists(bad as SecretName))
            yield* rejectedBeforeBackend(
              probe,
              provider.resolve({ name: bad, field: "value" } as unknown as SecretRef),
            )
            yield* rejectedBeforeBackend(
              probe,
              provider.put(bad as SecretName, [put("value", true, makeCanary())], {
                overwrite: true,
              }),
            )
          }
          for (const bad of HOSTILE_FIELDS) {
            yield* rejectedBeforeBackend(
              probe,
              provider.resolve({ name: n("GITHUB_TOKEN"), field: bad } as unknown as SecretRef),
            )
            yield* rejectedBeforeBackend(
              probe,
              provider.put(
                n("NEW_KEY"),
                [{ name: bad as FieldName, sensitive: true, value: Redacted.make(makeCanary()) }],
                { overwrite: false },
              ),
            )
          }
        }),
      ))

    test("P2: put rejects no fields, duplicate fields and empty values before any backend call", () =>
      withProvider([], (provider, probe) =>
        Effect.gen(function* () {
          const name = n("NEW_KEY")
          yield* rejectedBeforeBackend(probe, provider.put(name, [], { overwrite: false }))
          yield* rejectedBeforeBackend(
            probe,
            provider.put(
              name,
              [put("value", true, makeCanary()), put("value", true, makeCanary())],
              {
                overwrite: false,
              },
            ),
          )
          yield* rejectedBeforeBackend(
            probe,
            provider.put(name, [put("value", true, "")], { overwrite: false }),
          )
          expect(yield* provider.exists(name)).toBe(false)
        }),
      ))

    test("I2/S6: put stores single-token, login and multi-field secrets that resolve back", () => {
      const token = makeCanary("put-token")
      const user = makeCanary("put-user")
      const pass = makeCanary("put-pass")
      const a = makeCanary("put-a")
      const b = makeCanary("put-b")
      const plain = makeCanary("put-plain")
      return withProvider([], (provider) =>
        Effect.gen(function* () {
          yield* provider.put(n("NEW_TOKEN"), [put("value", true, token)], { overwrite: false })
          yield* provider.put(
            n("new-login"),
            [put("username", false, user), put("password", true, pass)],
            { overwrite: false },
          )
          yield* provider.put(
            n("NEW_MULTI"),
            [
              put("client_id", false, a),
              put("client_secret", true, b),
              put("username", true, pass),
            ],
            { overwrite: false },
          )
          yield* provider.put(n("NEW_PLAIN"), [put("value", false, plain)], { overwrite: false })

          const got = (r: string) =>
            Effect.map(provider.resolve(ref(r)), (x) => [Redacted.value(x.value), x.sensitive])
          expect(yield* got("NEW_TOKEN")).toEqual([token, true])
          expect(yield* got("new-login.username")).toEqual([user, false])
          expect(yield* got("new-login.password")).toEqual([pass, true])
          expect(yield* got("NEW_MULTI.client_id")).toEqual([a, false])
          expect(yield* got("NEW_MULTI.client_secret")).toEqual([b, true])
          expect(yield* got("NEW_MULTI.username")).toEqual([pass, true])
          expect(yield* got("NEW_PLAIN")).toEqual([plain, false])
          for (const name of ["NEW_TOKEN", "new-login", "NEW_MULTI", "NEW_PLAIN"]) {
            expect(yield* provider.exists(n(name))).toBe(true)
          }

          const list = mine(yield* provider.list)
          const fields = (name: string) =>
            list.find((m) => m.name === n(name))?.fields.map((f) => [f.name, f.sensitive])
          expect(fields("NEW_TOKEN")).toEqual([["value", true]])
          expect(fields("new-login")).toEqual([
            ["password", true],
            ["username", false],
          ])
          expect(fields("NEW_MULTI")).toEqual([
            ["client_id", false],
            ["client_secret", true],
            ["username", true],
          ])
          expect(fields("NEW_PLAIN")).toEqual([["value", false]])
          assertNoLeaks("list after put", show(list))
        }),
      )
    })

    test("I6: put without overwrite never replaces an existing secret", () => {
      const { seed, token } = seedFixture()
      const other = makeCanary("other")
      return withProvider(seed, (provider) =>
        Effect.gen(function* () {
          const error = yield* Effect.flip(
            provider.put(n("GITHUB_TOKEN"), [put("value", true, other)], { overwrite: false }),
          )
          expect(error._tag).toBe("SecretAlreadyExists")
          assertNoLeaks("put error", show(error))
          assertNoLeaks("put error", error.message)
          expect(Redacted.value((yield* provider.resolve(ref("GITHUB_TOKEN"))).value)).toBe(token)
        }),
      )
    })

    test("I6/S5: put with overwrite replaces the fields and their sensitivity", () => {
      const { seed } = seedFixture()
      const replacement = makeCanary("replacement")
      const newUser = makeCanary("newuser")
      const newPass = makeCanary("newpass")
      return withProvider(seed, (provider) =>
        Effect.gen(function* () {
          // A login becomes a single token: the old fields are gone.
          yield* provider.put(n("db-login"), [put("value", true, replacement)], { overwrite: true })
          const v = yield* provider.resolve(ref("db-login"))
          expect([Redacted.value(v.value), v.sensitive]).toEqual([replacement, true])
          expect((yield* Effect.flip(provider.resolve(ref("db-login.password"))))._tag).toBe(
            "FieldNotFound",
          )
          // A token is replaced by a token with different sensitivity, then by a login.
          yield* provider.put(n("GITHUB_TOKEN"), [put("value", false, newUser)], {
            overwrite: true,
          })
          const t = yield* provider.resolve(ref("GITHUB_TOKEN"))
          expect([Redacted.value(t.value), t.sensitive]).toEqual([newUser, false])
          yield* provider.put(
            n("GITHUB_TOKEN"),
            [put("username", false, newUser), put("password", true, newPass)],
            { overwrite: true },
          )
          const p = yield* provider.resolve(ref("GITHUB_TOKEN.password"))
          expect([Redacted.value(p.value), p.sensitive]).toEqual([newPass, true])
          const list = mine(yield* provider.list)
          expect(list.map((m) => m.name)).toEqual([n("GITHUB_TOKEN"), n("db-login")])
          expect(
            list
              .find((m) => m.name === n("GITHUB_TOKEN"))
              ?.fields.map((f) => [f.name, f.sensitive]),
          ).toEqual([
            ["password", true],
            ["username", false],
          ])
          assertNoLeaks("list after overwrite", show(list))
        }),
      )
    })

    test("S5 is not the provider's job: a short value is stored and resolved as given", () => {
      // Deliberately not a canary: S5 forbids short sensitive values at intake
      // and run; the provider stores whatever it is given.
      const short = "x1"
      return withProvider([], (provider) =>
        Effect.gen(function* () {
          yield* provider.put(n("SHORT"), [put("value", true, short)], { overwrite: false })
          const r = yield* provider.resolve(ref("SHORT"))
          expect([Redacted.value(r.value), r.sensitive]).toEqual([short, true])
        }),
      )
    })

    test("X3: childEnvDenylist is a list of names or prefix patterns", () =>
      withProvider([], (provider) =>
        Effect.sync(() => {
          for (const p of provider.childEnvDenylist) {
            expect(p).toMatch(/^[A-Za-z_][A-Za-z0-9_]*\*?$/)
          }
        }),
      ))
  })
}
