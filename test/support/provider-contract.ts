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
 *
 * Links (L1-L4): a target that declares `links` is also set up with link
 * targets (`setup(seed, { linkTargets })`) and runs the link tests on its own
 * reference syntax. Without `linkTargets`, `references` must be undefined.
 *
 * Storage (P4, T4): `info` must name a shipped provider id with its fixed
 * label and a usable expiry policy, if any. A provider whose entries expire
 * runs the same suite: every `put` the suite makes without a lifetime gets
 * the policy's default, and listings must carry `expiresAt` and `revision`.
 * Its expiry section (T4, C4, T8) then also checks, under `TestClock`, the
 * chosen lifetime, a new lifetime and revision on overwrite, expiry
 * (`SecretExpired`, then gone), `sweep` and `remove`.
 */
import { describe, expect, it } from "@effect/vitest"
import { Clock, Effect, type Layer, Redacted, Result } from "effect"
import { TestClock } from "effect/testing"
import type { FieldName, SecretName } from "../../src/domain/names.ts"
import {
  parseFieldName,
  parseSecretName,
  parseSecretRef,
  type SecretRef,
} from "../../src/domain/names.ts"
import { REFERENCE_PREFIX_PATTERN } from "../../src/domain/reference.ts"
import {
  isExpiryPolicy,
  isProviderId,
  PROVIDER_LABELS,
  REVISION_PATTERN,
} from "../../src/domain/storage.ts"
import {
  type PutField,
  type PutLink,
  type ResolveExpectation,
  SecretProvider,
} from "../../src/provider/SecretProvider.ts"
import { makeCanary } from "./canary.ts"
import { assertNoLeaks } from "./leak-scanner.ts"
import { resolveOne } from "./resolve.ts"

export interface ContractSeedField {
  readonly name: string
  readonly value: string
  readonly sensitive: boolean
}

export interface ContractSeedSecret {
  readonly name: SecretName
  readonly fields: ReadonlyArray<ContractSeedField>
}

/** A field links may read: the provider stores it wherever its syntax points. */
export interface ContractLinkTarget {
  /** `[a-z]+`; the target names its item after it. */
  readonly key: string
  readonly value: string
  /** The target field's own sensitivity (a link is sensitive regardless, S5). */
  readonly sensitive: boolean
}

export interface ContractSetupOptions {
  /** Absent: linking is off and `references` must be undefined. */
  readonly linkTargets?: ReadonlyArray<ContractLinkTarget>
}

export interface ContractLinks {
  /** The canonical reference to the target `key`. */
  readonly reference: (key: string) => string
  /** A reference that parses but points outside the allowlist (L4). */
  readonly notAllowed: string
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
  readonly setup: (
    seed: ReadonlyArray<ContractSeedSecret>,
    options?: ContractSetupOptions,
  ) => ContractInstance
  /** Run the link tests (L1-L4) on this target's reference syntax. */
  readonly links?: ContractLinks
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

/** C4: what a prompt shows for a field that is not a link. */
export const NO_LINK: ResolveExpectation = { link: null }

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
      /** The provider without the suite's completion (`asPrompted`). */
      raw: SecretProvider["Service"],
    ) => Effect.Effect<A, unknown, never>,
    options?: ContractSetupOptions,
  ) => {
    const instance = target.setup(seed, options)
    return Effect.gen(function* () {
      const raw = yield* SecretProvider
      yield* body(asPrompted(raw), instance.probe, raw)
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

  /**
   * For a provider whose entries expire, the suite's calls are completed the
   * way the server completes them: a `put` without a lifetime gets the
   * default one (T4), and a `resolve` without a revision gets the one listing
   * reports now, as a prompt would have shown it (C4). So every test runs
   * unchanged; the lifetime and revision tests use the provider as it is.
   */
  const asPrompted = (provider: SecretProvider["Service"]): SecretProvider["Service"] => {
    const expiry = provider.info.expiry
    if (expiry === undefined) return provider
    return {
      ...provider,
      put: (name, fields, options) =>
        provider.put(
          name,
          fields,
          options.ttlSeconds === undefined
            ? { ...options, ttlSeconds: expiry.defaultSeconds }
            : options,
        ),
      // Hostile input goes through untouched: it must fail before any backend call.
      resolve: (requests) =>
        requests.every(
          (r) =>
            r.revision !== undefined ||
            Result.isFailure(parseSecretName(r.ref.name)) ||
            Result.isFailure(parseFieldName(r.ref.field)),
        )
          ? provider.resolve(requests)
          : Effect.flatMap(
              Effect.orElseSucceed(provider.list, () => []),
              (list) =>
                provider.resolve(
                  requests.map((r) => ({
                    ...r,
                    revision:
                      r.revision ?? list.find((m) => m.name === r.ref.name)?.revision ?? null,
                  })),
                ),
            ),
    }
  }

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
          const expires = provider.info.expiry !== undefined
          const now = yield* Clock.currentTimeMillis
          for (const m of list) {
            expect(Object.keys(m).sort()).toEqual(
              [
                "fields",
                "name",
                ...(m.updatedAt === undefined ? [] : ["updatedAt"]),
                // T4, C4: only a store that expires lists an expiry and a revision.
                ...(expires ? ["expiresAt", "revision"] : []),
              ].sort(),
            )
            for (const f of m.fields) expect(Object.keys(f).sort()).toEqual(["name", "sensitive"])
            if (expires) {
              expect(Date.parse(m.expiresAt ?? "")).toBeGreaterThan(now)
              expect(m.revision).toMatch(REVISION_PATTERN)
            }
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
          const t = yield* resolveOne(provider, ref("GITHUB_TOKEN"), NO_LINK)
          expect(Redacted.isRedacted(t.value)).toBe(true)
          expect(Redacted.value(t.value)).toBe(token)
          expect(t.sensitive).toBe(true)
          const explicit = yield* resolveOne(provider, ref("GITHUB_TOKEN.value"), NO_LINK)
          expect(Redacted.value(explicit.value)).toBe(token)
          const p = yield* resolveOne(provider, ref("db-login.password"), NO_LINK)
          expect([Redacted.value(p.value), p.sensitive]).toEqual([pass, true])
          const u = yield* resolveOne(provider, ref("db-login.username"), NO_LINK)
          expect([Redacted.value(u.value), u.sensitive]).toEqual([user, false])
          assertNoLeaks("Redacted string/JSON form", show([t, explicit, p, u]))
        }),
      )
    })

    test("S6: resolve errors are typed, name the secret and carry no value", () => {
      const { seed } = seedFixture()
      return withProvider(seed, (provider) =>
        Effect.gen(function* () {
          const missing = yield* Effect.flip(resolveOne(provider, ref("MISSING"), NO_LINK))
          expect(missing._tag).toBe("SecretNotFound")
          const noField = yield* Effect.flip(resolveOne(provider, ref("db-login.token"), NO_LINK))
          expect(noField._tag).toBe("FieldNotFound")
          const bare = yield* Effect.flip(resolveOne(provider, ref("db-login"), NO_LINK))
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
              resolveOne(provider, { name: bad, field: "value" } as unknown as SecretRef, NO_LINK),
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
              resolveOne(
                provider,
                { name: n("GITHUB_TOKEN"), field: bad } as unknown as SecretRef,
                NO_LINK,
              ),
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
            Effect.map(resolveOne(provider, ref(r), NO_LINK), (x) => [
              Redacted.value(x.value),
              x.sensitive,
            ])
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
          expect(
            Redacted.value((yield* resolveOne(provider, ref("GITHUB_TOKEN"), NO_LINK)).value),
          ).toBe(token)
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
          const v = yield* resolveOne(provider, ref("db-login"), NO_LINK)
          expect([Redacted.value(v.value), v.sensitive]).toEqual([replacement, true])
          expect(
            (yield* Effect.flip(resolveOne(provider, ref("db-login.password"), NO_LINK)))._tag,
          ).toBe("FieldNotFound")
          // A token is replaced by a token with different sensitivity, then by a login.
          yield* provider.put(n("GITHUB_TOKEN"), [put("value", false, newUser)], {
            overwrite: true,
          })
          const t = yield* resolveOne(provider, ref("GITHUB_TOKEN"), NO_LINK)
          expect([Redacted.value(t.value), t.sensitive]).toEqual([newUser, false])
          yield* provider.put(
            n("GITHUB_TOKEN"),
            [put("username", false, newUser), put("password", true, newPass)],
            { overwrite: true },
          )
          const p = yield* resolveOne(provider, ref("GITHUB_TOKEN.password"), NO_LINK)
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
          const r = yield* resolveOne(provider, ref("SHORT"), NO_LINK)
          expect([Redacted.value(r.value), r.sensitive]).toEqual([short, true])
        }),
      )
    })

    test("S7 L1: references is undefined when linking is off, and links are refused before any backend call", () =>
      withProvider([], (provider, probe) =>
        Effect.gen(function* () {
          expect(provider.references).toBeUndefined()
          const reference = target.links?.reference("npm") ?? "op://Linked/npm/token"
          yield* rejectedBeforeBackend(
            probe,
            provider.put(n("NEW_LINK"), [], {
              overwrite: false,
              links: [{ name: fieldName("token"), reference } as PutLink],
            }),
          )
        }),
      ))

    const links = target.links
    const linkTest = (title: string, fn: () => Effect.Effect<void, unknown, never>) =>
      (target.skip === true || links === undefined ? it.effect.skip : it.effect)(
        title,
        fn,
        target.timeout,
      )
    const r = (key: string) => links?.reference(key) ?? ""
    const linkTo = (name: string, key: string): PutLink => ({
      name: fieldName(name),
      reference: r(key) as PutLink["reference"],
    })
    const linkFixture = () => {
      const npm = makeCanary("link-npm")
      const plain = makeCanary("link-plain")
      const user = makeCanary("link-user")
      const linkTargets: ReadonlyArray<ContractLinkTarget> = [
        { key: "npm", value: npm, sensitive: true },
        { key: "plain", value: plain, sensitive: false },
      ]
      return { npm, plain, user, options: { linkTargets } }
    }
    const expectLink = (key: string): ResolveExpectation => ({
      link: r(key) as ResolveExpectation["link"],
    })
    /** Non-metadata calls made while running `effect` (C2, S8). */
    const valueCalls = <A, E>(probe: Probe | undefined, effect: Effect.Effect<A, E>) =>
      Effect.gen(function* () {
        const before = probe?.calls().length ?? 0
        const result = yield* effect
        const made = probe?.calls().slice(before) ?? []
        return { result, count: made.filter((c) => !(probe?.isMetadataOnly(c) ?? true)).length }
      })
    /** An error's text names the secret and field and never the reference (L3). */
    const noReference = (error: unknown) => {
      const text = `${show(error)}\n${(error as { readonly message?: unknown }).message}`
      assertNoLeaks("link error", text)
      for (const key of ["npm", "plain", "missing"]) expect(text).not.toContain(r(key))
      expect(text).not.toContain("://")
    }

    linkTest("L3: references declares its syntax and parses its own references canonically", () =>
      withProvider(
        [],
        (provider) =>
          Effect.sync(() => {
            const syntax = provider.references
            expect(syntax).toBeDefined()
            if (syntax === undefined) return
            expect(syntax.prefix).toMatch(REFERENCE_PREFIX_PATTERN)
            expect(syntax.label.length).toBeGreaterThan(0)
            expect(syntax.example.startsWith(syntax.prefix)).toBe(true)
            expect(r("npm").startsWith(syntax.prefix)).toBe(true)
            expect(syntax.parse(r("npm"))).toEqual(Result.succeed(r("npm")))
            expect(syntax.parse(` \t${r("npm")}\r\n`)).toEqual(Result.succeed(r("npm")))
            expect(syntax.parse(links?.notAllowed ?? "")).toEqual(Result.fail("link_not_allowed"))
            for (const bad of [
              "",
              " ",
              syntax.prefix,
              `${r("npm")}?attribute=otp`,
              `${r("npm")}#x`,
              `${r("npm")}%2F`,
              `\u202E${r("npm")}`,
              `${r("npm")}\u0000`,
              `${r("npm")}${"a".repeat(250)}`,
            ]) {
              expect(syntax.parse(bad), JSON.stringify(bad)).toEqual(
                Result.fail("invalid_reference"),
              )
            }
          }),
        linkFixture().options,
      ),
    )

    linkTest(
      "L3 P2: put refuses invalid, non-canonical and disallowed references, duplicates and no content, before any backend call",
      () =>
        withProvider(
          [],
          (provider, probe) =>
            Effect.gen(function* () {
              const name = n("NEW_LINK")
              const bad = (reference: string) =>
                provider.put(name, [], {
                  overwrite: false,
                  links: [{ name: fieldName("token"), reference } as PutLink],
                })
              for (const reference of [
                "",
                "x",
                `${r("npm")}?attribute=otp`,
                `${r("npm")}#x`,
                ` ${r("npm")}`,
                `${r("npm")}\n`,
                `\u202E${r("npm")}`,
                `${r("npm")}${"a".repeat(250)}`,
                links?.notAllowed ?? "",
              ]) {
                yield* rejectedBeforeBackend(probe, bad(reference))
              }
              yield* rejectedBeforeBackend(
                probe,
                provider.put(name, [put("token", true, makeCanary())], {
                  overwrite: false,
                  links: [linkTo("token", "npm")],
                }),
              )
              yield* rejectedBeforeBackend(
                probe,
                provider.put(name, [], {
                  overwrite: false,
                  links: [linkTo("token", "npm"), linkTo("token", "plain")],
                }),
              )
              yield* rejectedBeforeBackend(
                probe,
                provider.put(name, [], { overwrite: false, links: [] }),
              )
              expect(yield* provider.exists(name)).toBe(false)
            }),
          linkFixture().options,
        ),
    )

    linkTest(
      "L1 S8 S7: put stores links after metadata-only target checks; list shows linked fields as sensitive with their reference",
      () => {
        const { user, options } = linkFixture()
        return withProvider(
          [],
          (provider, probe) =>
            Effect.gen(function* () {
              const stored = yield* valueCalls(
                probe,
                provider.put(n("LINKED"), [put("user", false, user)], {
                  overwrite: false,
                  links: [linkTo("token", "npm"), linkTo("value", "plain")],
                }),
              )
              // The one call that is not metadata-only is the write itself.
              if (probe !== undefined) expect(stored.count).toBe(1)
              yield* provider.put(n("ONLY_LINK"), [], {
                overwrite: false,
                links: [linkTo("value", "npm")],
              })
              const list = mine(yield* metadataOnly(probe, provider.list))
              const fields = (name: string) =>
                list
                  .find((m) => m.name === n(name))
                  ?.fields.map((f) => ({
                    name: f.name,
                    sensitive: f.sensitive,
                    ...(f.link === undefined ? {} : { link: f.link }),
                  }))
              expect(fields("LINKED")).toEqual([
                { name: "token", sensitive: true, link: { reference: r("npm") } },
                { name: "user", sensitive: false },
                { name: "value", sensitive: true, link: { reference: r("plain") } },
              ])
              expect(fields("ONLY_LINK")).toEqual([
                { name: "value", sensitive: true, link: { reference: r("npm") } },
              ])
              for (const m of list) {
                for (const f of m.fields) {
                  expect(Object.keys(f).sort()).toEqual(
                    f.link === undefined ? ["name", "sensitive"] : ["link", "name", "sensitive"],
                  )
                }
              }
              assertNoLeaks("list with links", show(list))
            }),
          options,
        )
      },
    )

    linkTest(
      "L4 S5 C2: a linked field resolves to the target's value, always sensitive, with one value-returning call",
      () => {
        const { npm, plain, user, options } = linkFixture()
        return withProvider(
          [],
          (provider, probe) =>
            Effect.gen(function* () {
              yield* provider.put(n("LINKED"), [put("user", false, user)], {
                overwrite: false,
                links: [linkTo("token", "npm"), linkTo("value", "plain")],
              })
              const token = yield* valueCalls(
                probe,
                resolveOne(provider, ref("LINKED.token"), expectLink("npm")),
              )
              expect([Redacted.value(token.result.value), token.result.sensitive]).toEqual([
                npm,
                true,
              ])
              const value = yield* valueCalls(
                probe,
                resolveOne(provider, ref("LINKED"), expectLink("plain")),
              )
              // The target field is not sensitive; the link is (S5).
              expect([Redacted.value(value.result.value), value.result.sensitive]).toEqual([
                plain,
                true,
              ])
              if (probe !== undefined) expect([token.count, value.count]).toEqual([1, 1])
              const u = yield* resolveOne(provider, ref("LINKED.user"), NO_LINK)
              expect([Redacted.value(u.value), u.sensitive]).toEqual([user, false])
              assertNoLeaks("Redacted forms", show([token.result, value.result, u]))
            }),
          options,
        )
      },
    )

    linkTest(
      "C4: resolve fails with SecretChanged and reads nothing when the link differs from what the prompt showed",
      () => {
        const { user, options } = linkFixture()
        return withProvider(
          [],
          (provider, probe) =>
            Effect.gen(function* () {
              yield* provider.put(n("LINKED"), [put("user", false, user)], {
                overwrite: false,
                links: [linkTo("token", "npm")],
              })
              const cases = [
                // link -> shown as not a link
                resolveOne(provider, ref("LINKED.token"), NO_LINK),
                // not a link -> shown as a link
                resolveOne(provider, ref("LINKED.user"), expectLink("npm")),
                // a different target
                resolveOne(provider, ref("LINKED.token"), expectLink("plain")),
              ]
              for (const c of cases) {
                const { result: error, count } = yield* valueCalls(probe, Effect.flip(c))
                expect(error._tag).toBe("SecretChanged")
                expect(count).toBe(0)
                noReference(error)
              }
            }),
          options,
        )
      },
    )

    linkTest(
      "L4: a link to a missing target is refused with LinkFailed naming the secret and field only, and nothing is stored",
      () =>
        withProvider(
          [],
          (provider, probe) =>
            Effect.gen(function* () {
              const { result: error, count } = yield* valueCalls(
                probe,
                Effect.flip(
                  provider.put(n("LINKED"), [], {
                    overwrite: false,
                    links: [linkTo("token", "missing")],
                  }),
                ),
              )
              expect(error._tag).toBe("LinkFailed")
              expect(count).toBe(0)
              expect(error.message).toContain(n("LINKED"))
              expect(error.message).toContain("token")
              noReference(error)
              expect(yield* provider.exists(n("LINKED"))).toBe(false)
            }),
          linkFixture().options,
        ),
    )

    linkTest("I6 L4: an overwrite replaces links: a link becomes a value and back", () => {
      const { npm, options } = linkFixture()
      const typed = makeCanary("typed")
      return withProvider(
        [],
        (provider) =>
          Effect.gen(function* () {
            const name = n("LINKED")
            yield* provider.put(name, [], { overwrite: false, links: [linkTo("value", "npm")] })
            yield* provider.put(name, [put("value", true, typed)], { overwrite: true })
            const v = yield* resolveOne(provider, ref("LINKED"), NO_LINK)
            expect(Redacted.value(v.value)).toBe(typed)
            expect(
              (yield* Effect.flip(resolveOne(provider, ref("LINKED"), expectLink("npm"))))._tag,
            ).toBe("SecretChanged")
            const listed = mine(yield* provider.list).find((m) => m.name === name)
            expect(listed?.fields.map((f) => [f.name, f.sensitive, f.link])).toEqual([
              ["value", true, undefined],
            ])
            yield* provider.put(name, [], { overwrite: true, links: [linkTo("value", "npm")] })
            const l = yield* resolveOne(provider, ref("LINKED"), expectLink("npm"))
            expect(Redacted.value(l.value)).toBe(npm)
            expect((yield* Effect.flip(resolveOne(provider, ref("LINKED"), NO_LINK)))._tag).toBe(
              "SecretChanged",
            )
          }),
        options,
      )
    })

    test("P4: info names a shipped store with its fixed label, and only what it supports", () =>
      withProvider([], (provider) =>
        Effect.sync(() => {
          const info = provider.info
          expect(Object.keys(info).sort()).toEqual([
            "expiry",
            "id",
            "label",
            "location",
            "removable",
          ])
          expect(isProviderId(info.id)).toBe(true)
          expect(info.label).toBe(PROVIDER_LABELS[info.id])
          expect(info.location === undefined || typeof info.location === "string").toBe(true)
          expect(info.expiry === undefined || isExpiryPolicy(info.expiry)).toBe(true)
          expect(info.removable).toBe(provider.remove !== undefined)
          // T4: only a store whose entries expire has anything to sweep.
          expect(provider.sweep !== undefined).toBe(info.expiry !== undefined)
        }),
      ))

    test("T4: put refuses a missing, unexpected or out-of-range lifetime before any backend call", () =>
      withProvider(seedFixture().seed, (_, probe, provider) =>
        Effect.gen(function* () {
          const expiry = provider.info.expiry
          const fields = [put("value", true, makeCanary())]
          const refused = (ttlSeconds: unknown) =>
            Effect.gen(function* () {
              const attempt = provider.put(n("NEW_TTL"), fields, {
                overwrite: false,
                ttlSeconds: ttlSeconds as number,
              })
              yield* rejectedBeforeBackend(probe, attempt)
              const error = (yield* Effect.flip(attempt)) as { readonly kind?: unknown }
              expect(error.kind).toBe("storage")
            })
          if (expiry === undefined) {
            for (const ttl of [60, 3600, 0, -1]) yield* refused(ttl)
          } else {
            const bad = [
              undefined,
              expiry.minSeconds - 1,
              expiry.maxSeconds + 1,
              expiry.minSeconds + 0.5,
              Number.NaN,
              Number.POSITIVE_INFINITY,
              String(expiry.defaultSeconds),
            ]
            for (const ttl of bad) yield* refused(ttl)
          }
          expect(mine(yield* provider.list).map((m) => m.name)).not.toContain(n("NEW_TTL"))
        }),
      ))

    test("C4: resolve reads only the revision the prompt showed", () => {
      const { seed, token } = seedFixture()
      return withProvider(seed, (provider, probe, raw) =>
        Effect.gen(function* () {
          const other = "0123456789abcdef0123456789abcdef"
          const listed = mine(yield* provider.list).find((m) => m.name === n("GITHUB_TOKEN"))
          const current = listed?.revision ?? null
          if (provider.info.expiry === undefined) expect(current).toBe(null)
          else expect(current).toMatch(REVISION_PATTERN)
          const ok = yield* resolveOne(provider, ref("GITHUB_TOKEN"), {
            link: null,
            revision: current,
          })
          expect(Redacted.value(ok.value)).toBe(token)
          const changed = yield* Effect.flip(
            resolveOne(provider, ref("GITHUB_TOKEN"), { link: null, revision: other }),
          )
          expect(changed._tag).toBe("SecretChanged")
          if (provider.info.expiry !== undefined) {
            const missing = yield* Effect.flip(resolveOne(raw, ref("GITHUB_TOKEN"), NO_LINK))
            expect(missing._tag).toBe("SecretChanged")
          }
          for (const bad of ["", "ABCDEF0123456789ABCDEF0123456789", "0".repeat(31), 7]) {
            yield* rejectedBeforeBackend(
              probe,
              resolveOne(provider, ref("GITHUB_TOKEN"), { link: null, revision: bad as string }),
            )
          }
        }),
      )
    })

    // --- Expiry (T4, C4, T8): only for a provider whose entries expire. -------
    // Time is the Effect Clock, so these run under `TestClock`. Each test is a
    // no-op for a provider without `info.expiry`.

    const expiring = (
      body: (
        provider: SecretProvider["Service"],
        expiry: NonNullable<SecretProvider["Service"]["info"]["expiry"]>,
      ) => Effect.Effect<void, unknown>,
    ) =>
      withProvider([], (_, __, raw) =>
        raw.info.expiry === undefined ? Effect.void : body(raw, raw.info.expiry),
      )
    const listed = (provider: SecretProvider["Service"], name: SecretName) =>
      Effect.map(provider.list, (list) => list.find((m) => m.name === name))

    test("T4 C4: put sets the chosen lifetime; an overwrite sets a new lifetime and a new revision", () =>
      expiring((provider, expiry) =>
        Effect.gen(function* () {
          const name = n("TTL_KEY")
          const start = yield* Clock.currentTimeMillis
          yield* provider.put(name, [put("value", true, makeCanary())], {
            overwrite: false,
            ttlSeconds: expiry.minSeconds,
          })
          const first = yield* listed(provider, name)
          expect(Date.parse(first?.expiresAt ?? "")).toBe(start + expiry.minSeconds * 1000)
          expect(first?.revision).toMatch(REVISION_PATTERN)
          yield* TestClock.adjust("30 seconds")
          const replacement = makeCanary("ttl-replacement")
          yield* provider.put(name, [put("value", true, replacement)], {
            overwrite: true,
            ttlSeconds: expiry.maxSeconds,
          })
          const second = yield* listed(provider, name)
          expect(Date.parse(second?.expiresAt ?? "")).toBe(
            start + 30_000 + expiry.maxSeconds * 1000,
          )
          expect(second?.revision).toMatch(REVISION_PATTERN)
          expect(second?.revision).not.toBe(first?.revision)
          // C4: the revision the old prompt showed no longer resolves.
          const stale = yield* Effect.flip(
            resolveOne(provider, ref("TTL_KEY"), { link: null, revision: first?.revision ?? null }),
          )
          expect(stale._tag).toBe("SecretChanged")
          const fresh = yield* resolveOne(provider, ref("TTL_KEY"), {
            link: null,
            revision: second?.revision ?? null,
          })
          expect(Redacted.value(fresh.value)).toBe(replacement)
        }),
      ))

    test("T4: an expired secret fails resolve with SecretExpired, is not listed, does not exist, and is deleted", () =>
      expiring((provider, expiry) =>
        Effect.gen(function* () {
          const name = n("SHORT_LIVED")
          const canary = makeCanary("expiring")
          yield* provider.put(name, [put("value", true, canary)], {
            overwrite: false,
            ttlSeconds: expiry.minSeconds,
          })
          const revision = (yield* listed(provider, name))?.revision ?? null
          yield* TestClock.adjust(`${expiry.minSeconds - 1} seconds`)
          expect(yield* provider.exists(name)).toBe(true)
          yield* TestClock.adjust("1 second")
          const expired = yield* Effect.flip(
            resolveOne(provider, ref("SHORT_LIVED"), { link: null, revision }),
          )
          expect(expired._tag).toBe("SecretExpired")
          assertNoLeaks("expired error", `${show(expired)}\n${expired.message}`)
          expect(yield* listed(provider, name)).toBeUndefined()
          expect(yield* provider.exists(name)).toBe(false)
          // Gone, not hidden: the name is free again without an overwrite.
          yield* provider.put(name, [put("value", true, makeCanary())], {
            overwrite: false,
            ttlSeconds: expiry.defaultSeconds,
          })
          expect(yield* provider.exists(name)).toBe(true)
        }),
      ))

    test("T4: sweep removes expired entries and keeps live ones", () =>
      expiring((provider, expiry) =>
        Effect.gen(function* () {
          yield* provider.put(n("SWEPT"), [put("value", true, makeCanary())], {
            overwrite: false,
            ttlSeconds: expiry.minSeconds,
          })
          yield* provider.put(n("KEPT"), [put("value", true, makeCanary())], {
            overwrite: false,
            ttlSeconds: expiry.maxSeconds,
          })
          yield* TestClock.adjust(`${expiry.minSeconds} seconds`)
          expect(provider.sweep).toBeDefined()
          if (provider.sweep !== undefined) yield* provider.sweep
          expect(mine(yield* provider.list).map((m) => m.name)).toEqual([n("KEPT")])
          const gone = yield* Effect.flip(resolveOne(provider, ref("SWEPT"), NO_LINK))
          expect(gone._tag).toBe("SecretNotFound")
        }),
      ))

    test("T8: remove deletes a secret, and a missing one is SecretNotFound", () =>
      expiring((provider, expiry) =>
        Effect.gen(function* () {
          const remove = provider.remove
          expect(remove).toBeDefined()
          if (remove === undefined) return
          const name = n("REMOVED")
          yield* provider.put(name, [put("value", true, makeCanary())], {
            overwrite: false,
            ttlSeconds: expiry.defaultSeconds,
          })
          yield* remove(name)
          expect(yield* provider.exists(name)).toBe(false)
          expect((yield* Effect.flip(remove(name)))._tag).toBe("SecretNotFound")
          expect((yield* Effect.flip(remove("../x" as SecretName)))._tag).toBe("InvalidInput")
        }),
      ))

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
