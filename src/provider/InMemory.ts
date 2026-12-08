/**
 * In-memory provider for tests.
 *
 * P4: nothing reachable from the CLI entrypoint imports this module, so it
 * cannot be selected in the shipped binary. The e2e suite checks the compiled
 * binary does not contain `IN_MEMORY_PROVIDER_MARKER`.
 *
 * Links (L1-L4) use this provider's own syntax, `mem://<key>`, where `<key>`
 * names one of the `linkTargets` given to `make` (the in-memory stand-in for
 * "an item in an allowed vault"). Without `linkTargets` linking is off
 * (`references` is undefined). `mem://blocked-<key>` parses but is never
 * allowed, so the contract can exercise `link_not_allowed`.
 *
 * Storage: by default it stands in for 1Password (`id` "onepassword", no
 * expiry). With `expiry` it behaves like the local store for tests (T4,
 * C4): `id` defaults to "local", `put` requires `ttlSeconds`, listing
 * carries `expiresAt` and `revision` and hides expired entries, `resolve`
 * checks the revision and fails an expired entry with `SecretExpired`, and
 * `remove` and `sweep` exist. Time is the Effect `Clock` (`TestClock` works).
 */
import { Clock, DateTime, Effect, Layer, Redacted, Ref, Result } from "effect"
import {
  FieldNotFound,
  LinkFailed,
  SecretAlreadyExists,
  SecretChanged,
  SecretExpired,
  SecretNotFound,
} from "../domain/errors.ts"
import { MAX_REFERENCE_LENGTH } from "../domain/limits.ts"
import { byName, FieldMetadata, SecretMetadata } from "../domain/metadata.ts"
import type { FieldName, SecretName, SecretRef } from "../domain/names.ts"
import {
  type LinkReference,
  type ReferenceSyntax,
  trimAsciiWhitespace,
} from "../domain/reference.ts"
import { type ExpiryPolicy, PROVIDER_LABELS, type ProviderId } from "../domain/storage.ts"
import {
  checkExpectation,
  checkName,
  checkPutContent,
  checkRef,
  checkTtlSeconds,
  type ProviderInfo,
  type PutField,
  type PutOptions,
  type ResolveExpectation,
  revisionMatches,
  SecretProvider,
} from "./SecretProvider.ts"

export const IN_MEMORY_PROVIDER_MARKER = "secrets-in-memory-provider-do-not-ship"

/** A seeded field: a plain string is a sensitive value. */
export type SeedField = string | { readonly value: string; readonly sensitive: boolean }

export interface SeedSecret {
  readonly name: SecretName
  readonly fields: Readonly<Record<string, SeedField>>
  /** Fields stored as links: field name to a `mem://<key>` reference. */
  readonly links?: Readonly<Record<string, string>>
  readonly updatedAt?: string
  /** With `expiry`: when it expires, in epoch ms (default: now plus the default lifetime). */
  readonly expiresAt?: number
  /** With `expiry`: its revision (default: a random one). */
  readonly revision?: string
}

export interface InMemoryOptions {
  /** Items links may read, by key (`mem://<key>`). Absent: linking is off. */
  readonly linkTargets?: Readonly<Record<string, SeedField>>
  /** The id it reports (default "local" with `expiry`, else "onepassword"). Never its own id (P4). */
  readonly id?: ProviderId
  /** Behave like the local store: every entry expires within this policy. */
  readonly expiry?: ExpiryPolicy
}

type StoredField =
  | {
      readonly kind: "value"
      readonly value: Redacted.Redacted<string>
      readonly sensitive: boolean
    }
  | { readonly kind: "link"; readonly reference: LinkReference }

interface Stored {
  readonly fields: ReadonlyMap<FieldName, StoredField>
  readonly updatedAt: string
  /** Epoch ms; only with `expiry`. */
  readonly expiresAt: number | undefined
  /** Only with `expiry`. */
  readonly revision: string | undefined
}

/** C4: a fresh 128-bit revision, lowercase hex. */
const newRevision = (): string =>
  Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("")

const redact = (name: string, field: string, value: string) =>
  Redacted.make(value, { label: `${name}.${field}` })

const seedValue = (v: SeedField) => (typeof v === "string" ? { value: v, sensitive: true } : v)

export const MEM_REFERENCE_PREFIX = "mem://"
const MEM_KEY_PATTERN = /^[a-z][a-z0-9-]{0,63}$/
const BLOCKED_PREFIX = "blocked-"

/** `mem://<key>`: the key's grammar, then the allowlist (keys not starting with `blocked-`). */
export const memReferenceSyntax: ReferenceSyntax = {
  label: "In-memory test reference",
  prefix: MEM_REFERENCE_PREFIX,
  example: "mem://npm",
  parse: (text) => {
    if (typeof text !== "string") return Result.fail("invalid_reference")
    const trimmed = trimAsciiWhitespace(text)
    if (trimmed.length > MAX_REFERENCE_LENGTH || !trimmed.startsWith(MEM_REFERENCE_PREFIX)) {
      return Result.fail("invalid_reference")
    }
    const key = trimmed.slice(MEM_REFERENCE_PREFIX.length)
    if (!MEM_KEY_PATTERN.test(key)) return Result.fail("invalid_reference")
    if (key.startsWith(BLOCKED_PREFIX)) return Result.fail("link_not_allowed")
    return Result.succeed(trimmed as LinkReference)
  },
}

export const make = (seed: ReadonlyArray<SeedSecret> = [], config: InMemoryOptions = {}) =>
  Effect.gen(function* () {
    const targets = config.linkTargets
    const references = targets === undefined ? undefined : memReferenceSyntax
    const expiry = config.expiry
    const id: ProviderId = config.id ?? (expiry === undefined ? "onepassword" : "local")
    const info: ProviderInfo = {
      id,
      label: PROVIDER_LABELS[id],
      location: undefined,
      expiry,
      removable: expiry !== undefined,
    }
    const startMs = yield* Clock.currentTimeMillis
    const initial = new Map<SecretName, Stored>()
    for (const s of seed) {
      const fields = new Map<FieldName, StoredField>(
        Object.entries(s.fields).map(([f, v]) => {
          const { value, sensitive } = seedValue(v)
          return [f as FieldName, { kind: "value", value: redact(s.name, f, value), sensitive }]
        }),
      )
      for (const [f, reference] of Object.entries(s.links ?? {})) {
        fields.set(f as FieldName, { kind: "link", reference: reference as LinkReference })
      }
      initial.set(s.name, {
        fields,
        updatedAt: s.updatedAt ?? new Date(0).toISOString(),
        expiresAt:
          expiry === undefined
            ? undefined
            : (s.expiresAt ?? startMs + expiry.defaultSeconds * 1000),
        revision: expiry === undefined ? undefined : (s.revision ?? newRevision()),
      })
    }
    const store = yield* Ref.make<ReadonlyMap<SecretName, Stored>>(initial)

    /** T4: whether an entry has expired at `nowMs`. Entries without expiry never do. */
    const isExpired = (s: Stored, nowMs: number) =>
      s.expiresAt !== undefined && s.expiresAt <= nowMs

    /** The entries alive now; expired ones are dropped on sight (T4). */
    const live = Effect.gen(function* () {
      const nowMs = yield* Clock.currentTimeMillis
      return yield* Ref.modify(store, (m) => {
        if (![...m.values()].some((s) => isExpired(s, nowMs))) return [m, m] as const
        const next = new Map([...m].filter(([, s]) => !isExpired(s, nowMs)))
        return [next, next] as const
      })
    })

    /** A stored link as listing sees it: re-parsed, so a bad one is `invalid` (L3). */
    const linkOf = (reference: string) => {
      if (references === undefined) return { invalid: true as const }
      const parsed = references.parse(reference)
      return Result.isSuccess(parsed) && parsed.success === reference
        ? { reference: parsed.success }
        : { invalid: true as const }
    }

    const list = live.pipe(
      Effect.map((m) =>
        [...m.entries()]
          .map(
            ([name, s]) =>
              new SecretMetadata({
                name,
                fields: [...s.fields.entries()]
                  .map(([f, v]) =>
                    v.kind === "value"
                      ? new FieldMetadata({ name: f, sensitive: v.sensitive })
                      : new FieldMetadata({ name: f, sensitive: true, link: linkOf(v.reference) }),
                  )
                  .sort(byName),
                updatedAt: s.updatedAt,
                ...(s.expiresAt === undefined
                  ? {}
                  : { expiresAt: new Date(s.expiresAt).toISOString() }),
                ...(s.revision === undefined ? {} : { revision: s.revision }),
              }),
          )
          .sort(byName),
      ),
    )

    const exists = (name: SecretName) =>
      checkName(name).pipe(Effect.flatMap((n) => Effect.map(live, (m) => m.has(n))))

    /** The target a link names, or why it cannot be followed. */
    const targetOf = (secret: SecretName, field: FieldName, reference: string) => {
      const fail = (reason: LinkFailed["reason"]) => new LinkFailed({ secret, field, reason })
      const link = linkOf(reference)
      if (!("reference" in link)) {
        const parsed = references?.parse(reference)
        return Effect.fail(
          fail(
            parsed !== undefined &&
              Result.isFailure(parsed) &&
              parsed.failure === "link_not_allowed"
              ? "not-allowed"
              : "invalid",
          ),
        )
      }
      const key = reference.slice(MEM_REFERENCE_PREFIX.length)
      const target = targets !== undefined && Object.hasOwn(targets, key) ? targets[key] : undefined
      return target === undefined ? Effect.fail(fail("item-not-found")) : Effect.succeed(target)
    }

    const resolve = Effect.fn("InMemory.resolve")(function* (
      input: SecretRef,
      inputExpect: ResolveExpectation,
    ) {
      const ref = yield* checkRef(input)
      const expect = yield* checkExpectation(inputExpect)
      const secret = (yield* Ref.get(store)).get(ref.name)
      if (secret === undefined) return yield* new SecretNotFound({ secret: ref.name })
      // T4: an expired entry is deleted and reported as expired; nothing is read.
      if (isExpired(secret, yield* Clock.currentTimeMillis)) {
        yield* live
        return yield* new SecretExpired({ secret: ref.name })
      }
      // C4: the entry must be the revision the prompt showed.
      if (!revisionMatches(expect.revision, secret.revision)) {
        return yield* new SecretChanged({ secret: ref.name })
      }
      const field = secret.fields.get(ref.field)
      const actual = field?.kind === "link" ? field.reference : null
      // An unreadable or disallowed link fails with its reason (L3, L4).
      if (field?.kind === "link" && !("reference" in linkOf(field.reference))) {
        yield* targetOf(ref.name, ref.field, field.reference)
      }
      // C4: the link state must be what the prompt showed.
      if (actual !== expect.link) return yield* new SecretChanged({ secret: ref.name })
      if (field === undefined) {
        return yield* new FieldNotFound({ secret: ref.name, field: ref.field })
      }
      if (field.kind === "value") return { value: field.value, sensitive: field.sensitive }
      const target = yield* targetOf(ref.name, ref.field, field.reference)
      // L4/S5: one hop, always sensitive.
      return { value: redact(ref.name, ref.field, seedValue(target).value), sensitive: true }
    })

    const put = Effect.fn("InMemory.put")(function* (
      input: SecretName,
      inputFields: ReadonlyArray<PutField>,
      options: PutOptions,
    ) {
      const name = yield* checkName(input)
      const { fields, links } = yield* checkPutContent(inputFields, options.links ?? [], references)
      const ttlSeconds = yield* checkTtlSeconds(expiry, options.ttlSeconds)
      if ((yield* live).has(name) && options.overwrite !== true) {
        return yield* new SecretAlreadyExists({ secret: name })
      }
      for (const l of links) yield* targetOf(name, l.name, l.reference)
      const now = yield* nowIso
      const nowMs = yield* Clock.currentTimeMillis
      const stored: Stored = {
        fields: new Map<FieldName, StoredField>([
          ...fields.map((f): [FieldName, StoredField] => [
            f.name,
            {
              kind: "value",
              value: redact(name, f.name, Redacted.value(f.value)),
              sensitive: f.sensitive,
            },
          ]),
          ...links.map((l): [FieldName, StoredField] => [
            l.name,
            { kind: "link", reference: l.reference },
          ]),
        ]),
        updatedAt: now,
        // T4: an overwrite sets a new lifetime and a new revision.
        expiresAt: ttlSeconds === undefined ? undefined : nowMs + ttlSeconds * 1000,
        revision: expiry === undefined ? undefined : newRevision(),
      }
      const written = yield* Ref.modify(store, (m) => {
        const existing = m.get(name)
        if (existing !== undefined && !isExpired(existing, nowMs) && options.overwrite !== true) {
          return [false, m] as const
        }
        const next = new Map(m)
        next.set(name, stored)
        return [true, next] as const
      })
      if (!written) return yield* new SecretAlreadyExists({ secret: name })
    })

    const remove =
      expiry === undefined
        ? undefined
        : Effect.fn("InMemory.remove")(function* (input: SecretName) {
            const name = yield* checkName(input)
            yield* live // an expired entry is already gone (T4)
            const removed = yield* Ref.modify(store, (m) => {
              if (!m.has(name)) return [false, m] as const
              const next = new Map(m)
              next.delete(name)
              return [true, next] as const
            })
            if (!removed) return yield* new SecretNotFound({ secret: name })
          })

    const sweep = expiry === undefined ? undefined : Effect.asVoid(live)

    return SecretProvider.of({
      info,
      list,
      exists,
      resolve,
      put,
      remove,
      sweep,
      references,
      childEnvDenylist: [],
    })
  })

const nowIso = Effect.map(DateTime.now, DateTime.formatIso)

export const layer = (seed: ReadonlyArray<SeedSecret> = [], options: InMemoryOptions = {}) =>
  Layer.effect(SecretProvider, make(seed, options))

/** Referenced so bundlers keep the marker string with this module. */
export const marker = () => IN_MEMORY_PROVIDER_MARKER
