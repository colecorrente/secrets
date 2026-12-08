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
 */
import { DateTime, Effect, Layer, Redacted, Ref, Result } from "effect"
import {
  FieldNotFound,
  LinkFailed,
  SecretAlreadyExists,
  SecretChanged,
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
import {
  checkExpectation,
  checkName,
  checkPutContent,
  checkRef,
  type PutField,
  type PutOptions,
  type ResolveExpectation,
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
}

export interface InMemoryOptions {
  /** Items links may read, by key (`mem://<key>`). Absent: linking is off. */
  readonly linkTargets?: Readonly<Record<string, SeedField>>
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
}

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
      initial.set(s.name, { fields, updatedAt: s.updatedAt ?? new Date(0).toISOString() })
    }
    const store = yield* Ref.make<ReadonlyMap<SecretName, Stored>>(initial)

    /** A stored link as listing sees it: re-parsed, so a bad one is `invalid` (L3). */
    const linkOf = (reference: string) => {
      if (references === undefined) return { invalid: true as const }
      const parsed = references.parse(reference)
      return Result.isSuccess(parsed) && parsed.success === reference
        ? { reference: parsed.success }
        : { invalid: true as const }
    }

    const list = Ref.get(store).pipe(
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
              }),
          )
          .sort(byName),
      ),
    )

    const exists = (name: SecretName) =>
      checkName(name).pipe(Effect.flatMap((n) => Effect.map(Ref.get(store), (m) => m.has(n))))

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
      if ((yield* Ref.get(store)).has(name) && options.overwrite !== true) {
        return yield* new SecretAlreadyExists({ secret: name })
      }
      for (const l of links) yield* targetOf(name, l.name, l.reference)
      const now = yield* nowIso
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
      }
      const written = yield* Ref.modify(store, (m) => {
        if (m.has(name) && options.overwrite !== true) return [false, m] as const
        const next = new Map(m)
        next.set(name, stored)
        return [true, next] as const
      })
      if (!written) return yield* new SecretAlreadyExists({ secret: name })
    })

    return SecretProvider.of({ list, exists, resolve, put, references, childEnvDenylist: [] })
  })

const nowIso = Effect.map(DateTime.now, DateTime.formatIso)

export const layer = (seed: ReadonlyArray<SeedSecret> = [], options: InMemoryOptions = {}) =>
  Layer.effect(SecretProvider, make(seed, options))

/** Referenced so bundlers keep the marker string with this module. */
export const marker = () => IN_MEMORY_PROVIDER_MARKER
