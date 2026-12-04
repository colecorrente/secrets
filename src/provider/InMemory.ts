/**
 * In-memory provider for tests.
 *
 * P4: nothing reachable from the CLI entrypoint imports this module, so it
 * cannot be selected in the shipped binary. The e2e suite checks the compiled
 * binary does not contain `IN_MEMORY_PROVIDER_MARKER`.
 */
import { DateTime, Effect, Layer, Redacted, Ref } from "effect"
import { FieldNotFound, SecretAlreadyExists, SecretNotFound } from "../domain/errors.ts"
import { FieldMetadata, SecretMetadata } from "../domain/metadata.ts"
import type { FieldName, SecretName, SecretRef } from "../domain/names.ts"
import {
  checkName,
  checkPutFields,
  checkRef,
  type PutField,
  type PutOptions,
  SecretProvider,
} from "./SecretProvider.ts"

export const IN_MEMORY_PROVIDER_MARKER = "secrets-in-memory-provider-do-not-ship"

/** A seeded field: a plain string is a sensitive value. */
export type SeedField = string | { readonly value: string; readonly sensitive: boolean }

export interface SeedSecret {
  readonly name: SecretName
  readonly fields: Readonly<Record<string, SeedField>>
  readonly updatedAt?: string
}

interface StoredField {
  readonly value: Redacted.Redacted<string>
  readonly sensitive: boolean
}

interface Stored {
  readonly fields: ReadonlyMap<FieldName, StoredField>
  readonly updatedAt: string
}

const redact = (name: string, field: string, value: string) =>
  Redacted.make(value, { label: `${name}.${field}` })

const byName = <A extends { readonly name: string }>(a: A, b: A) =>
  a.name < b.name ? -1 : a.name > b.name ? 1 : 0

export const make = (seed: ReadonlyArray<SeedSecret> = []) =>
  Effect.gen(function* () {
    const initial = new Map<SecretName, Stored>()
    for (const s of seed) {
      initial.set(s.name, {
        fields: new Map(
          Object.entries(s.fields).map(([f, v]) => {
            const { value, sensitive } = typeof v === "string" ? { value: v, sensitive: true } : v
            return [f as FieldName, { value: redact(s.name, f, value), sensitive }]
          }),
        ),
        updatedAt: s.updatedAt ?? new Date(0).toISOString(),
      })
    }
    const store = yield* Ref.make<ReadonlyMap<SecretName, Stored>>(initial)

    const list = Ref.get(store).pipe(
      Effect.map((m) =>
        [...m.entries()]
          .map(
            ([name, s]) =>
              new SecretMetadata({
                name,
                fields: [...s.fields.entries()]
                  .map(([f, v]) => new FieldMetadata({ name: f, sensitive: v.sensitive }))
                  .sort(byName),
                updatedAt: s.updatedAt,
              }),
          )
          .sort(byName),
      ),
    )

    const exists = (name: SecretName) =>
      checkName(name).pipe(Effect.flatMap((n) => Effect.map(Ref.get(store), (m) => m.has(n))))

    const resolve = Effect.fn("InMemory.resolve")(function* (input: SecretRef) {
      const ref = yield* checkRef(input)
      const secret = (yield* Ref.get(store)).get(ref.name)
      if (secret === undefined) return yield* new SecretNotFound({ secret: ref.name })
      const field = secret.fields.get(ref.field)
      if (field === undefined) {
        return yield* new FieldNotFound({ secret: ref.name, field: ref.field })
      }
      return { value: field.value, sensitive: field.sensitive }
    })

    const put = Effect.fn("InMemory.put")(function* (
      input: SecretName,
      inputFields: ReadonlyArray<PutField>,
      options: PutOptions,
    ) {
      const name = yield* checkName(input)
      const fields = yield* checkPutFields(inputFields)
      const now = yield* nowIso
      const stored: Stored = {
        fields: new Map(
          fields.map((f) => [
            f.name,
            { value: redact(name, f.name, Redacted.value(f.value)), sensitive: f.sensitive },
          ]),
        ),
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

    return SecretProvider.of({ list, exists, resolve, put, childEnvDenylist: [] })
  })

const nowIso = Effect.map(DateTime.now, DateTime.formatIso)

export const layer = (seed: ReadonlyArray<SeedSecret> = []) =>
  Layer.effect(SecretProvider, make(seed))

/** Referenced so bundlers keep the marker string with this module. */
export const marker = () => IN_MEMORY_PROVIDER_MARKER
