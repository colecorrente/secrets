/**
 * In-memory provider for tests.
 *
 * P4: nothing reachable from the CLI entrypoint imports this module, so it
 * cannot be selected in the shipped binary. The e2e suite checks the compiled
 * binary does not contain `IN_MEMORY_PROVIDER_MARKER`.
 */
import { DateTime, Effect, Layer, Redacted, Ref } from "effect"
import { FieldNotFound, SecretAlreadyExists, SecretNotFound } from "../domain/errors.ts"
import { SecretMetadata } from "../domain/metadata.ts"
import type { FieldName, SecretName, SecretRef } from "../domain/names.ts"
import { SecretProvider } from "./SecretProvider.ts"

export const IN_MEMORY_PROVIDER_MARKER = "secrets-in-memory-provider-do-not-ship"

export interface SeedSecret {
  readonly name: SecretName
  readonly fields: Readonly<Record<string, string>>
  readonly updatedAt?: string
}

interface Stored {
  readonly fields: ReadonlyMap<FieldName, Redacted.Redacted<string>>
  readonly updatedAt: string
}

const redact = (name: string, field: string, value: string) =>
  Redacted.make(value, { label: `${name}.${field}` })

export const make = (seed: ReadonlyArray<SeedSecret> = []) =>
  Effect.gen(function* () {
    const initial = new Map<SecretName, Stored>()
    for (const s of seed) {
      initial.set(s.name, {
        fields: new Map(
          Object.entries(s.fields).map(([f, v]) => [f as FieldName, redact(s.name, f, v)]),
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
              new SecretMetadata({ name, fields: [...s.fields.keys()], updatedAt: s.updatedAt }),
          )
          .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0)),
      ),
    )

    const exists = (name: SecretName) => Effect.map(Ref.get(store), (m) => m.has(name))

    const resolve = Effect.fn("InMemory.resolve")(function* (ref: SecretRef) {
      const secret = (yield* Ref.get(store)).get(ref.name)
      if (secret === undefined) return yield* new SecretNotFound({ secret: ref.name })
      const value = secret.fields.get(ref.field)
      if (value === undefined) {
        return yield* new FieldNotFound({ secret: ref.name, field: ref.field })
      }
      return value
    })

    const put = (
      name: SecretName,
      fields: Readonly<Record<FieldName, Redacted.Redacted<string>>>,
    ) =>
      Effect.flatMap(nowIso, (now) =>
        Ref.modify(store, (m) => {
          if (m.has(name)) return [false, m] as const
          const next = new Map(m)
          next.set(name, {
            fields: new Map(
              (Object.entries(fields) as Array<[FieldName, Redacted.Redacted<string>]>).map(
                ([f, v]) => [f, redact(name, f, Redacted.value(v))],
              ),
            ),
            updatedAt: now,
          })
          return [true, next] as const
        }),
      ).pipe(
        Effect.flatMap((created) =>
          created ? Effect.void : Effect.fail(new SecretAlreadyExists({ secret: name })),
        ),
      )

    return SecretProvider.of({ list, exists, resolve, put, childEnvDenylist: [] })
  })

const nowIso = Effect.map(DateTime.now, DateTime.formatIso)

export const layer = (seed: ReadonlyArray<SeedSecret> = []) =>
  Layer.effect(SecretProvider, make(seed))

/** Referenced so bundlers keep the marker string with this module. */
export const marker = () => IN_MEMORY_PROVIDER_MARKER
