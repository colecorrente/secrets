import { describe, expect, it } from "@effect/vitest"
import { Effect, Exit } from "effect"
import { makeCanary } from "../../../test/support/canary.ts"
import { secretName } from "../../../test/support/provider-contract.ts"
import { ProviderUnavailable } from "../../domain/errors.ts"
import { LOCAL_EXPIRY_POLICY } from "../../domain/storage.ts"
import * as InMemory from "../../provider/InMemory.ts"
import * as Registry from "../../provider/Registry.ts"
import type { SecretProviderService } from "../../provider/SecretProvider.ts"
import { listSecrets } from "./list.ts"
import { CommandIo, runCommand } from "./shared.ts"

const unread = (detail: string): Partial<SecretProviderService> => ({
  list: Effect.fail(new ProviderUnavailable({ reason: "failed", detail })),
})

/** `secrets list` over a local store holding `local` and an empty 1Password, as printed. */
const listed = (
  local: ReadonlyArray<string>,
  overrides: {
    readonly local?: Partial<SecretProviderService>
    readonly op?: Partial<SecretProviderService>
  } = {},
) =>
  Effect.gen(function* () {
    const l = yield* InMemory.make(
      local.map((name) => ({ name: secretName(name), fields: { value: makeCanary() } })),
      { expiry: LOCAL_EXPIRY_POLICY },
    )
    const o = yield* InMemory.make()
    const registry = yield* Registry.make(
      [
        { ...l, ...overrides.local },
        { ...o, ...overrides.op },
      ],
      { defaultProvider: "local", reservedEnv: [] },
    )
    const out: Array<string> = []
    const err: Array<string> = []
    const exit = yield* Effect.exit(
      runCommand(listSecrets(registry, "Agents")).pipe(
        Effect.provideService(CommandIo, {
          out: (line) => Effect.sync(() => void out.push(line)),
          err: (line) => Effect.sync(() => void err.push(line)),
          interactive: () => false,
          discardTypeAhead: () => Effect.void,
          holdQuietTerminal: () => Effect.void,
        }),
      ),
    )
    const code = Exit.isSuccess(exit)
      ? 0
      : exit.cause.reasons.map((r) => (r._tag === "Fail" ? r.error.code : r._tag))[0]
    return { out, err, code }
  })

describe("secrets list with a store that cannot be read", () => {
  it.effect(
    "P5 T9: prints the store that was read, one line on stderr for the other, and exits 1",
    () =>
      Effect.gen(function* () {
        const r = yield* listed(["NPM"], { op: unread("fixed") })
        expect(r.out[0]).toBe("Stores: local store")
        expect(r.out[2]).toMatch(/^NPM\s+local store\s/)
        expect(r.out).toHaveLength(3)
        expect(r.err).toEqual(["secrets: Password manager unavailable (failed): fixed"])
        expect(r.code).toBe(1)
      }),
  )

  it.effect("P5 T9: 'No secrets.' is said of the stores that were read only, never of none", () =>
    Effect.gen(function* () {
      const local = yield* listed([], { op: unread("fixed") })
      expect(local.out).toEqual(["Stores: local store", "No secrets."])
      expect(local.code).toBe(1)
      const none = yield* listed(["NPM"], { local: unread("one"), op: unread("two") })
      expect(none.out).toEqual([])
      expect(none.err).toEqual([
        "secrets: Password manager unavailable (failed): one",
        "secrets: Password manager unavailable (failed): two",
      ])
      expect(none.code).toBe(1)
      const both = yield* listed([])
      expect(both).toEqual({
        out: ['Stores: local store, 1Password (vault "Agents")', "No secrets."],
        err: [],
        code: 0,
      })
    }),
  )
})
