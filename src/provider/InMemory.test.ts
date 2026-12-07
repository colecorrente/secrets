import { describe, expect, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import { makeCanary } from "../../test/support/canary.ts"
import { providerContract, secretName } from "../../test/support/provider-contract.ts"
import type { LinkReference } from "../domain/reference.ts"
import * as InMemory from "./InMemory.ts"
import { SecretProvider } from "./SecretProvider.ts"

providerContract({
  name: "InMemory",
  setup: (seed, options) => ({
    layer: InMemory.layer(
      seed.map((s) => ({
        name: s.name,
        fields: Object.fromEntries(
          s.fields.map((f) => [f.name, { value: f.value, sensitive: f.sensitive }]),
        ),
      })),
      options?.linkTargets === undefined
        ? {}
        : {
            linkTargets: Object.fromEntries(
              options.linkTargets.map((t) => [t.key, { value: t.value, sensitive: t.sensitive }]),
            ),
          },
    ),
  }),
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
            provider.resolve({ name: secretName("SEEDED"), field } as never, {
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
