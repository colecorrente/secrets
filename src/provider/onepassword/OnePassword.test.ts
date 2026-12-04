import { NodeServices } from "@effect/platform-node"
import { afterAll, describe, expect, it } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { makeCanary } from "../../../test/support/canary.ts"
import {
  type FailMode,
  type FakeOp,
  type SeedItem,
  setupFakeOp,
} from "../../../test/support/fake-op/index.ts"
import { assertNoLeaks } from "../../../test/support/leak-scanner.ts"
import { providerContract } from "../../../test/support/provider-contract.ts"
import { SecretProvider } from "../SecretProvider.ts"
import * as OnePassword from "./OnePassword.ts"

const fakes: Array<FakeOp> = []
afterAll(() => {
  for (const f of fakes) f.cleanup()
})

const fakeOp = (
  items: ReadonlyArray<SeedItem>,
  extra: Record<string, ReadonlyArray<SeedItem>> = {},
) => {
  const fake = setupFakeOp({ vaults: { Agents: items, ...extra } })
  fakes.push(fake)
  return fake
}

const providerFor = (fake: FakeOp, vault = "Agents") =>
  OnePassword.layer({ vault, command: fake.opPath }).pipe(Layer.provide(NodeServices.layer))

/** Everything the fake `op` was given or printed is checked for canaries too. */
const scanLog = (fake: FakeOp) => {
  for (const rec of fake.log()) assertNoLeaks("op argv", rec.argv.join(" "))
}

providerContract({
  name: "OnePassword (fake op)",
  implemented: ["list"],
  layer: (seed) => {
    const decoy = makeCanary("decoy")
    const fake = fakeOp(
      seed.map((s) => ({ title: s.name, fields: s.fields })),
      // A different vault holding an item with the same name: must never be seen (P1).
      { Private: [{ title: "GITHUB_TOKEN", fields: { value: decoy, other: decoy } }] },
    )
    return providerFor(fake)
  },
})

describe("OnePassword provider", () => {
  it.effect("P1: every op item call carries --vault <configured vault>", () => {
    const fake = fakeOp([
      { title: "A_KEY", fields: { value: makeCanary() } },
      { title: "b-login", fields: { username: makeCanary(), password: makeCanary() } },
    ])
    return Effect.gen(function* () {
      const provider = yield* SecretProvider
      yield* provider.list
      const itemCalls = fake.log().filter((r) => r.argv[0] === "item")
      expect(itemCalls.length).toBe(3) // one list + one get per item
      for (const rec of itemCalls) {
        const i = rec.argv.indexOf("--vault")
        expect(i, rec.argv.join(" ")).toBeGreaterThan(-1)
        expect(rec.argv[i + 1]).toBe("Agents")
        expect(rec.argv.filter((a) => a === "--vault" || a.startsWith("--vault=")).length).toBe(1)
      }
      scanLog(fake)
    }).pipe(Effect.provide(providerFor(fake)))
  })

  it.effect("P1: items in other vaults are invisible", () => {
    const fake = fakeOp([{ title: "MINE", fields: { value: makeCanary() } }], {
      Private: [{ title: "THEIRS", fields: { value: makeCanary() } }],
    })
    return Effect.gen(function* () {
      const provider = yield* SecretProvider
      expect((yield* provider.list).map((m) => m.name)).toEqual(["MINE"])
    }).pipe(Effect.provide(providerFor(fake)))
  })

  it.effect("P2: items whose titles or labels are not valid names are skipped", () => {
    const fake = fakeOp([
      { title: "--vault=Private", fields: { value: makeCanary() } },
      { title: "has space", fields: { value: makeCanary() } },
      {
        title: "OK",
        fields: [
          { label: "value", value: makeCanary() },
          { label: "Not Valid", value: makeCanary() },
          { label: "notesPlain", value: makeCanary(), type: "STRING" },
        ],
      },
    ])
    return Effect.gen(function* () {
      const provider = yield* SecretProvider
      const list = yield* provider.list
      expect(list.map((m) => [m.name, m.fields])).toEqual([["OK", ["value"]]])
      expect(list[0]?.updatedAt).toBe("2026-01-02T03:04:05Z")
    }).pipe(Effect.provide(providerFor(fake)))
  })

  it.effect("P3: positional arguments follow `--` and are op item IDs", () => {
    const fake = fakeOp([{ title: "A_KEY", fields: { value: makeCanary() } }])
    return Effect.gen(function* () {
      yield* (yield* SecretProvider).list
      const get = fake.log().find((r) => r.argv[1] === "get")
      expect(get).toBeDefined()
      const dashdash = get?.argv.indexOf("--") ?? -1
      expect(dashdash).toBeGreaterThan(-1)
      expect(get?.argv.slice(dashdash + 1)).toHaveLength(1)
      expect(get?.argv[dashdash + 1]).toMatch(/^[a-z0-9]{26}$/)
    }).pipe(Effect.provide(providerFor(fake)))
  })

  it.effect("S6: values never appear in op argv and stdin is not used for list", () => {
    const fake = fakeOp([{ title: "A_KEY", fields: { value: makeCanary() } }])
    return Effect.gen(function* () {
      yield* (yield* SecretProvider).list
      for (const rec of fake.log()) expect(rec.stdin).toBeNull()
      scanLog(fake)
    }).pipe(Effect.provide(providerFor(fake)))
  })

  const failing = (mode: FailMode) => {
    const fake = fakeOp([{ title: "A_KEY", fields: { value: makeCanary("leak") } }])
    fake.setFailMode(mode)
    return fake
  }

  it.effect.each([
    ["not-signed-in", "not-signed-in"],
    ["stderr-leak", "failed"],
    ["malformed-json", "failed"],
    ["crash", "failed"],
  ] as const)("S6: op failure %s surfaces as %s with no op output", ([mode, reason]) => {
    const fake = failing(mode)
    return Effect.gen(function* () {
      const error = yield* Effect.flip((yield* SecretProvider).list)
      expect(error._tag).toBe("ProviderUnavailable")
      if (error._tag === "ProviderUnavailable") expect(error.reason).toBe(reason)
      assertNoLeaks(
        "provider error",
        `${String(error)}\n${JSON.stringify(error)}\n${error.message}`,
      )
    }).pipe(Effect.provide(providerFor(fake)))
  })

  it.effect("fails closed when the vault does not exist", () => {
    const fake = fakeOp([])
    return Effect.gen(function* () {
      const error = yield* Effect.flip((yield* SecretProvider).list)
      expect(error._tag === "ProviderUnavailable" && error.reason).toBe("vault-not-found")
    }).pipe(Effect.provide(providerFor(fake, "Nope")))
  })

  it.effect("fails closed when op is not installed", () =>
    Effect.gen(function* () {
      const error = yield* Effect.flip((yield* SecretProvider).list)
      expect(error._tag === "ProviderUnavailable" && error.reason).toBe("not-installed")
    }).pipe(
      Effect.provide(
        OnePassword.layer({ vault: "Agents", command: "/nonexistent/op" }).pipe(
          Layer.provide(NodeServices.layer),
        ),
      ),
    ),
  )

  it.effect.each(["-Agents", "--vault=Private", "", "a/b", "x\ny", " Agents"])(
    "P1: refuses to start with vault name %j",
    (vault) =>
      Effect.gen(function* () {
        const error = yield* Effect.flip(
          Layer.build(OnePassword.layer({ vault, command: "op" })).pipe(Effect.scoped),
        )
        expect(error._tag).toBe("ProviderUnavailable")
      }).pipe(Effect.provide(NodeServices.layer)),
  )

  it("X3: declares op credentials for the child env denylist", () => {
    expect(OnePassword.OP_CHILD_ENV_DENYLIST).toEqual(
      expect.arrayContaining(["OP_SERVICE_ACCOUNT_TOKEN", "OP_SESSION_*", "OP_CONNECT_*"]),
    )
  })
})
