import { NodeServices } from "@effect/platform-node"
import { afterAll, describe, expect, it } from "@effect/vitest"
import { Effect, Layer, Redacted, Result } from "effect"
import { makeCanary } from "../../../test/support/canary.ts"
import {
  type Category,
  type FailMode,
  type FakeOp,
  isMetadataOnlyOpCall,
  type SeedItem,
  setupFakeOp,
} from "../../../test/support/fake-op/index.ts"
import { assertNoLeaks } from "../../../test/support/leak-scanner.ts"
import {
  type ContractSeedSecret,
  fieldName,
  providerContract,
  secretName,
} from "../../../test/support/provider-contract.ts"
import { matchesEnvNamePattern } from "../../domain/env.ts"
import { parseSecretRef, type SecretRef } from "../../domain/names.ts"
import { type PutField, SecretProvider } from "../SecretProvider.ts"
import { OP_RESERVED_ENV } from "./env.ts"
import { categoryForShape, itemTemplate, tagsFor } from "./mapping.ts"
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

const ref = (s: string): SecretRef => {
  const r = parseSecretRef(s)
  if (Result.isFailure(r)) throw new Error("test setup: bad ref")
  return r.success
}

const pf = (name: string, sensitive: boolean, value: string): PutField => ({
  name: fieldName(name),
  sensitive,
  value: Redacted.make(value),
})

/** The item `put` would create for this secret, as a fake-op seed (one source of truth). */
const seedItemFor = (secret: ContractSeedSecret): SeedItem => {
  const fields = secret.fields.map((f) => pf(f.name, f.sensitive, f.value))
  const category = categoryForShape(fields)
  const template = JSON.parse(Redacted.value(itemTemplate(secret.name, category, fields))) as {
    fields: ReadonlyArray<{
      id?: string
      type: "CONCEALED" | "STRING"
      purpose?: "USERNAME" | "PASSWORD"
      label: string
      value: string
    }>
  }
  return {
    title: secret.name,
    category: category as Category,
    tags: tagsFor(fields).split(","),
    fields: template.fields.map((f) => ({
      label: f.label,
      value: f.value,
      type: f.type,
      ...(f.id === undefined ? {} : { id: f.id }),
      ...(f.purpose === undefined ? {} : { purpose: f.purpose }),
    })),
  }
}

/** Every argv the fake `op` saw is checked for canaries too. */
const scanLog = (fake: FakeOp) => {
  for (const rec of fake.log()) assertNoLeaks("op argv", rec.argv.join(" "))
}

const decoy = makeCanary("decoy")

providerContract({
  name: "OnePassword (fake op)",
  // Every op call spawns node; the round-trip tests make ~25 of them.
  timeout: 30_000,
  setup: (seed) => {
    const fake = fakeOp(seed.map(seedItemFor), {
      // Same names in another vault: must never be seen or touched (P1).
      Private: [
        { title: "GITHUB_TOKEN", fields: { value: decoy, credential: decoy } },
        { title: "db-login", category: "LOGIN", fields: { username: decoy, password: decoy } },
      ],
    })
    return {
      layer: providerFor(fake),
      probe: { calls: () => fake.log(), isMetadataOnly: (c) => isMetadataOnlyOpCall(c.argv) },
    }
  },
})

/** Run every provider operation once against `fake`. */
const exerciseAll = Effect.gen(function* () {
  const provider = yield* SecretProvider
  yield* provider.list
  yield* provider.exists(secretName("A_KEY"))
  yield* provider.resolve(ref("A_KEY"))
  yield* provider.put(secretName("NEW"), [pf("value", true, makeCanary())], { overwrite: false })
  yield* provider.put(secretName("NEW"), [pf("value", true, makeCanary())], { overwrite: true })
})

describe("OnePassword provider: op invocations", () => {
  it.effect("P1: every op item call carries exactly one --vault <configured vault>", () => {
    const fake = fakeOp([{ title: "A_KEY", fields: { value: makeCanary() } }])
    return Effect.gen(function* () {
      yield* exerciseAll
      const itemCalls = fake.log().filter((r) => r.argv[0] === "item")
      expect(new Set(itemCalls.map((r) => r.argv[1]))).toEqual(
        new Set(["list", "get", "create", "edit"]),
      )
      for (const rec of itemCalls) {
        const i = rec.argv.indexOf("--vault")
        expect(i, rec.argv.join(" ")).toBeGreaterThan(-1)
        expect(rec.argv[i + 1]).toBe("Agents")
        expect(rec.argv.filter((a) => a === "--vault" || a.startsWith("--vault=")).length).toBe(1)
      }
      scanLog(fake)
    }).pipe(Effect.provide(providerFor(fake)))
  })

  it.effect("P1: same-named items in other vaults are invisible and untouched", () => {
    const mine = makeCanary("mine")
    const theirs = makeCanary("theirs")
    const fake = fakeOp([{ title: "MINE", fields: { value: mine } }], {
      Private: [
        { title: "THEIRS", fields: { value: theirs } },
        { title: "MINE", fields: { value: theirs } },
      ],
    })
    return Effect.gen(function* () {
      const provider = yield* SecretProvider
      expect((yield* provider.list).map((m) => m.name)).toEqual(["MINE"])
      expect(yield* provider.exists(secretName("THEIRS"))).toBe(false)
      expect(Redacted.value((yield* provider.resolve(ref("MINE"))).value)).toBe(mine)
      expect((yield* Effect.flip(provider.resolve(ref("THEIRS"))))._tag).toBe("SecretNotFound")
      yield* provider.put(secretName("THEIRS"), [pf("value", true, makeCanary())], {
        overwrite: true,
      })
      const priv = fake.state().vaults.find((v) => v.name === "Private")
      expect(priv?.items.map((i) => [i.title, i.version])).toEqual([
        ["THEIRS", 1],
        ["MINE", 1],
      ])
    }).pipe(Effect.provide(providerFor(fake)))
  })

  it.effect(
    "P3: positionals follow `--` and are op item IDs or `-`; field names only in flag values",
    () => {
      const fake = fakeOp([{ title: "A_KEY", fields: { value: makeCanary() } }])
      return Effect.gen(function* () {
        yield* exerciseAll
        for (const rec of fake.log().filter((r) => r.argv[0] === "item")) {
          const dashdash = rec.argv.indexOf("--")
          const before = dashdash === -1 ? rec.argv : rec.argv.slice(0, dashdash)
          const after = dashdash === -1 ? [] : rec.argv.slice(dashdash + 1)
          if (rec.argv[1] === "list") expect(dashdash).toBe(-1)
          else {
            expect(after).toHaveLength(1)
            expect(after[0]).toMatch(rec.argv[1] === "create" ? /^-$/ : /^[a-z0-9]{26}$/)
          }
          // No secret name in argv at all: items are addressed by ID.
          expect(before).not.toContain("A_KEY")
          expect(before).not.toContain("NEW")
        }
        const get = fake.log().find((r) => r.argv[1] === "get")
        expect(get?.argv).toContain("label=value")
      }).pipe(Effect.provide(providerFor(fake)))
    },
  )

  it.effect(
    "S6: values reach op only on stdin (create/edit); every other call has no stdin",
    () => {
      const fake = fakeOp([{ title: "A_KEY", fields: { value: makeCanary() } }])
      const v1 = makeCanary("v1")
      const v2 = makeCanary("v2")
      return Effect.gen(function* () {
        const provider = yield* SecretProvider
        yield* provider.list
        yield* provider.resolve(ref("A_KEY"))
        yield* provider.put(secretName("NEW"), [pf("value", true, v1)], { overwrite: false })
        yield* provider.put(secretName("NEW"), [pf("value", true, v2)], { overwrite: true })
        for (const rec of fake.log()) {
          if (rec.argv[1] === "create") expect(rec.stdin).toContain(v1)
          else if (rec.argv[1] === "edit") expect(rec.stdin).toContain(v2)
          else expect(rec.stdin).toBeNull()
        }
        scanLog(fake)
      }).pipe(Effect.provide(providerFor(fake)))
    },
  )

  it.effect("S8: list and exists run `op item list` once each and nothing else", () => {
    const fake = fakeOp([
      { title: "A_KEY", fields: { value: makeCanary() } },
      {
        title: "b-login",
        category: "LOGIN",
        fields: { username: makeCanary(), password: makeCanary() },
      },
      { title: "C", category: "SECURE_NOTE", fields: { x: makeCanary() } },
    ])
    return Effect.gen(function* () {
      const provider = yield* SecretProvider
      yield* provider.list
      yield* provider.exists(secretName("A_KEY"))
      expect(fake.log().map((r) => r.argv.slice(0, 2))).toEqual([
        ["item", "list"],
        ["item", "list"],
      ])
    }).pipe(Effect.provide(providerFor(fake)))
  })

  it.effect(
    "C2/S8: resolve makes exactly one value-returning call, for the requested field only",
    () => {
      const fake = fakeOp([
        {
          title: "db",
          category: "LOGIN",
          fields: { username: makeCanary(), password: makeCanary() },
        },
      ])
      return Effect.gen(function* () {
        yield* (yield* SecretProvider).resolve(ref("db.password"))
        const valueCalls = fake.log().filter((r) => !isMetadataOnlyOpCall(r.argv))
        expect(valueCalls).toHaveLength(1)
        expect(valueCalls[0]?.argv).toEqual(
          expect.arrayContaining(["get", "--fields", "label=password"]),
        )
      }).pipe(Effect.provide(providerFor(fake)))
    },
  )
})

describe("OnePassword provider: mapping (hand-made items)", () => {
  const values = {
    user: makeCanary("user"),
    pass: makeCanary("pass"),
    cred: makeCanary("cred"),
    pw: makeCanary("pw"),
    note: makeCanary("note"),
    mail: makeCanary("mail"),
    otp: makeCanary("otp"),
    valueField: makeCanary("valuefield"),
    dupA: makeCanary("dupa"),
    dupB: makeCanary("dupb"),
  }
  const seed = (): ReadonlyArray<SeedItem> => [
    {
      title: "web-login",
      category: "LOGIN",
      fields: [
        {
          id: "username",
          label: "username",
          value: values.user,
          type: "STRING",
          purpose: "USERNAME",
        },
        {
          id: "password",
          label: "password",
          value: values.pass,
          type: "CONCEALED",
          purpose: "PASSWORD",
        },
        {
          id: "notesPlain",
          label: "notesPlain",
          value: values.note,
          type: "STRING",
          purpose: "NOTES",
        },
      ],
    },
    {
      title: "API",
      category: "API_CREDENTIAL",
      fields: [
        { id: "username", label: "username", value: "", type: "STRING" },
        { id: "credential", label: "credential", value: values.cred, type: "CONCEALED" },
      ],
    },
    {
      title: "API_WITH_VALUE",
      category: "API_CREDENTIAL",
      fields: [
        { id: "credential", label: "credential", value: values.cred, type: "CONCEALED" },
        { label: "value", value: values.valueField, type: "CONCEALED" },
      ],
    },
    {
      title: "PW",
      category: "PASSWORD",
      fields: [
        {
          id: "password",
          label: "password",
          value: values.pw,
          type: "CONCEALED",
          purpose: "PASSWORD",
        },
      ],
    },
    {
      title: "NOTE",
      category: "SECURE_NOTE",
      fields: [
        { label: "email", value: values.mail, type: "EMAIL" },
        { label: "otp", value: values.otp, type: "OTP" },
        { label: "dup", value: values.dupA, type: "CONCEALED" },
        { label: "dup", value: values.dupB, type: "CONCEALED", section: "Other" },
      ],
    },
    {
      title: "TAGGED",
      category: "LOGIN",
      tags: [
        "work",
        "secrets/field/token/concealed",
        "secrets/field/account/text",
        "secrets/field/Bad/text",
      ],
      fields: [{ label: "token", value: makeCanary(), type: "CONCEALED" }],
    },
    // Invisible: titles and labels that are not valid names.
    { title: "--vault=Private", fields: { value: makeCanary() } },
    { title: "has space", fields: { value: makeCanary() } },
  ]

  it.effect("S8: field hints come from category or tags, never from reading the item", () => {
    const fake = fakeOp(seed())
    return Effect.gen(function* () {
      const list = yield* (yield* SecretProvider).list
      expect(list.map((m) => [m.name, m.fields.map((f) => `${f.name}:${f.sensitive}`)])).toEqual([
        ["API", ["value:true"]],
        ["API_WITH_VALUE", ["value:true"]],
        ["NOTE", []],
        ["PW", ["value:true"]],
        ["TAGGED", ["account:false", "token:true"]],
        ["web-login", ["password:true", "username:false"]],
      ])
      expect(list[0]?.updatedAt).toBe("2026-01-02T03:04:05Z")
      expect(fake.log()).toHaveLength(1)
      assertNoLeaks("list", JSON.stringify(list))
    }).pipe(Effect.provide(providerFor(fake)))
  })

  it.effect(
    "S5: resolve takes sensitivity from the field type; NAME falls back to the primary secret",
    () => {
      const fake = fakeOp(seed())
      return Effect.gen(function* () {
        const provider = yield* SecretProvider
        const got = (r: string) =>
          Effect.map(provider.resolve(ref(r)), (x) => [Redacted.value(x.value), x.sensitive])
        expect(yield* got("web-login.username")).toEqual([values.user, false])
        expect(yield* got("web-login.password")).toEqual([values.pass, true])
        expect(yield* got("API")).toEqual([values.cred, true])
        expect(yield* got("API.credential")).toEqual([values.cred, true])
        expect(yield* got("API_WITH_VALUE")).toEqual([values.valueField, true])
        expect(yield* got("PW")).toEqual([values.pw, true])
        expect(yield* got("PW.password")).toEqual([values.pw, true])
        expect(yield* got("NOTE.email")).toEqual([values.mail, false])
        expect(yield* got("NOTE.otp")).toEqual([values.otp, true])
      }).pipe(Effect.provide(providerFor(fake)))
    },
  )

  it.effect("P5: fail closed: empty, missing, invalidly labelled and duplicate fields", () => {
    const fake = fakeOp(seed())
    return Effect.gen(function* () {
      const provider = yield* SecretProvider
      const tag = (r: string) => Effect.map(Effect.flip(provider.resolve(ref(r))), (e) => e._tag)
      expect(yield* tag("API.username")).toBe("FieldNotFound") // empty built-in
      expect(yield* tag("web-login")).toBe("FieldNotFound") // a login has no primary
      expect(yield* tag("NOTE")).toBe("FieldNotFound")
      expect(yield* tag("NOTE.dup")).toBe("SecretAmbiguous")
      expect(yield* tag("TAGGED.account")).toBe("FieldNotFound") // hints are not authoritative
      const errors = yield* Effect.flip(provider.resolve(ref("NOTE.dup")))
      assertNoLeaks("errors", `${errors.message}\n${JSON.stringify(errors)}`)
    }).pipe(Effect.provide(providerFor(fake)))
  })

  it.effect(
    "P5: fail closed: two items with one title list once but cannot be resolved or replaced",
    () => {
      const fake = fakeOp([
        { title: "TWICE", fields: { value: makeCanary() } },
        { title: "TWICE", fields: { value: makeCanary() } },
      ])
      return Effect.gen(function* () {
        const provider = yield* SecretProvider
        expect((yield* provider.list).map((m) => m.name)).toEqual(["TWICE"])
        expect(yield* provider.exists(secretName("TWICE"))).toBe(true)
        expect((yield* Effect.flip(provider.resolve(ref("TWICE"))))._tag).toBe("SecretAmbiguous")
        const put = provider.put(secretName("TWICE"), [pf("value", true, makeCanary())], {
          overwrite: true,
        })
        expect((yield* Effect.flip(put))._tag).toBe("SecretAmbiguous")
        expect(fake.log().some((r) => r.argv[1] === "edit" || r.argv[1] === "create")).toBe(false)
      }).pipe(Effect.provide(providerFor(fake)))
    },
  )

  it.effect("I6: overwrite keeps the item (same ID, new version) and the user's own tags", () => {
    const fake = fakeOp([
      {
        title: "KEEP",
        category: "PASSWORD",
        tags: ["work", "secrets/field/old/text"],
        fields: { password: makeCanary() },
      },
    ])
    const next = makeCanary("next")
    return Effect.gen(function* () {
      const provider = yield* SecretProvider
      const before = fake.state().vaults[0]?.items[0]
      yield* provider.put(secretName("KEEP"), [pf("value", true, next)], { overwrite: true })
      const after = fake.state().vaults[0]?.items[0]
      expect(after?.id).toBe(before?.id)
      expect(after?.version).toBe(2)
      expect(after?.category).toBe("PASSWORD")
      expect(after?.tags).toEqual(["work", "secrets/field/value/concealed"])
      // `value` took the PASSWORD item's built-in password field.
      expect(after?.fields.map((f) => [f.label, f.type])).toEqual([
        ["notesPlain", "STRING"],
        ["password", "CONCEALED"],
      ])
      expect(Redacted.value((yield* provider.resolve(ref("KEEP"))).value)).toBe(next)
    }).pipe(Effect.provide(providerFor(fake)))
  })

  it.effect("put: categories and field types by shape", () => {
    const fake = fakeOp([])
    return Effect.gen(function* () {
      const provider = yield* SecretProvider
      yield* provider.put(secretName("T"), [pf("value", true, makeCanary())], { overwrite: false })
      yield* provider.put(
        secretName("L"),
        [pf("username", false, makeCanary()), pf("password", true, makeCanary())],
        { overwrite: false },
      )
      yield* provider.put(
        secretName("G"),
        [pf("username", true, makeCanary()), pf("password", true, makeCanary())],
        { overwrite: false },
      )
      const items = new Map(fake.state().vaults[0]?.items.map((i) => [i.title, i]))
      const shape = (t: string) => {
        const i = items.get(t)
        return [
          i?.category,
          i?.fields.map((f) => `${f.id === f.label ? "builtin" : "custom"}:${f.label}:${f.type}`),
        ]
      }
      expect(shape("T")).toEqual([
        "API_CREDENTIAL",
        ["builtin:username:STRING", "builtin:notesPlain:STRING", "builtin:credential:CONCEALED"],
      ])
      expect(shape("L")).toEqual([
        "LOGIN",
        ["builtin:notesPlain:STRING", "builtin:username:STRING", "builtin:password:CONCEALED"],
      ])
      expect(shape("G")).toEqual([
        "SECURE_NOTE",
        ["builtin:notesPlain:STRING", "custom:username:CONCEALED", "custom:password:CONCEALED"],
      ])
      expect(items.get("G")?.tags).toEqual([
        "secrets/field/username/concealed",
        "secrets/field/password/concealed",
      ])
    }).pipe(Effect.provide(providerFor(fake)))
  })
})

describe("OnePassword provider: failures", () => {
  type Op = "list" | "exists" | "resolve" | "put" | "overwrite"
  const run = (op: Op) =>
    Effect.gen(function* () {
      const provider = yield* SecretProvider
      switch (op) {
        case "list":
          return yield* provider.list
        case "exists":
          return yield* provider.exists(secretName("A_KEY"))
        case "resolve":
          return yield* provider.resolve(ref("A_KEY"))
        case "put":
          return yield* provider.put(secretName("NEW"), [pf("value", true, makeCanary("leak"))], {
            overwrite: false,
          })
        case "overwrite":
          return yield* provider.put(secretName("A_KEY"), [pf("value", true, makeCanary("leak"))], {
            overwrite: true,
          })
      }
    })

  const failing = (mode: FailMode, on?: string) => {
    const fake = fakeOp([{ title: "A_KEY", fields: { value: makeCanary("leak") } }])
    fake.setFailMode(mode, on)
    return fake
  }

  const cases: Array<readonly [FailMode, string | undefined, Op, string]> = []
  for (const op of ["list", "exists", "resolve", "put", "overwrite"] as const) {
    cases.push(["not-signed-in", undefined, op, "not-signed-in"])
    for (const mode of ["stderr-leak", "malformed-json", "wrong-shape", "crash"] as const) {
      cases.push([mode, undefined, op, "failed"])
    }
  }
  // The value-returning and value-writing calls themselves.
  for (const mode of ["stderr-leak", "malformed-json", "wrong-shape", "crash"] as const) {
    cases.push([mode, "item get", "resolve", "failed"])
  }
  for (const mode of ["stderr-leak", "crash"] as const) {
    cases.push([mode, "item create", "put", "failed"])
    cases.push([mode, "item edit", "overwrite", "failed"])
  }

  it.effect.each(cases)(
    "S6: op failure %s (on %s) during %s is ProviderUnavailable(%s) with no op output",
    ([mode, on, op, reason]) => {
      const fake = failing(mode, on)
      return Effect.gen(function* () {
        const error = yield* Effect.flip(run(op))
        expect(error._tag).toBe("ProviderUnavailable")
        if (error._tag === "ProviderUnavailable") expect(error.reason).toBe(reason)
        assertNoLeaks(
          "provider error",
          `${String(error)}\n${JSON.stringify(error)}\n${error.message}\n${
            error instanceof Error ? (error.stack ?? "") : ""
          }`,
        )
        scanLog(fake)
      }).pipe(Effect.provide(providerFor(fake)))
    },
  )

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

  it("X3: declares every op variable (the whole OP_ prefix) for the child env denylist", () => {
    for (const name of [
      "OP_SERVICE_ACCOUNT_TOKEN",
      "OP_SESSION",
      "OP_SESSION_abc",
      "OP_CONNECT_TOKEN",
      "OP_ACCOUNT",
      "OP_FORMAT",
      "OP_RANDOM_TOKEN",
    ]) {
      expect(matchesEnvNamePattern(OP_RESERVED_ENV, name), name).toBe(true)
    }
    expect(matchesEnvNamePattern(OP_RESERVED_ENV, "XOP_SESSION")).toBe(false)
  })
})
