import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { NodeServices } from "@effect/platform-node"
import { afterAll, describe, expect, it } from "@effect/vitest"
import { Effect, Layer, Redacted, Result } from "effect"
import { makeCanary } from "../../../test/support/canary.ts"
import {
  type Category,
  type FailMode,
  type FakeItem,
  type FakeOp,
  isMetadataOnlyOpCall,
  type SeedItem,
  setupFakeOp,
  vaultOf,
  writeState,
} from "../../../test/support/fake-op/index.ts"
import { assertNoLeaks } from "../../../test/support/leak-scanner.ts"
import {
  type ContractSeedSecret,
  fieldName,
  NO_LINK,
  providerContract,
  secretName,
} from "../../../test/support/provider-contract.ts"
import { resolveOne, resolveShown } from "../../../test/support/resolve.ts"
import { CallBudget } from "../../domain/callBudget.ts"
import { matchesEnvNamePattern } from "../../domain/env.ts"
import type { LinkFailed, ProviderUnavailable } from "../../domain/errors.ts"
import { parseSecretRef, type SecretRef } from "../../domain/names.ts"
import type { LinkReference } from "../../domain/reference.ts"
import {
  type PutField,
  type PutLink,
  type ResolveExpectation,
  SecretProvider,
} from "../SecretProvider.ts"
import { OP_RESERVED_ENV } from "./env.ts"
import { categoryForShape, itemTemplate, linksFromTags, linkTag, tagsFor } from "./mapping.ts"
import * as OnePassword from "./OnePassword.ts"
import { parseOpReference } from "./reference.ts"
import { failedText, UNAVAILABLE_TEXT } from "./unavailable.ts"

const fakes: Array<FakeOp> = []
afterAll(() => {
  for (const f of fakes) f.cleanup()
})

/** Every `op` call but the version check. */
const itemLog = (fake: FakeOp) => fake.log().filter((r) => r.argv[0] === "item")

const fakeOp = (
  items: ReadonlyArray<SeedItem>,
  extra: Record<string, ReadonlyArray<SeedItem>> = {},
  access?: ReadonlyArray<string>,
) => {
  const fake = setupFakeOp({
    vaults: { Agents: items, ...extra },
    ...(access === undefined ? {} : { access }),
  })
  fakes.push(fake)
  return fake
}

const providerFor = (fake: FakeOp, vault = "Agents", linkVaults: ReadonlyArray<string> = []) =>
  OnePassword.layer({ vault, command: fake.opPath, linkVaults }).pipe(
    Layer.provide(NodeServices.layer),
  )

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

/** The item `title` in the fake's `Agents`. */
const itemIn = (fake: FakeOp, title: string): FakeItem => {
  const item = fake
    .state()
    .vaults.find((v) => v.name === "Agents")
    ?.items.find((i) => i.title === title)
  if (item === undefined) throw new Error("test setup: no such item")
  return item
}

/** What a prompt for the item `title` was built from (C4), written independently of `schema.ts`. */
const shownNow = (fake: FakeOp, title: string, link: string | null = null): ResolveExpectation => {
  const { id, version } = itemIn(fake, title)
  return { link: link as LinkReference | null, revision: `${id}.${version}` }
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
  setup: (seed, options) => {
    const targets = options?.linkTargets
    const fake = fakeOp(seed.map(seedItemFor), {
      // Same names in another vault: must never be seen or touched (P1).
      Private: [
        { title: "GITHUB_TOKEN", fields: { value: decoy, credential: decoy } },
        { title: "db-login", category: "LOGIN", fields: { username: decoy, password: decoy } },
        { title: "npm", category: "SECURE_NOTE", fields: { token: decoy } },
      ],
      ...(targets === undefined
        ? {}
        : {
            Linked: targets.map((t): SeedItem => ({
              title: t.key,
              category: "SECURE_NOTE",
              fields: [
                { label: "token", value: t.value, type: t.sensitive ? "CONCEALED" : "STRING" },
              ],
            })),
          }),
    })
    return {
      layer: providerFor(fake, "Agents", targets === undefined ? [] : ["Linked"]),
      probe: { calls: () => fake.log(), isMetadataOnly: (c) => isMetadataOnlyOpCall(c.argv) },
    }
  },
  links: { reference: (key) => `op://Linked/${key}/token`, notAllowed: "op://Private/npm/token" },
})

/** Run every provider operation once against `fake`. */
const exerciseAll = Effect.gen(function* () {
  const provider = yield* SecretProvider
  yield* provider.list
  yield* provider.exists(secretName("A_KEY"))
  yield* resolveShown(provider, ref("A_KEY"), NO_LINK)
  yield* provider.put(secretName("NEW"), [pf("value", true, makeCanary())], { overwrite: false })
  yield* provider.put(secretName("NEW"), [pf("value", true, makeCanary())], { overwrite: true })
})

describe("OnePassword provider: op invocations", () => {
  it.effect("P1: every op item call carries exactly one --vault <configured vault>", () => {
    const fake = fakeOp([{ title: "A_KEY", fields: { value: makeCanary() } }])
    return Effect.gen(function* () {
      yield* exerciseAll
      const itemCalls = itemLog(fake)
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
      expect(Redacted.value((yield* resolveShown(provider, ref("MINE"), NO_LINK)).value)).toBe(mine)
      const theirsId = fake.state().vaults.find((v) => v.name === "Private")?.items[0]?.id
      const e = yield* Effect.flip(
        resolveOne(provider, ref("THEIRS"), { link: null, revision: `${theirsId}.1` }),
      )
      expect(e._tag).toBe("SecretNotFound")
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
    "P3: positionals follow `--` and are op item IDs or `-`; no secret or field name is in argv",
    () => {
      const fake = fakeOp([{ title: "A_KEY", fields: { value: makeCanary() } }])
      return Effect.gen(function* () {
        yield* exerciseAll
        for (const rec of itemLog(fake)) {
          const dashdash = rec.argv.indexOf("--")
          const before = dashdash === -1 ? rec.argv : rec.argv.slice(0, dashdash)
          const after = dashdash === -1 ? [] : rec.argv.slice(dashdash + 1)
          if (rec.argv[1] === "list") expect(dashdash).toBe(-1)
          else {
            expect(after).toHaveLength(1)
            expect(after[0]).toMatch(rec.argv[1] === "create" ? /^-$/ : /^[a-z0-9]{26}$/)
          }
          // Items are addressed by ID and read whole. (A store's tags name fields.)
          expect(before).not.toContain("A_KEY")
          expect(before).not.toContain("NEW")
          if (rec.argv[1] === "get") expect(before.join(" ")).not.toContain("value")
        }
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
        yield* resolveShown(provider, ref("A_KEY"), NO_LINK)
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
      expect(itemLog(fake).map((r) => r.argv.slice(0, 2))).toEqual([
        ["item", "list"],
        ["item", "list"],
      ])
    }).pipe(Effect.provide(providerFor(fake)))
  })

  it.effect(
    "C2 S8: any number of fields of one item cost one `op item get`, and only those fields are returned",
    () => {
      const [username, password, other] = [makeCanary("u"), makeCanary("p"), makeCanary("other")]
      const fake = fakeOp([
        { title: "db", category: "LOGIN", fields: { username, password, other } },
        { title: "API", fields: { credential: makeCanary("api") } },
      ])
      return Effect.gen(function* () {
        const provider = yield* SecretProvider
        const db = shownNow(fake, "db")
        const fields = yield* provider.resolve([
          { ref: ref("db.password"), ...db },
          // Falls back to `credential`: still the same one call.
          { ref: ref("API"), ...shownNow(fake, "API") },
          { ref: ref("db.username"), ...db },
        ])
        expect(fields.map((f) => Redacted.value(f.value))).toEqual([
          password,
          itemIn(fake, "API").fields[0]?.value,
          username,
        ])
        expect(itemLog(fake).map((r) => r.argv)).toEqual(
          [itemIn(fake, "db"), itemIn(fake, "API")].map(({ id }) => [
            "item",
            "get",
            "--vault",
            "Agents",
            "--format",
            "json",
            "--reveal",
            "--",
            id,
          ]),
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
      expect(itemLog(fake)).toHaveLength(1)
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
          Effect.map(resolveShown(provider, ref(r), NO_LINK), (x) => [
            Redacted.value(x.value),
            x.sensitive,
          ])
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
      const tag = (r: string) =>
        Effect.map(Effect.flip(resolveShown(provider, ref(r), NO_LINK)), (e) => e._tag)
      expect(yield* tag("API.username")).toBe("FieldNotFound") // empty built-in
      expect(yield* tag("web-login")).toBe("FieldNotFound") // a login has no primary
      expect(yield* tag("NOTE")).toBe("FieldNotFound")
      expect(yield* tag("NOTE.dup")).toBe("SecretAmbiguous")
      expect(yield* tag("TAGGED.account")).toBe("FieldNotFound") // hints are not authoritative
      const errors = yield* Effect.flip(resolveShown(provider, ref("NOTE.dup"), NO_LINK))
      assertNoLeaks("errors", `${errors.message}\n${JSON.stringify(errors)}`)
    }).pipe(Effect.provide(providerFor(fake)))
  })

  it.effect(
    "P5: fail closed: two items with one title list once, as a duplicate no run can use, and cannot be replaced",
    () => {
      const fake = fakeOp([
        { title: "TWICE", fields: { value: makeCanary() } },
        { title: "TWICE", fields: { value: makeCanary() } },
      ])
      return Effect.gen(function* () {
        const provider = yield* SecretProvider
        const list = yield* provider.list
        expect(list.map((m) => [m.name, m.duplicate, m.revision])).toEqual([
          ["TWICE", true, undefined],
        ])
        expect(yield* provider.exists(secretName("TWICE"))).toBe(true)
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
      expect(Redacted.value((yield* resolveShown(provider, ref("KEEP"), NO_LINK)).value)).toBe(next)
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
  const run = (op: Op, fake: FakeOp) =>
    Effect.gen(function* () {
      const provider = yield* SecretProvider
      switch (op) {
        case "list":
          return yield* provider.list
        case "exists":
          return yield* provider.exists(secretName("A_KEY"))
        case "resolve":
          return yield* resolveOne(provider, ref("A_KEY"), shownNow(fake, "A_KEY"))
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

  const reasons: Record<Exclude<FailMode, "killed">, ProviderUnavailable["reason"]> = {
    "no-account": "not-signed-in",
    "not-signed-in": "not-signed-in",
    "app-unreachable": "app-unreachable",
    "not-approved": "not-approved",
    "bad-token": "invalid-token",
    "stderr-leak": "failed",
    "malformed-json": "unexpected-output",
    "wrong-shape": "unexpected-output",
    crash: "failed",
  }
  const cases: Array<readonly [FailMode, string, Op, string]> = []
  for (const [mode, reason] of Object.entries(reasons) as Array<[FailMode, string]>) {
    cases.push([mode, "item list", "list", reason])
    // The value-returning call itself, and those that write.
    cases.push([mode, "item get", "resolve", reason])
    if (reason === "unexpected-output") continue
    cases.push([mode, "item create", "put", reason])
    cases.push([mode, "item edit", "overwrite", reason])
  }
  cases.push(["killed", "item list", "put", "failed"], ["killed", "item get", "resolve", "failed"])
  cases.push(["killed", "item create", "put", "unconfirmed"])
  cases.push(["killed", "item edit", "overwrite", "unconfirmed"])
  for (const op of ["exists", "put", "overwrite"] as const) {
    cases.push(["stderr-leak", "item list", op, "failed"])
    cases.push(["wrong-shape", "item list", op, "unexpected-output"])
  }

  it.effect.each(cases)(
    "S6: op failure %s (on %s) during %s is ProviderUnavailable(%s) with no op output",
    ([mode, on, op, reason]) => {
      const fake = failing(mode, on)
      return Effect.gen(function* () {
        const error = yield* Effect.flip(run(op, fake))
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

  it("every text for 1Password being unavailable is in the troubleshooting page, word for word", () => {
    const flat = (text: string) => text.replace(/\s+/g, " ")
    const page = flat(
      readFileSync(
        new URL("../../../docs/src/content/docs/reference/troubleshooting.md", import.meta.url),
        "utf8",
      ),
    )
    const texts = [...Object.values(UNAVAILABLE_TEXT), failedText(undefined), failedText(1)]
    for (const text of texts) expect(page).toContain(text)
  })

  it.effect(
    "P1 P5: the vault named in another letter case, or by its ID, is the same vault: its secrets are listed and read, and none is stored twice",
    () => {
      const value = makeCanary()
      const fake = fakeOp([{ title: "A_KEY", fields: { value } }])
      const id = fake.state().vaults.find((v) => v.name === "Agents")?.id as string
      return Effect.forEach(["agents", "AGENTS", id], (vault) =>
        Effect.gen(function* () {
          const provider = yield* SecretProvider
          expect((yield* provider.list).map((m) => m.name)).toEqual(["A_KEY"])
          const read = yield* resolveShown(provider, ref("A_KEY"), NO_LINK)
          expect(Redacted.value(read.value)).toBe(value)
          const e = yield* Effect.flip(
            provider.put(secretName("A_KEY"), [pf("value", true, makeCanary())], {
              overwrite: false,
            }),
          )
          expect(e._tag).toBe("SecretAlreadyExists")
        }).pipe(Effect.provide(providerFor(fake, vault))),
      ).pipe(
        Effect.andThen(
          Effect.sync(() => {
            const agents = fake.state().vaults.find((v) => v.name === "Agents")
            expect(agents?.items.map((i) => i.title)).toEqual(["A_KEY"])
          }),
        ),
      )
    },
  )

  it.effect("fails closed when the vault does not exist", () => {
    const fake = fakeOp([])
    return Effect.gen(function* () {
      const error = yield* Effect.flip((yield* SecretProvider).list)
      expect(error._tag === "ProviderUnavailable" && error.reason).toBe("vault-not-found")
    }).pipe(Effect.provide(providerFor(fake, "Nope")))
  })

  it.effect.each([
    "2.32.0",
    "1.99.9",
    "2.33.0-beta.02",
    "",
    "op 2.44.0",
    "2.44",
    "2.44.0; 1.0.0",
    "99999.0.0",
  ])(
    "I6 L1: an op that says %j for its version is not used: nothing is listed, read or stored",
    (version) => {
      const fake = setupFakeOp({
        version,
        vaults: { Agents: [{ title: "A_KEY", fields: { value: makeCanary() } }] },
      })
      fakes.push(fake)
      return Effect.gen(function* () {
        for (const op of ["list", "exists", "resolve", "put", "overwrite"] as const) {
          const error = yield* Effect.flip(run(op, fake))
          expect(error._tag === "ProviderUnavailable" && error.reason).toBe("too-old")
          expect(error.message).toContain("2.33.0 or newer")
        }
        expect(itemLog(fake)).toEqual([])
      }).pipe(Effect.provide(providerFor(fake)))
    },
  )

  it.effect("I6 L1: op is asked for its version once, before its first call", () => {
    const fake = fakeOp([{ title: "A_KEY", fields: { value: makeCanary() } }])
    return Effect.gen(function* () {
      yield* exerciseAll
      const asked = fake.log().map((r) => r.argv.join(" ") === "--version")
      expect(asked.indexOf(true)).toBe(0)
      expect(asked.lastIndexOf(true)).toBe(0)
    }).pipe(Effect.provide(providerFor(fake)))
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

// Each test spawns the fake `op` (node) ten to twenty times.
describe("OnePassword provider: links", { timeout: 30_000 }, () => {
  const hex = (text: string) => Buffer.from(text, "utf8").toString("hex")
  /** A link tag's payload: the hex's length, `x`, the hex (written independently of `mapping.ts`). */
  const payload = (h: string) => `${h.length}x${h}`
  const linkTagOf = (field: string, reference: string) =>
    `secrets/link/${field}/${payload(hex(reference))}`
  const expectRef = (reference: string): ResolveExpectation => ({
    link: reference as LinkReference,
  })
  const pl = (name: string, reference: string): PutLink => ({
    name: fieldName(name),
    reference: reference as LinkReference,
  })
  const linkedProvider = (fake: FakeOp, linkVaults: ReadonlyArray<string> = ["Linked"]) =>
    providerFor(fake, "Agents", linkVaults)
  const NO_REFERENCE = /op:\/\/|Linked|Private|SECRETS_VAULT/
  /** L3: an error names the secret and field only. */
  const checkError = (error: { readonly message: string }) => {
    expect(error.message).not.toMatch(NO_REFERENCE)
    assertNoLeaks("link error", `${error.message}\n${JSON.stringify(error)}`)
  }
  const linkFailure = (error: { readonly _tag: string }) =>
    error._tag === "LinkFailed" ? (error as LinkFailed).reason : error._tag

  const target = makeCanary("target")
  const targets = (): ReadonlyArray<SeedItem> => [
    { title: "one", category: "SECURE_NOTE", fields: { token: target } },
  ]

  it.effect(
    "P1: link calls name only the configured vault or the allowed link vault, and every write goes to the configured vault",
    () => {
      const fake = fakeOp([], { Linked: targets(), Private: targets() })
      return Effect.gen(function* () {
        const provider = yield* SecretProvider
        yield* provider.put(secretName("L"), [], {
          overwrite: false,
          links: [pl("value", "op://Linked/one/token")],
        })
        yield* resolveShown(provider, ref("L"), expectRef("op://Linked/one/token"))
        yield* provider.put(secretName("L"), [pf("value", true, makeCanary())], {
          overwrite: true,
        })
        const calls = itemLog(fake)
        for (const rec of calls) {
          const vault = vaultOf(rec.argv)
          expect(["Agents", "Linked"], rec.argv.join(" ")).toContain(vault)
          if (vault === "Linked") expect(["list", "get"]).toContain(rec.argv[1])
          if (rec.argv[1] === "create" || rec.argv[1] === "edit") expect(vault).toBe("Agents")
        }
        expect(calls.some((r) => vaultOf(r.argv) === "Linked")).toBe(true)
        scanLog(fake)
      }).pipe(Effect.provide(linkedProvider(fake)))
    },
  )

  it.effect(
    "P3 L4: of a link only its vault reaches argv; the positional is the target's ID",
    () => {
      const v = makeCanary("sectioned")
      const fake = fakeOp(
        [
          {
            title: "S",
            tags: [linkTagOf("value", "op://Linked/My Item.v2/Sec 1/api key.v1")],
            fields: {},
          },
        ],
        {
          Linked: [
            {
              title: "My Item.v2",
              category: "SECURE_NOTE",
              fields: [
                { label: "api key.v1", value: v, section: "Sec 1" },
                { label: "api key.v1", value: makeCanary(), section: "Other" },
              ],
            },
          ],
        },
      )
      return Effect.gen(function* () {
        const r = yield* resolveShown(
          yield* SecretProvider,
          ref("S"),
          expectRef("op://Linked/My Item.v2/Sec 1/api key.v1"),
        )
        expect([Redacted.value(r.value), r.sensitive]).toEqual([v, true])
        const id = fake.state().vaults.find((x) => x.name === "Linked")?.items[0]?.id
        const get = fake.log().filter((x) => x.argv[1] === "get")
        expect(get.map((x) => x.argv)).toEqual([
          ["item", "get", "--vault", "Linked", "--format", "json", "--reveal", "--", id],
        ])
        for (const rec of fake.log()) {
          const joined = rec.argv.join("\u0000")
          expect(joined).not.toContain("My Item")
          expect(joined).not.toContain("Sec 1")
          expect(joined).not.toContain("api key")
          expect(joined).not.toContain("op://")
        }
      }).pipe(Effect.provide(linkedProvider(fake)))
    },
  )

  it.effect(
    "S8 C2: storing a link makes only metadata-only calls before the write; resolving it reads its target only",
    () => {
      const fake = fakeOp([], { Linked: targets() })
      return Effect.gen(function* () {
        const provider = yield* SecretProvider
        yield* provider.put(secretName("L"), [], {
          overwrite: false,
          links: [pl("value", "op://Linked/one/token")],
        })
        const shape = () => itemLog(fake).map((r) => [r.argv[1], vaultOf(r.argv)])
        expect(shape()).toEqual([
          ["list", "Agents"],
          ["list", "Linked"],
          ["create", "Agents"],
        ])
        const created = itemLog(fake)[2]
        // A link-only secret is a Secure Note with no stored fields.
        expect(JSON.parse(created?.stdin ?? "")).toEqual({
          title: "L",
          category: "SECURE_NOTE",
          fields: [],
        })
        const before = itemLog(fake).length
        const r = yield* resolveOne(
          provider,
          ref("L"),
          shownNow(fake, "L", "op://Linked/one/token"),
        )
        expect(Redacted.value(r.value)).toBe(target)
        expect(
          itemLog(fake)
            .slice(before)
            .map((x) => [x.argv[1], vaultOf(x.argv), isMetadataOnlyOpCall(x.argv)]),
        ).toEqual([
          ["list", "Agents", true],
          ["list", "Linked", true],
          ["get", "Linked", false],
        ])
        const item = fake.state().vaults.find((x) => x.name === "Agents")?.items[0]
        expect(item?.category).toBe("SECURE_NOTE")
        expect(item?.tags).toEqual([linkTagOf("value", "op://Linked/one/token")])
      }).pipe(Effect.provide(linkedProvider(fake)))
    },
  )

  it.effect(
    "L4: references outside the allowlist or into the configured vault are refused at put and invalid when read back",
    () => {
      const fake = fakeOp(
        [
          {
            title: "PLANTED",
            tags: [
              linkTagOf("private", "op://Private/one/token"),
              linkTagOf("agents", "op://Agents/one/token"),
              linkTagOf("agents_lower", "op://agents/one/token"),
              linkTagOf("ok", "op://Linked/one/token"),
            ],
            fields: { private: makeCanary(), ok: makeCanary() },
          },
          { title: "one", fields: { token: makeCanary() } },
        ],
        { Linked: targets(), Private: targets() },
      )
      return Effect.gen(function* () {
        const provider = yield* SecretProvider
        for (const reference of ["op://Private/one/token", "op://Agents/one/token"]) {
          const e = yield* Effect.flip(
            provider.put(secretName("NEW"), [], {
              overwrite: false,
              links: [pl("value", reference)],
            }),
          )
          expect(e._tag).toBe("InvalidInput")
          checkError(e)
        }
        const listed = (yield* provider.list).find((m) => m.name === "PLANTED")
        expect(listed?.fields.map((f) => [f.name, f.sensitive, f.link])).toEqual([
          ["agents", true, { invalid: true }],
          ["agents_lower", true, { invalid: true }],
          ["ok", true, { reference: "op://Linked/one/token" }],
          ["private", true, { invalid: true }],
        ])
        for (const [field, reference] of [
          ["private", "op://Private/one/token"],
          ["agents", "op://Agents/one/token"],
        ] as const) {
          const e = yield* Effect.flip(
            resolveShown(provider, ref(`PLANTED.${field}`), expectRef(reference)),
          )
          expect(linkFailure(e)).toBe("not-allowed")
          checkError(e)
        }
        // A link wins over a stored field of the same name: never read.
        expect(
          Redacted.value(
            (yield* resolveShown(provider, ref("PLANTED.ok"), expectRef("op://Linked/one/token")))
              .value,
          ),
        ).toBe(target)
        expect(fake.log().some((r) => vaultOf(r.argv) === "Private")).toBe(false)
        expect(
          fake
            .log()
            .filter((r) => r.argv[1] === "get")
            .map((r) => vaultOf(r.argv)),
        ).toEqual(["Linked"])
      }).pipe(Effect.provide(linkedProvider(fake)))
    },
  )

  it.effect(
    "L4: with no link vault configured, linking is off and every link tag is invalid",
    () => {
      const fake = fakeOp(
        [{ title: "P", tags: [linkTagOf("value", "op://Linked/one/token")], fields: {} }],
        {
          Linked: targets(),
        },
      )
      return Effect.gen(function* () {
        const provider = yield* SecretProvider
        expect(provider.references).toBeUndefined()
        expect((yield* provider.list)[0]?.fields.map((f) => f.link)).toEqual([{ invalid: true }])
        const e = yield* Effect.flip(
          resolveShown(provider, ref("P"), expectRef("op://Linked/one/token")),
        )
        expect(linkFailure(e)).toBe("not-allowed")
        expect(fake.log().some((r) => vaultOf(r.argv) === "Linked")).toBe(false)
      }).pipe(Effect.provide(linkedProvider(fake, [])))
    },
  )

  it.effect("L4: the configured vault reached through its ID is never a link target", () => {
    const fake = fakeOp([{ title: "one", fields: { token: makeCanary() } }])
    const agentsId = fake.state().vaults.find((v) => v.name === "Agents")?.id ?? ""
    return Effect.gen(function* () {
      const provider = yield* SecretProvider
      const e = yield* Effect.flip(
        provider.put(secretName("NEW"), [], {
          overwrite: false,
          links: [pl("value", `op://${agentsId}/one/token`)],
        }),
      )
      expect(linkFailure(e)).toBe("not-allowed")
      checkError(e)
      expect(fake.log().some((r) => r.argv[1] === "create" || r.argv[1] === "get")).toBe(false)
    }).pipe(Effect.provide(linkedProvider(fake, [agentsId])))
  })

  it.effect(
    "L4: a link's vault that fails says so as the store does, unless it is out of reach",
    () => {
      const fake = fakeOp(
        [{ title: "P", tags: [linkTagOf("value", "op://Linked/one/token")], fields: {} }],
        { Linked: targets() },
      )
      return Effect.gen(function* () {
        const provider = yield* SecretProvider
        const shown = shownNow(fake, "P", "op://Linked/one/token")
        const outcome = Effect.map(Effect.flip(resolveOne(provider, ref("P"), shown)), (e) =>
          e._tag === "ProviderUnavailable" || e._tag === "LinkFailed" ? e.reason : e._tag,
        )
        for (const [mode, expected] of [
          ["bad-token", "invalid-token"],
          ["not-approved", "not-approved"],
          ["crash", "unreachable"],
        ] as const) {
          fake.setFailMode(mode, "item get")
          expect(yield* outcome).toBe(expected)
        }
      }).pipe(Effect.provide(linkedProvider(fake)))
    },
  )

  it.effect(
    "L4: a link vault out of reach fails as unreachable, never with the SECRETS_VAULT text, and stores nothing",
    () => {
      const fake = fakeOp(
        [{ title: "P", tags: [linkTagOf("value", "op://Linked/one/token")], fields: {} }],
        { Linked: targets() },
        ["Agents"],
      )
      return Effect.gen(function* () {
        const provider = yield* SecretProvider
        const e = yield* Effect.flip(
          resolveShown(provider, ref("P"), expectRef("op://Linked/one/token")),
        )
        expect(linkFailure(e)).toBe("unreachable")
        checkError(e)
        const w = yield* Effect.flip(
          provider.put(secretName("NEW"), [], {
            overwrite: false,
            links: [pl("value", "op://Linked/one/token")],
          }),
        )
        expect(linkFailure(w)).toBe("unreachable")
        checkError(w)
        expect(fake.log().some((r) => r.argv[1] === "create" || r.argv[1] === "get")).toBe(false)
      }).pipe(Effect.provide(linkedProvider(fake)))
    },
  )

  it.effect(
    "L4 P5: missing or ambiguous items and fields, empty and OTP fields fail closed with fixed text",
    () => {
      const cases = {
        missing: ["op://Linked/nope/token", "item-not-found"],
        dupitem: ["op://Linked/dup/token", "item-ambiguous"],
        nofield: ["op://Linked/many/nope", "field-not-found"],
        dupfield: ["op://Linked/many/dup", "field-ambiguous"],
        otp: ["op://Linked/many/otp", "unsupported-field"],
        empty: ["op://Linked/many/empty", "field-not-found"],
        nosection: ["op://Linked/many/Nope/token", "field-not-found"],
      } as const
      const fake = fakeOp(
        [
          {
            title: "CASES",
            tags: Object.entries(cases).map(([f, [reference]]) => linkTagOf(f, reference)),
            fields: {},
          },
        ],
        {
          Linked: [
            { title: "dup", fields: { token: makeCanary() } },
            { title: "dup", fields: { token: makeCanary() } },
            {
              title: "many",
              category: "SECURE_NOTE",
              fields: [
                { label: "token", value: makeCanary() },
                { label: "dup", value: makeCanary() },
                { label: "dup", value: makeCanary(), section: "Other" },
                { label: "otp", value: makeCanary(), type: "OTP" },
                { label: "empty", value: "" },
              ],
            },
          ],
        },
      )
      return Effect.gen(function* () {
        const provider = yield* SecretProvider
        for (const [field, [reference, reason]] of Object.entries(cases)) {
          const e = yield* Effect.flip(
            resolveShown(provider, ref(`CASES.${field}`), expectRef(reference)),
          )
          expect(linkFailure(e), field).toBe(reason)
          expect(e.message).toContain(`CASES field ${field}`)
          checkError(e)
        }
        for (const reference of ["op://Linked/nope/token", "op://Linked/dup/token"]) {
          const e = yield* Effect.flip(
            provider.put(secretName("NEW"), [], {
              overwrite: false,
              links: [pl("value", reference)],
            }),
          )
          expect(e._tag).toBe("LinkFailed")
          checkError(e)
        }
        // An item is also found by its ID.
        const manyId = fake.state().vaults.find((v) => v.name === "Linked")?.items[2]?.id ?? ""
        yield* provider.put(secretName("BYID"), [], {
          overwrite: false,
          links: [pl("value", `op://Linked/${manyId}/token`)],
        })
        const r = yield* resolveShown(
          provider,
          ref("BYID"),
          expectRef(`op://Linked/${manyId}/token`),
        )
        expect(r.sensitive).toBe(true)
      }).pipe(Effect.provide(linkedProvider(fake)))
    },
  )

  it.effect("L4: a target that is itself a link is never followed (one hop)", () => {
    const fake = fakeOp(
      [{ title: "P", tags: [linkTagOf("value", "op://Linked/hop/token")], fields: {} }],
      {
        Linked: [
          ...targets(),
          {
            title: "hop",
            tags: [linkTagOf("token", "op://Linked/one/token")],
            fields: { token: makeCanary() },
          },
        ],
      },
    )
    return Effect.gen(function* () {
      const provider = yield* SecretProvider
      const e = yield* Effect.flip(
        resolveShown(provider, ref("P"), expectRef("op://Linked/hop/token")),
      )
      expect(linkFailure(e)).toBe("chain")
      checkError(e)
      const w = yield* Effect.flip(
        provider.put(secretName("NEW"), [], {
          overwrite: false,
          links: [pl("value", "op://Linked/hop/token")],
        }),
      )
      expect(linkFailure(w)).toBe("chain")
      expect(fake.log().some((r) => !isMetadataOnlyOpCall(r.argv))).toBe(false)
    }).pipe(Effect.provide(linkedProvider(fake)))
  })

  it("L3: a link tag cut short anywhere is never a link, least of all the shorter reference it still spells", () => {
    const policy = { configuredVault: "Agents", linkVaults: ["Linked"] }
    const parse = (text: string) => parseOpReference(text, policy)
    // Every prefix of the long reference's hex that ends on a byte spells a
    // valid shorter reference somewhere ("op://Linked/one/token", ...).
    const long = "op://Linked/one/token_with_a_long_name"
    const full = linkTag({ name: fieldName("token"), reference: long as LinkReference })
    expect(linksFromTags([full], parse).get(fieldName("token"))).toMatchObject({ _tag: "link" })
    let shorterValid = 0
    for (let cut = 1; cut < full.length; cut++) {
      const tag = full.slice(0, cut)
      const hexAt = tag.indexOf("x", "secrets/link/token/".length)
      if (hexAt > 0 && (tag.length - hexAt - 1) % 2 === 0) {
        const spelled = Buffer.from(tag.slice(hexAt + 1), "hex").toString("utf8")
        if (Result.isSuccess(parse(spelled))) shorterValid++
      }
      const link = linksFromTags([tag], parse).get(fieldName("token"))
      expect(link === undefined || link._tag === "invalid", tag).toBe(true)
    }
    // The cuts did include tags whose remaining hex is a valid reference.
    expect(shorterValid).toBeGreaterThan(0)
  })

  it.effect(
    "L3: hostile link tags are listed invalid and refused before any call on the link vault",
    () => {
      const good = "op://Linked/one/token"
      const hostile: Record<string, ReadonlyArray<string>> = {
        nothex: ["secrets/link/nothex/2xzz"],
        upper: [`secrets/link/upper/${payload(hex(good).toUpperCase())}`],
        odd: [`secrets/link/odd/${payload(hex(good).slice(1))}`],
        toolong: [`secrets/link/toolong/${payload("61".repeat(201))}`],
        nolength: [`secrets/link/nolength/${hex(good)}`],
        shortlength: [`secrets/link/shortlength/${hex(good).length - 2}x${hex(good)}`],
        zerolength: [`secrets/link/zerolength/0${payload(hex(good))}`],
        truncated: [linkTagOf("truncated", `${good}2`).slice(0, -2)],
        doubled: [linkTagOf("doubled", "op://Linked/one  two/token")],
        query: [linkTagOf("query", `${good}?attribute=otp`)],
        hinted: [linkTagOf("hinted", good), "secrets/field/hinted/concealed"],
        twice: [linkTagOf("twice", good), linkTagOf("twice", "op://Linked/one/other")],
        spaced: [linkTagOf("spaced", ` ${good}`)],
        upperscheme: [linkTagOf("upperscheme", "OP://Linked/one/token")],
        badutf: ["secrets/link/badutf/2xc3"],
        bidi: [linkTagOf("bidi", "op://Linked/one/tok\u202Een")],
        extra: [`${linkTagOf("extra", good)}/x`],
        empty: ["secrets/link/empty/"],
      }
      const fake = fakeOp(
        [
          {
            title: "HOSTILE",
            tags: [...Object.values(hostile).flat(), "secrets/link/Bad-Field/00"],
            fields: { query: makeCanary() },
          },
        ],
        { Linked: targets() },
      )
      return Effect.gen(function* () {
        const provider = yield* SecretProvider
        const listed = (yield* provider.list)[0]
        expect(listed?.fields.map((f) => f.name)).toEqual(Object.keys(hostile).sort())
        for (const f of listed?.fields ?? []) {
          expect([f.name, f.sensitive, f.link]).toEqual([f.name, true, { invalid: true }])
        }
        for (const field of Object.keys(hostile)) {
          const e = yield* Effect.flip(
            resolveShown(provider, ref(`HOSTILE.${field}`), expectRef(good)),
          )
          expect(linkFailure(e), field).toBe("invalid")
          checkError(e)
        }
        expect(
          itemLog(fake).every((r) => r.argv[1] === "list" && vaultOf(r.argv) === "Agents"),
        ).toBe(true)
      }).pipe(Effect.provide(linkedProvider(fake)))
    },
  )

  it.effect("I6 L4: an overwrite drops the old link and hint tags and keeps the user's own", () => {
    const fake = fakeOp(
      [
        {
          title: "KEEP",
          category: "PASSWORD",
          tags: [
            "work",
            linkTagOf("value", "op://Linked/one/token"),
            "secrets/field/old/text",
            linkTagOf("stale", "op://Linked/one/token"),
          ],
          fields: { password: makeCanary() },
        },
      ],
      { Linked: targets() },
    )
    const typed = makeCanary("typed")
    return Effect.gen(function* () {
      const provider = yield* SecretProvider
      yield* provider.put(secretName("KEEP"), [pf("value", true, typed)], { overwrite: true })
      const tags = () => fake.state().vaults.find((v) => v.name === "Agents")?.items[0]?.tags
      expect(tags()).toEqual(["work", "secrets/field/value/concealed"])
      expect(Redacted.value((yield* resolveShown(provider, ref("KEEP"), NO_LINK)).value)).toBe(
        typed,
      )
      yield* provider.put(secretName("KEEP"), [pf("user", false, makeCanary())], {
        overwrite: true,
        links: [pl("value", "op://Linked/one/token")],
      })
      expect(tags()).toEqual([
        "work",
        "secrets/field/user/text",
        linkTagOf("value", "op://Linked/one/token"),
      ])
    }).pipe(Effect.provide(linkedProvider(fake)))
  })

  it.effect(
    "L3: a link of the longest reference round-trips through a tag of about 420 characters",
    () => {
      const item = `i${"x".repeat(99)}`
      const field = `f${"y".repeat(200 - "op://Linked/".length - item.length - 2)}`
      const reference = `op://Linked/${item}/${field}`
      const v = makeCanary("long")
      const fake = fakeOp([], { Linked: [{ title: item, fields: [{ label: field, value: v }] }] })
      return Effect.gen(function* () {
        expect(reference.length).toBe(200)
        const provider = yield* SecretProvider
        yield* provider.put(secretName("LONG"), [], {
          overwrite: false,
          links: [pl("value", reference)],
        })
        const tag = fake.state().vaults.find((x) => x.name === "Agents")?.items[0]?.tags?.[0] ?? ""
        expect(tag.length).toBeGreaterThan(410)
        expect(tag).toBe(linkTagOf("value", reference))
        expect((yield* provider.list)[0]?.fields[0]?.link).toEqual({ reference })
        expect(
          Redacted.value((yield* resolveShown(provider, ref("LONG"), expectRef(reference))).value),
        ).toBe(v)
      }).pipe(Effect.provide(linkedProvider(fake)))
    },
  )

  it.effect.each([
    ["the configured vault", ["Agents"]],
    ["the configured vault in another case", ["agents"]],
    ["an invalid name", ["-x"]],
    ["a name a reference cannot hold", ["My Vault (old)"]],
    ["a duplicate", ["Linked", "Linked"]],
    ["more than 16 vaults", Array.from({ length: 17 }, (_, i) => `V${i}`)],
  ] as const)("L4: refuses to start with a link vault list holding %s", ([, linkVaults]) =>
    Effect.gen(function* () {
      const error = yield* Effect.flip(
        Layer.build(OnePassword.layer({ vault: "Agents", command: "op", linkVaults })).pipe(
          Effect.scoped,
        ),
      )
      expect(error._tag).toBe("ProviderUnavailable")
      expect(error.message).not.toContain("SECRETS_VAULT ")
    }).pipe(Effect.provide(NodeServices.layer)),
  )
})

// Something happens to the item between the listing a prompt was built from
// and the call that reads it.
describe("OnePassword provider: what was approved", { timeout: 30_000 }, () => {
  const setItems = (fake: FakeOp, change: (items: ReadonlyArray<FakeItem>) => Array<FakeItem>) => {
    const state = fake.state()
    writeState(fake.statePath, {
      ...state,
      vaults: state.vaults.map((v) => (v.name === "Agents" ? { ...v, items: change(v.items) } : v)),
    })
  }
  const linkTo = (reference: string) => {
    const hex = Buffer.from(reference, "utf8").toString("hex")
    return `secrets/link/value/${hex.length}x${hex}`
  }
  const one = "op://Linked/one/token"
  const two = "op://Linked/two/token"
  const NEW_ID = "abcdefghijklmnopqrstuvwxyz"

  const changes: ReadonlyArray<
    readonly [string, (item: FakeItem) => ReadonlyArray<FakeItem>, string]
  > = [
    ["edited", (i) => [{ ...i, version: i.version + 1 }], "SecretChanged"],
    // Its version says nothing here, so each is caught by what it changes.
    ["renamed", (i) => [{ ...i, title: "OTHER" }], "SecretChanged"],
    ["made a link", (i) => [{ ...i, tags: [linkTo(one)] }], "SecretChanged"],
    ["deleted", () => [], "SecretNotFound"],
    ["archived", (i) => [{ ...i, archived: true }], "SecretNotFound"],
    ["replaced by another of its name", (i) => [{ ...i, id: NEW_ID }], "SecretNotFound"],
  ]
  it.effect.each(changes)("C4: an item %s after the prompt is not used", ([, change, tag]) => {
    const fake = fakeOp([{ title: "A_KEY", fields: { value: makeCanary() } }])
    return Effect.gen(function* () {
      const provider = yield* SecretProvider
      const shown = shownNow(fake, "A_KEY")
      expect((yield* resolveOne(provider, ref("A_KEY"), shown)).sensitive).toBe(true)
      setItems(fake, ([item]) => [...change(item as FakeItem)])
      const error = yield* Effect.flip(resolveOne(provider, ref("A_KEY"), shown))
      expect(error._tag).toBe(tag)
      assertNoLeaks("error", `${error.message}\n${JSON.stringify(error)}`)
    }).pipe(Effect.provide(providerFor(fake, "Agents", ["Linked"])))
  })

  const linkChanges: typeof changes = [
    ["edited", (i) => [{ ...i, version: i.version + 1 }], "SecretChanged"],
    ["renamed", (i) => [{ ...i, title: "OTHER" }], "SecretChanged"],
    ["linked elsewhere", (i) => [{ ...i, tags: [linkTo(two)] }], "SecretChanged"],
    ["made a value", (i) => [{ ...i, tags: [] }], "SecretChanged"],
    ["deleted", () => [], "SecretNotFound"],
    ["replaced by another of its name", (i) => [{ ...i, id: NEW_ID }], "SecretNotFound"],
  ]
  it.effect.each(linkChanges)(
    "C4 S8: a link %s after the prompt is not followed, and no value is read",
    ([, change, tag]) => {
      const fake = fakeOp([{ title: "L", tags: [linkTo(one)], fields: {} }], {
        Linked: ["one", "two"].map((title) => ({ title, fields: { token: makeCanary() } })),
      })
      return Effect.gen(function* () {
        const provider = yield* SecretProvider
        const shown = shownNow(fake, "L", one)
        setItems(fake, ([item]) => [...change(item as FakeItem)])
        const error = yield* Effect.flip(resolveOne(provider, ref("L"), shown))
        expect(error._tag).toBe(tag)
        expect(itemLog(fake).map((r) => [r.argv[1], vaultOf(r.argv)])).toEqual([["list", "Agents"]])
      }).pipe(Effect.provide(providerFor(fake, "Agents", ["Linked"])))
    },
  )

  it.effect(
    "C2 S8: links of one request cost one listing per vault and one `op item get` per target, after every check",
    () => {
      const values = [makeCanary("user"), makeCanary("pass"), makeCanary("two"), makeCanary("own")]
      const [user, pass, second, own] = values as [string, string, string, string]
      const tags = Object.entries({
        user: "op://Linked/one/user",
        pass: "op://Linked/one/pass",
        second: two,
        gone: "op://Linked/none/token",
      }).map(([field, reference]) => linkTo(reference).replace("/value/", `/${field}/`))
      const fake = fakeOp([{ title: "L", tags, fields: { own } }], {
        Linked: [
          { title: "one", fields: { user, pass } },
          { title: "two", fields: { token: second } },
        ],
      })
      return Effect.gen(function* () {
        const provider = yield* SecretProvider
        const request = (field: string, link: string | null) => ({
          ref: ref(`L.${field}`),
          ...shownNow(fake, "L", link),
        })
        const requests = [
          request("user", "op://Linked/one/user"),
          request("own", null),
          request("second", two),
          request("pass", "op://Linked/one/pass"),
        ]
        const fields = yield* provider.resolve(requests)
        expect(fields.map((f) => Redacted.value(f.value))).toEqual([user, own, second, pass])
        const calls = () => itemLog(fake).map((r) => [r.argv[1], vaultOf(r.argv)])
        const checks = [
          ["list", "Agents"],
          ["list", "Linked"],
        ]
        expect(calls()).toEqual([
          ...checks,
          ["get", "Linked"],
          ["get", "Agents"],
          ["get", "Linked"],
        ])
        // One link that cannot be followed, and nothing is read for the others.
        const before = itemLog(fake).length
        const error = yield* Effect.flip(
          provider.resolve([...requests, request("gone", "op://Linked/none/token")]),
        )
        expect(error._tag).toBe("LinkFailed")
        expect(calls().slice(before)).toEqual(checks)
      }).pipe(Effect.provide(providerFor(fake, "Agents", ["Linked"])))
    },
  )
})

// A scripted `op` printing JSON the fake `op` never would.
describe("OnePassword provider: output the fake op never prints", { timeout: 30_000 }, () => {
  const dir = mkdtempSync(join(tmpdir(), "secrets-op-scripted-"))
  afterAll(() => rmSync(dir, { recursive: true, force: true }))
  let n = 0
  const ID = "abcdefghijklmnopqrstuvwxyz"
  const ID2 = "zyxwvutsrqponmlkjihgfedcba"
  const sh = (v: unknown) => `printf '%s' '${JSON.stringify(v).replaceAll("'", "'\\''")}'`

  /** An `op` that lists the one item of `Agents` and of `Linked`, and gives each whole as in `get`. */
  const scriptedOp = (
    agents: object,
    linked: object,
    get: { readonly agents?: object; readonly linked?: object },
  ) => {
    const path = join(dir, `op${n++}`)
    writeFileSync(
      path,
      `#!/bin/sh
case "$1 $2 $4" in
  "item list Agents") ${sh([agents])} ;;
  "item list Linked") ${sh([linked])} ;;
  "item get Agents") ${sh({ ...agents, ...get.agents })} ;;
  "item get Linked") ${sh({ ...linked, ...get.linked })} ;;
  --version*) echo 2.44.0 ;;
  *) exit 1 ;;
esac
`,
    )
    chmodSync(path, 0o755)
    return path
  }
  const agentsVault = { id: "v1", name: "Agents" }
  const linkedVault = { id: "v2", name: "Linked" }
  const PROD = [{ id: "s1", label: "Prod" }]
  /** A field's `section` and its item's `sections`. */
  const unusable: ReadonlyArray<readonly [section: unknown, sections: unknown]> = [
    ...[42, "Prod", null, [], PROD, {}, { id: 5 }, { label: { text: "Prod" } }].map(
      (section) => [section, PROD] as const,
    ),
    [{ id: "", label: "" }, [{ id: "", label: "Prod" }]],
    ...[
      undefined,
      42,
      "Prod",
      null,
      {},
      PROD[0],
      [null, 5, "Prod"],
      [{ id: "s2", label: "Prod" }],
    ].map((sections) => [{ id: "s1" }, sections] as const),
    [{ id: "s1" }, [{ id: "s1", label: { text: "Prod" } }]],
  ]
  /** `LINKED` in `Agents`, whose `token` is a link to `reference`. */
  const linkedItem = (reference: string) => {
    const hex = Buffer.from(reference, "utf8").toString("hex")
    const tags = [`secrets/link/token/${hex.length}x${hex}`]
    return { id: ID, title: "LINKED", vault: agentsVault, tags }
  }
  const run = <A, E>(op: string, f: (p: SecretProvider["Service"]) => Effect.Effect<A, E>) =>
    Effect.gen(function* () {
      const p = yield* OnePassword.make({
        vault: "Agents",
        command: op,
        timeout: 10_000,
        linkVaults: ["Linked"],
      })
      return yield* f(p)
    }).pipe(Effect.provide(NodeServices.layer))

  it.live("all calls of one operation share one deadline, and op is killed when it is over", () =>
    Effect.gen(function* () {
      const reference = "op://Linked/one/token"
      const fields = [{ type: "CONCEALED", label: "token", value: makeCanary() }]
      const target = { id: ID2, title: "one", version: 1, vault: linkedVault, fields }
      const quick = scriptedOp(linkedItem(reference), target, {})
      const pids = join(dir, "slow.pids")
      const slow = join(dir, "slow-op")
      writeFileSync(slow, `#!/bin/sh\necho $$ >> ${pids}\nsleep 0.6\nexec ${quick} "$@"\n`)
      chmodSync(slow, 0o755)
      // The version, two listings and the item: 2.4 s, 0.6 s each.
      const read = (timeout: number) =>
        OnePassword.make({ vault: "Agents", command: slow, timeout, linkVaults: ["Linked"] }).pipe(
          Effect.flatMap((p) =>
            resolveOne(p, ref("LINKED.token"), { link: reference as LinkReference, revision: ID }),
          ),
          Effect.result,
          Effect.provide(NodeServices.layer),
        )
      const late = yield* read(2000)
      expect(Result.isFailure(late) && late.failure).toMatchObject({
        _tag: "ProviderUnavailable",
        reason: "timed-out",
      })
      for (const pid of readFileSync(pids, "utf8").trim().split("\n").map(Number)) {
        expect(() => process.kill(pid, 0), `op ${pid} is still there`).toThrow()
      }
      expect(Result.isSuccess(yield* read(20_000))).toBe(true)
    }),
  )

  it.live(
    "X6: an operation that only reads ends with the time its tool call has left; a store is not cut short",
    () =>
      Effect.gen(function* () {
        const path = join(dir, "slow-to-answer-op")
        writeFileSync(
          path,
          `#!/bin/sh\n[ "$1" = --version ] && { echo 2.44.0; exit 0; }\n` +
            `sleep 0.6\n[ "$2" = list ] && printf '[]' || cat > /dev/null\n`,
        )
        chmodSync(path, 0o755)
        const p = yield* OnePassword.make({ vault: "Agents", command: path }).pipe(
          Effect.provide(NodeServices.layer),
        )
        const late = Effect.provideService(CallBudget, {
          left: Effect.succeed(200),
          restart: Effect.void,
        })
        const NAME = secretName("NEW")
        for (const read of [p.list, p.exists(NAME)]) {
          expect(yield* Effect.flip(late(read as typeof p.list))).toMatchObject({
            _tag: "ProviderUnavailable",
            reason: "timed-out",
          })
        }
        const put = p.put(NAME, [pf("value", true, makeCanary())], { overwrite: false })
        expect(Result.isSuccess(yield* Effect.result(late(put)))).toBe(true)
        expect(yield* p.list).toEqual([])
      }),
  )

  it.live(
    "I2 I6: a store whose time is up says that nothing was stored only if op was not given the secret yet",
    () =>
      Effect.gen(function* () {
        const path = join(dir, "hanging-op")
        const pid = join(dir, "hanging.pid")
        const started = join(dir, "started")
        const item = { id: ID, title: "OLD", version: 1, vault: agentsVault }
        /** `stuck` is the `op item` command that never ends. */
        const put = (stuck: string, name: string) => {
          const listed = stuck === "list" ? "" : `[ "$2" = list ] && { ${sh([item])}; exit 0; }\n`
          writeFileSync(
            path,
            `#!/bin/sh\n[ "$1" = --version ] && { echo 2.44.0; exit 0; }\n${listed}` +
              `echo "$2" >> ${started}\necho $$ > ${pid}\nexec sleep 1000\n`,
          )
          chmodSync(path, 0o755)
          return OnePassword.make({ vault: "Agents", command: path, timeout: 1000 }).pipe(
            Effect.flatMap((p) =>
              p.put(secretName(name), [pf("value", true, makeCanary())], { overwrite: true }),
            ),
            Effect.flip,
            // As intake does.
            Effect.uninterruptible,
            Effect.provide(NodeServices.layer),
          )
        }
        for (const [stuck, name, reason] of [
          ["list", "NEW", "timed-out"],
          ["create", "NEW", "unconfirmed"],
          ["edit", "OLD", "unconfirmed"],
        ] as const) {
          expect(yield* put(stuck, name), stuck).toMatchObject({
            _tag: "ProviderUnavailable",
            reason,
          })
          expect(() => process.kill(Number(readFileSync(pid, "utf8")), 0), stuck).toThrow()
        }
        expect(readFileSync(started, "utf8")).toBe("list\ncreate\nedit\n")
      }),
  )

  it.live(
    "C6 I2: a store ends with the budget of its call while it only reads, and is not cut off once it writes",
    () =>
      Effect.gen(function* () {
        const path = join(dir, "slow-op")
        const asked = join(dir, "slow-op.log")
        const put = (slow: string, seconds: number, leftMs: number) => {
          writeFileSync(
            path,
            `#!/bin/sh\n[ "$1" = --version ] && { echo 2.44.0; exit 0; }\necho "$2" >> ${asked}\n` +
              `[ "$2" = ${slow} ] && sleep ${seconds}\n[ "$2" = list ] && { echo '[]'; exit 0; }\ncat >/dev/null\n`,
          )
          chmodSync(path, 0o755)
          return OnePassword.make({ vault: "Agents", command: path }).pipe(
            Effect.flatMap((p) =>
              p.put(secretName("NEW"), [pf("value", true, makeCanary())], { overwrite: false }),
            ),
            Effect.uninterruptible,
            Effect.provideService(CallBudget, {
              left: Effect.succeed(leftMs),
              restart: Effect.void,
            }),
            Effect.provide(NodeServices.layer),
          )
        }
        expect(yield* Effect.flip(put("list", 20, 300))).toMatchObject({ reason: "timed-out" })
        expect(readFileSync(asked, "utf8")).toBe("list\n")
        yield* put("create", 2, 1500)
        expect(readFileSync(asked, "utf8")).toBe("list\nlist\ncreate\n")
      }),
  )

  it.live("S6 I6: what op prints after a store is thrown away unread, however much it is", () =>
    Effect.gen(function* () {
      const path = join(dir, "echoing-op")
      const stored = join(dir, "stored")
      const item = { id: ID, title: "OLD", version: 1, vault: agentsVault }
      // More than any answer may be: read, it would end the call as unconfirmed.
      writeFileSync(
        path,
        `#!/bin/sh
case "$1 $2" in
  --version*) echo 2.44.0 ;;
  "item list") ${sh([item])} ;;
  *) cat > /dev/null; head -c 33554433 /dev/zero && echo "$2" >> ${stored} ;;
esac
`,
      )
      chmodSync(path, 0o755)
      for (const name of ["NEW", "OLD"]) {
        yield* run(path, (p) =>
          p.put(secretName(name), [pf("value", true, makeCanary())], { overwrite: true }),
        )
      }
      expect(readFileSync(stored, "utf8")).toBe("create\nedit\n")
    }),
  )

  it.live("L4: a plain (non-link) field resolves whatever its section information looks like", () =>
    Effect.gen(function* () {
      for (const [section, sections] of unusable) {
        const v = makeCanary("plain")
        const op = scriptedOp(
          { id: ID, title: "PLAIN", category: "SECURE_NOTE", vault: agentsVault },
          {},
          {
            agents: {
              sections,
              fields: [{ id: "f", type: "CONCEALED", label: "token", value: v, section }],
            },
          },
        )
        const r = yield* run(op, (p) => resolveShown(p, ref("PLAIN.token"), NO_LINK))
        expect(Redacted.value(r.value), JSON.stringify([section, sections])).toBe(v)
      }
    }),
  )

  it.live("L4: a link may name a section by its label or its ID", () =>
    Effect.gen(function* () {
      for (const [section, sections, name] of [
        [{ id: "s1" }, PROD, "Prod"],
        [{ id: "s1" }, PROD, "s1"],
        [{ id: "s1", label: "Prod" }, undefined, "Prod"],
      ] as const) {
        const v = makeCanary("linked")
        const reference = `op://Linked/one/${name}/token`
        const op = scriptedOp(
          linkedItem(reference),
          { id: ID2, title: "one", vault: linkedVault },
          {
            linked: {
              sections,
              fields: [
                { type: "CONCEALED", label: "token", value: makeCanary("elsewhere") },
                { type: "CONCEALED", label: "token", value: v, section },
              ],
            },
          },
        )
        const r = yield* run(op, (p) =>
          resolveShown(p, ref("LINKED.token"), { link: reference as LinkReference }),
        )
        expect(Redacted.value(r.value), name).toBe(v)
      }
    }),
  )

  it.live(
    "L4: a link naming a section never matches a field whose section information is unusable (field-not-found); without a section it still resolves",
    () =>
      Effect.gen(function* () {
        for (const [section, sections] of unusable) {
          for (const reference of ["op://Linked/one/Prod/token", "op://Linked/one/token"]) {
            const v = makeCanary("linked")
            const op = scriptedOp(
              linkedItem(reference),
              { id: ID2, title: "one", category: "SECURE_NOTE", vault: linkedVault },
              {
                linked: {
                  sections,
                  fields: [{ id: "f", type: "CONCEALED", label: "token", value: v, section }],
                },
              },
            )
            const r = yield* Effect.result(
              run(op, (p) =>
                resolveShown(p, ref("LINKED.token"), { link: reference as LinkReference }),
              ),
            )
            const what = `${reference} ${JSON.stringify([section, sections])}`
            if (reference.includes("/Prod/")) {
              expect(Result.isFailure(r), what).toBe(true)
              if (Result.isFailure(r)) {
                expect((r.failure as unknown as LinkFailed).reason, what).toBe("field-not-found")
              }
            } else {
              expect(Result.isSuccess(r), what).toBe(true)
              if (Result.isSuccess(r)) expect(Redacted.value(r.success.value), what).toBe(v)
            }
          }
        }
      }),
  )

  it.live(
    "C4: the item read is the item, version and vault that were approved, whatever op answers",
    () =>
      Effect.gen(function* () {
        const plain = { id: ID, title: "A_KEY", version: 3, vault: agentsVault }
        const fields = [{ type: "CONCEALED", label: "value", value: makeCanary() }]
        const outcome = (listed: object, got: object) =>
          run(scriptedOp(listed, {}, { agents: { fields, ...got } }), (p) =>
            Effect.result(resolveShown(p, ref("A_KEY"), NO_LINK)),
          ).pipe(Effect.map((r) => (Result.isFailure(r) ? r.failure._tag : "read")))
        expect(yield* outcome(plain, {})).toBe("read")
        // Listed without a version, the item's ID alone.
        const unversioned = { ...plain, version: undefined }
        expect(yield* outcome(unversioned, {})).toBe("read")
        expect(yield* outcome(unversioned, { version: 3 })).toBe("read")
        expect(yield* outcome(unversioned, { id: ID2 })).toBe("SecretChanged")
        expect(yield* outcome(plain, { version: 4 })).toBe("SecretChanged")
        expect(yield* outcome(plain, { version: undefined })).toBe("SecretChanged")
        expect(yield* outcome(plain, { id: ID2 })).toBe("SecretChanged")
        expect(yield* outcome(plain, { vault: linkedVault })).toBe("SecretChanged")
        // Without the vault's name, the ID the listing gave says which one it is.
        for (const name of ["", undefined]) {
          expect(yield* outcome(plain, { vault: { id: "v1", name } })).toBe("read")
          expect(yield* outcome(plain, { vault: { id: "v2", name } })).toBe("SecretChanged")
        }
        expect(yield* outcome(plain, { vault: { id: "v1", name: "Other" } })).toBe("SecretChanged")
      }),
  )

  it.live(
    "P1: a listing that is `null` or nothing is an empty vault, into which a secret can be stored; anything else that is no list is refused",
    () =>
      Effect.gen(function* () {
        const listing = (list: string) => {
          const path = join(dir, `op${n++}`)
          writeFileSync(
            path,
            `#!/bin/sh
case "$1 $2" in
  "item list") ${list} ;;
  "item create") cat > /dev/null ;;
  --version*) echo 2.44.0 ;;
  *) exit 1 ;;
esac
`,
          )
          chmodSync(path, 0o755)
          return path
        }
        for (const empty of ["echo null", ":", "echo", "echo '[]'"]) {
          yield* run(listing(empty), (p) =>
            Effect.gen(function* () {
              expect(yield* p.list, empty).toEqual([])
              expect(yield* p.exists(secretName("NEW")), empty).toBe(false)
              yield* p.put(secretName("NEW"), [pf("value", true, makeCanary())], {
                overwrite: false,
              })
            }),
          )
        }
        for (const other of ["echo '{}'", "echo '[null]'", "echo none", "echo null; exit 1"]) {
          const error = yield* run(listing(other), (p) => Effect.flip(p.list))
          expect(error._tag, other).toBe("ProviderUnavailable")
        }
      }),
  )

  it.live(
    "P1 L4: a listing with an item of another vault is refused whole, never taken for an empty vault, and nothing is read or stored",
    () =>
      Effect.gen(function* () {
        const reference = "op://Linked/one/token"
        const other = { id: "v3", name: "Elsewhere" }
        const mine = linkedItem(reference)
        const target = { id: ID2, title: "one", version: 1, vault: linkedVault }
        const refused = (
          agents: object,
          linked: object,
          f: (p: SecretProvider["Service"]) => Effect.Effect<unknown, { readonly message: string }>,
        ) =>
          Effect.map(Effect.flip(run(scriptedOp(agents, linked, {}), f)), (e) => {
            expect(e.message).toContain("listed another vault than the one it was asked for")
            expect(e.message).not.toContain("Elsewhere")
          })
        const put = (links: ReadonlyArray<PutLink>) => (p: SecretProvider["Service"]) =>
          p.put(secretName("NEW"), links.length > 0 ? [] : [pf("value", true, makeCanary())], {
            overwrite: false,
            links,
          })
        const link: PutLink = { name: fieldName("value"), reference: reference as LinkReference }
        const resolveIt = (p: SecretProvider["Service"]) =>
          resolveOne(p, ref("LINKED.token"), { link: link.reference, revision: ID })
        const misplaced = { ...mine, vault: other }
        yield* refused(misplaced, target, (p) => p.list)
        yield* refused(misplaced, target, (p) => p.exists(secretName("LINKED")))
        yield* refused(misplaced, target, resolveIt)
        yield* refused(misplaced, target, put([]))
        yield* refused(mine, { ...target, vault: other }, resolveIt)
        yield* refused(mine, { ...target, vault: other }, put([link]))
      }),
  )

  it.live("L4 C4: a link's target that changed since it was checked is not used", () =>
    Effect.gen(function* () {
      const reference = "op://Linked/one/token"
      const target = { id: ID2, title: "one", version: 1, vault: linkedVault }
      const fields = [{ type: "CONCEALED", label: "token", value: makeCanary() }]
      const outcome = (got: object) =>
        run(scriptedOp(linkedItem(reference), target, { linked: { fields, ...got } }), (p) =>
          Effect.result(resolveShown(p, ref("LINKED.token"), { link: reference as LinkReference })),
        ).pipe(Effect.map((r) => (Result.isFailure(r) ? r.failure._tag : "read")))
      expect(yield* outcome({})).toBe("read")
      expect(yield* outcome({ version: 2 })).toBe("SecretChanged")
      expect(yield* outcome({ id: ID })).toBe("SecretChanged")
      expect(yield* outcome({ vault: agentsVault })).toBe("SecretChanged")
      expect(yield* outcome({ tags: linkedItem(reference).tags })).toBe("SecretChanged")
    }),
  )
})

describe("OnePassword provider: storage", () => {
  it.effect("S7: OnePassword lists no expiry", () => {
    const fake = fakeOp([
      { title: "A_KEY", fields: { value: makeCanary() } },
      { title: "b-login", category: "LOGIN", fields: { username: makeCanary() } },
    ])
    return Effect.gen(function* () {
      const provider = yield* SecretProvider
      expect(provider.info).toEqual({
        id: "onepassword",
        label: "1Password",
        location: "Agents",
        expiry: undefined,
        removable: false,
      })
      expect([provider.remove, provider.sweep]).toEqual([undefined, undefined])
      const list = yield* provider.list
      expect(list.map((m) => m.name)).toEqual(["A_KEY", "b-login"])
      for (const m of list) {
        expect(m.expiresAt).toBeUndefined()
        expect(m.unusable).toBeUndefined()
        // C4: the item, and its version.
        expect(m.revision).toBe(shownNow(fake, m.name).revision)
      }
    }).pipe(Effect.provide(providerFor(fake)))
  })

  it.effect(
    "T4: put with a lifetime is refused as invalid input before any op call, never faked",
    () => {
      const fake = fakeOp([])
      return Effect.gen(function* () {
        const provider = yield* SecretProvider
        const error = yield* Effect.flip(
          provider.put(secretName("NEW"), [pf("value", true, makeCanary())], {
            overwrite: false,
            ttlSeconds: 3600,
          }),
        )
        expect(error._tag === "InvalidInput" && error.kind).toBe("storage")
        expect(fake.log()).toEqual([])
      }).pipe(Effect.provide(providerFor(fake)))
    },
  )

  it.effect(
    "C4: resolve with a revision 1Password does not report fails with SecretChanged",
    () => {
      const fake = fakeOp([{ title: "A_KEY", fields: { value: makeCanary() } }])
      return Effect.gen(function* () {
        const provider = yield* SecretProvider
        const error = yield* Effect.flip(
          resolveShown(provider, ref("A_KEY"), {
            link: null,
            revision: "0123456789abcdef0123456789abcdef",
          }),
        )
        expect(error._tag).toBe("SecretChanged")
        expect(fake.log().filter((r) => !isMetadataOnlyOpCall(r.argv))).toEqual([])
      }).pipe(Effect.provide(providerFor(fake)))
    },
  )
})

describe("OnePassword provider: values of several lines", { timeout: 30_000 }, () => {
  /** A link tag, written independently of `mapping.ts`. */
  const linkTagOf = (field: string, reference: string) => {
    const hex = Buffer.from(reference, "utf8").toString("hex")
    return `secrets/link/${field}/${hex.length}x${hex}`
  }

  it.effect(
    "S6 I9: a canonical value of several lines goes to op only on stdin, in the JSON template with its LF bytes, never in argv; resolve returns it byte for byte",
    () => {
      const fake = fakeOp([])
      const value = `${makeCanary()}\n\n${makeCanary()}\t \n${makeCanary()}\n`
      return Effect.gen(function* () {
        const provider = yield* SecretProvider
        yield* provider.put(secretName("PEM"), [pf("value", true, value)], { overwrite: false })
        const create = fake.log().find((r) => r.argv[0] === "item" && r.argv[1] === "create")
        expect(create?.stdin).toBeDefined()
        // JSON escapes the LF; parsed, the field holds exactly the value.
        expect(create?.stdin).not.toContain("\r")
        const template = JSON.parse(create?.stdin ?? "") as {
          fields: ReadonlyArray<{ value?: string }>
        }
        expect(template.fields.filter((f) => f.value === value)).toHaveLength(1)
        scanLog(fake)
        const r = yield* resolveShown(provider, ref("PEM"), NO_LINK)
        expect(Buffer.from(Redacted.value(r.value)).equals(Buffer.from(value))).toBe(true)
      }).pipe(Effect.provide(providerFor(fake)))
    },
  )

  it.effect(
    "L4 I9: an item made elsewhere, or the target of a link, whose field has CR LF line endings or no final line break is resolved as it is, never rewritten",
    () => {
      const crlf = `${makeCanary()}\r\n${makeCanary()}\r\n`
      const bare = `${makeCanary()}\n${makeCanary()}`
      const fake = fakeOp(
        [
          { title: "HAND", category: "SECURE_NOTE", fields: { value: crlf } },
          {
            title: "LINKED",
            category: "SECURE_NOTE",
            fields: [],
            tags: [linkTagOf("value", "op://Linked/one/token")],
          },
        ],
        { Linked: [{ title: "one", category: "SECURE_NOTE", fields: { token: bare } }] },
      )
      return Effect.gen(function* () {
        const provider = yield* SecretProvider
        const hand = yield* resolveShown(provider, ref("HAND"), NO_LINK)
        expect(Redacted.value(hand.value)).toBe(crlf)
        const linked = yield* resolveShown(provider, ref("LINKED"), {
          link: "op://Linked/one/token" as LinkReference,
        })
        expect(Redacted.value(linked.value)).toBe(bare)
        // Reading changed nothing.
        expect(fake.log().some((r) => r.argv[1] === "edit" || r.argv[1] === "create")).toBe(false)
        scanLog(fake)
      }).pipe(Effect.provide(providerFor(fake, "Agents", ["Linked"])))
    },
  )
})
