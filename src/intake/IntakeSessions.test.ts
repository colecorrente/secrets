import { describe, expect, it } from "@effect/vitest"
import { Duration, Effect, Fiber, Layer, Option, Redacted } from "effect"
import { TestClock } from "effect/testing"
import { makeCanary } from "../../test/support/canary.ts"
import {
  makeFakeSink,
  sha256,
  TEST_LINK_VAULT,
  testLinkSyntax,
} from "../../test/support/intake/fakes.ts"
import { scanForLeaks } from "../../test/support/leak-scanner.ts"
import { MAX_PENDING_INTAKES } from "../domain/limits.ts"
import type { FieldName, SecretName } from "../domain/names.ts"
import { TooManyPendingIntakes } from "./errors.ts"
import * as IntakeSessions from "./IntakeSessions.ts"
import { TOKEN_PATTERN } from "./token.ts"
import type { Submitted, SubmittedField } from "./validate.ts"

const name = "API_KEY" as SecretName
const value = "value" as FieldName
const username = "username" as FieldName
const password = "password" as FieldName

const setup = () => {
  const sink = makeFakeSink()
  const layer = IntakeSessions.layer.pipe(Layer.provide(sink.layer))
  return { sink, layer }
}

/** Submitted values; as a user would, `username` is unticked (not secret), everything else secret. */
const submitted = (entries: Record<string, string | undefined>): Submitted =>
  new Map(
    Object.entries(entries).map(([k, v]) => [
      k,
      v === undefined
        ? undefined
        : { value: Redacted.make(v, { label: "test" }), sensitive: k !== "username" },
    ]),
  )

const tokenOf = (s: IntakeSessions.IntakeSession) => Redacted.value(s.token)

/** The service with `submit` taking the fields only (no storage choice is sent). */
const fieldsOnly = (service: IntakeSessions.IntakeSessionsService) => ({
  ...service,
  submit: (token: string, fields: Submitted) =>
    service.submit(token, { fields, storage: undefined }),
})

describe("IntakeSessions", () => {
  it.effect("I1: tokens are 256-bit base64url, unique, and never printed", () => {
    const { layer } = setup()
    return Effect.gen(function* () {
      const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
      const tokens = new Set<string>()
      for (let i = 0; i < 200; i++) {
        const s = yield* intake.create({
          name,
          fields: [value],
          reason: "",
        })
        const t = tokenOf(s)
        yield* s.cancel // stay under MAX_PENDING_INTAKES
        expect(t).toMatch(TOKEN_PATTERN)
        expect(Buffer.from(t, "base64url")).toHaveLength(32)
        expect(String(s.token)).not.toContain(t)
        expect(JSON.stringify(s.token)).not.toContain(t)
        tokens.add(t)
      }
      expect(tokens.size).toBe(200)
      // Rough entropy check over all tokens: every base64url symbol shows up
      // and none dominates (a constant or counter-based token would fail).
      const counts = new Map<string, number>()
      for (const t of tokens) for (const c of t) counts.set(c, (counts.get(c) ?? 0) + 1)
      expect(counts.size).toBe(64)
      const max = Math.max(...counts.values())
      expect(max).toBeLessThan(((200 * 43) / 64) * 2)
    }).pipe(Effect.provide(layer))
  })

  it.effect("I1: a session is bound to its name, fields, reason and overwrite flag", () => {
    const { layer } = setup()
    return Effect.gen(function* () {
      const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
      const s = yield* intake.create({
        name,
        fields: [username, password],
        reason: "<script>alert(1)</script>",
      })
      expect(s.overwrite).toBe(false) // I6 default
      const view = yield* intake.view(tokenOf(s))
      const { pageKey, ...rest } = Option.getOrThrow(view)
      expect(rest).toEqual({
        name,
        fields: [username, password],
        reason: "<script>alert(1)</script>",
        expiresAt: s.expiresAt,
        overwrite: false,
        removedFields: [],
      })
      // I10: a 256-bit page key per session, never printed.
      expect(Redacted.value(pageKey)).toHaveLength(32)
      expect(String(pageKey)).not.toMatch(/\d{2,}/)
      const other = yield* intake.create({ name, fields: [value], reason: "" })
      const otherKey = Option.getOrThrow(yield* intake.view(tokenOf(other))).pageKey
      expect(
        Buffer.from(Redacted.value(otherKey)).equals(Buffer.from(Redacted.value(pageKey))),
      ).toBe(false)
      // The view a second time gives the same key (one key per session, every page load).
      const again = Option.getOrThrow(yield* intake.view(tokenOf(s))).pageKey
      expect(Buffer.from(Redacted.value(again)).equals(Buffer.from(Redacted.value(pageKey)))).toBe(
        true,
      )
    }).pipe(Effect.provide(layer))
  })

  it.effect("I1: default TTL is 10 minutes; the session expires at exactly that point", () => {
    const { layer } = setup()
    return Effect.gen(function* () {
      const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
      const s = yield* intake.create({
        name,
        fields: [value],
        reason: "",
      })
      const outcome = yield* Effect.forkChild(s.outcome)
      yield* TestClock.adjust(Duration.minutes(10).pipe(Duration.subtract(Duration.millis(1))))
      expect(Option.isSome(yield* intake.view(tokenOf(s)))).toBe(true)
      expect(yield* s.isPending).toBe(true)
      yield* TestClock.adjust(Duration.millis(1))
      expect(yield* Fiber.join(outcome)).toEqual({ _tag: "expired" })
      expect(Option.isNone(yield* intake.view(tokenOf(s)))).toBe(true)
      const c = makeCanary()
      expect(yield* intake.submit(tokenOf(s), submitted({ value: c }))).toEqual({ _tag: "gone" })
      expect(yield* intake.pendingCount).toBe(0)
    }).pipe(Effect.provide(layer))
  })

  it.effect(
    "I1, P2: TTL outside 1s..30min, bad names and malformed field lists are refused",
    () => {
      const { layer } = setup()
      return Effect.gen(function* () {
        const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
        const base = { name, fields: [value], reason: "" }
        const reasonOf = (e: Effect.Effect<unknown, { _tag: string }>) =>
          Effect.flip(e).pipe(Effect.map((x) => ("reason" in x ? x.reason : x._tag)))
        expect(yield* reasonOf(intake.create({ ...base, ttl: "500 millis" }))).toBe(
          "ttl-out-of-range",
        )
        expect(yield* reasonOf(intake.create({ ...base, ttl: "31 minutes" }))).toBe(
          "ttl-out-of-range",
        )
        expect(yield* reasonOf(intake.create({ ...base, fields: [] }))).toBe("no-fields")
        expect(yield* reasonOf(intake.create({ ...base, name: "--vault=x" as SecretName }))).toBe(
          "invalid-name",
        )
        expect(yield* reasonOf(intake.create({ ...base, fields: ["Value" as FieldName] }))).toBe(
          "invalid-field-name",
        )
        expect(
          yield* reasonOf(
            intake.create({
              ...base,
              fields: [value, value],
            }),
          ),
        ).toBe("duplicate-field")
        expect(
          yield* reasonOf(
            intake.create({
              ...base,
              fields: Array.from({ length: 17 }, (_, i) => `f${i}` as FieldName),
            }),
          ),
        ).toBe("too-many-fields")
        expect(yield* reasonOf(intake.create({ ...base, reason: "x".repeat(1001) }))).toBe(
          "reason-too-long",
        )
        expect(yield* intake.pendingCount).toBe(0)
      }).pipe(Effect.provide(layer))
    },
  )

  it.effect("I1, I2: single use; the value reaches the sink as given; a replay is gone", () => {
    const { layer, sink } = setup()
    return Effect.gen(function* () {
      const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
      const s = yield* intake.create({
        name,
        fields: [value],
        reason: "",
      })
      const c = makeCanary()
      const result = yield* intake.submit(tokenOf(s), submitted({ value: c }))
      expect(result).toEqual({ _tag: "stored" })
      expect(yield* s.outcome).toEqual({ _tag: "stored" })
      expect(sink.storedDigests()).toEqual([
        { name, overwrite: false, fields: [{ name: "value", sensitive: true, sha256: sha256(c) }] },
      ])
      const again = yield* intake.submit(tokenOf(s), submitted({ value: makeCanary() }))
      expect(again).toEqual({ _tag: "gone" })
      expect(sink.calls()).toBe(1)
      expect(scanForLeaks(JSON.stringify([result, again]))).toEqual([])
    }).pipe(Effect.provide(layer))
  })

  it.effect("I1: a validation failure leaves the session pending; the user can correct it", () => {
    const { layer, sink } = setup()
    return Effect.gen(function* () {
      const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
      const s = yield* intake.create({
        name,
        fields: [username, password],
        reason: "",
      })
      const bad = yield* intake.submit(
        tokenOf(s),
        submitted({ username: "", password: "short", extra: "x" }),
      )
      expect(bad).toEqual({
        _tag: "invalid",
        fields: { username: "required", password: "too_short", extra: "unexpected" },
      })
      expect(sink.calls()).toBe(0)
      expect(yield* s.isPending).toBe(true)
      const c = makeCanary()
      expect(yield* intake.submit(tokenOf(s), submitted({ username: "me", password: c }))).toEqual({
        _tag: "stored",
      })
    }).pipe(Effect.provide(layer))
  })

  it.effect(
    "S5: sensitive values need 8 code points; non-sensitive may be short, not empty",
    () => {
      const { layer } = setup()
      return Effect.gen(function* () {
        const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
        const s = yield* intake.create({
          name,
          fields: [username, password],
          reason: "",
        })
        const t = tokenOf(s)
        // 7 astral code points are 14 UTF-16 units: still too short.
        const emoji7 = "\u{1F600}".repeat(7)
        expect(yield* intake.submit(t, submitted({ username: "a", password: emoji7 }))).toEqual({
          _tag: "invalid",
          fields: { password: "too_short" },
        })
        expect(yield* intake.submit(t, submitted({ username: "a", password: "1234567" }))).toEqual({
          _tag: "invalid",
          fields: { password: "too_short" },
        })
        expect(
          yield* intake.submit(t, submitted({ username: "a", password: "x".repeat(16_385) })),
        ).toEqual({ _tag: "invalid", fields: { password: "too_long" } })
        expect(
          yield* intake.submit(t, submitted({ username: undefined, password: "12345678" })),
        ).toEqual({ _tag: "invalid", fields: { username: "required" } })
        expect(yield* intake.submit(t, submitted({ username: "a", password: "12345678" }))).toEqual(
          {
            _tag: "stored",
          },
        )
      }).pipe(Effect.provide(layer))
    },
  )

  it.effect("I5: unknown, expired, used and cancelled tokens give the same answer", () => {
    const { layer } = setup()
    return Effect.gen(function* () {
      const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
      const fields = [value]
      const used = yield* intake.create({ name, fields, reason: "" })
      yield* intake.submit(tokenOf(used), submitted({ value: makeCanary() }))
      const expired = yield* intake.create({ name, fields, reason: "", ttl: "1 second" })
      yield* TestClock.adjust("1 second")
      const cancelled = yield* intake.create({ name, fields, reason: "" })
      yield* cancelled.cancel
      expect(yield* cancelled.outcome).toEqual({ _tag: "cancelled" })
      const unknown = Buffer.alloc(32, 7).toString("base64url")
      for (const t of [
        unknown,
        tokenOf(used),
        tokenOf(expired),
        tokenOf(cancelled),
        "",
        "x".repeat(10_000),
      ]) {
        expect(yield* intake.submit(t, submitted({ value: makeCanary() }))).toEqual({
          _tag: "gone",
        })
        expect(Option.isNone(yield* intake.view(t))).toBe(true)
      }
      // A near-miss (one character changed) is just as unknown.
      const live = yield* intake.create({ name, fields, reason: "" })
      const t = tokenOf(live)
      const nearMiss = `${t.slice(0, -1)}${t.endsWith("A") ? "B" : "A"}`
      expect(yield* intake.submit(nearMiss, submitted({ value: makeCanary() }))).toEqual({
        _tag: "gone",
      })
      expect(yield* live.isPending).toBe(true)
    }).pipe(Effect.provide(layer))
  })

  it.effect("I6: an existing secret is not overwritten without approval; outcome is exists", () => {
    const { layer, sink } = setup()
    sink.seedExisting([name])
    return Effect.gen(function* () {
      const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
      const fields = [value]
      const s = yield* intake.create({ name, fields, reason: "" })
      expect(yield* intake.submit(tokenOf(s), submitted({ value: makeCanary() }))).toEqual({
        _tag: "exists",
      })
      expect(yield* s.outcome).toEqual({ _tag: "exists" })
      expect(sink.storedDigests()).toEqual([])
      const approved = yield* intake.create({ name, fields, reason: "", overwrite: true })
      expect(approved.overwrite).toBe(true)
      const c = makeCanary()
      expect(yield* intake.submit(tokenOf(approved), submitted({ value: c }))).toEqual({
        _tag: "stored",
      })
      expect(sink.storedDigests()[0]?.overwrite).toBe(true)
    }).pipe(Effect.provide(layer))
  })

  it.effect(
    "I6: the fields an overwrite is known to remove are kept in the view only for an overwrite, and validated",
    () => {
      const { layer } = setup()
      return Effect.gen(function* () {
        const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
        const removedFields = [username]
        const over = yield* intake.create({
          name,
          fields: [password],
          reason: "",
          overwrite: true,
          removedFields,
        })
        expect(over.removedFields).toEqual(["username"])
        const plain = yield* intake.create({ name, fields: [password], reason: "", removedFields })
        expect(plain.removedFields).toEqual([])
        for (const bad of [["Bad"], [username, username], "username"]) {
          const r = yield* Effect.flip(
            intake.create({
              name,
              fields: [password],
              reason: "",
              overwrite: true,
              removedFields: bad as unknown as ReadonlyArray<FieldName>,
            }),
          )
          expect(r._tag).toBe("InvalidIntakeRequest")
        }
      }).pipe(Effect.provide(layer))
    },
  )

  it.effect(
    "I2: an unavailable or crashing sink leaves the session pending and leaks nothing",
    () => {
      const { layer, sink } = setup()
      return Effect.gen(function* () {
        const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
        const s = yield* intake.create({
          name,
          fields: [value],
          reason: "",
        })
        const c = makeCanary()
        sink.setMode("unavailable")
        const r1 = yield* intake.submit(tokenOf(s), submitted({ value: c }))
        sink.setMode("defect")
        const r2 = yield* intake.submit(tokenOf(s), submitted({ value: c }))
        expect([r1, r2]).toEqual([{ _tag: "unavailable" }, { _tag: "unavailable" }])
        expect(scanForLeaks(JSON.stringify([r1, r2]))).toEqual([])
        expect(yield* s.isPending).toBe(true)
        sink.setMode("ok")
        expect(yield* intake.submit(tokenOf(s), submitted({ value: c }))).toEqual({
          _tag: "stored",
        })
      }).pipe(Effect.provide(layer))
    },
  )

  it.effect("I1: concurrent submits on one session store exactly once", () => {
    const { layer, sink } = setup()
    return Effect.gen(function* () {
      const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
      const s = yield* intake.create({
        name,
        fields: [value],
        reason: "",
      })
      const results = yield* Effect.all(
        Array.from({ length: 10 }, () =>
          intake.submit(tokenOf(s), submitted({ value: makeCanary() })),
        ),
        { concurrency: "unbounded" },
      )
      expect(results.filter((r) => r._tag === "stored")).toHaveLength(1)
      expect(results.filter((r) => r._tag === "gone")).toHaveLength(9)
      expect(sink.calls()).toBe(1)
    }).pipe(Effect.provide(layer))
  })

  it.effect("I1: cancel ends a pending session once; later cancels are no-ops", () => {
    const { layer } = setup()
    return Effect.gen(function* () {
      const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
      const s = yield* intake.create({
        name,
        fields: [value],
        reason: "",
      })
      yield* s.cancel
      yield* s.cancel
      expect(yield* s.outcome).toEqual({ _tag: "cancelled" })
      expect(yield* intake.pendingCount).toBe(0)
      // The expiry timer must not overwrite the outcome later.
      yield* TestClock.adjust("11 minutes")
      expect(yield* s.outcome).toEqual({ _tag: "cancelled" })
    }).pipe(Effect.provide(layer))
  })

  it.effect("I1: closing the service cancels pending sessions (no awaiter hangs)", () =>
    Effect.gen(function* () {
      const { layer } = setup()
      const s = yield* Effect.scoped(
        Effect.gen(function* () {
          const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
          return yield* intake.create({
            name,
            fields: [value],
            reason: "",
          })
        }).pipe(Effect.provide(layer)),
      )
      expect(yield* s.outcome).toEqual({ _tag: "cancelled" })
    }),
  )
  it.effect("I1: at most MAX_PENDING_INTAKES sessions are pending; ended ones free a slot", () => {
    const { layer } = setup()
    return Effect.gen(function* () {
      const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
      const made: Array<IntakeSessions.IntakeSession> = []
      for (let i = 0; i < MAX_PENDING_INTAKES; i++) {
        made.push(yield* intake.create({ name, fields: [value], reason: "r".repeat(1000) }))
      }
      const refused = yield* Effect.flip(intake.create({ name, fields: [value], reason: "" }))
      expect(refused).toBeInstanceOf(TooManyPendingIntakes)
      expect(refused.message).not.toContain(name)
      expect(yield* intake.pendingCount).toBe(MAX_PENDING_INTAKES)
      yield* made[0]!.cancel
      yield* intake.submit(tokenOf(made[1]!), submitted({ value: makeCanary() }))
      const c = yield* intake.create({ name: "OTHER" as SecretName, fields: [value], reason: "" })
      expect(yield* c.isPending).toBe(true)
      yield* TestClock.adjust("10 minutes")
      expect(yield* intake.pendingCount).toBe(0)
      yield* intake.create({ name, fields: [value], reason: "" })
    }).pipe(Effect.provide(layer))
  })

  it.effect(
    "I1: cancel by token (from the page) ends the session; then it is gone like any other",
    () => {
      const { layer, sink } = setup()
      return Effect.gen(function* () {
        const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
        const s = yield* intake.create({ name, fields: [value], reason: "" })
        expect(
          yield* intake.cancel(`${tokenOf(s).slice(0, -1)}${tokenOf(s).endsWith("A") ? "B" : "A"}`),
        ).toEqual({ _tag: "gone" })
        expect(yield* intake.cancel(tokenOf(s))).toEqual({ _tag: "cancelled" })
        expect(yield* s.outcome).toEqual({ _tag: "cancelled" })
        expect(yield* intake.cancel(tokenOf(s))).toEqual({ _tag: "gone" })
        expect(yield* intake.submit(tokenOf(s), submitted({ value: makeCanary() }))).toEqual({
          _tag: "gone",
        })
        const used = yield* intake.create({ name, fields: [value], reason: "" })
        yield* intake.submit(tokenOf(used), submitted({ value: makeCanary() }))
        expect(yield* intake.cancel(tokenOf(used))).toEqual({ _tag: "gone" })
        expect(yield* used.outcome).toEqual({ _tag: "stored" })
        expect(sink.calls()).toBe(1)
      }).pipe(Effect.provide(layer))
    },
  )

  it.effect(
    "S5: the agent gives names only; the user's choice decides sensitivity and length",
    () => {
      const { layer, sink } = setup()
      return Effect.gen(function* () {
        const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
        const s = yield* intake.create({ name, fields: [password], reason: "" })
        const short = (sensitive: boolean): Submitted =>
          new Map([["password", { value: Redacted.make("1234"), sensitive }]])
        expect(yield* intake.submit(tokenOf(s), short(true))).toEqual({
          _tag: "invalid",
          fields: { password: "too_short" },
        })
        expect(yield* intake.submit(tokenOf(s), short(false))).toEqual({ _tag: "stored" })
        expect(sink.storedDigests()[0]?.fields).toEqual([
          { name: "password", sensitive: false, sha256: sha256("1234") },
        ])
      }).pipe(Effect.provide(layer))
    },
  )

  it.effect(
    "S9: NUL and lone surrogates are refused at intake, secret or not; the session survives",
    () => {
      const { layer, sink } = setup()
      return Effect.gen(function* () {
        const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
        const s = yield* intake.create({ name, fields: [username, password], reason: "" })
        const c = makeCanary()
        expect(
          yield* intake.submit(
            tokenOf(s),
            submitted({ username: "me\u0000", password: `${c}\uD800` }),
          ),
        ).toEqual({
          _tag: "invalid",
          fields: { username: "invalid_characters", password: "invalid_characters" },
        })
        expect(sink.calls()).toBe(0)
        expect(
          yield* intake.submit(tokenOf(s), submitted({ username: "me", password: c })),
        ).toEqual({
          _tag: "stored",
        })
      }).pipe(Effect.provide(layer))
    },
  )
})

describe("IntakeSessions: links (L1)", () => {
  const REF = `op://${TEST_LINK_VAULT}/npm/token`
  const token = "token" as FieldName

  const linking = () => {
    const ctx = setup()
    ctx.sink.setLinking(true)
    return ctx
  }

  /** `password` typed, `token` linked to `ref`. */
  const withLink = (ref: string = REF): Submitted =>
    new Map<string, SubmittedField>([
      ["password", { value: Redacted.make(makeCanary(), { label: "test" }), sensitive: true }],
      ["token", { reference: Redacted.make(ref, { label: "test" }) }],
    ])

  const confirm = (s: IntakeSessions.IntakeSession) =>
    Effect.gen(function* () {
      const next = yield* s.next
      if (next._tag !== "confirming") throw new Error("expected confirming")
      return next.link
    })

  it.effect(
    "L1: linking is offered only when the sink has a syntax and the client can show the approval",
    () => {
      const { layer, sink } = setup()
      return Effect.gen(function* () {
        const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
        const offerOf = (linkApproval: boolean) =>
          Effect.map(
            intake.create({ name, fields: [value], reason: "", linkApproval }),
            (s) => s.link,
          )
        expect(yield* offerOf(true)).toBeUndefined()
        sink.setLinking(true)
        expect(yield* offerOf(false)).toBeUndefined()
        expect(yield* offerOf(true)).toEqual({
          label: testLinkSyntax.label,
          prefix: "op://",
          example: testLinkSyntax.example,
        })
      }).pipe(Effect.provide(layer))
    },
  )

  it.effect(
    "L1: a link on a session that does not offer linking is refused; the form stays open",
    () => {
      const { layer, sink } = linking()
      return Effect.gen(function* () {
        const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
        const s = yield* intake.create({ name, fields: [password, token], reason: "" })
        expect(yield* intake.submit(tokenOf(s), withLink())).toEqual({
          _tag: "invalid",
          fields: { token: "link_not_allowed" },
        })
        expect(yield* s.isPending).toBe(true)
        expect(sink.calls()).toBe(0)
      }).pipe(Effect.provide(layer))
    },
  )

  it.effect(
    "L1, I1: a valid link submit stores nothing, spends the token and waits; approval stores it",
    () => {
      const { layer, sink } = linking()
      return Effect.gen(function* () {
        const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
        const s = yield* intake.create({
          name,
          fields: [password, token],
          reason: "",
          linkApproval: true,
          linkClaimableByRequest: true,
        })
        const result = yield* intake.submit(tokenOf(s), withLink(` ${REF} `))
        expect(result._tag).toBe("confirming")
        expect(sink.calls()).toBe(0)
        // I1: the token is spent; the session still counts as pending.
        expect(yield* s.isPending).toBe(false)
        expect(yield* intake.pendingCount).toBe(1)
        expect(yield* intake.submit(tokenOf(s), submitted({ password: makeCanary() }))).toEqual({
          _tag: "gone",
        })
        const link = yield* confirm(s)
        expect(link.proposal).toEqual({
          name,
          fields: [password, token],
          links: [{ name: "token", reference: REF }],
          values: ["password"],
          overwrite: false,
          removedFields: [],
        })
        const approval = Option.getOrThrow(yield* link.claim)
        // Claimed once only.
        expect(Option.isNone(yield* link.claim)).toBe(true)
        expect(yield* intake.claimLink(name)).toEqual({ _tag: "busy" })
        expect(yield* approval.settle(true)).toEqual({ _tag: "stored" })
        expect(yield* s.outcome).toEqual({ _tag: "stored" })
        expect(sink.storedDigests()).toEqual([
          {
            name,
            overwrite: false,
            fields: [{ name: "password", sensitive: true, sha256: expect.any(String) }],
            links: [{ name: "token", reference: REF }],
          },
        ])
        expect(yield* intake.pendingCount).toBe(0)
        // Settling again stores nothing more.
        expect(yield* approval.settle(true)).toEqual({ _tag: "stored" })
        expect(sink.calls()).toBe(1)
      }).pipe(Effect.provide(layer))
    },
  )

  it.effect("L1: anything but an approval ends the session declined; nothing is stored", () => {
    const { layer, sink } = linking()
    return Effect.gen(function* () {
      const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
      const s = yield* intake.create({
        name,
        fields: [password, token],
        reason: "",
        linkApproval: true,
      })
      yield* intake.submit(tokenOf(s), withLink())
      const approval = Option.getOrThrow(yield* (yield* confirm(s)).claim)
      expect(yield* approval.settle(false)).toEqual({ _tag: "declined" })
      expect(yield* s.outcome).toEqual({ _tag: "declined" })
      expect(yield* approval.settle(true)).toEqual({ _tag: "declined" })
      expect(sink.calls()).toBe(0)
      expect(yield* intake.pendingCount).toBe(0)
    }).pipe(Effect.provide(layer))
  })

  it.effect(
    "L1: an approved link whose store fails ends failed (the token is spent); exists ends exists",
    () => {
      const { layer, sink } = linking()
      return Effect.gen(function* () {
        const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
        const run = Effect.gen(function* () {
          const s = yield* intake.create({
            name,
            fields: [password, token],
            reason: "",
            linkApproval: true,
          })
          yield* intake.submit(tokenOf(s), withLink())
          const approval = Option.getOrThrow(yield* (yield* confirm(s)).claim)
          return yield* approval.settle(true)
        })
        for (const mode of ["link-failed", "unavailable", "defect"] as const) {
          sink.setMode(mode)
          expect(yield* run).toEqual({ _tag: "failed" })
        }
        sink.setMode("ok")
        sink.seedExisting([name])
        expect(yield* run).toEqual({ _tag: "exists" })
        expect(sink.storedDigests()).toEqual([])
      }).pipe(Effect.provide(layer))
    },
  )

  it.effect(
    "L1: the session expiring while confirming stores nothing, even if approved later",
    () => {
      const { layer, sink } = linking()
      return Effect.gen(function* () {
        const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
        const s = yield* intake.create({
          name,
          fields: [password, token],
          reason: "",
          ttl: "2 minutes",
          linkApproval: true,
        })
        yield* TestClock.adjust("1 minute")
        yield* intake.submit(tokenOf(s), withLink())
        const approval = Option.getOrThrow(yield* (yield* confirm(s)).claim)
        const ended = yield* Effect.forkChild(approval.outcome)
        yield* TestClock.adjust("1 minute")
        expect(yield* Fiber.join(ended)).toEqual({ _tag: "expired" })
        expect(yield* approval.settle(true)).toEqual({ _tag: "expired" })
        expect(sink.calls()).toBe(0)
        expect(yield* intake.pendingCount).toBe(0)
      }).pipe(Effect.provide(layer))
    },
  )

  it.effect(
    "L1: cancel while confirming ends it cancelled; a later approval stores nothing",
    () => {
      const { layer, sink } = linking()
      return Effect.gen(function* () {
        const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
        const s = yield* intake.create({
          name,
          fields: [password, token],
          reason: "",
          linkApproval: true,
        })
        yield* intake.submit(tokenOf(s), withLink())
        const approval = Option.getOrThrow(yield* (yield* confirm(s)).claim)
        // The page's cancel has only the spent token: gone, like any unknown token (I5).
        expect(yield* intake.cancel(tokenOf(s))).toEqual({ _tag: "gone" })
        yield* s.cancel
        expect(yield* approval.outcome).toEqual({ _tag: "cancelled" })
        expect(yield* approval.settle(true)).toEqual({ _tag: "cancelled" })
        expect(sink.calls()).toBe(0)
      }).pipe(Effect.provide(layer))
    },
  )

  it.effect("L1: shutdown while confirming ends it cancelled; nothing is stored", () =>
    Effect.gen(function* () {
      const { layer, sink } = linking()
      const { s, approval } = yield* Effect.scoped(
        Effect.gen(function* () {
          const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
          const created = yield* intake.create({
            name,
            fields: [password, token],
            reason: "",
            linkApproval: true,
          })
          yield* intake.submit(tokenOf(created), withLink())
          const claimed = Option.getOrThrow(yield* (yield* confirm(created)).claim)
          return { s: created, approval: claimed }
        }).pipe(Effect.provide(layer)),
      )
      expect(yield* s.outcome).toEqual({ _tag: "cancelled" })
      expect(yield* approval.settle(true)).toEqual({ _tag: "cancelled" })
      expect(sink.calls()).toBe(0)
    }),
  )

  it.effect("I5: a confirming token gets the same answer as an unknown one", () => {
    const { layer } = linking()
    return Effect.gen(function* () {
      const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
      const s = yield* intake.create({
        name,
        fields: [password, token],
        reason: "",
        linkApproval: true,
      })
      yield* intake.submit(tokenOf(s), withLink())
      const unknown = Buffer.alloc(32, 9).toString("base64url")
      for (const t of [tokenOf(s), unknown]) {
        expect(yield* intake.submit(t, withLink())).toEqual({ _tag: "gone" })
        expect(yield* intake.submit(t, submitted({ password: makeCanary() }))).toEqual({
          _tag: "gone",
        })
        expect(yield* intake.cancel(t)).toEqual({ _tag: "gone" })
        expect(Option.isNone(yield* intake.view(t))).toBe(true)
      }
    }).pipe(Effect.provide(layer))
  })

  it.effect("I1: confirming sessions count toward the pending cap", () => {
    const { layer } = linking()
    return Effect.gen(function* () {
      const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
      const made: Array<IntakeSessions.IntakeSession> = []
      for (let i = 0; i < MAX_PENDING_INTAKES; i++) {
        made.push(
          yield* intake.create({
            name,
            fields: [password, token],
            reason: "",
            linkApproval: true,
            linkClaimableByRequest: true,
          }),
        )
      }
      for (const s of made) {
        expect((yield* intake.submit(tokenOf(s), withLink()))._tag).toBe("confirming")
      }
      expect(yield* intake.pendingCount).toBe(MAX_PENDING_INTAKES)
      const refused = yield* Effect.flip(intake.create({ name, fields: [value], reason: "" }))
      expect(refused).toBeInstanceOf(TooManyPendingIntakes)
      const claim = yield* intake.claimLink(name)
      if (claim._tag !== "claimed") throw new Error("expected a claim")
      expect(claim.approval.proposal.name).toBe(name)
      yield* claim.approval.settle(false)
      yield* intake.create({ name, fields: [value], reason: "" })
    }).pipe(Effect.provide(layer))
  })

  it.effect("L1: claimLink finds the oldest unclaimed confirming session of a name, once", () => {
    const { layer } = linking()
    return Effect.gen(function* () {
      const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
      expect(yield* intake.claimLink(name)).toEqual({ _tag: "none" })
      const open = yield* intake.create({
        name,
        fields: [password, token],
        reason: "",
        linkApproval: true,
        linkClaimableByRequest: true,
      })
      expect(yield* intake.claimLink(name)).toEqual({ _tag: "none" })
      const other = yield* intake.create({
        name: "OTHER" as SecretName,
        fields: [password, token],
        reason: "",
        linkApproval: true,
        linkClaimableByRequest: true,
      })
      yield* intake.submit(tokenOf(other), withLink())
      expect(yield* intake.claimLink(name)).toEqual({ _tag: "none" })
      yield* intake.submit(tokenOf(open), withLink())
      const first = yield* intake.claimLink(name)
      expect(first._tag).toBe("claimed")
      expect(yield* intake.claimLink(name)).toEqual({ _tag: "busy" })
      // The in-flight waiter can no longer claim it either.
      expect(Option.isNone(yield* (yield* confirm(open)).claim)).toBe(true)
    }).pipe(Effect.provide(layer))
  })

  it.effect(
    "L1: claimLink never claims a session of the App path; its own submit keeps the approval",
    () => {
      const { layer } = linking()
      return Effect.gen(function* () {
        const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
        // Default: not claimable by a `secret_request` call (the App path).
        const s = yield* intake.create({
          name,
          fields: [password, token],
          reason: "",
          linkApproval: true,
        })
        const result = yield* intake.submit(tokenOf(s), withLink())
        if (result._tag !== "confirming") throw new Error("expected confirming")
        expect(yield* intake.claimLink(name)).toEqual({ _tag: "none" })
        const approval = Option.getOrThrow(yield* result.link.claim)
        expect(yield* approval.settle(true)).toEqual({ _tag: "stored" })
      }).pipe(Effect.provide(layer))
    },
  )

  it.effect("I2: a refused link's result contains neither its reference nor a value", () => {
    const { layer } = linking()
    const c = makeCanary()
    return Effect.gen(function* () {
      const intake = fieldsOnly(yield* IntakeSessions.IntakeSessions)
      const s = yield* intake.create({
        name,
        fields: [password, token],
        reason: "",
        linkApproval: true,
      })
      const sub = new Map<string, SubmittedField>([
        ["password", { value: Redacted.make(c), sensitive: true }],
        ["token", { reference: Redacted.make(`op://Private/${c}/x`) }],
      ])
      const refused = yield* intake.submit(tokenOf(s), sub)
      expect(scanForLeaks(JSON.stringify(refused), [c])).toEqual([])
    }).pipe(Effect.provide(layer))
  })
})
