/**
 * I12 in the session service: sessions of the MCP App path take a submit only
 * sealed for their own key, and hold that key no longer than a submit can
 * come.
 */
import { setFlagsFromString } from "node:v8"
import { runInNewContext } from "node:vm"
import { describe, expect, it } from "@effect/vitest"
import { Context, Deferred, Effect, Exit, Fiber, Layer, Option, Redacted, Scope } from "effect"
import { TestClock } from "effect/testing"
import { makeCanary } from "../../test/support/canary.ts"
import { withLateTimers } from "../../test/support/intake/clock.ts"
import { makeFakeSink, sha256, TEST_LINK_VAULT } from "../../test/support/intake/fakes.ts"
import { sealFor, strangersKey } from "../../test/support/intake/seal.ts"
import { scanForLeaks } from "../../test/support/leak-scanner.ts"
import { MAX_PENDING_INTAKES } from "../domain/limits.ts"
import type { FieldName, SecretName } from "../domain/names.ts"
import { parseSealedSubmit, type Sealed } from "../domain/sealedSubmit.ts"
import * as IntakeSessions from "./IntakeSessions.ts"

const name = "API_KEY" as SecretName
const value = "value" as FieldName
const ONEPASSWORD = { provider: "onepassword" } as const
const STORED = { _tag: "stored", provider: "onepassword", storedUntil: undefined }
const MALFORMED = { _tag: "invalid", fields: {} }
const REF = `op://${TEST_LINK_VAULT}/Item/password`

const setup = () => {
  const sink = makeFakeSink()
  return { sink, layer: IntakeSessions.layer.pipe(Layer.provide(sink.layer)) }
}

const tokenOf = (s: IntakeSessions.IntakeSession) => Redacted.value(s.token)

const keyOf = (s: IntakeSessions.IntakeSession): string => {
  if (s.submitKey === undefined) throw new Error("the session has no submit key")
  return s.submitKey
}

/** What arrives at the service: the sealed submit, decoded. */
const arrived = (sealed: { readonly enc: string; readonly ct: string }): Sealed => {
  const parsed = parseSealedSubmit(sealed)
  if (parsed === undefined) throw new Error("the test's own sealed submit is malformed")
  return parsed
}

const content = (v: string) => ({
  fields: { value: { value: v, sensitive: true } },
  storage: ONEPASSWORD,
})

const plain = (v: string) => ({
  fields: new Map([["value", { value: Redacted.make(v), sensitive: true }]]),
  storage: ONEPASSWORD,
})

/** `create` for the App path. */
const sealedSession = (
  intake: IntakeSessions.IntakeSessionsService,
  overrides: Partial<IntakeSessions.IntakeRequest> = {},
) => intake.create({ name, fields: [value], reason: "", sealed: true, ...overrides })

const submitFor = (
  intake: IntakeSessions.IntakeSessionsService,
  s: IntakeSessions.IntakeSession,
  what: unknown,
) => intake.submitSealed(tokenOf(s), arrived(sealFor(keyOf(s), tokenOf(s), what)))

/** Ways a session stops taking submits. */
const ENDINGS = ["stored", "cancelled", "expired", "confirming"] as const

const endBy = (
  how: (typeof ENDINGS)[number],
  intake: IntakeSessions.IntakeSessionsService,
  s: IntakeSessions.IntakeSession,
) =>
  Effect.gen(function* () {
    switch (how) {
      case "stored":
        return expect((yield* submitFor(intake, s, content(makeCanary())))._tag).toBe("stored")
      case "cancelled":
        return yield* s.cancel
      case "expired":
        return yield* TestClock.adjust("10 minutes")
      case "confirming": {
        const link = { fields: { value: { reference: REF } }, storage: ONEPASSWORD }
        return expect((yield* submitFor(intake, s, link))._tag).toBe("confirming")
      }
    }
  })

const collectGarbage = (): void => {
  setFlagsFromString("--expose_gc")
  ;(runInNewContext("gc") as () => void)()
}

describe("sealed intake sessions", () => {
  it.effect("I12: a sealed submit is opened, stored once, and its token is spent", () => {
    const { sink, layer } = setup()
    return Effect.gen(function* () {
      const intake = yield* IntakeSessions.IntakeSessions
      const canary = `${makeCanary()}\nsecond line`
      const s = yield* sealedSession(intake)
      const sealed = arrived(sealFor(keyOf(s), tokenOf(s), content(canary)))
      expect(yield* intake.submitSealed(tokenOf(s), sealed)).toEqual(STORED)
      expect(sink.storedDigests()).toEqual([
        {
          name,
          overwrite: false,
          fields: [{ name: "value", sensitive: true, sha256: sha256(canary) }],
          storage: ONEPASSWORD,
        },
      ])
      // A client that kept the message cannot store it again.
      expect(yield* intake.submitSealed(tokenOf(s), sealed)).toEqual({ _tag: "gone" })
      expect(sink.calls()).toBe(1)
    }).pipe(Effect.provide(layer))
  })

  it.effect("I12: only a sealed session has a key, and each has its own", () => {
    const { layer } = setup()
    return Effect.gen(function* () {
      const intake = yield* IntakeSessions.IntakeSessions
      const local = yield* intake.create({ name, fields: [value], reason: "" })
      expect(local.submitKey).toBeUndefined()
      const keys = new Set<string>()
      for (let i = 0; i < 5; i++) keys.add(keyOf(yield* sealedSession(intake)))
      expect(keys.size).toBe(5)
      for (const key of keys) expect(key).toMatch(/^[A-Za-z0-9_-]{87}$/)
    }).pipe(Effect.provide(layer))
  })

  it.effect("I12, I5: each path knows only its own tokens; neither stores for the other", () => {
    const { sink, layer } = setup()
    return Effect.gen(function* () {
      const intake = yield* IntakeSessions.IntakeSessions
      const app = yield* sealedSession(intake)
      const local = yield* intake.create({ name, fields: [value], reason: "" })
      // The plain path: the App session's token is an unknown one, whatever is asked.
      expect(yield* intake.submit(tokenOf(app), plain(makeCanary()))).toEqual({ _tag: "gone" })
      expect(Option.isNone(yield* intake.view(tokenOf(app)))).toBe(true)
      expect(yield* app.isPending).toBe(true)
      // The sealed path: so is the localhost session's, and a made-up one.
      for (const token of [tokenOf(local), "x".repeat(43), ""]) {
        for (const key of [strangersKey(), keyOf(app)]) {
          const sealed = arrived(sealFor(key, token, content(makeCanary())))
          expect(yield* intake.submitSealed(token, sealed)).toEqual({ _tag: "gone" })
        }
      }
      expect(yield* local.isPending).toBe(true)
      // Nor does either end a session of the other.
      expect(yield* intake.cancel(tokenOf(app))).toEqual({ _tag: "gone" })
      expect(yield* intake.cancelSealed(tokenOf(local))).toEqual({ _tag: "gone" })
      expect([yield* app.isPending, yield* local.isPending]).toEqual([true, true])
      expect(yield* intake.cancelSealed(tokenOf(app))).toEqual({ _tag: "cancelled" })
      expect(yield* intake.cancel(tokenOf(local))).toEqual({ _tag: "cancelled" })
      expect(sink.calls()).toBe(0)
    }).pipe(Effect.provide(layer))
  })

  it.effect.each(["shutdown", "expiry", "expiry with a late timer"] as const)(
    "I1, I12: a session that ends while a submit is being opened stores nothing: %s",
    (how) => {
      const { sink, layer } = setup()
      return withLateTimers((skip) =>
        Effect.gen(function* () {
          const scope = yield* Scope.make()
          const context = yield* Layer.buildWithScope(layer, scope)
          const intake = Context.get(context, IntakeSessions.IntakeSessions)
          const s = yield* sealedSession(intake)

          // The decryption stops half-way until the test lets it go on.
          const opening = yield* Deferred.make<void>()
          const goOn = Promise.withResolvers<void>()
          const original = crypto.subtle.decrypt
          yield* Effect.addFinalizer(() =>
            Effect.sync(() => void (crypto.subtle.decrypt = original)),
          )
          crypto.subtle.decrypt = async (...args) => {
            const plaintext = await original.apply(crypto.subtle, args)
            Effect.runSync(Deferred.succeed(opening, undefined))
            await goOn.promise
            return plaintext
          }

          const submitting = yield* Effect.forkChild(submitFor(intake, s, content(makeCanary())))
          yield* Deferred.await(opening)
          if (how === "shutdown") yield* Scope.close(scope, Exit.void)
          else if (how === "expiry") yield* TestClock.adjust("10 minutes")
          else skip("10 minutes")
          goOn.resolve()
          expect(yield* Fiber.join(submitting)).toEqual({ _tag: "gone" })
          expect(sink.calls()).toBe(0)
          expect(yield* s.outcome).toEqual({ _tag: how === "shutdown" ? "cancelled" : "expired" })
          yield* Scope.close(scope, Exit.void)
        }),
      ).pipe(Effect.scoped)
    },
  )

  it.effect(
    "I12, I1: what does not open or is no submission is invalid, and can be retried",
    () => {
      const { sink, layer } = setup()
      return Effect.gen(function* () {
        const intake = yield* IntakeSessions.IntakeSessions
        const s = yield* sealedSession(intake)
        const other = yield* sealedSession(intake)
        const token = tokenOf(s)
        const canary = makeCanary()
        const good = sealFor(keyOf(s), token, content(canary))
        const flipped = Buffer.from(good.ct, "base64url")
        flipped[100] = (flipped[100] ?? 0) ^ 1
        const pad = (text: string | Buffer) => {
          const block = Buffer.alloc(4096, " ")
          Buffer.from(text as string).copy(block)
          return block
        }
        const withBytes = (plaintext: Buffer) => sealFor(keyOf(s), token, {}, { plaintext })
        for (const [title, sealed] of Object.entries({
          "another session's key": sealFor(keyOf(other), token, content(canary)),
          "another session's token": sealFor(keyOf(s), tokenOf(other), content(canary)),
          "a changed ciphertext": { ...good, ct: flipped.toString("base64url") },
          "another message's ephemeral key": {
            ...good,
            enc: sealFor(keyOf(s), token, content(canary)).enc,
          },
          "a point off the curve": { ...good, enc: Buffer.alloc(65, 4).toString("base64url") },
          "not JSON": withBytes(pad(canary)),
          "nothing but padding": withBytes(pad("")),
          "not UTF-8": withBytes(pad(Buffer.from([0x22, 0xff, 0xfe, 0x22]))),
          "JSON null": withBytes(pad("null")),
          "a list": withBytes(pad("[]")),
          "no fields": sealFor(keyOf(s), token, { storage: ONEPASSWORD }),
          "an unknown key": sealFor(keyOf(s), token, { ...content(canary), token }),
          "a value that is no string": sealFor(keyOf(s), token, {
            fields: { value: { value: [canary], sensitive: true } },
            storage: ONEPASSWORD,
          }),
          "no storage choice": sealFor(keyOf(s), token, { fields: content(canary).fields }),
        })) {
          const result = yield* intake.submitSealed(token, arrived(sealed))
          if (title === "a value that is no string") {
            expect(result, title).toEqual({ _tag: "invalid", fields: { value: "required" } })
          } else {
            expect(result, title).toEqual(MALFORMED)
          }
          expect(scanForLeaks(JSON.stringify(result))).toEqual([])
        }
        expect(sink.calls()).toBe(0)
        // The session is still open, and a field's own problem is still named.
        expect(yield* submitFor(intake, s, content("short"))).toEqual({
          _tag: "invalid",
          fields: { value: "too_short" },
        })
        expect(yield* intake.submitSealed(token, arrived(good))).toEqual(STORED)
        expect(sink.calls()).toBe(1)
      }).pipe(Effect.provide(layer))
    },
  )

  it.effect("I12, L1: a sealed link waits for its approval, with the token spent", () => {
    const { sink, layer } = setup()
    sink.setLinking(true)
    return Effect.gen(function* () {
      const intake = yield* IntakeSessions.IntakeSessions
      const s = yield* sealedSession(intake, { linkApproval: true })
      const link = { fields: { value: { reference: REF } }, storage: ONEPASSWORD }
      const result = yield* submitFor(intake, s, link)
      if (result._tag !== "confirming") throw new Error(`expected confirming, got ${result._tag}`)
      expect(sink.calls()).toBe(0)
      expect(yield* submitFor(intake, s, link)).toEqual({ _tag: "gone" })
      const approval = Option.getOrThrow(yield* result.link.claim)
      expect(yield* approval.settle(true)).toEqual(STORED)
      expect(sink.storedDigests()[0]?.links).toEqual([{ name: "value", reference: REF }])
    }).pipe(Effect.provide(layer))
  })

  it.effect("I12, I1: concurrent requests never hold more sessions than the cap", () => {
    const { layer } = setup()
    return Effect.gen(function* () {
      const intake = yield* IntakeSessions.IntakeSessions
      const tried = yield* Effect.all(
        Array.from({ length: MAX_PENDING_INTAKES + 5 }, () =>
          sealedSession(intake).pipe(
            Effect.as("created"),
            Effect.catchTag("TooManyPendingIntakes", () => Effect.succeed("refused")),
          ),
        ),
        { concurrency: "unbounded" },
      )
      expect(tried.filter((t) => t === "created")).toHaveLength(MAX_PENDING_INTAKES)
      expect(yield* intake.pendingCount).toBe(MAX_PENDING_INTAKES)
    }).pipe(Effect.provide(layer))
  })

  it.effect.each(ENDINGS)(
    "I12: the private key cannot be exported, and is dropped once the session is %s",
    (how) => {
      const { sink, layer } = setup()
      sink.setLinking(true)
      return Effect.gen(function* () {
        const intake = yield* IntakeSessions.IntakeSessions
        // Every key pair made meanwhile, held weakly: only the service can keep one.
        const made: Array<WeakRef<CryptoKey>> = []
        const extractable: Array<boolean> = []
        const original = crypto.subtle.generateKey
        yield* Effect.addFinalizer(() =>
          Effect.sync(() => void (crypto.subtle.generateKey = original)),
        )
        crypto.subtle.generateKey = async function (this: SubtleCrypto, ...args: Array<unknown>) {
          const pair = (await Reflect.apply(original, crypto.subtle, args)) as CryptoKeyPair
          made.push(new WeakRef(pair.privateKey))
          extractable.push(pair.privateKey.extractable)
          return pair
        } as typeof original

        const s = yield* sealedSession(intake, { linkApproval: true })
        expect(extractable).toEqual([false])
        const [key] = made
        const isAlive = Effect.gen(function* () {
          // A WeakRef keeps its target until the current job ends, so leave it first.
          for (let i = 0; i < 5; i++) {
            yield* Effect.promise(() => new Promise((resolve) => setImmediate(resolve)))
            collectGarbage()
          }
          return key?.deref() !== undefined
        })
        expect(yield* isAlive).toBe(true)
        yield* endBy(how, intake, s)
        expect(yield* isAlive).toBe(false)
        // The handle is what is left, and it still names the public key only.
        expect(keyOf(s)).toMatch(/^[A-Za-z0-9_-]{87}$/)
      }).pipe(Effect.scoped, Effect.provide(layer))
    },
  )
})
