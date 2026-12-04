/**
 * I10: the page's proof checks (`src/ui/proof.ts`, `src/ui/local/protocol.ts`)
 * against the server's proofs (`src/intake/proof.ts`), under Node's WebCrypto.
 */
import { randomBytes } from "node:crypto"
import { Redacted } from "effect"
import fc from "fast-check"
import { describe, expect, it } from "vitest"
import { makeCanary } from "../../test/support/canary.ts"
import { scanForLeaks } from "../../test/support/leak-scanner.ts"
import * as Server from "../intake/proof.ts"
import { cancelWithProof, type Post, type Reply, submitWithProof } from "./local/protocol.ts"
import * as Page from "./proof.ts"

const rawKey = () => new Uint8Array(randomBytes(32))
const keyOf = async (raw: Uint8Array) => {
  const key = await Page.importPageKey(Buffer.from(raw).toString("base64url"))
  if (key === undefined) throw new Error("import failed")
  return key
}

const results: ReadonlyArray<Server.ProofResult> = [
  { _tag: "ready" },
  { _tag: "stored" },
  { _tag: "exists" },
  { _tag: "unavailable" },
  { _tag: "cancelled" },
  { _tag: "invalid", fields: {} },
  { _tag: "invalid", fields: { b: "too_short", a: "invalid_characters" } },
]

describe("proof messages", () => {
  it("I10: the page and the server build identical messages", () => {
    for (const purpose of ["hello", "submit", "cancel"] as const) {
      for (const result of results) {
        const challenge = Page.newChallenge()
        expect(Page.proofMessage(purpose, challenge, result)).toBe(
          Server.proofMessage(purpose, challenge, result),
        )
      }
    }
    // Field order does not matter; problems are part of the message.
    expect(Server.resultText({ _tag: "invalid", fields: { b: "required", a: "too_long" } })).toBe(
      "invalid:a=too_long,b=required",
    )
  })

  it("I10: a server proof verifies on the page only for the same key, purpose, challenge and result", async () => {
    const raw = rawKey()
    const key = await keyOf(raw)
    const other = await keyOf(rawKey())
    const challenge = Page.newChallenge()
    for (const result of results) {
      const proof = Server.prove(Redacted.make(raw), "submit", challenge, result)
      expect(await Page.verifyProof(key, "submit", challenge, result, proof)).toBe(true)
      expect(await Page.verifyProof(other, "submit", challenge, result, proof)).toBe(false)
      expect(await Page.verifyProof(key, "hello", challenge, result, proof)).toBe(false)
      expect(await Page.verifyProof(key, "submit", Page.newChallenge(), result, proof)).toBe(false)
      for (const different of results) {
        if (Server.resultText(different) === Server.resultText(result)) continue
        expect(await Page.verifyProof(key, "submit", challenge, different, proof)).toBe(false)
      }
    }
    for (const junk of [undefined, 1, "", "x", "A".repeat(43), "A".repeat(44), "!!!"]) {
      expect(await Page.verifyProof(key, "hello", challenge, { _tag: "ready" }, junk)).toBe(false)
    }
  })

  it("I10: challenges are fresh 256-bit values; keys import only from 32 bytes", async () => {
    const seen = new Set(Array.from({ length: 200 }, Page.newChallenge))
    expect(seen.size).toBe(200)
    for (const c of seen) expect(c).toMatch(/^[A-Za-z0-9_-]{43}$/)
    for (const bad of ["", "AAAA", "A".repeat(44), `${"A".repeat(42)}=`, "+".repeat(43)]) {
      expect(await Page.importPageKey(bad)).toBeUndefined()
    }
    const key = await keyOf(rawKey())
    expect(key.extractable).toBe(false)
    expect(key.usages).toEqual(["verify"])
  })

  it("base64url round-trips (property)", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 64 }), (bytes) => {
        expect(Page.fromBase64url(Page.toBase64url(bytes))).toEqual(bytes)
        expect(Page.toBase64url(bytes)).toBe(Buffer.from(bytes).toString("base64url"))
      }),
    )
  })
})

describe("the page's protocol (I10)", () => {
  /** A fake server; `answer` decides each reply, the requests are recorded. */
  const fake = (answer: (suffix: string, body: { challenge: string }) => Reply | "drop") => {
    const sent: Array<{ suffix: string; body: unknown }> = []
    const post: Post = async (suffix, body) => {
      sent.push({ suffix, body })
      const reply = answer(suffix, body as { challenge: string })
      if (reply === "drop") throw new TypeError("network")
      return reply
    }
    return { post, sent }
  }
  const proven = (
    raw: Uint8Array,
    purpose: Server.ProofPurpose,
    challenge: string,
    result: Server.ProofResult,
    status: number,
    body: Record<string, unknown>,
  ): Reply => ({
    status,
    body: { ...body, proof: Server.prove(Redacted.make(raw), purpose, challenge, result) },
  })
  const real =
    (raw: Uint8Array) =>
    (suffix: string, body: { challenge: string }): Reply =>
      suffix === "/hello"
        ? proven(raw, "hello", body.challenge, { _tag: "ready" }, 200, { status: "ready" })
        : proven(raw, "submit", body.challenge, { _tag: "stored" }, 200, { status: "stored" })

  it("I10: with a real server, values go out only after a valid hello, and stored is trusted", async () => {
    const raw = rawKey()
    const c = makeCanary()
    const { post, sent } = fake(real(raw))
    let built = 0
    const outcome = await submitWithProof(await keyOf(raw), post, () => {
      built++
      return { value: { value: c, sensitive: true } }
    })
    expect(outcome._tag).toBe("Stored")
    expect(built).toBe(1)
    expect(sent.map((x) => x.suffix)).toEqual(["/hello", ""])
    expect(scanForLeaks(JSON.stringify(sent[0]))).toEqual([])
  })

  it("I10: an impostor that echoes, replays or guesses never receives the values", async () => {
    const raw = rawKey()
    const key = await keyOf(raw)
    // A proof captured from the real server for some other challenge.
    const captured = real(raw)("/hello", { challenge: Page.newChallenge() })
    const impostors: Array<(suffix: string, body: { challenge: string }) => Reply | "drop"> = [
      (_s, body) => ({ status: 200, body: { status: "ready", proof: body.challenge } }),
      () => captured,
      () => ({ status: 200, body: { status: "ready", proof: "A".repeat(43) } }),
      () => ({ status: 200, body: { status: "ready" } }),
      () => ({ status: 200, body: { status: "stored" } }),
      () => ({ status: 200, body: undefined }),
      () => "drop",
      // The real server's proof, but from another session's key.
      (s, body) => real(rawKey())(s, body),
    ]
    for (const impostor of impostors) {
      const { post, sent } = fake(impostor)
      let built = 0
      const outcome = await submitWithProof(key, post, () => {
        built++
        return { value: { value: makeCanary(), sensitive: true } }
      })
      expect(outcome._tag).toBe("NotRunning")
      expect(built).toBe(0)
      expect(sent.map((x) => x.suffix)).toEqual(["/hello"])
    }
  })

  it("I10: after a valid hello, an unauthenticated or replayed answer is Unconfirmed, never Stored", async () => {
    const raw = rawKey()
    const key = await keyOf(raw)
    const capturedStored = proven(raw, "submit", Page.newChallenge(), { _tag: "stored" }, 200, {
      status: "stored",
    })
    const helloOk = (body: { challenge: string }) => real(raw)("/hello", body)
    for (const reply of [
      capturedStored,
      { status: 200, body: { status: "stored" } },
      { status: 200, body: { status: "stored", proof: "x" } },
      { status: 500, body: undefined },
      "drop" as const,
    ]) {
      const { post } = fake((suffix, body) => (suffix === "/hello" ? helloOk(body) : reply))
      const outcome = await submitWithProof(key, post, () => ({
        value: { value: "x".repeat(9), sensitive: true },
      }))
      expect(outcome._tag).toBe("Unconfirmed")
    }
    // An authenticated rejection keeps its field problems; gone is taken as is.
    const { post } = fake((suffix, body) =>
      suffix === "/hello"
        ? helloOk(body)
        : proven(
            raw,
            "submit",
            body.challenge,
            { _tag: "invalid", fields: { value: "too_short" } },
            400,
            {
              error: "invalid",
              fields: { value: "too_short" },
            },
          ),
    )
    expect(await submitWithProof(key, post, () => ({}))).toEqual({
      _tag: "Rejected",
      fields: { value: "too_short" },
    })
    const gone = fake((suffix, body) =>
      suffix === "/hello" ? helloOk(body) : { status: 404, body: { error: "gone" } },
    )
    expect((await submitWithProof(key, gone.post, () => ({})))._tag).toBe("Gone")
  })

  it("I1: cancel posts only a challenge and reports whether the server confirmed", async () => {
    const raw = rawKey()
    const key = await keyOf(raw)
    const ok = fake((_s, body) =>
      proven(raw, "cancel", body.challenge, { _tag: "cancelled" }, 200, { status: "cancelled" }),
    )
    expect(await cancelWithProof(key, ok.post)).toBe(true)
    expect(ok.sent).toHaveLength(1)
    expect(Object.keys(ok.sent[0]!.body as object)).toEqual(["challenge"])
    expect(await cancelWithProof(key, fake(() => "drop").post)).toBe(false)
    expect(
      await cancelWithProof(key, fake(() => ({ status: 404, body: { error: "gone" } })).post),
    ).toBe(false)
  })
})
