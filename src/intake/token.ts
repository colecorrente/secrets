/**
 * Session tokens, page keys and CSP nonces (I1, I10), and the handles of
 * questions in MCP 2026-07-28 (C7, `src/mcp/bridge.ts`), which are tokens too.
 *
 * A token is 32 bytes (256 bits) from the platform CSPRNG
 * (`crypto.getRandomValues` via `SecureRandom.layerWebCrypto`, which is wired
 * in here and cannot be swapped by a caller), encoded as unpadded base64url:
 * 43 characters of `[A-Za-z0-9_-]`, safe in a URL path without escaping.
 *
 * Sessions are indexed by SHA-256 of the token, never by the token itself.
 * Looking a candidate up therefore hashes it first, so neither the map lookup
 * nor the final comparison runs in time that depends on how much of a real
 * token the candidate shares; the final check is `timingSafeEqual` on digests.
 */
import { createHash, timingSafeEqual } from "node:crypto"
import { Effect, Redacted } from "effect"
import { SecureRandom } from "effect/crypto"

export const TOKEN_BYTES = 32
export const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/
/** Candidates longer than this are hashed as a fixed dummy instead (bounded work). */
const MAX_CANDIDATE_LENGTH = 256

const randomBytes = (size: number): Effect.Effect<Uint8Array> =>
  Effect.gen(function* () {
    const random = yield* SecureRandom.SecureRandom
    return yield* random.randomBytes(size)
  }).pipe(Effect.provide(SecureRandom.layerWebCrypto))

const base64url = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64url")

/** A fresh session token. */
export const makeToken: Effect.Effect<string> = Effect.map(randomBytes(TOKEN_BYTES), base64url)

/** A fresh CSP nonce (128 bits), for one response. */
export const makeNonce: Effect.Effect<string> = Effect.map(randomBytes(16), base64url)

/** A fresh page key (256 bits) for one session's page authentication (see `proof.ts`). */
export const makePageKey: Effect.Effect<Redacted.Redacted<Uint8Array>> = Effect.map(
  randomBytes(32),
  (bytes) => Redacted.make(bytes, { label: "intake-page-key" }),
)

/** SHA-256 of a candidate token. Non-strings and oversized input hash a fixed dummy. */
export const digestToken = (candidate: unknown): Buffer => {
  const input =
    typeof candidate === "string" && candidate.length <= MAX_CANDIDATE_LENGTH ? candidate : "\u0000"
  return createHash("sha256").update(input, "utf8").digest()
}

/** Constant-time digest comparison. */
export const digestsEqual = (a: Uint8Array, b: Uint8Array): boolean =>
  a.length === b.length && timingSafeEqual(a, b)
