/**
 * The page side of server authentication (I10); the server side is
 * `src/intake/proof.ts`, and `proof.test.ts` checks both build the same
 * messages. Uses WebCrypto only (available in a secure context, which
 * `http://127.0.0.1` is, and in Node for tests). No DOM.
 *
 *   message = "secrets-intake/v1" LF purpose LF challenge LF result
 *   proof   = base64url(HMAC-SHA-256(pageKey, message))
 *
 * `confirming` (purpose `submit`, result text `confirming`) is proven like
 * `stored`: a submit with a link was accepted and waits for the user's link
 * approval in their MCP client (L1, I10).
 */
import type { FieldProblems } from "./session.ts"

export type ProofPurpose = "hello" | "submit" | "cancel"

export type ProofResult =
  | { readonly _tag: "ready" }
  | { readonly _tag: "stored" }
  | { readonly _tag: "confirming" }
  | { readonly _tag: "exists" }
  | { readonly _tag: "unavailable" }
  | { readonly _tag: "cancelled" }
  | { readonly _tag: "invalid"; readonly fields: FieldProblems }

export const resultText = (result: ProofResult): string => {
  if (result._tag !== "invalid") return result._tag
  const pairs = Object.entries(result.fields)
    .map(([field, problem]) => `${field}=${problem}`)
    .sort()
  return `invalid:${pairs.join(",")}`
}

export const proofMessage = (
  purpose: ProofPurpose,
  challenge: string,
  result: ProofResult,
): string => ["secrets-intake/v1", purpose, challenge, resultText(result)].join("\n")

const BASE64URL = /^[A-Za-z0-9_-]*$/

/** Unpadded base64url to bytes; `undefined` for anything malformed. */
export const fromBase64url = (text: string): Uint8Array<ArrayBuffer> | undefined => {
  if (!BASE64URL.test(text) || text.length % 4 === 1) return undefined
  const padded = text.replaceAll("-", "+").replaceAll("_", "/")
  try {
    const binary = atob(padded + "=".repeat((4 - (padded.length % 4)) % 4))
    return Uint8Array.from(binary, (c) => c.charCodeAt(0))
  } catch {
    return undefined
  }
}

export const toBase64url = (bytes: Uint8Array): string =>
  btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "")

/** A fresh challenge: 32 random bytes, unpadded base64url (43 characters). */
export const newChallenge = (): string => toBase64url(crypto.getRandomValues(new Uint8Array(32)))

/** Whether this context can authenticate the server at all (secure context + WebCrypto). */
export const canVerify = (): boolean =>
  typeof crypto !== "undefined" &&
  typeof crypto.subtle !== "undefined" &&
  typeof crypto.getRandomValues === "function"

/**
 * Imports the page key as a non-extractable HMAC key usable only to verify.
 * The raw bytes are zeroed after import. `undefined` when malformed.
 */
export const importPageKey = async (encoded: string): Promise<CryptoKey | undefined> => {
  const raw = fromBase64url(encoded)
  if (raw === undefined || raw.length !== 32) return undefined
  try {
    return await crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, [
      "verify",
    ])
  } catch {
    return undefined
  } finally {
    raw.fill(0)
  }
}

/** Constant-time verification of a proof (WebCrypto `verify`). Never throws. */
export const verifyProof = async (
  key: CryptoKey,
  purpose: ProofPurpose,
  challenge: string,
  result: ProofResult,
  proof: unknown,
): Promise<boolean> => {
  if (typeof proof !== "string") return false
  const mac = fromBase64url(proof)
  if (mac === undefined || mac.length !== 32) return false
  try {
    return await crypto.subtle.verify(
      "HMAC",
      key,
      mac,
      new TextEncoder().encode(proofMessage(purpose, challenge, result)),
    )
  } catch {
    return false
  }
}
