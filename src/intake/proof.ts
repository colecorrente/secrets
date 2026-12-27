/**
 * Server authentication for the localhost page (I10).
 *
 * Each session has a random 256-bit page key. The server embeds it in the
 * page it serves (server to browser, over loopback; never in a URL, a log or
 * a tool result). Before the page sends any value it sends a fresh random
 * challenge and requires `proof = HMAC-SHA-256(key, message)` back; every
 * reply that reports an outcome is authenticated the same way, so a process
 * that takes over the port after our server is gone can neither collect
 * values (the page sends nothing without a valid proof) nor make the page
 * claim an outcome (it cannot compute one).
 *
 * The message binds the purpose, the challenge and the result, so a proof
 * for one purpose or challenge is useless for another, and echoing or
 * replaying a request gives nothing:
 *
 *   "secrets-intake/v1" LF purpose LF challenge LF result
 *
 * - purpose `hello`, result `ready`
 * - purpose `submit`, result `stored` | `confirming` | `exists` |
 *   `unavailable` | `unconfirmed` | `invalid:` + the sorted `field=problem`
 *   pairs joined by `,`
 *   (`confirming`: a submit with a link was accepted and waits for the
 *   user's link approval in their MCP client; L1)
 * - purpose `cancel`, result `cancelled`
 *
 * The browser side is `src/ui/proof.ts`; `src/ui/proof.test.ts` checks that
 * both build the same messages.
 */
import { createHmac } from "node:crypto"
import { Redacted } from "effect"
import type { FieldProblem } from "./validate.ts"

export type ProofPurpose = "hello" | "submit" | "cancel"

export type ProofResult =
  | { readonly _tag: "ready" }
  | { readonly _tag: "stored" }
  | { readonly _tag: "confirming" }
  | { readonly _tag: "exists" }
  | { readonly _tag: "unavailable" }
  | { readonly _tag: "unconfirmed" }
  | { readonly _tag: "cancelled" }
  | { readonly _tag: "invalid"; readonly fields: Readonly<Record<string, FieldProblem>> }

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

/** The proof for one reply, unpadded base64url. */
export const prove = (
  key: Redacted.Redacted<Uint8Array>,
  purpose: ProofPurpose,
  challenge: string,
  result: ProofResult,
): string =>
  createHmac("sha256", Redacted.value(key))
    .update(proofMessage(purpose, challenge, result), "utf8")
    .digest("base64url")
