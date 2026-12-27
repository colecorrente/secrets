/**
 * The localhost page's conversation with the server (I10). Browser code
 * (the localhost bundle), independent of `fetch` so it can be tested without
 * a browser.
 *
 * Submit:
 * 1. `POST <page>/hello {challenge}` with a fresh challenge. Unless the reply
 *    is a 200 `{status:"ready",proof}` whose proof verifies, nothing is sent:
 *    a 404 `{error:"gone"}` is `Gone`; anything else (a network error, a
 *    different server, a missing or wrong proof) is `NotRunning`.
 * 2. `POST <page> {challenge, fields}` (`{challenge, fields, storage}` when
 *    the session offered a store choice, I11) with another fresh challenge. A
 *    network error is `Unconfirmed` (the values may have arrived). A 404
 *    `{error:"gone"}` is `Gone` (the session ended before the store; the
 *    server cannot authenticate it without telling unknown tokens apart,
 *    I5). Any other reply counts only if its status matches its body and its
 *    proof verifies; otherwise it is `Unconfirmed`. The server's own 504
 *    `{error:"unconfirmed",proof}` means the same, so it needs no case. A 202
 *    `{status:"confirming",proof}` (a submit with a link, waiting for the
 *    user's approval in their MCP client) is proven like a 200 `stored`.
 *
 * A `stored` reply is exactly `{status, proof}`: the proof covers the
 * outcome only, so the page says where it stored from the user's own choice,
 * never from the reply.
 *
 * Cancel: `POST <page>/cancel {challenge}`. The form treats every result the
 * same (nothing is sent, so nothing can be lost); it waits only so the
 * session ends before the page says so.
 */

import { Schema } from "effect"
import { hasExactKeys, isPlainObject } from "../../domain/guards.ts"
import type { WireFields, WireStorage } from "../browser/wire.ts"
import { newChallenge, type ProofPurpose, type ProofResult, verifyProof } from "../proof.ts"
import { FieldProblems, SubmitOutcome } from "../session.ts"

export interface Reply {
  readonly status: number
  /** The parsed JSON body, or `undefined` when it was not JSON. */
  readonly body: unknown
}

/** POSTs JSON to a path relative to the page (`""`, `"/hello"`, `"/cancel"`). Rejects on network errors. */
export type Post = (suffix: "" | "/hello" | "/cancel", body: unknown) => Promise<Reply>

export const isGone = (reply: Reply): boolean =>
  reply.status === 404 &&
  isPlainObject(reply.body) &&
  hasExactKeys(reply.body, ["error"]) &&
  reply.body.error === "gone"

const decodeProblems = Schema.decodeUnknownOption(FieldProblems)

/** What a reply claims, if its status and body agree; the proof is not checked here. */
export const claimed = (
  purpose: ProofPurpose,
  reply: Reply,
): { readonly result: ProofResult; readonly proof: unknown } | undefined => {
  const body = reply.body
  if (!isPlainObject(body)) return undefined
  const proof = body.proof
  if (purpose === "hello") {
    return reply.status === 200 &&
      hasExactKeys(body, ["status", "proof"]) &&
      body.status === "ready"
      ? { result: { _tag: "ready" }, proof }
      : undefined
  }
  if (purpose === "cancel") {
    return reply.status === 200 &&
      hasExactKeys(body, ["status", "proof"]) &&
      body.status === "cancelled"
      ? { result: { _tag: "cancelled" }, proof }
      : undefined
  }
  if (reply.status === 200 && hasExactKeys(body, ["status", "proof"]) && body.status === "stored") {
    return { result: { _tag: "stored" }, proof }
  }
  if (
    reply.status === 202 &&
    hasExactKeys(body, ["status", "proof"]) &&
    body.status === "confirming"
  ) {
    return { result: { _tag: "confirming" }, proof }
  }
  if (
    reply.status === 400 &&
    hasExactKeys(body, ["error", "fields", "proof"]) &&
    body.error === "invalid"
  ) {
    const fields = decodeProblems(body.fields)
    return fields._tag === "Some"
      ? { result: { _tag: "invalid", fields: fields.value }, proof }
      : undefined
  }
  if (reply.status === 409 && hasExactKeys(body, ["error", "proof"]) && body.error === "exists") {
    return { result: { _tag: "exists" }, proof }
  }
  if (
    reply.status === 503 &&
    hasExactKeys(body, ["error", "proof"]) &&
    body.error === "unavailable"
  ) {
    return { result: { _tag: "unavailable" }, proof }
  }
  return undefined
}

const verified = async (
  key: CryptoKey,
  purpose: ProofPurpose,
  challenge: string,
  reply: Reply,
): Promise<ProofResult | undefined> => {
  const claim = claimed(purpose, reply)
  if (claim === undefined) return undefined
  return (await verifyProof(key, purpose, challenge, claim.result, claim.proof))
    ? claim.result
    : undefined
}

const cases = SubmitOutcome.cases

/**
 * Runs the submit conversation. `fields` is a thunk so the plain values are
 * built only after the server has proved itself. `storage` (I11) is sent
 * beside them when given.
 */
export const submitWithProof = async (
  key: CryptoKey,
  post: Post,
  fields: () => WireFields,
  storage?: WireStorage,
): Promise<SubmitOutcome> => {
  const hello = newChallenge()
  let greeting: Reply
  try {
    greeting = await post("/hello", { challenge: hello })
  } catch {
    return cases.NotRunning.make({})
  }
  if (isGone(greeting)) return cases.Gone.make({})
  if ((await verified(key, "hello", hello, greeting)) === undefined) {
    return cases.NotRunning.make({})
  }

  const challenge = newChallenge()
  let reply: Reply
  try {
    reply = await post(
      "",
      storage === undefined
        ? { challenge, fields: fields() }
        : { challenge, fields: fields(), storage },
    )
  } catch {
    return cases.Unconfirmed.make({})
  }
  if (isGone(reply)) return cases.Gone.make({})
  const result = await verified(key, "submit", challenge, reply)
  switch (result?._tag) {
    case "stored":
      return cases.Stored.make({})
    case "confirming":
      return cases.Confirming.make({})
    case "invalid":
      return cases.Rejected.make({ fields: result.fields })
    case "exists":
      return cases.Exists.make({})
    case "unavailable":
      return cases.Unavailable.make({})
    default:
      return cases.Unconfirmed.make({})
  }
}

/** Asks the server to end the session. Resolves whatever happens. */
export const cancelWithProof = async (key: CryptoKey, post: Post): Promise<boolean> => {
  const challenge = newChallenge()
  try {
    const reply = await post("/cancel", { challenge })
    return (await verified(key, "cancel", challenge, reply)) !== undefined
  } catch {
    return false
  }
}
