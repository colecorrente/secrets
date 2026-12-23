/**
 * `secret_submit`: the MCP App's way to send the form (I2, I5, I12).
 *
 * The call travels through the MCP client, which may log it. So it carries
 * what the user entered only sealed for the session it belongs to (I12): this
 * handler passes the ciphertext on, and the session opens it. Nothing else is
 * accepted.
 *
 * App-only (visibility `["app"]`), and it also needs the session's token,
 * since a host might not enforce visibility. A model that can see it anyway
 * learns nothing: without the token every call answers `gone` or `invalid`
 * exactly as for any other unknown token (I5); with a token (only if the host
 * leaked `_meta` into its context) it could store a value of its own choosing
 * under the requested name or cancel the form, which the security model
 * already lists as the host's responsibility.
 *
 * L1: a submit that carries a link spends the token and stores nothing.
 * This call is the client's request in flight, so the link approval is
 * asked inside it (form-mode elicitation to the same client), the session
 * is settled, and the final result (`stored`, `declined`, `failed`, or the
 * error `exists`) is returned from the same call. The result never contains
 * a reference.
 */
import { Cause, Effect, Option } from "effect"
import { McpSchema } from "effect/ai"
import type { IntakeSessions, PendingLink } from "../../intake/IntakeSessions.ts"
import { parseSubmitArgs } from "./args.ts"
import { askLinkApproval, type LinkDeps } from "./link.ts"
import {
  linkOutcomeBody,
  MALFORMED,
  submitBody,
  submitResult,
  submitUnconfirmedResult,
} from "./messages.ts"

export interface SubmitDeps extends LinkDeps {
  readonly sessions: IntakeSessions["Service"]
}

/**
 * L1: ask the link approval inside this call and settle. If another call
 * already claimed it, wait for its outcome. Without a client to ask, store
 * nothing.
 */
const confirmLink = (deps: SubmitDeps, link: PendingLink) =>
  Effect.gen(function* () {
    const claimed = yield* link.claim
    if (Option.isNone(claimed)) return linkOutcomeBody(yield* link.outcome)
    const client = yield* Effect.serviceOption(McpSchema.McpServerClient)
    if (Option.isNone(client)) return linkOutcomeBody(yield* claimed.value.settle(false))
    return linkOutcomeBody(yield* askLinkApproval(deps, claimed.value, client.value))
  })

/**
 * `{ token, sealed: { enc, ct } }` or `{ token, cancel: true }`. Takes the raw
 * arguments; reads only what it needs and never echoes anything.
 */
export const handleSubmit = (deps: SubmitDeps, input: unknown) =>
  Effect.gen(function* () {
    const { sessions } = deps
    const args = parseSubmitArgs(input)
    if (args === undefined) return submitResult(MALFORMED)
    if (args._tag === "cancel") {
      const result = yield* sessions.cancelSealed(args.token)
      return submitResult(result._tag === "cancelled" ? { status: "cancelled" } : { error: "gone" })
    }
    const result = yield* sessions.submitSealed(args.token, args.sealed)
    if (result._tag === "confirming") return submitResult(yield* confirmLink(deps, result.link))
    return submitResult(submitBody(result))
  })

/**
 * `handleSubmit` as registered: interruption propagates; any other failure is
 * a result without `structuredContent`, which the App shows as "sent, but not
 * confirmed". The cause is never logged.
 */
export const handleSubmitSafely = (deps: SubmitDeps, input: unknown) =>
  handleSubmit(deps, input).pipe(
    Effect.catchCause((cause) =>
      Cause.hasInterruptsOnly(cause)
        ? Effect.failCause(cause)
        : Effect.succeed(submitUnconfirmedResult()),
    ),
  )
