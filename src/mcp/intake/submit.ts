/**
 * `secret_submit`: the MCP App's way to send the form (I2, I5).
 *
 * App-only (visibility `["app"]`), and it also needs the session's token,
 * since a host might not enforce visibility. A model that can see it anyway
 * learns nothing: without the token every call answers `gone` or `invalid`
 * exactly as for any other unknown token (I5); with a token (only if the host
 * leaked `_meta` into its context) it could store a value of its own choosing
 * under the requested name or cancel the form, which the security model
 * already lists as the host's responsibility.
 */
import { Cause, Effect } from "effect"
import type { IntakeSessions } from "../../intake/IntakeSessions.ts"
import { parseSubmitArgs } from "./args.ts"
import { MALFORMED, submitBody, submitResult, submitUnconfirmedResult } from "./messages.ts"

/**
 * `{ token, fields }` or `{ token, cancel: true }`. Takes the raw arguments;
 * reads only what it needs and never echoes anything.
 */
export const handleSubmit = (sessions: IntakeSessions["Service"], input: unknown) =>
  Effect.gen(function* () {
    const args = parseSubmitArgs(input)
    if (args === undefined) return submitResult(MALFORMED)
    if (args._tag === "cancel") {
      const result = yield* sessions.cancel(args.token)
      return submitResult(result._tag === "cancelled" ? { status: "cancelled" } : { error: "gone" })
    }
    return submitResult(submitBody(yield* sessions.submit(args.token, args.submitted)))
  })

/**
 * `handleSubmit` as registered: interruption propagates; any other failure is
 * a result without `structuredContent`, which the App shows as "sent, but not
 * confirmed". The cause is never logged.
 */
export const handleSubmitSafely = (sessions: IntakeSessions["Service"], input: unknown) =>
  handleSubmit(sessions, input).pipe(
    Effect.catchCause((cause) =>
      Cause.hasInterruptsOnly(cause)
        ? Effect.failCause(cause)
        : Effect.succeed(submitUnconfirmedResult()),
    ),
  )
