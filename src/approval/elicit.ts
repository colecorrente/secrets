/**
 * One MCP elicitation round trip in the revisions with a session, classified
 * (C1, I8).
 *
 * Get the requesting client's reverse channel, send one elicitation (form or
 * URL mode), wait at most `timeout`, and turn whatever happened into one of
 * a few fixed outcomes. The raw reverse client is used instead of
 * `McpServer.elicit`, which would interrupt on cancel and die (with the reply
 * quoted in a `SchemaError`) on a content mismatch.
 *
 * The outcome never carries an error or a cause: a failed request is only
 * `Failed` (or `Unsupported`), so nothing the client sent can reach a log or
 * a tool result through it (I8). The reply itself is returned untouched;
 * reading it is the caller's job, and the caller must not echo it.
 *
 * Interruption of the calling fiber (the MCP tool call was cancelled) is not
 * an outcome: it propagates, which interrupts the reverse request and sends
 * the client `notifications/cancelled`.
 */
import { Cause, type Duration, Effect, Exit, Option } from "effect"
import type { McpSchema } from "effect/ai"
import type { ElicitOutcome, ElicitRequest, UserChannelService } from "./UserChannel.ts"

/**
 * Send `request` to the client of `session` and wait at most `timeout`.
 * Never fails; see `ElicitOutcome`.
 */
export const elicit = (
  session: McpSchema.McpServerClient["Service"],
  request: ElicitRequest,
  timeout: Duration.Input,
): Effect.Effect<ElicitOutcome> =>
  session.getClient.pipe(
    Effect.flatMap((client) => client.elicit(request)),
    Effect.scoped,
    Effect.timeoutOption(timeout),
    Effect.exit,
    Effect.map(classify),
  )

const classify = (
  exit: Exit.Exit<Option.Option<McpSchema.ElicitResult>, unknown>,
): ElicitOutcome => {
  if (Exit.isFailure(exit)) {
    const failure = Cause.squash(exit.cause)
    const tag = (failure as { readonly _tag?: unknown } | null)?._tag
    return tag === "McpReverseOperationUnsupported" ? { _tag: "Unsupported" } : { _tag: "Failed" }
  }
  return Option.isNone(exit.value)
    ? { _tag: "TimedOut" }
    : { _tag: "Replied", reply: exit.value.value }
}

/**
 * The port over a client's session. The call that asks stays in flight while
 * the user answers, so there is never a question to withdraw.
 */
export const sessionChannel = (
  session: McpSchema.McpServerClient["Service"],
  completed: UserChannelService["completed"],
): UserChannelService => ({
  capabilities: Effect.succeed(session.clientCapabilities),
  elicit: (request, timeout) => elicit(session, request, timeout),
  completed,
  withdraw: Effect.succeed(false),
})
