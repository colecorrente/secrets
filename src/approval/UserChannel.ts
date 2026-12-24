/**
 * Who can be asked: the port through which a tool handler reaches the user.
 *
 * A handler asks, waits for the answer and goes on in the same fiber, with
 * everything it froze still in memory (C4). How the question travels depends
 * on the protocol revision of the call, and only an implementation of this
 * port knows it:
 *
 * - the older revisions have a session, and the server sends the client a
 *   request of its own (`sessionChannel`, `elicit.ts`);
 * - 2026-07-28 has none: the call in flight ends with the question, and the
 *   client brings the answer with a second call (`mcp/bridge.ts`, C7).
 *
 * `mcp/bridge.ts` provides the right one around every tool call. Without one,
 * nobody can be asked: every question is `Unsupported` (fail closed).
 */
import { Context, type Duration, Effect } from "effect"
import type { McpSchema } from "effect/ai"

/**
 * An elicitation request this server sends. `elicitationId` of a URL request
 * exists on the wire only in the revisions that know it.
 */
export type ElicitRequest = McpSchema.ElicitRequestFormParams | McpSchema.ElicitRequestURLParams

export type ElicitOutcome =
  /** The client answered. Untrusted: read only the fields you need. */
  | { readonly _tag: "Replied"; readonly reply: unknown }
  /** No answer within the timeout; the question is closed. */
  | { readonly _tag: "TimedOut" }
  /** The client cannot show this question; it was not asked. */
  | { readonly _tag: "Unsupported" }
  /** C6: taken back, since another request had waited its whole turn. */
  | { readonly _tag: "Withdrawn" }
  /** C7: too many questions are open already; it was not asked. */
  | { readonly _tag: "TooMany" }
  /** Anything else: a JSON-RPC error reply, a reply that does not decode, a transport failure. */
  | { readonly _tag: "Failed" }

export interface UserChannelService {
  /**
   * What the client declared, for the request it has in flight now. In
   * 2026-07-28 every request declares its own.
   */
  readonly capabilities: Effect.Effect<McpSchema.ClientCapabilities>
  /** Ask, and wait at most `timeout`. Never fails; see `ElicitOutcome`. */
  readonly elicit: (request: ElicitRequest, timeout: Duration.Input) => Effect.Effect<ElicitOutcome>
  /** Tell the client that what a URL request was for has ended, where the revision has a way to. */
  readonly completed: (elicitationId: string) => Effect.Effect<void>
  /**
   * C6: take back the open question if no call of the client waits for what
   * comes after it. Whether it was taken back: its `elicit` then ends as
   * `Withdrawn`, and no answer can reach it any more.
   */
  readonly withdraw: Effect.Effect<boolean>
}

/** Nobody can be asked. */
export const NOBODY: UserChannelService = {
  capabilities: Effect.succeed({}),
  elicit: () => Effect.succeed({ _tag: "Unsupported" }),
  completed: () => Effect.void,
  withdraw: Effect.succeed(false),
}

/** The user of the call this fiber serves. */
export const UserChannel = Context.Reference<UserChannelService>("secrets/approval/UserChannel", {
  defaultValue: () => NOBODY,
})
