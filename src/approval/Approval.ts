/**
 * Approval (C1, C5, I6): ask the user, through MCP form-mode elicitation,
 * whether a frozen request may run, or whether an existing secret may be
 * replaced. Fails closed.
 *
 * Only one reply approves: `action: "accept"` with content exactly
 * `{ approve: true }`. Everything else is "not approved", each with a fixed
 * reason:
 *
 * - `unsupported`: the client declared no form-mode elicitation (nothing is
 *   sent), or the server reports the operation unsupported.
 * - `declined` / `cancelled`: the user said no or dismissed the dialog.
 * - `not-confirmed`: the user accepted the form with `approve` left `false`
 *   (the field's default), so a client that auto-accepts with defaults
 *   cannot approve.
 * - `invalid-reply`: accepted content of any other shape.
 * - `timed-out`: no reply within the timeout (the request is then
 *   interrupted, which sends the client `notifications/cancelled`).
 * - `failed`: the request failed (a JSON-RPC error reply, a reply that does
 *   not decode, a transport failure) or anything unexpected.
 *
 * The raw reverse client is used instead of `McpServer.elicit`, which would
 * interrupt on cancel and die (with the reply quoted in a `SchemaError`) on a
 * content mismatch. Nothing the client sent is logged or kept (I8): only the
 * fixed reason leaves this module.
 *
 * There is no caching (C5): every call asks.
 */
import { Cause, Context, Duration, Effect, Exit, Layer } from "effect"
import { McpSchema } from "effect/ai"
import { APPROVE_FIELD } from "./prompt.ts"

export type NotApprovedReason =
  | "unsupported"
  | "declined"
  | "cancelled"
  | "not-confirmed"
  | "invalid-reply"
  | "timed-out"
  | "failed"

export type ApprovalDecision =
  | { readonly approved: true }
  | { readonly approved: false; readonly reason: NotApprovedReason }

/**
 * What the single `approve` checkbox says. Fixed text chosen by the caller
 * (never agent text): the prompt itself carries the request.
 */
export interface ApprovalKind {
  readonly title: string
  readonly description: string
}

/** `run` (C1): the default. */
export const RUN_APPROVAL: ApprovalKind = {
  title: "Run this command",
  description: "Set to true, then accept, to run the command exactly as shown.",
}

/** `secret_request` on an existing secret (I6). */
export const OVERWRITE_APPROVAL: ApprovalKind = {
  title: "Replace this secret",
  description:
    "Set to true, then accept, to let the form that opens next replace the secret named above.",
}

export interface ApprovalService {
  /**
   * Show `prompt` to the user and wait for an answer. Never fails: every
   * problem is a "not approved" decision. Needs the requesting client's
   * session (`McpServerClient`), which MCP tool handlers have. `kind` only
   * changes the checkbox's label; the schema, its `default: false` and every
   * fail-closed rule are the same for every kind.
   */
  readonly ask: (
    prompt: string,
    kind?: ApprovalKind,
  ) => Effect.Effect<ApprovalDecision, never, McpSchema.McpServerClient>
}

export class Approval extends Context.Service<Approval, ApprovalService>()(
  "secrets/approval/Approval",
) {}

export interface ApprovalConfig {
  /** How long to wait for the user (default 10 minutes). */
  readonly timeout?: Duration.Input
}

export const DEFAULT_APPROVAL_TIMEOUT = Duration.minutes(10)

/**
 * The form: one boolean the user must set. `default: false` so "accept with
 * defaults" refuses. The only form-mode schema this server ever sends (I8).
 */
export const approvalSchemaFor = (kind: ApprovalKind) =>
  ({
    type: "object",
    properties: {
      [APPROVE_FIELD]: {
        type: "boolean",
        title: kind.title,
        description: kind.description,
        default: false,
      },
    },
    required: [APPROVE_FIELD],
  }) as const

/** The `run` approval form. */
export const approvalSchema = approvalSchemaFor(RUN_APPROVAL)

const notApproved = (reason: NotApprovedReason): ApprovalDecision => ({ approved: false, reason })

/** Form mode is supported when `elicitation` is declared with `form`, or with no mode at all. */
export const supportsFormElicitation = (capabilities: McpSchema.ClientCapabilities): boolean => {
  const elicitation: unknown = capabilities.elicitation
  if (typeof elicitation !== "object" || elicitation === null) return false
  const modes = elicitation as { readonly form?: unknown; readonly url?: unknown }
  return modes.form !== undefined || modes.url === undefined
}

/** Decide from the client's reply. Reads only the fields it needs; never echoes them. */
export const decide = (reply: unknown): ApprovalDecision => {
  if (typeof reply !== "object" || reply === null) return notApproved("failed")
  const { action, content } = reply as { readonly action?: unknown; readonly content?: unknown }
  if (action === "decline") return notApproved("declined")
  if (action === "cancel") return notApproved("cancelled")
  if (action !== "accept") return notApproved("invalid-reply")
  if (typeof content !== "object" || content === null || Array.isArray(content)) {
    return notApproved("invalid-reply")
  }
  const keys = Object.keys(content)
  if (keys.length !== 1 || keys[0] !== APPROVE_FIELD) return notApproved("invalid-reply")
  const value: unknown = (content as Record<string, unknown>)[APPROVE_FIELD]
  if (value === true) return { approved: true }
  if (value === false) return notApproved("not-confirmed")
  return notApproved("invalid-reply")
}

export const make = (config: ApprovalConfig = {}): ApprovalService => {
  const timeout = Duration.fromInputUnsafe(config.timeout ?? DEFAULT_APPROVAL_TIMEOUT)

  const ask: ApprovalService["ask"] = (prompt, kind = RUN_APPROVAL) =>
    Effect.gen(function* () {
      const session = yield* McpSchema.McpServerClient
      if (!supportsFormElicitation(session.clientCapabilities)) return notApproved("unsupported")
      const request = new McpSchema.ElicitRequestFormParams({
        mode: "form",
        message: prompt,
        requestedSchema: approvalSchemaFor(
          kind,
        ) as unknown as McpSchema.ElicitRequestFormParams["requestedSchema"],
      })
      const reply = yield* session.getClient.pipe(
        Effect.flatMap((client) => client.elicit(request)),
        Effect.scoped,
        Effect.timeoutOption(timeout),
        Effect.exit,
      )
      if (Exit.isFailure(reply)) {
        // Interruption of this request (the MCP call was cancelled) propagates
        // on its own; here it just means "not approved".
        const failure = Cause.squash(reply.cause)
        const tag = (failure as { readonly _tag?: unknown } | null)?._tag
        return notApproved(tag === "McpReverseOperationUnsupported" ? "unsupported" : "failed")
      }
      if (reply.value._tag === "None") return notApproved("timed-out")
      return decide(reply.value.value)
    }).pipe(
      // Defensive: no defect, and nothing from the client, escapes as a cause.
      Effect.catchCause(() => Effect.succeed(notApproved("failed"))),
    )

  return Approval.of({ ask })
}

/** Elicitation-based approval. */
export const layer = (config: ApprovalConfig = {}): Layer.Layer<Approval> =>
  Layer.succeed(Approval, make(config))
