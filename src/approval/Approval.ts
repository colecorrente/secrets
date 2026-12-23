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
 * - `declined` / `cancelled`: the user said no or dismissed the dialog, or the
 *   client did without asking them (its reply does not say which).
 * - `not-confirmed`: the user accepted the form with `approve` left `false`
 *   (the field's default), so a client that auto-accepts with defaults
 *   cannot approve.
 * - `invalid-reply`: accepted content of any other shape.
 * - `timed-out`: no reply within the timeout (the request is then
 *   interrupted, which sends the client `notifications/cancelled`).
 * - `failed`: the request failed (a JSON-RPC error reply, a reply that does
 *   not decode, a transport failure) or anything unexpected.
 * - `busy`: the gate below was not free in time; nobody was asked.
 * - `leftovers`: something an earlier command started may still be alive, so
 *   nobody was asked (C6).
 * - `too-long`: the prompt is over `MAX_PROMPT_CHARS`, or its note over
 *   `MAX_NOTE_CHARS`, so a client might cut it; nobody was asked (C3).
 *
 * The round trip itself is `elicit.ts`. Nothing the client sent is logged or
 * kept (I8): only the fixed reason leaves this module.
 *
 * There is no caching (C5): every call asks.
 *
 * C6: one gate per server. Whoever shows an approval prompt holds it from
 * before the prompt until the answer, and `run` until the approved command
 * is gone too (`exclusively`). A command runs as the user and can write to
 * the client's end of our stdin, so an accept it forges must find no prompt
 * open. The gate is first come, first served. Waiting for it is bounded
 * (`APPROVAL_GATE_WAIT_SECONDS`), ends with nobody asked, and an interrupted
 * caller (a cancelled tool call) leaves the queue. It is held in the caller's
 * scope, so success, failure and interruption all release it, after the
 * caller's own finalizers (which kill a running command).
 *
 * Order of locks: the gate, then the per-user lock (`guard/Exclusive.ts`),
 * never the other way round: nothing that holds the per-user lock asks.
 */
import { Context, Duration, Effect, Layer, Option, Schema, Semaphore } from "effect"
import { McpSchema } from "effect/ai"
import { APPROVAL_GATE_WAIT_SECONDS, APPROVAL_TIMEOUT_DEFAULT_SECONDS } from "../domain/limits.ts"
import { elicit } from "./elicit.ts"
import { type ApprovalKind, APPROVE_FIELD, RUN_APPROVAL } from "./kinds.ts"
import { type ApprovalPrompt, MAX_NOTE_CHARS, MAX_PROMPT_CHARS } from "./layout.ts"

export { type ApprovalKind, OVERWRITE_APPROVAL, RUN_APPROVAL } from "./kinds.ts"

export type NotApprovedReason =
  | "unsupported"
  | "declined"
  | "cancelled"
  | "not-confirmed"
  | "invalid-reply"
  | "timed-out"
  | "failed"
  | "busy"
  | "leftovers"
  | "too-long"

export type ApprovalDecision =
  | { readonly approved: true }
  | { readonly approved: false; readonly reason: NotApprovedReason }

/** Why nobody was asked, as an agent is told (fixed text; no period: callers append). */
export const NOT_ASKED_TEXT = {
  busy:
    "Another approval is waiting for the user's answer, or a command is still running in this " +
    `server. This request waited ${APPROVAL_GATE_WAIT_SECONDS} seconds for it, and the user was ` +
    "not asked. Try again when it has finished",
  leftovers:
    "Processes left behind by an earlier command could not be stopped, so the user was not " +
    "asked. Restart the secrets server",
  "too-long":
    `The approval prompt would be longer than ${MAX_PROMPT_CHARS} characters, which a client may ` +
    "cut off, so the user was not asked",
} as const satisfies Partial<Record<NotApprovedReason, string>>

/** C6: the gate was not free within the bounded wait. Nobody was asked and nothing was done. */
export class ApprovalBusy extends Schema.TaggedError<ApprovalBusy>()("ApprovalBusy", {}) {
  override get message(): string {
    return NOT_ASKED_TEXT.busy
  }
}

/**
 * Show `prompt` to the user and wait for an answer. Never fails: every
 * problem is a "not approved" decision. Needs the requesting client's
 * session (`McpServerClient`), which MCP tool handlers have. `kind` only
 * changes the checkbox's label; the schema, its `default: false` and every
 * fail-closed rule are the same for every kind.
 */
export type Ask = (
  prompt: ApprovalPrompt,
  kind?: ApprovalKind,
) => Effect.Effect<ApprovalDecision, never, McpSchema.McpServerClient>

export interface ApprovalService {
  /** C6: wait for the gate, ask, and release it with the answer. */
  readonly ask: Ask
  /**
   * C6: wait for the gate, then run `body` while holding it, for a caller
   * that does more under it than ask: read what the prompt shows, so it is
   * current when shown, and run what was approved. `body` asks with the `Ask`
   * it is given; `ask` above would wait for the gate `body` holds.
   */
  readonly exclusively: <A, E, R>(
    body: (ask: Ask) => Effect.Effect<A, E, R>,
  ) => Effect.Effect<A, E | ApprovalBusy, R>
}

export class Approval extends Context.Service<Approval, ApprovalService>()(
  "secrets/approval/Approval",
) {}

export interface ApprovalConfig {
  /** How long to wait for the user (default 10 minutes). */
  readonly timeout?: Duration.Input
  /**
   * C6: whether everything earlier commands started is gone, looked at before
   * each prompt (the guard's `cleared`). Required, so that it cannot be left out
   * by mistake.
   */
  readonly cleared: Effect.Effect<boolean>
}

export const DEFAULT_APPROVAL_TIMEOUT = Duration.seconds(APPROVAL_TIMEOUT_DEFAULT_SECONDS)

/**
 * The form: one boolean the user must set. `default: false` so "accept with
 * defaults" refuses. The only form-mode schema this server ever sends (I8).
 * Its label is fixed text; its description is the prompt's note (C3).
 */
export const approvalSchemaFor = (kind: ApprovalKind, note: string) =>
  ({
    type: "object",
    properties: {
      [APPROVE_FIELD]: {
        type: "boolean",
        title: kind.title,
        description: note,
        default: false,
      },
    },
    required: [APPROVE_FIELD],
  }) as const

const notApproved = (reason: NotApprovedReason): ApprovalDecision => ({ approved: false, reason })

/** Form mode is supported when `elicitation` is declared with `form`, or with no mode at all. */
export const supportsFormElicitation = (capabilities: McpSchema.ClientCapabilities): boolean => {
  const elicitation: unknown = capabilities.elicitation
  if (typeof elicitation !== "object" || elicitation === null) return false
  const modes = elicitation as { readonly form?: unknown; readonly url?: unknown }
  return modes.form !== undefined || modes.url === undefined
}

/** The form-mode elicitation that shows `prompt` with the `kind` checkbox. */
const approvalRequest = (prompt: ApprovalPrompt, kind: ApprovalKind) =>
  new McpSchema.ElicitRequestFormParams({
    mode: "form",
    message: prompt.message,
    requestedSchema: approvalSchemaFor(
      kind,
      prompt.note,
    ) as unknown as McpSchema.ElicitRequestFormParams["requestedSchema"],
  })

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

export const make = (config: ApprovalConfig): ApprovalService => {
  const timeout = Duration.fromInputUnsafe(config.timeout ?? DEFAULT_APPROVAL_TIMEOUT)
  const gate = Semaphore.makeUnsafe(1)

  /** Asks at once: only for a caller that holds the gate. */
  const askNow: Ask = (prompt, kind = RUN_APPROVAL) =>
    Effect.gen(function* () {
      const session = yield* McpSchema.McpServerClient
      if (!supportsFormElicitation(session.clientCapabilities)) return notApproved("unsupported")
      if (prompt.message.length > MAX_PROMPT_CHARS || prompt.note.length > MAX_NOTE_CHARS) {
        return notApproved("too-long")
      }
      if (!(yield* config.cleared)) return notApproved("leftovers")
      const outcome = yield* elicit(session, approvalRequest(prompt, kind), timeout)
      switch (outcome._tag) {
        case "Replied":
          return decide(outcome.reply)
        case "TimedOut":
          return notApproved("timed-out")
        case "Unsupported":
          return notApproved("unsupported")
        default:
          return notApproved("failed")
      }
    }).pipe(
      // Defensive: no defect, and nothing from the client, escapes as a cause.
      Effect.catchCause(() => Effect.succeed(notApproved("failed"))),
    )

  const exclusively: ApprovalService["exclusively"] = (body) =>
    Effect.scoped(
      Effect.gen(function* () {
        // The permit belongs to this scope from the step that takes it, also
        // when the wait ends or is interrupted at that very moment.
        const permit = yield* Semaphore.takeScoped(gate, 1).pipe(
          Effect.timeoutOption(Duration.seconds(APPROVAL_GATE_WAIT_SECONDS)),
        )
        if (Option.isNone(permit)) return yield* new ApprovalBusy()
        return yield* body(askNow)
      }),
    )

  const ask: Ask = (prompt, kind) =>
    exclusively((now) => now(prompt, kind)).pipe(
      Effect.catchTag("ApprovalBusy", () => Effect.succeed(notApproved("busy"))),
    )

  return Approval.of({ ask, exclusively })
}

/** Elicitation-based approval, with a gate of its own (C6: one per server). */
export const layer = (config: ApprovalConfig): Layer.Layer<Approval> =>
  Layer.sync(Approval, () => make(config))
