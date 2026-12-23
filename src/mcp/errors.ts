/**
 * Tool errors: the one place the text of a failed tool call is assembled.
 *
 * Tool results and errors are what the model sees, so a message is built only
 * from fixed text and validated names (S1, S7). Provider and runner errors
 * already follow that rule; a tool adds the suffix that says nothing
 * happened, so the agent never has to guess whether it should retry.
 */
import { Schema } from "effect"
import type { NotApprovedReason } from "../approval/Approval.ts"

/** The failure the Toolkit tools (`secrets_list`, `run`) report. */
export class SecretsToolError extends Schema.TaggedError<SecretsToolError>()("SecretsToolError", {
  message: Schema.String,
}) {}

/** Appended when a `run` stopped before the command started. */
export const NOTHING_RUN = ". Nothing was run."

/** Appended when a `secret_request` or `secret_submit` stopped before anything was stored. */
export const NOTHING_STORED = ". Nothing was stored."

/**
 * Who said no to a prompt. Some clients answer by themselves (a headless
 * mode, a hook, a kind of prompt they cannot show), and the protocol does not
 * tell that answer from the user's.
 */
export const BY_WHOM = "by the user or by the client without asking them"

/** After such a no: the user should hear of it, and nobody is helped by asking in a loop. */
export const TELL_THE_USER =
  "Tell the user, and do not try again unless they ask: if they saw no prompt, their client " +
  "answered for them."

/** `TELL_THE_USER`, appended to a refused approval whose no may not be the user's; else nothing. */
export const adviceAfterNo = (reason: NotApprovedReason): string =>
  reason === "declined" || reason === "cancelled" ? ` ${TELL_THE_USER}` : ""

export type OutcomeSuffix = typeof NOTHING_RUN | typeof NOTHING_STORED

/** A tool error with fixed text. */
export const toolError = (message: string): SecretsToolError => new SecretsToolError({ message })

/**
 * A tool error from a provider or runner error, whose message is already fixed
 * text plus names, optionally followed by what did not happen.
 */
export const toToolError = (
  error: { readonly message: string },
  suffix: OutcomeSuffix | "" = "",
): SecretsToolError => toolError(`${error.message}${suffix}`)
