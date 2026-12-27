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
import type { SecretName } from "../domain/names.ts"
import { PROVIDER_LABELS, type ProviderId } from "../domain/storage.ts"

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

/**
 * C7: a call that brings an answer to a question that is not open. True also
 * when the same answer came before and the command has run: this call did
 * nothing. A form can be done although its question is not open any more: the
 * user stored the secret, and the client answered after the form's time.
 */
export const QUESTION_CLOSED =
  "The question this call answers is no longer open: it was answered already, its time ran out, " +
  "another request took its place, or the server was restarted. The answer was ignored and this " +
  "call did nothing. If it was to store a secret, look with secrets_list before you ask again: the " +
  "user may have stored it. To ask the user again, call the tool again."

/** C7: an answer that came back with another call than the one the user was asked about. */
export const ANOTHER_CALL =
  "The answer came with another tool or other arguments than the call the user was asked about, " +
  "so it was ignored and that call was stopped. No command was run. If it was to store a secret, " +
  "look with secrets_list before you ask again."

/**
 * P5: why a name that is held more than once is not used, by a run or by a
 * form. Names the stores that hold it, never their contents.
 */
export const ambiguousText = (name: SecretName, stores: ReadonlyArray<ProviderId>): string => {
  const held = stores.map((id) => PROVIDER_LABELS[id]).join(" and ")
  return stores.length > 1
    ? `Secret ${name} is ambiguous: ${held} each hold a secret of that name (letter case ` +
        "ignored), so neither is used; ask the user to remove one of them"
    : `Secret ${name} is ambiguous: ${held} holds more than one secret of that name, so none is ` +
        "used; ask the user to remove or rename all but one"
}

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
