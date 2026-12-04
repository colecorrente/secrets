/**
 * The form's own field checks and their wording. Browser code; pure.
 *
 * S5 and S9 mirrored client-side so the user sees a problem before sending:
 * the server is authoritative and repeats every check (`src/intake/validate.ts`).
 * Lengths count code points, as the server does, so a value is never shorter
 * here than there.
 */
import { Redacted } from "effect"
import { MIN_SENSITIVE_LENGTH } from "../../domain/limits.ts"
import { codePointLength, hasUnsafeText } from "../../domain/unicode.ts"
import type { FieldProblem } from "../session.ts"
import { EMPTY_VALUE, type IntakeFormModel, isSecret } from "./model.ts"

/** The client-side check for one field: `undefined` when it passes. */
export const checkField = (
  secret: boolean,
  value: Redacted.Redacted<string>,
): FieldProblem | undefined => {
  const raw = Redacted.value(value)
  if (raw.length === 0) return "required"
  if (hasUnsafeText(raw)) return "invalid_characters"
  if (secret && codePointLength(raw) < MIN_SENSITIVE_LENGTH) return "too_short"
  return undefined
}

/** What the form says about a problem, whether the client or the server found it. */
export const problemText = (problem: FieldProblem): string => {
  switch (problem) {
    case "required":
      return "Enter a value."
    case "too_short":
      return `Use at least ${MIN_SENSITIVE_LENGTH} characters: shorter secrets can't be masked safely. If this value isn't secret (a username, say), untick Secret.`
    case "too_long":
      return "This value is too long."
    case "invalid_characters":
      return "This value contains a character that can't be stored safely (a null character or a broken Unicode character). Remove it and try again."
    case "unexpected":
      return "This field wasn't expected. Ask the agent to start a new request."
  }
}

/**
 * The problem a field shows now: a server rejection, else the client check
 * once the user has left the field or tried to submit.
 */
export const shownProblem = (model: IntakeFormModel, field: string): FieldProblem | undefined => {
  const rejected = model.rejected[field]
  if (rejected !== undefined) return rejected
  if (!model.attempted && !model.touched.includes(field)) return undefined
  return checkField(isSecret(model, field), model.values[field] ?? EMPTY_VALUE)
}
