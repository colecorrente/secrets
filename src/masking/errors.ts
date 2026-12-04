/**
 * Why a masker cannot be built (S2, S5). Each error carries the label only,
 * never the value or a pattern; the runner maps them to a refused run (see
 * `runner/policy.ts`).
 */
import { Schema } from "effect"
import { MAX_MASKABLE_TOTAL_BYTES, MAX_MASKABLE_VALUE_BYTES } from "../domain/limits.ts"
import { MIN_MASKABLE_LENGTH } from "./patterns.ts"
import { LABEL_PATTERN } from "./tokens.ts"

export class InvalidMaskLabel extends Schema.TaggedError<InvalidMaskLabel>()(
  "InvalidMaskLabel",
  {},
) {
  override get message(): string {
    return `A mask label must match ${LABEL_PATTERN.source}`
  }
}

/** S5: the value is too short to mask without masking ordinary text. */
export class SecretTooShortToMask extends Schema.TaggedError<SecretTooShortToMask>()(
  "SecretTooShortToMask",
  { label: Schema.String },
) {
  override get message(): string {
    return `The value of ${this.label} is shorter than ${MIN_MASKABLE_LENGTH} characters and cannot be masked`
  }
}

/**
 * The value overlaps the replacement token in a way that masking cannot
 * handle soundly (for example a value that is, or contains, `[secret:LABEL]`).
 */
export class SecretCollidesWithMaskToken extends Schema.TaggedError<SecretCollidesWithMaskToken>()(
  "SecretCollidesWithMaskToken",
  { label: Schema.String },
) {
  override get message(): string {
    return `The value of ${this.label} collides with the mask token and cannot be masked`
  }
}

/**
 * S5: the value (or all values together) is too large to mask. Building the
 * matcher costs roughly 15 ms per KiB of value (every form, every window),
 * synchronously on the server's only thread, so the limits in
 * `domain/limits.ts` keep one build well under a second (a PEM RSA-4096 key
 * is about 3.3 KiB).
 */
export class SecretTooLargeToMask extends Schema.TaggedError<SecretTooLargeToMask>()(
  "SecretTooLargeToMask",
  { label: Schema.String },
) {
  override get message(): string {
    return `The value of ${this.label} is larger than the masker accepts (${MAX_MASKABLE_VALUE_BYTES} bytes per value, ${MAX_MASKABLE_TOTAL_BYTES} bytes in all)`
  }
}

export type MaskerError =
  | InvalidMaskLabel
  | SecretTooShortToMask
  | SecretTooLargeToMask
  | SecretCollidesWithMaskToken
