/**
 * Intake errors. Like every error in this project they carry no secret value,
 * no token and no agent-supplied free text (S6): only fixed strings and
 * validated identifiers.
 */
import { Schema } from "effect"

/** `SecretSink.store`: the secret exists and overwriting was not approved (I6). */
export class AlreadyExists extends Schema.TaggedError<AlreadyExists>()("AlreadyExists", {
  secret: Schema.String,
}) {
  override get message(): string {
    return `Secret ${this.secret} already exists`
  }
}

/** `SecretSink.store`: the password manager could not be used. Fixed text only. */
export class SinkUnavailable extends Schema.TaggedError<SinkUnavailable>()("SinkUnavailable", {}) {
  override get message(): string {
    return "The password manager is unavailable"
  }
}

export type SinkError = AlreadyExists | SinkUnavailable

/**
 * `IntakeSessions.create` refused the request. `reason` is one of a fixed set
 * of strings; the offending input is never quoted.
 */
export class InvalidIntakeRequest extends Schema.TaggedError<InvalidIntakeRequest>()(
  "InvalidIntakeRequest",
  {
    reason: Schema.Literals([
      "invalid-name",
      "invalid-field-name",
      "no-fields",
      "too-many-fields",
      "duplicate-field",
      "reason-too-long",
      "reason-not-text",
      "ttl-out-of-range",
    ]),
  },
) {
  override get message(): string {
    return `Invalid secret request: ${this.reason}`
  }
}

/**
 * The localhost page could not be offered: the server failed to bind, did not
 * bind loopback, or the session is no longer pending.
 */
export class IntakeServerUnavailable extends Schema.TaggedError<IntakeServerUnavailable>()(
  "IntakeServerUnavailable",
  { reason: Schema.Literals(["listen-failed", "not-loopback", "session-closed"]) },
) {
  override get message(): string {
    return `The local intake page is unavailable (${this.reason})`
  }
}
