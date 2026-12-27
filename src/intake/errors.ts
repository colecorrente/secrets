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

/**
 * `SecretSink.store`: the password manager was given the secret and did not
 * say whether it stored it. Fixed text only.
 */
export class SinkUnconfirmed extends Schema.TaggedError<SinkUnconfirmed>()("SinkUnconfirmed", {}) {
  override get message(): string {
    return "The password manager did not confirm that the secret was stored"
  }
}

/**
 * `SecretSink.store` with links: a link's target could not be checked or is
 * not usable (L4). Fixed text only: never the reference, never the provider's
 * reason (it names the target's vault or item).
 */
export class LinkTargetFailed extends Schema.TaggedError<LinkTargetFailed>()(
  "LinkTargetFailed",
  {},
) {
  override get message(): string {
    return "A linked item could not be checked"
  }
}

export type SinkError = AlreadyExists | SinkUnavailable | SinkUnconfirmed | LinkTargetFailed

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
      /**
       * I6, I11: the stores cannot be offered: the sink lists none or an
       * unusable one, a pinned store is not enabled, a store is pinned
       * without an overwrite, or an overwrite does not say which of two
       * stores holds the secret.
       */
      "storage",
    ]),
  },
) {
  override get message(): string {
    return `Invalid secret request: ${this.reason}`
  }
}

/**
 * `IntakeSessions.create` refused because `MAX_PENDING_INTAKES` sessions are already
 * waiting for the user (I1). Each one holds memory and keeps the localhost
 * listener bound, so an agent must not be able to open them without bound.
 */
export class TooManyPendingIntakes extends Schema.TaggedError<TooManyPendingIntakes>()(
  "TooManyPendingIntakes",
  { limit: Schema.Number },
) {
  override get message(): string {
    return `Too many secret requests are waiting for the user (at most ${this.limit}). Wait for one to finish, or cancel one, before asking again`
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
