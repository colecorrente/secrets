/**
 * Tagged errors shared across modules.
 *
 * Fields are never called `name`: that would shadow `Error.name`.
 *
 * Rule (S6): no error carries a secret value, a raw provider stdout/stderr
 * buffer, or untrusted agent input. Messages are fixed strings plus validated
 * identifiers (secret names, field names) only.
 */
import { Schema } from "effect"

/** Agent input failed validation (P2, X4). Never includes the input. */
export class InvalidInput extends Schema.TaggedError<InvalidInput>()("InvalidInput", {
  kind: Schema.Literals(["secretName", "fieldName", "secretRef", "envVarName", "fields"]),
  reason: Schema.String,
}) {
  override get message(): string {
    return `Invalid ${this.kind}: ${this.reason}`
  }
}

export class SecretNotFound extends Schema.TaggedError<SecretNotFound>()("SecretNotFound", {
  secret: Schema.String,
}) {
  override get message(): string {
    return `Secret ${this.secret} was not found`
  }
}

export class FieldNotFound extends Schema.TaggedError<FieldNotFound>()("FieldNotFound", {
  secret: Schema.String,
  field: Schema.String,
}) {
  override get message(): string {
    return `Secret ${this.secret} has no field ${this.field}`
  }
}

export class SecretAlreadyExists extends Schema.TaggedError<SecretAlreadyExists>()(
  "SecretAlreadyExists",
  { secret: Schema.String },
) {
  override get message(): string {
    return `Secret ${this.secret} already exists`
  }
}

/**
 * More than one item in the vault carries this name. Resolving or replacing
 * either would be a guess, so the provider refuses (fail closed).
 */
export class SecretAmbiguous extends Schema.TaggedError<SecretAmbiguous>()("SecretAmbiguous", {
  secret: Schema.String,
}) {
  override get message(): string {
    return `Secret ${this.secret} is ambiguous: more than one item (or field) matches it`
  }
}

/**
 * The provider could not be used. `reason` is a fixed category; provider CLI
 * stderr is never copied into it (S6).
 */
export class ProviderUnavailable extends Schema.TaggedError<ProviderUnavailable>()(
  "ProviderUnavailable",
  {
    reason: Schema.Literals(["not-installed", "not-signed-in", "vault-not-found", "failed"]),
    detail: Schema.String,
  },
) {
  override get message(): string {
    return `Password manager unavailable (${this.reason}): ${this.detail}`
  }
}

/** A provider operation that this build does not implement yet. */
export class NotImplemented extends Schema.TaggedError<NotImplemented>()("NotImplemented", {
  operation: Schema.String,
}) {
  override get message(): string {
    return `${this.operation} is not implemented yet`
  }
}

export type ProviderError =
  | InvalidInput
  | SecretNotFound
  | FieldNotFound
  | SecretAlreadyExists
  | SecretAmbiguous
  | ProviderUnavailable
  | NotImplemented
