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
import { PROVIDER_IDS, PROVIDER_LABELS } from "./storage.ts"

/** Agent input failed validation (P2, X4). Never includes the input. */
export class InvalidInput extends Schema.TaggedError<InvalidInput>()("InvalidInput", {
  kind: Schema.Literals([
    "secretName",
    "fieldName",
    "secretRef",
    "envVarName",
    "fields",
    "reference",
    "storage",
  ]),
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
    reason: Schema.Literals([
      "not-installed",
      // 1Password: what its CLI answered, or that it did not.
      "too-old",
      "not-signed-in",
      "app-unreachable",
      "not-approved",
      "invalid-token",
      "timed-out",
      // The only one after which a `put` may have stored the secret.
      "unconfirmed",
      "vault-not-found",
      "other-vault",
      "unexpected-output",
      "output-too-large",
      "failed",
      // The local store (T1, T3, T6).
      "store-unavailable",
      "store-full",
      "store-failed",
    ]),
    detail: Schema.String,
  },
) {
  override get message(): string {
    const what = this.reason.startsWith("store-") ? "Local store" : "1Password"
    return `${what} unavailable (${this.reason}): ${this.detail}`
  }
}

/**
 * P5: one of several enabled stores could not be listed, so a call that needs
 * to know that a name is in one store only is refused. `detail` is why (the
 * store's own fixed text, S6). No period at the end: callers append.
 */
export class StoreUnread extends Schema.TaggedError<StoreUnread>()("StoreUnread", {
  store: Schema.Literals(PROVIDER_IDS),
  detail: Schema.String,
}) {
  override get message(): string {
    const label = PROVIDER_LABELS[this.store]
    const [start, inside] =
      this.store === "local" ? [`The ${label}`, `the ${label}`] : [label, label]
    return (
      `${start} could not be read: ${this.detail}. Until it can be, no secret is used or stored, ` +
      `since ${inside} may hold one of the same name. Fix that, or leave ${this.store} out of ` +
      "SECRETS_PROVIDERS and restart the server"
    )
  }
}

/** Why a link could not be followed (L4). Each has its own fixed text. */
export const LinkFailureReason = Schema.Literals([
  "invalid",
  "not-allowed",
  "unreachable",
  "item-not-found",
  "item-ambiguous",
  "field-not-found",
  "field-ambiguous",
  "chain",
  "unsupported-field",
])
export type LinkFailureReason = typeof LinkFailureReason.Type

const LINK_FAILURE_TEXT: Readonly<Record<LinkFailureReason, string>> = {
  invalid:
    "is a link that cannot be used: its stored reference is not valid or its vault is not allowed",
  "not-allowed": "is a link into a vault that SECRETS_LINK_VAULTS does not allow",
  unreachable: "is a link into a vault that cannot be reached",
  "item-not-found": "is a link to an item that was not found",
  "item-ambiguous": "is a link that matches more than one item",
  "field-not-found": "is a link to a field that was not found or is empty",
  "field-ambiguous": "is a link that matches more than one field",
  chain: "is a link to an item that is itself a link (links are followed one step only)",
  "unsupported-field": "is a link to a one-time password field, which cannot be used",
}

/**
 * A link (L4) could not be followed or stored. The text names the secret and
 * field only: never the reference, which may name items in other vaults and
 * may have been written by anyone who can write the vault (L3).
 */
export class LinkFailed extends Schema.TaggedError<LinkFailed>()("LinkFailed", {
  secret: Schema.String,
  field: Schema.String,
  reason: LinkFailureReason,
}) {
  override get message(): string {
    return `Secret ${this.secret} field ${this.field} ${LINK_FAILURE_TEXT[this.reason]}`
  }
}

/**
 * C4: the secret, or what one of its fields links to, is not what the
 * approval prompt was built from. No value was used.
 */
export class SecretChanged extends Schema.TaggedError<SecretChanged>()("SecretChanged", {
  secret: Schema.String,
}) {
  override get message(): string {
    return `Secret ${this.secret} changed after you approved`
  }
}

/** T4: the secret expired, possibly after the user approved. Nothing was read. */
export class SecretExpired extends Schema.TaggedError<SecretExpired>()("SecretExpired", {
  secret: Schema.String,
}) {
  override get message(): string {
    return `Secret ${this.secret} has expired; ask the user to store it again`
  }
}

/**
 * T2/T7: the secret's entry in the local store failed a check (damaged,
 * wrong owner or permissions, out-of-range lifetime). Nothing was read.
 */
export class SecretUnusable extends Schema.TaggedError<SecretUnusable>()("SecretUnusable", {
  secret: Schema.String,
}) {
  override get message(): string {
    return `Secret ${this.secret} in the local store cannot be used: its file is damaged or has the wrong owner or permissions; remove it with \`secrets remove ${this.secret}\``
  }
}

export type ProviderError =
  | InvalidInput
  | SecretNotFound
  | FieldNotFound
  | SecretAlreadyExists
  | SecretAmbiguous
  | ProviderUnavailable
  | LinkFailed
  | SecretChanged
  | SecretExpired
  | SecretUnusable
