/**
 * The two narrow ports intake depends on. Intake deliberately does not import
 * `src/provider` or `src/ui`; the MCP wiring adapts the provider's `put` to
 * `SecretSink` and the UI's server renderer to `IntakePage`.
 */
import { Context, type Effect, type Redacted } from "effect"
import type { FieldName, SecretName } from "../domain/names.ts"
import type { LinkReference, ReferenceSyntax } from "../domain/reference.ts"
import type { ExpiryPolicy, ProviderId } from "../domain/storage.ts"
import type { SinkError } from "./errors.ts"

/** I11: one store the form may offer, as the server describes it (never the agent). */
export interface StorageOfferEntry {
  readonly id: ProviderId
  /** `PROVIDER_LABELS[id]`. */
  readonly label: string
  /** 1Password's vault; `undefined` for the local store. */
  readonly location: string | undefined
  /** T4: present iff the store expires entries; the form then offers a lifetime within it. */
  readonly expiry: ExpiryPolicy | undefined
  /** L1: whether this store has a reference syntax (links can be offered for it). */
  readonly links: boolean
}

/** I11: the stores a session offers (1 or 2, distinct ids) and the one preselected. */
export interface StorageOffer {
  readonly providers: ReadonlyArray<StorageOfferEntry>
  readonly defaultProvider: ProviderId
}

/** I11: what the user chose in the form: a store the session offered and, if it expires, a lifetime. */
export interface StorageChoice {
  readonly provider: ProviderId
  readonly ttlSeconds: number | undefined
}

/** One submitted field, already validated against the session (S5). */
export interface SinkField {
  readonly name: FieldName
  readonly sensitive: boolean
  readonly value: Redacted.Redacted<string>
}

/**
 * One submitted field the user chose to link (L1, L2), already parsed by the
 * sink's own syntax (L3). Stored only after the user's link approval.
 */
export interface SinkLink {
  readonly name: FieldName
  readonly reference: LinkReference
}

export interface SinkStoreOptions {
  /** I6: replace an existing secret (only after the overwrite approval). */
  readonly overwrite: boolean
  /** L1: fields stored as links (only after the link approval). */
  readonly links?: ReadonlyArray<SinkLink> | undefined
  /**
   * I11: where and for how long, as the user chose in the form and intake
   * checked against the session's offer: a store the sink lists, and a
   * lifetime within its expiry policy exactly when it has one.
   */
  readonly storage: StorageChoice
}

/** I11: one store the sink can put to, as the server (never the agent) describes it. */
export interface SinkStore {
  readonly id: ProviderId
  /** `PROVIDER_LABELS[id]`. */
  readonly label: string
  /** 1Password's vault; `undefined` for the local store. */
  readonly location: string | undefined
  /** T4: present iff the store expires entries. */
  readonly expiry: ExpiryPolicy | undefined
}

export interface SecretSinkService {
  /**
   * Store a secret in `options.storage.provider`, with its lifetime when
   * that store expires (I11). With `overwrite: false` it must fail with
   * `AlreadyExists` rather than replace an existing secret, and it never
   * moves or shadows a secret another store holds (I6, P5). Values go
   * straight to the store and are never logged or put in an error (I2, S6).
   * A link whose target cannot be checked fails with `LinkTargetFailed`, a
   * store that was started and may have happened with `SinkUnconfirmed`.
   * Any other failure should be `SinkUnavailable`; intake also treats a
   * defect as `SinkUnavailable` and does not log it.
   */
  readonly store: (
    name: SecretName,
    fields: ReadonlyArray<SinkField>,
    options: SinkStoreOptions,
  ) => Effect.Effect<void, SinkError>
  /**
   * One store's reference syntax for links, or `undefined` when linking is
   * off for it (or it is not enabled). Intake parses every submitted
   * reference with the selected store's syntax (L3) and offers linking for
   * a store only when it is set (L1).
   */
  readonly referencesFor: (id: ProviderId) => ReferenceSyntax | undefined
  /** I11: the enabled stores, in `SECRETS_PROVIDERS` order (1 or 2, distinct). */
  readonly providers: ReadonlyArray<SinkStore>
  /** I11: the store the form preselects for a new secret (`SECRETS_DEFAULT_PROVIDER`). */
  readonly defaultProvider: ProviderId
}

export class SecretSink extends Context.Service<SecretSink, SecretSinkService>()(
  "secrets/intake/SecretSink",
) {}

/** What the form shows. `reason` is agent-supplied and hostile: render it as text only. */
export interface IntakePageInput {
  /** The per-response CSP nonce. Every inline `<script>` and `<style>` must carry it. */
  readonly nonce: string
  /**
   * I10: the session's page key, unpadded base64url of 32 bytes. Embed it in
   * the document for the page script only (it authenticates the server); it
   * must not appear in a URL, an attribute or visible text.
   */
  readonly pageKey: string
  readonly name: SecretName
  /** Field names only; the user marks each one secret or not in the form (S5). */
  readonly fields: ReadonlyArray<FieldName>
  readonly reason: string
  /** Unix epoch milliseconds. */
  readonly expiresAt: number
  readonly overwrite: boolean
  /** I6: fields the overwrite is known to remove (from metadata; may be incomplete). */
  readonly removedFields?: ReadonlyArray<FieldName> | undefined
  /** L1, L2: set only when the session offers linking; the form offers the choice only then. */
  readonly link?: LinkOffer | undefined
  /** I11: the stores the form offers (every session has one). */
  readonly storage: StorageOffer
}

/**
 * What the form needs to offer linking: the sink syntax's fixed label,
 * prefix and example, never its parser (the server parses, L2, L3).
 */
export interface LinkOffer {
  readonly label: string
  readonly prefix: string
  readonly example: string
}

export interface IntakePageService {
  /**
   * A complete HTML document. It must escape `reason` (and everything else it
   * interpolates), load nothing from other origins, and talk to the server
   * only as described in `http.ts` (hello, submit, cancel, each with a fresh
   * challenge, verifying every proof before trusting a reply).
   */
  readonly render: (input: IntakePageInput) => string
}

export class IntakePage extends Context.Service<IntakePage, IntakePageService>()(
  "secrets/intake/IntakePage",
) {}
