/**
 * The two narrow ports intake depends on. Intake deliberately does not import
 * `src/provider` or `src/ui`; the MCP wiring adapts the provider's `put` to
 * `SecretSink` and the UI's server renderer to `IntakePage`.
 */
import { Context, type Effect, type Redacted } from "effect"
import type { FieldName, SecretName } from "../domain/names.ts"
import type { LinkReference, ReferenceSyntax } from "../domain/reference.ts"
import type { SinkError } from "./errors.ts"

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
}

export interface SecretSinkService {
  /**
   * Store a secret. With `overwrite: false` it must fail with `AlreadyExists`
   * rather than replace an existing secret (I6). Values go straight to the
   * password manager and are never logged or put in an error (I2, S6).
   * A link whose target cannot be checked fails with `LinkTargetFailed`.
   * Any other failure should be `SinkUnavailable`; intake also treats a
   * defect as `SinkUnavailable` and does not log it.
   */
  readonly store: (
    name: SecretName,
    fields: ReadonlyArray<SinkField>,
    options: SinkStoreOptions,
  ) => Effect.Effect<void, SinkError>
  /**
   * The password manager's reference syntax for links, or `undefined` when
   * linking is off. Intake parses every submitted reference with it (L3)
   * and offers linking only when it is set (L1).
   */
  readonly references: ReferenceSyntax | undefined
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
