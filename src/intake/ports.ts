/**
 * The two narrow ports intake depends on. Intake deliberately does not import
 * `src/provider` or `src/ui`; the MCP wiring adapts the provider's `put` to
 * `SecretSink` and the UI's server renderer to `IntakePage`.
 */
import { Context, type Effect, type Redacted } from "effect"
import type { FieldName, SecretName } from "../domain/names.ts"
import type { SinkError } from "./errors.ts"

/** One submitted field, already validated against the session (S5). */
export interface SinkField {
  readonly name: FieldName
  readonly sensitive: boolean
  readonly value: Redacted.Redacted<string>
}

export interface SecretSinkService {
  /**
   * Store a secret. With `overwrite: false` it must fail with `AlreadyExists`
   * rather than replace an existing secret (I6). Values go straight to the
   * password manager and are never logged or put in an error (I2, S6).
   * Any failure other than `AlreadyExists` should be `SinkUnavailable`;
   * intake also treats a defect as `SinkUnavailable` and does not log it.
   */
  readonly store: (
    name: SecretName,
    fields: ReadonlyArray<SinkField>,
    options: { readonly overwrite: boolean },
  ) => Effect.Effect<void, SinkError>
}

export class SecretSink extends Context.Service<SecretSink, SecretSinkService>()(
  "secrets/intake/SecretSink",
) {}

/** What the form shows. `reason` is agent-supplied and hostile: render it as text only. */
export interface IntakePageInput {
  /** The per-response CSP nonce. Every inline `<script>` and `<style>` must carry it. */
  readonly nonce: string
  readonly name: SecretName
  readonly fields: ReadonlyArray<{ readonly name: FieldName; readonly sensitive: boolean }>
  readonly reason: string
  /** Unix epoch milliseconds. */
  readonly expiresAt: number
  readonly overwrite: boolean
}

export interface IntakePageService {
  /**
   * A complete HTML document. It must escape `reason` (and everything else it
   * interpolates), load nothing from other origins, and submit with
   * `fetch(location.pathname, { method: "POST", headers: { "Content-Type":
   * "application/json" }, body: JSON.stringify({ fields }) })`.
   */
  readonly render: (input: IntakePageInput) => string
}

export class IntakePage extends Context.Service<IntakePage, IntakePageService>()(
  "secrets/intake/IntakePage",
) {}
