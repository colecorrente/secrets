/**
 * Test doubles for the intake ports.
 *
 * - `makeFakeSink()`: an in-memory `SecretSink` with failure modes. It keeps
 *   values so tests can check what was stored, but exposes them only as
 *   SHA-256 digests (`storedDigests`), so a test that prints its state cannot
 *   leak a canary.
 * - `testPage`: a minimal `IntakePage` that escapes what it interpolates and
 *   uses the CSP nonce on its inline style and script.
 */
import { createHash } from "node:crypto"
import { Effect, Layer, Redacted } from "effect"
import type { SecretName } from "../../../src/domain/names.ts"
import { AlreadyExists, SinkUnavailable } from "../../../src/intake/errors.ts"
import {
  IntakePage,
  type IntakePageInput,
  SecretSink,
  type SinkField,
} from "../../../src/intake/ports.ts"

export type SinkMode =
  /** Store normally (create, or replace when overwrite was approved). */
  | "ok"
  /** Fail with SinkUnavailable. */
  | "unavailable"
  /** Die with an Error whose message contains the submitted values (must not leak). */
  | "defect"

export interface StoredDigest {
  readonly name: string
  readonly overwrite: boolean
  readonly fields: ReadonlyArray<{ name: string; sensitive: boolean; sha256: string }>
}

export const sha256 = (value: string): string => createHash("sha256").update(value).digest("hex")

export interface FakeSink {
  readonly layer: Layer.Layer<SecretSink>
  setMode(mode: SinkMode): void
  /** Names that already exist in the "vault". */
  seedExisting(names: ReadonlyArray<string>): void
  /** Every successful store, oldest first, values as digests. */
  storedDigests(): ReadonlyArray<StoredDigest>
  /** Number of `store` calls, successful or not. */
  calls(): number
}

export const makeFakeSink = (): FakeSink => {
  let mode: SinkMode = "ok"
  let calls = 0
  const existing = new Set<string>()
  const stored: Array<StoredDigest> = []
  const store = (
    name: SecretName,
    fields: ReadonlyArray<SinkField>,
    options: { readonly overwrite: boolean },
  ): Effect.Effect<void, AlreadyExists | SinkUnavailable> =>
    Effect.suspend((): Effect.Effect<void, AlreadyExists | SinkUnavailable> => {
      calls++
      if (mode === "unavailable") return Effect.fail(new SinkUnavailable())
      if (mode === "defect") {
        const values = fields.map((f) => Redacted.value(f.value)).join(",")
        return Effect.die(new Error(`sink exploded with ${values}`))
      }
      if (existing.has(name) && !options.overwrite) {
        return Effect.fail(new AlreadyExists({ secret: name }))
      }
      existing.add(name)
      stored.push({
        name,
        overwrite: options.overwrite,
        fields: fields.map((f) => ({
          name: f.name,
          sensitive: f.sensitive,
          sha256: sha256(Redacted.value(f.value)),
        })),
      })
      return Effect.void
    })
  return {
    layer: Layer.succeed(SecretSink, SecretSink.of({ store })),
    setMode: (m) => {
      mode = m
    },
    seedExisting: (names) => {
      for (const n of names) existing.add(n)
    },
    storedDigests: () => [...stored],
    calls: () => calls,
  }
}

const escapeHtml = (s: string): string =>
  s.replace(
    /[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c] ?? c,
  )

export const renderTestPage = (input: IntakePageInput): string => {
  const fields = input.fields
    .map(
      (f) =>
        `<label>${escapeHtml(f.name)} <input name="${escapeHtml(f.name)}" type="${
          f.sensitive ? "password" : "text"
        }"></label>`,
    )
    .join("\n")
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Store ${escapeHtml(input.name)}</title>
<style nonce="${input.nonce}">body{font-family:sans-serif}</style></head>
<body><h1>${escapeHtml(input.name)}</h1><p class="reason">${escapeHtml(input.reason)}</p>
<p>overwrite: ${input.overwrite ? "yes" : "no"}; expires: ${input.expiresAt}</p>
<form id="f">${fields}<button>Save</button></form>
<script nonce="${input.nonce}">document.getElementById("f").addEventListener("submit",async(e)=>{e.preventDefault();const fields=Object.fromEntries(new FormData(e.target));await fetch(location.pathname,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({fields})})})</script>
</body></html>`
}

export const testPageLayer: Layer.Layer<IntakePage> = Layer.succeed(
  IntakePage,
  IntakePage.of({ render: renderTestPage }),
)
