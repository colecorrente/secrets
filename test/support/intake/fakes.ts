/**
 * Test doubles for the intake ports.
 *
 * - `makeFakeSink()`: an in-memory `SecretSink` with failure modes. It keeps
 *   values so tests can check what was stored, but exposes them only as
 *   SHA-256 digests (`storedDigests`), so a test that prints its state cannot
 *   leak a canary. Links (L1) are off until `setLinking(true)`, which gives
 *   it the real 1Password syntax with `TEST_LINK_VAULT` allowed; stored links
 *   are recorded with their references (a reference is not a value).
 * - `testPage`: a minimal `IntakePage` that escapes what it interpolates and
 *   uses the CSP nonce on its inline style and script. It does not submit;
 *   the black-box suite drives the HTTP contract with raw requests.
 */
import { createHash, randomBytes } from "node:crypto"
import { Effect, Layer, Redacted } from "effect"
import type { SecretName } from "../../../src/domain/names.ts"
import type { ReferenceSyntax } from "../../../src/domain/reference.ts"
import { AlreadyExists, LinkTargetFailed, SinkUnavailable } from "../../../src/intake/errors.ts"
import {
  IntakePage,
  type IntakePageInput,
  SecretSink,
  type SinkField,
  type SinkStoreOptions,
} from "../../../src/intake/ports.ts"
import { opReferenceSyntax } from "../../../src/provider/onepassword/reference.ts"
import { registerCanary } from "../canary.ts"

/** The configured vault of the fake sink's link syntax (never a link target). */
export const TEST_VAULT = "Agents"
/** The one vault the fake sink's link syntax allows (L4). */
export const TEST_LINK_VAULT = "Shared"

/**
 * A canary that fits a reference segment (`[A-Za-z0-9 _.-]`; `makeCanary`'s
 * `+` does not), registered with the leak scanner. Put it in an item or field
 * name where a test checks that a reference never leaks.
 */
export const refCanary = (): string => registerCanary(`cnryref_${randomBytes(18).toString("hex")}`)

/** The real 1Password syntax, allowing `TEST_LINK_VAULT` only. */
export const testLinkSyntax: ReferenceSyntax = opReferenceSyntax({
  configuredVault: TEST_VAULT,
  linkVaults: [TEST_LINK_VAULT],
}) as ReferenceSyntax

export type SinkMode =
  /** Store normally (create, or replace when overwrite was approved). */
  | "ok"
  /** Fail with SinkUnavailable. */
  | "unavailable"
  /** Die with an Error whose message contains the submitted values (must not leak). */
  | "defect"
  /** Fail with LinkTargetFailed when the store carries a link. */
  | "link-failed"

export interface StoredDigest {
  readonly name: string
  readonly overwrite: boolean
  readonly fields: ReadonlyArray<{ name: string; sensitive: boolean; sha256: string }>
  /** L1: the fields stored as links, with their references (absent when none). */
  readonly links?: ReadonlyArray<{ name: string; reference: string }>
}

export const sha256 = (value: string): string => createHash("sha256").update(value).digest("hex")

export interface FakeSink {
  readonly layer: Layer.Layer<SecretSink>
  setMode(mode: SinkMode): void
  /** Offer linking (`testLinkSyntax`) or not (the default). */
  setLinking(on: boolean): void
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
    options: SinkStoreOptions,
  ): Effect.Effect<void, AlreadyExists | SinkUnavailable | LinkTargetFailed> =>
    Effect.suspend((): Effect.Effect<void, AlreadyExists | SinkUnavailable | LinkTargetFailed> => {
      calls++
      const links = options.links ?? []
      if (mode === "unavailable") return Effect.fail(new SinkUnavailable())
      if (mode === "link-failed" && links.length > 0) return Effect.fail(new LinkTargetFailed())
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
        ...(links.length === 0
          ? {}
          : { links: links.map((l) => ({ name: l.name, reference: l.reference })) }),
      })
      return Effect.void
    })
  let linking = false
  const service = SecretSink.of({
    store,
    get references() {
      return linking ? testLinkSyntax : undefined
    },
  })
  return {
    layer: Layer.succeed(SecretSink, service),
    setMode: (m) => {
      mode = m
    },
    setLinking: (on) => {
      linking = on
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
        `<label>${escapeHtml(f)} <input type="password"></label> <label><input type="checkbox" checked> Secret</label>`,
    )
    .join("\n")
  // Not the real page (see src/ui): no submit logic, and the page key is not embedded.
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Store ${escapeHtml(input.name)}</title>
<style nonce="${input.nonce}">body{font-family:sans-serif}</style></head>
<body><h1>${escapeHtml(input.name)}</h1><p class="reason">${escapeHtml(input.reason)}</p>
<p>overwrite: ${input.overwrite ? "yes" : "no"}; expires: ${input.expiresAt}</p>
<form id="f">${fields}<button>Save</button></form>
<script nonce="${input.nonce}">document.getElementById("f").addEventListener("submit",(e)=>e.preventDefault())</script>
</body></html>`
}

export const testPageLayer: Layer.Layer<IntakePage> = Layer.succeed(
  IntakePage,
  IntakePage.of({ render: renderTestPage }),
)
