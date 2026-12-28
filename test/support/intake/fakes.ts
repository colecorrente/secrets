/**
 * Test doubles for the intake ports.
 *
 * - `makeFakeSink()`: an in-memory `SecretSink` with failure modes. It keeps
 *   values so tests can check what was stored, but exposes them only as
 *   SHA-256 digests (`storedDigests`), so a test that prints its state cannot
 *   leak a canary. Links (L1) are off until `setLinking(true)`, which gives
 *   it the real 1Password syntax with `TEST_LINK_VAULT` allowed; stored links
 *   are recorded with their references (a reference is not a value).
 *   Stores (I11): by default one, `onepassword` ("1Password", vault
 *   `TEST_VAULT`, no expiry), like the e2e harness's default;
 *   `setStores(["local", "onepassword"], "local")` offers the local store
 *   too (`LOCAL_EXPIRY_POLICY`). Only `onepassword` takes links. Each stored
 *   digest records the storage choice it was stored with.
 * - `testPage`: a minimal `IntakePage` that escapes what it interpolates and
 *   uses the CSP nonce on its inline style and script. It does not submit;
 *   the black-box suite drives the HTTP contract with raw requests.
 */
import { createHash, randomBytes } from "node:crypto"
import { Effect, Layer, Redacted } from "effect"
import type { SecretName } from "../../../src/domain/names.ts"
import type { ReferenceSyntax } from "../../../src/domain/reference.ts"
import {
  LOCAL_EXPIRY_POLICY,
  PROVIDER_LABELS,
  type ProviderId,
} from "../../../src/domain/storage.ts"
import {
  AlreadyExists,
  LinkTargetFailed,
  type SinkError,
  SinkUnavailable,
  SinkUnconfirmed,
} from "../../../src/intake/errors.ts"
import {
  IntakePage,
  type IntakePageInput,
  SecretSink,
  type SinkField,
  type SinkStore,
  type SinkStoreOptions,
  type StorageChoice,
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
  /** Store normally, but take a minute: what else is asked of the session meets a store under way. */
  | "slow"
  /** Fail with SinkUnavailable. */
  | "unavailable"
  /** Fail with SinkUnconfirmed. */
  | "unconfirmed"
  /** Never answer. */
  | "hang"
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
  /** I11: where it was stored and, for a store that expires, the lifetime chosen. */
  readonly storage: StorageChoice
}

/** The fake's description of a store (as `sinkLayer` maps the registry's). */
export const fakeStore = (id: ProviderId): SinkStore => ({
  id,
  label: PROVIDER_LABELS[id],
  location: id === "onepassword" ? TEST_VAULT : undefined,
  expiry: id === "local" ? LOCAL_EXPIRY_POLICY : undefined,
})

export const sha256 = (value: string): string => createHash("sha256").update(value).digest("hex")

export interface FakeSink {
  readonly layer: Layer.Layer<SecretSink>
  setMode(mode: SinkMode): void
  /** Offer linking (`testLinkSyntax`, for `onepassword` only) or not (the default). */
  setLinking(on: boolean): void
  /** I11: the enabled stores (default `["onepassword"]`) and the default one (default: the first). */
  setStores(ids: ReadonlyArray<ProviderId>, defaultProvider?: ProviderId): void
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
  ): Effect.Effect<void, SinkError> =>
    Effect.suspend((): Effect.Effect<void, SinkError> => {
      calls++
      const links = options.links ?? []
      if (mode === "unavailable") return Effect.fail(new SinkUnavailable())
      if (mode === "unconfirmed") return Effect.fail(new SinkUnconfirmed())
      if (mode === "hang") return Effect.never
      if (mode === "link-failed" && links.length > 0) return Effect.fail(new LinkTargetFailed())
      if (mode === "defect") {
        const values = fields.map((f) => Redacted.value(f.value)).join(",")
        return Effect.die(new Error(`sink exploded with ${values}`))
      }
      if (existing.has(name) && !options.overwrite) {
        return Effect.fail(new AlreadyExists({ secret: name }))
      }
      if (mode === "slow")
        return Effect.andThen(Effect.sleep("1 minute"), record(name, fields, options))
      return record(name, fields, options)
    })
  const record = (
    name: SecretName,
    fields: ReadonlyArray<SinkField>,
    options: SinkStoreOptions,
  ): Effect.Effect<void> =>
    Effect.sync(() => {
      const links = options.links ?? []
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
        storage: options.storage,
      })
    })
  let linking = false
  let stores: ReadonlyArray<SinkStore> = [fakeStore("onepassword")]
  let defaultProvider: ProviderId = "onepassword"
  const service: SecretSink["Service"] = {
    store,
    referencesFor: (id) => (linking && id === "onepassword" ? testLinkSyntax : undefined),
    get providers() {
      return stores
    },
    get defaultProvider() {
      return defaultProvider
    },
  }
  return {
    layer: Layer.succeed(SecretSink, service),
    setMode: (m) => {
      mode = m
    },
    setLinking: (on) => {
      linking = on
    },
    setStores: (ids, preselected) => {
      stores = ids.map(fakeStore)
      defaultProvider = preselected ?? ids[0] ?? "onepassword"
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
