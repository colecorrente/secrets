import type { ProviderId } from "../domain/storage.ts"
/**
 * The intake UI's server-side surface: the only module server code
 * (`src/mcp`, the intake server, tests) imports from `src/ui`. Runs on the
 * server, never in a browser.
 *
 * It exposes the prebuilt documents and the constants and `_meta` objects
 * around them; importing it pulls in no browser source (the bundles are
 * strings in `generated/assets.ts`, built by `bun run build:ui`; every
 * package script that needs them runs that first).
 *
 * - Localhost page: `renderLocalPage` (I4, I10).
 * - MCP App: the resource (`intakeAppHtml`, `intakeAppResourceContents`), the
 *   tools' `_meta`, and `secret_submit`'s result shape (I5).
 */
import { MCP_APP_HTML } from "./generated/assets.ts"
import {
  INTAKE_APP_MIME_TYPE,
  INTAKE_APP_URI,
  INTAKE_META_KEY,
  type IntakeAppSession,
} from "./mcp/contract.ts"
import type { FieldProblem, SubmitError, SubmitStatus } from "./session.ts"

export {
  INTAKE_APP_MIME_TYPE,
  INTAKE_APP_URI,
  INTAKE_META_KEY,
  IntakeAppSession,
  SUBMIT_TOOL_NAME,
} from "./mcp/contract.ts"

// ---------------------------------------------------------------------------
// Localhost page

export { LocalPageError, type LocalPageInput, renderLocalPage } from "./page.ts"

// ---------------------------------------------------------------------------
// MCP App

/** The complete HTML document of the MCP App resource. */
export const intakeAppHtml: string = MCP_APP_HTML

/**
 * `_meta.ui` for the resource (on its `resources/list` entry and on the
 * `resources/read` content item). Deliberately no `csp`: when `ui.csp` is
 * omitted the host MUST apply its most restrictive default (no network at
 * all, `connect-src 'none'`), whereas declaring even empty domain lists
 * yields `connect-src 'self'` in the spec's reference construction. No
 * `permissions`, no `domain`.
 */
export const intakeAppResourceMeta = {
  ui: { prefersBorder: true },
} as const

/** The `resources/read` result for `INTAKE_APP_URI`. */
export const intakeAppResourceContents = {
  contents: [
    {
      uri: INTAKE_APP_URI,
      mimeType: INTAKE_APP_MIME_TYPE,
      text: MCP_APP_HTML,
      _meta: intakeAppResourceMeta,
    },
  ],
} as const

/** `_meta` for the `secret_request` tool definition (model-visible, renders the App). */
export const secretRequestToolMeta = {
  ui: { resourceUri: INTAKE_APP_URI, visibility: ["model", "app"] },
} as const

/**
 * `_meta` for the `secret_submit` tool definition: app-only, hidden from the
 * model. Its arguments are described at `SUBMIT_TOOL_NAME`.
 */
export const secretSubmitToolMeta = {
  ui: { resourceUri: INTAKE_APP_URI, visibility: ["app"] },
} as const

/**
 * The `_meta` of `secret_request`'s result: the only place the token goes, and
 * the public key the App encrypts its submit for beside it (I12).
 * Put model-facing text in `content` (name and field names only, no token).
 */
export const secretRequestResultMeta = (
  session: IntakeAppSession,
): { readonly [INTAKE_META_KEY]: IntakeAppSession } => ({ [INTAKE_META_KEY]: session })

/**
 * The `structuredContent` `secret_submit` returns; mirrors the localhost
 * responses without the proof (the App talks through the host, not HTTP).
 * The single source of truth for what the App understands
 * (`outcomeFromBody` in `session.ts` decodes exactly these):
 *
 * - `stored`: stored (for a submit with a link: after the user approved it).
 *   It may carry `provider` (the store) and, for a store that expires,
 *   `storedUntil` (UTC ISO-8601 as `Date.toISOString` writes it); the form
 *   shows the time only when `provider` is absent or is the store the user
 *   chose, and ignores a malformed time (I2, I11);
 * - `cancelled`: the answer to `{ token, cancel: true }`;
 * - `declined`: a submit with a link whose approval was declined, cancelled,
 *   not answered or refused; nothing stored (L1);
 * - `failed`: the link was approved but the store failed (for example the
 *   target could not be checked); nothing stored;
 * - `confirming`: a submit with a link was accepted and the approval is not
 *   settled by this call (the App shows the same final state as the
 *   localhost page). Not expected on the App path, where the approval is
 *   asked inside the same call;
 * - the errors: `invalid` (with `fields`, which may now carry
 *   `invalid_reference` and `link_not_allowed`), `gone`, `exists`,
 *   `unavailable`.
 */
export type SecretSubmitResult =
  | {
      readonly status: SubmitStatus | "cancelled"
      readonly provider?: ProviderId
      readonly storedUntil?: string
    }
  | {
      readonly error: SubmitError
      readonly fields?: Readonly<Record<string, FieldProblem>>
    }
