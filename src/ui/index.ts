/**
 * Public surface of the intake UI for the server side (`src/intake`,
 * `src/mcp`). Importing this module pulls in only the prebuilt documents and
 * small helpers, never the browser bundles' sources.
 *
 * Requires `src/ui/generated/assets.ts` (`bun scripts/build-ui.ts`; every
 * package script that needs it runs it first).
 */
import { MCP_APP_HTML } from "./generated/assets.ts"
import {
  INTAKE_APP_MIME_TYPE,
  INTAKE_APP_URI,
  INTAKE_META_KEY,
  type IntakeAppSession,
} from "./mcp/contract.ts"

export {
  INTAKE_APP_MIME_TYPE,
  INTAKE_APP_URI,
  INTAKE_META_KEY,
  IntakeAppSession,
  SUBMIT_TOOL_NAME,
} from "./mcp/contract.ts"
export { LocalPageError, type LocalPageInput, renderLocalPage } from "./page.ts"
export {
  type FieldProblem,
  type IntakeField,
  IntakeSession,
  MIN_SENSITIVE_LENGTH,
  outcomeFromBody,
  type SubmitOutcome,
} from "./session.ts"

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

/** `_meta` for the `secret_submit` tool definition: app-only, hidden from the model. */
export const secretSubmitToolMeta = {
  ui: { resourceUri: INTAKE_APP_URI, visibility: ["app"] },
} as const

/**
 * The `_meta` of `secret_request`'s result: the only place the token goes.
 * Put model-facing text in `content` (name and field names only, no token).
 */
export const secretRequestResultMeta = (
  session: IntakeAppSession,
): { readonly [INTAKE_META_KEY]: IntakeAppSession } => ({ [INTAKE_META_KEY]: session })

/** The structured result `secret_submit` returns; mirrors the localhost responses. */
export type SecretSubmitResult =
  | { readonly status: "stored" }
  | {
      readonly error: "invalid" | "gone" | "exists" | "unavailable"
      readonly fields?: Readonly<
        Record<string, "too_short" | "required" | "too_long" | "unexpected">
      >
    }
