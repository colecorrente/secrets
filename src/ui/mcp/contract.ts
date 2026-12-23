/**
 * What the MCP server and the MCP App agree on. Host-neutral; imported by the
 * server side (`src/ui/index.ts`) and by the App bundle.
 *
 * Token delivery (I5): `secret_request` returns the session, token included,
 * only in the tool result's `_meta[INTAKE_META_KEY]`. Per SEP-1865 "Data
 * Passing", the host relays the whole `CallToolResult` (content,
 * structuredContent and `_meta`) to the View in
 * `ui/notifications/tool-result`; `content` is for the model, and `_meta` is
 * "not intended for model context". `structuredContent` must NOT carry the
 * token: core MCP lets clients hand it to the model.
 */
import { Option, Schema } from "effect"
import { IntakeFormProps } from "../session.ts"

/** The UI resource URI (`_meta.ui.resourceUri` of `secret_request`). */
export const INTAKE_APP_URI = "ui://secrets/intake"

/** SEP-1865: the MIME type of an HTML MCP App resource. */
export const INTAKE_APP_MIME_TYPE = "text/html;profile=mcp-app"

/**
 * The app-only tool the App calls. Its arguments (the server validates them:
 * the host relays whatever the App sends):
 *
 * - submit: `{ token, sealed: { enc, ct } }` (I12, `domain/sealedSubmit.ts`).
 *   Sealed is
 *   `{ fields: { <field>: { value: string, sensitive: boolean } | { reference: string } } }`
 *   (`sensitive` is the user's choice; `{ reference }` only for a field the
 *   user chose to link, L2; see `browser/wire.ts`), plus
 *   `storage: { provider, ttlSeconds? }` (`SubmitStorage`, I11) exactly when
 *   the session carries a `storage` offer. The result is
 *   `SecretSubmitResult` (`src/ui/index.ts`);
 * - cancel: `{ token, cancel: true }`.
 */
export const SUBMIT_TOOL_NAME = "secret_submit"

/** The `_meta` key of `secret_request`'s result that carries `IntakeAppSession`. */
export const INTAKE_META_KEY = "secrets/intake"

/**
 * The session as the App receives it: the form's data plus the submit token
 * and the key to seal the submit for (I12). The key is not checked here: with
 * a missing or unusable one the App still knows the secret's name, so it can
 * say how to store it another way (`decodeSubmitKey` does the checking).
 */
export const IntakeAppSession = Schema.Struct({
  ...IntakeFormProps.fields,
  token: Schema.String.check(Schema.isMinLength(16), Schema.isMaxLength(512)),
  submitKey: Schema.optionalKey(Schema.Unknown),
})
export type IntakeAppSession = typeof IntakeAppSession.Type

/** Reads the App session from a relayed `CallToolResult`. `None` on any mismatch. */
export const sessionFromToolResult = (result: unknown): Option.Option<IntakeAppSession> => {
  if (typeof result !== "object" || result === null) return Option.none()
  const meta = (result as { readonly _meta?: unknown })._meta
  if (typeof meta !== "object" || meta === null) return Option.none()
  return Schema.decodeUnknownOption(IntakeAppSession)(
    (meta as Record<string, unknown>)[INTAKE_META_KEY],
  )
}
