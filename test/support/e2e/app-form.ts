/**
 * The in-chat form without a browser: `secret_submit` as the MCP App sends it
 * (I12). A test that plays the App (or a hostile holder of its token) gives
 * the token and what goes inside; this seals it with the independent
 * implementation in `../intake/seal.ts`, for the key the server put beside
 * that token in the `_meta` of `secret_request`'s result.
 */
import type { RequestOptions } from "@modelcontextprotocol/sdk/shared/protocol.js"
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js"
import { sealFor, strangersKey } from "../intake/seal.ts"
import type { E2EServer } from "./harness.ts"

/** `_meta` key of the session in `secret_request`'s result. Written out, not imported. */
const SESSION_META_KEY = "secrets/intake"

/** The key the server gave out with `token`, or a key nobody can open for a token it never made. */
const submitKeyFor = (server: E2EServer, token: string): string => {
  for (const frame of server.transcript.jsonLines()) {
    const meta = (frame.result as { _meta?: Record<string, unknown> } | undefined)?._meta
    const session = meta?.[SESSION_META_KEY] as { token?: unknown; submitKey?: unknown } | undefined
    if (session?.token === token && typeof session.submitKey === "string") return session.submitKey
  }
  return strangersKey()
}

/** The token, and what is sealed: `fields` and `storage`, or whatever a hostile form would put there. */
export type FormContent = { readonly token: string | undefined } & Readonly<Record<string, unknown>>

/** `secret_submit`'s arguments for this content. */
export const sealedArguments = (server: E2EServer, { token, ...content }: FormContent) => {
  const known = token ?? ""
  return { token: known, sealed: sealFor(submitKeyFor(server, known), known, content) }
}

export const submitForm = (
  server: E2EServer,
  content: FormContent,
  options?: RequestOptions,
): Promise<CallToolResult> =>
  server.callTool("secret_submit", sealedArguments(server, content), options)
