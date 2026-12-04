/**
 * Server side of the localhost intake page: `renderLocalPage` returns the
 * whole HTML document for `GET /s/<token>`. Everything is inline and every
 * `<script>`/`<style>` carries the response's CSP nonce. The token is not in
 * the document (the page posts to its own URL).
 */
import { Option } from "effect"
import { LOCAL_SCRIPT, STYLES } from "./generated/assets.ts"
import { APP_ELEMENT_ID, SESSION_ELEMENT_ID } from "./local/ids.ts"
import { decodeSession, type IntakeSession } from "./session.ts"

export interface LocalPageInput extends IntakeSession {
  /** The CSP nonce of this response (base64 or base64url, at least 128 bits). */
  readonly nonce: string
}

/** Thrown for input the page cannot be built from. Never quotes the input. */
export class LocalPageError extends Error {
  constructor(what: "nonce" | "session") {
    super(`renderLocalPage: invalid ${what}`)
    this.name = "LocalPageError"
  }
}

const NONCE = /^[A-Za-z0-9+/_-]{22,}={0,2}$/

/**
 * JSON for an HTML data block: `<`, `>` and `&` are escaped so no input can
 * end the `<script>` element or start a comment, and U+2028/2029 for old
 * parsers. `JSON.parse` reads the escapes back.
 */
export const jsonForHtml = (value: unknown): string =>
  JSON.stringify(value)
    .replaceAll("<", "\\u003c")
    .replaceAll(">", "\\u003e")
    .replaceAll("&", "\\u0026")
    .replaceAll(" ", "\\u2028")
    .replaceAll(" ", "\\u2029")

export const renderLocalPage = (input: LocalPageInput): string => {
  const { nonce, ...rest } = input
  if (!NONCE.test(nonce)) throw new LocalPageError("nonce")
  const session = decodeSession(rest)
  if (Option.isNone(session)) throw new LocalPageError("session")
  const { name, fields, reason, expiresAt, overwrite } = session.value
  const data = jsonForHtml({ name, fields, reason, expiresAt, overwrite })
  return [
    "<!doctype html>",
    '<html lang="en">',
    "<head>",
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    '<meta name="referrer" content="no-referrer">',
    '<meta name="robots" content="noindex, nofollow">',
    "<title>Store a secret · secrets</title>",
    `<style nonce="${nonce}">${STYLES}</style>`,
    "</head>",
    "<body>",
    `<div id="${APP_ELEMENT_ID}"><noscript><main class="intake"><p>This form needs JavaScript.</p></main></noscript></div>`,
    `<script type="application/json" id="${SESSION_ELEMENT_ID}" nonce="${nonce}">${data}</script>`,
    `<script nonce="${nonce}">${LOCAL_SCRIPT}</script>`,
    "</body>",
    "</html>",
    "",
  ].join("\n")
}
