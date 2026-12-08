/**
 * Server side of the localhost intake page: `renderLocalPage` returns the
 * whole HTML document for `GET /s/<token>`. Everything is inline and every
 * `<script>`/`<style>` carries the response's CSP nonce. The token is not in
 * the document (the page posts to its own URL). The session's page key (I10)
 * is in the JSON data block, which the page script reads once and removes.
 */
import { Option } from "effect"
import { LOCAL_SCRIPT, STYLES } from "./generated/assets.ts"
import { APP_ELEMENT_ID, SESSION_ELEMENT_ID } from "./ids.ts"
import { decodeSession, type IntakeFormProps } from "./session.ts"

export interface LocalPageInput extends IntakeFormProps {
  /** The CSP nonce of this response (base64 or base64url, at least 128 bits). */
  readonly nonce: string
  /** I10: the session's page key, unpadded base64url of 32 bytes. */
  readonly pageKey: string
}

/** Thrown for input the page cannot be built from. Never quotes the input. */
export class LocalPageError extends Error {
  constructor(what: "nonce" | "key" | "session") {
    super(`renderLocalPage: invalid ${what}`)
    this.name = "LocalPageError"
  }
}

const NONCE = /^[A-Za-z0-9+/_-]{22,}={0,2}$/
const PAGE_KEY = /^[A-Za-z0-9_-]{43}$/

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
    .replaceAll("\u2028", "\\u2028")
    .replaceAll("\u2029", "\\u2029")

export const renderLocalPage = (input: LocalPageInput): string => {
  const { nonce, pageKey, ...rest } = input
  if (!NONCE.test(nonce)) throw new LocalPageError("nonce")
  if (typeof pageKey !== "string" || !PAGE_KEY.test(pageKey)) throw new LocalPageError("key")
  const session = decodeSession(rest)
  if (Option.isNone(session)) throw new LocalPageError("session")
  const { name, fields, reason, expiresAt, overwrite, removedFields, link, storage } = session.value
  const data = jsonForHtml({
    name,
    fields,
    reason,
    expiresAt,
    overwrite,
    ...(removedFields === undefined ? {} : { removedFields }),
    ...(link === undefined ? {} : { link }),
    ...(storage === undefined ? {} : { storage }),
    pageKey,
  })
  return [
    "<!doctype html>",
    '<html lang="en">',
    "<head>",
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    '<meta name="referrer" content="no-referrer">',
    '<meta name="robots" content="noindex, nofollow">',
    "<title>Store a secret \u00B7 secrets</title>",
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
