/**
 * The localhost intake page's request handler (I2, I3, I4, I5).
 *
 * One handler, no router: every request is checked here, in this order, and
 * anything unexpected gets a fixed answer with no detail.
 *
 * 1. Request line and Host. The request target must be origin-form (no
 *    absolute-URI, no `*`), there must be exactly one `Host` header and it must
 *    be exactly `127.0.0.1:<port>` (DNS rebinding). `localhost:<port>` is
 *    refused too: the URL we hand out uses the IP literal, so a real browser
 *    never sends it, and accepting it would add an origin to trust for nothing.
 *    Failure: 403, empty body.
 * 2. Path: exactly `/s/<token>`, no query string, no trailing slash, no dot
 *    segments, token characters `[A-Za-z0-9_-]` only. Failure: 404, empty.
 * 3. Method: `GET` (page) or `POST` (submit). Anything else, including `HEAD`
 *    and `OPTIONS` (so a CORS preflight fails), is 405 with `Allow`.
 * 4. `GET`: no cross-origin `Origin`; if the browser sends fetch metadata it
 *    must be a top-level navigation (`Sec-Fetch-Mode: navigate`,
 *    `Sec-Fetch-Dest: document`). `Sec-Fetch-Site` may be `cross-site`: the
 *    user follows the link from a chat client. Does not consume the token.
 * 5. `POST`: `Origin` must be exactly `http://127.0.0.1:<port>` (a missing
 *    Origin or `Origin: null` is refused: browsers always send it on a
 *    `fetch` POST, so its absence means a non-browser or a privacy-sandboxed
 *    context); `Sec-Fetch-Site`, when present, must be `same-origin`;
 *    `Content-Type` must be `application/json` (so a cross-site HTML form
 *    cannot send it without a preflight, which fails); body at most 1 MiB.
 * 6. Every response, including errors, carries `Cache-Control: no-store`,
 *    `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, a CSP
 *    with a fresh nonce and `frame-ancestors 'none'`, plus
 *    `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy: same-origin` and
 *    `Cross-Origin-Resource-Policy: same-origin`. No CORS headers, ever.
 *
 * No response body contains a submitted value, the token, or anything else
 * from the request. Nothing here logs.
 */
import { ByteSize, Effect, Option } from "effect"
import { HttpServerRequest, HttpServerResponse } from "effect/http"
import type { IntakeSessionsService, SubmitResult } from "./IntakeSessions.ts"
import type { IntakePageService } from "./ports.ts"
import { makeNonce } from "./token.ts"
import { LIMITS, parseSubmitBody } from "./validate.ts"

export interface HandlerDeps {
  readonly sessions: IntakeSessionsService
  readonly page: IntakePageService
  /** The port the server is bound to on 127.0.0.1. */
  readonly port: number
}

const PATH_PATTERN = /^\/s\/([A-Za-z0-9_-]{1,256})$/

/** Headers whose duplicates Node silently discards; a duplicate is refused outright. */
const SINGLE_HEADERS = new Set(["host", "origin", "content-type", "content-length"])

export const contentSecurityPolicy = (nonce: string): string =>
  [
    "default-src 'none'",
    `script-src 'nonce-${nonce}'`,
    `style-src 'nonce-${nonce}'`,
    "connect-src 'self'",
    "form-action 'none'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
  ].join("; ")

const securityHeaders = (nonce: string): Record<string, string> => ({
  "cache-control": "no-store",
  "referrer-policy": "no-referrer",
  "x-content-type-options": "nosniff",
  "content-security-policy": contentSecurityPolicy(nonce),
  "x-frame-options": "DENY",
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-resource-policy": "same-origin",
})

const empty = (nonce: string, status: number, extra?: Record<string, string>) =>
  HttpServerResponse.empty({ status, headers: { ...securityHeaders(nonce), ...extra } })

const json = (nonce: string, status: number, body: unknown) =>
  HttpServerResponse.text(JSON.stringify(body), {
    status,
    contentType: "application/json; charset=utf-8",
    headers: securityHeaders(nonce),
  })

const html = (nonce: string, status: number, body: string) =>
  HttpServerResponse.text(body, {
    status,
    contentType: "text/html; charset=utf-8",
    headers: securityHeaders(nonce),
  })

const GONE_PAGE = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Link no longer valid</title></head>
<body><p>This link has expired or was already used. Return to your chat and ask again.</p></body></html>
`

type RawFacts =
  | {
      /** Node `IncomingMessage`: the raw request-target and Node's own Host. */
      readonly kind: "node"
      readonly target: string
      readonly host: unknown
      /** Whether a header in `SINGLE_HEADERS` appeared more than once. */
      readonly duplicateSingleHeader: boolean
    }
  | {
      /** A WHATWG `Request` (Bun): `url` is absolute, built from Host and the target path. */
      readonly kind: "web"
      readonly url: string
    }

/**
 * What the Effect adapter normalizes away.
 *
 * Node: `IncomingMessage` keeps the raw request-target and the raw header
 * list. Node itself keeps only the first of duplicate `Host`, `Content-Type`
 * and `Content-Length` headers, and the Effect adapter replaces `Host` with
 * the authority of an absolute-form target (RFC 9112 3.2.2), so both are
 * checked here on the raw values.
 *
 * Bun: no raw request-target is exposed. `Request.url` is built from the
 * `Host` header and the target's path (an absolute-form target's authority is
 * ignored), with dot segments and `%2e` already resolved. Duplicate headers
 * arrive joined with ", ", which fails every exact comparison below.
 *
 * Any other source is refused (fail closed).
 */
const rawFacts = (source: object): RawFacts | undefined => {
  const node = source as { rawHeaders?: unknown; url?: unknown; headers?: { host?: unknown } }
  if (Array.isArray(node.rawHeaders) && typeof node.url === "string") {
    const seen = new Set<string>()
    let duplicate = false
    for (let i = 0; i < node.rawHeaders.length; i += 2) {
      const name = String(node.rawHeaders[i]).toLowerCase()
      if (!SINGLE_HEADERS.has(name)) continue
      if (seen.has(name)) duplicate = true
      seen.add(name)
    }
    return {
      kind: "node",
      target: node.url,
      host: node.headers?.host,
      duplicateSingleHeader: duplicate,
    }
  }
  if (typeof Request !== "undefined" && source instanceof Request) {
    return { kind: "web", url: source.url }
  }
  return undefined
}

/** Step 1: is this request addressed to us, by origin-form target and exact Host? */
const addressedToUs = (
  request: HttpServerRequest.HttpServerRequest,
  facts: RawFacts,
  host: string,
): boolean => {
  if (request.headers.host !== host) return false
  if (facts.kind === "node") {
    return (
      !facts.duplicateSingleHeader &&
      facts.host === host &&
      facts.target.startsWith("/") &&
      facts.target === request.url
    )
  }
  let parsed: URL
  try {
    parsed = new URL(facts.url)
  } catch {
    return false
  }
  return (
    parsed.protocol === "http:" &&
    parsed.host === host &&
    parsed.username === "" &&
    parsed.password === "" &&
    `${parsed.pathname}${parsed.search}` === request.url
  )
}

const isBodyTooLarge = (error: unknown): boolean => {
  const reason = (error as { reason?: { reason?: unknown } } | undefined)?.reason
  return reason?.reason === "BodyTooLarge"
}

const submitStatus: Record<SubmitResult["_tag"], number> = {
  stored: 200,
  gone: 404,
  invalid: 400,
  exists: 409,
  unavailable: 503,
}

const submitBody = (result: SubmitResult): unknown => {
  switch (result._tag) {
    case "stored":
      return { status: "stored" }
    case "invalid":
      return { error: "invalid", fields: result.fields }
    default:
      return { error: result._tag }
  }
}

const isJsonContentType = (value: string | undefined): boolean => {
  if (value === undefined) return false
  const [type = ""] = value.split(";")
  return type.trim().toLowerCase() === "application/json"
}

/** The request handler. Never fails: any unexpected cause becomes a bare 500. */
export const makeHandler = (deps: HandlerDeps) => {
  const host = `127.0.0.1:${deps.port}`
  const origin = `http://${host}`

  const handleGet = (nonce: string, request: HttpServerRequest.HttpServerRequest, token: string) =>
    Effect.gen(function* () {
      const h = request.headers
      if (h.origin !== undefined && h.origin !== origin) return empty(nonce, 403)
      if (h["sec-fetch-mode"] !== undefined && h["sec-fetch-mode"] !== "navigate") {
        return empty(nonce, 403)
      }
      if (h["sec-fetch-dest"] !== undefined && h["sec-fetch-dest"] !== "document") {
        return empty(nonce, 403)
      }
      const view = yield* deps.sessions.view(token)
      if (Option.isNone(view)) return html(nonce, 404, GONE_PAGE)
      const v = view.value
      const body = deps.page.render({
        nonce,
        name: v.name,
        fields: v.fields,
        reason: v.reason,
        expiresAt: v.expiresAt,
        overwrite: v.overwrite,
      })
      return html(nonce, 200, body)
    })

  const handlePost = (nonce: string, request: HttpServerRequest.HttpServerRequest, token: string) =>
    Effect.gen(function* () {
      const h = request.headers
      if (h.origin !== origin) return empty(nonce, 403)
      if (h["sec-fetch-site"] !== undefined && h["sec-fetch-site"] !== "same-origin") {
        return empty(nonce, 403)
      }
      if (!isJsonContentType(h["content-type"])) return empty(nonce, 415)
      const declared = h["content-length"]
      if (declared !== undefined) {
        if (!/^\d{1,10}$/.test(declared)) return empty(nonce, 400)
        if (Number(declared) > LIMITS.maxBodyBytes) return empty(nonce, 413)
      }
      const body = yield* request.arrayBuffer.pipe(
        Effect.map((buffer) => ({ ok: true as const, bytes: new Uint8Array(buffer) })),
        Effect.catch((error) =>
          Effect.succeed({ ok: false as const, tooLarge: isBodyTooLarge(error) }),
        ),
        Effect.provideService(HttpServerRequest.MaxBodySize, ByteSize.bytes(LIMITS.maxBodyBytes)),
      )
      if (!body.ok) return empty(nonce, body.tooLarge ? 413 : 400)
      const submitted = parseSubmitBody(body.bytes)
      if (submitted === undefined) return json(nonce, 400, { error: "invalid", fields: {} })
      const result = yield* deps.sessions.submit(token, submitted)
      return json(nonce, submitStatus[result._tag], submitBody(result))
    })

  return Effect.gen(function* () {
    const nonce = yield* makeNonce
    const request = yield* HttpServerRequest.HttpServerRequest
    return yield* Effect.gen(function* () {
      const facts = rawFacts(request.source)
      if (facts === undefined || !addressedToUs(request, facts, host)) return empty(nonce, 403)
      const match = PATH_PATTERN.exec(request.url)
      const token = match?.[1]
      if (token === undefined) return empty(nonce, 404)
      if (request.method === "GET") return yield* handleGet(nonce, request, token)
      if (request.method === "POST") return yield* handlePost(nonce, request, token)
      return empty(nonce, 405, { allow: "GET, POST" })
    }).pipe(Effect.catchCause(() => Effect.succeed(empty(nonce, 500))))
  })
}
