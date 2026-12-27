/**
 * The localhost intake page's request handler (I2, I3, I4, I5, I10).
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
 * 2. Path: exactly `/s/<token>`, `/s/<token>/hello` or `/s/<token>/cancel`,
 *    no query string, no trailing slash, no dot segments, token characters
 *    `[A-Za-z0-9_-]` only. Failure: 404, empty.
 * 3. Method: `GET` (page) or `POST` (submit) on `/s/<token>`; `POST` only on
 *    `/hello` and `/cancel`. Anything else, including `HEAD` and `OPTIONS`
 *    (so a CORS preflight fails), is 405 with `Allow`.
 * 4. `GET`: no cross-origin `Origin`; if the browser sends fetch metadata it
 *    must be a top-level navigation (`Sec-Fetch-Mode: navigate`,
 *    `Sec-Fetch-Dest: document`). `Sec-Fetch-Site` may be `cross-site`: the
 *    user follows the link from a chat client. Does not consume the token.
 *    The page embeds the session's page key (I10).
 * 5. `POST`: `Origin` must be exactly `http://127.0.0.1:<port>`. A missing
 *    Origin or `Origin: null` is refused: a browser sends `null` for a
 *    sandboxed frame, and for a `no-referrer` POST in any mode but `cors`,
 *    which is why our page posts in that mode (`src/ui/local/main.ts`).
 *    `Sec-Fetch-Site`, when present, must be `same-origin`;
 *    `Content-Type` must be `application/json` (so a cross-site HTML form
 *    cannot send it without a preflight, which fails); body at most 1 MiB.
 * 6. Every response, including errors, carries `Cache-Control: no-store`,
 *    `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, a CSP
 *    with a fresh nonce and `frame-ancestors 'none'`, plus
 *    `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy: same-origin` and
 *    `Cross-Origin-Resource-Policy: same-origin`. No CORS headers, ever.
 *
 * POST bodies and answers (all JSON; `C` is a fresh 43-character base64url
 * challenge chosen by the page, `P` the proof from `proof.ts`):
 *
 * - `/s/<t>/hello` `{"challenge":C}` -> 200 `{"status":"ready","proof":P}`.
 * - `/s/<t>` `{"challenge":C,"fields":{"<f>":{"value":"..","sensitive":b} | {"reference":".."}},
 *   "storage":{"provider":"<id>"} | {"provider":"<id>","ttlSeconds":N}}` (I11: a store the
 *   session offered; a lifetime exactly for one that expires, within its bounds)
 *   -> 200 `{"status":"stored","proof":P}` (exactly these keys: the page knows where it
 *   stored from the user's own choice; the proof covers the outcome only),
 *   202 `{"status":"confirming","proof":P}` (a field is a link: the token is
 *   spent and the user is asked to approve the link in their MCP client, L1),
 *   400 `{"error":"invalid","fields":{"<f>":"<problem>"},"proof":P}` (a missing or refused
 *   `storage` is `"fields":{}`: the choice is never echoed),
 *   409 `{"error":"exists","proof":P}`, 503 `{"error":"unavailable","proof":P}`,
 *   504 `{"error":"unconfirmed","proof":P}` (it may have been stored).
 * - `/s/<t>/cancel` `{"challenge":C}` -> 200 `{"status":"cancelled","proof":P}`.
 * - Any of them, for an unknown, used, expired, cancelled or confirming token: 404
 *   `{"error":"gone"}` (no proof: identical for every such token, I5).
 * - A malformed body: 400 `{"error":"invalid","fields":{}}` (no proof).
 *
 * No response body contains a submitted value, the token, the page key, or
 * anything else from the request. Nothing here logs.
 *
 * Why this order: each step refuses on less information than the next, and
 * session state is consulted last. A request that is not addressed to us
 * (rebinding, smuggling), not on one of our paths, or not from our own
 * origin is refused before its token is looked up, so such a request learns
 * nothing about any session, and an unknown, ended or real token is told
 * apart only after every header check has passed (I3, I5). The handler
 * below calls one named function per step, in this order.
 */
import { ByteSize, Effect, Option, Redacted } from "effect"
import { HttpServerRequest, HttpServerResponse } from "effect/http"
import { MAX_INTAKE_BODY_BYTES } from "../domain/limits.ts"
import type { IntakeSessionsService, SubmitResult } from "./IntakeSessions.ts"
import type { IntakePageService } from "./ports.ts"
import { type ProofResult, prove } from "./proof.ts"
import { offerForForm } from "./sessionRequest.ts"
import { makeNonce } from "./token.ts"
import { parseChallengeBody, parseSubmitBody } from "./validate.ts"

export interface HandlerDeps {
  readonly sessions: IntakeSessionsService
  readonly page: IntakePageService
  /** The port the server is bound to on 127.0.0.1. */
  readonly port: number
}

type ServerRequest = HttpServerRequest.HttpServerRequest
type RequestHeaders = ServerRequest["headers"]

// ---------------------------------------------------------------------------
// Responses (step 6: every one carries the security headers)
// ---------------------------------------------------------------------------

const contentSecurityPolicy = (nonce: string): string =>
  [
    "default-src 'none'",
    `script-src 'nonce-${nonce}'`,
    `style-src 'nonce-${nonce}'`,
    // The fonts embedded in the style element (scripts/build-ui.ts); nothing else.
    "font-src data:",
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

const GONE_BODY = { error: "gone" }
const MALFORMED_BODY = { error: "invalid", fields: {} }

const submitStatus: Record<SubmitResult["_tag"], number> = {
  stored: 200,
  confirming: 202,
  gone: 404,
  invalid: 400,
  exists: 409,
  unavailable: 503,
  unconfirmed: 504,
}

/** The JSON body for an authenticated result, with its proof. */
const provenBody = (result: ProofResult, proof: string): unknown => {
  switch (result._tag) {
    case "ready":
    case "stored":
    case "confirming":
    case "cancelled":
      return { status: result._tag, proof }
    case "invalid":
      return { error: "invalid", fields: result.fields, proof }
    default:
      return { error: result._tag, proof }
  }
}

// ---------------------------------------------------------------------------
// Step 1: request line and Host
// ---------------------------------------------------------------------------

/** Headers whose duplicates Node silently discards; a duplicate is refused outright. */
const SINGLE_HEADERS = new Set(["host", "origin", "content-type", "content-length"])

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

/** Is this request addressed to us, by origin-form target and exact Host? */
const addressedToUs = (request: ServerRequest, host: string): boolean => {
  const facts = rawFacts(request.source)
  if (facts === undefined) return false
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

// ---------------------------------------------------------------------------
// Step 2: path
// ---------------------------------------------------------------------------

const PATH_PATTERN = /^\/s\/([A-Za-z0-9_-]{1,256})(?:\/(hello|cancel))?$/

interface Route {
  readonly token: string
  /** `undefined` for the page itself (`/s/<token>`). */
  readonly action: "hello" | "cancel" | undefined
}

/** One of our three paths, or `undefined`. */
const matchPath = (url: string): Route | undefined => {
  const match = PATH_PATTERN.exec(url)
  const token = match?.[1]
  if (token === undefined) return undefined
  return { token, action: match?.[2] as "hello" | "cancel" | undefined }
}

// ---------------------------------------------------------------------------
// Step 3: method
// ---------------------------------------------------------------------------

type Operation = "page" | "submit" | "hello" | "cancel"

/** What the request asks for, or the `Allow` header of a 405. */
const operationFor = (
  route: Route,
  method: string,
): { readonly operation: Operation } | { readonly allow: string } => {
  if (route.action !== undefined) {
    return method === "POST" ? { operation: route.action } : { allow: "POST" }
  }
  if (method === "GET") return { operation: "page" }
  if (method === "POST") return { operation: "submit" }
  return { allow: "GET, POST" }
}

// ---------------------------------------------------------------------------
// Step 4: GET is a top-level navigation
// ---------------------------------------------------------------------------

/** Whether a GET's headers are those of a top-level navigation not from another origin. */
const isNavigation = (h: RequestHeaders, origin: string): boolean => {
  if (h.origin !== undefined && h.origin !== origin) return false
  if (h["sec-fetch-mode"] !== undefined && h["sec-fetch-mode"] !== "navigate") return false
  if (h["sec-fetch-dest"] !== undefined && h["sec-fetch-dest"] !== "document") return false
  return true
}

// ---------------------------------------------------------------------------
// Step 5: POST is same-origin JSON with a bounded body
// ---------------------------------------------------------------------------

const isJsonContentType = (value: string | undefined): boolean => {
  if (value === undefined) return false
  const [type = ""] = value.split(";")
  return type.trim().toLowerCase() === "application/json"
}

/** The refusal status for a POST's headers (origin, fetch metadata, type, declared length), if any. */
const postHeadersRefusal = (h: RequestHeaders, origin: string): number | undefined => {
  if (h.origin !== origin) return 403
  if (h["sec-fetch-site"] !== undefined && h["sec-fetch-site"] !== "same-origin") return 403
  if (!isJsonContentType(h["content-type"])) return 415
  const declared = h["content-length"]
  if (declared !== undefined) {
    if (!/^\d{1,10}$/.test(declared)) return 400
    if (Number(declared) > MAX_INTAKE_BODY_BYTES) return 413
  }
  return undefined
}

const isBodyTooLarge = (error: unknown): boolean => {
  const reason = (error as { reason?: { reason?: unknown } } | undefined)?.reason
  return reason?.reason === "BodyTooLarge"
}

/** The body, read up to the limit; the refusal status if it is larger or unreadable. */
const readBoundedBody = (request: ServerRequest) =>
  request.arrayBuffer.pipe(
    Effect.map((buffer) => ({ ok: true as const, bytes: new Uint8Array(buffer) })),
    Effect.catch((error) =>
      Effect.succeed({ ok: false as const, status: isBodyTooLarge(error) ? 413 : 400 }),
    ),
    Effect.provideService(HttpServerRequest.MaxBodySize, ByteSize.bytes(MAX_INTAKE_BODY_BYTES)),
  )

// ---------------------------------------------------------------------------
// The handler
// ---------------------------------------------------------------------------

/** The request handler. Never fails: any unexpected cause becomes a bare 500. */
export const makeHandler = (deps: HandlerDeps) => {
  const host = `127.0.0.1:${deps.port}`
  const origin = `http://${host}`

  /** GET `/s/<t>`: the page (embedding the page key, I10), or the gone page. */
  const servePage = (nonce: string, token: string) =>
    Effect.gen(function* () {
      const view = yield* deps.sessions.view(token)
      if (Option.isNone(view)) return html(nonce, 404, GONE_PAGE)
      const v = view.value
      const body = deps.page.render({
        nonce,
        pageKey: Buffer.from(Redacted.value(v.pageKey)).toString("base64url"),
        name: v.name,
        fields: v.fields,
        reason: v.reason,
        expiresAt: v.expiresAt,
        overwrite: v.overwrite,
        ...(v.overwrite ? { removedFields: v.removedFields } : {}),
        ...(v.link === undefined ? {} : { link: v.link }),
        storage: offerForForm(v.storage),
      })
      return html(nonce, 200, body)
    })

  /** POST `/s/<t>`: validate and store, with a proof of the result. */
  const answerSubmit = (nonce: string, token: string, bytes: Uint8Array) =>
    Effect.gen(function* () {
      const parsed = parseSubmitBody(bytes)
      if (parsed === undefined) return json(nonce, 400, MALFORMED_BODY)
      // The key is read before the submit: a successful store ends the session.
      const view = yield* deps.sessions.view(token)
      if (Option.isNone(view)) return json(nonce, 404, GONE_BODY)
      const result = yield* deps.sessions.submit(token, {
        fields: parsed.fields,
        storage: parsed.storage,
      })
      if (result._tag === "gone") return json(nonce, 404, GONE_BODY)
      // `confirming` carries the pending link for the MCP side, `stored` where it
      // was stored (I11): the page gets the tag only, so its reply stays exactly
      // `{status, proof}`.
      const proven: ProofResult =
        result._tag === "confirming" || result._tag === "stored" ? { _tag: result._tag } : result
      const proof = prove(view.value.pageKey, "submit", parsed.challenge, proven)
      return json(nonce, submitStatus[result._tag], provenBody(proven, proof))
    })

  /** POST `/s/<t>/hello` or `/s/<t>/cancel`: answer a challenge, with a proof. */
  const answerChallenge = (
    nonce: string,
    token: string,
    bytes: Uint8Array,
    action: "hello" | "cancel",
  ) =>
    Effect.gen(function* () {
      const challenge = parseChallengeBody(bytes)
      if (challenge === undefined) return json(nonce, 400, MALFORMED_BODY)
      const view = yield* deps.sessions.view(token)
      if (Option.isNone(view)) return json(nonce, 404, GONE_BODY)
      if (action === "hello") {
        const ready: ProofResult = { _tag: "ready" }
        return json(
          nonce,
          200,
          provenBody(ready, prove(view.value.pageKey, "hello", challenge, ready)),
        )
      }
      const result = yield* deps.sessions.cancel(token)
      if (result._tag === "gone") return json(nonce, 404, GONE_BODY)
      return json(
        nonce,
        200,
        provenBody(result, prove(view.value.pageKey, "cancel", challenge, result)),
      )
    })

  return Effect.gen(function* () {
    const nonce = yield* makeNonce
    const request = yield* HttpServerRequest.HttpServerRequest
    return yield* Effect.gen(function* () {
      // 1. Request line and Host.
      if (!addressedToUs(request, host)) return empty(nonce, 403)
      // 2. Path.
      const route = matchPath(request.url)
      if (route === undefined) return empty(nonce, 404)
      // 3. Method.
      const asked = operationFor(route, request.method)
      if ("allow" in asked) return empty(nonce, 405, { allow: asked.allow })
      // 4. GET: a top-level navigation.
      if (asked.operation === "page") {
        if (!isNavigation(request.headers, origin)) return empty(nonce, 403)
        return yield* servePage(nonce, route.token)
      }
      // 5. POST: same-origin JSON, bounded body.
      const refusal = postHeadersRefusal(request.headers, origin)
      if (refusal !== undefined) return empty(nonce, refusal)
      const body = yield* readBoundedBody(request)
      if (!body.ok) return empty(nonce, body.status)
      if (asked.operation === "submit") return yield* answerSubmit(nonce, route.token, body.bytes)
      return yield* answerChallenge(nonce, route.token, body.bytes, asked.operation)
    }).pipe(Effect.catchCause(() => Effect.succeed(empty(nonce, 500))))
  })
}
