/**
 * A tiny stand-in for the real intake HTTP server, for browser tests of the
 * localhost page: it serves `renderLocalPage` at `/s/<token>` with the real
 * headers (per-response CSP nonce, I4) and a page key per token (I10), and
 * answers the page's requests:
 *
 * - `POST /s/<token>/hello`: from the `hello` script, else `ready` with a
 *   valid proof;
 * - `POST /s/<token>`: from the `submit` script, else `stored` with a valid
 *   proof;
 * - `POST /s/<token>/cancel`: `cancelled` with a valid proof.
 *
 * A scripted response says what to claim and how to prove it (`proof`:
 * `valid` (default), `wrong` (a proof for another challenge), `echo` (the
 * request's challenge as the proof, like a listener that echoes), `none`),
 * or gives a raw body, or drops the connection (`drop`). Every request is
 * recorded.
 *
 * `confirming` (a submit with a link, HTTP 202) is proven with the
 * documented message format here (`proveClaim`), since the server half
 * (`src/intake/proof.ts`) does not produce it yet.
 */
import { createHmac, randomBytes } from "node:crypto"
import { createServer, type IncomingMessage } from "node:http"
import type { AddressInfo } from "node:net"
import { Redacted } from "effect"
import { type ProofPurpose, type ProofResult, prove } from "../../../src/intake/proof.ts"
import { type LocalPageInput, renderLocalPage } from "../../../src/ui/index.ts"

export const LOCAL_CSP = (nonce: string) =>
  [
    "default-src 'none'",
    `script-src 'nonce-${nonce}'`,
    `style-src 'nonce-${nonce}'`,
    "connect-src 'self'",
    "form-action 'none'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
  ].join("; ")

export interface ScriptedResponse {
  readonly status: number
  /** The body; for a proven reply, without `proof` (it is added). */
  readonly body?: unknown
  /** Raw body text instead of JSON (to test malformed replies). */
  readonly raw?: string
  /** How to prove `body` (default `valid`; only for bodies the protocol proves). */
  readonly proof?: "valid" | "wrong" | "echo" | "none"
  /** Destroy the connection without answering (a network error in the page). */
  readonly drop?: boolean
}

export interface RecordedPost {
  readonly url: string
  readonly contentType: string | undefined
  readonly body: string
}

export type PageSpec = Omit<LocalPageInput, "nonce" | "pageKey">

export interface LocalTestServer {
  readonly url: (token: string) => string
  /** Submits (`POST /s/<token>`), in order. */
  readonly posts: Array<RecordedPost>
  /** Hellos (`POST /s/<token>/hello`), in order. */
  readonly hellos: Array<RecordedPost>
  /** Cancels (`POST /s/<token>/cancel`), in order. */
  readonly cancels: Array<RecordedPost>
  /** Requests other than those (favicon etc.). */
  readonly other: Array<string>
  /** Queue answers for the next submits. */
  readonly respondWith: (...responses: Array<ScriptedResponse>) => void
  /** Queue answers for the next hellos. */
  readonly helloWith: (...responses: Array<ScriptedResponse>) => void
  /** The page key served for `token` (base64url), to check it never leaks. */
  readonly keyOf: (token: string) => string
  readonly close: () => Promise<void>
}

const readBody = (request: IncomingMessage) =>
  new Promise<string>((resolve, reject) => {
    const chunks: Array<Buffer> = []
    request.on("data", (chunk: Buffer) => chunks.push(chunk))
    request.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")))
    request.on("error", reject)
  })

/** A result the page accepts: the server's, plus `confirming` (L1, I10). */
type Claim = ProofResult | { readonly _tag: "confirming" }

/** The `Claim` a JSON body makes (for computing its proof). */
const claimOf = (body: Record<string, unknown>): Claim | undefined => {
  if (
    body.status === "ready" ||
    body.status === "stored" ||
    body.status === "cancelled" ||
    body.status === "confirming"
  ) {
    return { _tag: body.status }
  }
  if (body.error === "exists" || body.error === "unavailable") return { _tag: body.error }
  if (body.error === "invalid") {
    return { _tag: "invalid", fields: (body.fields ?? {}) as Record<string, never> }
  }
  return undefined
}

/**
 * The proof of `claim`: the server's own `prove` where it knows the result;
 * for `confirming`, HMAC-SHA-256 over the message `src/intake/proof.ts`
 * documents ("secrets-intake/v1" LF purpose LF challenge LF result).
 */
const proveClaim = (
  key: Uint8Array,
  purpose: ProofPurpose,
  challenge: string,
  claim: Claim,
): string =>
  claim._tag === "confirming"
    ? createHmac("sha256", key)
        .update(["secrets-intake/v1", purpose, challenge, "confirming"].join("\n"))
        .digest("base64url")
    : prove(Redacted.make(key), purpose, challenge, claim)

export const startLocalServer = async (
  pages: Record<string, PageSpec>,
): Promise<LocalTestServer> => {
  const posts: Array<RecordedPost> = []
  const hellos: Array<RecordedPost> = []
  const cancels: Array<RecordedPost> = []
  const other: Array<string> = []
  const submitQueue: Array<ScriptedResponse> = []
  const helloQueue: Array<ScriptedResponse> = []
  const keys = new Map<string, Uint8Array>()
  for (const token of Object.keys(pages)) keys.set(token, new Uint8Array(randomBytes(32)))

  const server = createServer((request, response) => {
    const match = /^\/s\/([A-Za-z0-9_-]+)(\/hello|\/cancel)?$/.exec(request.url ?? "")
    const token = match?.[1]
    const action = match?.[2]
    const page = token === undefined ? undefined : pages[token]
    const nonce = randomBytes(18).toString("base64")
    const common = {
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": LOCAL_CSP(nonce),
    }
    if (page === undefined || token === undefined) {
      other.push(`${request.method} ${request.url}`)
      response.writeHead(404, { ...common, "Content-Type": "application/json" })
      response.end('{"error":"gone"}')
      return
    }
    const key = keys.get(token) ?? new Uint8Array(32)
    if (request.method === "GET" && action === undefined) {
      response.writeHead(200, { ...common, "Content-Type": "text/html; charset=utf-8" })
      response.end(
        renderLocalPage({ ...page, nonce, pageKey: Buffer.from(key).toString("base64url") }),
      )
      return
    }
    if (request.method === "POST") {
      void readBody(request).then((text) => {
        const record = {
          url: request.url ?? "",
          contentType: request.headers["content-type"],
          body: text,
        }
        const purpose: ProofPurpose =
          action === "/hello" ? "hello" : action === "/cancel" ? "cancel" : "submit"
        const log = purpose === "hello" ? hellos : purpose === "cancel" ? cancels : posts
        log.push(record)
        const queue = purpose === "hello" ? helloQueue : purpose === "submit" ? submitQueue : []
        const fallback: ScriptedResponse =
          purpose === "hello"
            ? { status: 200, body: { status: "ready" } }
            : purpose === "cancel"
              ? { status: 200, body: { status: "cancelled" } }
              : { status: 200, body: { status: "stored" } }
        const next = queue.shift() ?? fallback
        if (next.drop === true) {
          response.socket?.destroy()
          return
        }
        let challenge = ""
        try {
          challenge = String((JSON.parse(text) as { challenge?: unknown }).challenge ?? "")
        } catch {}
        let out = next.raw
        if (out === undefined) {
          const body = (next.body ?? {}) as Record<string, unknown>
          const claim = claimOf(body)
          const mode = next.proof ?? "valid"
          if (claim !== undefined && mode === "echo") {
            out = JSON.stringify({ ...body, proof: challenge })
          } else if (claim !== undefined && mode !== "none") {
            const forChallenge =
              mode === "valid" ? challenge : randomBytes(32).toString("base64url")
            const proof = proveClaim(key, purpose, forChallenge, claim)
            out = JSON.stringify({ ...body, proof })
          } else {
            out = JSON.stringify(body)
          }
        }
        response.writeHead(next.status, { ...common, "Content-Type": "application/json" })
        response.end(out)
      })
      return
    }
    response.writeHead(405, common)
    response.end()
  })
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
  const { port } = server.address() as AddressInfo
  return {
    url: (token) => `http://127.0.0.1:${port}/s/${token}`,
    posts,
    hellos,
    cancels,
    other,
    respondWith: (...responses) => submitQueue.push(...responses),
    helloWith: (...responses) => helloQueue.push(...responses),
    keyOf: (token) => Buffer.from(keys.get(token) ?? new Uint8Array()).toString("base64url"),
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  }
}
