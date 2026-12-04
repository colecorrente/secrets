/**
 * A tiny stand-in for the real intake HTTP server, for browser tests of the
 * localhost page: it serves `renderLocalPage` at `/s/<token>` with the real
 * headers (per-response CSP nonce, I4) and answers `POST /s/<token>` from a
 * script of responses, recording each request body.
 */
import { randomBytes } from "node:crypto"
import { createServer, type IncomingMessage } from "node:http"
import type { AddressInfo } from "node:net"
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
  readonly body: unknown
  /** Raw body text instead of JSON (to test malformed replies). */
  readonly raw?: string
}

export interface RecordedPost {
  readonly url: string
  readonly contentType: string | undefined
  readonly body: string
}

export interface LocalTestServer {
  readonly url: (token: string) => string
  readonly posts: Array<RecordedPost>
  /** Requests other than GET/POST of a session page (favicon etc.). */
  readonly other: Array<string>
  readonly respondWith: (...responses: Array<ScriptedResponse>) => void
  readonly close: () => Promise<void>
}

const readBody = (request: IncomingMessage) =>
  new Promise<string>((resolve, reject) => {
    const chunks: Array<Buffer> = []
    request.on("data", (chunk: Buffer) => chunks.push(chunk))
    request.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")))
    request.on("error", reject)
  })

export const startLocalServer = async (
  pages: Record<string, Omit<LocalPageInput, "nonce">>,
): Promise<LocalTestServer> => {
  const posts: Array<RecordedPost> = []
  const other: Array<string> = []
  const queue: Array<ScriptedResponse> = []
  const server = createServer((request, response) => {
    const match = /^\/s\/([A-Za-z0-9_-]+)$/.exec(request.url ?? "")
    const page = match === null ? undefined : pages[match[1]!]
    const nonce = randomBytes(18).toString("base64")
    const common = {
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": LOCAL_CSP(nonce),
    }
    if (page === undefined) {
      other.push(`${request.method} ${request.url}`)
      response.writeHead(404, { ...common, "Content-Type": "application/json" })
      response.end('{"error":"gone"}')
      return
    }
    if (request.method === "GET") {
      response.writeHead(200, { ...common, "Content-Type": "text/html; charset=utf-8" })
      response.end(renderLocalPage({ ...page, nonce }))
      return
    }
    if (request.method === "POST") {
      void readBody(request).then((body) => {
        posts.push({ url: request.url ?? "", contentType: request.headers["content-type"], body })
        const next = queue.shift() ?? { status: 200, body: { status: "stored" } }
        response.writeHead(next.status, { ...common, "Content-Type": "application/json" })
        response.end(next.raw ?? JSON.stringify(next.body))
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
    other,
    respondWith: (...responses) => queue.push(...responses),
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  }
}
