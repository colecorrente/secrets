/**
 * Raw HTTP/1.x over `node:net`, for requests `fetch` cannot forge: any Host
 * (or none), duplicate headers, odd methods, absolute-URI and unnormalized
 * request targets, HTTP/1.0, lying Content-Length, oversized bodies.
 *
 * Every response's raw bytes are kept so the suite can scan them for canaries.
 */
import { connect } from "node:net"

export interface RawRequest {
  readonly method?: string
  readonly target: string
  readonly version?: "HTTP/1.1" | "HTTP/1.0"
  /** Sent in order, duplicates allowed. `Host` is NOT added automatically. */
  readonly headers?: ReadonlyArray<readonly [string, string]>
  readonly body?: string | Buffer
  /** Add `Content-Length` for the body (default true when there is a body). */
  readonly contentLength?: boolean
  /** Add `Connection: close` (default true). */
  readonly close?: boolean
}

export interface RawResponse {
  /** Every byte the server sent on this connection. */
  readonly raw: Buffer
  /** 0 when the server closed or reset without a parseable status line. */
  readonly status: number
  readonly headers: ReadonlyArray<readonly [string, string]>
  readonly body: Buffer
  readonly text: string
  header(name: string): string | undefined
  headerAll(name: string): ReadonlyArray<string>
  json(): unknown
}

export const buildRequest = (req: RawRequest): Buffer => {
  const lines = [`${req.method ?? "GET"} ${req.target} ${req.version ?? "HTTP/1.1"}`]
  for (const [k, v] of req.headers ?? []) lines.push(`${k}: ${v}`)
  const body = req.body === undefined ? undefined : Buffer.from(req.body)
  if (body !== undefined && req.contentLength !== false)
    lines.push(`Content-Length: ${body.length}`)
  if (req.close !== false) lines.push("Connection: close")
  const head = Buffer.from(`${lines.join("\r\n")}\r\n\r\n`, "latin1")
  return body === undefined ? head : Buffer.concat([head, body])
}

const decodeChunked = (data: Buffer): Buffer => {
  const out: Array<Buffer> = []
  let i = 0
  for (;;) {
    const lineEnd = data.indexOf("\r\n", i)
    if (lineEnd === -1) break
    const size = Number.parseInt(data.subarray(i, lineEnd).toString("latin1"), 16)
    if (!Number.isFinite(size) || size === 0) break
    out.push(data.subarray(lineEnd + 2, lineEnd + 2 + size))
    i = lineEnd + 2 + size + 2
  }
  return Buffer.concat(out)
}

export const parseResponse = (raw: Buffer): RawResponse => {
  const split = raw.indexOf("\r\n\r\n")
  const headText = (split === -1 ? raw : raw.subarray(0, split)).toString("latin1")
  const [statusLine = "", ...headerLines] = headText.split("\r\n")
  const match = /^HTTP\/1\.[01] (\d{3})/.exec(statusLine)
  const headers: Array<readonly [string, string]> = []
  for (const line of headerLines) {
    const colon = line.indexOf(":")
    if (colon > 0)
      headers.push([line.slice(0, colon).trim().toLowerCase(), line.slice(colon + 1).trim()])
  }
  const rawBody = split === -1 ? Buffer.alloc(0) : raw.subarray(split + 4)
  const chunked = headers.some(([k, v]) => k === "transfer-encoding" && /chunked/i.test(v))
  const body = chunked ? decodeChunked(rawBody) : rawBody
  const text = body.toString("utf8")
  return {
    raw,
    status: match?.[1] === undefined ? 0 : Number(match[1]),
    headers,
    body,
    text,
    header: (name) => headers.find(([k]) => k === name.toLowerCase())?.[1],
    headerAll: (name) => headers.filter(([k]) => k === name.toLowerCase()).map(([, v]) => v),
    json: () => JSON.parse(text),
  }
}

/**
 * Send raw bytes, read until the server closes (or `timeoutMs`), parse the
 * first response. A connection refused rejects.
 */
export const sendRaw = (
  port: number,
  bytes: Buffer,
  options: { readonly timeoutMs?: number; readonly host?: string } = {},
): Promise<RawResponse> =>
  new Promise((resolve, reject) => {
    const chunks: Array<Buffer> = []
    const socket = connect({ host: options.host ?? "127.0.0.1", port })
    let settled = false
    const finish = () => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      socket.destroy()
      resolve(parseResponse(Buffer.concat(chunks)))
    }
    const timer = setTimeout(finish, options.timeoutMs ?? 5000)
    socket.on("connect", () => {
      socket.write(bytes)
    })
    socket.on("data", (d) => chunks.push(d))
    socket.on("end", finish)
    socket.on("close", finish)
    socket.on("error", (e: NodeJS.ErrnoException) => {
      // The server may close (EPIPE/ECONNRESET) while we are still writing a
      // body it refused; that is a response too. Only a refused connection fails.
      if (e.code !== "ECONNREFUSED" || chunks.length > 0) return finish()
      if (settled) return
      settled = true
      clearTimeout(timer)
      reject(e)
    })
  })

export const rawRequest = (port: number, req: RawRequest, timeoutMs?: number) =>
  sendRaw(port, buildRequest(req), timeoutMs === undefined ? {} : { timeoutMs })

/** Whether anything accepts TCP connections on host:port. */
export const isListening = (port: number, host = "127.0.0.1"): Promise<boolean> =>
  new Promise((resolve) => {
    const socket = connect({ host, port })
    socket.setTimeout(1000)
    socket.on("connect", () => {
      socket.destroy()
      resolve(true)
    })
    socket.on("timeout", () => {
      socket.destroy()
      resolve(false)
    })
    socket.on("error", () => resolve(false))
  })
