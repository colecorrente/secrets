/**
 * The View side of the MCP Apps postMessage protocol (SEP-1865, stable
 * 2026-01-26): just what the intake form needs, written out so the whole
 * surface that sees secret values is in this repository.
 *
 * Why not `@modelcontextprotocol/ext-apps`: its `PostMessageTransport` logs
 * every message it sends and receives with `console.debug` (a `tools/call`
 * carrying the values would land in the host's devtools console and any
 * console capture), its `App` logs pings with `console.log`, and it pulls in
 * the MCP SDK and a schema library. We need six methods.
 *
 * Acceptance rules for incoming messages (spec: "Host behavior: Validate all
 * incoming messages"; the SDK checks `event.source`):
 *
 * 1. `event.source` must be `window.parent`. Any other window (a sibling
 *    frame, a popup, ourselves) is ignored.
 * 2. Before the handshake completes, the only message accepted is the
 *    response to our `ui/initialize` request (the host MUST NOT send anything
 *    before `ui/notifications/initialized`). That response pins the parent's
 *    origin; later messages from any other origin are ignored (the parent
 *    was navigated away).
 * 3. The data must be a JSON-RPC 2.0 object. Responses must match a pending
 *    request id. Anything else is dropped silently: nothing is ever logged.
 *
 * Outgoing messages use the pinned origin as `targetOrigin` once known, so a
 * parent navigated to another origin receives nothing (an opaque `"null"`
 * origin can only be addressed with `"*"`). Only `ui/initialize`, which holds
 * nothing sensitive, is sent before the origin is pinned.
 */

export const PROTOCOL_VERSION = "2026-01-26"

/** The slice of `MessageEvent` the bridge reads. */
export interface IncomingMessage {
  readonly source: unknown
  readonly origin: string
  readonly data: unknown
}

/** The slice of `Window` the bridge uses, so tests can drive it without a DOM. */
export interface BridgeWindow {
  readonly parent: { postMessage(message: unknown, targetOrigin: string): void }
  addEventListener(type: "message", listener: (event: IncomingMessage) => void): void
  removeEventListener(type: "message", listener: (event: IncomingMessage) => void): void
}

/** A JSON-RPC error or a timeout. Carries no host-supplied text. */
export class BridgeError extends Error {
  readonly kind: "rpc" | "timeout" | "closed"
  constructor(kind: "rpc" | "timeout" | "closed") {
    super(`MCP Apps bridge: ${kind}`)
    this.kind = kind
  }
}

export interface HostInfo {
  readonly hostCapabilities: Readonly<Record<string, unknown>>
  readonly hostContext: Readonly<Record<string, unknown>>
}

export interface Bridge {
  /** Sends a request and resolves with its `result`. Rejects with `BridgeError`. */
  readonly request: (method: string, params: object, timeoutMs?: number) => Promise<unknown>
  readonly notify: (method: string, params: object) => void
  readonly close: () => void
}

export interface ConnectOptions {
  readonly timeoutMs?: number
  /** Called for every accepted notification from the host, after the handshake. */
  readonly onNotification?: (method: string, params: unknown) => void
  /** Called for `ui/resource-teardown`; the reply is sent when it returns. */
  readonly onTeardown?: () => void
}

type Json = Record<string, unknown>

const isObject = (u: unknown): u is Json => typeof u === "object" && u !== null && !Array.isArray(u)

const isId = (u: unknown): u is string | number =>
  typeof u === "string" || (typeof u === "number" && Number.isFinite(u))

interface Pending {
  readonly resolve: (result: unknown) => void
  readonly reject: (error: BridgeError) => void
  readonly timer: ReturnType<typeof setTimeout>
}

/**
 * Connects to the host: sends `ui/initialize`, waits for the result, then
 * sends `ui/notifications/initialized`. Rejects with `BridgeError` when the
 * host does not answer in time.
 */
export const connect = (
  win: BridgeWindow,
  appInfo: { readonly name: string; readonly version: string },
  options: ConnectOptions = {},
): Promise<{ readonly bridge: Bridge; readonly host: HostInfo }> => {
  let pinnedOrigin: string | undefined
  let nextId = 1
  let closed = false
  const pending = new Map<string | number, Pending>()

  const targetOrigin = () =>
    pinnedOrigin === undefined || pinnedOrigin === "null" ? "*" : pinnedOrigin

  const post = (message: Json) => {
    if (closed) return
    win.parent.postMessage({ jsonrpc: "2.0", ...message }, targetOrigin())
  }

  const bridge: Bridge = {
    request: (method, params, timeoutMs = 30_000) =>
      new Promise((resolve, reject) => {
        if (closed) return reject(new BridgeError("closed"))
        const id = nextId++
        const timer = setTimeout(() => {
          pending.delete(id)
          reject(new BridgeError("timeout"))
        }, timeoutMs)
        pending.set(id, { resolve, reject, timer })
        post({ id, method, params })
      }),
    notify: (method, params) => post({ method, params }),
    close: () => {
      if (closed) return
      closed = true
      win.removeEventListener("message", listener)
      for (const entry of pending.values()) {
        clearTimeout(entry.timer)
        entry.reject(new BridgeError("closed"))
      }
      pending.clear()
    },
  }

  const answer = (id: string | number, body: Json) => post({ id, ...body })

  function listener(event: IncomingMessage): void {
    if (closed || event.source !== win.parent) return
    if (pinnedOrigin !== undefined && event.origin !== pinnedOrigin) return
    const data = event.data
    if (!isObject(data) || data.jsonrpc !== "2.0") return
    const method = data.method
    const id = data.id

    if (method === undefined) {
      // A response.
      if (!isId(id)) return
      const entry = pending.get(id)
      if (entry === undefined) return
      const hasResult = "result" in data
      const hasError = isObject(data.error)
      if (hasResult === hasError) return
      if (pinnedOrigin === undefined) pinnedOrigin = event.origin
      pending.delete(id)
      clearTimeout(entry.timer)
      if (hasResult) entry.resolve(data.result)
      else entry.reject(new BridgeError("rpc"))
      return
    }

    // Requests and notifications only after the handshake.
    if (pinnedOrigin === undefined || typeof method !== "string") return
    if (id === undefined) {
      options.onNotification?.(method, data.params)
      return
    }
    if (!isId(id)) return
    switch (method) {
      case "ping":
        answer(id, { result: {} })
        return
      case "ui/resource-teardown":
        options.onTeardown?.()
        answer(id, { result: {} })
        return
      default:
        answer(id, { error: { code: -32601, message: "Method not found" } })
    }
  }

  win.addEventListener("message", listener)

  return bridge
    .request(
      "ui/initialize",
      {
        appInfo,
        appCapabilities: { availableDisplayModes: ["inline"] },
        protocolVersion: PROTOCOL_VERSION,
      },
      options.timeoutMs ?? 10_000,
    )
    .then((result) => {
      const host: HostInfo = {
        hostCapabilities:
          isObject(result) && isObject(result.hostCapabilities) ? result.hostCapabilities : {},
        hostContext: isObject(result) && isObject(result.hostContext) ? result.hostContext : {},
      }
      bridge.notify("ui/notifications/initialized", {})
      return { bridge, host }
    })
    .catch((error: unknown) => {
      bridge.close()
      throw error
    })
}
