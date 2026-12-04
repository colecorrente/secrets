/**
 * The View side of the MCP Apps postMessage protocol (SEP-1865, stable
 * 2026-01-26): just what the intake form needs, written out so the whole
 * surface that sees secret values is in this repository. Browser code (the
 * MCP App bundle); takes a `BridgeWindow` so it runs without a DOM in tests.
 * Serves I9 (the in-chat form acts only on messages from its parent window)
 * and I5 (the token and values go only to the pinned host origin).
 *
 * Why not `@modelcontextprotocol/ext-apps`: its `PostMessageTransport` logs
 * every message it sends and receives with `console.debug` (a `tools/call`
 * carrying the values would land in the host's devtools console and any
 * console capture), its `App` logs pings with `console.log`, and it pulls in
 * the MCP SDK and a schema library. We need six methods.
 *
 * The connection is a small state machine:
 *
 *   handshaking --(valid response to ui/initialize)--> connected(origin)
 *   handshaking | connected --(close, or no answer in time)--> closed
 *
 * Rules for incoming messages (spec: "Host behavior: Validate all incoming
 * messages"; the SDK checks `event.source`), each enforced in one place:
 *
 * 1. Source (`heard`): `event.source` must be `window.parent`. Any other
 *    window (a sibling frame, a popup, ourselves) is ignored.
 * 2. Origin (`heard`): once connected, only the origin pinned from the
 *    `ui/initialize` response is heard (a parent navigated elsewhere is not).
 * 3. Handshake first (`listener`): while handshaking, only a response is
 *    accepted; the only request pending then is `ui/initialize` (the host
 *    MUST NOT send anything before `ui/notifications/initialized`). Requests
 *    and notifications are handled only once connected.
 * 4. Shape (`listener`, `onResponse`): the data must be a JSON-RPC 2.0
 *    object; a response must match a pending request id and carry exactly
 *    one of `result` and `error`.
 *
 * Anything else is dropped silently: nothing is ever logged.
 *
 * Outgoing messages use the pinned origin as `targetOrigin` once connected,
 * so a parent navigated to another origin receives nothing (an opaque
 * `"null"` origin can only be addressed with `"*"`). Only `ui/initialize`,
 * which holds nothing sensitive, is sent before the origin is pinned.
 */

import { isPlainObject } from "../../domain/guards.ts"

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

const isId = (u: unknown): u is string | number =>
  typeof u === "string" || (typeof u === "number" && Number.isFinite(u))

interface Pending {
  readonly resolve: (result: unknown) => void
  readonly reject: (error: BridgeError) => void
  readonly timer: ReturnType<typeof setTimeout>
}

type State =
  | { readonly tag: "handshaking" }
  | { readonly tag: "connected"; readonly origin: string }
  | { readonly tag: "closed" }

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
  let state: State = { tag: "handshaking" }
  let nextId = 1
  const pending = new Map<string | number, Pending>()

  const targetOrigin = () =>
    state.tag === "connected" && state.origin !== "null" ? state.origin : "*"

  const post = (message: Json) => {
    if (state.tag === "closed") return
    win.parent.postMessage({ jsonrpc: "2.0", ...message }, targetOrigin())
  }

  const bridge: Bridge = {
    request: (method, params, timeoutMs = 30_000) =>
      new Promise((resolve, reject) => {
        if (state.tag === "closed") return reject(new BridgeError("closed"))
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
      if (state.tag === "closed") return
      state = { tag: "closed" }
      win.removeEventListener("message", listener)
      for (const entry of pending.values()) {
        clearTimeout(entry.timer)
        entry.reject(new BridgeError("closed"))
      }
      pending.clear()
    },
  }

  const answer = (id: string | number, body: Json) => post({ id, ...body })

  /** Rules 1 and 2: whether this sender may talk to us at all. */
  const heard = (event: IncomingMessage): boolean => {
    switch (state.tag) {
      case "closed":
        return false
      case "handshaking":
        return event.source === win.parent
      case "connected":
        return event.source === win.parent && event.origin === state.origin
    }
  }

  /** A response to one of our requests (rule 4). The first one pins the origin. */
  const onResponse = (data: Json, origin: string): void => {
    const id = data.id
    if (!isId(id)) return
    const entry = pending.get(id)
    if (entry === undefined) return
    const hasResult = "result" in data
    const hasError = isPlainObject(data.error)
    if (hasResult === hasError) return
    if (state.tag === "handshaking") state = { tag: "connected", origin }
    pending.delete(id)
    clearTimeout(entry.timer)
    if (hasResult) entry.resolve(data.result)
    else entry.reject(new BridgeError("rpc"))
  }

  /** A request or notification from the host; only called once connected. */
  const onHostMessage = (method: string, data: Json): void => {
    const id = data.id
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

  function listener(event: IncomingMessage): void {
    if (!heard(event)) return
    const data = event.data
    if (!isPlainObject(data) || data.jsonrpc !== "2.0") return
    if (data.method === undefined) {
      onResponse(data, event.origin)
      return
    }
    // Rule 3: nothing but responses before the handshake completes.
    if (state.tag !== "connected" || typeof data.method !== "string") return
    onHostMessage(data.method, data)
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
          isPlainObject(result) && isPlainObject(result.hostCapabilities)
            ? result.hostCapabilities
            : {},
        hostContext:
          isPlainObject(result) && isPlainObject(result.hostContext) ? result.hostContext : {},
      }
      bridge.notify("ui/notifications/initialized", {})
      return { bridge, host }
    })
    .catch((error: unknown) => {
      bridge.close()
      throw error
    })
}
