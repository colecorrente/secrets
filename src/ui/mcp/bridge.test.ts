import { describe, expect, it } from "vitest"
import { type BridgeWindow, connect, type IncomingMessage, PROTOCOL_VERSION } from "./bridge.ts"

const HOST_ORIGIN = "https://sandbox.example"

/** A fake window: records what the App posts, lets the test deliver events. */
const fakeWindow = () => {
  const posted: Array<{
    readonly message: Record<string, unknown>
    readonly targetOrigin: string
  }> = []
  const listeners = new Set<(event: IncomingMessage) => void>()
  const parent = {
    postMessage: (message: unknown, targetOrigin: string) =>
      posted.push({ message: message as Record<string, unknown>, targetOrigin }),
  }
  const win: BridgeWindow = {
    parent,
    addEventListener: (_type, listener) => listeners.add(listener),
    removeEventListener: (_type, listener) => listeners.delete(listener),
  }
  const deliver = (data: unknown, from: { source?: unknown; origin?: string } = {}) => {
    // A copy: a listener may remove itself while the message is delivered.
    // oxlint-disable-next-line unicorn/no-useless-spread -- the copy is the point
    for (const listener of [...listeners]) {
      listener({
        source: "source" in from ? from.source : parent,
        origin: from.origin ?? HOST_ORIGIN,
        data,
      })
    }
  }
  return { win, parent, posted, deliver, listeners }
}

const tick = () => new Promise((resolve) => setTimeout(resolve, 0))

const initResult = (id: unknown) => ({
  jsonrpc: "2.0",
  id,
  result: {
    protocolVersion: PROTOCOL_VERSION,
    hostCapabilities: { serverTools: {} },
    hostContext: { theme: "dark" },
  },
})

const handshake = async () => {
  const w = fakeWindow()
  const notifications: Array<[string, unknown]> = []
  let teardowns = 0
  const pending = connect(
    w.win,
    { name: "t", version: "1" },
    {
      timeoutMs: 1000,
      onNotification: (method, params) => notifications.push([method, params]),
      onTeardown: () => teardowns++,
    },
  )
  w.deliver(initResult(1))
  const connected = await pending
  return { ...w, ...connected, notifications, teardowns: () => teardowns }
}

describe("MCP Apps bridge", () => {
  it("I5: handshake sends ui/initialize then ui/notifications/initialized", async () => {
    const h = await handshake()
    expect(h.posted.map((p) => p.message.method)).toEqual([
      "ui/initialize",
      "ui/notifications/initialized",
    ])
    expect(h.posted[0]!.message).toMatchObject({
      jsonrpc: "2.0",
      id: 1,
      params: { protocolVersion: PROTOCOL_VERSION, appInfo: { name: "t", version: "1" } },
    })
    expect(h.posted[0]!.targetOrigin).toBe("*")
    expect(h.posted[1]!.targetOrigin).toBe(HOST_ORIGIN)
    expect(h.host.hostContext).toEqual({ theme: "dark" })
  })

  it("I5: a forged initialize response from another window is ignored", async () => {
    const w = fakeWindow()
    const pending = connect(w.win, { name: "t", version: "1" }, { timeoutMs: 200 })
    w.deliver(initResult(1), { source: {}, origin: "https://evil.example" })
    w.deliver(initResult(1), { source: null })
    await tick()
    expect(w.posted).toHaveLength(1)
    w.deliver(initResult(1))
    await pending
    expect(w.posted).toHaveLength(2)
  })

  it("I5: notifications before the handshake are dropped", async () => {
    const w = fakeWindow()
    const seen: Array<string> = []
    const pending = connect(
      w.win,
      { name: "t", version: "1" },
      { onNotification: (method) => seen.push(method) },
    )
    w.deliver({ jsonrpc: "2.0", method: "ui/notifications/tool-result", params: {} })
    w.deliver(initResult(1))
    await pending
    w.deliver({ jsonrpc: "2.0", method: "ui/notifications/tool-result", params: {} })
    expect(seen).toEqual(["ui/notifications/tool-result"])
  })

  it("I5: after the handshake, only the parent at the pinned origin is heard", async () => {
    const h = await handshake()
    const note = { jsonrpc: "2.0", method: "ui/notifications/tool-result", params: { a: 1 } }
    h.deliver(note, { source: {} })
    h.deliver(note, { origin: "https://evil.example" })
    h.deliver(note, { origin: "null" })
    h.deliver({ ...note, jsonrpc: "1.0" })
    h.deliver("not an object")
    h.deliver([note])
    h.deliver(null)
    expect(h.notifications).toEqual([])
    h.deliver(note)
    expect(h.notifications).toEqual([["ui/notifications/tool-result", { a: 1 }]])
  })

  it("I5: responses must match a pending id and carry exactly one of result/error", async () => {
    const h = await handshake()
    const answer = h.bridge.request("tools/call", { name: "x" }, 500)
    const id = h.posted.at(-1)!.message.id
    h.deliver({ jsonrpc: "2.0", id: 999, result: { wrong: true } })
    h.deliver({ jsonrpc: "2.0", id, result: { from: "evil" } }, { origin: "https://evil.example" })
    h.deliver({ jsonrpc: "2.0", id, result: {}, error: { code: 1, message: "both" } })
    h.deliver({ jsonrpc: "2.0", id, result: { ok: true } })
    await expect(answer).resolves.toEqual({ ok: true })
  })

  it("I5: a JSON-RPC error rejects with no host text; a silent host times out", async () => {
    const h = await handshake()
    const failing = h.bridge.request("tools/call", {}, 500)
    h.deliver({
      jsonrpc: "2.0",
      id: h.posted.at(-1)!.message.id,
      error: { code: -32000, message: "host says <script>" },
    })
    await expect(failing).rejects.toMatchObject({ kind: "rpc", message: "MCP Apps bridge: rpc" })
    await expect(h.bridge.request("tools/call", {}, 10)).rejects.toMatchObject({ kind: "timeout" })
  })

  it("I5: requests are sent only to the pinned origin", async () => {
    const h = await handshake()
    void h.bridge.request("tools/call", { name: "secret_submit" }, 50).catch(() => {})
    expect(h.posted.at(-1)!.targetOrigin).toBe(HOST_ORIGIN)
  })

  it("answers ping and ui/resource-teardown, and refuses other host requests", async () => {
    const h = await handshake()
    h.deliver({ jsonrpc: "2.0", id: "p", method: "ping" })
    h.deliver({ jsonrpc: "2.0", id: 7, method: "ui/resource-teardown", params: {} })
    h.deliver({ jsonrpc: "2.0", id: 8, method: "tools/call", params: {} })
    const replies = h.posted.slice(2).map((p) => p.message)
    expect(replies).toEqual([
      { jsonrpc: "2.0", id: "p", result: {} },
      { jsonrpc: "2.0", id: 7, result: {} },
      { jsonrpc: "2.0", id: 8, error: { code: -32601, message: "Method not found" } },
    ])
    expect(h.teardowns()).toBe(1)
  })

  it("fails closed when the host never answers ui/initialize", async () => {
    const w = fakeWindow()
    await expect(
      connect(w.win, { name: "t", version: "1" }, { timeoutMs: 10 }),
    ).rejects.toMatchObject({ kind: "timeout" })
    expect(w.listeners.size).toBe(0)
  })

  it("an opaque parent origin can only be addressed with *", async () => {
    const w = fakeWindow()
    const pending = connect(w.win, { name: "t", version: "1" })
    w.deliver(initResult(1), { origin: "null" })
    await pending
    expect(w.posted[1]!.targetOrigin).toBe("*")
  })
})
