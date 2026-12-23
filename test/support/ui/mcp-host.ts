/**
 * A minimal MCP Apps host for browser tests of the intake App, following
 * SEP-1865 (stable 2026-01-26), single sandboxed iframe variant:
 *
 * - host page:   http://127.0.0.1:<A>/host
 * - App iframe:  http://localhost:<B>/app   (different origin, sandbox
 *   "allow-scripts allow-same-origin", served with the spec's default CSP
 *   for a resource that declares no `ui.csp`)
 * - attacker:    http://127.0.0.1:<C>/attacker, a sibling iframe that can
 *   post forged messages to the App window (`window.forge(messages)`).
 *
 * The host answers `ui/initialize`, then (after `ui/notifications/initialized`)
 * sends `tool-input` and `tool-result`, answers `tools/call` from a queue, and
 * acknowledges `ui/update-model-context` and `ui/message`. Everything the App
 * sends is recorded in `window.__log`.
 */
import { createServer, type Server } from "node:http"
import type { AddressInfo } from "node:net"
import { intakeAppHtml } from "../../../src/ui/index.ts"

/** The CSP a host must apply when the resource declares no `ui.csp` (SEP-1865). */
export const DEFAULT_APP_CSP = [
  "default-src 'none'",
  "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "media-src 'self' data:",
  "connect-src 'none'",
  "frame-src 'none'",
  "object-src 'none'",
  "base-uri 'self'",
].join("; ")

export interface McpHostConfig {
  /** `ui/notifications/tool-input` params.arguments (the model's arguments). */
  readonly toolInput: Record<string, unknown>
  /** `ui/notifications/tool-result` params (a CallToolResult), or none. */
  readonly toolResult?: Record<string, unknown> | undefined
  /** Results for successive `tools/call` requests. */
  readonly toolCallResults?: ReadonlyArray<Record<string, unknown>>
  /** Hold the `ui/initialize` response until `window.__openInitGate()`. */
  readonly holdInit?: boolean
  /**
   * Hold each `tools/call` answer until `window.__answerCall()` (one answer
   * per call, oldest first), as a host does while the server waits on the
   * user (the link approval, L1). `window.__heldCalls()` counts them.
   */
  readonly holdToolCalls?: boolean
  /**
   * Answer each `tools/call` from the App through
   * `window.__bridgeToolCall(params)` instead of the queue: a function the
   * test exposes on the page (`page.exposeBinding`) that forwards the call
   * to a real `secrets mcp` and returns its result, as a real host would.
   */
  readonly bridgeToolCalls?: boolean
  /** The App document to serve; default the built `intakeAppHtml`. Pass the real server's resource. */
  readonly appHtml?: string
  /** Serve the App from this host name instead of `localhost` (`INSECURE_HOSTNAME`). */
  readonly appHostname?: string
}

export interface McpTestHost {
  readonly hostUrl: string
  readonly appOrigin: string
  readonly close: () => Promise<void>
}

const hostPage = (appUrl: string, attackerUrl: string, full: McpHostConfig) => {
  // The App document is served separately, never inlined into the host page.
  const config = { ...full, appHtml: undefined }
  return `<!doctype html>
<html><head><meta charset="utf-8"><title>test host</title></head>
<body>
<script>
const config = ${JSON.stringify(config).replaceAll("<", "\\u003c")};
const APP_URL = ${JSON.stringify(appUrl)};
const APP_ORIGIN = new URL(APP_URL).origin;
window.__log = [];
window.__foreign = [];
let openGate;
const gate = new Promise((resolve) => { openGate = resolve });
window.__openInitGate = () => openGate();
if (!config.holdInit) openGate();
const results = [...(config.toolCallResults ?? [])];
const held = [];
window.__answerCall = () => { const answer = held.shift(); if (answer) send(answer); };
window.__heldCalls = () => held.length;
const iframe = document.createElement("iframe");
iframe.id = "app";
iframe.setAttribute("sandbox", "allow-scripts allow-same-origin");
iframe.src = APP_URL;
iframe.width = "640"; iframe.height = "800";
document.body.append(iframe);
const attacker = document.createElement("iframe");
attacker.id = "attacker";
attacker.src = ${JSON.stringify(attackerUrl)};
document.body.append(attacker);
const send = (message) => iframe.contentWindow.postMessage({ jsonrpc: "2.0", ...message }, APP_ORIGIN);
window.__send = send;
window.addEventListener("message", async (event) => {
  if (event.source !== iframe.contentWindow || event.origin !== APP_ORIGIN) {
    window.__foreign.push(event.data);
    return;
  }
  const message = event.data;
  window.__log.push(message);
  switch (message.method) {
    case "ui/initialize":
      await gate;
      send({ id: message.id, result: {
        protocolVersion: "2026-01-26",
        hostInfo: { name: "test-host", version: "0" },
        hostCapabilities: { serverTools: {}, updateModelContext: { text: {} }, message: { text: {} } },
        hostContext: { theme: "dark", displayMode: "inline" },
      } });
      break;
    case "ui/notifications/initialized":
      send({ method: "ui/notifications/tool-input", params: { arguments: config.toolInput } });
      if (config.toolResult) send({ method: "ui/notifications/tool-result", params: config.toolResult });
      break;
    case "tools/call": {
      if (config.bridgeToolCalls) {
        send({ id: message.id, result: await window.__bridgeToolCall(message.params) });
        break;
      }
      const answer = { id: message.id, result: results.shift() ?? { content: [{ type: "text", text: "ok" }], structuredContent: { status: "stored" } } };
      if (config.holdToolCalls) held.push(answer); else send(answer);
      break;
    }
    case "ui/update-model-context":
    case "ui/message":
      send({ id: message.id, result: {} });
      break;
  }
});
</script>
</body></html>`
}

const attackerPage = `<!doctype html>
<html><head><meta charset="utf-8"><title>attacker</title></head><body>
<script>
window.forge = (messages) => {
  const app = parent.frames[0];
  for (const message of messages) app.postMessage(message, "*");
};
</script>
</body></html>`

const listen = (server: Server) =>
  new Promise<number>((resolve) =>
    server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port)),
  )

export const startMcpHost = async (config: McpHostConfig): Promise<McpTestHost> => {
  const ports = { host: 0, app: 0, attacker: 0 }
  const server = createServer((request, response) => {
    const local = request.socket.localPort
    const noStore = { "Cache-Control": "no-store" }
    if (local === ports.app && request.url === "/app") {
      response.writeHead(200, {
        ...noStore,
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": DEFAULT_APP_CSP,
      })
      response.end(config.appHtml ?? intakeAppHtml)
    } else if (local === ports.host && request.url === "/host") {
      response.writeHead(200, { ...noStore, "Content-Type": "text/html; charset=utf-8" })
      response.end(
        hostPage(
          `http://${appHostname}:${ports.app}/app`,
          `http://127.0.0.1:${ports.attacker}/attacker`,
          config,
        ),
      )
    } else if (local === ports.attacker && request.url === "/attacker") {
      response.writeHead(200, { ...noStore, "Content-Type": "text/html; charset=utf-8" })
      response.end(attackerPage)
    } else {
      response.writeHead(404, noStore)
      response.end()
    }
  })
  const appHostname = config.appHostname ?? "localhost"
  const app = createServer((request, response) => server.emit("request", request, response))
  const attacker = createServer((request, response) => server.emit("request", request, response))
  ports.host = await listen(server)
  ports.app = await listen(app)
  ports.attacker = await listen(attacker)
  const closeOne = (s: Server) =>
    new Promise<void>((resolve) => {
      s.closeAllConnections()
      s.close(() => resolve())
    })
  return {
    hostUrl: `http://127.0.0.1:${ports.host}/host`,
    appOrigin: `http://${appHostname}:${ports.app}`,
    close: async () => {
      await Promise.all([closeOne(server), closeOne(app), closeOne(attacker)])
    },
  }
}
