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
 * `embed` puts the App in a frame in the other ways hosts do (`EMBEDDINGS`).
 *
 * The host answers `ui/initialize`, then (after `ui/notifications/initialized`)
 * sends `tool-input` and `tool-result`, answers `tools/call` from a queue, and
 * acknowledges `ui/update-model-context` and `ui/message`. Everything the App
 * sends is recorded in `window.__log` (`appMessages`).
 */
import { createServer, type Server } from "node:http"
import type { AddressInfo } from "node:net"
import type { Frame, Page } from "playwright-core"
import { intakeAppHtml } from "../../../src/ui/index.ts"
import { jsonForHtml } from "../../../src/ui/page.ts"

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

const SCRIPTS = "allow-scripts"
const WITH_ORIGIN = "allow-scripts allow-same-origin"

/**
 * How a host shows the App: the sandbox of its frame, and how the document
 * gets there. With a `proxy` (that frame's sandbox) the App is in a frame
 * inside a page of the App's origin, which passes messages between the two
 * (SEP-1865's sandbox proxy). A frame without `allow-same-origin` has an
 * opaque origin, "null" to whom it sends a message.
 */
export const EMBEDDINGS = {
  "a frame of another origin": { sandbox: WITH_ORIGIN, by: "src", proxy: undefined },
  "an opaque frame": { sandbox: SCRIPTS, by: "src", proxy: undefined },
  "an opaque srcdoc frame": { sandbox: SCRIPTS, by: "srcdoc", proxy: undefined },
  "an opaque srcdoc frame in a proxy": { sandbox: SCRIPTS, by: "srcdoc", proxy: WITH_ORIGIN },
  "an opaque srcdoc frame in an opaque proxy": { sandbox: SCRIPTS, by: "srcdoc", proxy: SCRIPTS },
  "a frame a proxy writes to": { sandbox: WITH_ORIGIN, by: "write", proxy: WITH_ORIGIN },
} as const

export type Embedding = keyof typeof EMBEDDINGS

const DEFAULT_EMBEDDING: Embedding = "a frame of another origin"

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
  /** How the App is embedded; default `a frame of another origin`. */
  readonly embed?: Embedding
}

export interface McpTestHost {
  readonly hostUrl: string
  readonly appOrigin: string
  readonly close: () => Promise<void>
}

/** One message of the App's, as the host received it. */
export interface AppMessage {
  readonly jsonrpc: string
  readonly id?: number
  readonly method?: string
  readonly params?: Record<string, unknown>
}

/** Everything the App has sent the host. */
export const appMessages = (page: Page): Promise<Array<AppMessage>> =>
  page.evaluate(() => (window as unknown as { __log: Array<AppMessage> }).__log)

/** The frame the App's document is in, however it is embedded. */
export const appFrame = async (page: Page): Promise<Frame> => {
  const element = await page.waitForSelector("iframe#app")
  const outer = await element.contentFrame()
  if (outer === null) throw new Error("no app frame")
  if ((await element.getAttribute("src"))?.endsWith("/proxy") !== true) return outer
  const inner = await (await outer.waitForSelector("iframe#view")).contentFrame()
  if (inner === null) throw new Error("no app frame in the proxy")
  return inner
}

/** The page on the App's origin that holds the App in a frame of its own. */
const proxyPage = (hostOrigin: string, embed: Embedding, appHtml: string) => `<!doctype html>
<html><head><meta charset="utf-8"><title>sandbox proxy</title></head><body>
<script>
const html = ${jsonForHtml(appHtml)};
const view = document.createElement("iframe");
view.id = "view";
view.width = "640"; view.height = "800";
view.setAttribute("sandbox", ${JSON.stringify(EMBEDDINGS[embed].sandbox)});
window.addEventListener("message", (event) => {
  if (event.source === parent) view.contentWindow.postMessage(event.data, "*");
  else if (event.source === view.contentWindow) parent.postMessage(event.data, ${JSON.stringify(hostOrigin)});
});
if (${JSON.stringify(EMBEDDINGS[embed].by)} === "srcdoc") {
  view.srcdoc = html;
  document.body.append(view);
} else {
  document.body.append(view);
  view.contentDocument.open();
  // open() drops every listener, the one of recordViolations (browser.ts) too.
  view.contentDocument.addEventListener("securitypolicyviolation", (event) =>
    view.contentWindow.__cspViolations?.push(event.effectiveDirective + " " + event.blockedURI));
  view.contentDocument.write(html);
  view.contentDocument.close();
}
</script>
</body></html>`

const hostPage = (appUrl: string, attackerUrl: string, full: McpHostConfig) => {
  const { sandbox, by, proxy } = EMBEDDINGS[full.embed ?? DEFAULT_EMBEDDING]
  const outer = proxy ?? sandbox
  // Served separately, never inlined into the host page, unless that is what is tested.
  const srcdoc =
    by === "srcdoc" && proxy === undefined ? (full.appHtml ?? intakeAppHtml) : undefined
  const config = { ...full, appHtml: undefined }
  return `<!doctype html>
<html><head><meta charset="utf-8"><title>test host</title></head>
<body>
<script>
const config = ${JSON.stringify(config).replaceAll("<", "\\u003c")};
const APP_URL = ${JSON.stringify(appUrl)};
const APP_ORIGIN = ${JSON.stringify(outer === WITH_ORIGIN ? new URL(appUrl).origin : "null")};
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
iframe.setAttribute("sandbox", ${JSON.stringify(outer)});
${srcdoc === undefined ? "iframe.src = APP_URL;" : `iframe.srcdoc = ${jsonForHtml(srcdoc)};`}
iframe.width = "640"; iframe.height = "800";
document.body.append(iframe);
const attacker = document.createElement("iframe");
attacker.id = "attacker";
attacker.src = ${JSON.stringify(attackerUrl)};
document.body.append(attacker);
const send = (message) => iframe.contentWindow.postMessage({ jsonrpc: "2.0", ...message }, APP_ORIGIN === "null" ? "*" : APP_ORIGIN);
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
  const embed = config.embed ?? DEFAULT_EMBEDDING
  const appHtml = config.appHtml ?? intakeAppHtml
  const appPath = EMBEDDINGS[embed].proxy === undefined ? "/app" : "/proxy"
  const server = createServer((request, response) => {
    const local = request.socket.localPort
    const noStore = { "Cache-Control": "no-store" }
    if (local === ports.app && request.url === appPath) {
      response.writeHead(200, {
        ...noStore,
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": DEFAULT_APP_CSP,
      })
      response.end(
        appPath === "/proxy"
          ? proxyPage(`http://127.0.0.1:${ports.host}`, embed, appHtml)
          : appHtml,
      )
    } else if (local === ports.host && request.url === "/host") {
      response.writeHead(200, { ...noStore, "Content-Type": "text/html; charset=utf-8" })
      response.end(
        hostPage(
          `http://${appHostname}:${ports.app}${appPath}`,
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
