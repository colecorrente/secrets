/// <reference lib="dom" />
/**
 * Browser entry of the MCP App (`ui://secrets/intake`).
 *
 * 1. Handshake with the host (`ui/initialize`, see `bridge.ts`).
 * 2. Wait for `ui/notifications/tool-result` of `secret_request`; read the
 *    session and token from its `_meta` (never from `tool-input`, which is
 *    the model's unvalidated arguments).
 * 3. Mount the form. Submit is a `tools/call` of the app-only
 *    `secret_submit` with `{ token, fields: { <name>: { value, sensitive } } }`;
 *    Cancel is `secret_submit` with `{ token, cancel: true }`, so the session
 *    ends at once rather than at its expiry. The host relays these; the page
 *    does not authenticate a server (no HTTP is involved).
 * 4. On stored or cancelled, tell the conversation with
 *    `ui/update-model-context` and `ui/message`: the secret's name and the
 *    outcome only.
 */
import { Effect, Option, Redacted } from "effect"
import { mountIntake, showStatic } from "../browser/mount.ts"
import { hostLayer, type IntakeFormEvents, type SubmitFields } from "../IntakeForm.ts"
import { outcomeFromBody, SubmitOutcome } from "../session.ts"
import { type Bridge, connect } from "./bridge.ts"
import { type IntakeAppSession, SUBMIT_TOOL_NAME, sessionFromToolResult } from "./contract.ts"

const APP_INFO = { name: "secrets-intake", version: "1" }

/** Submits can wait on a password manager unlock prompt. */
const SUBMIT_TIMEOUT_MS = 5 * 60_000

/** The request reached the host, so the values may have been stored: never claim otherwise. */
const unconfirmed = SubmitOutcome.cases.Unconfirmed.make({})

const submitVia = (bridge: Bridge, token: string) => (fields: SubmitFields) =>
  Effect.tryPromise({
    try: () =>
      bridge.request(
        "tools/call",
        {
          name: SUBMIT_TOOL_NAME,
          arguments: {
            token,
            fields: Object.fromEntries(
              Object.entries(fields).map(([name, field]) => [
                name,
                { value: Redacted.value(field.value), sensitive: field.sensitive },
              ]),
            ),
          },
        },
        SUBMIT_TIMEOUT_MS,
      ),
    catch: () => unconfirmed,
  }).pipe(
    Effect.map((result) =>
      typeof result === "object" && result !== null && "structuredContent" in result
        ? outcomeFromBody((result as { readonly structuredContent: unknown }).structuredContent)
        : unconfirmed,
    ),
    Effect.catch(() => Effect.succeed(unconfirmed)),
  )

/** Ends the session on the server; the outcome does not change what the form shows. */
const cancelVia = (bridge: Bridge, token: string) => () =>
  Effect.tryPromise({
    try: () =>
      bridge.request(
        "tools/call",
        { name: SUBMIT_TOOL_NAME, arguments: { token, cancel: true } },
        SUBMIT_TIMEOUT_MS,
      ),
    catch: () => undefined,
  }).pipe(Effect.ignore)

/** Fixed wording; the name is validated (P2) and the values are never mentioned. */
const tellConversation = (bridge: Bridge, name: string, event: IntakeFormEvents) => {
  const stored = event._tag === "Stored"
  const text = stored
    ? `The user stored the secret "${name}" in their password manager.`
    : `The user cancelled storing the secret "${name}". Nothing was stored.`
  const ignore = () => {}
  bridge
    .request("ui/update-model-context", {
      content: [{ type: "text", text }],
      structuredContent: { secret: name, status: stored ? "stored" : "cancelled" },
    })
    .catch(ignore)
  bridge.request("ui/message", { role: "user", content: [{ type: "text", text }] }).catch(ignore)
}

const applyTheme = (hostContext: Readonly<Record<string, unknown>>) => {
  const theme = hostContext.theme
  if (theme === "light" || theme === "dark") document.documentElement.dataset.theme = theme
}

const reportSize = (bridge: Bridge) => {
  let last = ""
  const send = () => {
    const width = Math.ceil(document.documentElement.scrollWidth)
    const height = Math.ceil(document.documentElement.scrollHeight)
    const key = `${width}x${height}`
    if (key === last) return
    last = key
    bridge.notify("ui/notifications/size-changed", { width, height })
  }
  new ResizeObserver(send).observe(document.documentElement)
  send()
}

const main = async () => {
  const container = document.getElementById("app")
  if (container === null) return
  document.body.classList.add("embedded")
  if (window.parent === window) {
    showStatic(container, "Nothing to show here", "This form only works inside a chat app.")
    return
  }

  let session: IntakeAppSession | undefined
  let clear: (() => void) | undefined
  let connected: Bridge | undefined

  const start = (bridge: Bridge, value: IntakeAppSession) => {
    const { token, ...form } = value
    void mountIntake({
      container,
      session: form,
      host: hostLayer({ submit: submitVia(bridge, token), cancel: cancelVia(bridge, token) }),
      onEmit: (event) => tellConversation(bridge, form.name, event),
    }).then((mounted) => {
      clear = mounted.clear
    })
  }

  const onNotification = (method: string, params: unknown) => {
    if (connected === undefined) return
    if (method === "ui/notifications/host-context-changed") {
      if (typeof params === "object" && params !== null) {
        applyTheme(params as Record<string, unknown>)
      }
      return
    }
    // Only the first tool result counts; later ones cannot swap the session.
    if (session !== undefined) return
    if (method === "ui/notifications/tool-result") {
      const decoded = sessionFromToolResult(params)
      if (Option.isNone(decoded)) {
        showStatic(
          container,
          "This form couldn't start",
          "The request was refused or malformed. Nothing will be stored.",
        )
        return
      }
      session = decoded.value
      start(connected, decoded.value)
    } else if (method === "ui/notifications/tool-cancelled") {
      showStatic(container, "Cancelled", "The request was cancelled. Nothing will be stored.")
    }
  }

  try {
    // `connected` is set before the host may send anything else: messages
    // are tasks, and this continuation runs before the next one.
    const { bridge, host } = await connect(window, APP_INFO, {
      onNotification: (method, params) => onNotification(method, params),
      onTeardown: () => clear?.(),
    })
    connected = bridge
    applyTheme(host.hostContext)
    reportSize(bridge)
  } catch {
    showStatic(container, "This form couldn't start", "The chat app didn't respond.")
  }
}

void main()
