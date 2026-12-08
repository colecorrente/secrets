/// <reference lib="dom" />
/**
 * Browser entry of the MCP App (`ui://secrets/intake`), bundled into
 * `MCP_APP_HTML`. Serves I9 (acts only on its parent window's messages, via
 * `bridge.ts`; values only in the `secret_submit` call).
 *
 * 1. Handshake with the host (`ui/initialize`, see `bridge.ts`).
 * 2. Wait for `ui/notifications/tool-result` of `secret_request`; read the
 *    session and token from its `_meta` (never from `tool-input`, which is
 *    the model's unvalidated arguments).
 * 3. Mount the form. Submit is a `tools/call` of the app-only
 *    `secret_submit` with
 *    `{ token, fields: { <name>: { value, sensitive } | { reference } } }`,
 *    plus `storage: { provider, ttlSeconds? }` when the session offered a
 *    store choice (I11);
 *    Cancel is `secret_submit` with `{ token, cancel: true }`, so the session
 *    ends at once rather than at its expiry. The host relays these; the page
 *    does not authenticate a server (no HTTP is involved).
 *    A submit that carries a link stays in flight while the server asks
 *    the user to approve the link inside that same call (L1); the form
 *    shows "Approve the link prompt in your client" meanwhile, and the
 *    call's result (`stored`, `declined`, `failed`, ...) is final.
 * 4. On stored, cancelled or confirming, tell the conversation with
 *    `ui/update-model-context` and `ui/message`: the secret's name and the
 *    outcome only (never a value or a reference).
 */
import { Effect, Option } from "effect"
import { APPROVAL_TIMEOUT_MAX_SECONDS } from "../../domain/limits.ts"
import { mountIntake, showStatic } from "../browser/mount.ts"
import { carriesReference, toWireFields, toWireStorage } from "../browser/wire.ts"
import type { IntakeFormEvents, SubmitFields } from "../form/model.ts"
import { APP_ELEMENT_ID } from "../ids.ts"
import { hostLayer } from "../IntakeForm.ts"
import { outcomeFromBody, SubmitOutcome, type SubmitStorage } from "../session.ts"
import { type Bridge, connect } from "./bridge.ts"
import { type IntakeAppSession, SUBMIT_TOOL_NAME, sessionFromToolResult } from "./contract.ts"

const APP_INFO = { name: "secrets-intake", version: "1" }

/** Submits can wait on a password manager unlock prompt. */
const SUBMIT_TIMEOUT_MS = 5 * 60_000

/** A submit with a link also waits for the user's link approval (at most the longest approval timeout). */
const LINK_SUBMIT_TIMEOUT_MS = APPROVAL_TIMEOUT_MAX_SECONDS * 1000 + SUBMIT_TIMEOUT_MS

/** The request reached the host, so the values may have been stored: never claim otherwise. */
const unconfirmed = SubmitOutcome.cases.Unconfirmed.make({})

const submitVia =
  (bridge: Bridge, token: string) => (fields: SubmitFields, storage?: SubmitStorage) =>
    Effect.tryPromise({
      try: () =>
        bridge.request(
          "tools/call",
          {
            name: SUBMIT_TOOL_NAME,
            arguments:
              storage === undefined
                ? { token, fields: toWireFields(fields) }
                : { token, fields: toWireFields(fields), storage: toWireStorage(storage) },
          },
          carriesReference(fields) ? LINK_SUBMIT_TIMEOUT_MS : SUBMIT_TIMEOUT_MS,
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

/**
 * Fixed wording; the name is validated (P2) and the values are never
 * mentioned. With a store choice (I11) the text does not say where: the
 * `secret_request` result tells the agent that.
 */
const conversationText = (name: string, event: IntakeFormEvents, choice: boolean) => {
  switch (event._tag) {
    case "Stored":
      return {
        status: "stored",
        text: choice
          ? `The user stored the secret "${name}".`
          : `The user stored the secret "${name}" in their password manager.`,
      }
    case "Cancelled":
      return {
        status: "cancelled",
        text: `The user cancelled storing the secret "${name}". Nothing was stored.`,
      }
    case "Confirming":
      return {
        status: "confirming",
        text: `The user submitted the secret "${name}" with a link. It is not stored until they approve the link prompt in their client.`,
      }
  }
}

const tellConversation = (
  bridge: Bridge,
  name: string,
  event: IntakeFormEvents,
  choice: boolean,
) => {
  const { status, text } = conversationText(name, event, choice)
  const ignore = () => {}
  bridge
    .request("ui/update-model-context", {
      content: [{ type: "text", text }],
      structuredContent: { secret: name, status },
    })
    .catch(ignore)
  bridge.request("ui/message", { role: "user", content: [{ type: "text", text }] }).catch(ignore)
}

const applyTheme = (hostContext: Readonly<Record<string, unknown>>) => {
  const theme = hostContext.theme
  if (theme === "light" || theme === "dark") document.documentElement.dataset.theme = theme
}

/**
 * Tells the host the document's size whenever it changes. The height is the
 * root element's own box, not `scrollHeight`, which never drops below the
 * frame's viewport: a frame the host has made taller must be able to shrink
 * again (I9: a multi-line field's textarea appearing and going).
 */
const reportSize = (bridge: Bridge) => {
  let last = ""
  const send = () => {
    const width = Math.ceil(document.documentElement.scrollWidth)
    const height = Math.ceil(document.documentElement.getBoundingClientRect().height)
    const key = `${width}x${height}`
    if (key === last) return
    last = key
    bridge.notify("ui/notifications/size-changed", { width, height })
  }
  new ResizeObserver(send).observe(document.documentElement)
  send()
}

const main = async () => {
  const container = document.getElementById(APP_ELEMENT_ID)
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
      onEmit: (event) => tellConversation(bridge, form.name, event, form.storage !== undefined),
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
