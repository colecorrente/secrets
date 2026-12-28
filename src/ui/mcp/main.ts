/// <reference lib="dom" />
/**
 * Browser entry of the MCP App (`ui://secrets/intake`), bundled into
 * `MCP_APP_HTML`. Serves I9 (acts only on its parent window's messages, via
 * `bridge.ts`) and I12 (what the user entered leaves this document only
 * encrypted, in the `secret_submit` call).
 *
 * 1. Handshake with the host (`ui/initialize`, see `bridge.ts`).
 * 2. Wait for `ui/notifications/tool-result` of `secret_request`; read the
 *    session and token from its `_meta` (never from `tool-input`, which is
 *    the model's unvalidated arguments).
 * 3. Check that this document can encrypt for the session's key, with a trial
 *    that is thrown away. If it cannot, it shows why and how to store the
 *    secret without this form, and takes no input (I12): there is no way to
 *    submit in the clear.
 * 4. Mount the form. Submit is a `tools/call` of the app-only
 *    `secret_submit` with `{ token, sealed }`. Sealed, with a fresh ephemeral
 *    key each time, is
 *    `{ fields: { <name>: { value, sensitive } | { reference } } }`,
 *    plus `storage: { provider, ttlSeconds? }` when the session offered a
 *    store choice (I11);
 *    Cancel is `secret_submit` with `{ token, cancel: true }`, so the session
 *    ends at once rather than at its expiry. The host relays these; the page
 *    does not authenticate a server (no HTTP is involved).
 *    A submit that carries a link stays in flight while the server asks
 *    the user to approve the link inside that same call (L1); the form
 *    shows "Approve the link prompt in your client" meanwhile, and the
 *    call's result (`stored`, `declined`, `failed`, ...) is final.
 * 5. On stored, cancelled or confirming, tell the conversation with
 *    `ui/update-model-context` and `ui/message`: the secret's name and the
 *    outcome only (never a value or a reference).
 */
import { Effect, Option } from "effect"
import { APPROVAL_TIMEOUT_MAX_SECONDS } from "../../domain/limits.ts"
import { decodeSubmitKey, sealSubmit } from "../../domain/sealedSubmit.ts"
import { mountIntake, showStatic } from "../browser/mount.tsx"
import { carriesReference, toWireFields, toWireStorage } from "../browser/wire.ts"
import type { IntakeFormEvent, SubmitFields } from "../form/model.ts"
import { APP_ELEMENT_ID } from "../ids.ts"
import { outcomeFromBody, SubmitOutcome, type SubmitStorage } from "../session.ts"
import { type Bridge, connect } from "./bridge.ts"
import { cannotEncrypt } from "./cannotEncrypt.ts"
import { type IntakeAppSession, SUBMIT_TOOL_NAME, sessionFromToolResult } from "./contract.ts"

const APP_INFO = { name: "secrets-intake", version: "1" }

/** Submits can wait on a password manager unlock prompt. */
const SUBMIT_TIMEOUT_MS = 5 * 60_000

/** A submit with a link also waits for the user's link approval (at most the longest approval timeout). */
const LINK_SUBMIT_TIMEOUT_MS = APPROVAL_TIMEOUT_MAX_SECONDS * 1000 + SUBMIT_TIMEOUT_MS

/** The request reached the host, so the values may have been stored: never claim otherwise. */
const unconfirmed = SubmitOutcome.cases.Unconfirmed.make({})

/** Nothing was sent: the form says that nothing was stored, and the user can try again. */
const unsent = SubmitOutcome.cases.Unavailable.make({})

/**
 * A result with an outcome in it. In MCP 2026-07-28 a call can also end with
 * a question for the user (`resultType: "input_required"`, the approval of a
 * link, L1). The host asks it and brings the answer; a host that hands it to
 * us instead has confirmed nothing.
 */
const endsTheCall = (result: unknown): result is { readonly structuredContent: unknown } =>
  typeof result === "object" &&
  result !== null &&
  "structuredContent" in result &&
  (!("resultType" in result) || result.resultType === "complete")

/** I12: the arguments of a submit. The only place the values are unwrapped, and they leave it sealed. */
const sealedArguments = async (
  key: CryptoKey,
  token: string,
  fields: SubmitFields,
  storage: SubmitStorage | undefined,
) => ({
  token,
  sealed: await sealSubmit(
    key,
    token,
    storage === undefined
      ? { fields: toWireFields(fields) }
      : { fields: toWireFields(fields), storage: toWireStorage(storage) },
  ),
})

const submitVia =
  (bridge: Bridge, token: string, key: CryptoKey) =>
  (fields: SubmitFields, storage?: SubmitStorage) =>
    Effect.gen(function* () {
      const args = yield* Effect.tryPromise({
        try: () => sealedArguments(key, token, fields, storage),
        catch: () => unsent,
      })
      const result = yield* Effect.tryPromise({
        try: () =>
          bridge.request(
            "tools/call",
            { name: SUBMIT_TOOL_NAME, arguments: args },
            carriesReference(fields) ? LINK_SUBMIT_TIMEOUT_MS : SUBMIT_TIMEOUT_MS,
          ),
        catch: () => unconfirmed,
      })
      return endsTheCall(result) ? outcomeFromBody(result.structuredContent) : unconfirmed
    }).pipe(Effect.catch((outcome) => Effect.succeed(outcome)))

/** I12: the session's key, once a trial has shown that this document can seal for it. */
const usableKey = async (session: IntakeAppSession): Promise<CryptoKey | undefined> => {
  const key = await decodeSubmitKey(session.submitKey)
  if (key === undefined) return undefined
  return sealSubmit(key, session.token, {}).then(
    () => key,
    () => undefined,
  )
}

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
const conversationText = (name: string, event: IntakeFormEvent, choice: boolean) => {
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
  event: IntakeFormEvent,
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

  const start = async (bridge: Bridge, value: IntakeAppSession) => {
    const { token, submitKey: _, ...form } = value
    const key = await usableKey(value)
    if (key === undefined) {
      const { title, body } = cannotEncrypt(form)
      showStatic(container, title, body)
      return
    }
    const mounted = mountIntake({
      container,
      session: form,
      host: {
        inChat: true,
        submit: submitVia(bridge, token, key),
        cancel: cancelVia(bridge, token),
      },
      onEmit: (event) => tellConversation(bridge, form.name, event, form.storage !== undefined),
    })
    clear = mounted.clear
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
      void start(connected, decoded.value)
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
