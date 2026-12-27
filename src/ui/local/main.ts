/// <reference lib="dom" />
/**
 * Browser entry of the localhost intake page (`renderLocalPage`), bundled
 * as `LOCAL_SCRIPT`.
 *
 * The server writes the session and the page key as a JSON data block, which
 * is read once and removed from the document. The key is imported as a
 * non-extractable WebCrypto key and the raw bytes are dropped. Every request
 * goes to the page's own URL (`/s/<token>`, `/hello`, `/cancel`; the CSP
 * allows `connect-src 'self'` only) and follows `protocol.ts`: the page
 * authenticates the server before it sends any value (I10).
 *
 * `mode: "cors"` is required, and not a loosening. The server refuses a POST
 * without the page's own `Origin` (I3). By the Fetch standard ("append a
 * request `Origin` header") a POST with the referrer policy `no-referrer`
 * carries `Origin: null` in every mode but `cors`, `same-origin` included:
 * Firefox and WebKit do that, Chromium does not, so with `same-origin` the
 * form stores nothing in Firefox and Safari. A `cors` request to the page's
 * own origin is an ordinary one, with no preflight. It still cannot go
 * anywhere else: the URL is the page's own, `connect-src 'self'` refuses any
 * other, and `redirect: "error"` follows none.
 */
import { Effect } from "effect"
import { mountIntake, showStatic } from "../browser/mount.tsx"
import { toWireFields, toWireStorage } from "../browser/wire.ts"
import type { IntakeHost } from "../form/store.ts"
import { APP_ELEMENT_ID, SESSION_ELEMENT_ID } from "../ids.ts"
import { canVerify, importPageKey } from "../proof.ts"
import { decodeSession } from "../session.ts"
import { cancelWithProof, type Post, submitWithProof } from "./protocol.ts"

const post: Post = async (suffix, body) => {
  const response = await fetch(`${location.origin}${location.pathname}${suffix}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    mode: "cors", // Not "same-origin": see above.
    credentials: "omit",
    cache: "no-store",
    redirect: "error",
    referrerPolicy: "no-referrer",
  })
  let json: unknown
  try {
    json = await response.json()
  } catch {
    json = undefined
  }
  return { status: response.status, body: json }
}

const readData = (): { readonly session: unknown; readonly pageKey: unknown } => {
  const data = document.getElementById(SESSION_ELEMENT_ID)
  let parsed: unknown
  try {
    parsed = JSON.parse(data?.textContent ?? "")
  } catch {
    parsed = undefined
  }
  data?.remove()
  if (typeof parsed !== "object" || parsed === null)
    return { session: undefined, pageKey: undefined }
  const { pageKey, ...session } = parsed as Record<string, unknown>
  return { session, pageKey }
}

const main = async () => {
  const container = document.getElementById(APP_ELEMENT_ID)
  if (container === null) return
  const data = readData()
  const session = decodeSession(data.session)
  if (session._tag === "None") {
    showStatic(
      container,
      "This page couldn't start",
      "The request data was missing or malformed. Nothing will be sent. Ask the agent to make a new request.",
    )
    return
  }
  const key =
    canVerify() && typeof data.pageKey === "string" ? await importPageKey(data.pageKey) : undefined
  if (key === undefined) {
    showStatic(
      container,
      "This page can't check who it's talking to",
      "Your browser can't verify that this page is talking to secrets, so it won't send anything. Ask the agent to make a new request, or use another browser.",
    )
    return
  }
  const host: IntakeHost = {
    inChat: false,
    // The values are unwrapped only once the server has proved itself.
    submit: (fields, storage) =>
      Effect.promise(() =>
        submitWithProof(
          key,
          post,
          () => toWireFields(fields),
          storage === undefined ? undefined : toWireStorage(storage),
        ),
      ),
    cancel: () => Effect.promise(() => cancelWithProof(key, post)).pipe(Effect.asVoid),
  }
  mountIntake({ container, session: session.value, host })
}

void main()
