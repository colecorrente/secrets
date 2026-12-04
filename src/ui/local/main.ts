/// <reference lib="dom" />
/**
 * Browser entry of the localhost intake page (`renderLocalPage`).
 *
 * The server writes the session as a JSON data block. The page submits with
 * `fetch` to its own URL (`/s/<token>`; the token is the path), so nothing
 * but the values and field names goes in the body. The CSP allows
 * `connect-src 'self'` only.
 */
import { Effect, Redacted } from "effect"
import { mountIntake, showStatic } from "../browser/mount.ts"
import { submitSecretLayer } from "../IntakeForm.ts"
import { decodeSession, outcomeFromHttp, SubmitOutcome } from "../session.ts"
import { APP_ELEMENT_ID, SESSION_ELEMENT_ID } from "./ids.ts"

const failed = SubmitOutcome.cases.Failed.make({})

const post = (fields: Readonly<Record<string, Redacted.Redacted<string>>>) =>
  Effect.tryPromise({
    try: async (signal) => {
      const body = JSON.stringify({
        fields: Object.fromEntries(
          Object.entries(fields).map(([name, value]) => [name, Redacted.value(value)]),
        ),
      })
      const response = await fetch(`${location.origin}${location.pathname}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body,
        signal,
        mode: "same-origin",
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
      return outcomeFromHttp(response.status, json)
    },
    catch: () => failed,
  }).pipe(Effect.catch(() => Effect.succeed(failed)))

const main = () => {
  const container = document.getElementById(APP_ELEMENT_ID)
  if (container === null) return
  const data = document.getElementById(SESSION_ELEMENT_ID)
  let parsed: unknown
  try {
    parsed = JSON.parse(data?.textContent ?? "")
  } catch {
    parsed = undefined
  }
  data?.remove()
  const session = decodeSession(parsed)
  if (session._tag === "None") {
    showStatic(
      container,
      "This page couldn't start",
      "The request data was missing or malformed. Ask the agent to make a new request.",
    )
    return
  }
  void mountIntake({
    container,
    session: session.value,
    submit: submitSecretLayer(Effect.succeed(post)),
  })
}

main()
