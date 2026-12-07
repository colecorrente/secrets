/**
 * Drives the localhost intake page's HTTP protocol exactly as the page does
 * (src/ui/local/protocol.ts): load the page, read the page key from its data
 * block, then `hello` with a fresh challenge and verify the proof before
 * sending anything, then submit or cancel and verify that reply's proof.
 *
 * The proof check is the independent oracle in `test/support/intake/proof.ts`
 * (HMAC-SHA-256 over "secrets-intake/v1" LF purpose LF challenge LF result),
 * not the server's `src/intake/proof.ts`.
 */
import { request as httpRequest } from "node:http"
import { challenge, expectedProof, type ProofPurpose } from "../intake/proof.ts"

export { challenge, expectedProof }

/**
 * One HTTP request with exactly these headers (`fetch` adds its own
 * `Sec-Fetch-*`, which would make a GET look like a script's fetch).
 */
const send = (
  url: string,
  method: "GET" | "POST",
  headers: Record<string, string>,
  body?: string,
): Promise<{ status: number; text: string }> =>
  new Promise((resolve, reject) => {
    const req = httpRequest(
      url,
      {
        method,
        headers: {
          ...headers,
          ...(body === undefined ? {} : { "content-length": String(Buffer.byteLength(body)) }),
        },
      },
      (res) => {
        const chunks: Array<Buffer> = []
        res.on("data", (c: Buffer) => chunks.push(c))
        res.on("end", () =>
          resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString("utf8") }),
        )
        res.on("error", reject)
      },
    )
    req.on("error", reject)
    req.end(body)
  })

export interface LoadedPage {
  readonly url: string
  readonly origin: string
  readonly status: number
  /** The page key from the data block (base64url); undefined on the "gone" page. */
  readonly pageKey: string | undefined
  readonly session: Readonly<Record<string, unknown>> | undefined
  readonly html: string
}

const DATA_BLOCK =
  /<script type="application\/json" id="intake-session" nonce="[^"]*">([^<]*)<\/script>/

/** GET the page as a browser navigation would. */
export const loadPage = async (url: string): Promise<LoadedPage> => {
  const response = await send(url, "GET", {
    "sec-fetch-mode": "navigate",
    "sec-fetch-dest": "document",
    "sec-fetch-site": "none",
  })
  const html = response.text
  const match = DATA_BLOCK.exec(html)
  const session =
    match?.[1] === undefined ? undefined : (JSON.parse(match[1]) as Record<string, unknown>)
  const pageKey = typeof session?.pageKey === "string" ? session.pageKey : undefined
  return { url, origin: new URL(url).origin, status: response.status, pageKey, session, html }
}

export interface PostReply {
  readonly status: number
  readonly body: Record<string, unknown>
  readonly raw: string
  /** Whether `body.proof` is the right proof for `result` (the page's check). */
  readonly proves: (result: string) => boolean
}

const post = async (
  page: LoadedPage,
  suffix: "" | "/hello" | "/cancel",
  purpose: ProofPurpose,
  body: Record<string, unknown>,
): Promise<PostReply> => {
  const c = challenge()
  const response = await send(
    `${page.url}${suffix}`,
    "POST",
    {
      origin: page.origin,
      "content-type": "application/json",
      "sec-fetch-site": "same-origin",
      "sec-fetch-mode": "cors",
      "sec-fetch-dest": "empty",
    },
    JSON.stringify({ challenge: c, ...body }),
  )
  const raw = response.text
  let parsed: Record<string, unknown> = {}
  try {
    parsed = JSON.parse(raw) as Record<string, unknown>
  } catch {}
  return {
    status: response.status,
    body: parsed,
    raw,
    proves: (result) =>
      page.pageKey !== undefined &&
      typeof parsed.proof === "string" &&
      parsed.proof === expectedProof(page.pageKey, purpose, c, result),
  }
}

/** The page's first step: refuse to go on unless the server proves itself. */
export const hello = (page: LoadedPage) => post(page, "/hello", "hello", {})

/** A field as the page sends it: a typed value, or a link the user chose (L2). */
export type PageField =
  | { readonly value: string; readonly sensitive: boolean }
  | { readonly reference: string }

/** Send no `storage` key at all (`submit`'s third argument). */
export const NO_STORAGE: unique symbol = Symbol("no storage")

interface PageStore {
  readonly id?: unknown
  readonly expiry?: { readonly defaultSeconds?: unknown }
}

/**
 * I11: what the real form sends when the user keeps the preselection: the
 * session's default store, with its default lifetime when it expires.
 * `undefined` when the page carries no offer.
 */
export const defaultStorage = (page: LoadedPage): Record<string, unknown> | undefined => {
  const offer = page.session?.storage as
    | { providers?: ReadonlyArray<PageStore>; defaultProvider?: unknown }
    | undefined
  if (offer === undefined) return undefined
  const store = offer.providers?.find((p) => p.id === offer.defaultProvider)
  return store?.expiry === undefined
    ? { provider: offer.defaultProvider }
    : { provider: offer.defaultProvider, ttlSeconds: store.expiry.defaultSeconds }
}

/**
 * A submit as the page sends it. `storage` defaults to the preselected
 * store and lifetime (`defaultStorage`); pass another choice to send that,
 * or `NO_STORAGE` to leave the key out.
 */
export const submit = (
  page: LoadedPage,
  fields: Readonly<Record<string, PageField>>,
  storage: unknown = defaultStorage(page),
) =>
  post(page, "", "submit", {
    fields,
    ...(storage === NO_STORAGE || storage === undefined ? {} : { storage }),
  })

export const cancel = (page: LoadedPage) => post(page, "/cancel", "cancel", {})
