/**
 * What the in-chat form sends instead of what the user entered (I12): the
 * submit, sealed for this server process with HPKE (`hpke.ts`). Both ends of
 * it are here, so they cannot disagree: the form seals (`src/ui/mcp/main.ts`),
 * the session opens (`src/intake/IntakeSessions.ts`).
 *
 *   key        the session's own: made with it, sent to the form beside the
 *              token, dropped with it
 *   info       "secrets-intake/v1 sealed-submit": what the message is for
 *   aad        the session's token: it opens in no other session
 *   plaintext  the submit as JSON (field names, values, sensitivity, links,
 *              store and lifetime), then spaces up to a whole number of blocks
 *   wire       { enc, ct }, unpadded base64url
 *
 * JSON ignores the spaces, so there is no length to encode and nothing to cut
 * off. The number of blocks is all a ciphertext tells about what is in it:
 * the receiver takes no other length.
 */
import { fromBase64url, toBase64url } from "./base64url.ts"
import { hasExactKeys, isPlainObject } from "./guards.ts"
import {
  importPublicKey,
  open,
  PUBLIC_KEY_BYTES,
  type Recipient,
  type Sealed,
  seal,
  TAG_BYTES,
} from "./hpke.ts"
import { MAX_SEALED_BYTES, SEALED_BLOCK_BYTES } from "./limits.ts"

export { newRecipient, type Recipient, type Sealed } from "./hpke.ts"

/** The arguments of `secret_submit` that stand for the form's content. */
export interface SealedSubmit {
  readonly enc: string
  readonly ct: string
}

const INFO = new TextEncoder().encode("secrets-intake/v1 sealed-submit")
const SPACE = 0x20

/** The length of `bytes` bytes as unpadded base64url. */
const encodedLength = (bytes: number): number => Math.ceil((bytes * 4) / 3)

const paddedJson = (content: object): Uint8Array<ArrayBuffer> => {
  const json = new TextEncoder().encode(JSON.stringify(content))
  const blocks = Math.ceil(json.length / SEALED_BLOCK_BYTES)
  const padded = new Uint8Array(blocks * SEALED_BLOCK_BYTES).fill(SPACE)
  padded.set(json)
  json.fill(0)
  return padded
}

/** The session's public key as the form receives it. */
export const encodeSubmitKey = (recipient: Recipient): string => toBase64url(recipient.publicKey)

/** The key the form seals for; `undefined` for anything else, and without WebCrypto. */
export const decodeSubmitKey = async (key: unknown): Promise<CryptoKey | undefined> => {
  if (typeof key !== "string" || key.length !== encodedLength(PUBLIC_KEY_BYTES)) return undefined
  const raw = fromBase64url(key)
  return raw === undefined ? undefined : importPublicKey(raw)
}

/**
 * Seals `content` (the submit, with its values in the clear) for the session
 * of `token`. The bytes made of it here are overwritten; the strings cannot be.
 */
export const sealSubmit = async (
  key: CryptoKey,
  token: string,
  content: object,
): Promise<SealedSubmit> => {
  const plaintext = paddedJson(content)
  try {
    const { enc, ct } = await seal(key, INFO, new TextEncoder().encode(token), plaintext)
    return { enc: toBase64url(enc), ct: toBase64url(ct) }
  } finally {
    plaintext.fill(0)
  }
}

/**
 * The wire form as bytes, or `undefined`: exactly `{ enc, ct }`, a public key's
 * length, and a whole number of blocks up to `MAX_SEALED_BYTES`. The lengths
 * are checked before anything is decoded.
 */
export const parseSealedSubmit = (input: unknown): Sealed | undefined => {
  if (!isPlainObject(input) || !hasExactKeys(input, ["enc", "ct"])) return undefined
  if (typeof input.enc !== "string" || typeof input.ct !== "string") return undefined
  if (input.enc.length !== encodedLength(PUBLIC_KEY_BYTES)) return undefined
  if (input.ct.length > encodedLength(MAX_SEALED_BYTES + TAG_BYTES)) return undefined
  const enc = fromBase64url(input.enc)
  const ct = fromBase64url(input.ct)
  if (enc === undefined || ct === undefined) return undefined
  const padded = ct.length - TAG_BYTES
  return padded > 0 && padded % SEALED_BLOCK_BYTES === 0 ? { enc, ct } : undefined
}

/**
 * The padded JSON of a submit sealed for `recipient` in the session of
 * `token`, or `undefined`, without saying why. The caller overwrites it.
 */
export const openSubmit = (
  recipient: Recipient,
  token: string,
  sealed: Sealed,
): Promise<Uint8Array<ArrayBuffer> | undefined> =>
  open(recipient, INFO, new TextEncoder().encode(token), sealed)
