/**
 * An independent oracle for what the in-chat form sends (I12), written out
 * from RFC 9180 and the protocol on `node:crypto`, not imported from
 * `src/domain/`, so a mistake both ends of that code share cannot hide:
 *
 *   HPKE base mode, DHKEM(P-256, HKDF-SHA256) / HKDF-SHA256 / AES-128-GCM
 *   info = "secrets-intake/v1 sealed-submit", aad = the session's token
 *   plaintext = JSON, then spaces up to a multiple of 4096 bytes
 *
 * The end-to-end tests that act as the App without a browser seal with it
 * (`test/support/e2e/app-form.ts`).
 */
import { createCipheriv, createECDH, createHmac, hkdfSync } from "node:crypto"

export const BLOCK_BYTES = 4096

const INFO = "secrets-intake/v1 sealed-submit"
const KEM = Buffer.from("4b454d0010", "hex") // "KEM", 0x0010
const HPKE = Buffer.from("48504b45001000010001", "hex") // "HPKE", 0x0010, 0x0001, 0x0001

type Data = Buffer | string

const bytesOf = (data: Data): Buffer => (typeof data === "string" ? Buffer.from(data) : data)

const labeled = (suite: Buffer, label: string, ...rest: ReadonlyArray<Data>) =>
  Buffer.concat([bytesOf("HPKE-v1"), suite, bytesOf(label), ...rest.map(bytesOf)])

const lengthOf = (n: number) => Buffer.from([0, n])

const derive = (ikm: Buffer, salt: Data, info: Buffer, length: number) =>
  Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.concat([lengthOf(length), info]), length))

export interface SealOptions {
  /** Exactly these bytes instead of the padded JSON. */
  readonly plaintext?: Data
  /** Another info or associated data than the protocol's. */
  readonly info?: string
  readonly aad?: string
}

/** What the App sends as `sealed` for the session with `submitKey` and `token`. */
export const sealFor = (
  submitKey: string,
  token: string,
  content: unknown,
  options: SealOptions = {},
): { readonly enc: string; readonly ct: string } => {
  const json = Buffer.from(JSON.stringify(content))
  const padded = Buffer.alloc(Math.ceil(json.length / BLOCK_BYTES) * BLOCK_BYTES, " ")
  json.copy(padded)
  const plaintext = options.plaintext === undefined ? padded : bytesOf(options.plaintext)

  const recipient = Buffer.from(submitKey, "base64url")
  const ephemeral = createECDH("prime256v1")
  const enc = ephemeral.generateKeys()
  const shared = derive(
    labeled(KEM, "eae_prk", ephemeral.computeSecret(recipient)),
    "",
    labeled(KEM, "shared_secret", enc, recipient),
    32,
  )
  const digest = (label: string, input: Data) =>
    createHmac("sha256", "")
      .update(labeled(HPKE, label, input))
      .digest()
  const context = Buffer.concat([
    Buffer.from([0]),
    digest("psk_id_hash", ""),
    digest("info_hash", options.info ?? INFO),
  ])
  const secret = labeled(HPKE, "secret")
  const key = derive(secret, shared, labeled(HPKE, "key", context), 16)
  const nonce = derive(secret, shared, labeled(HPKE, "base_nonce", context), 12)
  const cipher = createCipheriv("aes-128-gcm", key, nonce).setAAD(Buffer.from(options.aad ?? token))
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()])
  return { enc: enc.toString("base64url"), ct: ct.toString("base64url") }
}

/** A public key nobody holds the private key of: what a test seals for when the token is made up. */
export const strangersKey = (): string =>
  createECDH("prime256v1").generateKeys().toString("base64url")
