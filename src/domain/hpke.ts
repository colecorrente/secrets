/**
 * HPKE (RFC 9180), and of it only what the in-chat form needs (I12): base
 * mode, one message per encapsulation, one suite.
 *
 *   KEM  0x0010  DHKEM(P-256, HKDF-SHA256)
 *   KDF  0x0001  HKDF-SHA256
 *   AEAD 0x0001  AES-128-GCM
 *
 * WebCrypto only, so the browser seals and the server opens with the same
 * code. `hpke.test.ts` checks it against the RFC's own vectors for this suite
 * (appendix A.3.1), and `test/support/intake/seal.ts` is a second
 * implementation, on `node:crypto`, that the end-to-end tests seal with.
 *
 * What the RFC asks of an implementation, and where it is done:
 * - public keys are validated (7.1.4): exactly an uncompressed point
 *   (`importPublicKey`), which WebCrypto's import then checks to be on the
 *   curve. A shared secret of zero cannot come out of such a point;
 * - every message has its own ephemeral key (`seal` makes one), so the one
 *   nonce of its AEAD key is used once.
 *
 * Nothing here throws on hostile input: a bad key or ciphertext is
 * `undefined`, with no reason.
 */

type Bytes = Uint8Array<ArrayBuffer>

/** An uncompressed P-256 point: 0x04, x, y. */
export const PUBLIC_KEY_BYTES = 65
/** The AEAD's tag: how much longer a ciphertext is than its plaintext. */
export const TAG_BYTES = 16

/** Who can open: the private key cannot be exported. */
export interface Recipient {
  readonly privateKey: CryptoKey
  /** The public key as `importPublicKey` takes it. */
  readonly publicKey: Bytes
}

/** One sealed message: the encapsulated ephemeral public key, and the ciphertext with its tag. */
export interface Sealed {
  readonly enc: Bytes
  readonly ct: Bytes
}

const P256 = { name: "ECDH", namedCurve: "P-256" } as const

const ascii = (text: string): Bytes => new TextEncoder().encode(text)

const concat = (...parts: ReadonlyArray<Uint8Array>): Bytes => {
  const out = new Uint8Array(parts.reduce((length, part) => length + part.length, 0))
  let at = 0
  for (const part of parts) {
    out.set(part, at)
    at += part.length
  }
  return out
}

const VERSION = ascii("HPKE-v1")
const KEM_SUITE = concat(ascii("KEM"), Uint8Array.of(0x00, 0x10))
const HPKE_SUITE = concat(ascii("HPKE"), Uint8Array.of(0x00, 0x10, 0x00, 0x01, 0x00, 0x01))
const EMPTY = new Uint8Array(0)
/** An empty salt is this one (RFC 5869, 2.2); WebCrypto refuses a key of no bytes. */
const NO_SALT = new Uint8Array(32)

const hmac = async (key: Bytes, data: Bytes): Promise<Bytes> => {
  const algorithm = { name: "HMAC", hash: "SHA-256" }
  const imported = await crypto.subtle.importKey("raw", key, algorithm, false, ["sign"])
  return new Uint8Array(await crypto.subtle.sign("HMAC", imported, data))
}

/** RFC 9180, 4: HKDF-Extract of labeled input. */
const extract = (suite: Bytes, salt: Bytes, label: string, input: Bytes): Promise<Bytes> =>
  hmac(salt, concat(VERSION, suite, ascii(label), input))

/** RFC 9180, 4: HKDF-Expand of labeled info. One block of HMAC, so at most 32 bytes. */
const expand = async (
  suite: Bytes,
  key: Bytes,
  label: string,
  info: Bytes,
  length: number,
): Promise<Bytes> => {
  const labeled = concat(Uint8Array.of(0, length), VERSION, suite, ascii(label), info)
  return (await hmac(key, concat(labeled, Uint8Array.of(1)))).slice(0, length)
}

/**
 * The AEAD key and nonce both ends derive from the Diffie-Hellman result
 * (4.1 `ExtractAndExpand`, 5.1 `KeySchedule` in base mode). The key material
 * is overwritten once the key is imported.
 */
const keySchedule = async (dh: Bytes, enc: Bytes, publicKey: Bytes, info: Bytes) => {
  const prk = await extract(KEM_SUITE, NO_SALT, "eae_prk", dh)
  const shared = await expand(KEM_SUITE, prk, "shared_secret", concat(enc, publicKey), 32)
  const context = concat(
    Uint8Array.of(0), // mode_base
    await extract(HPKE_SUITE, NO_SALT, "psk_id_hash", EMPTY),
    await extract(HPKE_SUITE, NO_SALT, "info_hash", info),
  )
  const secret = await extract(HPKE_SUITE, shared, "secret", EMPTY)
  const raw = await expand(HPKE_SUITE, secret, "key", context, 16)
  const iv = await expand(HPKE_SUITE, secret, "base_nonce", context, 12)
  const key = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"])
  for (const used of [dh, prk, shared, secret, raw]) used.fill(0)
  return { key, iv }
}

const sharedPoint = async (privateKey: CryptoKey, publicKey: CryptoKey): Promise<Bytes> =>
  new Uint8Array(
    await crypto.subtle.deriveBits({ name: "ECDH", public: publicKey }, privateKey, 256),
  )

const newKeyPair = (): Promise<CryptoKeyPair> =>
  crypto.subtle.generateKey(P256, false, ["deriveBits"])

const exported = async (publicKey: CryptoKey): Promise<Bytes> =>
  new Uint8Array(await crypto.subtle.exportKey("raw", publicKey))

/** A fresh recipient. Rejects when there is no usable WebCrypto. */
export const newRecipient = async (): Promise<Recipient> => {
  const { privateKey, publicKey } = await newKeyPair()
  return { privateKey, publicKey: await exported(publicKey) }
}

/**
 * A recipient's public key, or `undefined` when it is not one (wrong length,
 * another encoding of a point, a point that is not on the curve) or there is
 * no WebCrypto. The length and the first byte are checked here because
 * WebCrypto also takes a compressed point, and some a hybrid one.
 */
export const importPublicKey = async (raw: Uint8Array): Promise<CryptoKey | undefined> => {
  if (raw.length !== PUBLIC_KEY_BYTES || raw[0] !== 4) return undefined
  try {
    return await crypto.subtle.importKey("raw", new Uint8Array(raw), P256, true, [])
  } catch {
    return undefined
  }
}

/** Seals `plaintext` for `recipient`, with an ephemeral key of its own. Rejects without WebCrypto. */
export const seal = async (
  recipient: CryptoKey,
  info: Bytes,
  aad: Bytes,
  plaintext: Bytes,
): Promise<Sealed> => {
  const ephemeral = await newKeyPair()
  const enc = await exported(ephemeral.publicKey)
  const dh = await sharedPoint(ephemeral.privateKey, recipient)
  const { key, iv } = await keySchedule(dh, enc, await exported(recipient), info)
  const algorithm = { name: "AES-GCM", iv, additionalData: aad }
  return { enc, ct: new Uint8Array(await crypto.subtle.encrypt(algorithm, key, plaintext)) }
}

/** The plaintext, or `undefined` when `sealed` is not one sealed for `recipient` with this `info` and `aad`. */
export const open = async (
  recipient: Recipient,
  info: Bytes,
  aad: Bytes,
  { enc, ct }: Sealed,
): Promise<Bytes | undefined> => {
  const ephemeral = await importPublicKey(enc)
  if (ephemeral === undefined) return undefined
  try {
    const dh = await sharedPoint(recipient.privateKey, ephemeral)
    const { key, iv } = await keySchedule(dh, enc, recipient.publicKey, info)
    const algorithm = { name: "AES-GCM", iv, additionalData: aad }
    return new Uint8Array(await crypto.subtle.decrypt(algorithm, key, ct))
  } catch {
    return undefined
  }
}
