/**
 * What `src/domain/hpke.ts` must do on every runtime it seals or opens on
 * (I12), as checks that run in the calling one: on Node by
 * `src/domain/hpke.test.ts`, on Bun (the server's runtime) through
 * `bun-checks.ts` by `src/domain/hpke.bun.test.ts`.
 *
 * The vectors are RFC 9180's own for DHKEM(P-256, HKDF-SHA256), HKDF-SHA256,
 * AES-128-GCM in base mode: appendix A.3.1, sequence number 0. The keys in
 * them are published test data, not secrets.
 */
import {
  importPublicKey,
  newRecipient,
  open,
  type Recipient,
  seal,
} from "../../../src/domain/hpke.ts"

const hex = (text: string): Uint8Array<ArrayBuffer> =>
  Uint8Array.from(text.match(/../g) ?? [], (byte) => Number.parseInt(byte, 16))

const same = (a: Uint8Array | undefined, b: Uint8Array): boolean =>
  a !== undefined && a.length === b.length && a.every((byte, i) => byte === b[i])

const A31 = {
  info: hex("4f6465206f6e2061204772656369616e2055726e"),
  pkEm: hex(
    "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4",
  ),
  skEm: hex("4995788ef4b9d6132b249ce59a77281493eb39af373d236a1fe415cb0c2d7beb"),
  pkRm: hex(
    "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0",
  ),
  skRm: hex("f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2"),
  pt: hex("4265617574792069732074727574682c20747275746820626561757479"),
  aad: hex("436f756e742d30"),
  ct: hex(
    "5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f9076ac232e3ab2523f39513434",
  ),
} as const

const base64url = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url")

const keyPair = async (secret: Uint8Array, point: Uint8Array): Promise<CryptoKeyPair> => {
  const algorithm = { name: "ECDH", namedCurve: "P-256" }
  const jwk = {
    kty: "EC",
    crv: "P-256",
    x: base64url(point.subarray(1, 33)),
    y: base64url(point.subarray(33)),
  }
  const [privateKey, publicKey] = await Promise.all([
    crypto.subtle.importKey("jwk", { ...jwk, d: base64url(secret) }, algorithm, false, [
      "deriveBits",
    ]),
    crypto.subtle.importKey("jwk", jwk, algorithm, true, []),
  ])
  return { privateKey, publicKey }
}

/**
 * `body` with `crypto.subtle.generateKey` answering the RFC's ephemeral key.
 * The code has no way in for a chosen ephemeral key; only this has.
 */
const withEphemeral = async <A>(pair: CryptoKeyPair, body: () => Promise<A>): Promise<A> => {
  Object.defineProperty(crypto.subtle, "generateKey", {
    configurable: true,
    value: async () => pair,
  })
  try {
    return await body()
  } finally {
    Reflect.deleteProperty(crypto.subtle, "generateKey")
  }
}

const flipped = (bytes: Uint8Array, at: number): Uint8Array<ArrayBuffer> =>
  Uint8Array.from(bytes, (byte, i) => (i === at ? byte ^ 1 : byte))

/** Every check's name, and whether it holds. */
export const hpkeChecks = async (): Promise<Record<string, boolean>> => {
  const rfc: Recipient = {
    privateKey: (await keyPair(A31.skRm, A31.pkRm)).privateKey,
    publicKey: A31.pkRm,
  }
  const sealed = { enc: A31.pkEm, ct: A31.ct }
  const opens = async (
    change: Partial<{
      recipient: Recipient
      info: Uint8Array<ArrayBuffer>
      aad: Uint8Array<ArrayBuffer>
      enc: Uint8Array<ArrayBuffer>
      ct: Uint8Array<ArrayBuffer>
    }>,
  ) =>
    (await open(change.recipient ?? rfc, change.info ?? A31.info, change.aad ?? A31.aad, {
      ...sealed,
      ...(change.enc === undefined ? {} : { enc: change.enc }),
      ...(change.ct === undefined ? {} : { ct: change.ct }),
    })) !== undefined
  const none = async (changes: ReadonlyArray<Parameters<typeof opens>[0]>) =>
    (await Promise.all(changes.map(opens))).every((opened) => !opened)
  const everyByte = (bytes: Uint8Array, from = 0) =>
    Array.from({ length: bytes.length - from }, (_, i) => flipped(bytes, i + from))

  const recipientKey = await importPublicKey(A31.pkRm)
  if (recipientKey === undefined) throw new Error("the RFC's public key was refused")
  const ephemeral = await keyPair(A31.skEm, A31.pkEm)
  const resealed = await withEphemeral(ephemeral, () =>
    seal(recipientKey, A31.info, A31.aad, A31.pt),
  )

  const mine = await newRecipient()
  const mineKey = await importPublicKey(mine.publicKey)
  if (mineKey === undefined) throw new Error("our own public key was refused")
  const first = await seal(mineKey, A31.info, A31.aad, A31.pt)
  const second = await seal(mineKey, A31.info, A31.aad, A31.pt)

  const compressed = Uint8Array.of(2 + ((A31.pkRm[64] ?? 0) & 1), ...A31.pkRm.subarray(1, 33))
  const hybrid = Uint8Array.from(A31.pkRm)
  hybrid[0] = 6 + ((A31.pkRm[64] ?? 0) & 1)
  const notPoints = [
    new Uint8Array(0),
    Uint8Array.of(0), // the point at infinity
    new Uint8Array(65),
    Uint8Array.of(4, ...new Uint8Array(64)),
    flipped(A31.pkRm, 64), // not on the curve
    A31.pkRm.slice(0, 64),
    Uint8Array.of(...A31.pkRm, 0),
    A31.pkRm.slice(1),
    compressed,
    hybrid,
  ]

  return {
    "opens the RFC's message": same(await open(rfc, A31.info, A31.aad, sealed), A31.pt),
    "seals the RFC's message, byte for byte, given its ephemeral key":
      same(resealed.enc, A31.pkEm) && same(resealed.ct, A31.ct),
    "opens what it sealed": same(await open(mine, A31.info, A31.aad, first), A31.pt),
    "every message has an ephemeral key and a ciphertext of its own":
      !same(first.enc, second.enc) && !same(first.ct, second.ct),
    "the recipient's private key cannot be exported":
      !mine.privateKey.extractable &&
      (await crypto.subtle.exportKey("jwk", mine.privateKey).then(
        () => false,
        () => true,
      )),
    "opens for no other key": await none([{ recipient: mine }]),
    "opens with no other info": await none([
      { info: new Uint8Array(0) },
      ...everyByte(A31.info).map((info) => ({ info })),
    ]),
    "opens with no other associated data": await none([
      { aad: new Uint8Array(0) },
      ...everyByte(A31.aad).map((aad) => ({ aad })),
    ]),
    "opens with no byte of enc changed": await none(everyByte(A31.pkEm).map((enc) => ({ enc }))),
    "opens with no byte of ct changed": await none(everyByte(A31.ct).map((ct) => ({ ct }))),
    "opens nothing cut short or lengthened": await none([
      ...Array.from({ length: A31.ct.length }, (_, n) => ({ ct: A31.ct.slice(0, n) })),
      { ct: Uint8Array.of(...A31.ct, 0) },
      { enc: A31.pkEm.slice(0, 64) },
      { enc: Uint8Array.of(...A31.pkEm, 0) },
    ]),
    "takes no enc that is not an uncompressed point on the curve": await none(
      notPoints.map((enc) => ({ enc })),
    ),
    "imports no public key that is not an uncompressed point on the curve": (
      await Promise.all(notPoints.map(importPublicKey))
    ).every((key) => key === undefined),
  }
}
