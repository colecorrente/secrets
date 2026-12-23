/**
 * Unpadded base64url, for keys, proofs and ciphertext in JSON. Pure; `atob`
 * and `btoa` exist in browsers, Node and Bun, so every side uses the same.
 */

const ALPHABET = /^[A-Za-z0-9_-]*$/

/** Bytes encoded at a time: a multiple of 3 (no padding in between), few enough to pass as arguments. */
const CHUNK = 30_000

/** Unpadded base64url to bytes; `undefined` for anything malformed. */
export const fromBase64url = (text: string): Uint8Array<ArrayBuffer> | undefined => {
  if (!ALPHABET.test(text) || text.length % 4 === 1) return undefined
  const padded = text.replaceAll("-", "+").replaceAll("_", "/")
  try {
    const binary = atob(padded + "=".repeat((4 - (padded.length % 4)) % 4))
    // A loop, not `Uint8Array.from(binary, ...)`, which takes many times as long:
    // `secret_submit` may bring 2 MiB, and is decoded before its token is looked up.
    const bytes = new Uint8Array(binary.length)
    for (let i = 0; i < bytes.length; i++) bytes[i] = binary.charCodeAt(i)
    return bytes
  } catch {
    return undefined
  }
}

export const toBase64url = (bytes: Uint8Array): string => {
  let text = ""
  for (let i = 0; i < bytes.length; i += CHUNK) {
    text += btoa(String.fromCharCode(...bytes.subarray(i, i + CHUNK)))
  }
  return text.replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "")
}
