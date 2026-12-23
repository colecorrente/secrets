/**
 * What the in-chat form sends (I12): this module against itself and against
 * the independent sealer in `test/support/intake/seal.ts`.
 */
import { afterEach, describe, expect, it, vi } from "vitest"
import { makeCanary } from "../../test/support/canary.ts"
import { sealFor, strangersKey } from "../../test/support/intake/seal.ts"
import { scanForLeaks } from "../../test/support/leak-scanner.ts"
import { MAX_FIELDS, MAX_SEALED_BYTES, MAX_VALUE_LENGTH, SEALED_BLOCK_BYTES } from "./limits.ts"
import {
  decodeSubmitKey,
  encodeSubmitKey,
  newRecipient,
  openSubmit,
  parseSealedSubmit,
  type Recipient,
  type SealedSubmit,
  sealSubmit,
} from "./sealedSubmit.ts"

const TOKEN = "t".repeat(43)

const session = async () => {
  const recipient = await newRecipient()
  const submitKey = encodeSubmitKey(recipient)
  const key = await decodeSubmitKey(submitKey)
  if (key === undefined) throw new Error("the session's own key was refused")
  return { recipient, submitKey, key }
}

const opened = async (recipient: Recipient, token: string, sealed: SealedSubmit) => {
  const parsed = parseSealedSubmit(sealed)
  if (parsed === undefined) return "malformed"
  const bytes = await openSubmit(recipient, token, parsed)
  return bytes === undefined ? "refused" : (JSON.parse(new TextDecoder().decode(bytes)) as unknown)
}

const secretValue = (value: string) => ({ fields: { value: { value, sensitive: true } } })

afterEach(() => void vi.restoreAllMocks())

describe("a sealed submit", () => {
  it("I12: opens for the session it was sealed for, sealed by the form's code or by an independent one", async () => {
    const { recipient, submitKey, key } = await session()
    const content = {
      fields: {
        token: { value: `${makeCanary()}\n\u{1F511}`, sensitive: true },
        link: { reference: `op://Private/${makeCanary()}/password` },
      },
      storage: { provider: "local", ttlSeconds: 3600 },
    }
    const ours = await sealSubmit(key, TOKEN, content)
    expect(await opened(recipient, TOKEN, ours)).toEqual(content)
    expect(await opened(recipient, TOKEN, sealFor(submitKey, TOKEN, content))).toEqual(content)
    expect(Object.keys(ours)).toEqual(["enc", "ct"])
    expect(scanForLeaks(JSON.stringify(ours))).toEqual([])
    expect(JSON.stringify(ours)).not.toMatch(/"(fields|token|link|provider)\\?"/)
  })

  it("I12: is bound to its session's token, its session's key and its purpose", async () => {
    const mine = await session()
    const other = await session()
    const content = secretValue(makeCanary())
    const sealed = await sealSubmit(mine.key, TOKEN, content)
    // The same key, another token: only the associated data differs.
    expect(await opened(mine.recipient, "u".repeat(43), sealed)).toBe("refused")
    expect(await opened(mine.recipient, "", sealed)).toBe("refused")
    expect(await opened(other.recipient, TOKEN, sealed)).toBe("refused")
    for (const options of [
      { aad: "" },
      { aad: "u".repeat(43) },
      { info: "" },
      { info: "secrets-intake/v2 sealed-submit" },
    ]) {
      const foreign = sealFor(mine.submitKey, TOKEN, content, options)
      expect(await opened(mine.recipient, TOKEN, foreign), JSON.stringify(options)).toBe("refused")
    }
  })

  it("I12: every submit has its own ephemeral key, the same content too", async () => {
    const { key } = await session()
    const content = secretValue(makeCanary())
    const sent = await Promise.all(
      Array.from({ length: 20 }, () => sealSubmit(key, TOKEN, content)),
    )
    expect(new Set(sent.map((s) => s.enc)).size).toBe(20)
    expect(new Set(sent.map((s) => s.ct)).size).toBe(20)
  })

  it("I12: is padded to 4 KiB blocks, so its length tells nothing finer about what is in it", async () => {
    const { key } = await session()
    const lengthFor = async (value: string) =>
      (await sealSubmit(key, TOKEN, secretValue(value))).ct.length
    const oneBlock = Math.ceil(((SEALED_BLOCK_BYTES + 16) * 4) / 3)
    expect(SEALED_BLOCK_BYTES).toBe(4096)
    for (const value of ["", "x", "eight ch", "y".repeat(200), "k\n".repeat(1000)]) {
      expect(await lengthFor(value), String(value.length)).toBe(oneBlock)
    }
    const overhead = JSON.stringify(secretValue("")).length
    expect(await lengthFor("z".repeat(4096 - overhead))).toBe(oneBlock)
    const twoBlocks = await lengthFor("z".repeat(4097 - overhead))
    expect(twoBlocks).toBe(Math.ceil(((2 * SEALED_BLOCK_BYTES + 16) * 4) / 3))
    expect(await lengthFor("z".repeat(8192 - overhead))).toBe(twoBlocks)
  })

  it("I12: the largest form there is fits", async () => {
    const { recipient, key } = await session()
    // U+0001 is six bytes in JSON, the most a character of a value takes.
    const value = "\u0001".repeat(MAX_VALUE_LENGTH)
    const names = Array.from({ length: MAX_FIELDS }, (_, i) => `${"f".repeat(30)}${i + 10}`)
    const content = {
      fields: Object.fromEntries(names.map((name) => [name, { value, sensitive: false }])),
      storage: { provider: "onepassword", ttlSeconds: 604_800 },
    }
    expect(JSON.stringify(content).length).toBeLessThan(MAX_SEALED_BYTES)
    const result = await opened(recipient, TOKEN, await sealSubmit(key, TOKEN, content))
    expect(JSON.stringify(result) === JSON.stringify(content)).toBe(true)
  })

  it("I12: anything but { enc, ct } with a key's length and whole blocks is malformed before a key is used", async () => {
    const { key, submitKey } = await session()
    const good = await sealSubmit(key, TOKEN, secretValue("long enough"))
    expect(parseSealedSubmit(good)).toBeDefined()
    const tooLong = "A".repeat(Math.ceil(((MAX_SEALED_BYTES + SEALED_BLOCK_BYTES + 16) * 4) / 3))
    for (const bad of [
      undefined,
      null,
      "sealed",
      [good.enc, good.ct],
      {},
      { enc: good.enc },
      { ct: good.ct },
      { ...good, fields: {} },
      { enc: 1, ct: good.ct },
      { enc: good.enc, ct: [good.ct] },
      { enc: "", ct: good.ct },
      { enc: good.enc.slice(1), ct: good.ct },
      { enc: `${good.enc}A`, ct: good.ct },
      { enc: `${good.enc.slice(0, -1)}=`, ct: good.ct },
      { enc: good.enc, ct: "" },
      { enc: good.enc, ct: "A".repeat(22) }, // a tag and no block
      { enc: good.enc, ct: good.ct.slice(0, -1) },
      { enc: good.enc, ct: good.ct.slice(0, -4) },
      { enc: good.enc, ct: `${good.ct}AAAA` },
      { enc: good.enc, ct: `${good.ct.slice(0, -1)}+` },
      { enc: good.enc, ct: tooLong },
      sealFor(submitKey, TOKEN, {}, { plaintext: '{"fields":{}}' }), // not padded
      sealFor(submitKey, TOKEN, {}, { plaintext: "" }),
    ]) {
      expect(parseSealedSubmit(bad), JSON.stringify(bad)?.slice(0, 80)).toBeUndefined()
    }
  })

  it("I12: the form takes no key but an uncompressed point on the curve, as unpadded base64url", async () => {
    const { submitKey } = await session()
    const raw = Buffer.from(submitKey, "base64url")
    const offCurve = Buffer.from(raw)
    offCurve[64] = (offCurve[64] ?? 0) ^ 1
    expect(submitKey).toMatch(/^[A-Za-z0-9_-]{87}$/)
    expect(await decodeSubmitKey(strangersKey())).toBeDefined()
    for (const bad of [
      undefined,
      null,
      1,
      {},
      "",
      submitKey.slice(0, -1),
      `${submitKey}A`,
      `${submitKey}=`,
      ` ${submitKey.slice(1)}`,
      raw.toString("hex"),
      offCurve.toString("base64url"),
      Buffer.alloc(65).toString("base64url"),
      Buffer.concat([Buffer.from([4]), Buffer.alloc(64)]).toString("base64url"),
      raw.subarray(0, 64).toString("base64url"),
    ]) {
      expect(await decodeSubmitKey(bad), String(bad)).toBeUndefined()
    }
  })

  it("I12: without WebCrypto there is no key to seal for, and sealing fails", async () => {
    const { submitKey, key } = await session()
    vi.spyOn(crypto, "subtle", "get").mockReturnValue(undefined as unknown as SubtleCrypto)
    expect(await decodeSubmitKey(submitKey)).toBeUndefined()
    await expect(sealSubmit(key, TOKEN, secretValue("long enough"))).rejects.toThrow()
  })

  it("I12: the bytes that held the submit in the clear are overwritten once it is sealed", async () => {
    const { key } = await session()
    const canary = makeCanary()
    const encrypt = crypto.subtle.encrypt.bind(crypto.subtle)
    const given: Array<Uint8Array> = []
    vi.spyOn(crypto.subtle, "encrypt").mockImplementation((algorithm, aes, data) => {
      given.push(data as Uint8Array)
      expect(Buffer.from(data as Uint8Array).includes(canary)).toBe(true)
      return encrypt(algorithm, aes, data)
    })
    await sealSubmit(key, TOKEN, secretValue(canary))
    expect(given).toHaveLength(1)
    expect(given[0]?.every((byte) => byte === 0)).toBe(true)
  })
})
