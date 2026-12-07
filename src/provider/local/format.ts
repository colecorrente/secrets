/**
 * The local store's entry file, byte for byte (T4-T7). Pure: no I/O.
 *
 * ```
 * offset 0   "SECRETS-STORE-1\n"   16 bytes, exact
 * offset 16  "HHHHHHHH\n"           8 lowercase hex digits = H, 1 <= H <= 16384, then LF
 * offset 25  header JSON            exactly H bytes, printable ASCII
 * 25+H       "\n"
 *            body JSON, UTF-8       {"rev":"<header rev>","values":{"<field>":"<value>",...}}
 *            "\n", then EOF         whole file <= 1 MiB
 * ```
 *
 * Listing reads the 25-byte prefix and exactly H header bytes (S8): the
 * header holds names, sensitivity, the revision and the lifetime, never a
 * value or a value's length. `resolve` reads the rest.
 *
 * Both JSON parts must be in canonical form: exactly the bytes `encodeEntry`
 * writes for what they decode to (fixed key order, no whitespace, fields
 * sorted by name). That makes "each object with exactly its keys" (T7) hold
 * against duplicate keys too, since `JSON.parse` would silently keep the last.
 *
 * Decoders never throw on hostile bytes and fail with the fixed `corrupt`,
 * never quoting their input (T5). Every bound (T6) is checked before the
 * bytes it limits are allocated or decoded.
 */
import { Redacted, Result } from "effect"
import {
  LOCAL_CLOCK_SKEW_SECONDS,
  LOCAL_MAX_ENTRY_BYTES,
  LOCAL_MAX_HEADER_BYTES,
  MAX_FIELDS,
} from "../../domain/limits.ts"
import type { FieldName, SecretName } from "../../domain/names.ts"
import { FIELD_NAME_PATTERN, SECRET_NAME_PATTERN } from "../../domain/patterns.ts"
import { type ExpiryPolicy, REVISION_PATTERN } from "../../domain/storage.ts"

export interface EntryHeader {
  readonly v: 1
  readonly name: SecretName
  /** C4: 128 random bits per write, lowercase hex. */
  readonly rev: string
  /** T4: epoch milliseconds. */
  readonly createdAt: number
  /** T4: epoch milliseconds. */
  readonly expiresAt: number
  /** Sorted by name, 1 to `MAX_FIELDS`. */
  readonly fields: ReadonlyArray<{ readonly name: FieldName; readonly sensitive: boolean }>
}

export type Corrupt = "corrupt"

const MAGIC = "SECRETS-STORE-1\n"
const LF = 0x0a

/** The fixed prefix: magic (16 bytes) plus the header length line (9 bytes). */
export const PREFIX_BYTES = 25

/** T5: entry file names: the lowercase hex of the name, then `.secret`. */
export const ENTRY_FILE_PATTERN = /^(?:[0-9a-f]{2}){1,64}\.secret$/
/** T3, T5: a write in progress, or left by a crash. */
export const TEMP_FILE_PATTERN = /^\.tmp-[0-9a-f]{32}$/
const ENTRY_SUFFIX = ".secret"

const toHex = (text: string): string => {
  let out = ""
  for (let i = 0; i < text.length; i++) out += text.charCodeAt(i).toString(16).padStart(2, "0")
  return out
}

/** T5: `NPM` -> `4e504d.secret`. The name is ASCII by its pattern, so one byte per character. */
export const fileNameFor = (name: SecretName): string => `${toHex(name)}${ENTRY_SUFFIX}`

/** T6: whether a directory entry is named like an entry file (counted against flooding). */
export const isEntryFileName = (file: string): boolean => ENTRY_FILE_PATTERN.test(file)

/** T5: the secret name an entry file name encodes, or `undefined` when it encodes none. */
export const nameFromFileName = (file: string): SecretName | undefined => {
  if (!ENTRY_FILE_PATTERN.test(file)) return undefined
  const hex = file.slice(0, -ENTRY_SUFFIX.length)
  let name = ""
  for (let i = 0; i < hex.length; i += 2)
    name += String.fromCharCode(parseInt(hex.slice(i, i + 2), 16))
  return SECRET_NAME_PATTERN.test(name) ? (name as SecretName) : undefined
}

/** T3, T5: whether a directory entry is a temporary file. */
export const isTempFileName = (file: string): boolean => TEMP_FILE_PATTERN.test(file)

const hasExactKeys = (o: object, keys: ReadonlyArray<string>): boolean => {
  const own = Object.keys(o)
  return own.length === keys.length && keys.every((k) => Object.hasOwn(o, k))
}

const isPlainObject = (u: unknown): u is Record<string, unknown> =>
  typeof u === "object" && u !== null && !Array.isArray(u)

const isTimestamp = (u: unknown): u is number => Number.isSafeInteger(u) && (u as number) >= 0

/** The header JSON exactly as written: fixed key order, no whitespace. */
const headerJson = (h: EntryHeader): string =>
  JSON.stringify({
    v: h.v,
    name: h.name,
    rev: h.rev,
    createdAt: h.createdAt,
    expiresAt: h.expiresAt,
    fields: h.fields.map((f) => ({ name: f.name, sensitive: f.sensitive })),
  })

/** The body JSON exactly as written: values in the header's field order. */
const bodyJson = (rev: string, names: ReadonlyArray<string>, values: (n: string) => string) => {
  let out = `{"rev":${JSON.stringify(rev)},"values":{`
  names.forEach((n, i) => {
    out += `${i === 0 ? "" : ","}${JSON.stringify(n)}:${JSON.stringify(values(n))}`
  })
  return `${out}}}`
}

const encoder = new TextEncoder()

/**
 * The bytes of an entry file. The header must be consistent with `values`
 * (the same field names, sorted, each value non-empty): the store builds
 * both from one checked `put`, and a mismatch is a programming error that
 * throws with fixed text. Overall size is not checked here: callers compare
 * the result's length with `LOCAL_MAX_ENTRY_BYTES`.
 */
export const encodeEntry = (
  h: EntryHeader,
  values: ReadonlyMap<FieldName, Redacted.Redacted<string>>,
): Redacted.Redacted<Uint8Array> => {
  const names = h.fields.map((f) => f.name)
  if (names.length !== values.size || names.some((n) => !values.has(n))) {
    throw new Error("local store: header and values disagree")
  }
  const header = encoder.encode(headerJson(h))
  if (header.length < 1 || header.length > LOCAL_MAX_HEADER_BYTES) {
    throw new Error("local store: header out of bounds")
  }
  // The body string holds the values; JavaScript strings cannot be zeroed.
  const body = encoder.encode(
    bodyJson(h.rev, names, (n) =>
      Redacted.value(values.get(n as FieldName) as Redacted.Redacted<string>),
    ),
  )
  const out = new Uint8Array(PREFIX_BYTES + header.length + 1 + body.length + 1)
  out.set(encoder.encode(MAGIC), 0)
  out.set(encoder.encode(`${header.length.toString(16).padStart(8, "0")}\n`), MAGIC.length)
  out.set(header, PREFIX_BYTES)
  out[PREFIX_BYTES + header.length] = LF
  out.set(body, PREFIX_BYTES + header.length + 1)
  out[out.length - 1] = LF
  body.fill(0)
  return Redacted.make(out, { label: `${h.name}.entry` })
}

/**
 * T6: H from the 25-byte prefix, or `undefined` when the prefix is not
 * exactly the magic, 8 lowercase hex digits and a LF, or H is outside
 * 1..16384.
 */
export const headerLength = (prefix: Uint8Array): number | undefined => {
  if (!(prefix instanceof Uint8Array) || prefix.length !== PREFIX_BYTES) return undefined
  for (let i = 0; i < MAGIC.length; i++) if (prefix[i] !== MAGIC.charCodeAt(i)) return undefined
  if (prefix[PREFIX_BYTES - 1] !== LF) return undefined
  let h = 0
  for (let i = MAGIC.length; i < PREFIX_BYTES - 1; i++) {
    const c = prefix[i] as number
    const digit = c >= 0x30 && c <= 0x39 ? c - 0x30 : c >= 0x61 && c <= 0x66 ? c - 0x61 + 10 : -1
    if (digit < 0) return undefined
    h = h * 16 + digit
  }
  return h >= 1 && h <= LOCAL_MAX_HEADER_BYTES ? h : undefined
}

/** Printable ASCII only (no control characters, nothing above 0x7e). */
const asciiText = (bytes: Uint8Array): string | undefined => {
  let out = ""
  for (const b of bytes) {
    if (b < 0x20 || b > 0x7e) return undefined
    out += String.fromCharCode(b)
  }
  return out
}

const parseJson = (text: string): unknown => {
  try {
    return JSON.parse(text)
  } catch {
    return undefined
  }
}

const HEADER_KEYS = ["v", "name", "rev", "createdAt", "expiresAt", "fields"] as const
const FIELD_KEYS = ["name", "sensitive"] as const
const BODY_KEYS = ["rev", "values"] as const

const checkHeader = (u: unknown, expected: SecretName): EntryHeader | undefined => {
  if (!isPlainObject(u) || !hasExactKeys(u, HEADER_KEYS)) return undefined
  const { v, name, rev, createdAt, expiresAt, fields } = u
  if (v !== 1) return undefined
  // T7: the name inside must be the name the file name encodes.
  if (typeof name !== "string" || !SECRET_NAME_PATTERN.test(name) || name !== expected) {
    return undefined
  }
  if (typeof rev !== "string" || !REVISION_PATTERN.test(rev)) return undefined
  if (!isTimestamp(createdAt) || !isTimestamp(expiresAt)) return undefined
  if (!Array.isArray(fields) || fields.length < 1 || fields.length > MAX_FIELDS) return undefined
  const out: Array<{ name: FieldName; sensitive: boolean }> = []
  for (const f of fields as ReadonlyArray<unknown>) {
    if (!isPlainObject(f) || !hasExactKeys(f, FIELD_KEYS)) return undefined
    if (typeof f.name !== "string" || !FIELD_NAME_PATTERN.test(f.name)) return undefined
    if (typeof f.sensitive !== "boolean") return undefined
    const previous = out.at(-1)
    // Sorted and unique.
    if (previous !== undefined && !(previous.name < f.name)) return undefined
    out.push({ name: f.name as FieldName, sensitive: f.sensitive })
  }
  return { v: 1, name: name as SecretName, rev, createdAt, expiresAt, fields: out }
}

/**
 * T7: the H header bytes of the entry whose file name encodes `expected`.
 * Never reads past them; `bytes` must be exactly the header.
 */
export const decodeHeader = (
  bytes: Uint8Array,
  expected: SecretName,
): Result.Result<EntryHeader, Corrupt> => {
  try {
    if (!(bytes instanceof Uint8Array) || bytes.length < 1) return Result.fail("corrupt")
    if (bytes.length > LOCAL_MAX_HEADER_BYTES) return Result.fail("corrupt")
    const text = asciiText(bytes)
    if (text === undefined) return Result.fail("corrupt")
    const header = checkHeader(parseJson(text), expected)
    // Canonical form only: no duplicate keys, reordering or whitespace.
    if (header === undefined || headerJson(header) !== text) return Result.fail("corrupt")
    return Result.succeed(header)
  } catch {
    return Result.fail("corrupt")
  }
}

const strictUtf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true })

export interface DecodedEntry {
  readonly header: EntryHeader
  /** Labelled `NAME.field` (S6). */
  readonly values: ReadonlyMap<FieldName, Redacted.Redacted<string>>
}

/**
 * T6, T7: a whole entry file. The caller zeroes `file` afterwards; the
 * decoded strings cannot be zeroed.
 */
export const decodeEntry = (
  file: Uint8Array,
  expected: SecretName,
): Result.Result<DecodedEntry, Corrupt> => {
  try {
    if (!(file instanceof Uint8Array) || file.length > LOCAL_MAX_ENTRY_BYTES) {
      return Result.fail("corrupt")
    }
    if (file.length < PREFIX_BYTES) return Result.fail("corrupt")
    const h = headerLength(file.subarray(0, PREFIX_BYTES))
    // The header, its LF, at least "{}" of body, and the final LF.
    if (h === undefined || PREFIX_BYTES + h + 4 > file.length) return Result.fail("corrupt")
    const header = decodeHeader(file.subarray(PREFIX_BYTES, PREFIX_BYTES + h), expected)
    if (Result.isFailure(header)) return Result.fail("corrupt")
    if (file[PREFIX_BYTES + h] !== LF || file[file.length - 1] !== LF) {
      return Result.fail("corrupt")
    }
    let text: string
    try {
      text = strictUtf8.decode(file.subarray(PREFIX_BYTES + h + 1, file.length - 1))
    } catch {
      return Result.fail("corrupt")
    }
    const body = parseJson(text)
    if (!isPlainObject(body) || !hasExactKeys(body, BODY_KEYS)) return Result.fail("corrupt")
    // T7: the body belongs to this header.
    if (body.rev !== header.success.rev) return Result.fail("corrupt")
    const raw = body.values
    const names = header.success.fields.map((f) => f.name)
    if (!isPlainObject(raw) || !hasExactKeys(raw, names)) return Result.fail("corrupt")
    for (const n of names) {
      const value = raw[n]
      if (typeof value !== "string" || value === "") return Result.fail("corrupt")
    }
    if (bodyJson(header.success.rev, names, (n) => raw[n] as string) !== text) {
      return Result.fail("corrupt")
    }
    const name = header.success.name
    const values = new Map<FieldName, Redacted.Redacted<string>>(
      names.map((n) => [n, Redacted.make(raw[n] as string, { label: `${name}.${n}` })]),
    )
    return Result.succeed({ header: header.success, values })
  } catch {
    return Result.fail("corrupt")
  }
}

/**
 * T4: what an entry's lifetime makes it at `nowMs`:
 * - `corrupt` when `expiresAt - createdAt` is outside the policy's bounds,
 *   or `createdAt` is more than `LOCAL_CLOCK_SKEW_SECONDS` in the future;
 * - otherwise `expired` once `expiresAt <= nowMs`;
 * - otherwise `live`.
 */
export const lifetime = (
  h: EntryHeader,
  nowMs: number,
  policy: ExpiryPolicy,
): "live" | "expired" | "corrupt" => {
  if (!isTimestamp(h.createdAt) || !isTimestamp(h.expiresAt)) return "corrupt"
  const life = h.expiresAt - h.createdAt
  if (life < policy.minSeconds * 1000 || life > policy.maxSeconds * 1000) return "corrupt"
  if (h.createdAt > nowMs + LOCAL_CLOCK_SKEW_SECONDS * 1000) return "corrupt"
  return h.expiresAt <= nowMs ? "expired" : "live"
}
