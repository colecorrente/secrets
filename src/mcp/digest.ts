/**
 * C7: whether two tool calls are the same call. A digest of the tool's name
 * and its arguments, so the arguments themselves need not be kept
 * (`secret_submit`'s hold a token).
 *
 * The arguments are JSON values. They are written in one form, with every
 * object's keys sorted, so a client that sends them again in another order
 * sends the same call.
 */
import { createHash } from "node:crypto"
import { isPlainObject } from "../domain/guards.ts"

const canonical = (value: unknown): string => {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`
  if (!isPlainObject(value)) return JSON.stringify(value) ?? "null"
  const members = Object.keys(value)
    .toSorted()
    .map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`)
  return `{${members.join(",")}}`
}

/** SHA-256 of the call; `undefined`, which equals no digest, if it is nested too deeply to write. */
export const callDigest = (tool: string, input: unknown): Uint8Array | undefined => {
  try {
    return createHash("sha256")
      .update(canonical([tool, input]), "utf8")
      .digest()
  } catch {
    return undefined
  }
}
