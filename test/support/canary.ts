/**
 * Canaries: unique, high-entropy stand-ins for secret values.
 *
 * Every value a test stores as a secret must come from `makeCanary()`, so the
 * leak scanner knows to look for it. The registry is per module instance, which
 * under Vitest means per test file (each file runs in its own module graph).
 */
import { randomBytes } from "node:crypto"

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

const registry = new Set<string>()

/**
 * A fresh canary: `cnry+` followed by 24 random base62 characters (~142 bits).
 *
 * The `+` is deliberate: it makes the percent-encoded form differ from the raw
 * form, so the scanner's percent-encoding check is never vacuous. The value has
 * no characters that JSON escapes, so it appears verbatim inside JSON text.
 */
export const makeCanary = (label?: string): string => {
  const bytes = randomBytes(24)
  let body = ""
  for (const byte of bytes) body += ALPHABET[byte % ALPHABET.length]
  const value = label === undefined ? `cnry+${body}` : `cnry+${label}+${body}`
  registry.add(value)
  return value
}

/** Register a value that did not come from `makeCanary` (for example in scanner tests). */
export const registerCanary = (value: string): string => {
  registry.add(value)
  return value
}

export const registeredCanaries = (): ReadonlyArray<string> => [...registry]

export const clearCanaries = (): void => registry.clear()
