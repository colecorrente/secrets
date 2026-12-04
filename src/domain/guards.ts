/**
 * Shape checks for untrusted JSON-like input (agent arguments, request
 * bodies, host messages). Pure; no DOM, no I/O, safe in the browser bundles.
 */

/**
 * A non-null, non-array object. Not a prototype check: a class instance or a
 * null-prototype object passes too, so callers read only own keys they name
 * (`hasExactKeys`, `Object.hasOwn`).
 */
export const isPlainObject = (u: unknown): u is Record<string, unknown> =>
  typeof u === "object" && u !== null && !Array.isArray(u)

/**
 * Whether `o`'s own enumerable string keys are exactly `keys` (any order).
 * `keys` must not repeat a key.
 */
export const hasExactKeys = (o: Record<string, unknown>, keys: ReadonlyArray<string>): boolean => {
  const own = Object.keys(o)
  return own.length === keys.length && keys.every((k) => Object.hasOwn(o, k))
}
