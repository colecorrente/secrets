/**
 * Environment variable name patterns, shared by the provider (which declares
 * its credential variables) and the runner (which strips them, X3).
 */

/**
 * A pattern for an environment variable name. A trailing `*` matches any
 * suffix (`OP_SESSION_*`); anything else is an exact, case-sensitive name.
 */
export type EnvNamePattern = string

/** Whether `name` matches any of `patterns` (see `EnvNamePattern`). */
export const matchesEnvNamePattern = (
  patterns: ReadonlyArray<EnvNamePattern>,
  name: string,
): boolean =>
  patterns.some((pattern) =>
    pattern.endsWith("*") ? name.startsWith(pattern.slice(0, -1)) : name === pattern,
  )
