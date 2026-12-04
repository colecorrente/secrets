/**
 * The identifier patterns (P2, X4) and nothing else: no Schema, no denylist.
 *
 * `names.ts` builds the branded types and parsers on these. Code that only
 * needs the syntax (the browser intake form) imports this module, so the
 * browser bundles do not carry the X4 denylist tables (`envDenylist.ts`).
 */

/** P2: `^[A-Za-z][A-Za-z0-9_-]{0,63}$` */
export const SECRET_NAME_PATTERN = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/

/** P2: `^[a-z][a-z0-9_]{0,31}$` */
export const FIELD_NAME_PATTERN = /^[a-z][a-z0-9_]{0,31}$/

/** X4: `^[A-Za-z_][A-Za-z0-9_]*$`, capped at 128 characters. */
export const ENV_VAR_NAME_PATTERN = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/
