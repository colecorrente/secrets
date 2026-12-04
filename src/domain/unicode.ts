/**
 * Unicode checks shared by layers that refuse text they cannot pass on
 * unchanged (S9, C3). The intake form (`src/ui/IntakeForm.ts`), the intake
 * validator (`src/intake/validate.ts`), the `run` request freezer and the
 * runner all use these, so the browser and the server refuse the same values.
 */

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/

/**
 * Whether a string has an unpaired UTF-16 surrogate. Such a string has no
 * UTF-8 encoding: it would reach a child (env, argv) as U+FFFD, i.e. as
 * something other than what the masker looks for or the user approved.
 */
export const hasLoneSurrogate = (s: string): boolean => LONE_SURROGATE.test(s)

/**
 * S9: whether a value contains U+0000 or an unpaired surrogate. A NUL
 * truncates an environment variable (the child would see a prefix the masker
 * does not look for), and an unpaired surrogate has no UTF-8 encoding (it
 * would be stored as U+FFFD, a different value).
 */
export const hasUnsafeText = (s: string): boolean => s.includes("\u0000") || hasLoneSurrogate(s)

/**
 * Length in code points (S5 counts lengths this way): an astral character is
 * one, and so is an unpaired surrogate.
 */
export const codePointLength = (s: string): number => {
  let n = 0
  for (const _ of s) n++
  return n
}
