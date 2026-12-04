/**
 * Unicode checks shared by layers that refuse text they cannot pass on
 * unchanged (S9, C3).
 */

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/

/**
 * Whether a string has an unpaired UTF-16 surrogate. Such a string has no
 * UTF-8 encoding: it would reach a child (env, argv) as U+FFFD, i.e. as
 * something other than what the masker looks for or the user approved.
 */
export const hasLoneSurrogate = (s: string): boolean => LONE_SURROGATE.test(s)
