/**
 * What the intake UI's scripts must not contain, beside what
 * `assertNoEval` in `build-ui.ts` refuses: HTML made from text, code made
 * from text, inline handlers and styles, and URLs. `build-ui.ts` refuses to
 * write documents that fail one of these; `ui-safety.bun.test.ts` (in
 * `src/ui/`) shows each one refusing.
 *
 * Two sides:
 *
 * - Our own sources in the bundles (`src/ui/`, `src/domain/`) contain none of
 *   it (`sourceProblems`), and create no `<style>` or `<script>` element.
 * - The bundles, our code and the libraries together, contain none of it
 *   either, apart from `BUNDLE_ALLOWANCES`: exact pieces of the libraries'
 *   code, each with the reason it does no harm here and how often it occurs.
 *   They are taken out before the checks run, so anything else of the same
 *   kind still fails; and one more or one fewer than counted fails too, so an
 *   upgrade of a library that touches them has to be looked at.
 *
 * String matching over text: a cheap first line that catches the obvious
 * spellings (string literals joined with `+` count as one), not a guarantee.
 * The guarantee is the CSP and the real-browser tests.
 *
 * Runs under Bun (the build) and Node (Vitest): no imports.
 */

/** Text of a library that a bundle may contain, exactly as often as `times` says. */
export interface Allowance {
  /**
   * The text itself, or a pattern (with the `g` flag) for the code around it
   * where only the names a minifier chose may differ.
   */
  readonly text: string | RegExp
  readonly times: number
  readonly why: string
}

/** What the bundles may contain of what `CHECKS` refuses, each with its reason. */
export const BUNDLE_ALLOWANCES: ReadonlyArray<Allowance> = [
  ...(
    [
      ['"http://www.w3.org/2000/svg"', 6],
      ['"http://www.w3.org/1998/Math/MathML"', 3],
      ['"http://www.w3.org/1999/xlink"', 7],
      ['"http://www.w3.org/XML/1998/namespace"', 3],
    ] as const
  ).map(([text, times]) => ({ text, times, why: "an XML namespace: a name, never fetched" })),
  {
    text: '"https://react.dev/errors/"',
    times: 2,
    why: "React's production error text names a page about the error; nothing fetches it",
  },
  {
    text: '"https://base-ui.com/production-error"',
    times: 1,
    why: "Base UI's production error text names a page about the error; nothing fetches it",
  },
  {
    text: "\"javascript:throw new Error('React has blocked a javascript: URL as a security precaution.')\"",
    times: 1,
    why: "React puts this in place of a javascript: URL in a link: a guard, and the form has no link",
  },
  {
    text: "\"javascript:throw new Error('A React form was unexpectedly submitted.",
    times: 1,
    why: "React's guard for a form whose action is a function: the form has no action",
  },
  {
    text: '.innerHTML="\\x3Cscript>\\x3C/script>"',
    times: 1,
    why: "React DOM makes a <script> element from this fixed text; our sources ask for none (sourceProblems)",
  },
  {
    text: /\.__html:void 0\)!==([\w$]+)&&\([\w$]+\.innerHTML=\1\)/g,
    times: 2,
    why: "React DOM setting what dangerouslySetInnerHTML was given, which our sources never pass (sourceProblems)",
  },
  {
    text: 'case"innerHTML":',
    times: 2,
    why: "React DOM ignoring a prop of that name: a comparison, no use of the property",
  },
  {
    text: 'case"dangerouslySetInnerHTML":',
    times: 9,
    why: "React DOM looking at the prop's name, which our sources never pass (sourceProblems)",
  },
  {
    text: /typeof ([\w$]+)\.dangerouslySetInnerHTML==="object"&&\1\.dangerouslySetInnerHTML!==null&&\1\.dangerouslySetInnerHTML\.__html!=null/g,
    times: 1,
    why: "React DOM asking whether an element's content is plain text: the prop is only read",
  },
  {
    text: /[\w$]+\.dangerouslySetInnerHTML!=null&&\([\w$]+\.textContent=""\)/g,
    times: 1,
    why: "React DOM emptying an <html>, <head> or <body> it lets go of: the prop is only read",
  },
  {
    text: '.setAttribute("oninput","return;")',
    times: 1,
    why: "React DOM's test, in a browser without input events, on an element that is never in the document",
  },
]

const joinSplitLiterals = (code: string): string => code.replace(/(["'`])\s*\+\s*\1/g, "")

const CHECKS: ReadonlyArray<readonly [RegExp, string]> = [
  [
    /\b(innerHTML|outerHTML|insertAdjacentHTML|setHTMLUnsafe|dangerouslySetInnerHTML|DOMParser|createContextualFragment|srcdoc|srcDoc)\b/,
    "HTML made from text",
  ],
  [/\bdocument\s*\.\s*write/, "document.write"],
  [/\bset(Timeout|Interval)\s*\(\s*["'`]/, "a timer with code as text"],
  [/\bsetAttribute\s*\(\s*["'`]on/i, "an inline event handler"],
  [/\bsetAttribute\s*\(\s*["'`]style["'`]/i, "an inline style attribute"],
  [/javascript:/i, "a javascript: URL"],
  [/\b(?:https?|wss?|ftp):\/\/|["'`(]\/\/[a-z0-9.-]+\.[a-z]{2,}/i, "a URL"],
]

/** Only our own sources: React DOM can create these elements, but only when it is given one. */
const SOURCE_CHECKS: ReadonlyArray<readonly [RegExp, string]> = [
  ...CHECKS,
  [/\bcreateElement\s*\(\s*["'`](style|script|link|iframe)["'`]/i, "an element the CSP is about"],
  [/<(style|script|link|iframe)\b/i, "an element the CSP is about"],
  [/\sstyle=\{/, "a style prop"],
]

const problemsIn = (
  text: string,
  checks: ReadonlyArray<readonly [RegExp, string]>,
): Array<string> => checks.filter(([pattern]) => pattern.test(text)).map(([, what]) => what)

const occurrences = (code: string, text: string | RegExp): number =>
  typeof text === "string" ? code.split(text).length - 1 : [...code.matchAll(text)].length

/** `code` with split literals joined and every allowance's text taken out. */
export const withoutAllowances = (code: string, allowances = BUNDLE_ALLOWANCES): string =>
  allowances.reduce((text, a) => text.replaceAll(a.text, " "), joinSplitLiterals(code))

/**
 * Problems in one bundle, or `[]`: an allowance that does not occur exactly as
 * often as it says, and what the checks find once the allowances are out.
 */
export const bundleProblems = (code: string, allowances = BUNDLE_ALLOWANCES): Array<string> => {
  const joined = joinSplitLiterals(code)
  const miscounted = allowances.flatMap(({ text, times }) => {
    const found = occurrences(joined, text)
    return found === times ? [] : [`${String(text)} ${found} times, not ${times}`]
  })
  return [...miscounted, ...problemsIn(withoutAllowances(code, allowances), CHECKS)]
}

const withoutComments = (code: string): string =>
  code.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|\s)\/\/.*$/gm, "$1")

/** Problems in one of our own source files, or `[]`. No allowance; comments do not count. */
export const sourceProblems = (code: string): Array<string> =>
  problemsIn(joinSplitLiterals(withoutComments(code)), SOURCE_CHECKS)

/**
 * React DOM holds the markup of an empty script element in one string literal
 * (it parses it to create a `<script>`, which the form never asks for). Inside
 * an inline script it would end that script, so its `<` are written as the
 * escape `\x3C`: the same string, and no tag in the document. Exactly this
 * literal: any other `</script` still fails the build (`assertInlineSafe`).
 */
export const escapeEmptyScriptLiteral = (code: string): string =>
  code.replaceAll('"<script></script>"', '"\\x3Cscript>\\x3C/script>"')
